//! P1-1: batched Page_Map / Page_Unmap (easyos extension).
//!
//! seL4's `Page_Map` maps one Frame per invocation. unixulator's page-fault
//! window materialises up to 64 contiguous pages and called `Page_Map` 64
//! times. The extension labels map a physically contiguous run of 4 KiB
//! Frames (the output of a batched `Untyped_Retype` of N SmallPage Frames)
//! at consecutive virtual addresses in a single invocation, and unmap the
//! same run in one invocation:
//!
//!   * `INV_EXT_PAGEMAPRANGE`   (on a 4 KiB Frame cap):
//!       MR0 = vaddr, MR1 = count, MR2 = vmRights, MR3 = vmAttr
//!       extra cap[0] = VSpace
//!     The Frame cap's base is the first frame's physical address; frame i is
//!     mapped at `vaddr + i*4096` with physical `base + i*4096`. Requires all
//!     leaf page tables to exist (same FailedLookup semantics as Page_Map),
//!     `count <= MAX_PAGES`, and `vaddr + count*4096 <= USER_TOP`.
//!     Each mapped frame's cap must be a distinct cap; the batch invocation
//!     records only the first frame's cap mapping (the caller owns the N cap
//!     slots and unmaps through the same range label).
//!
//!   * `INV_EXT_PAGEUNMAPRANGE` (on the first 4 KiB Frame cap, already mapped):
//!       MR0 = count
//!     Clears `count` consecutive 4 KiB leaves starting at the cap's mapped
//!     VA (only leaves that still map the expected physical pages), then
//!     clears the cap's mapping state.
//!
//! Both labels live in the extension namespace `0xE000_000x` (not seL4's
//! 0..=77 arch label space) and are rejected in `easyos_strict_sel4` builds.

use crate::cap::{Cap, ObjKind, Rights};
use crate::cspace;
use crate::error;
use crate::object;
use crate::sched;

pub const INV_EXT_PAGEMAPRANGE: u32 = 0xE000_0001;
pub const INV_EXT_PAGEUNMAPRANGE: u32 = 0xE000_0002;
/// Max pages per batched invocation (bounds the work in one syscall).
pub const MAX_PAGES: u64 = 64;

#[inline]
pub fn is_ext_label(label: u32) -> bool {
    label == INV_EXT_PAGEMAPRANGE || label == INV_EXT_PAGEUNMAPRANGE
}

/// Decode + perform a batched Frame invocation. `cap`/`slot` is the invoking
/// Frame capability. Returns Err(seL4 error code) on any validation failure.
pub(crate) fn frame_invoke(
    a: &crate::syscall::Args,
    cap: Cap,
    slot: cspace::SlotRef,
    length: u64,
    is_call: bool,
) -> Result<(), u64> {
    let tid = a.tid;
    let label = a.label as u32;
    let frame_id = cap.frame_base();
    let frame_sz = 1u64 << crate::cap::frame_size_bits(cap.frame_size() as u8);
    if frame_sz != crate::arch::page_size() {
        error::set_invalid_capability(0);
        return Err(crate::abi::SE_INVALID_CAPABILITY);
    }
    if cap.frame_is_device() {
        error::set_invalid_capability(0);
        return Err(crate::abi::SE_INVALID_CAPABILITY);
    }
    if label == INV_EXT_PAGEMAPRANGE {
        map_range(a, cap, slot, length, is_call, frame_id, frame_sz)
    } else if label == INV_EXT_PAGEUNMAPRANGE {
        unmap_range(a, cap, slot, length, is_call, frame_id)
    } else {
        Err(crate::abi::SE_ILLEGAL_OPERATION)
    }
}

fn map_range(
    a: &crate::syscall::Args,
    cap: Cap,
    slot: cspace::SlotRef,
    length: u64,
    is_call: bool,
    frame_id: u64,
    frame_sz: u64,
) -> Result<(), u64> {
    let tid = a.tid;
    let extra = a.extra;
    if length < 4 || extra.n == 0 {
        return Err(crate::abi::SE_TRUNCATED_MESSAGE);
    }
    let vaddr = crate::syscall::get_arg(tid, 0);
    let count = crate::syscall::get_arg(tid, 1);
    let rights = Rights::from_word(crate::syscall::get_arg(tid, 2));
    let attr = crate::syscall::get_arg(tid, 3);
    let vspace_cap = extra.caps[0];
    if count == 0 || count > MAX_PAGES {
        error::set_range_error(1, MAX_PAGES);
        return Err(crate::abi::SE_RANGE_ERROR);
    }
    if !cspace::is_valid_vspace(&vspace_cap) {
        error::set_invalid_capability(1);
        return Err(crate::abi::SE_INVALID_CAPABILITY);
    }
    let vs_id = match vspace_cap.kind() {
        ObjKind::VSpace(id) => id,
        _ => { error::set_invalid_capability(1); return Err(crate::abi::SE_INVALID_CAPABILITY); }
    };
    let end = match vaddr.checked_add(count * frame_sz) {
        Some(e) if e <= crate::arch::user_top() => e,
        _ => { error::set_invalid_argument(0); return Err(crate::abi::SE_INVALID_ARGUMENT); }
    };
    if vaddr & (frame_sz - 1) != 0 {
        error::set_invalid_argument(0);
        return Err(crate::abi::SE_INVALID_ARGUMENT);
    }
    let cap_rights = cap.rights();
    let mut vm = Rights::NONE;
    if rights.contains(Rights::READ) && cap_rights.contains(Rights::READ) { vm = vm | Rights::READ; }
    if rights.contains(Rights::WRITE) && cap_rights.contains(Rights::WRITE) { vm = vm | Rights::WRITE; }
    let mut perms = crate::arch::map::USER;
    if vm.contains(Rights::READ) { perms |= crate::arch::map::READ; }
    if vm.contains(Rights::WRITE) { perms |= crate::arch::map::WRITE; }
    let exec_never = {
        #[cfg(target_arch = "x86_64")]
        { false }
        #[cfg(not(target_arch = "x86_64"))]
        { (attr & crate::abi::vm_attr::EXECUTE_NEVER) != 0 }
    };
    if vm.contains(Rights::READ) && !exec_never { perms |= crate::arch::map::EXEC; }
    let root = object::vspace_root(vs_id).ok_or(crate::abi::SE_INVALID_CAPABILITY)?;
    // The first page's leaf table must exist; consecutive pages share it
    // unless the range crosses a 2 MiB boundary, in which case each boundary
    // is checked below.
    if let Some(bits) = crate::arch::missing_leaf_bits(root, vaddr, frame_sz) {
        error::set_failed_lookup(false, error::LookupFault::missing_capability(bits));
        return Err(crate::abi::SE_FAILED_LOOKUP);
    }
    // Validate all pages first (no partial mapping on error).
    let mut va = vaddr;
    while va < end {
        if let Some(bits) = crate::arch::missing_leaf_bits(root, va, frame_sz) {
            error::set_failed_lookup(false, error::LookupFault::missing_capability(bits));
            return Err(crate::abi::SE_FAILED_LOOKUP);
        }
        if crate::arch::probe_mapped_size(root, va) != 0 {
            // Overwrite is only legal for the same size (seL4 Page_Map overwrite
            // semantics); the batch path requires empty leaves so a failure
            // mid-batch cannot leave a half-old state.
            error::set_invalid_argument(0);
            return Err(crate::abi::SE_INVALID_ARGUMENT);
        }
        va += frame_sz;
    }
    let mut i = 0u64;
    let mut va = vaddr;
    while i < count {
        let phys = frame_id + i * frame_sz;
        if !crate::arch::map_page_existing(root, va, phys, perms) {
            // Roll back pages already installed in this batch.
            let mut j = 0u64;
            while j < i {
                let _ = crate::arch::unmap_va(root, vaddr + j * frame_sz);
                j += 1;
            }
            crate::error::set_type(crate::abi::SE_ALIGNMENT_ERROR);
            return Err(crate::abi::SE_ALIGNMENT_ERROR);
        }
        i += 1;
        va += frame_sz;
    }
    object::note_vspace_mutation(root);
    let vs_asid = object::vspace_get_asid(vs_id).unwrap_or(0);
    let mut nc = cap.set_mapped(true, crate::cap::MAP_VSPACE, vs_asid, vaddr);
    nc = nc; // first frame cap records the base VA
    slot.set(tid, nc);
    let _ = va;
    sched::task_mut(tid).state = sched::ST_RUNNABLE;
    crate::syscall::complete_invocation_success(tid, is_call);
    Ok(())
}

fn unmap_range(
    a: &crate::syscall::Args,
    cap: Cap,
    slot: cspace::SlotRef,
    length: u64,
    is_call: bool,
    frame_id: u64,
) -> Result<(), u64> {
    let tid = a.tid;
    if length < 1 {
        return Err(crate::abi::SE_TRUNCATED_MESSAGE);
    }
    let count = crate::syscall::get_arg(tid, 0);
    if count == 0 || count > MAX_PAGES {
        error::set_range_error(0, MAX_PAGES);
        return Err(crate::abi::SE_RANGE_ERROR);
    }
    let mut cap = cap;
    if cap.mapped() && cap.map_type() == crate::cap::MAP_VSPACE {
        if let Some(root) = object::vspace_root(object::mapped_vs_id(&cap)) {
            let base = cap.mapped_vaddr();
            let mut i = 0u64;
            while i < count {
                let va = base + i * 0x1000;
                let pa = crate::arch::probe_paddr(root, va).map(|p| p & !0xfff);
                if pa == Some(frame_id + i * 0x1000) {
                    let _ = crate::arch::unmap_va(root, va);
                }
                i += 1;
            }
            object::note_vspace_mutation(root);
        }
        cap = cap.set_mapped(false, crate::cap::MAP_NONE, 0, 0);
        slot.set(tid, cap);
    }
    sched::task_mut(tid).state = sched::ST_RUNNABLE;
    crate::syscall::complete_invocation_success(tid, is_call);
    Ok(())
}
