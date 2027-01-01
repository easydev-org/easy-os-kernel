//! P1-3: VSpace clone (easyos extension).
//!
//! seL4's fork equivalent copies page tables by mapping every Frame into the
//! child VSpace with `Page_Map` (hundreds of invocations for a process). The
//! extension label `INV_EXT_VSPACECLONE` copies the *present 4 KiB leaf
//! mappings* of a source VSpace into a destination VSpace in one invocation:
//!
//!   * invoked on a VSpace cap (the destination),
//!       MR0 = source VSpace VA base (must be 4 KiB aligned),
//!       MR1 = length in bytes (multiple of 4 KiB, <= MAX_BYTES),
//!       MR2 = destination VA base (same alignment),
//!       extra cap[0] = source VSpace cap.
//!     For each present 4 KiB leaf in [src_va, src_va+len) the destination gets
//!     a leaf at `dst_va + (va - src_va)` with the same physical frame and the
//!     same hardware permission bits. Missing leaves stay missing.
//!     The destination leaf must be absent (an existing leaf is overwritten
//!     with the source's — callers clone into a fresh VSpace).
//!
//! The frame capabilities still belong to the caller: as with seL4
//! `Page_Map`, the kernel does not track frame refcounts; the caller must
//! keep the Frame caps alive (and the frames shared/COW-managed in user
//! space) for as long as the cloned mappings are used. Page tables that do
//! not exist in the destination are NOT allocated (seL4 explicit PageTable
//! model): the caller maps PageTables into the destination first, and a
//! missing destination leaf table yields `FailedLookup` with the missing bits.
//!
//! Label lives in the extension namespace `0xE000_000x`, rejected in
//! `easyos_strict_sel4` builds.

use crate::cap::ObjKind;
use crate::error;
use crate::object;
use crate::sched;

pub const INV_EXT_VSPACECLONE: u32 = 0xE000_0003;
/// Max bytes cloned in one invocation (1 MiB of 4 KiB pages = 256 leaves).
pub const MAX_BYTES: u64 = 1 << 20;

#[inline]
pub fn is_ext_label(label: u32) -> bool { label == INV_EXT_VSPACECLONE }

pub(crate) fn vspace_invoke(
    a: &crate::syscall::Args,
    vs_id: u64,
    length: u64,
    slot: crate::cspace::SlotRef,
) -> Result<(), u64> {
    let tid = a.tid;
    if a.label as u32 != INV_EXT_VSPACECLONE {
        return Err(crate::abi::SE_ILLEGAL_OPERATION);
    }
    let extra = a.extra;
    if length < 3 || extra.n == 0 {
        return Err(crate::abi::SE_TRUNCATED_MESSAGE);
    }
    let src_va = crate::syscall::get_arg(tid, 0);
    let len = crate::syscall::get_arg(tid, 1);
    let dst_va = crate::syscall::get_arg(tid, 2);
    let src_cap = extra.caps[0];
    if len == 0 || len > MAX_BYTES || len & 0xfff != 0 {
        error::set_range_error(1, MAX_BYTES);
        return Err(crate::abi::SE_RANGE_ERROR);
    }
    if src_va & 0xfff != 0 || dst_va & 0xfff != 0 {
        error::set_invalid_argument(0);
        return Err(crate::abi::SE_INVALID_ARGUMENT);
    }
    if src_va.checked_add(len).map_or(true, |e| e > crate::arch::user_top())
        || dst_va.checked_add(len).map_or(true, |e| e > crate::arch::user_top())
    {
        error::set_invalid_argument(0);
        return Err(crate::abi::SE_INVALID_ARGUMENT);
    }
    let src_id = match src_cap.kind() {
        ObjKind::VSpace(id) => id,
        _ => { error::set_invalid_capability(1); return Err(crate::abi::SE_INVALID_CAPABILITY); }
    };
    // seL4 isValidNativeRoot: both VSpace roots must be mapped (have an ASID).
    if !slot.cap(tid).vspace_is_mapped() {
        error::set_invalid_capability(0);
        return Err(crate::abi::SE_INVALID_CAPABILITY);
    }
    if !src_cap.vspace_is_mapped() {
        error::set_invalid_capability(1);
        return Err(crate::abi::SE_INVALID_CAPABILITY);
    }
    let dst_root = object::vspace_root(vs_id).ok_or(crate::abi::SE_INVALID_CAPABILITY)?;
    let src_root = object::vspace_root(src_id).ok_or(crate::abi::SE_INVALID_CAPABILITY)?;
    // Pre-check: every destination leaf within the range must have a page
    // table; a missing table yields FailedLookup (seL4 explicit PageTable
    // model) and nothing is modified.
    let mut off = 0u64;
    while off < len {
        if let Some(bits) = crate::arch::missing_leaf_bits(dst_root, dst_va + off, crate::arch::page_size()) {
            error::set_failed_lookup(false, error::LookupFault::missing_capability(bits));
            return Err(crate::abi::SE_FAILED_LOOKUP);
        }
        off += 0x1000;
    }
    let mut copied = 0u64;
    let mut off = 0u64;
    while off < len {
        let sva = src_va + off;
        let dva = dst_va + off;
        if let Some(pa) = crate::arch::probe_paddr(src_root, sva).map(|p| p & !0xfff) {
            if crate::arch::copy_leaf_entry(dst_root, sva, dva, src_root) {
                copied += 1;
            } else if !crate::arch::map_page_existing(dst_root, dva, pa,
                crate::arch::map::USER | crate::arch::map::READ | crate::arch::map::WRITE)
            {
                crate::error::set_type(crate::abi::SE_ALIGNMENT_ERROR);
                return Err(crate::abi::SE_ALIGNMENT_ERROR);
            }
        }
        off += 0x1000;
    }
    let _ = copied;
    object::note_vspace_mutation(dst_root);
    sched::task_mut(tid).state = sched::ST_RUNNABLE;
    crate::syscall::complete_invocation_success(tid, a.is_call);
    Ok(())
}
