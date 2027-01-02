//! seL4 invocation decoder (split from syscall.rs; mirrors src/object/*.c).
#![allow(dead_code)]

use super::*;


// ---------------------------------------------------------------------------
// Frame / PageTable / VSpace
// ---------------------------------------------------------------------------
// The per-architecture invocation labels, frame extras (EPT/stage-2/cache
// maintenance) and PageTable/VSpace decoders live in `crate::arch` (seL4
// `src/arch/*/object/*.c` + `src/arch/*/kernel/vspace.c`).

pub(super) fn page_map_label() -> u32 { crate::arch::arch_syscall::page_map_label() }
pub(super) fn page_unmap_label() -> u32 { crate::arch::arch_syscall::page_unmap_label() }
pub(super) fn page_getaddr_label() -> u32 { crate::arch::arch_syscall::page_getaddr_label() }

/// seL4 `ensureNoChildren(slot)` / RevokeFirst check on the invoking slot.
pub(crate) fn cap_has_children(tid: usize, slot: cspace::SlotRef) -> bool {
    cspace::cte_has_children(tid, slot)
}

pub(crate) fn mapped_vs_id(cap: Cap) -> u64 { object::mapped_vs_id(&cap) }

pub(super) fn decode_frame_invocation(
    a: &Args, cap: Cap, slot: cspace::SlotRef, length: u64, is_call: bool,
) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    let label = a.label as u32;
    // seL4: a Frame capability carries its base pointer, size and device flag
    // (capFBasePtr / capFSize / capFIsDevice); every frame invocation reads
    // them from the cap — there is no kernel-global frame registry.
    let frame_id = cap.frame_base();
    let frame_sz = 1u64 << crate::cap::frame_size_bits(cap.frame_size() as u8);
    let frame_dev = cap.frame_is_device();
    // Arch-specific Frame invocations (x86 X86PageMapIO / X86PageMapEPT;
    // aarch64 stage-2 guest mapping and cache maintenance ops):
    if let Some(r) = crate::arch::arch_syscall::decode_frame_arch_extra(
        a, cap, slot, length, frame_id, frame_sz) {
        return r;
    }
    if label == page_map_label() {
        if length < 3 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
        let vaddr = get_arg(tid, 0);
        let rights = Rights::from_word(get_arg(tid, 1));
        let attr = get_arg(tid, 2);
        let vspace_cap = extra.caps[0];
        // seL4 decodeX86FrameInvocation / decodeARMFrameInvocation:
        // isValidNativeRoot(vspaceCap) — the VSpace root must have an ASID
        // (mapped) before a frame can be mapped into it.
        if !cspace::is_valid_vspace(&vspace_cap) {
            error::set_invalid_capability(1);
            return Err(SE_INVALID_CAPABILITY);
        }
        let vs_id = match vspace_cap.kind() { ObjKind::VSpace(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
        let size = frame_sz;
        let phys = crate::arch::va_to_pa(frame_id);
        let cap_rights = cap.rights();
        let cur = cap;
        // seL4 X86Frame/X86Page_Map: a mapped frame cap can only be remapped
        // into the same VSpace (else InvalidCapability(1)) at the same VA
        // (else InvalidArgument(0)).
        if cur.mapped() {
            let vs_asid = object::vspace_get_asid(vs_id).unwrap_or(0);
            if cur.map_type() != crate::cap::MAP_VSPACE || cur.mapped_asid() != vs_asid {
                error::set_invalid_capability(1);
                return Err(SE_INVALID_CAPABILITY);
            }
            if cur.mapped_vaddr() != vaddr {
                error::set_invalid_argument(0);
                return Err(SE_INVALID_ARGUMENT);
            }
        }
        // seL4 `vaddr > USER_TOP || vtop > USER_TOP`.
        let top = vaddr.checked_add(size);
        if vaddr > crate::arch::user_top() || top.is_none() || top.unwrap() > crate::arch::user_top() {
            error::set_invalid_argument(0);
            return Err(SE_INVALID_ARGUMENT);
        }
        // Restrict mapping rights by both the frame cap rights and the request.
        let mut vm = Rights::NONE;
        if rights.contains(Rights::READ) && cap_rights.contains(Rights::READ) { vm = vm | Rights::READ; }
        if rights.contains(Rights::WRITE) && cap_rights.contains(Rights::WRITE) { vm = vm | Rights::WRITE; }
        let mut perms = crate::arch::map::USER;
        if vm.contains(Rights::READ) { perms |= crate::arch::map::READ; }
        if vm.contains(Rights::WRITE) { perms |= crate::arch::map::WRITE; }
        // seL4 makeUserPTE: nonexecutable = ExecuteNever attr || !cap_read.
        let exec_never = crate::arch::arch_syscall::frame_exec_never(attr);
        if vm.contains(Rights::READ) && !exec_never { perms |= crate::arch::map::EXEC; }
        if vaddr & (size - 1) != 0 { return Err(SE_ALIGNMENT_ERROR); }
        let root = object::vspace_root(vs_id).ok_or(SE_INVALID_CAPABILITY)?;
        // seL4 decodeX86FrameInvocation / decodeARMFrameInvocation /
        // decodeRISCVFrameInvocation: lookupPTSlot must reach a leaf slot at
        // the frame's own page size. Missing intermediate page tables are a
        // FailedLookup (ring 3 creates PageTable objects and maps them); the
        // kernel never allocates page tables implicitly on Page_Map.
        if let Some(bits) = crate::arch::missing_leaf_bits(root, vaddr, size) {
            error::set_failed_lookup(false, error::LookupFault::missing_capability(bits));
            return Err(SE_FAILED_LOOKUP);
        }
        let device_frame = frame_dev;
        if cur.mapped() {
            // Remap: regenerate the leaf with the new rights/attributes; the
            // existing leaf must have been mapped with the same frame size.
            if crate::arch::probe_mapped_size(root, vaddr) != size {
                error::set_invalid_argument(0);
                return Err(SE_INVALID_ARGUMENT);
            }
            let ok = if device_frame {
                crate::arch::protect_va(root, vaddr, perms, 0)
            } else {
                crate::arch::protect_va(root, vaddr, perms, attr)
            };
            if !ok { return Err(SE_ALIGNMENT_ERROR); }
            object::note_vspace_mutation(root);
            let vs_asid = object::vspace_get_asid(vs_id).unwrap_or(0);
            let nc = cur.set_mapped(true, crate::cap::MAP_VSPACE, vs_asid, vaddr);
            slot.set(tid, nc);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            return Ok(());
        }
        // seL4 Page_Map overwrite semantics: x86/ARM overwrite an existing
        // leaf at the same VA (flush old mapping, then install); riscv returns
        // DeleteFirst when the VA is already mapped (RISCVPageMap).
        let prev_sz = crate::arch::probe_mapped_size(root, vaddr);
        if prev_sz != 0 {
            // riscv Page_Map returns DeleteFirst when the VA is already mapped;
            // x86/ARM overwrite an existing leaf of the same size.
            if !crate::arch::arch_syscall::page_map_replaces_existing() { return Err(SE_DELETE_FIRST); }
            if prev_sz != size { return Err(SE_DELETE_FIRST); }
            if !crate::arch::unmap_va(root, vaddr) { return Err(SE_DELETE_FIRST); }
        }
        // seL4 Page_Map: a Frame retyped from a device untyped is mapped with
        // device memory attributes (uncached, device-ordered) and is never
        // treated as normal RAM.
        if device_frame {
            if size != crate::arch::page_size() { return Err(SE_INVALID_ARGUMENT); }
            if !crate::arch::map_device_page(root, vaddr, phys, perms, attr) { return Err(SE_ALIGNMENT_ERROR); }
        } else if !crate::arch::map_page_size(root, vaddr, phys, perms, attr, size) {
            return Err(SE_ALIGNMENT_ERROR);
        }
        if prev_sz != 0 { object::note_vspace_mutation(root); } else { object::note_vspace_fresh_map(root); }
        // Record mapping on the frame cap.
        let mut nc = cap;
        let vs_asid = object::vspace_get_asid(vs_id).unwrap_or(0);
        nc = nc.set_mapped(true, crate::cap::MAP_VSPACE, vs_asid, vaddr);
        slot.set(tid, nc);
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, is_call);
        Ok(())
    } else if label == page_unmap_label() {
        // seL4 Page_Unmap (performX86FrameInvocationUnmap -> unmapPage): remove
        // only this cap's mapping (mapped VSpace + VA), sized to the frame.
        let mut cap = cap;
        let size = frame_sz;
        let phys = Some(crate::arch::va_to_pa(frame_id));
        if cap.mapped() {
            let done = crate::arch::arch_syscall::decode_frame_unmap_arch(&cap, frame_id);
            if !done && cap.map_type() == crate::cap::MAP_VSPACE {
                if let Some(root) = object::vspace_root(mapped_vs_id(cap)) {
                    let va = cap.mapped_vaddr();
                    // Only clear the leaf when it really maps this frame at the
                    // frame's own size (a huge/small mix must not drop a leaf
                    // belonging to another cap).
                    let leaf_sz = crate::arch::probe_mapped_size(root, va);
                    let pa = crate::arch::probe_paddr(root, va).map(|p| p & !(size - 1));
                    if leaf_sz == size && (phys.is_none() || pa == phys) {
                        let _ = crate::arch::unmap_va(root, va);
                    }
                    object::note_vspace_mutation(root);
                }
            }
            cap = cap.set_mapped(false, crate::cap::MAP_NONE, 0, 0);
            slot.set(tid, cap);
        }
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, is_call);
        Ok(())
    } else if label == page_getaddr_label() {
        let phys = crate::arch::va_to_pa(frame_id);
        if is_call {
            let t = sched::task_mut(tid);
            regs::set_mr(&mut t.regs, 0, phys);
            regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
            regs::set(&mut t.regs, regs::BADGE_REG, 0);
            t.state = sched::ST_RUNNABLE;
        }
        Ok(())
    } else {
        Err(SE_ILLEGAL_OPERATION)
    }
}

pub(super) fn pt_map_label() -> u32 { crate::arch::arch_syscall::pt_map_label() }
pub(super) fn pt_unmap_label() -> u32 { crate::arch::arch_syscall::pt_unmap_label() }

/// seL4 `decode*PageTableInvocation` / `decodeX86MMUInvocation`: the
/// architecture supplies the per-level or auto-level map/unmap behaviour
/// (x86 x86_table_invoke for PDPT/PD/PT; aarch64/riscv lookupPTSlot
/// auto-level map/unmap with the x86-style generic path as the fallback).
pub(super) fn decode_pagetable_invocation(
    a: &Args, pt_id: u64, slot: cspace::SlotRef, length: u64,
) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    let label = a.label as u32;
    if let Some(r) = crate::arch::arch_syscall::decode_pagetable_arch(a, pt_id, slot, length, label) {
        return r;
    }
    if label == pt_map_label() {
        if length < 2 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
        let mut cap = slot.cap(tid);
        if cap.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
        let vaddr = get_arg(tid, 0) & !0xfff;
        if vaddr > crate::arch::user_top() {
            error::set_invalid_argument(0);
            return Err(SE_INVALID_ARGUMENT);
        }
        let vs_cap = extra.caps[0];
        if !cspace::is_valid_vspace(&vs_cap) {
            error::set_invalid_capability(1);
            return Err(SE_INVALID_CAPABILITY);
        }
        let vs_id = match vs_cap.kind() { ObjKind::VSpace(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
        let root = object::vspace_root(vs_id).ok_or(SE_INVALID_CAPABILITY)?;
        let table_pa = object::pagetable_pa(pt_id).ok_or(SE_INVALID_CAPABILITY)?;
        let level = object::pagetable_level_from_cap(&cap).unwrap_or(3);
        if let Some(bits) = crate::arch::table_parent_missing_bits(root, level, vaddr) {
            error::set_failed_lookup(false, error::LookupFault::missing_capability(bits));
            return Err(SE_FAILED_LOOKUP);
        }
        if crate::arch::probe_mapped_size(root, vaddr) != 0 { return Err(SE_DELETE_FIRST); }
        if crate::arch::pt_table_at(root, level, vaddr).is_some() { return Err(SE_DELETE_FIRST); }
        if !crate::arch::attach_table(root, level, vaddr, table_pa) { return Err(SE_DELETE_FIRST); }
        let vs_asid = object::vspace_get_asid(vs_id).unwrap_or(0);
        cap = cap.set_mapped(true, crate::cap::MAP_VSPACE, vs_asid, vaddr);
        slot.set(tid, cap);
        object::note_vspace_mutation(root);
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, a.is_call);
        Ok(())
    } else if label == pt_unmap_label() {
        let cap = slot.cap(tid);
        if cap_has_children(tid, slot) {
            error::set_revoke_first(0);
            return Err(SE_REVOKE_FIRST);
        }
        let mut cap = cap;
        if cap.mapped() && cap.map_type() == crate::cap::MAP_VSPACE {
            if let Some(table_pa) = object::pagetable_pa(pt_id) {
                let vaddr = cap.mapped_vaddr();
                let level = object::pagetable_level_from_cap(&cap).unwrap_or(3);
                let _ = object::vspace_detach_table(mapped_vs_id(cap), level, vaddr, table_pa);
                unsafe { core::ptr::write_bytes(crate::arch::pa_to_va(table_pa) as *mut u8, 0, crate::arch::page_size() as usize) };
                if let Some(root) = object::vspace_root(mapped_vs_id(cap)) { object::note_vspace_mutation(root); }
            }
            cap = cap.set_mapped(false, crate::cap::MAP_NONE, 0, 0);
            slot.set(tid, cap);
        }
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, a.is_call);
        Ok(())
    } else {
        Err(SE_ILLEGAL_OPERATION)
    }
}

pub(super) fn decode_vspace_invocation(a: &Args, vs_id: u64, length: u64, slot: cspace::SlotRef) -> Result<(), u64> {
    crate::arch::arch_syscall::decode_vspace_invocation(a, vs_id, length, slot)
}
