//! aarch64 invocation decoders (seL4 `src/arch/arm/object/*.c` +
//! `src/arch/arm/64/kernel/vspace.c`). Core decoders call these through
//! `crate::arch::`; nothing arch-specific remains in `src/syscall/`.
#![allow(dead_code)]

use crate::abi::*;
use crate::abi::arch_labels::*;
use crate::cap::{Cap, ObjKind, Rights};
use crate::cspace;
use crate::error;
use crate::object;
use crate::object::{ObjType, init_entry, place_object_entry, VSPACE_ENTRY_OFF};
use crate::regs;
use crate::sched;
use crate::syscall::*;

pub(crate) const ARCH_NAME: &str = "aarch64";

pub(crate) fn page_map_label() -> u32 { INV_ARMPAGEMAP }
pub(crate) fn page_unmap_label() -> u32 { INV_ARMPAGEUNMAP }
pub(crate) fn page_getaddr_label() -> u32 { INV_ARMPAGEGETADDRESS }

pub(crate) fn is_reserved_irq(irq: u64) -> bool {
    // qemu-arm-virt: KERNEL_TIMER_IRQ = 30 (CNTP), VGIC_MAINTENANCE = 25,
    // VTIMER_EVENT = 27 (CNTV), CNTHP = 26, SGI 0..15 (IPIs 0/1 used by SMP).
    matches!(irq, 0 | 1 | 2 | 25 | 26 | 27 | 30) || irq < 16
}

pub(crate) fn decode_irq_control_arch(a: &Args, label: u32, length: u64) -> Option<Result<(), u64>> {
    let extra = a.extra;
    let tid = a.tid;
    match label {
        INV_ARMIRQISSUEIRQHANDLERTRIGGER => Some((|| {
            if length < 4 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let irq_w = get_arg(tid, 0);
            let trigger = get_arg(tid, 1) != 0;
            let index = get_arg(tid, 2);
            let depth = get_arg(tid, 3);
            if irq_w > 159 { error::set_range_error(0, 159); return Err(SE_RANGE_ERROR); }
            let irq = irq_w as u8;
            if irq_w < 32 { return Err(SE_ILLEGAL_OPERATION); }
            if is_reserved_irq(irq_w) { return Err(SE_REVOKE_FIRST); }
            if object::irq_is_active(irq) || object::notification_for_irq(irq).is_some() {
                return Err(SE_REVOKE_FIRST);
            }
            let dest = cspace::lookup_target_slot(tid, extra.caps[0], index, depth)?;
            if !dest.is_empty(tid) { return Err(SE_DELETE_FIRST); }
            let hid = object::create_irq_handler(irq).ok_or(SE_NOT_ENOUGH_MEMORY)?;
            object::set_irq_handler_trigger(hid, trigger);
            let _ = crate::arch::irq_trigger_arch(irq as u64, 0);
            dest.set(tid, Cap::irq_handler_with_obj(irq as u64, hid));
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        })()),
        INV_ARMIRQISSUEIRQHANDLERTRIGGERCORE => Some((|| {
            if length < 4 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let irq_w = get_arg(tid, 0);
            let trigger = get_arg(tid, 1) != 0;
            let index = get_arg(tid, 2);
            let depth = get_arg(tid, 3) & 0xff;
            let target = get_arg(tid, 4);
            if irq_w > 159 { error::set_range_error(0, 159); return Err(SE_RANGE_ERROR); }
            if target >= crate::sched::MAX_CORES as u64 {
                error::set_invalid_argument(0);
                return Err(SE_INVALID_ARGUMENT);
            }
            let irq = irq_w as u8;
            if is_reserved_irq(irq_w) { return Err(SE_REVOKE_FIRST); }
            if object::irq_is_active(irq) || object::notification_for_irq(irq).is_some() {
                return Err(SE_REVOKE_FIRST);
            }
            let dest = cspace::lookup_target_slot(tid, extra.caps[0], index, depth)?;
            if !dest.is_empty(tid) { return Err(SE_DELETE_FIRST); }
            let hid = object::create_irq_handler(irq).ok_or(SE_NOT_ENOUGH_MEMORY)?;
            object::set_irq_handler_trigger(hid, trigger);
            let _ = crate::arch::irq_trigger_core_arch(irq as u64, target as u64);
            dest.set(tid, Cap::irq_handler_with_obj(irq as u64, hid));
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        })()),
        _ => Some(Err(SE_ILLEGAL_OPERATION)),
    }
}

pub(crate) fn irq_ack_extra(irq_id: u64) {
    let irq = object::irq_of_handler(irq_id);
    if irq != 255 { crate::arch::irq_ack_arch(irq as u64); }
}

pub(crate) fn decode_ioport_control_invocation(a: &Args, _length: u64) -> Result<(), u64> {
    let _ = a;
    Err(SE_ILLEGAL_OPERATION)
}

pub(crate) fn decode_ioport_invocation(a: &Args, _io_id: u64, _cap: Cap, _length: u64) -> Result<(), u64> {
    let _ = a;
    Err(SE_ILLEGAL_OPERATION)
}

pub(crate) fn decode_ept_invocation(a: &Args, _cap: Cap, _slot: cspace::SlotRef, _length: u64) -> Result<(), u64> {
    let _ = a;
    Err(SE_ILLEGAL_OPERATION)
}

pub(crate) fn decode_iopagetable_invocation(a: &Args, _io_id: u64, _slot: cspace::SlotRef, _length: u64) -> Result<(), u64> {
    let _ = a;
    Err(SE_ILLEGAL_OPERATION)
}

pub(crate) fn decode_vcpu_invocation(a: &Args, vcpu_id: u64, length: u64, is_call: bool) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    let label = a.label as u32;
    match label {
        INV_ARMVCPUSETTCB => {
            if extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let tcb_id = match extra.caps[0].kind() {
                ObjKind::Tcb(id) => id,
                _ => return Err(SE_ILLEGAL_OPERATION),
            };
            let prev_tcb = object::vcpu_tcb(vcpu_id);
            if prev_tcb != 0 && prev_tcb != tcb_id {
                object::tcb_set_vcpu(prev_tcb, 0);
                let ptid = object::tcb_bound_tid(prev_tcb);
                if ptid != 0 && sched::valid_tid(ptid as usize) {
                    let t = sched::task_mut(ptid as usize);
                    if t.vcpu_obj == vcpu_id { t.vcpu_obj = 0; }
                }
            }
            let prev_vcpu = object::tcb_vcpu(tcb_id).unwrap_or(0);
            if prev_vcpu != 0 && prev_vcpu != vcpu_id {
                let _ = object::vcpu_set_tcb(prev_vcpu, 0);
                let pvtid = object::task_of_vcpu(prev_vcpu);
                if let Some(pt) = pvtid {
                    let t = sched::task_mut(pt);
                    if t.vcpu_obj == prev_vcpu { t.vcpu_obj = 0; }
                }
            }
            let bound = object::tcb_bound_tid(tcb_id);
            if bound != 0 && sched::valid_tid(bound as usize) {
                sched::task_mut(bound as usize).vcpu_obj = vcpu_id;
            }
            object::tcb_set_vcpu(tcb_id, vcpu_id);
            let _ = object::vcpu_set_tcb(vcpu_id, tcb_id);
            let ept_id = object::tcb_vcpu_ept(tcb_id);
            if ept_id != 0 {
                if let (Some(pa), Some(h)) = (object::ept_pml4_pa(ept_id), object::vcpu_handle(vcpu_id)) {
                    let _ = crate::vmm::set_ept_root(h, pa, ept_id);
                }
            }
        }
        INV_ARMVCPUREADREG => {
            if length < 1 { return Err(SE_TRUNCATED_MESSAGE); }
            let field = get_arg(tid, 0);
            if field >= 25 {
                error::set_invalid_argument(1);
                return Err(SE_INVALID_ARGUMENT);
            }
            let val = object::vcpu_read_reg(vcpu_id, field).ok_or(SE_ILLEGAL_OPERATION)?;
            if is_call {
                let t = sched::task_mut(tid);
                regs::set_mr(&mut t.regs, 0, val);
                regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
                regs::set(&mut t.regs, regs::BADGE_REG, 0);
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            return Ok(());
        }
        INV_ARMVCPUWRITEREG => {
            if length < 2 { return Err(SE_TRUNCATED_MESSAGE); }
            let field = get_arg(tid, 0);
            let val = get_arg(tid, 1);
            if field >= 25 {
                error::set_invalid_argument(1);
                return Err(SE_INVALID_ARGUMENT);
            }
            if !object::vcpu_write_reg(vcpu_id, field, val) { return Err(SE_ILLEGAL_OPERATION); }
        }
        INV_ARMVCPUINJECTIRQ => {
            if length < 1 { return Err(SE_TRUNCATED_MESSAGE); }
            let mr0 = get_arg(tid, 0);
            let h = object::vcpu_handle(vcpu_id).ok_or(SE_ILLEGAL_OPERATION)?;
            crate::vmm::inject_irq_mr0(h, mr0)?;
        }
        INV_ARMVCPUACKVPPI => {
            if length < 1 { return Err(SE_TRUNCATED_MESSAGE); }
            let irq = get_arg(tid, 0);
            let h = object::vcpu_handle(vcpu_id).ok_or(SE_ILLEGAL_OPERATION)?;
            crate::vmm::ack_vppi(h, irq)?;
        }
        _ => return Err(SE_ILLEGAL_OPERATION),
    }
    sched::task_mut(tid).state = sched::ST_RUNNABLE;
    complete_invocation_success(tid, is_call);
    Ok(())
}

/// aarch64 only has the easyos stage-2 root extension (no seL4 TCB_SetEPTRoot).
pub(crate) fn decode_tcb_arch_extra(
    a: &Args, tcb_id: u64, label: u32, extra: sched::CapXfer, _length: u64,
) -> Option<Result<(), u64>> {
    if label == INV_TCBSETEPTROOT {
        if !crate::extension::arm_stage2::tcb_set_eptroot_enabled() {
            return Some(Err(SE_ILLEGAL_OPERATION));
        }
        if extra.n == 0 { return Some(Err(SE_TRUNCATED_MESSAGE)); }
        let ecap = extra.caps[0];
        let ept_id = match ecap.kind() {
            ObjKind::EptPml4(id) => id,
            _ => return Some(Err(SE_ILLEGAL_OPERATION)),
        };
        if !ecap.mapped() || object::asid_map_type(ecap.mapped_asid()) != object::ASID_MAP_EPT {
            return Some(Err(SE_ILLEGAL_OPERATION));
        }
        let pa = match object::ept_pml4_pa(ept_id) { Some(v) => v, None => return Some(Err(SE_INVALID_CAPABILITY)) };
        object::tcb_set_vcpu_ept(tcb_id, ept_id);
        if let Some(vc) = object::tcb_vcpu(tcb_id) {
            if let Some(h) = object::vcpu_handle(vc) {
                let _ = crate::vmm::set_ept_root(h, pa, ept_id);
            }
        }
        let tid = a.tid;
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, a.is_call);
        return Some(Ok(()));
    }
    None
}

/// seL4 `Arch_getSanitiseRegisterInfo`: only a VCPU-bound thread may hold EL1
/// SPSR modes.
pub(crate) fn sanitise_arch_info(tcb_id: u64) -> bool { object::tcb_vcpu(tcb_id).is_some() }

pub(crate) fn cap_type_arch(kind: &ObjKind, _cap: &Cap) -> Option<u64> {
    Some(match kind {
        ObjKind::PageTable(_) => 3,
        ObjKind::VSpace(_) => 9,
        ObjKind::Vcpu(_) => 15,
        _ => return None,
    })
}

/// aarch64 extras: stage-2 Frame_Map into an EPT PML4 cap (easyos extension)
/// and the cache-maintenance invocations.
pub(crate) fn decode_frame_arch_extra(
    a: &Args, cap: Cap, slot: cspace::SlotRef, length: u64,
    frame_id: u64, frame_sz: u64,
) -> Option<Result<(), u64>> {
    let extra = a.extra;
    let tid = a.tid;
    let label = a.label as u32;
    if label == page_map_label() && crate::extension::arm_stage2::object_enabled() {
        let vspace_cap = extra.caps[0];
        if let ObjKind::EptPml4(s2_id) = vspace_cap.kind() {
            return Some((|| {
                if !vspace_cap.mapped() || vspace_cap.map_type() != crate::cap::MAP_EPT {
                    error::set_invalid_capability(1);
                    return Err(SE_INVALID_CAPABILITY);
                }
                let vaddr = get_arg(tid, 0);
                let rights = Rights::from_word(get_arg(tid, 1));
                let attr = get_arg(tid, 2);
                let gpa = vaddr;
                let size = frame_sz;
                let phys = crate::arch::va_to_pa(frame_id);
                let mut cur = cap;
                if cur.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
                if gpa & (size - 1) != 0 { return Err(SE_ALIGNMENT_ERROR); }
                let root = object::ept_pml4_pa(s2_id).ok_or(SE_INVALID_CAPABILITY)?;
                let cap_rights = cur.rights();
                let mut perms = 0u64;
                if rights.contains(Rights::WRITE) && cap_rights.contains(Rights::WRITE) { perms |= 2; }
                if rights.contains(Rights::READ) && cap_rights.contains(Rights::READ) { perms |= 1; }
                if !crate::arch::stage2_map_attr(root, gpa, phys, size, perms, attr) {
                    return Err(SE_DELETE_FIRST);
                }
                let s2_asid = vspace_cap.mapped_asid();
                cur = cur.set_mapped(true, crate::cap::MAP_EPT, s2_asid, gpa);
                slot.set(tid, cur);
                sched::task_mut(tid).state = sched::ST_RUNNABLE;
                complete_invocation_success(tid, a.is_call);
                Ok(())
            })());
        }
    }
    if matches!(label, INV_ARMPAGECLEAN_DATA | INV_ARMPAGEINVALIDATE_DATA
        | INV_ARMPAGECLEANINVALIDATE_DATA | INV_ARMPAGEUNIFY_INSTRUCTION) {
        return Some((|| {
            if length < 2 { return Err(SE_TRUNCATED_MESSAGE); }
            let cap = slot.cap(tid);
            if !cap.mapped() || cap.map_type() != crate::cap::MAP_VSPACE {
                return Err(SE_ILLEGAL_OPERATION);
            }
            let root = object::vspace_root(crate::syscall::vspace::mapped_vs_id(cap)).ok_or_else(|| {
                error::set_failed_lookup(false, error::LookupFault::invalid_root());
                SE_FAILED_LOOKUP
            })?;
            let start = get_arg(tid, 0);
            let end = get_arg(tid, 1);
            if end <= start {
                error::set_invalid_argument(1);
                return Err(SE_INVALID_ARGUMENT);
            }
            let page_size = frame_sz;
            if start >= page_size || end > page_size {
                error::set_range_error(0, page_size - 1);
                return Err(SE_RANGE_ERROR);
            }
            let phys = crate::arch::va_to_pa(frame_id);
            let pstart = phys + start;
            let base = cap.mapped_vaddr();
            let _ = arm_cache_flush(label, root, base + start, base + end, pstart);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        })());
    }
    None
}

pub(crate) fn finalise_arch_mapping(cap: Cap, kind: &ObjKind) {
    match kind {
        ObjKind::Frame(_) => {
            if cap.map_type() == crate::cap::MAP_EPT {
                if let Some(root) = object::ept_pml4_pa(object::ept_pml4_by_ref(cap.mapped_asid())) {
                    let _ = crate::arch::stage2_unmap(root, cap.mapped_vaddr());
                }
            }
        }
        _ => {}
    }
}

pub(crate) fn asid_pool_accepts_ept(_vcap: &Cap) -> bool { true }

/// aarch64 `VSpace_CleanInvalidate` (seL4 doFlush): clean/invalidate by PA
/// over the exact range; Unify = clean PoU + invalidate I by VA.
fn arm_cache_flush(label: u32, _root: u64, start: u64, end: u64, pstart: u64) -> bool {
    let pa_start = pstart & !63;
    let pa_end = pstart + (end - start);
    unsafe {
        match label {
            INV_ARMVSPACECLEAN_DATA => {
                let mut p = pa_start;
                while p < pa_end { core::arch::asm!("dc cvau, {}", in(reg) p, options(nostack)); p += 64; }
                core::arch::asm!("dsb sy", options(nostack));
            }
            INV_ARMVSPACEINVALIDATE_DATA => {
                let mut p = pa_start;
                while p < pa_end { core::arch::asm!("dc ivac, {}", in(reg) p, options(nostack)); p += 64; }
                core::arch::asm!("dsb sy", options(nostack));
            }
            INV_ARMVSPACECLEANINVALIDATE_DATA => {
                let mut p = pa_start;
                while p < pa_end { core::arch::asm!("dc civac, {}", in(reg) p, options(nostack)); p += 64; }
                core::arch::asm!("dsb sy", options(nostack));
            }
            INV_ARMVSPACEUNIFY_INSTRUCTION => {
                let mut p = pa_start;
                while p < pa_end { core::arch::asm!("dc cvau, {}", in(reg) p, options(nostack)); p += 64; }
                core::arch::asm!("dsb ish", options(nostack));
                let mut va = start & !63;
                while va < end { core::arch::asm!("ic ivau, {}", in(reg) va, options(nostack)); va += 64; }
                core::arch::asm!("dsb ish", "isb", options(nostack));
            }
            _ => return false,
        }
    }
    true
}

pub(crate) fn decode_vspace_invocation(a: &Args, vs_id: u64, length: u64, slot: cspace::SlotRef) -> Result<(), u64> {
    let tid = a.tid;
    let label = a.label as u32;
    if label == INV_ARMVSPACECLEAN_DATA
        || label == INV_ARMVSPACEINVALIDATE_DATA
        || label == INV_ARMVSPACECLEANINVALIDATE_DATA
        || label == INV_ARMVSPACEUNIFY_INSTRUCTION
    {
        if length < 2 { return Err(SE_TRUNCATED_MESSAGE); }
        let start = get_arg(tid, 0);
        let end = get_arg(tid, 1);
        if end <= start {
            error::set_invalid_argument(1);
            return Err(SE_INVALID_ARGUMENT);
        }
        if end > crate::arch::user_top() { return Err(SE_ILLEGAL_OPERATION); }
        if !slot.cap(tid).vspace_is_mapped() {
            error::set_invalid_capability(0);
            return Err(SE_INVALID_CAPABILITY);
        }
        let root = match object::vspace_root(vs_id) {
            Some(r) => r,
            None => { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
        };
        let asid = match object::vspace_get_asid(vs_id) {
            Some(a) if a != 0 && object::asid_map_type(a) == object::ASID_MAP_VSPACE => a,
            _ => {
                error::set_failed_lookup(false, error::LookupFault::invalid_root());
                return Err(SE_FAILED_LOOKUP);
            }
        };
        let _ = asid;
        let (pa, leaf_size, writable) = match crate::arch::resolve_leaf(root, start) {
            Some(v) => v,
            None => {
                sched::task_mut(tid).state = sched::ST_RUNNABLE;
                complete_invocation_success(tid, a.is_call);
                return Ok(());
            }
        };
        let leaf_base = start & !(leaf_size - 1);
        if leaf_base != ((end - 1) & !(leaf_size - 1)) {
            error::set_range_error(start, leaf_base + leaf_size - 1);
            return Err(SE_RANGE_ERROR);
        }
        if label == INV_ARMVSPACEINVALIDATE_DATA && !writable {
            return Err(SE_ILLEGAL_OPERATION);
        }
        let pstart = (pa & !(leaf_size - 1)) + (start & (leaf_size - 1));
        let _ = arm_cache_flush(label, root, start, end, pstart);
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, a.is_call);
        return Ok(());
    }
    let _ = (vs_id, length, slot);
    Err(SE_ILLEGAL_OPERATION)
}

pub(crate) fn arch_object_size_bits(new_type: u64) -> Option<u32> {
    let b = match new_type {
        OT_ARM_HUGE_PAGE => HUGE_PAGE_BITS,
        OT_ARM_VSPACE => VSPACE_BITS,
        OT_ARM_SMALL_PAGE => PAGE_BITS,
        OT_ARM_LARGE_PAGE => LARGE_PAGE_BITS,
        OT_ARM_PAGE_TABLE => PAGE_TABLE_BITS,
        OT_ARM_VCPU => 12,
        OT_ARM_STAGE2 => VSPACE_BITS,
        _ => return None,
    };
    Some(b)
}

pub(crate) fn is_arch_frame_type(new_type: u64) -> bool {
    matches!(new_type, OT_ARM_HUGE_PAGE | OT_ARM_SMALL_PAGE | OT_ARM_LARGE_PAGE)
}

pub(crate) fn frame_cap_size_index(new_type: u64) -> u8 {
    if new_type == OT_ARM_HUGE_PAGE { 2 } else if new_type == OT_ARM_LARGE_PAGE { 1 } else { 0 }
}

pub(crate) fn retype_arch(new_type: u64, base: u64, _user_size: u64) -> Option<(u64, ObjKind)> {
    match new_type {
        OT_ARM_VSPACE => {
            let _ = crate::arch::aarch64::paging::init_vspace_root(base);
            let e = init_entry(ObjType::VSpace, base, 0, true);
            let ep = base + VSPACE_ENTRY_OFF as u64;
            if !place_object_entry(0, e, ep) { return None; }
            Some((ep, ObjKind::VSpace(ep)))
        }
        OT_ARM_PAGE_TABLE => Some((base, ObjKind::PageTable(base))),
        OT_ARM_HUGE_PAGE | OT_ARM_LARGE_PAGE | OT_ARM_SMALL_PAGE => Some((base, ObjKind::Frame(base))),
        OT_ARM_STAGE2 => {
            if !crate::extension::arm_stage2::object_enabled() { return None; }
            Some((base, ObjKind::EptPml4(base)))
        }
        OT_ARM_VCPU => {
            let _ = crate::vmm::create(base);
            let mut e = init_entry(ObjType::Vcpu, base, 0, true);
            e.frame = base;
            e.mmio_len = 4096;
            let ep = base + crate::arch::aarch64::vmm::VCPU_ENTRY_OFF;
            if !place_object_entry(0, e, ep) { return None; }
            Some((ep, ObjKind::Vcpu(ep)))
        }
        _ => None,
    }
}

pub(crate) fn frame_exec_never(attr: u64) -> bool { (attr & vm_attr::EXECUTE_NEVER) != 0 }

pub(crate) fn page_map_replaces_existing() -> bool { true }

/// Non-x86 PageTable caps carry no level (lookupPTSlot decides).
pub(crate) fn pagetable_cap_for_retype(_id: u64, _new_type: u64) -> Option<Cap> { None }

pub(crate) fn asid_control_makepool_label() -> u32 { crate::abi::arch_labels::INV_ARMASIDCONTROLMAKEPOOL }
pub(crate) fn asid_pool_assign_label() -> u32 { crate::abi::arch_labels::INV_ARMASIDPOOLASSIGN }


pub(crate) fn pt_map_label() -> u32 { crate::abi::arch_labels::INV_ARMPAGETABLEMAP }
pub(crate) fn pt_unmap_label() -> u32 { crate::abi::arch_labels::INV_ARMPAGETABLEUNMAP }

/// seL4 `decodeARMPageTableInvocation`: lookupPTSlot auto-level — the table is
/// installed at the first free level along the walk (L1 in the root, L2 in an
/// L1, L3 in an L2); no intermediate allocation.
pub(crate) fn decode_pagetable_arch(
    a: &Args, pt_id: u64, slot: cspace::SlotRef, length: u64, label: u32,
) -> Option<Result<(), u64>> {
    let extra = a.extra;
    let tid = a.tid;
    if label == pt_map_label() || label == pt_unmap_label() {
        if label == pt_map_label() {
            return Some((|| {
                if length < 2 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
                let cap = slot.cap(tid);
                if cap.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
                let vaddr = get_arg(tid, 0);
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
                let level = match crate::arch::attach_table_auto(root, vaddr, table_pa) {
                    Some(l) => l,
                    None => return Err(SE_DELETE_FIRST),
                };
                let bits = match level { 1 => 39u32, 2 => 30, _ => 21 };
                let mapped_vaddr = vaddr & !((1u64 << bits) - 1);
                let mut nc = cap;
                let vs_asid = object::vspace_get_asid(vs_id).unwrap_or(0);
                nc = nc.set_mapped(true, crate::cap::MAP_VSPACE, vs_asid, mapped_vaddr);
                slot.set(tid, nc);
                object::note_vspace_mutation(root);
                sched::task_mut(tid).state = sched::ST_RUNNABLE;
                complete_invocation_success(tid, a.is_call);
                Ok(())
            })());
        } else {
            return Some((|| {
                let cap = slot.cap(tid);
                if crate::syscall::vspace::cap_has_children(tid, slot) {
                    error::set_revoke_first(0);
                    return Err(SE_REVOKE_FIRST);
                }
                let mut cap = cap;
                if cap.mapped() && cap.map_type() == crate::cap::MAP_VSPACE {
                    if let Some(table_pa) = object::pagetable_pa(pt_id) {
                        let vaddr = cap.mapped_vaddr();
                        if let Some(root) = object::vspace_root(crate::syscall::vspace::mapped_vs_id(cap)) {
                            let _ = crate::arch::detach_table_auto(root, vaddr, table_pa);
                            unsafe { core::ptr::write_bytes(crate::arch::pa_to_va(table_pa) as *mut u8, 0, crate::arch::page_size() as usize) };
                            object::note_vspace_mutation(root);
                        }
                    }
                    cap = cap.set_mapped(false, crate::cap::MAP_NONE, 0, 0);
                    slot.set(tid, cap);
                }
                sched::task_mut(tid).state = sched::ST_RUNNABLE;
                complete_invocation_success(tid, a.is_call);
                Ok(())
            })());
        }
    }
    None
}

pub(crate) fn decode_frame_unmap_arch(cap: &Cap, _frame_id: u64) -> bool {
    if cap.map_type() == crate::cap::MAP_EPT {
        if let Some(root) = object::ept_pml4_pa(object::ept_pml4_by_ref(cap.mapped_asid())) {
            return crate::arch::stage2_unmap(root, cap.mapped_vaddr());
        }
    }
    false
}

pub(crate) fn debug_send_ipi_supported() -> bool { true }
pub(crate) fn set_saved_tls_reg(regs: &mut [u64; crate::arch::TRAP_WORDS], v: u64) { { let _ = (regs, v); } }
pub(crate) fn is_vm_enter_syscall(sys: i64) -> bool { { let _ = sys; false } }

pub(crate) fn is_vtable_root_cap(vc: &Cap) -> bool {
    vc.cap_type() == crate::cap::captype::VSPACE && vc.vspace_is_mapped()
}
pub(crate) fn iospace_root_live(root: u64) -> bool { root != 0 && root == crate::extension::aarch64::iommu::boot_root() }
pub(crate) fn set_irq_trigger_arch(irq: u32, trigger: bool) { let _ = crate::arch::aarch64::timer::gic_set_trigger(irq, trigger); }
pub(crate) fn sync_tls_reg(regs: &mut [u64; crate::arch::TRAP_WORDS], v: u64) { let _ = (regs, v); }
pub(crate) fn vmm_vmread(h: u64, field: u64) -> Option<u64> { crate::vmm::vcpu_read_reg(h, field as u32) }
pub(crate) fn vmm_vmwrite(h: u64, field: u64, val: u64) -> bool { crate::vmm::vcpu_write_reg(h, field as u32, val) }
pub(crate) fn clear_ept_vcpu_hw(_id: u64) {}
pub(crate) fn root_meta_in_entries() -> bool { false }
pub(crate) fn pagetable_level_from_cap(_cap: &Cap) -> Option<u64> { None }
pub(crate) fn fast_zero(s: u64, n: usize) {
    if n == 0 { return; }
    unsafe {
        let p = s as *mut u64;
        let words = n / 8;
        for i in 0..words { core::ptr::write_volatile(p.add(i), 0); }
        let rem = n % 8;
        let tail = (s + (n - rem) as u64) as *mut u8;
        for i in 0..rem { core::ptr::write_volatile(tail.add(i), 0); }
    }
}
