//! riscv64 invocation decoders (seL4 `src/arch/riscv/object/*.c` +
//! `src/arch/riscv/kernel/vspace.c`). Core decoders call these through
//! `crate::arch::`; nothing arch-specific remains in `src/syscall/`.
#![allow(dead_code)]

use crate::abi::*;
use crate::abi::arch_labels::*;
#[allow(unused_imports)]
use crate::cap::{Cap, ObjKind, Rights};
use crate::cspace;
use crate::error;
use crate::object;
use crate::object::{ObjType, init_entry, place_object_entry, VSPACE_ENTRY_OFF};
use crate::sched;
use crate::syscall::*;

pub(crate) const ARCH_NAME: &str = "riscv64";

pub(crate) fn page_map_label() -> u32 { INV_RISCVPAGEMAP }
pub(crate) fn page_unmap_label() -> u32 { INV_RISCVPAGEUNMAP }
pub(crate) fn page_getaddr_label() -> u32 { INV_RISCVPAGEGETADDRESS }

pub(crate) fn is_reserved_irq(irq: u64) -> bool {
    // seL4 riscv: KERNEL_TIMER_IRQ (+ IPIs in SMP builds) are kernel-owned.
    let timer = if cfg!(easyos_up) { 96u64 } else { 98u64 };
    if cfg!(easyos_up) { irq == timer } else { irq == timer || irq == 96 || irq == 97 }
}

pub(crate) fn decode_irq_control_arch(a: &Args, label: u32, length: u64) -> Option<Result<(), u64>> {
    if label != INV_RISCVIRQISSUEIRQHANDLERTRIGGER { return Some(Err(SE_ILLEGAL_OPERATION)); }
    Some((|| {
        let extra = a.extra;
        let tid = a.tid;
        if length < 4 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
        let irq_w = get_arg(tid, 0);
        let trigger = get_arg(tid, 1) != 0;
        let index = get_arg(tid, 2);
        let depth = get_arg(tid, 3);
        // Arch_checkIRQ (riscv qemu-riscv-virt): PLIC_MAX_IRQ = 95, then the
        // kernel-owned interrupts follow: SMP builds add IPI_0=96, IPI_1=97,
        // KERNEL_TIMER_IRQ=98; UP builds have KERNEL_TIMER_IRQ=96.
        let kernel_timer_irq = if cfg!(easyos_up) { 96u64 } else { 98u64 };
        let max_irq = kernel_timer_irq;
        if irq_w == 0 || irq_w > max_irq {
            error::set_range_error(1, max_irq);
            return Err(SE_RANGE_ERROR);
        }
        let irq = irq_w as u8;
        if object::irq_is_reserved(irq)
            || object::irq_is_active(irq)
            || object::notification_for_irq(irq).is_some()
        {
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
    })())
}

pub(crate) fn irq_ack_extra(irq_id: u64) {
    // seL4 riscv PLIC: AckIRQ completes the claimed source.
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

/// seL4 riscv has no VCPU object type.
pub(crate) fn decode_vcpu_invocation(a: &Args, _vcpu_id: u64, _length: u64, _is_call: bool) -> Result<(), u64> {
    let _ = a;
    Err(SE_ILLEGAL_OPERATION)
}

pub(crate) fn decode_tcb_arch_extra(
    _a: &Args, _tcb_id: u64, _label: u32, _extra: sched::CapXfer, _length: u64,
) -> Option<Result<(), u64>> { None }

pub(crate) fn sanitise_arch_info(_tcb_id: u64) -> bool { false }

pub(crate) fn cap_type_arch(kind: &ObjKind, _cap: &Cap) -> Option<u64> {
    Some(match kind {
        ObjKind::PageTable(_) => 3,
        ObjKind::VSpace(_) => 3,
        ObjKind::Vcpu(_) => 0,
        _ => return None,
    })
}

/// riscv root vspace is a page_table_cap; Frame_Map has no arch extras.
pub(crate) fn decode_frame_arch_extra(
    _a: &Args, _cap: Cap, _slot: cspace::SlotRef, _length: u64,
    _frame_id: u64, _frame_sz: u64,
) -> Option<Result<(), u64>> { None }

pub(crate) fn finalise_arch_mapping(_cap: Cap, _kind: &ObjKind) {}

pub(crate) fn asid_pool_accepts_ept(_vcap: &Cap) -> bool { false }

pub(crate) fn decode_vspace_invocation(_a: &Args, _vs_id: u64, _length: u64, _slot: cspace::SlotRef) -> Result<(), u64> {
    Err(SE_ILLEGAL_OPERATION)
}

pub(crate) fn arch_object_size_bits(new_type: u64) -> Option<u32> {
    let b = match new_type {
        OT_RISCV_GIGA_PAGE => HUGE_PAGE_BITS,
        OT_RISCV_4K_PAGE => PAGE_BITS,
        OT_RISCV_MEGA_PAGE => LARGE_PAGE_BITS,
        OT_RISCV_PAGE_TABLE => PAGE_TABLE_BITS,
        _ => return None,
    };
    Some(b)
}

pub(crate) fn is_arch_frame_type(new_type: u64) -> bool {
    matches!(new_type, OT_RISCV_GIGA_PAGE | OT_RISCV_4K_PAGE | OT_RISCV_MEGA_PAGE)
}

pub(crate) fn frame_cap_size_index(new_type: u64) -> u8 {
    if new_type == OT_RISCV_GIGA_PAGE { 2 } else if new_type == OT_RISCV_MEGA_PAGE { 1 } else { 0 }
}

pub(crate) fn retype_arch(new_type: u64, base: u64, user_size: u64) -> Option<(u64, ObjKind)> {
    match new_type {
        OT_RISCV_GIGA_PAGE | OT_RISCV_MEGA_PAGE | OT_RISCV_4K_PAGE => Some((base, ObjKind::Frame(base))),
        OT_RISCV_PAGE_TABLE => {
            if user_size == 0 {
                let _ = crate::arch::riscv64::paging::init_vspace_root(base);
                let mut e = init_entry(ObjType::VSpace, base, 0, true);
                e.frame = base;
                let ep = base + VSPACE_ENTRY_OFF as u64;
                if !place_object_entry(0, e, ep) { return None; }
                return Some((ep, ObjKind::VSpace(ep)));
            }
            Some((base, ObjKind::PageTable(base)))
        }
        _ => None,
    }
}

pub(crate) fn frame_exec_never(attr: u64) -> bool { (attr & vm_attr::EXECUTE_NEVER) != 0 }

/// RISCVPageMap returns DeleteFirst when the VA is already mapped.
pub(crate) fn page_map_replaces_existing() -> bool { false }

/// Non-x86 PageTable caps carry no level (lookupPTSlot decides).
pub(crate) fn pagetable_cap_for_retype(_id: u64, _new_type: u64) -> Option<Cap> { None }

pub(crate) fn asid_control_makepool_label() -> u32 { crate::abi::arch_labels::INV_RISCVASIDCONTROLMAKEPOOL }
pub(crate) fn asid_pool_assign_label() -> u32 { crate::abi::arch_labels::INV_RISCVASIDPOOLASSIGN }


pub(crate) fn pt_map_label() -> u32 { crate::abi::arch_labels::INV_RISCVPAGETABLEMAP }
pub(crate) fn pt_unmap_label() -> u32 { crate::abi::arch_labels::INV_RISCVPAGETABLEUNMAP }

/// seL4 `decodeRISCVPageTableInvocation`: lookupPTSlot decides the level
/// (L1 table in the root or L0 table in an existing L1); no fixed level is
/// carried by the capability.
pub(crate) fn decode_pagetable_arch(
    a: &Args, pt_id: u64, slot: cspace::SlotRef, length: u64, label: u32,
) -> Option<Result<(), u64>> {
    let extra = a.extra;
    let tid = a.tid;
    if label == pt_map_label() || label == pt_unmap_label() {
        if label == pt_map_label() {
            return Some((|| {
                if length < 2 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
                let mut cap = slot.cap(tid);
                if cap.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
                let vaddr = get_arg(tid, 0);
                if vaddr >= crate::arch::user_top() {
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
                let mapped_vaddr = vaddr & !((1u64 << (12 + 9 * (2 - level + 1) as u32)) - 1);
                let vs_asid = object::vspace_get_asid(vs_id).unwrap_or(0);
                cap = cap.set_mapped(true, crate::cap::MAP_VSPACE, vs_asid, mapped_vaddr);
                slot.set(tid, cap);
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

pub(crate) fn decode_frame_unmap_arch(_cap: &Cap, _frame_id: u64) -> bool { false }

pub(crate) fn debug_send_ipi_supported() -> bool { false }
pub(crate) fn set_saved_tls_reg(regs: &mut [u64; crate::arch::TRAP_WORDS], v: u64) { { let i = crate::regs::TLS_BASE as usize; if i < regs.len() { regs[i] = v; } } }
pub(crate) fn is_vm_enter_syscall(sys: i64) -> bool { { let _ = sys; false } }

pub(crate) fn is_vtable_root_cap(vc: &Cap) -> bool {
    vc.cap_type() == crate::cap::captype::PAGE_TABLE && vc.vspace_is_mapped()
}
pub(crate) fn sync_tls_reg(regs: &mut [u64; crate::arch::TRAP_WORDS], v: u64) { let i = crate::regs::TLS_BASE as usize; if i < regs.len() { regs[i] = v; } }
pub(crate) fn vmm_vmread(h: u64, field: u64) -> Option<u64> { let _ = (h, field); None }
pub(crate) fn vmm_vmwrite(h: u64, field: u64, val: u64) -> bool { let _ = (h, field, val); false }
pub(crate) fn iospace_root_live(_root: u64) -> bool { false }
pub(crate) fn set_irq_trigger_arch(irq: u32, trigger: bool) { let _ = crate::arch::riscv64::plic::set_trigger(irq, trigger); }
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
