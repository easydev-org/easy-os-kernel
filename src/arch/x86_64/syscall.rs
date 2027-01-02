//! x86_64 invocation decoders (seL4 `src/arch/x86/object/*.c` +
//! `src/arch/x86/kernel/vspace.c`). Core decoders call these through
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

pub(crate) const ARCH_NAME: &str = "x86_64";

pub(crate) fn page_map_label() -> u32 { INV_X86PAGEMAP }
pub(crate) fn page_unmap_label() -> u32 { INV_X86PAGEUNMAP }
pub(crate) fn page_getaddr_label() -> u32 { INV_X86PAGEGETADDRESS }

/// seL4 `arch_decodeIRQControlInvocation` (IOAPIC/MSI; legacy PIC variant is
/// not available in the reference configuration).
pub(crate) fn decode_irq_control_arch(a: &Args, label: u32, length: u64) -> Option<Result<(), u64>> {
    if label == INV_X86IRQISSUEIRQHANDLERIOAPIC || label == INV_X86IRQISSUEIRQHANDLERMSI {
        return Some(decode_x86_irq_control_invocation(a, length, label));
    }
    if label == INV_IRQISSUEIRQHANDLER { return Some(Err(SE_ILLEGAL_OPERATION)); }
    None
}

pub(crate) fn is_reserved_irq(_irq: u64) -> bool { false }

fn decode_x86_irq_control_invocation(a: &Args, length: u64, label: u32) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    const IRQ_INT_OFFSET: u64 = 0x20;
    const IRQ_USER_MIN: u64 = 16;
    const IRQ_USER_MAX: u64 = 123;
    if length < 7 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
    let index = get_arg(tid, 0);
    let depth = get_arg(tid, 1);
    let irq_w = get_arg(tid, 6);
    if irq_w > IRQ_USER_MAX - IRQ_USER_MIN {
        error::set_range_error(0, IRQ_USER_MAX - IRQ_USER_MIN);
        return Err(SE_RANGE_ERROR);
    }
    let irq = (irq_w + IRQ_USER_MIN) as u8;
    if object::irq_is_active(irq) || object::notification_for_irq(irq).is_some() {
        return Err(SE_REVOKE_FIRST);
    }
    let vector = (irq_w + IRQ_USER_MIN + IRQ_INT_OFFSET) as u8;
    let cnode_cap = extra.caps[0];
    let dest = cspace::lookup_target_slot(tid, cnode_cap, index, depth)?;
    if !dest.is_empty(tid) { return Err(SE_DELETE_FIRST); }
    if label == INV_X86IRQISSUEIRQHANDLERIOAPIC {
        let ioapic = get_arg(tid, 2);
        let pin = get_arg(tid, 3);
        let level = get_arg(tid, 4);
        let polarity = get_arg(tid, 5);
        crate::arch::ioapic_decode_map_pin(ioapic, pin, level, polarity)?;
        if !crate::arch::ioapic_map_pin(ioapic as u32, pin as u32, level as u32, polarity as u32, vector) {
            error::set_range_error(0, 1);
            return Err(SE_RANGE_ERROR);
        }
        let hid = object::create_irq_handler(irq).ok_or(SE_NOT_ENOUGH_MEMORY)?;
        object::set_irq_handler_pin(hid, ioapic as u8, pin as u8);
        dest.set(tid, Cap::irq_handler_with_obj(irq as u64, hid));
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, a.is_call);
        return Ok(());
    }
    const PCI_BUS_MAX: u64 = 255;
    const PCI_DEV_MAX: u64 = 31;
    const PCI_FUNC_MAX: u64 = 7;
    let pci_bus = get_arg(tid, 2);
    let pci_dev = get_arg(tid, 3);
    let pci_func = get_arg(tid, 4);
    if pci_bus > PCI_BUS_MAX { error::set_range_error(0, PCI_BUS_MAX); return Err(SE_RANGE_ERROR); }
    if pci_dev > PCI_DEV_MAX { error::set_range_error(0, PCI_DEV_MAX); return Err(SE_RANGE_ERROR); }
    if pci_func > PCI_FUNC_MAX { error::set_range_error(0, PCI_FUNC_MAX); return Err(SE_RANGE_ERROR); }
    let handle = get_arg(tid, 5);
    let hid = object::create_irq_handler(irq).ok_or(SE_NOT_ENOUGH_MEMORY)?;
    object::set_irq_handler_msi(hid, pci_bus as u8, pci_dev as u8, pci_func as u8, handle as u8);
    dest.set(tid, Cap::irq_handler_with_obj(irq as u64, hid));
    sched::task_mut(tid).state = sched::ST_RUNNABLE;
    complete_invocation_success(tid, a.is_call);
    Ok(())
}

/// seL4 X86 AckIRQ: unmask the IOAPIC pin.
pub(crate) fn irq_ack_extra(irq_id: u64) {
    if let Some((io, pin)) = object::irq_handler_pin(irq_id) {
        let _ = crate::arch::ioapic_mask_pin(io as u32, pin as u32, false);
    }
}

pub(crate) fn decode_ioport_control_invocation(a: &Args, length: u64) -> Result<(), u64> {
    let extra = a.extra;
    if a.label as u32 != INV_X86IOPORTCONTROLISSUE { return Err(SE_ILLEGAL_OPERATION); }
    if length < 4 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
    let tid = a.tid;
    let first_port = get_arg(tid, 0) & 0xffff;
    let last_port = get_arg(tid, 1) & 0xffff;
    let index = get_arg(tid, 2);
    let depth = get_arg(tid, 3);
    if last_port < first_port {
        error::set_invalid_argument(1);
        return Err(SE_INVALID_ARGUMENT);
    }
    if !object::ioport_range_free(first_port, last_port) {
        error::set_revoke_first(0);
        return Err(SE_REVOKE_FIRST);
    }
    let root = extra.caps[0];
    let dest = cspace::lookup_target_slot(tid, root, index, depth)?;
    if !dest.is_empty(tid) { return Err(SE_DELETE_FIRST); }
    object::ioport_set_range(first_port, last_port, true);
    dest.set(tid, Cap::io_port(first_port, last_port));
    sched::task_mut(tid).state = sched::ST_RUNNABLE;
    complete_invocation_success(tid, a.is_call);
    Ok(())
}

pub(crate) fn decode_ioport_invocation(a: &Args, _io_id: u64, cap: Cap, length: u64) -> Result<(), u64> {
    let tid = a.tid;
    let label = a.label as u32;
    let (first, last) = (cap.io_port_first(), cap.io_port_last());
    let allowed = |port: u64, size: u64| -> Result<(), u64> {
        if size >= 1 && port >= first && port + size - 1 <= last { Ok(()) } else { Err(SE_ILLEGAL_OPERATION) }
    };
    match label {
        INV_X86IOPORTIN8 | INV_X86IOPORTIN16 | INV_X86IOPORTIN32 => {
            if length < 1 { return Err(SE_TRUNCATED_MESSAGE); }
            let port = (get_arg(tid, 0) & 0xffff) as u16;
            let size = match label { INV_X86IOPORTIN8 => 1u64, INV_X86IOPORTIN16 => 2, _ => 4 };
            allowed(port as u64, size)?;
            let val = unsafe {
                match label {
                    INV_X86IOPORTIN8 => { let v: u8; core::arch::asm!("in al, dx", out("al") v, in("dx") port, options(nomem, nostack)); v as u64 }
                    INV_X86IOPORTIN16 => { let v: u16; core::arch::asm!("in ax, dx", out("ax") v, in("dx") port, options(nomem, nostack)); v as u64 }
                    _ => { let v: u32; core::arch::asm!("in eax, dx", out("eax") v, in("dx") port, options(nomem, nostack)); v as u64 }
                }
            };
            if a.is_call {
                let t = sched::task_mut(tid);
                regs::set_mr(&mut t.regs, 0, val);
                regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
                regs::set(&mut t.regs, regs::BADGE_REG, 0);
                t.state = sched::ST_RESTART;
            }
            Ok(())
        }
        INV_X86IOPORTOUT8 | INV_X86IOPORTOUT16 | INV_X86IOPORTOUT32 => {
            if length < 2 { return Err(SE_TRUNCATED_MESSAGE); }
            let port = (get_arg(tid, 0) & 0xffff) as u16;
            let data = get_arg(tid, 1);
            let size = match label { INV_X86IOPORTOUT8 => 1u64, INV_X86IOPORTOUT16 => 2, _ => 4 };
            allowed(port as u64, size)?;
            unsafe {
                match label {
                    INV_X86IOPORTOUT8 => core::arch::asm!("out dx, al", in("dx") port, in("al") data as u8, options(nomem, nostack)),
                    INV_X86IOPORTOUT16 => core::arch::asm!("out dx, ax", in("dx") port, in("ax") data as u16, options(nomem, nostack)),
                    _ => core::arch::asm!("out dx, eax", in("dx") port, in("eax") data as u32, options(nomem, nostack)),
                }
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        _ => Err(SE_ILLEGAL_OPERATION),
    }
}

pub(crate) fn decode_ept_invocation(a: &Args, cap: Cap, slot: cspace::SlotRef, length: u64) -> Result<(), u64> {
    let tid = a.tid;
    let label = a.label as u32;
    match label {
        INV_X86EPTPDPTMAP | INV_X86EPTPDMAP | INV_X86EPTPTMAP => {
            if length < 2 || a.extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let gpa = get_arg(tid, 0);
            let _attr = get_arg(tid, 1);
            let mut cur = slot.cap(tid);
            if cur.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
            let pml4_id = match a.extra.caps[0].kind() {
                ObjKind::EptPml4(id) => id,
                _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
            };
            if !a.extra.caps[0].mapped() || a.extra.caps[0].map_type() != crate::cap::MAP_EPT {
                error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY);
            }
            let ept_asid = a.extra.caps[0].ept_mapped_asid();
            if ept_asid == 0 || object::ept_pml4_by_asid(ept_asid) != pml4_id {
                error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY);
            }
            let root = pml4_id;
            let (table_id, level) = match (label, cap.kind()) {
                (INV_X86EPTPDPTMAP, ObjKind::EptPdpt(id)) => (id, 1u64),
                (INV_X86EPTPDMAP, ObjKind::EptPd(id)) => (id, 2u64),
                (INV_X86EPTPTMAP, ObjKind::EptPt(id)) => (id, 3u64),
                _ => return Err(SE_ILLEGAL_OPERATION),
            };
            let table_pa = object::ept_table_pa(table_id).ok_or(SE_INVALID_CAPABILITY)?;
            let align = 1u64 << (12 + 9 * (3 - level + 1));
            let gpa = gpa & !(align - 1);
            if crate::arch::ept_table_at(root, level as u32, gpa).is_some() { return Err(SE_DELETE_FIRST); }
            if !crate::arch::ept_attach_table(root, level as u32, gpa, table_pa) { return Err(SE_DELETE_FIRST); }
            cur = cur.set_mapped(true, crate::cap::MAP_EPT, ept_asid, gpa);
            slot.set(tid, cur);
        }
        INV_X86EPTPDPTUNMAP | INV_X86EPTPDUNMAP | INV_X86EPTPTUNMAP => {
            let cur = slot.cap(tid);
            if crate::syscall::vspace::cap_has_children(tid, slot) {
                error::set_revoke_first(0);
                return Err(SE_REVOKE_FIRST);
            }
            let (table_id, level) = match (label, cur.kind()) {
                (INV_X86EPTPDPTUNMAP, ObjKind::EptPdpt(id)) => (id, 1u64),
                (INV_X86EPTPDUNMAP, ObjKind::EptPd(id)) => (id, 2u64),
                (INV_X86EPTPTUNMAP, ObjKind::EptPt(id)) => (id, 3u64),
                _ => return Err(SE_ILLEGAL_OPERATION),
            };
            if !cur.mapped() || cur.map_type() != crate::cap::MAP_EPT { return Err(SE_INVALID_CAPABILITY); }
            let table_pa = object::ept_table_pa(table_id).ok_or(SE_INVALID_CAPABILITY)?;
            let root = object::ept_pml4_by_ref(cur.ept_mapped_asid());
            let _ = crate::arch::ept_detach_table(root, level as u32, cur.ept_mapped_addr(), table_pa);
            unsafe { core::ptr::write_bytes(crate::arch::pa_to_va(table_pa) as *mut u8, 0, 4096) };
            slot.set(tid, cur.clear_ept_mapping());
        }
        _ => return Err(SE_ILLEGAL_OPERATION),
    }
    sched::task_mut(tid).state = sched::ST_RUNNABLE;
    complete_invocation_success(tid, a.is_call);
    Ok(())
}

pub(crate) fn decode_iopagetable_invocation(a: &Args, io_id: u64, slot: cspace::SlotRef, length: u64) -> Result<(), u64> {
    let tid = a.tid;
    let label = a.label as u32;
    let mut cap = slot.cap(tid);
    match label {
        INV_X86IOPAGETABLEMAP => {
            if length < 1 || a.extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let ioaddr = get_arg(tid, 0) & !0x1f_ffff;
            if cap.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
            let io_cap = a.extra.caps[0];
            match io_cap.kind() {
                ObjKind::IOSpace(_) => {}
                _ => { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
            }
            let rid = io_cap.io_space_pci_device() as u16;
            let domain_id = io_cap.io_space_domain_id() as u16;
            if rid == 0 { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
            let table_pa = object::iopt_pa(io_id).ok_or(SE_INVALID_CAPABILITY)?;
            match crate::vmm::iommu_map_iopt(rid, domain_id, ioaddr, table_pa) {
                Ok(level) => {
                    cap = cap.set_mapped(true, crate::cap::MAP_IOSPACE, rid as u64, ioaddr).set_iopt_ios(io_id, level);
                    slot.set(tid, cap);
                }
                Err(e) => {
                    match e {
                        SE_FAILED_LOOKUP => error::set_failed_lookup(false, error::LookupFault::missing_capability(0)),
                        SE_DELETE_FIRST => error::set_revoke_first(0),
                        SE_INVALID_CAPABILITY => error::set_invalid_capability(0),
                        _ => {}
                    }
                    return Err(e);
                }
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        INV_X86IOPAGETABLEUNMAP => {
            if crate::syscall::vspace::cap_has_children(tid, slot) {
                error::set_revoke_first(0);
                return Err(SE_REVOKE_FIRST);
            }
            let table_pa = object::iopt_pa(io_id);
            if cap.mapped() {
                let rid = cap.mapped_asid() as u16;
                let ioaddr = cap.mapped_vaddr();
                let level = cap.io_page_table_level();
                crate::vmm::iommu_delete_iopt(rid, ioaddr, level, table_pa.unwrap_or(0));
                if let Some(pa) = table_pa {
                    unsafe { core::ptr::write_bytes(crate::arch::pa_to_va(pa) as *mut u8, 0, 4096) };
                }
                cap = cap.set_mapped(false, crate::cap::MAP_NONE, 0, 0).set_iopt_ios(0, 0);
                slot.set(tid, cap);
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        _ => Err(SE_ILLEGAL_OPERATION),
    }
}

pub(crate) fn decode_vcpu_invocation(a: &Args, vcpu_id: u64, length: u64, is_call: bool) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    let label = a.label as u32;
    match label {
        INV_X86VCPUSETTCB => {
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
                if let Some(pt) = object::task_of_vcpu(prev_vcpu) {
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
        INV_X86VCPUREADVMCS => {
            if length < 1 { return Err(SE_ILLEGAL_OPERATION); }
            let field = get_arg(tid, 0) as u32;
            let val = object::vcpu_vmread(vcpu_id, field as u64).ok_or(SE_ILLEGAL_OPERATION)?;
            if is_call {
                let t = sched::task_mut(tid);
                regs::set_mr(&mut t.regs, 0, val);
                regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
                regs::set(&mut t.regs, regs::BADGE_REG, 0);
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            return Ok(());
        }
        INV_X86VCPUWRITEVMCS => {
            if length < 2 { return Err(SE_ILLEGAL_OPERATION); }
            let field = get_arg(tid, 0) as u32;
            let val = get_arg(tid, 1);
            if !object::vcpu_vmwrite(vcpu_id, field as u64, val) { return Err(SE_ILLEGAL_OPERATION); }
            if is_call {
                let t = sched::task_mut(tid);
                regs::set_mr(&mut t.regs, 0, val);
                regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
                regs::set(&mut t.regs, regs::BADGE_REG, 0);
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            return Ok(());
        }
        INV_X86VCPUENABLEIOPORT | INV_X86VCPUDISABLEIOPORT => {
            if length < 2 { return Err(SE_TRUNCATED_MESSAGE); }
            if label == INV_X86VCPUENABLEIOPORT && extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let low = get_arg(tid, 0);
            let high = get_arg(tid, 1);
            if high > 0xffff || low > high { return Err(SE_INVALID_ARGUMENT); }
            if label == INV_X86VCPUENABLEIOPORT {
                let (first, last) = match extra.caps[0].kind() {
                    ObjKind::IoPort(_) => (extra.caps[0].io_port_first(), extra.caps[0].io_port_last()),
                    _ => return Err(SE_ILLEGAL_OPERATION),
                };
                if low < first || high > last {
                    error::set_invalid_argument(0);
                    return Err(SE_INVALID_ARGUMENT);
                }
                let mut iocap = extra.caps[0];
                let prev_vcpu = iocap.mapped_asid();
                if prev_vcpu != 0 && prev_vcpu != vcpu_id {
                    if let Some(ph) = object::vcpu_handle(prev_vcpu) {
                        let _ = crate::vmm::set_io_bitmap(ph, first as u16, last as u16, true);
                    }
                }
                iocap = iocap.set_mapped(false, crate::cap::MAP_NONE, vcpu_id, 0);
                if let Some(slot) = extra.slots[0] { slot.set(tid, iocap); }
            }
            let h = object::vcpu_handle(vcpu_id).ok_or(SE_ILLEGAL_OPERATION)?;
            let trap = label == INV_X86VCPUDISABLEIOPORT;
            if !crate::vmm::set_io_bitmap(h, low as u16, high as u16, trap) {
                return Err(SE_ILLEGAL_OPERATION);
            }
        }
        INV_X86VCPUWRITEREGISTERS => {
            if length < 15 { return Err(SE_TRUNCATED_MESSAGE); }
            let mut regs15 = [0u64; 15];
            for i in 0..15 { regs15[i] = get_arg(tid, i); }
            let h = object::vcpu_handle(vcpu_id).ok_or(SE_ILLEGAL_OPERATION)?;
            if !crate::vmm::write_registers(h, &regs15) { return Err(SE_ILLEGAL_OPERATION); }
        }
        INV_X86VCPUWRITEMSRS | INV_X86VCPUREADMSR => {
            if length < 1 { return Err(SE_ILLEGAL_OPERATION); }
            let field = get_arg(tid, 0);
            let is_write = label == INV_X86VCPUWRITEMSRS;
            if is_write && length < 2 { return Err(SE_ILLEGAL_OPERATION); }
            let val = if is_write { get_arg(tid, 1) } else { 0 };
            let which = match field {
                0xc000_0082 => 4u32,
                0xc000_0081 => 3u32,
                0xc000_0083 => 5u32,
                0xc000_0084 => 6u32,
                0x485 if !is_write => {
                    let v = crate::vmm::msr_read(0x485);
                    let t = sched::task_mut(tid);
                    regs::set_mr(&mut t.regs, 0, v);
                    regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
                    regs::set(&mut t.regs, regs::BADGE_REG, 0);
                    t.state = sched::ST_RUNNABLE;
                    return Ok(());
                }
                _ => return Err(SE_ILLEGAL_OPERATION),
            };
            let h = object::vcpu_handle(vcpu_id).ok_or(SE_ILLEGAL_OPERATION)?;
            if !crate::vmm::vcpu_valid(h) { return Err(SE_ILLEGAL_OPERATION); }
            if is_write {
                crate::vmm::set_guest_msr_shadow(h, which, val);
                let t = sched::task_mut(tid);
                regs::set_mr(&mut t.regs, 0, val);
            } else {
                let v = crate::vmm::get_guest_msr_shadow(h, which).unwrap_or(0);
                let t = sched::task_mut(tid);
                regs::set_mr(&mut t.regs, 0, v);
                regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
                regs::set(&mut t.regs, regs::BADGE_REG, 0);
                t.state = sched::ST_RUNNABLE;
                return Ok(());
            }
        }
        _ => return Err(SE_ILLEGAL_OPERATION),
    }
    sched::task_mut(tid).state = sched::ST_RUNNABLE;
    complete_invocation_success(tid, is_call);
    Ok(())
}

pub(crate) fn decode_tcb_arch_extra(
    a: &Args, tcb_id: u64, label: u32, extra: sched::CapXfer, _length: u64,
) -> Option<Result<(), u64>> {
    if label == INV_TCBSETEPTROOT {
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

/// seL4 `Arch_getSanitiseRegisterInfo`: x86 allows no special modes.
pub(crate) fn sanitise_arch_info(_tcb_id: u64) -> bool { false }

pub(crate) fn cap_type_arch(kind: &ObjKind, cap: &Cap) -> Option<u64> {
    Some(match kind {
        ObjKind::PageTable(pt_id) => {
            let _ = pt_id;
            match object::pagetable_level_from_cap(cap) {
                Some(1) => 7,
                Some(2) => 5,
                _ => 3,
            }
        }
        ObjKind::VSpace(_) => 9,
        ObjKind::Vcpu(_) => 21,
        _ => return None,
    })
}

/// seL4 `arch_decodeInvocation` extra frame invocations: X86PageMapIO and
/// X86PageMapEPT (GPA -> EPT).
pub(crate) fn decode_frame_arch_extra(
    a: &Args, cap: Cap, slot: cspace::SlotRef, length: u64,
    frame_id: u64, frame_sz: u64,
) -> Option<Result<(), u64>> {
    let extra = a.extra;
    let tid = a.tid;
    let label = a.label as u32;
    if label == INV_X86PAGEMAPIO {
        return Some((|| {
            if length < 2 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let ioaddr = get_arg(tid, 1);
            let io_cap = extra.caps[0];
            let size = frame_sz;
            if size != crate::arch::page_size() {
                error::set_invalid_capability(0);
                return Err(SE_INVALID_CAPABILITY);
            }
            let mut cur = cap;
            if cur.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
            match io_cap.kind() {
                ObjKind::IOSpace(_) => {
                    if io_cap.io_space_pci_device() == 0 {
                        error::set_invalid_capability(0);
                        return Err(SE_INVALID_CAPABILITY);
                    }
                }
                _ => { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
            }
            let rid = io_cap.io_space_pci_device() as u16;
            let ioaddr = ioaddr & !0xfff;
            let phys = crate::arch::va_to_pa(frame_id);
            let dma_rights = Rights::from_word(get_arg(tid, 0));
            let vm = cur.frame_vm_rights();
            let write = dma_rights.contains(Rights::WRITE) && vm == crate::cap::VM_RIGHTS_RW;
            let read = dma_rights.contains(Rights::READ) && vm != crate::cap::VM_RIGHTS_NONE;
            if !(write || read) {
                error::set_invalid_argument(0);
                return Err(SE_INVALID_ARGUMENT);
            }
            if let Err(e) = crate::vmm::iommu_map_iopage(rid, ioaddr, phys, write, read) {
                if e == SE_FAILED_LOOKUP { error::set_failed_lookup(false, error::LookupFault::missing_capability(0)); }
                return Err(e);
            }
            cur = cur.set_mapped(true, crate::cap::MAP_IOSPACE, rid as u64, ioaddr);
            slot.set(tid, cur);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        })());
    }
    if label == INV_X86PAGEMAPEPT {
        return Some((|| {
            if length < 3 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let gpa = get_arg(tid, 0);
            let rights = Rights::from_word(get_arg(tid, 1));
            let attr = get_arg(tid, 2);
            let ept_id = match extra.caps[0].kind() {
                ObjKind::EptPml4(id) => id,
                _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
            };
            if !extra.caps[0].mapped() || extra.caps[0].map_type() != crate::cap::MAP_EPT {
                error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY);
            }
            let ept_asid = extra.caps[0].ept_mapped_asid();
            if ept_asid == 0 || object::ept_pml4_by_asid(ept_asid) != ept_id {
                error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY);
            }
            let root = ept_id;
            let size = frame_sz;
            let phys = crate::arch::va_to_pa(frame_id);
            let mut cur = cap;
            if cur.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
            let gpa = gpa & !(size - 1);
            let cap_rights = cur.rights();
            let can_read = (rights.contains(Rights::READ) || rights.contains(Rights::WRITE))
                && (cap_rights.contains(Rights::READ) || cap_rights.contains(Rights::WRITE));
            if !can_read { return Err(SE_INVALID_CAPABILITY); }
            let mut perms = 1u64 | 4u64;
            if rights.contains(Rights::WRITE) && cap_rights.contains(Rights::WRITE) { perms |= 2u64; }
            if !crate::arch::ept_map_attr(root, gpa, phys, size, perms, attr) { return Err(SE_DELETE_FIRST); }
            cur = cur.set_mapped(true, crate::cap::MAP_EPT, ept_asid, gpa);
            slot.set(tid, cur);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        })());
    }
    None
}

/// seL4 `Arch_finaliseCap` arch mappings: EPT and IOMMU side.
pub(crate) fn finalise_arch_mapping(cap: Cap, kind: &ObjKind) {
    match kind {
        ObjKind::Frame(_) => match cap.map_type() {
            crate::cap::MAP_EPT => {
                let root = object::ept_pml4_by_ref(cap.mapped_asid());
                if root != 0 {
                    let _ = crate::arch::ept_unmap(root, cap.mapped_vaddr());
                }
            }
            crate::cap::MAP_IOSPACE => {
                crate::vmm::iommu_unmap_iopage(cap.mapped_asid() as u16,
                    cap.mapped_vaddr(), cap.frame_base());
            }
            _ => {}
        },
        ObjKind::EptPdpt(_) | ObjKind::EptPd(_) | ObjKind::EptPt(_) => {
            if cap.ept_is_mapped() {
                let table_pa = match kind { ObjKind::EptPdpt(id) | ObjKind::EptPd(id) | ObjKind::EptPt(id) => object::ept_table_pa(*id).unwrap_or(0), _ => 0 };
                let pml4_id = object::ept_pml4_by_ref(cap.ept_mapped_asid());
                if pml4_id != 0 {
                    let level = match kind {
                        ObjKind::EptPdpt(_) => 1u32,
                        ObjKind::EptPd(_) => 2,
                        _ => 3,
                    };
                    let _ = crate::arch::ept_detach_table(pml4_id, level, cap.ept_mapped_addr(), table_pa);
                }
            }
        }
        ObjKind::IoPageTable(_) => {
            if cap.mapped() {
                let table_pa = match kind { ObjKind::IoPageTable(id) => object::iopt_pa(*id).unwrap_or(0), _ => 0 };
                let rid = cap.mapped_asid() as u16;
                let ioaddr = cap.mapped_vaddr();
                let level = cap.io_page_table_level();
                crate::vmm::iommu_delete_iopt(rid, ioaddr, level, table_pa);
            }
        }
        ObjKind::IOSpace(_) => {
            if cap.io_space_pci_device() != 0 {
                crate::vmm::iommu_unmap_context(cap.io_space_pci_device() as u16);
            }
        }
        ObjKind::IoPort(_) => {
            let first = cap.io_port_first();
            let last = cap.io_port_last();
            for k in object::live_entry_addrs() {
                if (*object::objs())[k].live && (*object::objs())[k].ty == object::ObjType::Vcpu {
                    let h = (*object::objs())[k].frame;
                    if h != 0 { let _ = crate::vmm::set_io_bitmap(h, first as u16, last as u16, true); }
                }
            }
        }
        _ => {}
    }
}

pub(crate) fn asid_pool_accepts_ept(_vcap: &Cap) -> bool { true }

pub(crate) fn arch_object_size_bits(new_type: u64) -> Option<u32> {
    let b = match new_type {
        OT_X86_PDPT => PAGE_TABLE_BITS,
        OT_X64_PML4 => PAGE_TABLE_BITS,
        OT_X64_HUGE_PAGE => HUGE_PAGE_BITS,
        OT_X86_4K => PAGE_BITS,
        OT_X86_LARGE_PAGE => LARGE_PAGE_BITS,
        OT_X86_PAGE_TABLE => PAGE_TABLE_BITS,
        OT_X86_PAGE_DIRECTORY => PAGE_TABLE_BITS,
        OT_X86_IO_PAGE_TABLE => PAGE_TABLE_BITS,
        OT_X86_VCPU => 14,
        OT_X86_EPT_PML4 | OT_X86_EPT_PDPT | OT_X86_EPT_PD | OT_X86_EPT_PT => PAGE_TABLE_BITS,
        _ => return None,
    };
    Some(b)
}

pub(crate) fn is_arch_frame_type(new_type: u64) -> bool {
    matches!(new_type, OT_X64_HUGE_PAGE | OT_X86_4K | OT_X86_LARGE_PAGE)
}

pub(crate) fn frame_cap_size_index(new_type: u64) -> u8 {
    if new_type == OT_X64_HUGE_PAGE { 2 } else if new_type == OT_X86_LARGE_PAGE { 1 } else { 0 }
}

/// seL4 `Arch_createObject` for the arch object types (x86_64).
pub(crate) fn retype_arch(new_type: u64, base: u64, user_size: u64) -> Option<(u64, ObjKind)> {
    let _ = user_size;
    match new_type {
        OT_X64_PML4 => {
            let _ = crate::arch::x86_64::paging::init_vspace_root(base);
            let e = init_entry(ObjType::VSpace, base, 0, true);
            let ep = base + VSPACE_ENTRY_OFF as u64;
            if !place_object_entry(0, e, ep) { return None; }
            Some((ep, ObjKind::VSpace(ep)))
        }
        OT_X86_PAGE_TABLE | OT_X86_PAGE_DIRECTORY | OT_X86_PDPT => Some((base, ObjKind::PageTable(base))),
        OT_X64_HUGE_PAGE | OT_X86_LARGE_PAGE | OT_X86_4K => Some((base, ObjKind::Frame(base))),
        OT_X86_VCPU => {
            let _ = crate::vmm::create(base);
            let mut e = init_entry(ObjType::Vcpu, base, 0, true);
            e.frame = base;
            e.mmio_len = 1 << 14;
            let ep = base + crate::arch::x86_64::vmm::VCPU_ENTRY_OFF;
            if !place_object_entry(0, e, ep) { return None; }
            Some((ep, ObjKind::Vcpu(ep)))
        }
        OT_X86_EPT_PML4 => Some((base, ObjKind::EptPml4(base))),
        OT_X86_EPT_PDPT => Some((base, ObjKind::EptPdpt(base))),
        OT_X86_EPT_PD => Some((base, ObjKind::EptPd(base))),
        OT_X86_EPT_PT => Some((base, ObjKind::EptPt(base))),
        OT_X86_IO_PAGE_TABLE => Some((base, ObjKind::IoPageTable(base))),
        _ => None,
    }
}

/// x86 frame mapping: nonexecutable attribute does not exist on x86 user PTEs.
pub(crate) fn frame_exec_never(_attr: u64) -> bool { false }

pub(crate) fn page_map_replaces_existing() -> bool { true }

/// seL4 `Arch_createObject` PageTable cap: x86 encodes the level in the cap type.
pub(crate) fn pagetable_cap_for_retype(id: u64, new_type: u64) -> Option<Cap> {
    match new_type {
        OT_X86_PAGE_TABLE => Some(Cap::page_table(id, 3, false, 0, 0)),
        OT_X86_PAGE_DIRECTORY => Some(Cap::page_table(id, 2, false, 0, 0)),
        OT_X86_PDPT => Some(Cap::page_table(id, 1, false, 0, 0)),
        _ => None,
    }
}

/// x86_64 `VMM/EMT` arch extra TCB invocations: none besides SetEPTRoot.
pub(crate) fn page_cache_op_arch(_a: &Args, _slot: cspace::SlotRef, _frame_id: u64, _frame_sz: u64, _length: u64) -> Option<Result<(), u64>> { None }

pub(crate) fn asid_control_makepool_label() -> u32 { crate::abi::arch_labels::INV_X86ASIDCONTROLMAKEPOOL }
pub(crate) fn asid_pool_assign_label() -> u32 { crate::abi::arch_labels::INV_X86ASIDPOOLASSIGN }

fn x86_table_invoke(
    a: &Args, pt_id: u64, slot: cspace::SlotRef, length: u64, level: u64, map: bool,
) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    if map {
        if length < 2 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
        let cap = slot.cap(tid);
        if cap.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
        // seL4 decodeX86PageDirectoryInvocation / decodeX64PDPTInvocation:
        // vaddr is masked down to the table's own span (no AlignmentError).
        let align = 1u64 << (12 + 9 * (4 - level));
        let vaddr = get_arg(tid, 0) & !(align - 1);
        let vs_cap = extra.caps[0];
        if !cspace::is_valid_vspace(&vs_cap) {
            error::set_invalid_capability(1);
            return Err(SE_INVALID_CAPABILITY);
        }
        let vs_id = match vs_cap.kind() { ObjKind::VSpace(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
        if vaddr > crate::arch::user_top() {
            error::set_invalid_argument(0);
            return Err(SE_INVALID_ARGUMENT);
        }
        let root = object::vspace_root(vs_id).ok_or(SE_INVALID_CAPABILITY)?;
        let table_pa = object::pagetable_pa(pt_id).ok_or(SE_INVALID_CAPABILITY)?;
        if let Some(bits) = crate::arch::table_parent_missing_bits(root, level, vaddr) {
            error::set_failed_lookup(false, error::LookupFault::missing_capability(bits));
            return Err(SE_FAILED_LOOKUP);
        }
        // seL4 lookupPDPTSlot/lookupPDSlot: only the parent slot at this
        // level must be free; a leaf mapping at a different lower index does
        // not conflict.
        if crate::arch::slot_present_at(root, level, vaddr) { return Err(SE_DELETE_FIRST); }
        if !crate::arch::attach_table(root, level, vaddr, table_pa) { return Err(SE_DELETE_FIRST); }
        let mut nc = cap;
        let vs_asid = object::vspace_get_asid(vs_id).unwrap_or(0);
        nc = nc.set_mapped(true, crate::cap::MAP_VSPACE, vs_asid, vaddr);
        slot.set(tid, nc);
        object::note_vspace_mutation(root);
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, a.is_call);
        Ok(())
    } else {
        let cap = slot.cap(tid);
        if crate::syscall::vspace::cap_has_children(tid, slot) {
            error::set_revoke_first(0);
            return Err(SE_REVOKE_FIRST);
        }
        if cap.mapped() && cap.map_type() == crate::cap::MAP_VSPACE {
            if let Some(table_pa) = object::pagetable_pa(pt_id) {
                let vaddr = cap.mapped_vaddr();
                let _ = object::vspace_detach_table(crate::syscall::vspace::mapped_vs_id(cap), level, vaddr, table_pa);
                // seL4 clearMemory: zero the detached table page.
                unsafe { core::ptr::write_bytes(crate::arch::pa_to_va(table_pa) as *mut u8, 0, crate::arch::page_size() as usize) };
                if let Some(root) = object::vspace_root(crate::syscall::vspace::mapped_vs_id(cap)) { object::note_vspace_mutation(root); }
            }
            let mut nc = cap;
            nc = nc.set_mapped(false, crate::cap::MAP_NONE, 0, 0);
            slot.set(tid, nc);
        }
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, a.is_call);
        Ok(())
    }
}


pub(crate) fn pt_map_label() -> u32 { crate::abi::arch_labels::INV_X86PAGETABLEMAP }
pub(crate) fn pt_unmap_label() -> u32 { crate::abi::arch_labels::INV_X86PAGETABLEUNMAP }

/// x86_64 `decodeX86MMUInvocation`: PDPT (level 1), PageDirectory (level 2)
/// and PageTable (level 3) each have their own Map/Unmap labels; a cap of the
/// wrong level rejects the invocation as IllegalOperation.
pub(crate) fn decode_pagetable_arch(
    a: &Args, pt_id: u64, slot: cspace::SlotRef, length: u64, label: u32,
) -> Option<Result<(), u64>> {
    use crate::abi::arch_labels::*;
    let tid = a.tid;
    let cap = slot.cap(tid);
    let cap_level = object::pagetable_level_from_cap(&cap);
    if label == INV_X86PDPTMAP || label == INV_X86PDPTUNMAP {
        if cap_level != Some(1) { return Some(Err(SE_ILLEGAL_OPERATION)); }
        return Some(x86_table_invoke(a, pt_id, slot, length, 1, label == INV_X86PDPTMAP));
    }
    if label == INV_X86PAGEDIRECTORYMAP || label == INV_X86PAGEDIRECTORYUNMAP {
        if cap_level != Some(2) { return Some(Err(SE_ILLEGAL_OPERATION)); }
        return Some(x86_table_invoke(a, pt_id, slot, length, 2, label == INV_X86PAGEDIRECTORYMAP));
    }
    if label == INV_X86PAGETABLEMAP || label == INV_X86PAGETABLEUNMAP {
        if cap_level != Some(3) { return Some(Err(SE_ILLEGAL_OPERATION)); }
        // falls through to the common level-3 PageTable path in vspace.rs
        return None;
    }
    None
}

/// seL4 unmapIOPage / unmapEPT for a Frame capability.
pub(crate) fn decode_frame_unmap_arch(cap: &Cap, frame_id: u64) -> bool {
    match cap.map_type() {
        crate::cap::MAP_IOSPACE => {
            crate::vmm::iommu_unmap_iopage(cap.mapped_asid() as u16, cap.mapped_vaddr(), frame_id);
            true
        }
        crate::cap::MAP_EPT => {
            let root = object::ept_pml4_by_ref(cap.mapped_asid());
            root != 0 && crate::arch::ept_unmap(root, cap.mapped_vaddr())
        }
        _ => false,
    }
}

pub(crate) fn debug_send_ipi_supported() -> bool { false }
pub(crate) fn set_saved_tls_reg(regs: &mut [u64; crate::arch::TRAP_WORDS], v: u64) { { let _ = (regs, v); } }
pub(crate) fn is_vm_enter_syscall(sys: i64) -> bool { sys == SYS_VM_ENTER }

/// x86 has no VSpace cache-maintenance invocations (VSpace cap has none).
pub(crate) fn decode_vspace_invocation(_a: &Args, _vs_id: u64, _length: u64, _slot: cspace::SlotRef) -> Result<(), u64> {
    Err(SE_ILLEGAL_OPERATION)
}

pub(crate) fn is_vtable_root_cap(vc: &Cap) -> bool {
    vc.cap_type() == crate::cap::captype::VSPACE && vc.vspace_is_mapped()
}
pub(crate) fn sync_tls_reg(regs: &mut [u64; crate::arch::TRAP_WORDS], v: u64) { let _ = (regs, v); }
pub(crate) fn vmm_vmread(h: u64, field: u64) -> Option<u64> { crate::vmm::vmread_field(h, field as u32) }
pub(crate) fn vmm_vmwrite(h: u64, field: u64, val: u64) -> bool { crate::vmm::vmwrite_field(h, field as u32, val) }
pub(crate) fn iospace_root_live(root: u64) -> bool { root != 0 && root == crate::arch::x86_64::iommu::root_table() }
pub(crate) fn set_irq_trigger_arch(irq: u32, trigger: bool) { let _ = (irq, trigger); }
pub(crate) fn clear_ept_vcpu_hw(id: u64) {
    for k in crate::object::live_entry_addrs() {
        if (*crate::object::objs())[k].live && (*crate::object::objs())[k].ty == crate::object::ObjType::Vcpu {
            let h = (*crate::object::objs())[k].frame;
            if h != 0 && crate::vmm::eptp_root_pa(h) == Some(crate::arch::va_to_pa(id)) { crate::vmm::clear_eptp(h); }
        }
    }
}
pub(crate) fn root_meta_in_entries() -> bool { true }
pub(crate) fn pagetable_level_from_cap(cap: &Cap) -> Option<u64> {
    match cap.cap_type() {
        crate::cap::captype::PDPT => Some(1),
        crate::cap::captype::PAGE_DIRECTORY => Some(2),
        crate::cap::captype::PAGE_TABLE => Some(3),
        _ => None,
    }
}
pub(crate) fn fast_zero(s: u64, n: usize) {
    if n == 0 { return; }
    unsafe {
        let mut p = s as *mut u8;
        let mut rem = n;
        core::arch::asm!(
            "pxor xmm0, xmm0",
            "2:",
            "cmp rdx, 64",
            "jb 3f",
            "movdqu [rdi], xmm0",
            "movdqu [rdi+16], xmm0",
            "movdqu [rdi+32], xmm0",
            "movdqu [rdi+48], xmm0",
            "add rdi, 64",
            "sub rdx, 64",
            "jmp 2b",
            "3:",
            "cmp rdx, 16",
            "jb 4f",
            "movdqu [rdi], xmm0",
            "add rdi, 16",
            "sub rdx, 16",
            "jmp 3b",
            "4:",
            "test rdx, rdx",
            "jz 5f",
            "xor eax, eax",
            "6:",
            "mov byte ptr [rdi], al",
            "inc rdi",
            "dec rdx",
            "jnz 6b",
            "5:",
            inout("rdi") p,
            inout("rdx") rem,
            out("rax") _,
            out("xmm0") _,
            options(nostack),
        );
        let _ = (p, rem);
    }
}
