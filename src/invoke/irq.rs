//! `op()` arms for the irq subsystem (moved verbatim from syscall.rs).

use crate::sched;
use crate::error::{ERR_INVALID_CAPABILITY, ERR_INVALID_STATE, ERR_MISSING_CAPABILITY, ERR_OUT_OF_MEMORY};
use crate::syscall::*;

pub(crate) fn dispatch(tid: usize, code: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> Option<u64> {
    let _ = a4;
    let _ = a3;
    let _ = a2;
    Some(match code {
        OP_IRQ_HANDLER_GET => {
            // a1 = IRQ line number (0..255). Creates an IRQHandler object and
            // installs a capability to it in the caller (seL4 IRQControl_Get).
            let irq = a1 as u8;
            match crate::object::create_irq_handler(irq) {
                Some(id) => {
                    match  { sched::task_mut_ref(tid).caps.mint(
                        crate::cap::ObjKind::IrqHandler(id),
                        crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT,
                        0,
                    ) } {
                        Some(slot) => slot as u64,
                        None => { let _ = crate::object::destroy(id); ERR_OUT_OF_MEMORY }
                    }
                }
                None => ERR_OUT_OF_MEMORY,
            }
        }
        OP_IRQ_BIND_NOTIF => {
            // a0 = IRQHandler cap slot, a1 = caller's Notification cap slot.
            let hid = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::IrqHandler(x) => x,
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            let nid = match  { sched::task_mut_ref(tid).caps.get(a1 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE)
                    || c.rights.contains(crate::cap::Rights::RECV)
                    || c.rights.contains(crate::cap::Rights::GRANT) => match c.kind {
                    crate::cap::ObjKind::Notification(x) => x,
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            if !crate::object::bind_irq_via_handler(hid, nid) { return Some(ERR_INVALID_STATE); }
            // Route the device IRQ line at the platform interrupt controller:
            // x86 IOAPIC GSI -> vector 0x40+gsi; aarch64 GICv2 SPI enable;
            // riscv PLIC source enable. IRQ 0 is the arch timer (already wired).
            let irq = crate::object::irq_of_handler(hid);
            if irq != 0 {
                crate::ioapic::route(irq as u32, 0x40u8.wrapping_add(irq));
            }
            // x86: the device IRQ vector is 0x40+gsi; IDT dispatches by vector.
            // On arm/rv the interrupt controller delivers the INTID/source itself.
            0
        }
        OP_IRQ_UNBIND_NOTIF => {
            // a0 = IRQHandler cap slot (unused beyond authority), a1 = Notification slot.
            match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::IrqHandler(_) => {
                        match  { sched::task_mut_ref(tid).caps.get(a1 as usize) } {
                            // Unbinding mutates the Notification binding: require
                            // WRITE/RECV/GRANT on the Notification cap (same rule as
                            // IRQ_H_BIND_NOTIFICATION).
                            Some(nc) if nc.rights.contains(crate::cap::Rights::WRITE)
                                || nc.rights.contains(crate::cap::Rights::RECV)
                                || nc.rights.contains(crate::cap::Rights::GRANT) => match nc.kind {
                                crate::cap::ObjKind::Notification(nid) => {
                                    if crate::object::unbind_notification_irq(nid) { 0 } else { ERR_INVALID_STATE }
                                }
                                _ => ERR_INVALID_CAPABILITY,
                            },
                            _ => ERR_INVALID_CAPABILITY,
                        }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_NOTIF_BIND_TCB => {
            // a0 = Notification cap slot, a1 = target tid (u64::MAX clears).
            let slot = a0 as usize;
            let nid = match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Notification(x) => {
                        if c.rights.contains(crate::cap::Rights::WRITE)
                            || c.rights.contains(crate::cap::Rights::GRANT) { x }
                        else { return Some(ERR_MISSING_CAPABILITY); }
                    }
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            if a1 == u64::MAX {
                if crate::object::bind_notification_tcb(nid, -1) { 0 } else { ERR_INVALID_STATE }
            } else {
                let target = a1 as usize;
                if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) { return Some(ERR_MISSING_CAPABILITY); }
                if crate::object::bind_notification_tcb(nid, target as i16) { 0 } else { ERR_INVALID_STATE }
            }
        }
        _ => return None,
    })
}
