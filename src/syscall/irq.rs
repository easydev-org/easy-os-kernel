//! seL4 invocation decoder (split from syscall.rs; mirrors src/object/*.c).
#![allow(dead_code)]

use super::*;


// ---------------------------------------------------------------------------
// IRQ
// ---------------------------------------------------------------------------

/// seL4 IRQReserved lines (per platform): the kernel timer PPI, vGIC
/// maintenance/vtimer PPIs and the IPI SGIs cannot be issued to user space.
#[cfg(target_arch = "aarch64")]
fn is_reserved_irq(irq: u64) -> bool {
    // qemu-arm-virt: KERNEL_TIMER_IRQ = 30 (CNTP), VGIC_MAINTENANCE = 25,
    // VTIMER_EVENT = 27 (CNTV), CNTHP = 26, SGI 0..15 (IPIs 0/1 used by SMP).
    matches!(irq, 0 | 1 | 2 | 25 | 26 | 27 | 30) || irq < 16
}
#[cfg(target_arch = "riscv64")]
fn is_reserved_irq(irq: u64) -> bool {
    // seL4 riscv: KERNEL_TIMER_IRQ (+ IPIs in SMP builds) are kernel-owned.
    let timer = if cfg!(easyos_up) { 96u64 } else { 98u64 };
    if cfg!(easyos_up) { irq == timer } else { irq == timer || irq == 96 || irq == 97 }
}
#[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
fn is_reserved_irq(_irq: u64) -> bool { false }

pub(super) fn decode_irq_control_invocation(a: &Args, _slot: cspace::SlotRef, length: u64) -> Result<(), u64> {
    let label = a.label as u32;
    let extra = a.extra;
    let tid = a.tid;
    let _ = (&extra, tid);
    #[cfg(target_arch = "x86_64")]
    {
        use crate::abi::arch_labels::*;
        // seL4 x86 reference config uses the IOAPIC controller: the legacy
        // IRQIssueIRQHandler invocation is not available (Arch_checkIRQ
        // returns IllegalOperation), only the IOAPIC/MSI variants.
        if label == INV_X86IRQISSUEIRQHANDLERIOAPIC || label == INV_X86IRQISSUEIRQHANDLERMSI {
            return decode_x86_irq_control_invocation(a, length, label);
        }
        let _ = INV_IRQISSUEIRQHANDLER;
        return Err(SE_ILLEGAL_OPERATION);
    }
    #[cfg(target_arch = "aarch64")]
    {
        use crate::abi::arch_labels::*;
        match label {
            INV_ARMIRQISSUEIRQHANDLERTRIGGER => {
                // seL4 Arch_decodeIRQControlInvocation (ARM Trigger):
                // (irq, trigger, index, depth) + destination CNode extra cap.
                if length < 4 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
                let irq_w = get_arg(tid, 0);
                let trigger = get_arg(tid, 1) != 0;
                let index = get_arg(tid, 2);
                let depth = get_arg(tid, 3);
                // Arch_checkIRQ (ARM qemu-arm-virt): maxIRQ = 159 -> RangeError(0, 159).
                if irq_w > 159 { error::set_range_error(0, 159); return Err(SE_RANGE_ERROR); }
                let irq = irq_w as u8;
                // SMP: PPIs (hw irq < 32) must use IRQIssueIRQHandlerTriggerCore.
                if irq_w < 32 { return Err(SE_ILLEGAL_OPERATION); }
                // Reserved IRQs (seL4 arm boot.c setIRQState IRQReserved):
                // KERNEL_TIMER_IRQ, VGIC_MAINTENANCE, VTIMER_EVENT and the
                // IPIs/SGIs. A reserved line is not issueable to user space.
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
            }
            INV_ARMIRQISSUEIRQHANDLERTRIGGERCORE => {
                // (irq, trigger, index, depth, target) + CNode extra cap.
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
                // Reserved PPIs/SGIs (k timer / VGIC maintenance / vtimer / IPI).
                if is_reserved_irq(irq_w) { return Err(SE_REVOKE_FIRST); }
                if object::irq_is_active(irq) || object::notification_for_irq(irq).is_some() {
                    return Err(SE_REVOKE_FIRST);
                }
                let dest = cspace::lookup_target_slot(tid, extra.caps[0], index, depth)?;
                if !dest.is_empty(tid) { return Err(SE_DELETE_FIRST); }
                let hid = object::create_irq_handler(irq).ok_or(SE_NOT_ENOUGH_MEMORY)?;
                object::set_irq_handler_trigger(hid, trigger);
                // seL4 TriggerCore: route the PPI/SGI to the target core.
                let _ = crate::arch::irq_trigger_core_arch(irq as u64, target as u64);
                dest.set(tid, Cap::irq_handler_with_obj(irq as u64, hid));
                sched::task_mut(tid).state = sched::ST_RUNNABLE;
                complete_invocation_success(tid, a.is_call);
                Ok(())
            }
            _ => Err(SE_ILLEGAL_OPERATION),
        }
    }
    #[cfg(target_arch = "riscv64")]
    {
        use crate::abi::arch_labels::*;
        if label != INV_RISCVIRQISSUEIRQHANDLERTRIGGER { return Err(SE_ILLEGAL_OPERATION); }
        // seL4 riscv Arch_decodeIRQControlInvocation:
        // (irq, trigger, index, depth) + destination CNode extra cap.
        if length < 4 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
        let irq_w = get_arg(tid, 0);
        let trigger = get_arg(tid, 1) != 0;
        let index = get_arg(tid, 2);
        let depth = get_arg(tid, 3);
        // Arch_checkIRQ (riscv qemu-riscv-virt): PLIC_MAX_IRQ = 95, then the
        // kernel-owned interrupts follow (seL4 platform_gen.h): SMP builds add
        // INTERRUPT_IPI_0=96, INTERRUPT_IPI_1=97, KERNEL_TIMER_IRQ=98;
        // UP builds have KERNEL_TIMER_IRQ=96. maxIRQ = KERNEL_TIMER_IRQ.
        let kernel_timer_irq = if cfg!(easyos_up) { 96u64 } else { 98u64 };
        let max_irq = kernel_timer_irq;
        if irq_w == 0 || irq_w > max_irq {
            error::set_range_error(1, max_irq);
            return Err(SE_RANGE_ERROR);
        }
        let irq = irq_w as u8;
        // seL4: isIRQActive(irq) -> RevokeFirst. The timer/IPI lines are
        // reserved at boot (setIRQState(IRQTimer/IRQIPI)) so they are active
        // and cannot be issued as user IRQHandlers.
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
        // seL4 riscv: route the PLIC source to this hart when the handler is issued.
        let _ = crate::arch::irq_trigger_arch(irq as u64, 0);
        dest.set(tid, Cap::irq_handler_with_obj(irq as u64, hid));
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, a.is_call);
        Ok(())
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64")))]
    {
        let _ = (a, extra, length, tid, label);
        Err(SE_ILLEGAL_OPERATION)
    }
}

/// seL4 x86 `Arch_decodeIRQControlInvocation` for X86IRQIssueIRQHandlerIOAPIC
/// and X86IRQIssueIRQHandlerMSI (irq = syscall arg 6, range irq_user_min..max).
#[cfg(target_arch = "x86_64")]
pub(super) fn decode_x86_irq_control_invocation(
    a: &Args, length: u64, label: u32,
) -> Result<(), u64> {
    use crate::abi::arch_labels::*;
    let extra = a.extra;
    let tid = a.tid;
    // seL4 pc99: IRQ_INT_OFFSET = 0x20, PIC_IRQ_LINES = 16 ->
    // irq_user_min = 16, irq_user_max = 123 (vectors 0x30..0x9b); the user
    // irq argument is relative to irq_user_min (0..=107). IRQ 8..15 are ISA
    // lines and are not issuable to user space (seL4 rejects them with
    // RangeError(0, 107)).
    const IRQ_INT_OFFSET: u64 = 0x20;
    const IRQ_USER_MIN: u64 = 16;
    const IRQ_USER_MAX: u64 = 123;
    if length < 7 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
    // seL4 reads index/depth from args 0/1 and the extra cap from slot 0;
    // easyrt's irq_control_get passes [irq, index, depth] for the PIC variant,
    // while libsel4's x86 GetIOAPIC/GetMSI pass [index, depth, ..., irq] (arg 6).
    // Accept libsel4's exact layout for these two invocations.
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
        let cap = Cap::irq_handler_with_obj(irq as u64, hid);
        dest.set(tid, cap);
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, a.is_call);
        return Ok(());
    } else {
        // X86IRQIssueIRQHandlerMSI: pci_bus, pci_dev, pci_func, handle. seL4
        // validates the bus/dev/func ranges; the vector is trusted from user.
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
        let cap = Cap::irq_handler_with_obj(irq as u64, hid);
        dest.set(tid, cap);
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, a.is_call);
        Ok(())
    }
}

pub(super) fn decode_irq_handler_invocation(a: &Args, irq_id: u64) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    match a.label as u32 {
        INV_IRQACKIRQ => {
            // seL4 invokeIRQHandler_AckIRQ: maskInterrupt(false, irq) unmasks
            // the line (it was masked on delivery, seL4 handleInterrupt
            // IRQSignal). Never writes vector 0.
            object::set_irq_handler_active(irq_id, false);
            #[cfg(target_arch = "x86_64")]
            if let Some((io, pin)) = object::irq_handler_pin(irq_id) {
                let _ = crate::arch::ioapic_mask_pin(io as u32, pin as u32, false);
            }
            #[cfg(target_arch = "aarch64")]
            {
                let irq = object::irq_of_handler(irq_id);
                if irq != 255 { crate::arch::irq_ack_arch(irq as u64); }
            }
            #[cfg(target_arch = "riscv64")]
            {
                // seL4 riscv PLIC: AckIRQ completes the claimed source
                // (QEMU PLIC needs complete after the handler acked).
                let irq = object::irq_of_handler(irq_id);
                if irq != 255 { crate::arch::irq_ack_arch(irq as u64); }
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        INV_IRQSETIRQHANDLER => {
            if extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let ncap = extra.caps[0];
            let nid = match ncap.kind() {
                ObjKind::Notification(id) if ncap.can_send() => id,
                _ => { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
            };
            if !object::bind_irq_via_handler(irq_id, nid) { return Err(SE_ILLEGAL_OPERATION); }
            // IOAPIC pins for user GSIs are programmed by the
            // X86IRQIssueIRQHandlerIOAPIC invocation itself (seL4
            // invokeIssueIRQHandlerIOAPIC); there is no legacy ISA-number
            // IRQIssueIRQHandler path on x86.
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        INV_IRQCLEARIRQHANDLER => {
            let irq = object::irq_of_handler(irq_id);
            if let Some(nid) = object::notification_for_irq(irq) {
                object::unbind_notification_irq(nid);
            }
            // seL4 invokeIRQHandler_ClearIRQHandler = cteDeleteOne(irqSlot):
            // it removes the notification cap reference but does NOT change
            // the IRQ's state (AckIRQ/destroy handle masking and inactive
            // transitions). Keep the line active/unchanged here.
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        _ => Err(SE_ILLEGAL_OPERATION),
    }
}
