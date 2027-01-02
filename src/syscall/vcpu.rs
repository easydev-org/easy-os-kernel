//! seL4 invocation decoder (split from syscall.rs; mirrors src/object/*.c).
#![allow(dead_code)]

use super::*;

pub(super) fn decode_vcpu_invocation(a: &Args, vcpu_id: u64, length: u64, is_call: bool) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    let label = a.label as u32;
    #[cfg(target_arch = "x86_64")]
    {
        use crate::abi::arch_labels::*;
        match label {
            INV_X86VCPUSETTCB => {
                if extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
                let tcb_id = match extra.caps[0].kind() {
                    ObjKind::Tcb(id) => id,
                    _ => return Err(SE_ILLEGAL_OPERATION), // seL4: wrong type -> IllegalOperation
                };
                // seL4 invokeSetTCB: overwrite any previous binding in both the
                // TCB (tcbVCPU) and the VCPU (vcpuTCB); unbind the old pair.
                let prev_tcb = object::vcpu_tcb(vcpu_id);
                if prev_tcb != 0 && prev_tcb != tcb_id {
                    object::tcb_set_vcpu(prev_tcb, 0);
                    let ptid = object::tcb_bound_tid(prev_tcb);
                    if ptid > 0 && (ptid as usize) < sched::task_count() {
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
                if bound >= 0 && (bound as usize) < sched::task_count() {
                    sched::task_mut(bound as usize).vcpu_obj = vcpu_id;
                }
                object::tcb_set_vcpu(tcb_id, vcpu_id);
                let _ = object::vcpu_set_tcb(vcpu_id, tcb_id);
                // Apply any EPT root already set on this TCB (TCB_SetEPTRoot
                // may have run before the VCPU was bound).
                let ept_id = object::tcb_vcpu_ept(tcb_id);
                if ept_id != 0 {
                    if let (Some(pa), Some(h)) = (object::ept_pml4_pa(ept_id), object::vcpu_handle(vcpu_id)) {
                        let _ = crate::vmm::set_ept_root(h, pa, ept_id);
                    }
                }
            }
            INV_X86VCPUREADVMCS => {
                // seL4 decodeReadVMCS: missing length is IllegalOperation.
                if length < 1 { return Err(SE_ILLEGAL_OPERATION); }
                let field = get_arg(tid, 0) as u32;
                let val = object::vcpu_vmread(vcpu_id, field as u64).ok_or(SE_ILLEGAL_OPERATION)?;
                if is_call {
                    let t = sched::task_mut(tid);
                    regs::set_mr(&mut t.regs, 0, val);
                    regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
                    regs::set(&mut t.regs, regs::BADGE_REG, 0);
                }
                // seL4 invokeReadVMCS leaves the thread Running (not Restart):
                // the 1-word reply is not overwritten by an empty kernel reply.
                sched::task_mut(tid).state = sched::ST_RUNNABLE;
                return Ok(());
            }
            INV_X86VCPUWRITEVMCS => {
                // seL4 decodeWriteVMCS: missing length is IllegalOperation.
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
                // seL4 invokeWriteVMCS sets ThreadState_Running; keep the reply.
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
                    // seL4: the range must be within the supplied I/O port cap.
                    // seL4 io_port_cap carries the [first, last] range.
                    let (first, last) = match extra.caps[0].kind() {
                        ObjKind::IoPort(_) => (extra.caps[0].io_port_first(), extra.caps[0].io_port_last()),
                        _ => return Err(SE_ILLEGAL_OPERATION),
                    };
                    if low < first || high > last {
                        error::set_invalid_argument(0);
                        return Err(SE_INVALID_ARGUMENT);
                    }
                    // seL4 invokeEnableIOPort: clear the port range from the
                    // previously assigned VCPU (clearVPIDIOPortMappings) before
                    // recording this VCPU id on the IOPort cap (capIOPortVPID).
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
                // seL4 invokeEnableIOPort: setIOPortMask(vcpu->io, low, high,
                // false) clears the trap bits (pass-through); Disable sets them.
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
            // CONFIG_X86_64_VTX_64BIT_GUESTS MSR virtualization invocations.
            // seL4 only virtualizes LSTAR, STAR, CSTAR and FMASK.
            INV_X86VCPUWRITEMSRS | INV_X86VCPUREADMSR => {
                if length < 1 { return Err(SE_ILLEGAL_OPERATION); }
                let field = get_arg(tid, 0);
                let is_write = label == INV_X86VCPUWRITEMSRS;
                if is_write && length < 2 { return Err(SE_ILLEGAL_OPERATION); }
                let val = if is_write { get_arg(tid, 1) } else { 0 };
                // MSR numbers (Intel SDM): STAR 0xc0000081, LSTAR 0xc0000082,
                // CSTAR 0xc0000083, FMASK 0xc0000084.
                let which = match field {
                    0xc000_0082 => 4u32, // LSTAR
                    0xc000_0081 => 3u32, // STAR
                    0xc000_0083 => 5u32, // CSTAR
                    0xc000_0084 => 6u32, // FMASK
                    // seL4 decodeVCPUReadMSR allows IA32_VMX_MISC (0x485).
                    0x485 if !is_write => {
                        let v = crate::vmm::msr_read(0x485);
                        // seL4 invokeReadMSR always sets MR0 and msgInfo, and
                        // leaves the thread Running (not Restart, which would
                        // overwrite the 1-word reply with the empty success).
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
                    // seL4 invokeWriteMSR sets MR0 = value and ThreadState_Restart
                    // (the common completion sends the empty success reply).
                    let t = sched::task_mut(tid);
                    regs::set_mr(&mut t.regs, 0, val);
                } else {
                    let v = crate::vmm::get_guest_msr_shadow(h, which).unwrap_or(0);
                    let t = sched::task_mut(tid);
                    regs::set_mr(&mut t.regs, 0, v);
                    regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
                    regs::set(&mut t.regs, regs::BADGE_REG, 0);
                    // seL4 invokeReadMSR sets ThreadState_Running: the 1-word
                    // reply survives (no empty success overwrite).
                    t.state = sched::ST_RUNNABLE;
                    return Ok(());
                }
            }
            _ => return Err(SE_ILLEGAL_OPERATION),
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        use crate::abi::arch_labels::*;
        match label {
            INV_ARMVCPUSETTCB => {
                if extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
                let tcb_id = match extra.caps[0].kind() {
                    ObjKind::Tcb(id) => id,
                    _ => return Err(SE_ILLEGAL_OPERATION),
                };
                // seL4 decodeVCPUSetTCB: overwrite any previous binding in both
                // the TCB and the VCPU (dissociateVcpuTcb).
                let prev_tcb = object::vcpu_tcb(vcpu_id);
                if prev_tcb != 0 && prev_tcb != tcb_id {
                    object::tcb_set_vcpu(prev_tcb, 0);
                    let ptid = object::tcb_bound_tid(prev_tcb);
                    if ptid > 0 && (ptid as usize) < sched::task_count() {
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
                if bound >= 0 && (bound as usize) < sched::task_count() {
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
                // seL4 decodeVCPUReadReg: field >= seL4_VCPUReg_Num ->
                // InvalidArgument(1); length < 1 -> TruncatedMessage.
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
                // seL4 invokeVCPUReadReg sets ThreadState_Running; the 1-word
                // reply (MR0 + msgInfo length 1) must survive the syscall.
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
                // seL4 aarch64: MR0 = vid | priority<<16 | group<<24 | index<<32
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
    }
    #[cfg(target_arch = "riscv64")]
    {
        let _ = (vcpu_id, extra, length, is_call, label, tid);
        Err(SE_ILLEGAL_OPERATION)
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, is_call);
        Ok(())
    }
}
