//! seL4 invocation decoder (split from syscall.rs; mirrors src/object/*.c).
#![allow(dead_code)]

use super::*;

pub(super) fn decode_ioport_control_invocation(a: &Args, length: u64) -> Result<(), u64> {
    let extra = a.extra;
    #[cfg(target_arch = "x86_64")]
    {
        if a.label as u32 != crate::abi::arch_labels::INV_X86IOPORTCONTROLISSUE { return Err(SE_ILLEGAL_OPERATION); }
        if length < 4 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
        let tid = a.tid;
        // seL4 decodeX86PortControlInvocation: ports are masked to 16 bits.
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
        // seL4 invokeX86PortControl: setIOPortMask + cteInsert(cap_io_port_cap
        // carrying the range). No kernel object/registry: the cap is the object.
        object::ioport_set_range(first_port, last_port, true);
        dest.set(tid, Cap::io_port(first_port, last_port));
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, a.is_call);
        Ok(())
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (a, extra, length);
        Err(SE_ILLEGAL_OPERATION)
    }
}

pub(super) fn decode_ioport_invocation(a: &Args, io_id: u64, cap: Cap, length: u64) -> Result<(), u64> {
    #[cfg(target_arch = "x86_64")]
    {
        use crate::abi::arch_labels::*;
        let tid = a.tid;
        let label = a.label as u32;
        let _ = io_id;
        // seL4 ensurePortOperationAllowed: every operation width must lie in
        // the IOPort capability's [first, last] range (IllegalOperation).
        let (first, last) = (cap.io_port_first(), cap.io_port_last());
        let allowed = |port: u64, size: u64| -> Result<(), u64> {
            if size >= 1 && port >= first && port + size - 1 <= last {
                Ok(())
            } else {
                Err(SE_ILLEGAL_OPERATION)
            }
        };
        match label {
            INV_X86IOPORTIN8 | INV_X86IOPORTIN16 | INV_X86IOPORTIN32 => {
                if length < 1 { return Err(SE_TRUNCATED_MESSAGE); }
                let port = (get_arg(tid, 0) & 0xffff) as u16;
                let size = match label {
                    INV_X86IOPORTIN8 => 1u64,
                    INV_X86IOPORTIN16 => 2,
                    _ => 4,
                };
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
                let size = match label {
                    INV_X86IOPORTOUT8 => 1u64,
                    INV_X86IOPORTOUT16 => 2,
                    _ => 4,
                };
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
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (a, io_id, cap, length);
        Err(SE_ILLEGAL_OPERATION)
    }
}
