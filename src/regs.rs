//! Architecture register index mapping for the seL4 ABI.
//!
//! Every arch's TrapFrame has a fixed word layout. seL4 defines a logical
//! register set (cap/badge register, msgInfo register, reply register,
//! msgRegisters[4], frameRegisters, gpRegisters) with an arch-specific mapping
//! onto those trap words. This module centralises that mapping so the
//! architecture-independent syscall / IPC / fault code can read and write the
//! caller's registers generically.
#![allow(dead_code)]

#[cfg(target_arch = "x86_64")]
mod imp {
    pub const CAP_REG: usize = 9;       // RDI
    pub const BADGE_REG: usize = 9;
    pub const MSGINFO_REG: usize = 10;  // RSI
    pub const SCNO_REG: usize = 11;     // RDX
    pub const REPLY_REG: usize = 3;     // R12
    pub const NBSEND_RECV_DEST: usize = 2; // R13
    pub const MSG_REGS: [usize; 4] = [5, 7, 6, 0]; // R10, R8, R9, R15

    // frameRegisters: FaultIP, RSP, FLAGS, RAX, RBX, RCX, RDX, RSI, RDI, RBP, R8..R15
    pub const FRAME_REGS: [usize; 18] = [17, 20, 19, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0];
    // gpRegisters: FS_BASE, GS_BASE (not in trap frame)
    pub const GP_REGS: [i32; 2] = [-1, -2];
    pub const TLS_BASE: i32 = -1;
    pub const GS_BASE: i32 = -2;
    pub const EXTRA_REG: i32 = GS_BASE;
    pub const FAULT_IP: usize = 17;
    pub const SP: usize = 20;
    pub const FLAGS: usize = 19;
    pub const N_CTX: usize = 20;
    pub const N_SYSCALL_MSG: usize = 18;
    pub const N_EXCEPTION_MSG: usize = 3;
    pub const N_TIMEOUT_MSG: usize = 19;
}

#[cfg(target_arch = "aarch64")]
mod imp {
    pub const CAP_REG: usize = 0;       // x0
    pub const BADGE_REG: usize = 0;
    pub const MSGINFO_REG: usize = 1;   // x1
    pub const SCNO_REG: usize = 7;      // x7
    pub const REPLY_REG: usize = 6;     // x6
    pub const NBSEND_RECV_DEST: usize = 8; // x8
    pub const MSG_REGS: [usize; 4] = [2, 3, 4, 5]; // x2..x5

    pub const FRAME_REGS: [usize; 17] = [
        31, 33, 32, // FaultIP(elr), SP_EL0, SPSR_EL1
        0, 1, 2, 3, 4, 5, 6, 7, 8, 16, 17, 18, 29, 30,
    ];
    pub const GP_REGS: [i32; 19] = [
        9, 10, 11, 12, 13, 14, 15,
        19, 20, 21, 22, 23, 24, 25, 26, 27, 28,
        -1, -3, // TPIDR_EL0 (tls_base), TPIDRRO_EL0 (0)
    ];
    pub const TLS_BASE: i32 = -1;
    pub const TPIDRRO: i32 = -3;
    pub const EXTRA_REG: i32 = TPIDRRO;
    pub const FAULT_IP: usize = 31;
    pub const SP: usize = 33;
    pub const FLAGS: usize = 32;
    pub const N_CTX: usize = 36;
    pub const N_SYSCALL_MSG: usize = 12;
    pub const N_EXCEPTION_MSG: usize = 3;
    pub const N_TIMEOUT_MSG: usize = 34;
}

#[cfg(target_arch = "riscv64")]
mod imp {
    pub const CAP_REG: usize = 9;       // a0 (x10 -> regs[9])
    pub const BADGE_REG: usize = 9;
    pub const MSGINFO_REG: usize = 10;  // a1
    pub const SCNO_REG: usize = 16;     // a7 (x17 -> regs[16])
    pub const REPLY_REG: usize = 15;    // a6
    pub const NBSEND_RECV_DEST: usize = 4; // t0 (x5 -> regs[4])
    pub const MSG_REGS: [usize; 4] = [11, 12, 13, 14]; // a2..a5

    pub const FRAME_REGS: [usize; 16] = [
        31, 0, 1, 2, // FaultIP(mepc), ra, sp, gp
        7, 8, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, // s0..s11
    ];
    pub const GP_REGS: [i32; 16] = [
        9, 10, 11, 12, 13, 14, 15, 16, // a0..a7
        4, 5, 6, 27, 28, 29, 30, // t0..t6
        3, // tp
    ];
    pub const TLS_BASE: i32 = 3;
    pub const EXTRA_REG: i32 = i32::MIN;
    pub const FAULT_IP: usize = 31;
    pub const SP: usize = 1;
    pub const FLAGS: usize = 32;
    pub const N_CTX: usize = 32;
    pub const N_SYSCALL_MSG: usize = 10;
    pub const N_EXCEPTION_MSG: usize = 2;
    pub const N_TIMEOUT_MSG: usize = 32;
}

pub use imp::*;

/// Logical context-register id (as passed to `sanitiseRegister`) for index
/// `i` in the seL4 UserContext order (frameRegisters ++ gpRegisters).
#[inline]
pub fn ctx_reg_id(i: usize) -> i32 {
    let nf = FRAME_REGS.len();
    if i < nf { FRAME_REGS[i] as i32 } else { GP_REGS[i - nf] }
}

/// Read logical context register `i` (frameRegisters ++ gpRegisters) from a
/// trap frame + task TLS base + arch extra GP register (x86 GS_BASE /
/// aarch64 TPIDRRO_EL0).
#[inline]
pub fn ctx_get(frame: &[u64], tls_base: u64, extra: u64, i: usize) -> u64 {
    let nf = FRAME_REGS.len();
    if i < nf {
        return frame.get(FRAME_REGS[i]).copied().unwrap_or(0);
    }
    let gi = i - nf;
    if gi < GP_REGS.len() {
        let r = GP_REGS[gi];
        if r == TLS_BASE { return tls_base; }
        if r == EXTRA_REG { return extra; }
        if r >= 0 { return frame.get(r as usize).copied().unwrap_or(0); }
        return 0;
    }
    0
}

#[inline]
pub fn ctx_set(frame: &mut [u64], tls_base: &mut u64, extra: &mut u64, i: usize, v: u64) {
    let nf = FRAME_REGS.len();
    if i < nf {
        let r = FRAME_REGS[i];
        if r < frame.len() { frame[r] = v; }
        return;
    }
    let gi = i - nf;
    if gi < GP_REGS.len() {
        let r = GP_REGS[gi];
        if r == TLS_BASE {
            *tls_base = v;
            #[cfg(target_arch = "riscv64")]
            if (r as usize) < frame.len() { frame[r as usize] = v; }
        } else if r == EXTRA_REG {
            *extra = v;
        } else if r >= 0 {
            if (r as usize) < frame.len() { frame[r as usize] = v; }
        }
    }
}

#[inline]
pub fn get(frame: &[u64], r: usize) -> u64 { frame.get(r).copied().unwrap_or(0) }
#[inline]
pub fn set(frame: &mut [u64], r: usize, v: u64) { if r < frame.len() { frame[r] = v; } }

#[inline]
pub fn get_mr(frame: &[u64], i: usize) -> u64 {
    if i < 4 { get(frame, MSG_REGS[i]) } else { 0 }
}
#[inline]
pub fn set_mr(frame: &mut [u64], i: usize, v: u64) {
    if i < 4 { set(frame, MSG_REGS[i], v); }
}

/// seL4 x86_64 SYSCALL_MESSAGE order of registers (for unknown syscall fault).
#[cfg(target_arch = "x86_64")]
pub const SYSCALL_MSG_CTX: [i32; 18] = [14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 17, 20, 19];
// RAX,RBX,RCX,RDX,RSI,RDI,RBP,R8,R9,R10,R11,R12,R13,R14,R15,FaultIP,SP,FLAGS
#[cfg(target_arch = "x86_64")]
pub const EXCEPTION_MSG_CTX: [i32; 3] = [17, 20, 19]; // FaultIP, SP, FLAGS

#[cfg(target_arch = "aarch64")]
pub const SYSCALL_MSG_CTX: [i32; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 31, 33, 31, 32];
// X0..X7, FaultIP, SP_EL0, LR(=ELR_EL1, seL4 UnknownSyscall_LR), SPSR
#[cfg(target_arch = "aarch64")]
pub const EXCEPTION_MSG_CTX: [i32; 3] = [31, 33, 32]; // FaultIP, SP, SPSR

#[cfg(target_arch = "riscv64")]
pub const SYSCALL_MSG_CTX: [i32; 10] = [31, 1, 0, 9, 10, 11, 12, 13, 14, 15];
// FaultIP, SP, RA, a0..a6
#[cfg(target_arch = "riscv64")]
pub const EXCEPTION_MSG_CTX: [i32; 2] = [31, 1]; // FaultIP, SP

/// Convert a context-register id (frame/gp array index, >= 0) to a trap word
/// index, or a negative special. Used for fault messages.
#[inline]
pub fn ctx_to_frame(i: i32) -> i32 {
    if i < 0 { return i; }
    let i = i as usize;
    let nf = FRAME_REGS.len();
    if i < nf { FRAME_REGS[i] as i32 }
    else {
        let gi = i - nf;
        if gi < GP_REGS.len() { GP_REGS[gi] } else { -99 }
    }
}

/// seL4 TIMEOUT_REPLY_MESSAGE register order: the first N_CTX context registers
/// (FaultIP, SP, FLAGS, RAX.., TLS_BASE) for the timeout fault reply path.
pub const TIMEOUT_REPLY_CTX: [i32; 0] = [];
/// Number of timeout-reply message registers (n_timeoutMessage per arch).
pub const N_TIMEOUT_REPLY: usize = N_TIMEOUT_MSG;
