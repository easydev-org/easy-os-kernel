//! x86_64 seL4 syscall entry: `syscall` instruction.
//! rdx=scno, rdi=cap/badge, rsi=msgInfo, r10/r8/r9/r15=MR0..3, r12=reply,
//! r13=nbsendRecvDest. `rcx`/`r11` are clobbered by the instruction; `r14` is
//! reserved by the ABI so the kernel may use it as a user-stack scratch.

use crate::SysOut;

#[inline]
pub unsafe fn syscall_raw(
    scno: i64, cap: u64, info: u64, mr: [u64; 4], reply: u64, nbsend_dest: u64,
) -> SysOut {
    let mut out_cap = cap;
    let mut out_info = info;
    let mut m0 = mr[0];
    let mut m1 = mr[1];
    let mut m2 = mr[2];
    let mut m3 = mr[3];
    core::arch::asm!(
        "mov r14, rsp",
        "syscall",
        "mov rsp, r14",
        inout("rdi") out_cap,
        inout("rsi") out_info => out_info,
        in("rdx") scno,
        inout("r10") m0,
        inout("r8") m1,
        inout("r9") m2,
        inout("r15") m3,
        in("r12") reply,
        in("r13") nbsend_dest,
        lateout("rcx") _,
        lateout("r11") _,
        lateout("r14") _,
        options(nostack),
    );
    SysOut { cap: out_cap, info: out_info, mr: [m0, m1, m2, m3] }
}
