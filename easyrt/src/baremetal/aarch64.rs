//! aarch64 seL4 syscall entry: `svc #0`.
//! x7=scno, x0=cap/badge, x1=msgInfo, x2..x5=MR0..3, x6=reply, x8=nbsendRecvDest.

use crate::SysOut;

#[inline]
pub unsafe fn syscall_raw(
    scno: i64, cap: u64, info: u64, mr: [u64; 4], reply: u64, nbsend_dest: u64,
) -> SysOut {
    let mut x0 = cap;
    let mut x1 = info;
    let mut x2 = mr[0];
    let mut x3 = mr[1];
    let mut x4 = mr[2];
    let mut x5 = mr[3];
    core::arch::asm!(
        "svc #0",
        inout("x0") x0,
        inout("x1") x1,
        inout("x2") x2,
        inout("x3") x3,
        inout("x4") x4,
        inout("x5") x5,
        in("x6") reply,
        in("x7") scno,
        in("x8") nbsend_dest,
        options(nostack),
    );
    SysOut { cap: x0, info: x1, mr: [x2, x3, x4, x5] }
}
