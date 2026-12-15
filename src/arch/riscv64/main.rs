//! riscv64 kernel: M-mode traps + CLINT machine-timer, on qemu -bios none.
//!
//! With `-bios none` QEMU enters us directly in M-mode, so we own the CLINT and
//! the machine timer (MTI) without an SBI shim: set mtvec, enable mie.MTIE and
//! mstatus.MIE, arm mtimecmp, handle mcause = machine-timer (interrupt 7).
//! Marker: TIMER_OK.

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use core::ptr;

core::arch::global_asm!(
    r#"
    .section .text.boot, "ax"
    .global _start
_start:
    la sp, _stack_top
    la t0, trap_vector
    csrw mtvec, t0
    call kmain
1:  wfi
    j 1b

    .balign 4
trap_vector:
    addi sp, sp, -272
    sd x1,  8(sp)
    sd x5,  16(sp)
    sd x6,  24(sp)
    sd x7,  32(sp)
    sd x8,  40(sp)
    sd x9,  48(sp)
    sd x10, 56(sp)
    sd x11, 64(sp)
    sd x12, 72(sp)
    sd x13, 80(sp)
    sd x14, 88(sp)
    sd x15, 96(sp)
    sd x16, 104(sp)
    sd x17, 112(sp)
    sd x18, 120(sp)
    sd x19, 128(sp)
    sd x20, 136(sp)
    sd x21, 144(sp)
    sd x22, 152(sp)
    sd x23, 160(sp)
    sd x24, 168(sp)
    sd x25, 176(sp)
    sd x26, 184(sp)
    sd x27, 192(sp)
    sd x28, 200(sp)
    sd x29, 208(sp)
    sd x30, 216(sp)
    sd x31, 224(sp)
    csrr t0, mcause
    sd t0, 232(sp)
    csrr t0, mepc
    sd t0, 240(sp)
    csrr t0, mstatus
    sd t0, 248(sp)
    csrr t0, mtval
    sd t0, 256(sp)
    mv a0, sp
    call trap_handler
    ld t0, 248(sp)
    csrw mstatus, t0
    ld t0, 240(sp)
    csrw mepc, t0
    ld x1,  8(sp)
    ld x5,  16(sp)
    ld x6,  24(sp)
    ld x7,  32(sp)
    ld x8,  40(sp)
    ld x9,  48(sp)
    ld x10, 56(sp)
    ld x11, 64(sp)
    ld x12, 72(sp)
    ld x13, 80(sp)
    ld x14, 88(sp)
    ld x15, 96(sp)
    ld x16, 104(sp)
    ld x17, 112(sp)
    ld x18, 120(sp)
    ld x19, 128(sp)
    ld x20, 136(sp)
    ld x21, 144(sp)
    ld x22, 152(sp)
    ld x23, 160(sp)
    ld x24, 168(sp)
    ld x25, 176(sp)
    ld x26, 184(sp)
    ld x27, 192(sp)
    ld x28, 200(sp)
    ld x29, 208(sp)
    ld x30, 216(sp)
    ld x31, 224(sp)
    addi sp, sp, 272
    mret
"#
);

extern "C" { static _stack_top: u8; }

const UART0: usize = 0x1000_0000;
const CLINT: usize = 0x0200_0000;
const MTIME: usize = CLINT + 0xBFF8;
const MTIMECMP0: usize = CLINT + 0x4000;
const TIMER_INTERVAL: u64 = 5_000_000;

unsafe fn putc(c: u8) {
    let l = (UART0 + 5) as *const u8;
    while (ptr::read_volatile(l) & 0x20) == 0 {}
    ptr::write_volatile(UART0 as *mut u8, c);
}
unsafe fn puts(s: &str) { for &b in s.as_bytes() { if b==b'\n'{putc(b'\r');} putc(b); } }
unsafe fn hex(mut v: u64) {
    puts("0x"); let mut b=[0u8;16]; let mut i=0;
    if v==0 {putc(b'0');return;}
    while v>0 {let d=(v&0xf) as u8; b[i]=if d<10{b'0'+d}else{b'a'+d-10}; i+=1; v>>=4;}
    while i>0 {i-=1; putc(b[i]);}
}

/// Mirrors the asm frame exactly: [pad @0][x1 @8][x5..x31 @16..224]
/// [mcause @232][mepc @240][mstatus @248][mtval @256].
#[repr(C)]
pub struct TrapFrame {
    pub pad: u64,          // offset 0 (unused)
    pub x1: u64,           // 8
    pub x5_31: [u64; 27],  // 16..224  (x5..x31)
    pub mcause: u64,       // 232
    pub mepc: u64,         // 240
    pub mstatus: u64,      // 248
    pub mtval: u64,        // 256
}

static mut TICKS: u64 = 0;
const MCAUSE_MTI: u64 = 0x8000_0000_0000_0007;

#[no_mangle]
pub extern "C" fn trap_handler(f: &mut TrapFrame) {
    unsafe {
        if f.mcause == MCAUSE_MTI {
            TICKS += 1;
            let now = ptr::read_volatile(MTIME as *const u64);
            ptr::write_volatile(MTIMECMP0 as *mut u64, now + TIMER_INTERVAL);
            puts("TICK\n");
            if TICKS >= 3 {
                puts("TIMER_OK ticks="); hex(TICKS); puts("\n");
                ptr::write_volatile(0x0010_0000 as *mut u32, 0x5555); // SiFive test poweroff
            }
        } else {
            puts("[trap] mcause="); hex(f.mcause);
            puts(" mepc="); hex(f.mepc);
            puts(" mtval="); hex(f.mtval); puts("\n");
        }
    }
}

#[no_mangle]
pub extern "C" fn kmain(_h: usize, _d: usize) -> ! {
    unsafe {
        puts("[easyos/riscv64] M-mode traps + CLINT timer\n");
        // Report the UART base parsed from the device tree (same shared CI check
        // as aarch64). Uses a minimal FDT `reg` walk for ns16550a/sifive,uart0.
        if let Some(b) = dtb_uart_base(_d) {
            puts("[easyos/riscv64] uart base="); hex(b); puts("\n");
        } else {
            puts("[easyos/riscv64] uart base=<default>\n");
        }
        // Arm the timer.
        let now = ptr::read_volatile(MTIME as *const u64);
        ptr::write_volatile(MTIMECMP0 as *mut u64, now + TIMER_INTERVAL);
        // mie.MTIE = bit 7; mstatus.MIE = bit 3.
        core::arch::asm!("csrs mie, {}", in(reg) 1u64 << 7);
        core::arch::asm!("csrs mstatus, {}", in(reg) 1u64 << 3);
        puts("KERNEL_BOOT_OK\n");
        while TICKS < 3 { core::arch::asm!("wfi"); }
        puts("DONE\n");
    }
    loop { core::hint::spin_loop(); }
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! { loop { core::hint::spin_loop(); } }

/// Minimal FDT walk: return the `reg` base of the first node whose compatible
/// matches ns16550a or sifive,uart0. Returns None on a bad/absent DTB.
fn dtb_uart_base(dtb: usize) -> Option<u64> {
    if dtb == 0 { return None; }
    unsafe {
        let base = dtb as *const u8;
        let be32 = |p: *const u8| u32::from_be_bytes([*p, *p.add(1), *p.add(2), *p.add(3)]);
        if be32(base) != 0xd00d_feed { return None; }
        let total = be32(base.add(4)) as usize;
        let off_rsv = be32(base.add(16)) as usize;
        let off_struct = dtb + off_rsv;
        let off_strings = dtb + be32(base.add(12)) as usize;
        let end = dtb + total;
        let mut p = off_struct as *const u8;
        let mut node_base: Option<u64> = None;
        let mut node_match = false;
        while (p as usize) < end {
            let tok = be32(p); p = p.add(4);
            match tok {
                1 => { let mut l=0; while *p.add(l)!=0 {l+=1;} p=p.add((l+1+3)&!3); node_base=None; node_match=false; }
                2 => { if node_match { if let Some(b)=node_base { return Some(b); } } node_match=false; }
                3 => {
                    let len = be32(p) as usize; let nameoff = be32(p.add(4)) as usize; p = p.add(8);
                    let name = (off_strings + nameoff) as *const u8; let val = p; p = p.add((len+3)&!3);
                    let mut nl=0; while *name.add(nl)!=0 {nl+=1;}
                    let nm = core::slice::from_raw_parts(name, nl);
                    if nm == b"compatible" {
                        let cs = core::slice::from_raw_parts(val, len);
                        if compat(cs,b"ns16550a")||compat(cs,b"sifive,uart0") { node_match=true; }
                    } else if nm == b"reg" && len >= 16 {
                        let hi=be32(val) as u64; let lo=be32(val.add(4)) as u64;
                        node_base=Some((hi<<32)|lo);
                    }
                }
                4 => {}
                9 => break,
                _ => {}
            }
        }
        None
    }
}
fn compat(cs: &[u8], want: &[u8]) -> bool {
    let mut i=0;
    while i<cs.len() { let s=i; while i<cs.len()&&cs[i]!=0 {i+=1;} if &cs[s..i]==want {return true;} i+=1; }
    false
}
