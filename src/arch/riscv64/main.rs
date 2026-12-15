//! Minimal riscv64 kernel for `qemu-system-riscv64 -machine virt`.
//!
//! Stage-1 substrate: M-mode/S-mode boot, parse a device tree pinned at a known
//! address, init the 16550 UART (reg-shift 0) from it, print, and power off via the
//! SiFive test device (`sifive,test0` / the virt `test` mmio) so QEMU exits 0.
//!
//! QEMU virt: RAM at 0x8000_0000, UART16550 at 0x1000_0000 by default; the DTB is
//! pinned by the harness at DTB_ADDR via -device loader, because `-kernel <ELF>`
//! does not pass a DTB in a0.

#![no_std]
#![no_main]

#[path = "../../fdt.rs"]
mod fdt;

use core::panic::PanicInfo;
use core::ptr;

core::arch::global_asm!(
    r#"
    .section .text.boot, "ax"
    .global _start
_start:
    // Set sp to _stack_top.
    la sp, _stack_top
    call kmain
1:  wfi
    j 1b
"#
);

extern "C" { static _stack_top: u8; }

const DTB_ADDR: usize = 0x4800_0000;
const UART0: usize = 0x1000_0000; // QEMU virt 16550

unsafe fn uart_putc(base: usize, c: u8) {
    // 16550: THR at +0; LSR at +5, bit 5 = THR empty.
    let lsr = (base + 5) as *const u8;
    while (ptr::read_volatile(lsr) & 0x20) == 0 {}
    ptr::write_volatile(base as *mut u8, c);
}
unsafe fn uart_puts(base: usize, s: &str) {
    for &b in s.as_bytes() {
        if b == b'\n' { uart_putc(base, b'\r'); }
        uart_putc(base, b);
    }
}
unsafe fn uart_hex(base: usize, mut v: u64) {
    uart_puts(base, "0x");
    let mut buf = [0u8; 16];
    let mut i = 0;
    if v == 0 { uart_putc(base, b'0'); return; }
    while v > 0 {
        let d = (v & 0xf) as u8;
        buf[i] = if d < 10 { b'0' + d } else { b'a' + d - 10 };
        i += 1; v >>= 4;
    }
    while i > 0 { i -= 1; uart_putc(base, buf[i]); }
}

/// Find (base,size) of the first node whose compatible contains `want`, reading the
/// DTB property walk directly (same layout as the aarch64 path; the shared fdt.rs is
/// also linked in for parity, but this keeps the riscv stage-1 self-contained).
unsafe fn be32(p: *const u8) -> u32 {
    u32::from_be_bytes([*p, *p.add(1), *p.add(2), *p.add(3)])
}

unsafe fn dtb_find(dtb: usize, want: &[u8]) -> Option<(u64, u64)> {
    let base = dtb as *const u8;
    if be32(base) != 0xd00d_feed { return None; }
    let total = be32(base.add(4)) as usize;
    let off_rsv = be32(base.add(16)) as usize;
    let off_struct = dtb + off_rsv as usize;
    let off_strings = dtb + be32(base.add(12)) as usize;
    let end = dtb + total;
    let mut p = off_struct as *const u8;
    let mut node_base: Option<u64> = None;
    let mut node_size: u64 = 0;
    let mut node_match = false;
    while (p as usize) < end {
        let tok = be32(p); p = p.add(4);
        match tok {
            0x1 => { let mut l=0; while *p.add(l)!=0 {l+=1;} p=p.add((l+1+3)&!3); node_base=None; node_size=0; node_match=false; }
            0x2 => { if node_match { if let Some(b)=node_base { return Some((b,node_size)); } } node_match=false; }
            0x3 => {
                let len = be32(p) as usize; let nameoff = be32(p.add(4)) as usize; p = p.add(8);
                let name = (off_strings + nameoff) as *const u8; let val = p; p = p.add((len+3)&!3);
                let mut nl=0; while *name.add(nl)!=0 {nl+=1;}
                let nm = core::slice::from_raw_parts(name, nl);
                if nm == b"compatible" {
                    let cs = core::slice::from_raw_parts(val, len);
                    if compat_has(cs, want) { node_match = true; }
                } else if nm == b"reg" && len >= 16 {
                    let a_hi=be32(val) as u64; let a_lo=be32(val.add(4)) as u64;
                    let s_hi=be32(val.add(8)) as u64; let s_lo=be32(val.add(12)) as u64;
                    node_base=Some((a_hi<<32)|a_lo); node_size=(s_hi<<32)|s_lo;
                }
            }
            0x4 => {}
            0x9 => break,
            _ => {}
        }
    }
    None
}

fn compat_has(cs: &[u8], want: &[u8]) -> bool {
    let mut i = 0;
    while i < cs.len() {
        let s = i;
        while i < cs.len() && cs[i] != 0 { i += 1; }
        if &cs[s..i] == want { return true; }
        i += 1;
    }
    false
}

/// QEMU virt SiFive test finisher at 0x100000 (sifive,test0): write code<<16|0x5555.
unsafe fn poweroff(code: u32) -> ! {
    let test = 0x0010_0000usize as *mut u32;
    ptr::write_volatile(test, (code << 16) | 0x5555);
    loop { core::hint::spin_loop(); }
}

#[no_mangle]
pub extern "C" fn kmain(_hartid: usize, dtb: usize) -> ! {
    unsafe {
        uart_puts(UART0, "[easyos/riscv64] alive\n");

        let dt = if dtb != 0 { dtb } else { DTB_ADDR };
        match dtb_find(dt, b"sifive,uart0").or_else(|| dtb_find(dt, b"ns16550a")) {
            Some((b, sz)) => {
                uart_puts(UART0, "[easyos/riscv64] uart base=");
                uart_hex(UART0, b);
                uart_puts(UART0, " size=");
                uart_hex(UART0, sz);
                uart_puts(UART0, "\n");
            }
            None => uart_puts(UART0, "[easyos/riscv64] uart NOT FOUND in DTB\n"),
        }

        uart_puts(UART0, "KERNEL_BOOT_OK\n");
        poweroff(0);
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! { loop { core::hint::spin_loop(); } }
