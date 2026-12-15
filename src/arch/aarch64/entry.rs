//! aarch64 full-kernel entry. `_start` runs in EL3 (qemu virt,secure=on): drop to
//! secure EL1, enable FP/SIMD + MMU (identity map), then call `kmain_arm`, which
//! initialises the SHARED microkernel core (pmm/heap/object/platform) on aarch64
//! and reports a marker. (Service boot via DTB initrd is the next increment.)

use core::ptr;

core::arch::global_asm!(r#"
.section .text.boot, "ax"
.global _start
_start:
    msr daifset, #0xf
    mov x0, #0x430
    msr scr_el3, x0
    mov x0, #0x3c5
    msr spsr_el3, x0
    ldr x0, =el1_entry
    msr elr_el3, x0
    eret
el1_entry:
    mov x0, #(3 << 20)          // CPACR_EL1.FPEN = 0b11
    msr cpacr_el1, x0
    isb
    ldr x1, =_stack_top
    mov sp, x1
    bl kmain_arm
1:  wfe
    b 1b
"#);

extern "C" { static _stack_top: u8; }

#[repr(C, align(4096))]
struct Table([u64; 512]);
static mut L1: Table = Table([0; 512]);

const D_AF: u64 = 1 << 10;
const D_SH: u64 = 3 << 8;
const D_NORMAL: u64 = 1 << 2;

unsafe fn mmu_on() {
    const MAIR: u64 = 0x00FF; // attr0 device, attr1 normal WB
    const TCR: u64 = 32 | (1 << 8) | (1 << 10) | (3 << 12) | (2u64 << 32); // T0SZ=32, WB, IPS=40
    let mut i = 0usize;
    let mut pa = 0u64;
    while i < 512 {
        let d = if i == 1 { D_NORMAL | D_SH } else { 0 };
        L1.0[i] = pa | 1 | D_AF | d;
        pa += 0x4000_0000;
        i += 1;
    }
    core::arch::asm!(
        "msr mair_el1, {m}", "msr tcr_el1, {t}", "msr ttbr0_el1, {l}",
        "dsb sy", "isb",
        "ic iallu", "tlbi vmalle1", "dsb sy", "isb",
        "mrs x0, sctlr_el1", "bic x0, x0, #4", "bic x0, x0, #0x1000",
        "orr x0, x0, #1", "msr sctlr_el1, x0", "isb",
        m = in(reg) MAIR, t = in(reg) TCR, l = in(reg) (&raw const L1) as u64,
    );
}

#[no_mangle]
pub extern "C" fn kmain_arm() -> ! {
    unsafe {
        mmu_on();
        crate::serial::init();
        crate::serial::write_str("\n[mk-arm] full microkernel core on aarch64\n");
        crate::serial::write_str("[mk-arm] MMU on (identity, device+normal)\n");

        // Shared microkernel core init (arch-neutral pmm/object/heap).
        crate::pmm::init(0);          // aarch64: RAM from DTB (fixed addr), 0 = ignore
        crate::pmm::report();
        crate::object::init_boot_untyped(65536);
        crate::platform::set_dtb(0x4800_0000);
        crate::platform::scan_virtio();
        crate::serial::write_str("[mk-arm] virtio slots=");
        crate::serial::write_u32(crate::platform::slot_count() as u32);
        crate::serial::write_str("\n");

        // Prove the allocator works on aarch64 (shared core, not arch code).
        let ok = crate::heap::selftest();
        crate::serial::write_str("[mk-arm] heap selftest=");
        crate::serial::write_str(if ok { "PASS\n" } else { "FAIL\n" });

        crate::serial::write_str("RUST-MK-ARM-OK\n");
    }
    loop { unsafe { core::arch::asm!("wfe", options(nomem, nostack)); } }
}
