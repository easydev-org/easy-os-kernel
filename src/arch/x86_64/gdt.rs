//! GDT + per-CPU TSS for ring-3 transitions.
//!
//! Selectors (shared GDT):
//!   0x08 kernel code   0x10 kernel data
//!   0x18 user data     0x20 user code
//!   0x28 + 0x10*core   that core's 64-bit TSS
//!
//! SMP: each CPU needs its OWN TSS because TSS.rsp0 (the kernel stack the CPU
//! switches to on a ring3->ring0 trap) is per-CPU. Two cores sharing one TSS
//! would clobber each other's rsp0. So we keep one TSS per core and each core
//! loads its own with `ltr`.

use core::arch::asm;

pub const KCODE: u16 = 0x08;
pub const KDATA: u16 = 0x10;
pub const UDATA: u16 = 0x18; // OR with RPL 3 => 0x1b
pub const UCODE: u16 = 0x20; // OR with RPL 3 => 0x23

pub const MAX_CPUS: usize = 8;
const TSS_BYTES: usize = 104;
// GDT: 5 base entries + 2 (low/high) per TSS.
const GDT_LEN: usize = 5 + 2 * MAX_CPUS;

#[repr(C, align(16))]
struct TssBytes([u8; TSS_BYTES]);
static mut TSS: [TssBytes; MAX_CPUS] = [const { TssBytes([0; TSS_BYTES]) }; MAX_CPUS];

#[repr(C, align(16))]
struct Gdt([u64; GDT_LEN]);
static mut GDT: Gdt = Gdt([0; GDT_LEN]);

#[repr(C, packed)]
struct GdtPtr {
    limit: u16,
    base: u64,
}

// The kernel stack the BSP switches to on interrupt/exception from ring 3.
#[repr(C, align(16))]
struct KStack([u8; 32768]);
static mut KERNEL_STACK: KStack = KStack([0; 32768]);

#[inline]
fn tss_base_for(core: usize) -> u64 {
    unsafe { &raw const TSS[core] as u64 }
}

/// Address of `core`'s TSS.rsp0 field — used by the asm switch fastpath to store
/// the incoming task's kernel stack top inline (avoiding a C call per switch).
#[inline]
pub fn tss_rsp0_addr(core: usize) -> u64 {
    tss_base_for(core & (MAX_CPUS - 1)) + 4
}

/// Selector of `core`'s TSS descriptor.
#[inline]
pub fn tss_sel(core: usize) -> u16 {
    ((5 + 2 * core) * 8) as u16
}

#[inline]
pub fn tss_base() -> u64 {
    tss_base_for(0)
}

/// Base + selector of the CURRENT core's TSS (for VMCS HOST_TR_BASE/HOST_TR_SEL).
#[inline]
pub fn tss_base_sel() -> (u64, u16) {
    let core = crate::smp::this_cpu();
    (tss_base_for(core), tss_sel(core))
}

/// Set the current CPU's TSS.rsp0 — the kernel stack used on ring3 traps.
#[inline]
pub fn set_rsp0(top: u64) {
    let core = crate::smp::this_cpu();
    unsafe { wr_u64(tss_base_for(core) + 4, top) }
}

#[inline]
unsafe fn wr_u64(addr: u64, v: u64) {
    core::ptr::write_unaligned(addr as *mut u64, v);
}
#[inline]
unsafe fn wr_u16(addr: u64, v: u16) {
    core::ptr::write_unaligned(addr as *mut u16, v);
}

fn build_gdt() {
    unsafe {
        GDT.0[0] = 0x0000_0000_0000_0000; // 0x00 null
        GDT.0[1] = 0x00AF_9A00_0000_FFFF; // 0x08 kernel code: P,DPL0,code,L=1,G=1
        GDT.0[2] = 0x00CF_9200_0000_FFFF; // 0x10 kernel data
        GDT.0[3] = 0x00CF_F200_0000_FFFF; // 0x18 user data: DPL3
        GDT.0[4] = 0x00AF_FA00_0000_FFFF; // 0x20 user code: DPL3,L=1
        for core in 0..MAX_CPUS {
            let base = tss_base_for(core);
            wr_u16(base + 102, TSS_BYTES as u16); // iomap_base = end (no bitmap)
            let limit = (TSS_BYTES - 1) as u64;
            let lo = (limit & 0xFFFF)
                | ((base & 0xFFFF) << 16)
                | (((base >> 16) & 0xFF) << 32)
                | (0x89u64 << 40) // P=1, DPL0, type=1001 (64-bit TSS available)
                | (((limit >> 16) & 0xF) << 48)
                | (((base >> 24) & 0xFF) << 56);
            let hi = (base >> 32) & 0xFFFF_FFFF;
            GDT.0[5 + 2 * core] = lo;
            GDT.0[5 + 2 * core + 1] = hi;
        }
    }
}

pub fn gdt_ptr_addr() -> u64 {
    unsafe { &raw const GDT_PTR as *const GdtPtr as u64 }
}
static mut GDT_PTR: GdtPtr = GdtPtr { limit: 0, base: 0 };

/// 6-byte (limit + 32-bit base) GDT descriptor for the 32-bit AP trampoline.
#[repr(C, packed)]
pub struct GdtPtr32 {
    limit: u16,
    base: u32,
}
static mut GDT_PTR32: GdtPtr32 = GdtPtr32 { limit: 0, base: 0 };

pub fn gdt_32ptr_addr() -> u64 {
    unsafe {
        let b = &mut *core::ptr::addr_of_mut!(GDT_PTR32);
        b.limit = (core::mem::size_of::<Gdt>() - 1) as u16;
        b.base = (&raw const GDT as u64) as u32;
        b as *const GdtPtr32 as u64
    }
}

/// Copy the whole kernel GDT to `dst` and return the address of a 6-byte
/// descriptor (limit+32-bit base) that points at it. Used by the AP trampoline,
/// which must run on the FULL GDT (it contains the per-core TSS descriptors that
/// `ltr` needs) — not a 3-entry mini-GDT.
pub fn copy_gdt_to(dst: u64) -> u64 {
    unsafe {
        let src = &raw const GDT as *const u8;
        let n = core::mem::size_of::<Gdt>();
        core::ptr::copy_nonoverlapping(src, dst as *mut u8, n);
        // 6-byte descriptor right after the GDT image.
        let desc = (dst + n as u64 + 15) & !0xF;
        core::ptr::write_unaligned(desc as *mut u16, (n - 1) as u16);
        core::ptr::write_unaligned((desc + 2) as *mut u32, dst as u32);
        desc
    }
}

/// Switch the CURRENT cpu (an AP running 64-bit on the trampoline's mini-GDT)
/// onto the permanent kernel GDT and reload CS=0x08, KDATA=0x10. The IDT must
/// already be loaded (so a transient #GP/#PF is caught, not a triple fault).
pub fn adopt_kernel_gdt() {
    unsafe {
        let mut ptr = GdtPtr { limit: 0, base: 0 };
        ptr.limit = (core::mem::size_of::<Gdt>() - 1) as u16;
        ptr.base = &raw const GDT as u64;
        asm!("lgdt [{}]", in(reg) &ptr, options(readonly, nostack, preserves_flags));
        // The trampoline entered 64-bit on 0x08/0x10 with descriptors byte-identical
        // to the kernel GDT's 0x08/0x10, so CS/DS/SS stay valid after this swap —
        // no far return / CS reload needed (portable across CPUs).
    }
}

fn load_gdt() {
    unsafe {
        GDT_PTR.limit = (core::mem::size_of::<Gdt>() - 1) as u16;
        GDT_PTR.base = &raw const GDT as u64;
        let ptr = GdtPtr { limit: GDT_PTR.limit, base: GDT_PTR.base };
        asm!("lgdt [{}]", in(reg) &ptr, options(readonly, nostack, preserves_flags));
        asm!(
            "mov ax, 0x10",
            "mov ds, ax",
            "mov es, ax",
            "mov ss, ax",
            "mov fs, ax",
            "mov gs, ax",
            out("ax") _,
            options(nostack, preserves_flags),
        );
    }
}

/// BSP init: build the shared GDT, load it, set TSS0.rsp0 to the boot kernel
/// stack and load the task register with core 0's TSS selector.
pub fn init() {
    let core = 0usize;
    let kstack_top = unsafe { (&raw const KERNEL_STACK as u64) + 32768 };
    build_gdt();
    unsafe { wr_u64(tss_base_for(core) + 4, kstack_top) };
    load_gdt();
    unsafe {
        asm!(
            "mov ax, {sel:x}",
            "ltr ax",
            sel = in(reg) tss_sel(core),
            out("ax") _,
            options(nostack, preserves_flags),
        );
    }
}

/// AP init: set this core's TSS.rsp0 and load this core's TSS selector. The
/// trampoline already loaded the shared GDT, so no `lgdt`/CS reload is needed
/// (which would fault on a freshly-brought-up core).
pub fn reload_for_cpu(core: usize, rsp0: u64) {
    set_rsp0_for(core, rsp0);
    load_tr(core);
}

/// Set `core`'s TSS.rsp0 (kernel stack used on ring3 traps on that core).
#[inline]
pub fn set_rsp0_for(core: usize, rsp0: u64) {
    unsafe { wr_u64(tss_base_for(core & (MAX_CPUS - 1)) + 4, rsp0) };
}

/// Load `core`'s TSS into the task register on the current CPU.
#[inline]
pub fn load_tr(core: usize) {
    unsafe {
        asm!(
            "mov ax, {sel:x}",
            "ltr ax",
            sel = in(reg) tss_sel(core & (MAX_CPUS - 1)),
            out("ax") _,
            options(nostack, preserves_flags),
        );
    }
}
