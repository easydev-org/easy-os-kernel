//! SMP support with real AP (application processor) bring-up.
//!
//! BSP flow: enumerate CPUs via ACPI (acpi.rs); map + enable the LAPIC; copy the
//! trampoline (trampoline.S) to 0x8000 with the BSP CR3, 64-bit ap_main entry and
//! a stack; then INIT-SIPI-SIPI each AP's LAPIC id. Each AP enters long mode on
//! the BSP page tables and runs ap_main, which counts itself in.
#![allow(dead_code)]

use crate::paging;
use crate::sync::SyncCell;
use core::sync::atomic::{AtomicUsize, Ordering};

pub const APIC_BASE: u64 = 0xfee0_0000;

// Per-AP stack region: each AP gets 16 KiB, based near 0x9_0000 (identity mapped,
// below 1 MiB). AP stacks grow downward from these tops.
// Per-AP kernel stacks live in BSS (guaranteed reserved, not handed to the PMM).
const AP_STACK_SIZE: u64 = 0x4000;
#[repr(C, align(16))]
struct ApStack([u8; AP_STACK_SIZE as usize]);
/// AP boot stacks; address referenced by the trampoline asm, each core owns
/// its own slot.
static AP_STACKS: SyncCell<[ApStack; 8]> = SyncCell::new([const { ApStack([0; AP_STACK_SIZE as usize]) }; 8]);

fn ap_stack_top(core: usize) -> u64 {
    unsafe { (&raw const (*AP_STACKS.get())[core & 7] as u64) + AP_STACK_SIZE }
}
/// Top of `core`'s static kernel stack (per-CPU trap stack for APs).
#[inline]
pub fn ap_stack_top_pub(core: usize) -> u64 { ap_stack_top(core) }

pub const MAX_CPUS: usize = 8;
/// BootInfo numNodes (seL4 CONFIG_MAX_NUM_NODES): 1 in a UP build, else the
/// maximum supported nodes. UP builds expose one SchedControl cap and never
/// bring up APs.
pub const NUM_NODES: usize = if cfg!(easyos_up) { 1 } else { MAX_CPUS };

pub static AP_COUNT: AtomicUsize = AtomicUsize::new(0);
static AP_ID_BITS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static BSP_ID: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
// Core index 0 is the BSP; APs take 1,2,... Distinct-core counters live here.
/// Cache-line-padded wrapper: each element on its own 64-byte line so per-core
/// counters don't false-share (a major multi-core cost we measured).
#[repr(C, align(64))]
pub struct Pad64<T>(pub T);
pub static CORE_WORK: [Pad64<core::sync::atomic::AtomicU64>; MAX_CPUS] = [
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
];
pub static TICKS: [Pad64<core::sync::atomic::AtomicU64>; MAX_CPUS] = [
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
];
pub static AP_STAGE: [Pad64<core::sync::atomic::AtomicU64>; MAX_CPUS] = [
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
];
/// Set by the BSP after bring_up; APs wait for it before touching shared TASKS.
pub static AP_GO: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Gate: the BSP sets this after all APs are up and the trampoline page is no
/// longer being rewritten. An AP that took the handed-off task waits for it
/// before entering ring-3, so the ring-3 handoff runs in a quiescent state
/// (no concurrent trampoline placement / IPIs) — portable across CPU timings.

pub fn lapic_eoi() { unsafe { lapic_wr(0xB0, 0) }; }

/// This CPU's core index (0 = BSP). Derived from the Task Register, which each
/// core loads with its own TSS selector `(5 + 2*core)*8` — reliable on every core
/// (CPUID/LAPIC-id are not consistent here). Falls back to 0 if unmapped.
#[inline]
/// This CPU's core index for the MAIN (BSP) scheduler. The BSP is always core 0.
/// APs never call this in a scheduling path — they carry their core index in a
/// register (passed by the trampoline). Keeping this a constant 0 gives a
/// correct, race-free single-scheduler BSP while APs run their own per-core work
/// loops keyed by that register. (A full per-CPU scheduler would derive this from
/// GS/TR; deferred.)
pub fn this_cpu() -> usize {
    #[cfg(easyos_up)]
    { 0 }
    #[cfg(not(easyos_up))]
    {
        let core: u64;
        unsafe { core::arch::asm!("mov {0}, gs:[0]", out(reg) core, options(nostack, readonly, preserves_flags)) };
        (core as usize) & (MAX_CPUS - 1)
    }
}

pub fn bump_core_work(core: usize) {
    CORE_WORK[core & (MAX_CPUS - 1)].0.fetch_add(1, Ordering::Relaxed);
}

/// Number of online cores (BSP + APs that reached their scheduler loop).
pub fn online_cores() -> usize { 1 + AP_COUNT.load(Ordering::SeqCst) }

/// True when the CPU has the TSC-deadline timer (CPUID.1:ECX[24]) and the
/// local APIC is memory mapped (seL4 `x86KSapicRatio == 0` / TSC_DEADLINE mode).
pub fn tsc_deadline_ok() -> bool {
    if !LAPIC_READY.load(Ordering::Relaxed) { return false; }
    let (_, _, ecx, _) = crate::cpu::cpuid(1, 0);
    (ecx & (1 << 24)) != 0
}

/// seL4 `apic_init` with TSC-deadline: one-shot mode (LVT timer mode 2) on
/// `vec`; the deadline is programmed via IA32_TSC_DEADLINE (MSR 0x6e0).
pub fn enable_lapic_timer(vec: u32) {
    if tsc_deadline_ok() {
        unsafe {
            // LVT timer: mode 2 (TSC-deadline, one-shot), unmasked.
            lapic_wr(0x320, (2 << 17) | (vec & 0xff));
            // Arm a 10 ms safety deadline; schedule()/setNextInterrupt
            // reprograms it to the actual scheduling deadline.
            wrmsr(0x6e0, crate::arch::counter() + 10_000_000);
        }
        return;
    }
    // No TSC-deadline: periodic LAPIC timer at ~100 Hz (fallback).
    unsafe {
        lapic_wr(0x3E0, 0xB); // divide by 128
        lapic_wr(0x320, (1 << 17) | (vec & 0xff)); // periodic, vector
        lapic_wr(0x380, 160_000); // initial count (~10 ms)
    }
}

/// Periodic LAPIC timer (APs that do not run the MCS deadline path).
pub fn enable_lapic_timer_periodic(vec: u32) {
    unsafe {
        lapic_wr(0x3E0, 0xB); // divide by 128
        lapic_wr(0x320, (1 << 17) | (vec & 0xff)); // periodic, vector
        lapic_wr(0x380, 160_000); // initial count (~10 ms)
    }
}

/// seL4 `setDeadline(deadline)`: program the local APIC one-shot timer for an
/// absolute TSC deadline (TSC_DEADLINE mode). Falls back to reloading the
/// periodic LAPIC count for CPUs without TSC-deadline.
pub fn set_deadline_ticks(counter_deadline: u64) {
    if tsc_deadline_ok() {
        unsafe { wrmsr(0x6e0, counter_deadline.max(1)); }
    }
}

extern "C" {
    static __trampoline_start: u8;
    static __trampoline_end: u8;
}

#[inline]
unsafe fn lapic_rd(off: u64) -> u32 {
    // seL4 PPTR_APIC = KDEV_BASE (PCD+WT global page in the kernel page table).
    core::ptr::read_volatile((crate::arch::x86_64::paging::PPTR_APIC + off) as *const u32)
}
#[inline]
unsafe fn lapic_wr(off: u64, v: u32) {
    core::ptr::write_volatile((crate::arch::x86_64::paging::PPTR_APIC + off) as *mut u32, v);
}
#[inline]
unsafe fn wrmsr(msr: u32, v: u64) {
    let (lo, hi) = (v as u32, (v >> 32) as u32);
    core::arch::asm!("wrmsr", in("ecx") msr, in("eax") lo, in("edx") hi, options(nostack));
}
#[inline]
unsafe fn rdmsr(msr: u32) -> u64 {
    let (lo, hi): (u32, u32);
    core::arch::asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nostack));
    ((hi as u64) << 32) | lo as u64
}

pub fn map_lapic() {
    // seL4 maps the LAPIC page at PPTR_APIC in the KDEV window (global_root
    // installs it at KDEV_BASE); nothing to do per-VSpace.
    let _ = crate::arch::x86_64::paging::map_mmio_global(APIC_BASE);
}

pub fn enable_lapic() {
    LAPIC_READY.store(true, Ordering::SeqCst);
    unsafe {
        let mut b = rdmsr(0x1B);
        b = (b & !0xFFFF_F000) | (APIC_BASE & 0xFFFF_F000);
        b |= 1 << 11;
        wrmsr(0x1B, b);
        lapic_wr(0xF0, 0x1FF);
    }
    // Publish the BSP's APIC id too: send_resched_ipi(0) / shootdown IPIs read
    // APIC_OF_CORE[0]; leaving it 0xff silently dropped every IPI aimed at the
    // BSP, so a waiter woken on an AP core (e.g. the notification timer ISR on
    // CPU 1) never ran on its affinity core 0.
    let id = unsafe { ((lapic_rd(0x20) >> 24) & 0xff) as u8 };
    crate::percpu::APIC_OF_CORE[0].store(id, Ordering::Relaxed);
}

/// Enable the local APIC on an application processor and publish its APIC id
/// in `APIC_OF_CORE` so IPIs (reschedule, TLB shootdown) can target it. Without
/// this the AP's LAPIC timer never fires and `hlt` in the idle loop is never
/// woken.
pub fn enable_lapic_ap(core: usize) {
    unsafe {
        let mut b = rdmsr(0x1B);
        b = (b & !0xFFFF_F000) | (APIC_BASE & 0xFFFF_F000);
        b |= 1 << 11;
        wrmsr(0x1B, b);
        lapic_wr(0xF0, 0x1FF);
    }
    let id = unsafe { ((lapic_rd(0x20) >> 24) & 0xff) as u8 };
    crate::percpu::APIC_OF_CORE[core & (MAX_CPUS - 1)].store(id, Ordering::Relaxed);
}

pub fn apic_id_from_lapic() -> Option<u8> {
    unsafe { Some(((lapic_rd(0x20) >> 24) & 0xff) as u8) }
}

/// Vector of the TLB shootdown IPI: fixed-IPI handler flushes the current
/// address space's non-global TLB entries (seL4 x86 TLB shootdown analogue).
pub const TLB_SHOOTDOWN_VEC: u32 = 0x30;

/// True once BSP has mapped/enabled its LAPIC (IPIs usable).
pub static LAPIC_READY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// True once at least one AP reached its scheduler loop.
pub static AP_READY_ANY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Per-CPU TLB shootdown argument (seL4 `ipi_remote_call` args: type, asid,
/// vaddr). 0 asid = "flush this core's current address space" (used by the
/// FPU-release / stall IPIs that share vector 0x30); a non-zero asid is a
/// target PCID to invalidate with INVPCID (seL4 `invalidateLocalPCID`).
static SHOOTDOWN_TYPE: [Pad64<core::sync::atomic::AtomicU64>; MAX_CPUS] = [
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
];
static SHOOTDOWN_ASID: [Pad64<core::sync::atomic::AtomicU64>; MAX_CPUS] = [
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
];
static SHOOTDOWN_VADDR: [Pad64<core::sync::atomic::AtomicU64>; MAX_CPUS] = [
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
    const { Pad64(core::sync::atomic::AtomicU64::new(0)) }, const { Pad64(core::sync::atomic::AtomicU64::new(0)) },
];

/// Program the target's shootdown argument: (type, pcid, vaddr). seL4
/// `doRemoteInvalidatePCID(type, vaddr, asid, mask)`.
pub fn set_shootdown_arg(core: usize, typ: u64, pcid: u16, vaddr: u64) {
    let c = core & (MAX_CPUS - 1);
    SHOOTDOWN_TYPE[c].0.store(typ, Ordering::Relaxed);
    SHOOTDOWN_ASID[c].0.store(pcid as u64, Ordering::Relaxed);
    SHOOTDOWN_VADDR[c].0.store(vaddr, Ordering::Relaxed);
}

/// Consume this CPU's shootdown argument (called by the IPI handler).
/// Returns (type, pcid, vaddr); pcid == 0 means "flush current CR3".
pub fn take_shootdown_arg() -> (u64, u16, u64) {
    let c = crate::smp::this_cpu() & (MAX_CPUS - 1);
    let typ = SHOOTDOWN_TYPE[c].0.swap(0, Ordering::Relaxed);
    let asid = SHOOTDOWN_ASID[c].0.swap(0, Ordering::Relaxed) as u16;
    let va = SHOOTDOWN_VADDR[c].0.swap(0, Ordering::Relaxed);
    (typ, asid, va)
}

/// Send a TLB shootdown IPI to core `core` (with the argument already set by
/// `set_shootdown_arg`, or none for "flush current CR3"). No-op before
/// LAPIC/APs are ready (boot/early init).
pub fn send_tlb_shootdown(core: usize) {
    let apic = crate::percpu::APIC_OF_CORE[core & (MAX_CPUS - 1)].load(Ordering::Relaxed);
    if apic == 0xff { return; }
    if core != 0 && !AP_READY_ANY.load(Ordering::Relaxed) { return; }
    if LAPIC_READY.load(Ordering::Relaxed) {
        unsafe { send_ipi(apic, 0x000C_4000 | TLB_SHOOTDOWN_VEC) };
    }
}

/// seL4 `doRemoteInvalidatePCID` + send: set the target's (type, asid, vaddr)
/// and raise the shootdown IPI.
pub fn send_tlb_shootdown_pcid(core: usize, typ: u64, pcid: u16, vaddr: u64) {
    set_shootdown_arg(core, typ, pcid, vaddr);
    send_tlb_shootdown(core);
}

/// Vector of the reschedule IPI (cross-core wakeup): the target core runs the
/// scheduler when it returns to a safe point (seL4 `rescheduleRequired` IPI).
pub const RESCHED_VEC: u32 = 0x31;

/// Send a reschedule IPI to core `core` so it picks up newly enqueued work.
pub fn send_resched_ipi(core: usize) {
    if core >= MAX_CPUS { return; }
    let apic = crate::percpu::APIC_OF_CORE[core & (MAX_CPUS - 1)].load(Ordering::Relaxed);
    if apic == 0xff { return; }
    if core != 0 && !AP_READY_ANY.load(Ordering::Relaxed) { return; }
    if LAPIC_READY.load(Ordering::Relaxed) {
        unsafe { send_ipi(apic, 0x000C_4000 | RESCHED_VEC) };
    }
}

/// Per-CPU syscall fastpath state. In kernel mode GS base points at
/// `PERCPU[core]` and IA32_KERNEL_GS_BASE holds the user GS base; user mode has
/// the two swapped (seL4 SMP `swapgs` scheme), so every user entry/exit swaps
/// them and the kernel accesses its fields via the GS segment.
///   gs:[0]  core index            (this_cpu() reads this)
///   gs:[8]  syscall kernel RSP    (kernel stack top of the running task)
///   gs:[16] scratch: user RSP saved by the entry stub
///   gs:[24] current task's saved TrapFrame pointer (set on return_to_user)
///   gs:[32] scratch: user RDI saved by the entry stub
/// Per-CPU syscall state: each core writes its own slot (GS base points at it).
static PERCPU: SyncCell<[[u64; 8]; MAX_CPUS]> = SyncCell::new([[0; 8]; MAX_CPUS]);
/// UP (single-core) entry scratch: same layout as one `PERCPU` row, but a
/// fixed global address so the assembly entry/return path needs no GS base.
#[no_mangle]
pub static mut UP_PERCPU: [u64; 8] = [0; 8];

pub fn set_gs_core(core: usize) {
    let c = core & (MAX_CPUS - 1);
    unsafe {
        (*PERCPU.get())[c][0] = c as u64;
        let slot = (&raw const (*PERCPU.get())[c][0] as *const u64) as u64;
        let (lo, hi) = (slot as u32, (slot >> 32) as u32);
        // Null GS selector (base comes from the MSR, like seL4's x64_install_gdt).
        core::arch::asm!("xor eax, eax", "mov gs, ax", out("eax") _, options(nostack));
        #[cfg(not(easyos_up))]
        {
            // Kernel GS base = per-CPU area; user GS base (swapped in/out with
            // swapgs on every user entry/exit) lives in IA32_KERNEL_GS_BASE.
            core::arch::asm!("wrmsr", in("ecx") 0xC0000101u32, in("eax") lo, in("edx") hi, options(nostack));
            core::arch::asm!("wrmsr", in("ecx") 0xC0000102u32, in("eax") 0u32, in("edx") 0u32, options(nostack));
        }
        #[cfg(easyos_up)]
        {
            // UP: GS_BASE holds the user GS base directly; start at 0.
            let _ = (lo, hi);
            core::arch::asm!("wrmsr", in("ecx") 0xC0000101u32, in("eax") 0u32, in("edx") 0u32, options(nostack));
            core::arch::asm!("wrmsr", in("ecx") 0xC0000102u32, in("eax") 0u32, in("edx") 0u32, options(nostack));
        }
        crate::sched::reset_user_base_cache(c);
    }
}

/// Address of `core`'s gs:[8] syscall-RSP slot — the asm switch fastpath stores
/// the incoming task's kernel stack top here inline (no C call per switch).
#[inline]
pub fn gs_rsp_addr(core: usize) -> u64 {
    #[cfg(easyos_up)]
    { let _ = core; unsafe { &raw const UP_PERCPU[1] as u64 } }
    #[cfg(not(easyos_up))]
    { unsafe { &raw const (*PERCPU.get())[core & (MAX_CPUS - 1)][1] as u64 } }
}
/// Set gs:[24] = pointer to the current task's saved register frame (TrapFrame
/// layout). syscall_entry stores user registers directly there (seL4
/// currentThreadUserContext), avoiding a stack frame + copy.
#[inline]
pub fn set_gs_regs_ptr(core: usize, ptr: u64) {
    #[cfg(easyos_up)]
    { let _ = core; unsafe { UP_PERCPU[3] = ptr; } }
    #[cfg(not(easyos_up))]
    { unsafe { (*PERCPU.get())[core & (MAX_CPUS - 1)][3] = ptr; } }
}
/// Address of `core`'s gs:[24] currentThreadUserContext slot (asm fastpath
/// restore writes it directly).
#[inline]
pub fn gs_regs_addr(core: usize) -> *mut u64 {
    #[cfg(easyos_up)]
    { let _ = core; unsafe { &raw mut UP_PERCPU[3] } }
    #[cfg(not(easyos_up))]
    { unsafe { &raw mut (*PERCPU.get())[core & (MAX_CPUS - 1)][3] } }
}
/// Copy the trampoline to 0x8000 and write its fixed data slots.
/// Base of the first per-AP trampoline page. Each AP (core 1,2,...) gets its own
/// page at TRAMPOLINE_BASE + (core-1)*0x1000, so the BSP never rewrites a page
/// another AP is using — this eliminates the single-shared-page rewrite race
/// (a late AP reading a half-rewritten GDT copy -> triple fault).
const TRAMPOLINE_BASE: u64 = 0x8000;
const PAGE: u64 = 0x1000;

fn tramp_page(core: usize) -> u64 {
    // core is 1-based for APs; page 0 at 0x8000, page 1 at 0x9000, ...
    TRAMPOLINE_BASE + ((core - 1) as u64) * PAGE
}
fn tramp_vec(core: usize) -> u32 {
    ((TRAMPOLINE_BASE + ((core - 1) as u64) * PAGE) >> 12) as u32
}

/// Copy the relocatable trampoline into `base` and fill its fixed data slots.
fn place_trampoline_at(base: u64, cr3: u64, stack_top: u64) {
    unsafe {
        let s = &__trampoline_start as *const u8;
        let e = &__trampoline_end as *const u8;
        let len = e as usize - s as usize;
        let dst = crate::arch::pa_to_va(base) as *mut u8;
        core::ptr::copy_nonoverlapping(s, dst, len);
        // A copy of the REAL kernel GDT right after the trampoline code so the AP
        // enters 64-bit already on the kernel's selectors (CS=0x08). The GDT
        // image lives at base+0x400 and its lgdt descriptor at base+0x4B0.
        crate::gdt::copy_gdt_to(base + 0x400);
        // fixed slots the trampoline reads (see trampoline.S), base-relative.
        core::ptr::write_unaligned((crate::arch::pa_to_va(base) + 0x1F0) as *mut u64, cr3);
        core::ptr::write_unaligned((crate::arch::pa_to_va(base) + 0x1F8) as *mut u64, ap_main as *const () as usize as u64);
        core::ptr::write_unaligned((crate::arch::pa_to_va(base) + 0x1E0) as *mut u64, stack_top);
    }
}

#[no_mangle]
pub extern "C" fn ap_main() -> ! {
    crate::cpu::disable_interrupts();
    // Dedup by CPUID APIC id so a duplicate SIPI doesn't double-count AP_COUNT.
    let id = crate::cpu::lapic_id();
    let bit = 1u32 << (id & 31);
    if AP_ID_BITS.fetch_or(bit, Ordering::SeqCst) & bit != 0 {
        loop { unsafe { core::arch::asm!("hlt", options(nomem, nostack)) } }
    }
    let core = AP_COUNT.fetch_add(1, Ordering::SeqCst) + 1;
    if core >= MAX_CPUS { loop { unsafe { core::arch::asm!("hlt", options(nomem, nostack)) } } }
    crate::percpu::bump_work(core);
    // Full per-CPU setup, then the per-CPU scheduler loop. (IPIs are now
    // directed per-AP with per-AP trampoline pages, so bringing up one AP no
    // longer resets the others — the old broadcast-IPI flake is gone.)
    crate::gdt::adopt_kernel_gdt();
    crate::cpu::enable_fpu();
    crate::idt::reload();
    set_gs_core(core);
    enable_lapic_ap(core);
    // Program the syscall fastpath MSRs on this AP too (same entry).
    unsafe {
        if crate::cpu::SYSCALL_ENABLED.load(Ordering::Relaxed) {
            extern "C" { fn syscall_entry(); }
            crate::cpu::init_syscall_msrs(syscall_entry as *const () as u64);
        }
    }
    let stack_top = ap_stack_top(core);
    crate::gdt::set_rsp0_for(core, stack_top);
    crate::gdt::load_tr(core);
    crate::sched::ap_scheduler_loop(core);
}

unsafe fn send_ipi(apic_id: u8, cmd: u32) {
    lapic_wr(0x310, (apic_id as u32) << 24); // ICR high: destination
    lapic_wr(0x300, cmd);                    // ICR low: command
    let mut spins = 0u64;
    while lapic_rd(0x300) & (1 << 12) != 0 && spins < 50_000_000 {
        spins += 1;
        core::hint::spin_loop();
    }
}

unsafe fn delay() {
    // Intel MP spec: wait >= 10 ms after INIT-deassert before the SIPI, else an
    // AP may miss the start (causing intermittent boot failures). Busy-wait on
    // TSC for a generous ~20 ms (≈40M cycles at 2 GHz; more on faster hosts).
    let mut lo: u32; let mut hi: u32;
    core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nostack));
    let start = ((hi as u64) << 32) | lo as u64;
    loop {
        core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nostack));
        let now = ((hi as u64) << 32) | lo as u64;
        if now.wrapping_sub(start) > 60_000_000 { break; } // ~30ms @2GHz
    }
}

/// Bring up all APs in `ids` except `bsp_id`. Each AP gets its own stack.
pub fn bring_up(ids: &[u8], bsp_id: u8) -> usize {
    BSP_ID.store(bsp_id, Ordering::Relaxed);
    #[cfg(easyos_up)]
    { let _ = ids; return 0; }
    let cr3 = paging::read_cr3();
    // Phase 1: lay down EVERY AP's trampoline page up front. Pages are
    // per-AP/independent, so this can't disturb any running AP; doing all
    // placement before any SIPI also means an AP never starts while the BSP is
    // still writing pages (removes the single-page rewrite race entirely).
    let mut cores: [usize; 8] = [0; 8];
    let mut n = 0usize;
    let mut core_idx = 0usize;
    for &id in ids {
        if id == bsp_id { continue; }
        core_idx += 1;
        if core_idx >= MAX_CPUS { break; }
        cores[n] = core_idx;
        place_trampoline_at(tramp_page(core_idx), cr3, ap_stack_top(core_idx));
        n += 1;
    }
    // Phase 2: INIT each AP (assert/deassert with the spec-required delay).
    for k in 0..n {
        let id = apic_id_of(ids, bsp_id, cores[k]);
        unsafe {
            send_ipi(id, 0x0000_4500); // INIT assert
            delay();
            send_ipi(id, 0x0000_0500); // INIT deassert
            delay();
        }
    }
    // Phase 3: SIPI each AP, then wait (with retries) for it to check in.
    let mut sent = 0usize;
    for k in 0..n {
        let core = cores[k];
        let id = apic_id_of(ids, bsp_id, core);
        let vec = tramp_vec(core);
        let want = AP_COUNT.load(Ordering::SeqCst) + 1;
        let mut up = false;
        for attempt in 0..5 {
            unsafe { send_ipi(id, 0x0000_0600 | vec); }
            let mut lo: u32; let mut hi: u32;
            unsafe { core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nostack)); }
            let start = ((hi as u64) << 32) | lo as u64;
            loop {
                if AP_COUNT.load(Ordering::SeqCst) >= want { up = true; break; }
                unsafe { core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nostack)); }
                let now = ((hi as u64) << 32) | lo as u64;
                if now.wrapping_sub(start) > 300_000_000 { break; }
                core::hint::spin_loop();
            }
            if up { break; }
            if attempt < 4 {
                unsafe {
                    send_ipi(id, 0x0000_4500);
                    delay();
                    send_ipi(id, 0x0000_0500);
                    delay();
                }
            }
        }
        sent += 1;
    }
    sent
}

/// The k-th non-BSP APIC id (matches the core ordering in `bring_up`).
fn apic_id_of(ids: &[u8], bsp_id: u8, core: usize) -> u8 {
    let mut idx = 0usize;
    for &id in ids {
        if id == bsp_id { continue; }
        idx += 1;
        if idx == core { return id; }
    }
    0
}
