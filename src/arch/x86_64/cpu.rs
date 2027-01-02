//! CPU helpers: interrupt enable/disable and RFLAGS inspection.

use core::arch::asm;
use core::sync::atomic::Ordering;

/// True once CR4.FSGSBASE was enabled on this CPU (seL4 CONFIG_FSGSBASE_INST).
pub static FSGSBASE_ENABLED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

#[inline]
pub fn fsgsbase_enabled() -> bool {
    FSGSBASE_ENABLED.load(Ordering::Relaxed)
}

#[inline]
pub fn enable_interrupts() {
    unsafe { asm!("sti", options(nomem, nostack)) }
}

#[inline]
pub fn disable_interrupts() {
    unsafe { asm!("cli", options(nomem, nostack)) }
}

#[inline]
pub fn interrupts_enabled() -> bool {
    let f: u64;
    unsafe { asm!("pushfq; pop {}", out(reg) f, options(nomem, nostack)) };
    f & (1 << 9) != 0
}

/// Raw CPUID leaf/subleaf -> (eax, ebx, ecx, edx).
#[inline]
pub fn cpuid(leaf: u32, sub: u32) -> (u32, u32, u32, u32) {
    let mut b: u32 = 0;
    let a: u32; let c: u32; let d: u32;
    unsafe {
        asm!(
            "push rbx",
            "cpuid",
            "mov [{p}], ebx",
            "pop rbx",
            p = in(reg) &mut b as *mut u32,
            inout("eax") leaf => a,
            inout("ecx") sub => c,
            out("edx") d,
            options(nostack),
        );
    }
    (a, b, c, d)
}

/// Number of logical CPUs from CPUID topology leaves (leaf 0x1f, else 0xb),
/// encoded as (logical_per_package, bsp_initial_apic_id). Fallback for when the
/// ACPI MADT is unavailable (e.g. overwritten by a large initrd at the top of
/// RAM in qemu microvm).
pub fn cpuid_topology() -> (usize, u8) {
    let leaf = if cpuid(0, 0).0 >= 0x1f { 0x1f } else { 0xb };
    // Walk the topology subleaves (SMT -> core -> package...). Each valid level
    // reports the number of logical processors at that level in EBX[15:0]; the
    // LAST valid level is the package-wide logical CPU count (Linux/seL4 do the
    // same). A level with type 0 (invalid) or count 0 ends the walk.
    let mut total = 0usize;
    let mut sub = 0u32;
    loop {
        let (_, b, c, _) = cpuid(leaf, sub);
        let level_type = (c >> 8) & 0xff;
        let ncpus = (b & 0xffff) as usize;
        if ncpus == 0 || level_type == 0 { break; }
        total = ncpus;
        sub += 1;
        if sub > 6 { break; }
    }
    if total == 0 { total = 1; }
    let bsp_apic = (cpuid(1, 0).1 >> 24) as u8;
    (total, bsp_apic)
}

/// Enable the FPU/SSE for kernel and user mode: CR0.MP=1, CR0.NE=1 (native #MF),
/// CR0.EM=0, CR0.TS=0, CR4.OSFXSR=1, CR4.OSXMMEXCPT=1. Required before any
/// `fxsave`/`fxrstor` (per-task FPU context) or SSE instruction. Safe to call on
/// every CPU (BSP at boot, each AP in setup).
/// CPUID leaf 7 subleaf 0: (EBX, ECX) feature bits (SMEP SMAP UMIP ...).
#[inline]
fn cpuid7_ebx_ecx() -> (u32, u32) {
    let (ebx, ecx): (u32, u32);
    unsafe {
        asm!(
            "push rbx",
            "cpuid",
            "mov {ebx_out:e}, ebx",
            "pop rbx",
            inout("eax") 7u32 => _,
            inout("ecx") 0u32 => ecx,
            ebx_out = out(reg) ebx,
            out("edx") _,
            options(nomem, nostack),
        );
    }
    (ebx, ecx)
}

#[inline]
pub fn enable_fpu() {
    unsafe {
        let mut cr0: u64;
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack));
        cr0 &= !(1 << 2);  // EM = 0 (no x87 emulation, use real FPU)
        cr0 &= !(1 << 3);  // TS = 0 (no lazy switch)
        cr0 |= 1 << 1;     // MP = 1 (monitor coprocessor)
        cr0 |= 1 << 5;     // NE = 1 (native FPU errors via #MF)
        asm!("mov cr0, {}", in(reg) cr0, options(nomem, nostack));
        let mut cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
        cr4 |= 1 << 9;     // OSFXSR: enable FXSAVE/FXRSTOR + SSE in user mode
        cr4 |= 1 << 10;    // OSXMMEXCPT: enable SSE exceptions
        // PGE: global pages — kernel (identity map + LAPIC) TLB entries survive
        // a CR3 reload. Gated on CPUID (all x86-64 have it; has_pge used for log).
        cr4 |= 1 << 7;
        // PCIDE (bit 17): enable PCID tagging so each task's user TLB entries can
        // survive a CR3 write (CR3.NOFLUSH). Requires CR4.PGE=1 (set above) and
        // CPUID.1:ECX[17]. Without this a CR3 write flushes the whole TLB and a
        // switch re-walks every user page — the dominant per-switch cost we
        // measured (seL4, which uses PCID, writes CR3 for free: 690 vs 690).
        // seL4 CONFIG_SUPPORT_PCID requires INVPCID too (head.S pcid_check
        // then invpcid_check): without INVPCID there is no way to invalidate
        // one PCID without flushing everything, so do not enable PCIDE.
        let invpcid_ok = has_invpcid();
        if has_pcid() && invpcid_ok {
            cr4 |= 1 << 17;
        }
        // XSAVE/AVX: set CR4.OSXSAVE (bit 18) and XCR0 = x87|SSE|AVX (0x7) when
        // the CPU supports XSAVE/OSXSAVE/AVX. This makes `xgetbv` legal (glibc's
        // rtld probes it when OSXSAVE is advertised) and lets task switches save
        // the full YMM state via XSAVE/XRSTOR.
        let xsave_ok = has_xsave();
        if xsave_ok {
            cr4 |= 1 << 18; // OSXSAVE
        }
        // EFER.NXE (bit 11): required before any PTE has bit 63 set. Every data
        // page mapped by the kernel carries PTE_NX unless EXEC was requested.
        {
            let mut lo: u32; let mut hi: u32;
            asm!("rdmsr", in("ecx") 0xC0000080u32, out("eax") lo, out("edx") hi, options(nostack));
            let mut efer = ((hi as u64) << 32) | lo as u64;
            efer |= 1 << 11;
            asm!("wrmsr", in("ecx") 0xC0000080u32, in("eax") efer as u32, in("edx") (efer >> 32) as u32, options(nostack));
        }
        // CPU security hardening (seL4-style): SMEP (CPUID.7.0:EBX[7]) stops
        // ring-0 from executing user pages; SMAP (EBX[20]) stops ring-0 from
        // touching user pages without STAC; UMIP (ECX[11]) blocks SGDT/SIDT and
        // friends in ring 3; CR0.WP enforces read-only pages in ring 0.
        // FSGSBASE (EBX[0]): CR4.FSGSBASE enables user wrfsbase/rdgsbase and
        // mirrors seL4 CONFIG_FSGSBASE_INST (reference x86_64 config).
        let fsgsbase_ok;
        {
            let (ebx7, ecx7) = cpuid7_ebx_ecx();
            if ebx7 & (1 << 7) != 0 { cr4 |= 1 << 20; }  // SMEP
            if ebx7 & (1 << 20) != 0 { cr4 |= 1 << 21; } // SMAP
            if ecx7 & (1 << 11) != 0 { cr4 |= 1 << 11; } // UMIP
            fsgsbase_ok = ebx7 & 1 != 0;
            if fsgsbase_ok { cr4 |= 1 << 16; }           // FSGSBASE
            cr0 |= 1 << 16; // CR0.WP
            asm!("mov cr0, {}", in(reg) cr0, options(nomem, nostack));
        }
        // Write CR4 only after all feature bits (OSFXSR/OSXMMEXCPT/PGE/PCIDE/
        // OSXSAVE/SMEP/SMAP/UMIP) are accumulated: the earlier write dropped the
        // security bits (found by the unused-assignment warning).
        asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack));
        if xsave_ok {
            // xsetbv: XCR0 = x87 (bit0) | SSE (bit1) | AVX (bit2).
            let lo: u32 = 0x7;
            let hi: u32 = 0;
            asm!("xsetbv", in("ecx") 0u32, in("eax") lo, in("edx") hi, options(nostack));
        }
        XSAVE_ENABLED.store(xsave_ok, Ordering::Relaxed);
        FSGSBASE_ENABLED.store(fsgsbase_ok, Ordering::Relaxed);
        // Cache capability results so hot paths never run CPUID (a VM-exit under
        // KVM). PCID is on iff we set CR4.PCIDE above (pcid && invpcid).
        PCID_ENABLED.store(has_pcid() && invpcid_ok, Ordering::Relaxed);
        INVPCID_ENABLED.store(invpcid_ok, Ordering::Relaxed);
    }
}

/// This CPU's local APIC id (via CPUID leaf 1, EBX[31:24]).
#[inline]
pub fn lapic_id() -> u8 {
    // CPUID writes EBX, which LLVM reserves and may hold live values in. Save and
    // restore rbx in the asm text itself and stash the id straight to memory.
    let mut out_id: u32 = 0;
    unsafe {
        asm!(
            "push rbx",
            "cpuid",
            "mov [{p}], ebx",
            "pop rbx",
            p = in(reg) &mut out_id as *mut u32,
            inout("eax") 1u32 => _,
            inout("ecx") 0u32 => _,
            out("edx") _,
        );
    }
    ((out_id >> 24) & 0xff) as u8
}

/// True if the CPU supports PGE (CR4.PGE, global pages): CPUID.1:EDX[13].
#[inline]
pub fn has_pge() -> bool {
    let edx: u32;
    unsafe {
        asm!(
            "push rbx",
            "cpuid",
            "pop rbx",
            inout("eax") 1u32 => _,
            inout("ecx") 0u32 => _,
            out("edx") edx,
        );
    }
    edx & (1 << 13) != 0
}

/// True if the CPU supports PCID (CR4.PCIDE): CPUID.1:ECX[17].
#[inline]
pub fn has_pcid() -> bool {
    let ecx: u32;
    unsafe {
        asm!(
            "push rbx",
            "cpuid",
            "pop rbx",
            inout("eax") 1u32 => _,
            out("ecx") ecx,
            out("edx") _,
        );
    }
    ecx & (1 << 17) != 0
}

/// Cached result of PCID enablement (set once in `enable_fpu`). Hot paths read
/// this instead of executing CPUID, which is a VM-exit under virtualisation
/// (~1000s of cycles — fatal if paid on every context switch).
pub static PCID_ENABLED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// True if the CPU supports XSAVE + AVX: CPUID.1:ECX[26] and [28].
/// Note: CPUID.1:ECX[27] (OSXSAVE) is only set by hardware AFTER the OS sets
/// CR4.OSXSAVE, so it must not be required before enabling it.
#[inline]
pub fn has_xsave() -> bool {
    let ecx: u32;
    unsafe {
        asm!(
            "push rbx",
            "cpuid",
            "pop rbx",
            inout("eax") 1u32 => _,
            inout("ecx") 0u32 => ecx,
            out("edx") _,
        );
    }
    ecx & (1 << 26) != 0 && ecx & (1 << 28) != 0
}

/// True if XSAVE/AVX state is enabled (CR4.OSXSAVE set + XCR0 = x87|SSE|AVX).
/// When set, task switches use XSAVE/XRSTOR (saving YMM0-15) instead of
/// FXSAVE/FXRSTOR. Set once per CPU in `enable_fpu`.
pub static XSAVE_ENABLED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Cached result of INVPCID support (set once in `enable_fpu`).
pub static INVPCID_ENABLED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Cached result of SYSCALL/SYSRET support (CPUID.8000_0001:EDX[11]). When set,
/// userland can use the `syscall` fastpath (`syscall_entry`) instead of `int
/// 0x80`; both dispatch to the same handler. `int 0x80` is a VM-exit under KVM
/// (~500+ cycles) while `syscall` is not, so this is the single biggest win.
pub static SYSCALL_ENABLED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// True if the CPU supports SYSCALL/SYSRET in 64-bit mode: CPUID.8000_0001:EDX[11].
#[inline]
pub fn has_syscall() -> bool {
    let edx: u32;
    unsafe {
        asm!(
            "push rbx",
            "cpuid",
            "pop rbx",
            inout("eax") 0x8000_0001u32 => _,
            inout("ecx") 0u32 => _,
            out("edx") edx,
        );
    }
    edx & (1 << 11) != 0
}

/// Program IA32_STAR/LSTAR/FMASK so `syscall` enters `syscall_entry` in ring 0
/// with the kernel CS/SS, and returns via `sysretq` to the user CS/SS.
///
/// SYSCALL: CS = STAR[47:32], SS = STAR[47:32]+8  -> need 0x08 (KCODE), 0x10 (KDATA)
/// SYSRET (REX.W): CS = STAR[63:48]+16, SS = STAR[63:48]+8, RPL3 forced.
///   Need CS=0x20 (UCODE), SS=0x18 (UDATA)  =>  STAR[63:48] = 0x10
///   (then CS=0x10+16=0x20, SS=0x10+8=0x18 — the standard Linux convention).
/// FMASK clears IF(9)|TF(8)|DF(10)|NT(14)|AC(18) on entry; the stub re-enables
/// IF after saving state.
#[inline]
pub unsafe fn init_syscall_msrs(entry: u64) {
    // Enable EFER.SCE (bit 0, System Call Extensions) — REQUIRED for `syscall`/
    // `sysret` to be legal in 64-bit mode; without it `syscall` raises #GP.
    let mut lo: u32; let mut hi: u32;
    asm!("rdmsr", in("ecx") 0xC0000080u32, out("eax") lo, out("edx") hi, options(nostack));
    let mut cur = ((hi as u64) << 32) | lo as u64;
    cur |= 1; // SCE
    asm!("wrmsr", in("ecx") 0xC0000080u32, in("eax") cur as u32, in("edx") (cur >> 32) as u32, options(nostack));

    // STAR = (SYSRET basis 0x13 << 48) | (SYSCALL basis 0x08 << 32)
    // SYSRET (REX.W) loads CS = basis+16, SS = basis+8. AMD does NOT force RPL3
    // on SS (Intel does), so the basis must itself carry the RPL3 bits:
    // 0x13 + 16 = 0x23 (UCODE|3) and 0x13 + 8 = 0x1b (UDATA|3). Using 0x10
    // loads SS=0x18 (RPL0) on AMD, and the next interrupt's iretq to CPL3
    // then faults with #GP(err=0x18).
    let star: u64 = (0x13u64 << 48) | (0x08u64 << 32);
    asm!("wrmsr", in("ecx") 0xC0000081u32, in("eax") star as u32, in("edx") (star >> 32) as u32, options(nostack));
    // LSTAR = entry RIP
    asm!("wrmsr", in("ecx") 0xC0000082u32, in("eax") entry as u32, in("edx") (entry >> 32) as u32, options(nostack));
    // FMASK = clear IF | TF | DF | NT | AC on entry
    let fmask: u32 = (1 << 9) | (1 << 8) | (1 << 10) | (1 << 14) | (1 << 18);
    asm!("wrmsr", in("ecx") 0xC0000084u32, in("eax") fmask, in("edx") 0u32, options(nostack));
}

/// seL4 `vcpu_restore_host_msrs` / `init_syscall_msrs`: restore the kernel's
/// fixed STAR/LSTAR/FMASK after a VM-exit (no saved host state needed).
#[inline]
pub unsafe fn restore_host_syscall_msrs() {
    extern "C" { fn syscall_entry(); }
    // Same fixed values as init_syscall_msrs, without touching EFER.
    let star: u64 = (0x13u64 << 48) | (0x08u64 << 32);
    asm!("wrmsr", in("ecx") 0xC0000081u32, in("eax") star as u32, in("edx") (star >> 32) as u32, options(nostack));
    let entry = syscall_entry as *const () as u64;
    asm!("wrmsr", in("ecx") 0xC0000082u32, in("eax") entry as u32, in("edx") (entry >> 32) as u32, options(nostack));
    let fmask: u32 = (1 << 9) | (1 << 8) | (1 << 10) | (1 << 14) | (1 << 18);
    asm!("wrmsr", in("ecx") 0xC0000084u32, in("eax") fmask, in("edx") 0u32, options(nostack));
}

/// True if the CPU supports INVPCID: CPUID.7.0:EBX[10].
#[inline]
pub fn has_invpcid() -> bool {
    let mut out: u32 = 0;
    unsafe {
        asm!(
            "push rbx",
            "cpuid",
            "mov [{p}], ebx",
            "pop rbx",
            p = in(reg) &mut out as *mut u32,
            inout("eax") 7u32 => _, inout("ecx") 0u32 => _,
            out("edx") _,
        );
    }
    out & (1 << 10) != 0
}

/// CPU vendor + family/model/stepping (CPUID leaf 0 and 1), for identifying the
/// exact CPU model in logs (needed to reproduce CPU-specific bugs on a fixed
/// QEMU model). Returns (vendor[12 bytes packed as u32x3], eax_signature).
pub fn cpu_identity() -> ([u8; 12], u32) {
    let mut vb = [0u8; 12];
    let mut sig: u32 = 0;
    unsafe {
        // Leaf 0: max leaf in EAX, vendor string in EBX, EDX, ECX.
        // Never use ebx/ecx/edx as address registers here: cpuid clobbers them.
        let mut b = 0u32; let mut d = 0u32; let mut c = 0u32;
        asm!(
            "push rbx",
            "cpuid",
            "mov {bb:e}, ebx",
            "pop rbx",
            inout("eax") 0u32 => _,
            bb = out(reg) b, out("edx") d, out("ecx") c,
        );
        vb[0..4].copy_from_slice(&b.to_le_bytes());
        vb[4..8].copy_from_slice(&d.to_le_bytes());
        vb[8..12].copy_from_slice(&c.to_le_bytes());
        // Leaf 1: EAX has family/model/stepping.
        asm!(
            "push rbx",
            "cpuid",
            "pop rbx",
            inout("eax") 1u32 => sig,
            inout("ecx") 0u32 => _,
            out("edx") _,
        );
    }
    (vb, sig)
}


/// Best-effort TSC frequency in Hz via CPUID leaves 0x15/0x16, cached once.
/// When the CPU reports neither leaf (e.g. KVM guests with CPUID.15/16 zero),
/// fall back to a PIT-measured calibration (seL4 `tsc_mhz_from_pit`), then a
/// nominal 1 GHz only if that fails too.
static TSC_HZ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Set the calibrated TSC frequency (from the PIT measurement at boot).
#[allow(dead_code)]
pub fn set_tsc_hz(hz: u64) {
    if hz != 0 { TSC_HZ.store(hz, Ordering::Relaxed); }
}
pub fn tsc_hz() -> u64 {
    let cached = TSC_HZ.load(Ordering::Relaxed);
    if cached != 0 { return cached; }
    let (mut a, mut b, mut c, _d): (u32, u32, u32, u32);
    unsafe {
        asm!("push rbx", "cpuid", "mov {ebx:e}, ebx", "pop rbx",
            inout("eax") 0x15u32 => a, inout("ecx") 0u32 => c,
            ebx = out(reg) b, out("edx") _);
    }
    let mut hz = 0u64;
    if a != 0 && b != 0 && c != 0 {
        hz = (c as u64) * (b as u64) / (a as u64);
    }
    if hz == 0 {
        unsafe {
            asm!("push rbx", "cpuid", "mov {ebx:e}, ebx", "pop rbx",
                inout("eax") 0x16u32 => a, inout("ecx") 0u32 => _,
                ebx = out(reg) _, out("edx") _);
        }
        let mhz = a & 0xffff;
        if mhz != 0 { hz = (mhz as u64) * 1_000_000; }
    }
    if hz == 0 {
        // seL4 tsc_init fallback: measure against the PIT wraparound interval.
        hz = crate::timer::calibrate_tsc_hz();
    }
    if hz == 0 { hz = 1_000_000_000; }
    TSC_HZ.store(hz, Ordering::Relaxed);
    hz
}
