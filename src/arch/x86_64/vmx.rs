//! Stage 1a — Intel VMX probe (a falsifiable "can we do VT-x here?" experiment).
//!
//! This is a minimal, self-contained kernel-side probe. It does NOT yet expose
//! vCPU capabilities or run a real guest; it answers one question with hard
//! evidence: does this machine expose VT-x to us, and can we enter VMX root
//! operation?
//!
//! Sequence (mirrors the Intel SDM / seL4 `vcpu.c` / NOVA `vmx.cpp`):
//!   1. CPUID.1:ECX.VMX[bit 5]  — is VMX supported at all?
//!   2. IA32_FEATURE_CONTROL    — is VMXON enabled outside SMX? (set the lock bit if not)
//!   3. IA32_VMX_BASIC[30:0]    — the VMCS revision id (must be written into the VMXON region)
//!   4. CR4.VMXE = 1
//!   5. alloc a 4 KiB, 4 KiB-aligned VMXON region, zero it, write revision id
//!   6. VMXON [region]          — enter VMX root operation
//!   7. VMXOFF                  — leave it cleanly
//!
//! If step 6 succeeds we have proven the hardware + hypervisor-stack expose VT-x
//! to this kernel, which is the precondition for the whole Type-1 plan.

use crate::pmm;
use core::arch::asm;

const IA32_FEATURE_CONTROL: u32 = 0x3a;
const IA32_VMX_BASIC: u32 = 0x480;

fn cpuid(leaf: u32) -> (u32, u32, u32, u32) {
    let (eax, ebx, ecx, edx): (u32, u32, u32, u32);
    unsafe {
        // Save RBX: LLVM may keep live values in it, and CPUID clobbers it.
        asm!(
            "push rbx",
            "cpuid",
            "mov {ebx_out:e}, ebx",
            "pop rbx",
            inout("eax") leaf => eax,
            inout("ecx") 0u32 => ecx,
            ebx_out = out(reg) ebx,
            out("edx") edx,
        );
    }
    (eax, ebx, ecx, edx)
}

fn rdmsr(msr: u32) -> u64 {
    let (lo, hi): (u32, u32);
    unsafe {
        asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack));
    }
    ((hi as u64) << 32) | lo as u64
}

fn wrmsr(msr: u32, val: u64) {
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") val as u32,
            in("edx") (val >> 32) as u32,
            options(nomem, nostack),
        );
    }
}

/// Result of the probe, for the caller to log/pass().
pub struct Probe {
    pub cpuid_vmx: bool,
    pub feature_locked: bool,
    pub vmxon_enabled: bool,
    pub revision: u32,
    pub vmxon_ok: bool,
}

/// Run the VMX probe on the current core. Safe to call once early in boot.
pub fn probe() -> Probe {
    // 1. CPUID.1:ECX.VMX[5]
    let (_a, _b, ecx1, _d) = cpuid(1);
    let cpuid_vmx = (ecx1 & (1 << 5)) != 0;

    // If the CPU does not advertise VMX at all, do NOT touch IA32_FEATURE_CONTROL
    // or any VMX MSR (writing them without support faults). Report and bail.
    if !cpuid_vmx {
        return Probe { cpuid_vmx: false, feature_locked: false, vmxon_enabled: false, revision: 0, vmxon_ok: false };
    }

    // 2. IA32_FEATURE_CONTROL: bit0 = lock, bit2 = VMXON outside SMX.
    let mut fc = rdmsr(IA32_FEATURE_CONTROL);
    let feature_locked = (fc & 1) != 0;

    // 3. VMCS revision id from IA32_VMX_BASIC[30:0].
    let revision = (rdmsr(IA32_VMX_BASIC) & 0x7fff_ffff) as u32;

    let mut vmxon_enabled = (fc & (1 << 2)) != 0;
    if !feature_locked {
        // Enable VMXON outside SMX, then set the lock bit (required by the SDM).
        fc |= 1 << 2;
        fc |= 1 << 0;
        wrmsr(IA32_FEATURE_CONTROL, fc);
        vmxon_enabled = true;
    }

    if !cpuid_vmx || !vmxon_enabled {
        return Probe { cpuid_vmx, feature_locked, vmxon_enabled, revision, vmxon_ok: false };
    }

    // 4. CR4.VMXE = 1
    unsafe {
        let mut cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
        cr4 |= 1 << 13; // CR4.VMXE
        asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack));
    }

    // 5. Allocate a 4 KiB-aligned VMXON region (one frame is already page-aligned
    //    from the PMM; the SDM requires 4 KiB alignment). Zero it, set the
    //    revision id in the first 4 bytes.
    let region = match pmm::alloc_frame() {
        Some(f) => f,
        None => return Probe { cpuid_vmx, feature_locked, vmxon_enabled, revision, vmxon_ok: false },
    };
    let p = region as *mut u8;
    unsafe {
        core::ptr::write_bytes(p, 0, 4096);
        core::ptr::write_unaligned(p as *mut u32, revision);
        // VMXON operand is the *physical* address of the region. We run identity
        // mapped here (boot uses an identity map), so VA == PA.
    }
    let region_pa = region;

    // 6. VMXON — sets ZF/CF on failure. Use the standard success check.
    let ok: u8;
    unsafe {
        asm!(
            "vmxon [{region}]",
            "setna {ok}",      // CF or ZF set => failure
            region = in(reg) &region_pa,
            ok = out(reg_byte) ok,
            options(nostack),
        );
    }
    let vmxon_ok = ok == 0;

    // 7. VMXOFF — leave VMX root operation cleanly.
    if vmxon_ok {
        unsafe {
            asm!("vmxoff", options(nostack, preserves_flags));
        }
    }

    pmm::free_frame(region);
    Probe { cpuid_vmx, feature_locked, vmxon_enabled, revision, vmxon_ok }
}
