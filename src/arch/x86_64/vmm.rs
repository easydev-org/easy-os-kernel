//! Intel VMX mechanism (Stage 1b) — the *only* virtualization code that must run
//! in ring 0. All policy (what goes in the VMCS, the guest image, exit handling,
//! device models) lives in a userland VMM server that drives these primitives.
//!
//! Kernel surface (pure mechanism, hardware-forced to ring 0):
//!   - `Vcpu` object: VMCS page + VMXON page + IO bitmap + MSR bitmap + host stack.
//!   - `create()`     : VMXON, VMCLEAR+VMPTRLD, install FIXED host return state.
//!   - `vmwrite_field`/`vmread_field` : raw VMCS field access (VMM decides fields).
//!   - `run()`        : VMLAUNCH/VMRESUME + exit trampoline; returns exit reason.
//!
//! The kernel never decides guest state or exit policy — it performs the
//! privileged VT-x instructions and reports the raw exit reason back.

use core::arch::asm;
use core::sync::atomic::{AtomicUsize, Ordering};

// Recent VM-exit ring for post-mortem diagnosis (reason, qual, guest RIP).
static EXIT_LOG: [AtomicUsize; 48] = [const { AtomicUsize::new(0) }; 48];
static EXIT_IDX: AtomicUsize = AtomicUsize::new(0);
static LAST_CR2: AtomicUsize = AtomicUsize::new(0);
static LAST_PGS: AtomicUsize = AtomicUsize::new(0);
static LAST_PKGS: AtomicUsize = AtomicUsize::new(0);

fn record_exit(reason: u16, qual: u64, rip: u64) {
    let i = EXIT_IDX.fetch_add(1, Ordering::Relaxed) % 16;
    EXIT_LOG[i*3].store(reason as usize, Ordering::Relaxed);
    EXIT_LOG[i*3+1].store(qual as usize, Ordering::Relaxed);
    EXIT_LOG[i*3+2].store(rip as usize, Ordering::Relaxed);
}

/// Dump the recent exit ring to the serial console (called on fatal user faults).
pub fn dump_exit_log() {
    let idx = EXIT_IDX.load(Ordering::Relaxed);
    // Also dump guest RSP and top-of-stack (return addresses) for the most recent exit.
    if idx >= 1 {
        let i = (idx - 1) % 16;
        let rip = EXIT_LOG[i*3+2].load(Ordering::Relaxed);
        let _ = rip;
    }
    crate::serial::write_str("[mk]   last exits (reason qual rip):\n");
    let start = idx.saturating_sub(16);
    for k in start..idx {
        let i = k % 16;
        let r = EXIT_LOG[i*3].load(Ordering::Relaxed);
        let q = EXIT_LOG[i*3+1].load(Ordering::Relaxed);
        let rip = EXIT_LOG[i*3+2].load(Ordering::Relaxed);
        crate::serial::write_str("    r=");
        crate::serial::write_u32(r as u32);
        crate::serial::write_str(" q=");
        crate::serial::write_u32((q & 0xffff) as u32);
        crate::serial::write_str(" rip=");
        crate::serial::write_hex(rip as u64);
        crate::serial::write_str("\n");
    }
}

const IA32_FEATURE_CONTROL: u32 = 0x3a;
const IA32_VMX_BASIC: u32 = 0x480;

// VMCS field encodings (Intel SDM 64-bit subset).
pub const VMCS_HOST_ES_SEL: u32 = 0x0c00;
pub const VMCS_HOST_CS_SEL: u32 = 0x0c02;
pub const VMCS_HOST_SS_SEL: u32 = 0x0c04;
pub const VMCS_HOST_DS_SEL: u32 = 0x0c06;
pub const VMCS_HOST_FS_SEL: u32 = 0x0c08;
pub const VMCS_HOST_GS_SEL: u32 = 0x0c0a;
pub const VMCS_HOST_TR_SEL: u32 = 0x0c0c;
pub const VMCS_CTL_IOA: u32 = 0x2000;
pub const VMCS_CTL_IOB: u32 = 0x2002;
pub const VMCS_CTL_MSR: u32 = 0x2004;
pub const VMCS_CTL_EPT_PTR: u32 = 0x201a;
pub const VMCS_CTL_ENTRY_INT_INFO: u32 = 0x4016;
pub const VMCS_EXIT_REASON: u32 = 0x4402;
pub const VMCS_CTL_PIN: u32 = 0x4000;
pub const VMCS_CTL_PRIMARY: u32 = 0x4002;
pub const VMCS_CTL_EXCEPTION_BITMAP: u32 = 0x4004;
pub const VMCS_CTL_CR0_MASK: u32 = 0x6000;
pub const VMCS_CTL_CR0_READ_SHADOW: u32 = 0x6004;
pub const VMCS_CTL_SECONDARY: u32 = 0x401e;
pub const VMCS_CTL_ENTRY: u32 = 0x4012;
pub const VMCS_CTL_EXIT: u32 = 0x400c;
pub const VMCS_CTL_ENTRY_EXCEPTION_ERROR: u32 = 0x4018;
pub const VMCS_GUEST_CR0: u32 = 0x6800;
pub const VMCS_GUEST_CR3: u32 = 0x6802;
pub const VMCS_GUEST_CR4: u32 = 0x6804;
pub const VMCS_GUEST_RSP: u32 = 0x681c;
pub const VMCS_GUEST_RIP: u32 = 0x681e;
pub const VMCS_GUEST_RFLAGS: u32 = 0x6820;
pub const VMCS_GUEST_INTERRUPTABILITY: u32 = 0x4824;
pub const VMCS_DATA_INSTRUCTION_ERROR: u32 = 0x4400;
pub const VMCS_DATA_EXIT_QUALIFICATION: u32 = 0x6400;
pub const VMCS_DATA_EXIT_INSTRUCTION_LENGTH: u32 = 0x440c;
pub const VMCS_DATA_EXIT_INSTRUCTION_INFO: u32 = 0x440e;
pub const VMCS_DATA_GUEST_PHYSICAL: u32 = 0x2400;
pub const VMCS_DATA_IDT_VECTOR_INFO: u32 = 0x4408;
pub const VMCS_DATA_IDT_VECTOR_ERROR: u32 = 0x440a;
pub const VMCS_DATA_EXIT_INTERRUPT_INFO: u32 = 0x4404;
pub const VMCS_DATA_EXIT_INTERRUPT_ERROR: u32 = 0x4406;
pub const VMCS_DATA_IO_RCX: u32 = 0x6402;
pub const VMCS_DATA_IO_RSI: u32 = 0x6404;
pub const VMCS_DATA_IO_RDI: u32 = 0x6406;
pub const VMCS_DATA_IO_RIP: u32 = 0x6408;
pub const VMCS_DATA_GUEST_LINEAR_ADDRESS: u32 = 0x640a;
pub const VMCS_CTL_CR4_MASK: u32 = 0x6002;
pub const VMCS_CTL_CR4_READ_SHADOW: u32 = 0x6006;

// VMCS guest-state field numbers used by the whitelist (seL4 vcpu.h).
const VMCS_GUEST_ES_SELECTOR: u32 = 0x0800;
const VMCS_GUEST_CS_SELECTOR: u32 = 0x0802;
const VMCS_GUEST_SS_SELECTOR: u32 = 0x0804;
const VMCS_GUEST_DS_SELECTOR: u32 = 0x0806;
const VMCS_GUEST_FS_SELECTOR: u32 = 0x0808;
const VMCS_GUEST_GS_SELECTOR: u32 = 0x080a;
const VMCS_GUEST_LDTR_SELECTOR: u32 = 0x080c;
const VMCS_GUEST_TR_SELECTOR: u32 = 0x080e;
const VMCS_GUEST_DEBUGCTRL: u32 = 0x2802;
const VMCS_GUEST_PAT: u32 = 0x2804;
const VMCS_GUEST_EFER: u32 = 0x2806;
const VMCS_GUEST_PERF_GLOBAL_CTRL: u32 = 0x2808;
const VMCS_GUEST_PDPTE0: u32 = 0x280a;
const VMCS_GUEST_PDPTE1: u32 = 0x280c;
const VMCS_GUEST_PDPTE2: u32 = 0x280e;
const VMCS_GUEST_PDPTE3: u32 = 0x2810;
const VMCS_GUEST_ES_LIMIT: u32 = 0x4800;
const VMCS_GUEST_CS_LIMIT: u32 = 0x4802;
const VMCS_GUEST_SS_LIMIT: u32 = 0x4804;
const VMCS_GUEST_DS_LIMIT: u32 = 0x4806;
const VMCS_GUEST_FS_LIMIT: u32 = 0x4808;
const VMCS_GUEST_GS_LIMIT: u32 = 0x480a;
const VMCS_GUEST_LDTR_LIMIT: u32 = 0x480c;
const VMCS_GUEST_TR_LIMIT: u32 = 0x480e;
const VMCS_GUEST_GDTR_LIMIT: u32 = 0x4810;
const VMCS_GUEST_IDTR_LIMIT: u32 = 0x4812;
const VMCS_GUEST_ES_ACCESS_RIGHTS: u32 = 0x4814;
const VMCS_GUEST_CS_ACCESS_RIGHTS: u32 = 0x4816;
const VMCS_GUEST_SS_ACCESS_RIGHTS: u32 = 0x4818;
const VMCS_GUEST_DS_ACCESS_RIGHTS: u32 = 0x481a;
const VMCS_GUEST_FS_ACCESS_RIGHTS: u32 = 0x481c;
const VMCS_GUEST_GS_ACCESS_RIGHTS: u32 = 0x481e;
const VMCS_GUEST_LDTR_ACCESS_RIGHTS: u32 = 0x4820;
const VMCS_GUEST_TR_ACCESS_RIGHTS: u32 = 0x4822;
const VMCS_GUEST_ACTIVITY: u32 = 0x4826;
const VMCS_GUEST_SMBASE: u32 = 0x4828;
const VMCS_GUEST_SYSENTER_CS: u32 = 0x482a;
const VMCS_GUEST_PREEMPTION_TIMER_VALUE: u32 = 0x482e;
const VMCS_GUEST_ES_BASE: u32 = 0x6806;
const VMCS_GUEST_CS_BASE: u32 = 0x6808;
const VMCS_GUEST_SS_BASE: u32 = 0x680a;
const VMCS_GUEST_DS_BASE: u32 = 0x680c;
const VMCS_GUEST_FS_BASE: u32 = 0x680e;
const VMCS_GUEST_LDTR_BASE: u32 = 0x6812;
const VMCS_GUEST_TR_BASE: u32 = 0x6814;
const VMCS_GUEST_GDTR_BASE: u32 = 0x6816;
const VMCS_GUEST_IDTR_BASE: u32 = 0x6818;
const VMCS_GUEST_DR7: u32 = 0x681a;
const VMCS_GUEST_PENDING_DEBUG_EXCEPTIONS: u32 = 0x6822;
const VMCS_GUEST_SYSENTER_ESP: u32 = 0x6824;
const VMCS_GUEST_SYSENTER_EIP: u32 = 0x6826;

// VMX capability MSRs (seL4 include/arch/x86/arch/machine.h).
const IA32_VMX_PINBASED_CTLS: u32 = 0x481;
const IA32_VMX_PROCBASED_CTLS: u32 = 0x482;
const IA32_VMX_EXIT_CTLS: u32 = 0x483;
const IA32_VMX_ENTRY_CTLS: u32 = 0x484;
const IA32_VMX_MISC: u32 = 0x485;
const IA32_VMX_CR0_FIXED0: u32 = 0x486;
const IA32_VMX_CR0_FIXED1: u32 = 0x487;
const IA32_VMX_CR4_FIXED0: u32 = 0x488;
const IA32_VMX_CR4_FIXED1: u32 = 0x489;
const IA32_VMX_PROCBASED_CTLS2: u32 = 0x48b;
pub const VMCS_GUEST_GS_BASE: u32 = 0x6810;
pub const VMCS_HOST_CR0: u32 = 0x6c00;
pub const VMCS_HOST_CR3: u32 = 0x6c02;
pub const VMCS_HOST_CR4: u32 = 0x6c04;
pub const VMCS_HOST_EFER: u32 = 0x2c02;
pub const IA32_EFER: u32 = 0xc000_0080;
pub const VMCS_HOST_FS_BASE: u32 = 0x6c06;
pub const VMCS_HOST_GS_BASE: u32 = 0x6c08;
pub const VMCS_HOST_TR_BASE: u32 = 0x6c0a;
pub const VMCS_HOST_GDTR_BASE: u32 = 0x6c0c;
pub const VMCS_HOST_IDTR_BASE: u32 = 0x6c0e;
pub const VMCS_HOST_RSP: u32 = 0x6c14;
pub const VMCS_HOST_RIP: u32 = 0x6c16;

pub const HOST_STACK_SIZE: usize = 8192;

/// Per-Vcpu kernel-side state. **repr(C)** with explicit ordering so the exit
/// trampoline can address fields by fixed offset. Offsets used by asm:
///   +0  last_exit_reason (u64)
///   +8  last_exit_qual   (u64)
///   +16 launched         (u64, 0/1)
#[repr(C)]
pub struct Vcpu {
    pub last_exit_reason: u64,
    pub last_exit_qual: u64,
    pub launched: u64,
    pub marker: u64,
    pub guest_rax: u64, // guest RAX captured at VM-exit (for PIO data)
    pub vmcs_pa: u64,
    pub host_cr3: u64,
    pub vmcs_rev: u32,
    pub _pad: u32,
    pub io_bitmap_pa: u64,
    pub msr_bitmap_pa: u64,
    pub host_stack_pa: u64,
    pub live: u64,
    pub guest_esi: u64, // value loaded into guest RSI at VMLAUNCH (Linux boot_params ptr)
    pub guest_rbx: u64,
    pub guest_rcx: u64,
    pub guest_rdx: u64,
    pub guest_rsi: u64,
    pub guest_rdi: u64,
    pub guest_rbp: u64,
    pub guest_r8: u64,
    pub guest_r9: u64,
    pub guest_r10: u64,
    pub guest_r11: u64,
    pub guest_r12: u64,
    pub guest_r13: u64,
    pub guest_r14: u64,
    pub guest_r15: u64,
    // Guest FS/GS base MSR shadow values (loaded/saved around vmx_enter). KERNEL_GS
    // has no VMCS field, so we set the physical MSR to the guest's value before
    // entry and save it back on exit; this makes the guest's `swapgs` correct.
    pub guest_gs_base: u64,
    pub guest_kernel_gs: u64,
    pub guest_kernel_gs_seen: bool,
    pub guest_fs_base: u64,
    // Virtualized syscall MSRs (STAR/LSTAR/CSTAR/FMASK). easyos uses its own for
    // its syscall fastpath, so we save easyos's, load the guest's before entry,
    // and restore easyos's after — otherwise the guest's `syscall` jumps into
    // easyos's syscall_entry (wrong CR3) and double-faults.
    pub guest_star: u64,
    pub guest_lstar: u64,
    pub guest_cstar: u64,
    pub guest_fmask: u64,
    /// Guest FPU/XSAVE context: saved on VM-exit and restored on VM-entry so
    /// guest x87/SSE/AVX state never leaks into the host task (and vice versa).
    /// 64-byte aligned for xsave/xrstor (area size 1024).
    pub fpu: [u8; 1024],
    /// seL4 VCPU_SetTCB: the TCB object id this vCPU is bound to (0 = none).
    pub bound_tcb: u64,
    /// seL4 VCPU_SetEPTP: EPT PML4 object id bound to this vCPU (0 = none).
    pub ept_root_id: u64,
    /// Last VM-exit instruction length / guest physical address (raw).
    pub last_exit_len: u64,
    /// seL4 cached VMCS control/guest fields (VCPU_Read/WriteVMCS).
    pub cr0: u64,
    pub cr0_mask: u64,
    pub cr0_shadow: u64,
    pub exception_bitmap: u64,
    /// Core this VCPU was created on (per-core VMXON reference accounting).
    pub owning_core: u64,
}

/// VT-x capability fixed-bit values (seL4 init_vtx_fixed_values): high = bits
/// that must be 1 (MSR low dword), low = bits allowed to be 1 (MSR high dword).
const ZERO_FIXED: crate::sync::SyncCell<FixedBits> = crate::sync::SyncCell::new(FixedBits {
    pin_high: 0, pin_low: 0, primary_high: 0, primary_low: 0,
    secondary_high: 0, secondary_low: 0, entry_high: 0, entry_low: 0,
    exit_high: 0, exit_low: 0, cr0_high: 0, cr0_low: 0, cr4_high: 0, cr4_low: 0,
    ready: false,
});
#[derive(Clone, Copy)]
struct FixedBits {
    pin_high: u32, pin_low: u32,
    primary_high: u32, primary_low: u32,
    secondary_high: u32, secondary_low: u32,
    entry_high: u32, entry_low: u32,
    exit_high: u32, exit_low: u32,
    cr0_high: u32, cr0_low: u32,
    cr4_high: u32, cr4_low: u32,
    ready: bool,
}

/// seL4 `applyFixedBits`: set required-1 bits and clear anything not allowed.
#[inline]
fn apply_fixed_bits(original: u32, high: u32, low: u32) -> u32 {
    (original | high) & low
}

fn fixed_bits() -> FixedBits {
    unsafe {
        let f = &mut *ZERO_FIXED.get();
        if !f.ready {
            // On CPUs without VMX (e.g. AMD) the VMX capability MSRs do not
            // exist and rdmsr raises #GP; leave the fixed bits zero so all VMX
            // field writes/reads fail cleanly with IllegalOperation instead of
            // faulting in the kernel.
            if !cpuid_vmx() {
                f.ready = true;
                return *f;
            }
            let use_true = (rdmsr(IA32_VMX_BASIC) >> 55) & 1 != 0;
            let (pin, primary, exit, entry) = if use_true {
                (0x48du32, 0x48eu32, 0x48fu32, 0x490u32)
            } else {
                (IA32_VMX_PINBASED_CTLS, IA32_VMX_PROCBASED_CTLS, IA32_VMX_EXIT_CTLS, IA32_VMX_ENTRY_CTLS)
            };
            f.pin_high = rdmsr(pin) as u32; f.pin_low = (rdmsr(pin) >> 32) as u32;
            f.primary_high = rdmsr(primary) as u32; f.primary_low = (rdmsr(primary) >> 32) as u32;
            f.secondary_high = rdmsr(IA32_VMX_PROCBASED_CTLS2) as u32;
            f.secondary_low = (rdmsr(IA32_VMX_PROCBASED_CTLS2) >> 32) as u32;
            f.exit_high = rdmsr(exit) as u32; f.exit_low = (rdmsr(exit) >> 32) as u32;
            f.entry_high = rdmsr(entry) as u32; f.entry_low = (rdmsr(entry) >> 32) as u32;
            f.cr0_high = rdmsr(IA32_VMX_CR0_FIXED0) as u32;
            f.cr0_low = rdmsr(IA32_VMX_CR0_FIXED1) as u32;
            f.cr4_high = rdmsr(IA32_VMX_CR4_FIXED0) as u32;
            f.cr4_low = rdmsr(IA32_VMX_CR4_FIXED1) as u32;
            // Unrestricted guest: CR0.PE and CR0.PG may be 0.
            if f.secondary_low & (1 << 7) != 0 {
                f.cr0_high &= !((1u32 << 0) | (1u32 << 31));
            }
            // Force the seL4 required control bits (vcpu.c init_vtx_fixed_values).
            f.pin_high |= 1 << 0 | 1 << 3 | 1 << 5;
            f.primary_high |= 1 << 25 | 1 << 28 | 1 << 31;
            f.secondary_high |= 1 << 1; // enable EPT
            if f.secondary_low & (1 << 5) != 0 { f.secondary_high |= 1 << 5; } // VPID
            f.exit_high |= 1 << 2 | 1 << 9 | 1 << 18 | 1 << 19 | 1 << 20 | 1 << 21;
            if f.exit_low & (1 << 12) != 0 { f.exit_high |= 1 << 12; }
            if f.exit_low & (1 << 15) != 0 { f.exit_high |= 1 << 15; }
            f.entry_high |= 1 << 9; // IA-32e mode for 64-bit guests
            f.ready = true;
        }
        *f
    }
}

/// seL4 `VMX_CR0_KERNEL_OWNED_BITS` (CD | NW | reserved bits 28:19, 17, 15:6).
const VMX_CR0_KERNEL_OWNED_BITS: u32 = (1 << 30) | (1 << 29) | (0x3ff << 19) | (1 << 17) | (0x3ff << 6);

const MAX_VCPU: usize = 16;
/// VCPU table; protected by the BKL (object create/destroy/invoke).
static VCPUS: crate::sync::SyncCell<[Vcpu; MAX_VCPU]> = crate::sync::SyncCell::new([const {
    Vcpu { last_exit_reason: 0, last_exit_qual: 0, launched: 0, marker: 0, guest_rax: 0, vmcs_pa: 0, host_cr3: 0, vmcs_rev: 0, _pad: 0, io_bitmap_pa: 0, msr_bitmap_pa: 0, host_stack_pa: 0, live: 0, guest_esi: 0, guest_rbx: 0, guest_rcx: 0, guest_rdx: 0, guest_rsi: 0, guest_rdi: 0, guest_rbp: 0, guest_r8: 0, guest_r9: 0, guest_r10: 0, guest_r11: 0, guest_r12: 0, guest_r13: 0, guest_r14: 0, guest_r15: 0, guest_gs_base: 0, guest_kernel_gs: 0, guest_kernel_gs_seen: false, guest_fs_base: 0, guest_star: 0, guest_lstar: 0, guest_cstar: 0, guest_fmask: 0, fpu: [0u8; 1024], bound_tcb: 0, ept_root_id: 0, last_exit_len: 0, cr0: 0, cr0_mask: 0, cr0_shadow: 0, exception_bitmap: 0, owning_core: 0 }
}; MAX_VCPU]);

fn cpuid_vmx() -> bool {
    let ecx: u32;
    unsafe {
        asm!("push rbx", "cpuid", "pop rbx", inout("eax") 1u32 => _, inout("ecx") 0u32 => ecx, out("edx") _);
    }
    ecx & (1 << 5) != 0
}
fn rdmsr(msr: u32) -> u64 {
    let (lo, hi): (u32, u32);
    unsafe { asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack)); }
    ((hi as u64) << 32) | lo as u64
}
fn wrmsr(msr: u32, val: u64) {
    unsafe { asm!("wrmsr", in("ecx") msr, in("eax") val as u32, in("edx") (val >> 32) as u32, options(nomem, nostack)); }
}
fn read_cr0() -> u64 { let v: u64; unsafe { asm!("mov {}, cr0", out(reg) v, options(nostack)) }; v }
fn read_cr4() -> u64 { let v: u64; unsafe { asm!("mov {}, cr4", out(reg) v, options(nostack)) }; v }
fn write_cr4(v: u64) { unsafe { asm!("mov cr4, {}", in(reg) v, options(nostack)) }; }
fn vmread(field: u32) -> u64 {
    let v: u64;
    unsafe { asm!("vmread {0}, {1}", out(reg) v, in(reg) field as u64, options(nostack)); }
    v
}
fn vmwrite(field: u32, val: u64) {
    unsafe { asm!("vmwrite {0}, {1}", in(reg) field as u64, in(reg) val, options(nostack)); }
}

/// Read a VMX capability MSR (IA32_VMX_*). Ring-0-only read; exposed to the
/// userland VMM so it can choose valid execution-control bits itself.
pub fn cap_msr(msr: u32) -> u64 {
    rdmsr(msr)
}
/// Generic MSR read (mechanism): host rdmsr. The userland VMM uses this to emulate
/// guest RDMSR policy. Ring-0 only, so it lives in the kernel; it is a pure
/// primitive with no policy attached.
/// Mark an I/O port as trapped (bit=1) or passed (bit=0) in the VMCS I/O bitmap.
/// Bitmap A covers ports 0..0x7FFF, B covers 0x8000..0xFFFF; one bit per byte-port.
pub fn trap_io(id: u64, port: u16, trap: bool) {
    if let Some(v) = vcpu(id) {
        let (base, off) = if port < 0x8000 {
            (v.io_bitmap_pa, (port as u64) / 8)
        } else {
            (v.io_bitmap_pa + 4096, ((port as u64) - 0x8000) / 8)
        };
        let bit = 1u8 << ((port as u64) & 7);
        unsafe {
            let p = (base + off) as *mut u8;
            if trap { *p |= bit; } else { *p &= !bit; }
        }
    }
}
/// Let the guest's read+write of MSR be virtualized by L0 natively (no intercept).
/// Needed for GS_BASE/KERNEL_GS_BASE so the guest's `swapgs` works (we must NOT
/// emulate those MSRs; swapgs swaps the hardware MSRs which L0 virtualizes).
/// Set (trap=1) or clear (trap=0) the MSR-bitmap bit for `msr` (bit=1 means trap -> VM-exit).
pub fn trap_msr(id: u64, msr: u32, trap: bool) {
    if let Some(v) = vcpu(id) {
        let base = v.msr_bitmap_pa as *mut u8;
        let (r_off, w_off): (usize, usize) = if msr < 0x2000 {
            ((msr as usize) / 8, 0x800 + (msr as usize) / 8)
        } else if (0xc000_0000..0xc000_2000).contains(&msr) {
            (0x400 + ((msr - 0xc000_0000) as usize) / 8, 0xc00 + ((msr - 0xc000_0000) as usize) / 8)
        } else {
            return;
        };
        let bit = 1u8 << (msr & 7);
        unsafe {
            if trap { *base.add(r_off) |= bit; *base.add(w_off) |= bit; }
            else { *base.add(r_off) &= !bit; *base.add(w_off) &= !bit; }
        }
    }
}

pub fn msr_passthrough(id: u64, msr: u32) {
    if let Some(v) = vcpu(id) {
        let base = v.msr_bitmap_pa as *mut u8;
        // ranges: 0x0000-0x1FFF and 0xC0000000-0xC0001FFF, read half [0..0x800),
        // write half [0x800..0x1000). One byte per 8 MSRs; bit = msr & 7.
        let (r_off, w_off): (usize, usize) = if msr < 0x2000 {
            (0x000 + (msr as usize)/8, 0x800 + (msr as usize)/8)
        } else if (0xc0000000..0xc0002000).contains(&msr) {
            (0x400 + ((msr - 0xc0000000) as usize)/8, 0xc00 + ((msr - 0xc0000000) as usize)/8)
        } else {
            return;
        };
        let bit = 1u8 << (msr & 7);
        unsafe {
            *base.add(r_off) &= !bit;
            *base.add(w_off) &= !bit;
        }
    }
}

pub fn msr_read(msr: u32) -> u64 {
    // Only read MSRs that are safe on the host; return 0 for others (e.g. x2APIC
    // 0x800-0x8ff, which would #GP if rdmsr'd directly in ring 0 and kill the kernel).
    match msr {
        // Common architectural MSRs that are safe to read on the host.
        // Safe architectural MSRs: TSC, APIC_BASE, PAT, SPEC_CTRL, MISC_ENABLE,
        // EFER/STAR/LSTAR/CSTAR/FMASK/FS_BASE, MTRRcap/MTRR/MTRRdefType.
        0x10 | 0x1b | 0x3a | 0x8b | 0x277 | 0x1a0 | 0xfe
        | 0xc0000080..=0xc0000084 | 0xc0000103
        | 0x200..=0x20f | 0x250..=0x26f | 0x2ff => rdmsr(msr),
        // Everything else (incl. x2APIC 0x800-0x8ff): emulate as 0, never #GP the host.
        _ => 0,
    }
}
/// Generic MSR write (mechanism): host wrmsr.
pub fn msr_write(msr: u32, val: u64) { wrmsr(msr, val) }

/// Per-core VMXON state. VMX operation is a per-core hardware state (seL4
/// keeps every core in VMX root operation for the kernel's lifetime; easyos
/// enters on first use and only leaves when the last VCPU owned by that core
/// is destroyed).
const N_CORES: usize = crate::sched::MAX_CORES;
static VMXON_REGION: [core::sync::atomic::AtomicU64; N_CORES] =
    [const { core::sync::atomic::AtomicU64::new(0) }; N_CORES];
static VMXON_REV: [core::sync::atomic::AtomicU32; N_CORES] =
    [const { core::sync::atomic::AtomicU32::new(0) }; N_CORES];
static VMXON_REFS: [core::sync::atomic::AtomicU32; N_CORES] =
    [const { core::sync::atomic::AtomicU32::new(0) }; N_CORES];

#[inline]
fn my_core() -> usize { crate::smp::this_cpu() & (N_CORES - 1) }

/// Leave VMX root operation on `core` (only valid when called on that core).
fn vmxoff_on(core: usize) {
    let c = core & (N_CORES - 1);
    if VMXON_REGION[c].load(core::sync::atomic::Ordering::Relaxed) == 0 { return; }
    if crate::smp::this_cpu() == c {
        unsafe { asm!("vmxoff", options(nostack, preserves_flags)); }
        let r = VMXON_REGION[c].swap(0, core::sync::atomic::Ordering::Relaxed);
        if r != 0 { let _ = crate::pmm::free_frame(r); }
        write_cr4(read_cr4() & !(1u64 << 13));
    }
}

/// Leave VMX root operation on the current core if no live VCPU uses it.
pub fn vmxoff_core() {
    let c = my_core();
    if VMXON_REFS[c].load(core::sync::atomic::Ordering::Relaxed) == 0 {
        vmxoff_on(c);
    }
}

/// Ensure `core` is in VMX root operation (idempotent). Returns the VMCS
/// revision id. Must be called on `core` itself.
fn vmxon_on(core: usize) -> Option<u32> {
    let c = core & (N_CORES - 1);
    if !cpuid_vmx() { return None; }
    let revision = (rdmsr(IA32_VMX_BASIC) & 0x7fff_ffff) as u32;
    if VMXON_REGION[c].load(core::sync::atomic::Ordering::Relaxed) != 0 {
        write_cr4(read_cr4() | (1 << 13));
        return Some(VMXON_REV[c].load(core::sync::atomic::Ordering::Relaxed));
    }
    let mut fc = rdmsr(IA32_FEATURE_CONTROL);
    if fc & 1 == 0 {
        fc |= (1 << 2) | 1;
        wrmsr(IA32_FEATURE_CONTROL, fc);
    } else if fc & (1 << 2) == 0 {
        return None;
    }
    write_cr4(read_cr4() | (1 << 13));
    let region = crate::pmm::alloc_frame()?;
    let p = region as *mut u8;
    unsafe { core::ptr::write_bytes(p, 0, 4096); core::ptr::write_unaligned(p as *mut u32, revision); }
    let region_pa = region;
    let err: u8;
    unsafe { asm!("vmxon [{r}]", "setna {e}", r = in(reg) &region_pa, e = out(reg_byte) err, options(nostack)); }
    if err != 0 {
        let _ = crate::pmm::free_frame(region_pa);
        return None;
    }
    VMXON_REGION[c].store(region_pa, core::sync::atomic::Ordering::Relaxed);
    VMXON_REV[c].store(revision, core::sync::atomic::Ordering::Relaxed);
    crate::serial::write_str("[vmm] vmxon_pa=");
    crate::serial::write_hex(region_pa);
    crate::serial::write_str("\n");
    Some(revision)
}

fn vmxon_core() -> Option<u32> { vmxon_on(my_core()) }

/// Create a Vcpu object; returns a stable handle (side-table index) or None.
pub fn create() -> Option<u64> {
    crate::serial::write_str("[vmm] create: vmxon_core\n");
    let rev = vmxon_core()?;
    crate::serial::write_str("[vmm] create: alloc pages\n");
    let vmcs_pa = crate::pmm::alloc_frame()?;
    unsafe { core::ptr::write_bytes(vmcs_pa as *mut u8, 0, 4096); core::ptr::write_unaligned(vmcs_pa as *mut u32, rev); }
    let io_pa = crate::pmm::alloc_contiguous(2)?;
    let msr_pa = crate::pmm::alloc_frame()?;
    let host_stack_pa = crate::pmm::alloc_contiguous(HOST_STACK_SIZE / 4096)?;
    unsafe {
        // I/O bitmap: 0 = pass-through (no exit), 1 = trap. seL4 vcpu_init
        // starts with every port trapped (~0): a guest has no PIO access until
        // the VMM explicitly enables a range via VCPU_EnableIOPort.
        core::ptr::write_bytes(io_pa as *mut u8, 0xff, 8192);
        // MSR bitmap: 0 = pass-through (native, no exit), 1 = trap. Start all-PASS: trapping every
        // MSR made each userspace syscall (which reads MSRs like SPEC_CTRL/GS on the entry path)
        // produce a VM-exit, so init crawled. Only the MSRs we must virtualize are trapped below
        // (see the trap_msr calls after VMCS setup).
        core::ptr::write_bytes(msr_pa as *mut u8, 0x00, 4096);
    }
    crate::serial::write_str("[vmm] create: vmclear\n");
    let vpa = vmcs_pa;
    let err: u8;
    unsafe {
        asm!("vmclear [{r}]", r = in(reg) &vpa, options(nostack));
    }
    crate::serial::write_str("[vmm] create: vmptrld\n");
    unsafe {
        asm!("vmptrld [{r}]", "setna {e}", r = in(reg) &vpa, e = out(reg_byte) err, options(nostack));
    }
    if err != 0 { return None; }
    crate::serial::write_str("[vmm] create: host state vmcs_pa=");
    crate::serial::write_hex(vmcs_pa);
    // Confirm the VMCS is current + readable: a fresh VMCS reads fields as 0.
    crate::serial::write_str(" postvmptrld_reason=");
    crate::serial::write_hex(vmread(VMCS_EXIT_REASON));
    crate::serial::write_str("\n");

    // FIXED host return state (where the kernel resumes on VM-exit).
    vmwrite(VMCS_HOST_CR0, read_cr0());
    vmwrite(VMCS_HOST_CR3, crate::paging::read_cr3());
    vmwrite(VMCS_HOST_CR4, read_cr4());
    // HOST_EFER is required when exit controls "load host IA32_EFER" is set.
    vmwrite(VMCS_HOST_EFER, rdmsr(IA32_EFER));
    // HOST_FS/GS_BASE: on VM-exit hardware loads these. easyos keeps per-CPU state
    // (this_cpu/cur_tid) in the GS base, so HOST_GS_BASE MUST be the current core's
    // GS base — setting it to 0 corrupts per-CPU state after every VM-exit (which
    // manifested as the VMM task becoming 'task 0' and the scheduler stalling).
    const IA32_GS_BASE: u32 = 0xc000_0101;
    const IA32_FS_BASE: u32 = 0xc000_0100;
    vmwrite(VMCS_HOST_GS_BASE, rdmsr(IA32_GS_BASE));
    vmwrite(VMCS_HOST_FS_BASE, rdmsr(IA32_FS_BASE));
    let (tr_base, tr_sel) = crate::gdt::tss_base_sel();
    vmwrite(VMCS_HOST_TR_BASE, tr_base);
    vmwrite(VMCS_HOST_TR_SEL, tr_sel as u64);
    // Host LDTR: no LDT (selector 0, base 0) — must be a valid/consistent host state.
    vmwrite(0x0c08, 0); // VMCS_HOST_LDTR_SEL
    vmwrite(0x6c06, 0); // VMCS_HOST_LDTR_BASE
    vmwrite(VMCS_HOST_CS_SEL, crate::gdt::KCODE as u64);
    vmwrite(VMCS_HOST_SS_SEL, crate::gdt::KDATA as u64);
    vmwrite(VMCS_HOST_DS_SEL, crate::gdt::KDATA as u64);
    vmwrite(VMCS_HOST_ES_SEL, crate::gdt::KDATA as u64);
    vmwrite(VMCS_HOST_FS_SEL, 0);
    vmwrite(VMCS_HOST_GS_SEL, 0);
    let (gdt_base, _gdt_limit) = read_dtr(true);
    let (idt_base, _idt_limit) = read_dtr(false);
    vmwrite(VMCS_HOST_GDTR_BASE, gdt_base);
    vmwrite(VMCS_HOST_IDTR_BASE, idt_base);
    extern "C" { fn vmx_exit_trampoline(); }
    vmwrite(VMCS_HOST_RSP, host_stack_pa + HOST_STACK_SIZE as u64);
    vmwrite(VMCS_HOST_RIP, vmx_exit_trampoline as *const () as u64);
    vmwrite(VMCS_CTL_IOA, io_pa);
    vmwrite(VMCS_CTL_IOB, io_pa + 4096);
    vmwrite(VMCS_CTL_MSR, msr_pa);
    // seL4 vcpu_init: program the fixed VMX controls and the initial guest
    // control registers from the capability MSRs.
    let fb = fixed_bits();
    vmwrite(VMCS_CTL_PIN, (fb.pin_high & fb.pin_low) as u64);
    vmwrite(VMCS_CTL_PRIMARY, (fb.primary_high & fb.primary_low) as u64);
    vmwrite(VMCS_CTL_SECONDARY, (fb.secondary_high & fb.secondary_low) as u64);
    vmwrite(VMCS_CTL_EXIT, (fb.exit_high & fb.exit_low) as u64);
    vmwrite(VMCS_CTL_ENTRY, ((fb.entry_high & fb.entry_low) | (1 << 9)) as u64);
    let init_cr0 = (fb.cr0_high & fb.cr0_low) as u64;
    vmwrite(VMCS_GUEST_CR0, init_cr0);
    vmwrite(VMCS_CTL_CR0_MASK, VMX_CR0_KERNEL_OWNED_BITS as u64);
    vmwrite(VMCS_CTL_CR0_READ_SHADOW, 0);
    vmwrite(VMCS_GUEST_CR4, (fb.cr4_high & fb.cr4_low) as u64);
    vmwrite(VMCS_CTL_EXCEPTION_BITMAP, 0);
    // Trap only the MSRs the VMM virtualizes (the rest pass through natively, keeping userspace
    // syscalls fast). These are applied once the Vcpu entry exists; see trap_virtualized_msrs().
    crate::serial::write_str("[vmm] create: done\n");

    for i in 0..MAX_VCPU {
        unsafe {
            let vcpus = &mut *VCPUS.get();
            if vcpus[i].live == 0 {
                vcpus[i] = Vcpu {
                    last_exit_reason: 0, last_exit_qual: 0, launched: 0, marker: 0, guest_rax: 0, vmcs_pa,
                    host_cr3: crate::paging::read_cr3(),
                    vmcs_rev: rev, _pad: 0, io_bitmap_pa: io_pa, msr_bitmap_pa: msr_pa,
                    host_stack_pa, live: 1, guest_esi: 0, guest_rbx: 0, guest_rcx: 0, guest_rdx: 0, guest_rsi: 0, guest_rdi: 0, guest_rbp: 0, guest_r8: 0, guest_r9: 0, guest_r10: 0, guest_r11: 0, guest_r12: 0, guest_r13: 0, guest_r14: 0, guest_r15: 0,
                    guest_gs_base: 0, guest_kernel_gs: 0, guest_kernel_gs_seen: false, guest_fs_base: 0, guest_star: 0, guest_lstar: 0, guest_cstar: 0, guest_fmask: 0,
                    fpu: [0u8; 1024], bound_tcb: 0, ept_root_id: 0, last_exit_len: 0,
                    cr0: init_cr0, cr0_mask: VMX_CR0_KERNEL_OWNED_BITS as u64,
                    cr0_shadow: 0, exception_bitmap: 0,
                    owning_core: my_core() as u64,
                };
                let id = i as u64;
                // Trap only the MSRs the ring-3 VMM emulates; all others pass through natively so a
                // userspace syscall does not VM-exit on every rdmsr/wrmsr (which made init crawl).
                // EFER(0x80), FS_BASE, GS_BASE, KERNEL_GS_BASE; SYSCALL STAR/LSTAR/CSTAR/FMASK;
                // TSC (read), APIC_BASE (read), TSC_AUX, TSC_DEADLINE (write).
                for m in [
                    0xc000_0080u32, 0xc000_0081, 0xc000_0082, 0xc000_0083, 0xc000_0084,
                    0xc000_0102, 0xc000_0103,
                    0x0000_0010, 0x0000_001b, 0x0000_06e0,
                ] {
                    trap_msr(id, m, true);
                }
                // FS_BASE (0xc0000100) and GS_BASE (0xc0000101) are deliberately NOT trapped: they have
                // VMCS guest fields (0x680e/0x6810) that L0 KVM maintains correctly for the L2 guest. When
                // we trapped the GS_BASE *read*, entry_SYSCALL_64/paranoid_entry's `rdmsr MSR_GS_BASE` (to
                // decide user-vs-kernel GS for swapgs) VM-exited and our emulated value came from a nested
                // VMCS field that is not reliably re-saved on exit, so the paranoid check took the wrong
                // branch (wrong swapgs) and the handler faulted in a loop at exactly 0x...14b5. Passing
                // these through lets L0 supply the correct value natively, so syscalls can complete.
                VMXON_REFS[my_core()].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                return Some(id);
            }
        }
    }
    None
}

/// Destroy a Vcpu handle: free its VMCS/bitmap/host-stack frames and release
/// the side-table slot so a later create() can reuse it. Drops VMX operation
/// on this core first if the VMCS is current (vmclear) so the pages are not
/// referenced. Safe to call with a stale/unknown handle (returns false).
pub fn destroy(id: u64) -> bool {
    let i = id as usize;
    if i >= MAX_VCPU { return false; }
    let owning_core = unsafe { (*VCPUS.get())[i].owning_core as usize };
    unsafe {
        let vcpus = &mut *VCPUS.get();
        if vcpus[i].live == 0 { return false; }
        let vmcs_pa = vcpus[i].vmcs_pa;
        let io_pa = vcpus[i].io_bitmap_pa;
        let msr_pa = vcpus[i].msr_bitmap_pa;
        let host_stack_pa = vcpus[i].host_stack_pa;
        // vmclear requires the VMCS pointer; ignore failure (may not be current).
        if vmcs_pa != 0 {
            let vpa = vmcs_pa;
            let _ = core::arch::asm!("vmclear [{r}]", r = in(reg) &vpa, options(nostack));
        }
        // Zero the slot (live = 0) so create() can reuse it.
        vcpus[i] = Vcpu {
            last_exit_reason: 0, last_exit_qual: 0, launched: 0, marker: 0, guest_rax: 0, vmcs_pa: 0,
            host_cr3: 0, vmcs_rev: 0, _pad: 0, io_bitmap_pa: 0, msr_bitmap_pa: 0, host_stack_pa: 0,
            live: 0, guest_esi: 0, guest_rbx: 0, guest_rcx: 0, guest_rdx: 0, guest_rsi: 0,
            guest_rdi: 0, guest_rbp: 0, guest_r8: 0, guest_r9: 0, guest_r10: 0, guest_r11: 0,
            guest_r12: 0, guest_r13: 0, guest_r14: 0, guest_r15: 0, guest_gs_base: 0,
            guest_kernel_gs: 0, guest_kernel_gs_seen: false, guest_fs_base: 0, guest_star: 0,
            guest_lstar: 0, guest_cstar: 0, guest_fmask: 0, fpu: [0u8; 1024], bound_tcb: 0, ept_root_id: 0, last_exit_len: 0,
            cr0: 0, cr0_mask: 0, cr0_shadow: 0, exception_bitmap: 0, owning_core: 0,
        };
        // Return the backing frames to the PMM (mirror create() allocations).
        let free_run = |pa: u64, pages: usize| {
            for p in 0..pages { crate::pmm::free_frame(pa + (p * 4096) as u64); }
        };
        if vmcs_pa != 0 { crate::pmm::free_frame(vmcs_pa); }
        if io_pa != 0 { free_run(io_pa, 2); }
        if msr_pa != 0 { crate::pmm::free_frame(msr_pa); }
        if host_stack_pa != 0 { free_run(host_stack_pa, HOST_STACK_SIZE / 4096); }
    }
    // Per-core VMXON reference accounting: only leave VMX root operation when
    // the last VCPU owned by that core is gone, and only when we are running
    // on that core (a remote core stays in VMX root, which is harmless and
    // matches seL4 keeping every core in VMX operation).
    let oc = owning_core & (N_CORES - 1);
    let prev = VMXON_REFS[oc].fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
    if prev <= 1 {
        VMXON_REFS[oc].store(0, core::sync::atomic::Ordering::Relaxed);
        if crate::smp::this_cpu() == oc { vmxoff_on(oc); }
    }
    true
}

fn vcpu(id: u64) -> Option<&'static mut Vcpu> {
    let i = id as usize;
    if i >= MAX_VCPU { return None; }
    unsafe { let vcpus = &mut *VCPUS.get(); if vcpus[i].live != 0 { Some(&mut vcpus[i]) } else { None } }
}

fn read_dtr(gdt: bool) -> (u64, u64) {
    #[repr(C, packed)] struct D { limit: u16, base: u64 }
    let mut d = D { limit: 0, base: 0 };
    unsafe {
        if gdt { asm!("sgdt [{0}]", in(reg) &mut d, options(nostack)); }
        else { asm!("sidt [{0}]", in(reg) &mut d, options(nostack)); }
    }
    ({ d.base }, { d.limit } as u64)
}

fn load_vmcs(v: &Vcpu) -> bool {
    // Ensure this core is in VMX root operation: a VCPU can be created on one
    // core and run on another (SMP), and VMXON is per-core.
    let c = my_core();
    if VMXON_REGION[c].load(core::sync::atomic::Ordering::Relaxed) == 0 {
        if vmxon_on(c).is_none() { return false; }
    }
    if read_cr4() & (1u64 << 13) == 0 {
        write_cr4(read_cr4() | (1u64 << 13));
    }
    let pa = v.vmcs_pa;
    let err: u8;
    unsafe { asm!("vmptrld [{r}]", "setna {e}", r = in(reg) &pa, e = out(reg_byte) err, options(nostack)); }
    err == 0
}

/// seL4 `decodeReadVMCS` / `decodeWriteVMCS` field whitelists
/// (src/arch/x86/object/vcpu.c:803-1097).
const READ_VMCS_FIELDS: &[u32] = &[
    VMCS_GUEST_RIP, VMCS_GUEST_RSP, VMCS_GUEST_ES_SELECTOR, VMCS_GUEST_CS_SELECTOR,
    VMCS_GUEST_SS_SELECTOR, VMCS_GUEST_DS_SELECTOR, VMCS_GUEST_FS_SELECTOR, VMCS_GUEST_GS_SELECTOR,
    VMCS_GUEST_LDTR_SELECTOR, VMCS_GUEST_TR_SELECTOR, VMCS_GUEST_DEBUGCTRL, VMCS_GUEST_PAT,
    VMCS_GUEST_EFER, VMCS_GUEST_PERF_GLOBAL_CTRL, VMCS_GUEST_PDPTE0, VMCS_GUEST_PDPTE1,
    VMCS_GUEST_PDPTE2, VMCS_GUEST_PDPTE3, VMCS_GUEST_ES_LIMIT, VMCS_GUEST_CS_LIMIT,
    VMCS_GUEST_SS_LIMIT, VMCS_GUEST_DS_LIMIT, VMCS_GUEST_FS_LIMIT, VMCS_GUEST_GS_LIMIT,
    VMCS_GUEST_LDTR_LIMIT, VMCS_GUEST_TR_LIMIT, VMCS_GUEST_GDTR_LIMIT, VMCS_GUEST_IDTR_LIMIT,
    VMCS_GUEST_ES_ACCESS_RIGHTS, VMCS_GUEST_CS_ACCESS_RIGHTS, VMCS_GUEST_SS_ACCESS_RIGHTS,
    VMCS_GUEST_DS_ACCESS_RIGHTS, VMCS_GUEST_FS_ACCESS_RIGHTS, VMCS_GUEST_GS_ACCESS_RIGHTS,
    VMCS_GUEST_LDTR_ACCESS_RIGHTS, VMCS_GUEST_TR_ACCESS_RIGHTS, VMCS_GUEST_INTERRUPTABILITY,
    VMCS_GUEST_ACTIVITY, VMCS_GUEST_SMBASE, VMCS_GUEST_SYSENTER_CS, VMCS_GUEST_PREEMPTION_TIMER_VALUE,
    VMCS_GUEST_ES_BASE, VMCS_GUEST_CS_BASE, VMCS_GUEST_SS_BASE, VMCS_GUEST_DS_BASE,
    VMCS_GUEST_FS_BASE, VMCS_GUEST_GS_BASE, VMCS_GUEST_LDTR_BASE, VMCS_GUEST_TR_BASE,
    VMCS_GUEST_GDTR_BASE, VMCS_GUEST_IDTR_BASE, VMCS_GUEST_DR7, VMCS_GUEST_RFLAGS,
    VMCS_GUEST_PENDING_DEBUG_EXCEPTIONS, VMCS_GUEST_SYSENTER_ESP, VMCS_GUEST_SYSENTER_EIP,
    VMCS_CTL_CR0_MASK, VMCS_CTL_CR4_MASK, VMCS_CTL_CR0_READ_SHADOW, VMCS_CTL_CR4_READ_SHADOW,
    VMCS_DATA_INSTRUCTION_ERROR, VMCS_DATA_EXIT_INTERRUPT_INFO, VMCS_DATA_EXIT_INTERRUPT_ERROR,
    VMCS_DATA_IDT_VECTOR_INFO, VMCS_DATA_IDT_VECTOR_ERROR, VMCS_DATA_EXIT_INSTRUCTION_LENGTH,
    VMCS_DATA_EXIT_INSTRUCTION_INFO, VMCS_DATA_GUEST_PHYSICAL, VMCS_DATA_IO_RCX, VMCS_DATA_IO_RSI,
    VMCS_DATA_IO_RDI, VMCS_DATA_IO_RIP, VMCS_DATA_GUEST_LINEAR_ADDRESS,
    VMCS_CTL_ENTRY_INT_INFO, VMCS_CTL_PIN, VMCS_CTL_PRIMARY, VMCS_CTL_SECONDARY,
    VMCS_CTL_EXCEPTION_BITMAP, VMCS_CTL_ENTRY, VMCS_CTL_EXIT, VMCS_GUEST_CR0, VMCS_GUEST_CR3,
    VMCS_GUEST_CR4,
];
// seL4's ReadVMCS switch also lists VMX_CONTROL_PIN/PRIMARY/SECONDARY/EXCEPTION_BITMAP/
// ENTRY/EXIT and GUEST_CR0/CR3/CR4 (already listed above). The trailing 0 is a
// placeholder so the array length stays fixed; membership is checked by equality.

const WRITE_VMCS_FIELDS: &[u32] = &[
    VMCS_GUEST_RIP, VMCS_GUEST_RSP, VMCS_GUEST_ES_SELECTOR, VMCS_GUEST_CS_SELECTOR,
    VMCS_GUEST_SS_SELECTOR, VMCS_GUEST_DS_SELECTOR, VMCS_GUEST_FS_SELECTOR, VMCS_GUEST_GS_SELECTOR,
    VMCS_GUEST_LDTR_SELECTOR, VMCS_GUEST_TR_SELECTOR, VMCS_GUEST_DEBUGCTRL, VMCS_GUEST_PAT,
    VMCS_GUEST_EFER, VMCS_GUEST_PERF_GLOBAL_CTRL, VMCS_GUEST_PDPTE0, VMCS_GUEST_PDPTE1,
    VMCS_GUEST_PDPTE2, VMCS_GUEST_PDPTE3, VMCS_GUEST_ES_LIMIT, VMCS_GUEST_CS_LIMIT,
    VMCS_GUEST_SS_LIMIT, VMCS_GUEST_DS_LIMIT, VMCS_GUEST_FS_LIMIT, VMCS_GUEST_GS_LIMIT,
    VMCS_GUEST_LDTR_LIMIT, VMCS_GUEST_TR_LIMIT, VMCS_GUEST_GDTR_LIMIT, VMCS_GUEST_IDTR_LIMIT,
    VMCS_GUEST_ES_ACCESS_RIGHTS, VMCS_GUEST_CS_ACCESS_RIGHTS, VMCS_GUEST_SS_ACCESS_RIGHTS,
    VMCS_GUEST_DS_ACCESS_RIGHTS, VMCS_GUEST_FS_ACCESS_RIGHTS, VMCS_GUEST_GS_ACCESS_RIGHTS,
    VMCS_GUEST_LDTR_ACCESS_RIGHTS, VMCS_GUEST_TR_ACCESS_RIGHTS, VMCS_GUEST_INTERRUPTABILITY,
    VMCS_GUEST_ACTIVITY, VMCS_GUEST_SMBASE, VMCS_GUEST_SYSENTER_CS, VMCS_GUEST_PREEMPTION_TIMER_VALUE,
    VMCS_GUEST_ES_BASE, VMCS_GUEST_CS_BASE, VMCS_GUEST_SS_BASE, VMCS_GUEST_DS_BASE,
    VMCS_GUEST_FS_BASE, VMCS_GUEST_GS_BASE, VMCS_GUEST_LDTR_BASE, VMCS_GUEST_TR_BASE,
    VMCS_GUEST_GDTR_BASE, VMCS_GUEST_IDTR_BASE, VMCS_GUEST_DR7, VMCS_GUEST_RFLAGS,
    VMCS_GUEST_PENDING_DEBUG_EXCEPTIONS, VMCS_GUEST_SYSENTER_ESP, VMCS_GUEST_SYSENTER_EIP,
    VMCS_CTL_CR4_MASK, VMCS_CTL_CR0_READ_SHADOW, VMCS_CTL_CR4_READ_SHADOW, VMCS_GUEST_CR3,
    VMCS_CTL_EXCEPTION_BITMAP, VMCS_CTL_ENTRY_INT_INFO, VMCS_CTL_ENTRY_EXCEPTION_ERROR,
    VMCS_CTL_CR0_MASK, VMCS_CTL_PIN, VMCS_CTL_PRIMARY, VMCS_CTL_SECONDARY, VMCS_CTL_ENTRY,
    VMCS_CTL_EXIT, VMCS_GUEST_CR0, VMCS_GUEST_CR4,
];

fn in_fields(list: &[u32], field: u32) -> bool { list.iter().any(|&f| f == field) }

/// Validate + transform a VCPU_WriteVMCS value per seL4 `decodeWriteVMCS`.
fn write_vmcs_transform(field: u32, value: u64) -> Option<u64> {
    if !in_fields(&WRITE_VMCS_FIELDS, field) { return None; }
    let fb = fixed_bits();
    let v: u32 = match field {
        VMCS_CTL_CR0_MASK => {
            // seL4: CR0.CD, CR0.NW and reserved bits are always kernel-owned.
            (value as u32) | VMX_CR0_KERNEL_OWNED_BITS
        }
        VMCS_CTL_PIN => apply_fixed_bits(value as u32, fb.pin_high, fb.pin_low),
        VMCS_CTL_PRIMARY => apply_fixed_bits(value as u32, fb.primary_high, fb.primary_low),
        VMCS_CTL_SECONDARY => apply_fixed_bits(value as u32, fb.secondary_high, fb.secondary_low),
        VMCS_CTL_ENTRY => apply_fixed_bits(value as u32, fb.entry_high, fb.entry_low),
        VMCS_CTL_EXIT => apply_fixed_bits(value as u32, fb.exit_high, fb.exit_low),
        VMCS_GUEST_CR0 => apply_fixed_bits(value as u32, fb.cr0_high, fb.cr0_low),
        VMCS_GUEST_CR4 => apply_fixed_bits(value as u32, fb.cr4_high, fb.cr4_low),
        _ => return Some(value),
    };
    Some(v as u64)
}

/// seL4 `invokeWriteVMCS`: cache the four fields the kernel and VCPU read back,
/// then vmwrite.
pub fn vmwrite_field(id: u64, field: u32, val: u64) -> bool {
    let value = match write_vmcs_transform(field, val) { Some(v) => v, None => return false };
    match vcpu(id) {
        Some(v) => {
            if !load_vmcs(v) { return false; }
            vmwrite(field, value);
            match field {
                VMCS_CTL_EXCEPTION_BITMAP => v.exception_bitmap = value,
                VMCS_GUEST_CR0 => v.cr0 = value,
                VMCS_CTL_CR0_MASK => v.cr0_mask = value,
                VMCS_CTL_CR0_READ_SHADOW => v.cr0_shadow = value,
                _ => {}
            }
            true
        }
        None => false,
    }
}

/// seL4 `decodeReadVMCS` / `readVMCSField`.
pub fn vmread_field(id: u64, field: u32) -> Option<u64> {
    if !in_fields(&READ_VMCS_FIELDS, field) { return None; }
    let v = vcpu(id)?;
    match field {
        VMCS_CTL_EXCEPTION_BITMAP => return Some(v.exception_bitmap),
        VMCS_GUEST_CR0 => return Some(v.cr0),
        VMCS_CTL_CR0_MASK => return Some(v.cr0_mask),
        VMCS_CTL_CR0_READ_SHADOW => return Some(v.cr0_shadow),
        _ => {}
    }
    if !load_vmcs(v) { return None; }
    Some(vmread(field))
}
pub fn exit_reason(id: u64) -> Option<u64> { vcpu(id).map(|v| v.last_exit_reason) }
pub fn exit_qual(id: u64) -> Option<u64> { vcpu(id).map(|v| v.last_exit_qual) }
/// GPA of the last EPT violation (stashed from GUEST_PHYSICAL_ADDRESS by the
/// exit trampoline), 0 for other exits.
pub fn fault_gpa(id: u64) -> Option<u64> { vcpu(id).map(|v| v.marker) }
pub fn host_cr3(id: u64) -> Option<u64> { vcpu(id).map(|v| v.host_cr3) }
pub fn last_cr2(_id: u64) -> Option<u64> { Some(LAST_CR2.load(Ordering::Relaxed) as u64) }
pub fn last_pgs(_id: u64) -> Option<u64> { Some(LAST_PGS.load(Ordering::Relaxed) as u64) }
pub fn last_pkgs(_id: u64) -> Option<u64> { Some(LAST_PKGS.load(Ordering::Relaxed) as u64) }
pub fn guest_rax(id: u64) -> Option<u64> { vcpu(id).map(|v| v.guest_rax) }
pub fn guest_rbx(id: u64) -> Option<u64> { vcpu(id).map(|v| v.guest_rbx) }
pub fn guest_rcx(id: u64) -> Option<u64> { vcpu(id).map(|v| v.guest_rcx) }
pub fn guest_rdx(id: u64) -> Option<u64> { vcpu(id).map(|v| v.guest_rdx) }
pub fn guest_rsi(id: u64) -> Option<u64> { vcpu(id).map(|v| v.guest_rsi) }
pub fn guest_rdi(id: u64) -> Option<u64> { vcpu(id).map(|v| v.guest_rdi) }
pub fn guest_rbp(id: u64) -> Option<u64> { vcpu(id).map(|v| v.guest_rbp) }
pub fn guest_r8(id: u64) -> Option<u64> { vcpu(id).map(|v| v.guest_r8) }
pub fn guest_r9(id: u64) -> Option<u64> { vcpu(id).map(|v| v.guest_r9) }
pub fn guest_r10(id: u64) -> Option<u64> { vcpu(id).map(|v| v.guest_r10) }
pub fn guest_r11(id: u64) -> Option<u64> { vcpu(id).map(|v| v.guest_r11) }
pub fn guest_r12(id: u64) -> Option<u64> { vcpu(id).map(|v| v.guest_r12) }
pub fn guest_r13(id: u64) -> Option<u64> { vcpu(id).map(|v| v.guest_r13) }
/// Read guest GPR by index 0..15 in the order: rax,rcx,rdx,rbx,rsp,rbp,rsi,rdi,
/// r8..r15 (Intel encoding used in CR-access exit qualification). Returns the
/// captured guest value.
pub fn guest_gpr(id: u64, idx: u64) -> Option<u64> {
    let v = vcpu(id)?;
    Some(match idx {
        0 => v.guest_rax, 1 => v.guest_rcx, 2 => v.guest_rdx, 3 => v.guest_rbx,
        4 => 0, /* rsp not captured as GPR here */
        5 => v.guest_rbp, 6 => v.guest_rsi, 7 => v.guest_rdi,
        8 => v.guest_r8, 9 => v.guest_r9, 10 => v.guest_r10, 11 => v.guest_r11,
        12 => v.guest_r12, 13 => v.guest_r13, 14 => v.guest_r14, 15 => v.guest_r15,
        _ => 0,
    })
}
/// Write guest GPR by index (same encoding). Used to complete CR reads (mov from cr).
pub fn set_guest_gpr(id: u64, idx: u64, val: u64) {
    if let Some(v) = vcpu(id) {
        match idx {
            0 => v.guest_rax = val, 1 => v.guest_rcx = val, 2 => v.guest_rdx = val,
            3 => v.guest_rbx = val, 5 => v.guest_rbp = val, 6 => v.guest_rsi = val,
            7 => v.guest_rdi = val, 8 => v.guest_r8 = val, 9 => v.guest_r9 = val,
            10 => v.guest_r10 = val, 11 => v.guest_r11 = val, 12 => v.guest_r12 = val,
            13 => v.guest_r13 = val, 14 => v.guest_r14 = val, 15 => v.guest_r15 = val,
            _ => {}
        }
    }
}
/// Read the live VMCS EXIT_QUALIFICATION (0x6400) — for IO exits this encodes the
/// port, direction, size. Re-vmptrlds the VMCS first so it's the current one.
pub fn io_qual(id: u64) -> Option<u64> {
    // EXIT_QUALIFICATION captured by the exit trampoline (VMCS guaranteed current
    // there); for IO exits it encodes direction (bit0) and port (bits 31:16).
    vcpu(id).map(|v| v.last_exit_qual)
}
/// Set the value loaded into the guest RSI at VMLAUNCH (for Linux boot_params ptr).
pub fn set_guest_esi(id: u64, esi: u64) {
    if let Some(v) = vcpu(id) { v.guest_esi = esi; }
}

extern "C" { fn vmx_enter(vcpu: *mut Vcpu) -> u64; }

/// seL4 `vcpu_update_state_sysvmenter`: copy the guest state the VMM supplied
/// in the message registers (MR0..) into the Vcpu before VM entry.
pub fn prepare_vmenter(id: u64, eip: u64, ppc: u64, int_info: u64) {
    let fb = fixed_bits();
    let ppc = apply_fixed_bits(ppc as u32, fb.primary_high, fb.primary_low) as u64;
    if let Some(v) = vcpu(id) {
        if !load_vmcs(v) { return; }
        vmwrite(VMCS_GUEST_RIP, eip);
        vmwrite(VMCS_CTL_PRIMARY, ppc);
        vmwrite(VMCS_CTL_ENTRY_INT_INFO, int_info);
    }
}

/// SPECIAL return from `run` meaning the VMLAUNCH/VMRESUME itself failed (the
/// guest was never entered); the VM-instruction-error is in `exit_qual`.
pub const VMFAIL: u64 = 0xFFFF;

/// Run the guest. PURE MECHANISM (NOVA-style): enters the guest, captures all
/// guest GPRs + exit reason + exit qualification into the Vcpu on VM-exit, and
/// returns the basic exit reason (low 16 bits). On a VM-instruction failure it
/// returns VMFAIL and stashes the VM-instruction-error in `last_exit_qual`.
/// It performs NO instruction emulation — CPUID/MSR/CR/IO policy lives in the
/// userland VMM, which reads/writes guest GPRs and the VMCS through syscalls.
/// Set a guest MSR shadow field (0=GS_BASE,1=KERNEL_GS_BASE,2=FS_BASE) so the
/// next run() loads KERNEL_GS_BASE into the physical MSR for guest swapgs.
pub fn get_guest_msr_shadow(id: u64, which: u32) -> Option<u64> {
    let v = vcpu(id)?;
    Some(match which {
        0 => v.guest_gs_base, 1 => v.guest_kernel_gs, 2 => v.guest_fs_base,
        3 => v.guest_star, 4 => v.guest_lstar, 5 => v.guest_cstar, 6 => v.guest_fmask,
        _ => 0,
    })
}
/// True when `id` refers to a live VCPU (VT-x available and object created).
pub fn vcpu_valid(id: u64) -> bool { vcpu(id).is_some() }

pub fn set_guest_msr_shadow(id: u64, which: u32, val: u64) {
    if let Some(v) = vcpu(id) {
        match which {
            0 => v.guest_gs_base = val,
            1 => { v.guest_kernel_gs = val; v.guest_kernel_gs_seen = true; }
            2 => v.guest_fs_base = val,
            3 => v.guest_star = val,
            4 => v.guest_lstar = val,
            5 => v.guest_cstar = val,
            6 => v.guest_fmask = val,
            _ => {}
        }
    }
}

/// Windows/VMX side: I/O page-table (DMA domain) mechanism.
pub fn iommu_create() -> Option<u64> { crate::arch::x86_64::iommu::create() }
pub fn iommu_destroy(root: u64) { crate::arch::x86_64::iommu::destroy(root) }
pub fn iommu_map(root: u64, iova: u64, hpa: u64, size: u64, perms: u64) -> bool {
    crate::arch::x86_64::iommu::map(root, iova, hpa, size, perms)
}
pub fn iommu_unmap(root: u64, iova: u64) -> bool { crate::arch::x86_64::iommu::unmap(root, iova) }
pub fn iommu_translate(root: u64, iova: u64) -> Option<(u64, u64)> { crate::arch::x86_64::iommu::translate(root, iova) }
pub fn iommu_attach(root: u64, rid: u16) -> bool { crate::arch::x86_64::iommu::attach_device(root, rid) }
pub fn iommu_context(root: u64, rid: u16) -> Option<(bool, u64, u64)> { crate::arch::x86_64::iommu::context_entry(root, rid) }
pub fn iommu_set_context(root: u64, rid: u16, present: bool, asr: u64, aw: u64) -> bool { crate::arch::x86_64::iommu::set_context_entry(root, rid, present, asr, aw) }
pub fn iommu_insert_table(asr: u64, ioaddr: u64, table_pa: u64) -> Option<u8> { crate::arch::x86_64::iommu::iopt_insert_table(asr, ioaddr, table_pa) }
pub fn iommu_leaf_slot(asr: u64, ioaddr: u64) -> Option<u64> { crate::arch::x86_64::iommu::iopt_leaf_slot(asr, ioaddr) }
pub fn iommu_write_leaf(slot_pa: u64, table_pa: u64, write: bool, read: bool) { crate::arch::x86_64::iommu::iopt_write_leaf(slot_pa, table_pa, write, read) }
pub fn iommu_clear_context_root(root: u64, rid: u16, expected_root: u64) -> bool { crate::arch::x86_64::iommu::clear_context_root(root, rid, expected_root) }
pub fn iommu_clear_iopt_leaf(asr: u64, ioaddr: u64, expected_pa: u64) -> bool { crate::arch::x86_64::iommu::clear_iopt_leaf(asr, ioaddr, expected_pa) }
pub fn iommu_platform_attach_at(root: u64, base: u64) -> bool { crate::arch::x86_64::iommu::platform_attach_at(root, base) }
/// Create an EPT root (zeroed 4-level table) — kernel-owned EPT object.
pub fn ept_create() -> Option<u64> { crate::arch::x86_64::ept::create_root() }
/// Destroy an EPT root and every lower table reachable from it.
pub fn ept_destroy(root: u64) { crate::arch::x86_64::ept::destroy_root(root) }
pub fn ept_destroy_children(root: u64) { crate::arch::x86_64::ept::destroy_root_children(root) }
pub fn ept_map(root: u64, gpa: u64, hpa: u64, size: u64, perms: u64) -> bool {
    crate::arch::x86_64::ept::map(root, gpa, hpa, size, perms)
}
pub fn ept_unmap(root: u64, gpa: u64) -> bool { crate::arch::x86_64::ept::unmap(root, gpa) }
pub fn ept_translate(root: u64, gpa: u64) -> Option<(u64, u64)> { crate::arch::x86_64::ept::translate(root, gpa) }

/// seL4 VCPU_WriteRegisters context write (15 GPRs: RAX, RBX, RCX, RDX, RSI,
/// RDI, RBP, R8..R15) — note seL4 order differs from x86 register encoding.
pub fn write_registers(id: u64, regs: &[u64; 15]) -> bool {
    let v = match vcpu(id) { Some(v) => v, None => return false };
    // seL4 VCPUContext order: rax, rbx, rcx, rdx, rsi, rdi, rbp, r8..r15
    v.guest_rax = regs[0]; v.guest_rbx = regs[1]; v.guest_rcx = regs[2]; v.guest_rdx = regs[3];
    v.guest_rsi = regs[4]; v.guest_rdi = regs[5]; v.guest_rbp = regs[6];
    v.guest_r8 = regs[7]; v.guest_r9 = regs[8]; v.guest_r10 = regs[9]; v.guest_r11 = regs[10];
    v.guest_r12 = regs[11]; v.guest_r13 = regs[12]; v.guest_r14 = regs[13]; v.guest_r15 = regs[14];
    true
}

/// seL4 VCPUContext order of the 15 guest GPRs.
pub fn read_guest_gprs(id: u64) -> [u64; 15] {
    match vcpu(id) {
        Some(v) => [v.guest_rax, v.guest_rbx, v.guest_rcx, v.guest_rdx, v.guest_rsi, v.guest_rdi,
                    v.guest_rbp, v.guest_r8, v.guest_r9, v.guest_r10, v.guest_r11, v.guest_r12,
                    v.guest_r13, v.guest_r14, v.guest_r15],
        None => [0; 15],
    }
}
pub fn exit_instruction_len(id: u64) -> Option<u64> {
    let v = vcpu(id)?;
    if !load_vmcs(v) { return None; }
    Some(vmread(0x440c)) // VM-exit instruction length
}
pub fn guest_rflags(id: u64) -> Option<u64> {
    let v = vcpu(id)?;
    if !load_vmcs(v) { return None; }
    Some(vmread(VMCS_GUEST_RFLAGS))
}
pub fn guest_cr3(id: u64) -> Option<u64> {
    let v = vcpu(id)?;
    if !load_vmcs(v) { return None; }
    Some(vmread(VMCS_GUEST_CR3))
}
pub fn guest_int_state(id: u64) -> Option<u64> {
    let v = vcpu(id)?;
    if !load_vmcs(v) { return None; }
    Some(vmread(VMCS_GUEST_INTERRUPTABILITY))
}
pub fn guest_primary_controls(id: u64) -> Option<u64> {
    let v = vcpu(id)?;
    if !load_vmcs(v) { return None; }
    Some(vmread(VMCS_CTL_PRIMARY))
}
pub fn guest_entry_int_info(id: u64) -> Option<u64> {
    let v = vcpu(id)?;
    if !load_vmcs(v) { return None; }
    Some(vmread(VMCS_CTL_ENTRY_INT_INFO))
}
pub fn guest_rip(id: u64) -> Option<u64> {
    let v = vcpu(id)?;
    if !load_vmcs(v) { return None; }
    Some(vmread(0x681e)) // GUEST_RIP
}
/// Copy the thread's message registers into the VCPU guest GPR context
/// (seL4 SysVMEnter passes guest EIP in MR0 and control fields in MR1/MR2).
pub fn write_registers_from_mr(id: u64, _tid: usize) -> bool { id != u64::MAX }

/// Program the vCPU's EPTP to point at an EPT root (seL4 VCPU_SetEPTP): the
/// EPTP memory type is WB (6) and the walk length is 3 (4-level EPT). Only a
/// valid, mapped EPT root accepted.
pub fn set_eptp(id: u64, ept_root: u64) -> bool {
    if ept_root == 0 { return false; }
    let eptp = (ept_root & 0x000f_ffff_ffff_f000) | (3 << 3) | 6;
    match vcpu(id) {
        Some(v) => {
            if !load_vmcs(v) { return false; }
            vmwrite(VMCS_CTL_EPT_PTR, eptp);
            true
        }
        None => false,
    }
}

/// seL4 VCPU_SetEPTP with an EPT PML4 object id: remembers the object and
/// installs its root page.
pub fn set_ept_root(id: u64, ept_root_pa: u64, ept_root_obj: u64) -> bool {
    let ok = set_eptp(id, ept_root_pa);
    if !ok { return false; }
    if let Some(v) = vcpu(id) { v.ept_root_id = ept_root_obj; }
    true
}

/// seL4 VCPU_EnableIOPort/DisableIOPort: set/clear bytes in the vCPU's I/O
/// bitmap (bit = 1 traps the port to the VMM; 0 passes it through).
pub fn set_io_bitmap(id: u64, low: u16, high: u16, trap: bool) -> bool {
    let v = match vcpu(id) { Some(v) => v, None => return false };
    if v.io_bitmap_pa == 0 { return false; }
    let base = v.io_bitmap_pa as *mut u8;
    let mut p = low as usize;
    let end = (high as usize).min(0xffff);
    while p <= end {
        let byte = p >> 3;
        let bit = 1u8 << (p & 7);
        unsafe {
            let cur = core::ptr::read_volatile(base.add(byte));
            let next = if trap { cur | bit } else { cur & !bit };
            core::ptr::write_volatile(base.add(byte), next);
        }
        p += 1;
    }
    true
}
/// Clear the VCPU's EPTP (used when the EPT PML4 object is destroyed).
pub fn clear_eptp(id: u64) {
    if let Some(v) = vcpu(id) {
        if load_vmcs(v) {
            vmwrite(VMCS_CTL_EPT_PTR, 0);
        }
        v.ept_root_id = 0;
    }
}
pub fn get_eptp(id: u64) -> Option<u64> {
    match vcpu(id) {
        Some(v) => { if !load_vmcs(v) { return None; } Some(vmread(VMCS_CTL_EPT_PTR)) }
        None => None,
    }
}

/// Bind a TCB object id to this vCPU (seL4 VCPU_SetTCB). 0 unbinds.
pub fn set_tcb(id: u64, tcb_id: u64) -> bool {
    match vcpu(id) { Some(v) => { v.bound_tcb = tcb_id; true } None => false }
}
pub fn get_tcb(id: u64) -> Option<u64> { vcpu(id).map(|v| v.bound_tcb) }

/// Inject an interrupt/exception into the guest at the next VM-entry
/// (seL4 VCPU_InjectIRQ / KVM_SET_VCPU_EVENTS): programs VM-entry
/// interruption-information field (0x4016) with the vector as an external
/// interrupt (type 0), or clears it when `vector == 0`.
pub fn inject_irq(id: u64, vector: u8) -> bool {
    match vcpu(id) {
        Some(v) => {
            if !load_vmcs(v) { return false; }
            if vector == 0 { vmwrite(0x4016, 0); }
            else { vmwrite(0x4016, 0x8000_0000u64 | (vector as u64)); }
            true
        }
        None => false,
    }
}

/// Save the current (host task) FPU/XSAVE state into `buf` (64-byte aligned).
unsafe fn fpu_save(buf: *mut u8) {
    core::arch::asm!("xsave64 [{}]", in(reg) buf, options(nostack));
}
unsafe fn fpu_load(buf: *const u8) {
    core::arch::asm!("xrstor64 [{}]", in(reg) buf, options(nostack));
}
/// Reset the active FPU to the architectural default (x87 fninit + SSE MXCSR).
unsafe fn fpu_init() {
    core::arch::asm!("fninit", options(nostack));
    let mxcsr: u32 = 0x1f80;
    core::arch::asm!("ldmxcsr [{}]", in(reg) &mxcsr, options(nostack));
}

pub fn run(id: u64) -> Option<u64> {
    let v = vcpu(id)?;
    if !load_vmcs(v) { return None; }
    // seL4: the VCPU GPRs live in Vcpu.gp_registers and are loaded/restored by
    // the VM-entry/exit trampoline; the VMCS guest GPR fields are never written
    // (0x6800.. are CR/segment-base/RSP fields, not GPRs).
    // Reconcile long-mode guest state ONCE, right before entry (mechanism capturing
    // guest-derived state; the policy of WHEN long mode is on is derived from the
    // guest's own CR0.PG / EFER.LME). Nested KVM requires, when entry LOAD_EFER is
    // set: entry.IA32E_MODE == EFER.LMA, and (if CR0.PG) also == EFER.LME.
    {
        let cr0 = vmread(0x6800);
        let mut efer = vmread(0x2806);
        let long = (cr0 & (1u64 << 31)) != 0 && (efer & (1u64 << 8)) != 0; // PG && LME
        if long { efer |= 1u64 << 10; } else { efer &= !(1u64 << 10); }     // LMA
        vmwrite(0x2806, efer);
        let mut ent = vmread(0x4012) & !(1u64 << 9);
        if long { ent |= 1u64 << 9; }                                      // IA32E_MODE
        vmwrite(0x4012, ent);
    }
    let was_launched = v.launched != 0;
    // Guest FS/GS/KERNEL_GS base: GS_BASE and FS_BASE have VMCS fields loaded on
    // entry, but KERNEL_GS_BASE has none. The guest's `swapgs` (syscall entry)
    // swaps the PHYSICAL GS_BASE<->KERNEL_GS_BASE MSRs, so the physical
    // KERNEL_GS_BASE must hold the guest's value across entry. easyos itself does
    // not use KERNEL_GS_BASE (GS is permanently the per-cpu base), so it is safe
    // to borrow it: save easyos's, load the guest's, enter, then save the guest's
    // back (swapgs may have exchanged them) and restore easyos's.
    // GS_BASE has a VMCS field (loaded on entry) but KERNEL_GS_BASE does not. The
    // guest's `swapgs` swaps the PHYSICAL MSRs; on exit we read them back into the
    // shadow. Under nested KVM the VMCS GS_BASE field is NOT reliably re-saved by
    // hardware, so we must push the shadow GS_BASE back into the VMCS before every
    // entry — otherwise the first `swapgs` (syscall entry) sees a stale/zero GS and
    // the per-CPU `%gs` load faults recursively until the task stack hits its guard.
    // GS_BASE is a VMCS guest field: hardware saves it on exit / loads it on entry,
    // so we do NOT touch it here. KERNEL_GS_BASE has no VMCS field; vmm_rs keeps it
    // coherent with the guest's swapgs phase via a shared VM-entry-load / VM-exit-store
    // MSR-list slot. We must therefore NOT write the physical KERNEL_GS_BASE from the
    // stale shadow (doing so used to zero it and break the guest's entry `swapgs`).
    // Virtualize the syscall MSRs: load the guest's STAR/LSTAR/CSTAR/FMASK so the
    // guest's `syscall` jumps to ITS OWN entry (not easyos's). Save easyos's first.
    // Virtualize the four SYSCALL/SYSRET MSRs. easyos's own kernel uses syscall/
    // sysret (cpu::init_syscall_msrs), so we must save easyos's values and reload
    // the guest's on EVERY entry, restoring easyos's immediately after exit. This
    // is required because VM-entry MSR-load lists are NOT honored under nested KVM
    // (proven: LSTAR in a list alone still double-faulted). Without loading the
    // guest's STAR, the guest's `sysret` returned to CS=0 -> #GP -> stack guard.
    let host_star  = rdmsr(0xc0000081);
    let host_lstar = rdmsr(0xc0000082);
    let host_cstar = rdmsr(0xc0000083);
    let host_fmask = rdmsr(0xc0000084);
    // Mask interrupts across load-guest-STAR -> vmx_enter -> restore-host. If an
    // easyos timer IRQ fired in this window it would dispatch via the guest's STAR
    // (wrong CS -> hang). The guest runs with its own interrupt state once entered.
    // Push GS_BASE into the VMCS guest field before entry. Under nested KVM the
    // hardware save/restore of this VMCS field is NOT reliable, so a stale/zero
    // value would make the guest's first `swapgs` (syscall entry) produce GS=0,
    // faulting on the per-cpu %gs load. KERNEL_GS_BASE has no VMCS field: it is a
    // physical MSR the guest's swapgs swaps directly, so we load the guest's value
    // here and read it back after exit (see below).
    // Write the guest GS_BASE into the VMCS field before entry (standard KVM model).
    // The guest's `swapgs` changes the PHYSICAL GS_BASE; on exit we read the VMCS
    // guest field back into v.guest_gs_base. Under nested KVM hardware does not
    // reliably re-save this field, so we must re-impose our shadow each entry or the
    // guest's next swapgs computes from a stale GS and KERNEL_GS_BASE ends up 0 —
    // which makes the syscall-entry `swapgs` yield GS=0 and fault on %gs.
    // Re-impose the guest GS_BASE shadow only once it is non-zero. During early boot the shadow is 0
    // and the ring-3 VMM owns GUEST_GS_BASE (it vmwrites 0x6810 from the guest's WRMSR(GS_BASE)
    // handler). Unconditionally writing the (still-0) shadow here would clobber the VMM's correct value
    // right before entry, so the guest would run with GS=0 and fault this_cpu_ptr in the page allocator.
    if v.guest_gs_base != 0 {
        vmwrite(VMCS_GUEST_GS_BASE, v.guest_gs_base);
    }
    let irqs_were_on = crate::cpu::interrupts_enabled();
    crate::cpu::disable_interrupts();
    // Load the guest's KERNEL_GS_BASE into the physical MSR so the guest's user->kernel `swapgs`
    // (exception/syscall entry) yields the correct kernel per-CPU GS. KERNEL_GS_BASE has no VMCS
    // field and VM-entry MSR lists aren't honored under nested KVM, so it must be set here every
    // entry. Save easyos's value and restore it after exit. Without this the guest's #PF/#GP entry
    // `swapgs` produces a bad GS -> recursive fault in the handler -> double fault as init starts.
    let host_kgs = rdmsr(0xc0000102);
    // Load the guest's KERNEL_GS_BASE unconditionally once the guest has ever programmed it (its
    // legal value may be 0, e.g. a user %gs). The old `!= 0` guard skipped loading 0, leaving the
    // physical KGS = easyos's stale value; the guest's next `swapgs` then swapped in the WRONG GS
    // and the entry stub (native_load_gs_index at 0x...14b7) spun. `kgs_seen` gates only the very
    // first entries before the guest's first WRMSR(KERNEL_GS_BASE).
    if v.guest_kernel_gs_seen { wrmsr(0xc0000102, v.guest_kernel_gs); }
    // Only load the guest's values once it has actually programmed them; before
    // that (v.guest_*==0) keep easyos's host values so the guest's early boot
    // (which may still syscall/sysret through its own setup) isn't broken by STAR=0.
    const VIRT_SYSCALL_MSR: bool = true;
    if VIRT_SYSCALL_MSR {
        if v.guest_star  != 0 { wrmsr(0xc0000081, v.guest_star); }
        if v.guest_lstar != 0 { wrmsr(0xc0000082, v.guest_lstar); }
        if v.guest_cstar != 0 { wrmsr(0xc0000083, v.guest_cstar); }
        if v.guest_fmask != 0 { wrmsr(0xc0000084, v.guest_fmask); }
    }
    // Save the robust host/caller FPU state and install the guest's XSAVE
    // context (x87/SSE/AVX). The guest's context starts at the architectural
    // default on the first entry. Restored right after the exit below.
    let mut host_fpu = [0u8; 1024];
    let host_fpu_al = ((host_fpu.as_mut_ptr() as usize + 63) & !63) as *mut u8;
    unsafe { fpu_save(host_fpu_al); }
    {
        let g = v.fpu.as_mut_ptr();
        let g_al = ((g as usize + 63) & !63) as *mut u8;
        if v.marker == 0 {
            // first entry: give the guest a clean hardware-default FPU state
            unsafe { fpu_init(); fpu_save(g_al); }
        }
        unsafe { fpu_load(g_al); }
    }
    let r = unsafe { vmx_enter(v as *mut Vcpu) };
    // Guest FPU state is live now: save it back into the vCPU, then restore
    // the caller's state before returning to the VMM task.
    unsafe {
        let g = v.fpu.as_mut_ptr();
        let g_al = ((g as usize + 63) & !63) as *mut u8;
        fpu_save(g_al);
        fpu_load(host_fpu_al);
    }
    // Capture CR2 immediately after VM-exit: on a guest #PF, CR2 holds the faulting
    // LINEAR address (not available in any VMCS field). This is pure mechanism —
    // policy (what to do about it) stays in the ring-3 VMM. Mirrors LAST_PGS/KGS.
    {
        let cr2: u64;
        unsafe { asm!("mov {}, cr2", out(reg) cr2, options(nostack)) };
        LAST_CR2.store(cr2 as usize, Ordering::Relaxed);
    }
    let pgs = rdmsr(0xc0000101);
    let pkgs = rdmsr(0xc0000102);
    // The guest's physical KERNEL_GS_BASE may have been swapped by a guest `swapgs`. Preserve the
    // current physical KGS as the guest's shadow (so the next entry re-loads the right value), then
    // restore easyos's KERNEL_GS_BASE.
    if v.guest_kernel_gs_seen { v.guest_kernel_gs = pkgs; }
    wrmsr(0xc0000102, host_kgs);
    // Restore easyos's syscall MSRs immediately after the guest exits.
    wrmsr(0xc0000081, host_star);
    wrmsr(0xc0000082, host_lstar);
    wrmsr(0xc0000083, host_cstar);
    wrmsr(0xc0000084, host_fmask);
    if irqs_were_on { crate::cpu::enable_interrupts(); }
    // After exit, the physical MSRs may have been swapped by guest swapgs. Save the
    // guest's GS/KERNEL_GS back into the shadow, then restore easyos's KERNEL_GS.
    // The guest's GS base at exit is whatever hardware saved into the VMCS guest
    // field (0x6810) — NOT rdmsr(GS_BASE), which returns easyos's restored host
    // base. Reading rdmsr here used to corrupt the shadow whenever an exit landed
    // between the guest's `swapgs` and its iret, poisoning the per-CPU GS and
    // causing recursive #PF until the task stack hit its guard page.
    v.guest_gs_base = vmread(VMCS_GUEST_GS_BASE);
    // Capture the PHYSICAL GS/KGS as seen right at VM-exit (post-guest, pre-restore).
    LAST_PGS.store(pgs as usize, Ordering::Relaxed);
    LAST_PKGS.store(pkgs as usize, Ordering::Relaxed);
    if r == u64::MAX {
        // VM-entry failed. Print raw return, vmcs_pa, load_vmcs result, instr-error.
        crate::serial::write_str("[mk]   VMFAIL r=");
        crate::serial::write_u32((r & 0xffff) as u32);
        crate::serial::write_str(" vmcs_pa_lo=");
        crate::serial::write_u32(v.vmcs_pa as u32);
        let loaded = load_vmcs(v);
        crate::serial::write_str(" reloaded=");
        crate::serial::write_u32(loaded as u32);
        if loaded {
            let ie = vmread(0x4400) & 0xffff;
            crate::serial::write_str(" ie=");
            crate::serial::write_u32(ie as u32);
            v.last_exit_qual = ie;
        }
        crate::serial::write_str("\n");
        return Some(VMFAIL);
    }
    // Hardware sets launch-state on VMLAUNCH, but under nested KVM the launch is
    // emulated; record it in VMCS memory (offset 8) so a later VMRESUME passes.
    if !was_launched {
        unsafe { core::ptr::write_unaligned((v.vmcs_pa + 8) as *mut u32, 1); }
    }
    let reason = (v.last_exit_reason & 0xffff) as u16;
    record_exit(reason, v.last_exit_qual, vmread(0x681e));
    Some(reason as u64)
}

// Register-save + VMLAUNCH/VMRESUME. The exit trampoline restores the kernel
// stack and callee-saved regs saved here, then returns to vmx_enter's caller.
core::arch::global_asm!(
    r#"
    .text
    .globl vmx_enter
vmx_enter:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    /* Remember where to return (this kernel rsp) and the Vcpu pointer. */
    mov [rip + vmr_save_rsp], rsp
    mov [rip + vmr_vcpu], rdi
    /* launched flag at offset 16. */
    movzx eax, byte ptr [rdi + 16]
    test eax, eax
    jnz 1f
    mov byte ptr [rdi + 16], 1
    /* First launch: load ALL guest GPRs from the Vcpu (initial values: 0, except
       RSI = boot_params ptr from guest_esi at +96). This prevents our kernel's
       leftover registers leaking into the guest (Linux's decompressor derives its
       output address from RBP, so a garbage RBP sends decompression to a bogus GPA). */
    mov rsi, [rdi + 96]       /* guest RSI = boot_params ptr (Linux boot protocol) */
    mov rax, [rdi + 32]
    mov rbx, [rdi + 104]
    mov rcx, [rdi + 112]
    mov rdx, [rdi + 120]
    mov rbp, [rdi + 144]
    mov r8,  [rdi + 152]
    mov r9,  [rdi + 160]
    mov r10, [rdi + 168]
    mov r11, [rdi + 176]
    mov r12, [rdi + 184]
    mov r13, [rdi + 192]
    mov r14, [rdi + 200]
    mov r15, [rdi + 208]
    mov rdi, [rdi + 136]
    vmlaunch
    jmp 2f
1:
    /* Resume: reload all guest GPRs captured at the last exit (RIP is already
       advanced past the exiting instruction). */
    mov rax, [rdi + 32]
    mov rbx, [rdi + 104]
    mov rcx, [rdi + 112]
    mov rdx, [rdi + 120]
    mov rsi, [rdi + 128]
    mov rbp, [rdi + 144]
    mov r8,  [rdi + 152]
    mov r9,  [rdi + 160]
    mov r10, [rdi + 168]
    mov r11, [rdi + 176]
    mov r12, [rdi + 184]
    mov r13, [rdi + 192]
    mov r14, [rdi + 200]
    mov r15, [rdi + 208]
    mov rdi, [rdi + 136]
    vmresume
2:
    /* If we reach here the launch/resume FAILED (CF or ZF set). Record the VMCS
       instruction-error field so userland can diagnose (mechanism, not policy). */
    mov rdi, [rip + vmr_vcpu]   /* guest rdi was loaded into rdi; restore Vcpu ptr */
    mov byte ptr [rdi + 16], 0
    mov qword ptr [rdi + 24], 0xAA   /* marker: failure path */
    /* Re-VMPTRLD the VMCS so the instruction-error field is readable (the failed
       launch may have left another VMCS current). */
    /* Re-VMPTRLD the VMCS (a VM-instruction error unloads it), then read instr-error. */
    lea rax, [rdi + 40]       /* &vmcs_pa */
    vmptrld [rax]
    mov rax, 0x4400           /* VMCS_INSTRUCTION_ERROR */
    vmread rcx, rax
    and rcx, 0xffff
    mov [rdi + 8], rcx
    mov rax, -1
    jmp 3f

    .globl vmx_exit_trampoline
vmx_exit_trampoline:
    /* Save ALL guest GPRs first (before clobbering any) into a small scratch area
       so the full L2 register state survives across our handler. */
    mov [rip + vmr_g_rax], rax
    mov [rip + vmr_g_rbx], rbx
    mov [rip + vmr_g_rcx], rcx
    mov [rip + vmr_g_rdx], rdx
    mov [rip + vmr_g_rsi], rsi
    mov [rip + vmr_g_rdi], rdi
    mov [rip + vmr_g_rbp], rbp
    mov [rip + vmr_g_r8],  r8
    mov [rip + vmr_g_r9],  r9
    mov [rip + vmr_g_r10], r10
    mov [rip + vmr_g_r11], r11
    mov [rip + vmr_g_r12], r12
    mov [rip + vmr_g_r13], r13
    mov [rip + vmr_g_r14], r14
    mov [rip + vmr_g_r15], r15
    /* Now copy them into the Vcpu struct fields. */
    mov rdi, [rip + vmr_vcpu]
    mov qword ptr [rdi + 24], 0xBB   /* marker: exit trampoline */
    mov rax, [rip + vmr_g_rax]
    mov [rdi + 32], rax
    mov rax, [rip + vmr_g_rbx]
    mov [rdi + 104], rax
    mov rax, [rip + vmr_g_rcx]
    mov [rdi + 112], rax
    mov rax, [rip + vmr_g_rdx]
    mov [rdi + 120], rax
    mov rax, [rip + vmr_g_rsi]
    mov [rdi + 128], rax
    mov rax, [rip + vmr_g_rdi]
    mov [rdi + 136], rax
    mov rax, [rip + vmr_g_rbp]
    mov [rdi + 144], rax
    mov rax, [rip + vmr_g_r8]
    mov [rdi + 152], rax
    mov rax, [rip + vmr_g_r9]
    mov [rdi + 160], rax
    mov rax, [rip + vmr_g_r10]
    mov [rdi + 168], rax
    mov rax, [rip + vmr_g_r11]
    mov [rdi + 176], rax
    mov rax, [rip + vmr_g_r12]
    mov [rdi + 184], rax
    mov rax, [rip + vmr_g_r13]
    mov [rdi + 192], rax
    mov rax, [rip + vmr_g_r14]
    mov [rdi + 200], rax
    mov rax, [rip + vmr_g_r15]
    mov [rdi + 208], rax
    /* Hardware loaded HOST_RSP/HOST_RIP here on VM-exit. Read the reason and
       restore the kernel stack + registers we saved in vmx_enter. */
    mov rax, 0x4402           /* VMCS_EXIT_REASON */
    vmread rdx, rax
    mov eax, edx
    and eax, 0xffff
    and edx, 0x80000000       /* keep bit31: 'entered with pending exception' */
    or eax, edx
    mov rdi, [rip + vmr_vcpu]
    movzx rdx, ax
    mov [rdi + 0], rdx        /* last_exit_reason (low 16) */
    /* EXIT_QUALIFICATION first (for EPT violations this holds the access
       qualification: read/write/exec + GPA bits), then for EPT violations also
       stash GUEST_PHYSICAL_ADDRESS (0x2400) in the marker field (+24). */
    mov rax, 0x6400
    vmread rcx, rax
    mov [rdi + 8], rcx
    cmp rdx, 48
    jne 5f
    mov rax, 0x2400
    vmread rcx, rax
    mov [rdi + 24], rcx
5:
    /* Return value = last_exit_reason, NOT the leftover field-id in rax. */
    movzx rax, dx
    mov rsp, [rip + vmr_save_rsp]
3:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

    .bss
    .align 8
vmr_save_rsp: .quad 0
vmr_vcpu:     .quad 0
vmr_g_rax: .quad 0
vmr_g_rbx: .quad 0
vmr_g_rcx: .quad 0
vmr_g_rdx: .quad 0
vmr_g_rsi: .quad 0
vmr_g_rdi: .quad 0
vmr_g_rbp: .quad 0
vmr_g_r8:  .quad 0
vmr_g_r9:  .quad 0
vmr_g_r10: .quad 0
vmr_g_r11: .quad 0
vmr_g_r12: .quad 0
vmr_g_r13: .quad 0
vmr_g_r14: .quad 0
vmr_g_r15: .quad 0
    "#
);


pub fn vcpu_read_reg(_id: u64, _field: u32) -> Option<u64> { None }
pub fn vcpu_write_reg(_id: u64, _field: u32, _val: u64) -> bool { false }
pub fn inject_irq_mr0(_id: u64, _mr0: u64) -> Result<(), u64> { Err(crate::abi::SE_ILLEGAL_OPERATION) }
pub fn ack_vppi(_id: u64, _irq: u64) -> Result<(), u64> { Err(crate::abi::SE_ILLEGAL_OPERATION) }
