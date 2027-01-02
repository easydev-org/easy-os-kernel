//! Architecture interface the microkernel core depends on.
//!
//! Modelled on seL4's `include/arch/<arch>/arch/kernel/*.h`. The core
//! (object/cap/ipc/sched/elf/pmm/heap/sync) calls ONLY these operations; each
//! `arch/<target>` supplies an implementation with its own instructions.
//!
//! Usage from the core: `crate::arch::map_page(space, va, pa, perms)` etc. — this
//! module forwards to the selected arch's `Impl` type, so call sites never name a
//! concrete arch. x86-only machinery (PVH, LAPIC, GS, IDT/GDT) stays in
//! `arch/x86_64` and is NOT exposed here.
#![allow(dead_code)]

/// Arch-neutral page-permission bits (translated to hardware bits inside map_page).
pub mod map {
    pub const READ: u64 = 1 << 0;
    pub const WRITE: u64 = 1 << 1;
    pub const USER: u64 = 1 << 2;
    /// Execute permission. Pages are non-executable (NX) unless this bit is
    /// requested: the kernel maps data, stacks, shared pages and MMIO NX by
    /// default, and user code needs an explicit EXEC request (seL4 VMAttribute).
    pub const EXEC: u64 = 1 << 3;
}

/// The operations an arch implementation must provide.
pub trait Arch {

    const PAGE: u64;
    fn map_page(space: u64, vaddr: u64, paddr: u64, perms: u64);
    fn map_page_existing(space: u64, vaddr: u64, paddr: u64, perms: u64) -> bool;
    /// Initialise a VSpace root page (copy global kernel mappings).
    fn init_vspace_root(base: u64) -> bool;
    /// seL4 lookupPTSlot: Some(ptBitsLeft) when the leaf table path for a Frame
    /// at `vaddr`/`size` is missing (no implicit allocation on Page_Map).
    fn missing_leaf_bits(space: u64, vaddr: u64, size: u64) -> Option<u64>;
    /// seL4 lookupPDSlot/lookupPDPTSlot: Some(bitsLeft) when the parent table
    /// for a PageTableMap at `level` is missing.
    fn table_parent_missing_bits(space: u64, level: u64, vaddr: u64) -> Option<u64>;
    fn unmap_frame(space: u64, frame: u64) -> usize;
    fn unmap_va(space: u64, vaddr: u64) -> bool;
    fn protect_va(space: u64, vaddr: u64, perms: u64, attrs: u64) -> bool;
    /// Map a `size`-byte Frame (PAGE, 2 MiB or 1 GiB) at `vaddr` with `perms`,
    /// installing one huge leaf when size > PAGE. Fails if the target leaf is
    /// already occupied (no implicit splitting). seL4 Page_Map for sized frames.
    fn map_page_size(space: u64, vaddr: u64, paddr: u64, perms: u64, attrs: u64, size: u64) -> bool;
    /// Map a device (MMIO) 4 KiB page with device memory attributes (x86 PCD /
    /// aarch64 Device-nGnRnE / riscv non-cached). Used for Frames retyped from
    /// a device untyped (seL4 device Frame Page_Map).
    fn map_device_page(space: u64, vaddr: u64, paddr: u64, perms: u64, attrs: u64) -> bool;
    /// Unmap every leaf mapping that maps `frame .. frame+size` from `space`;
    /// returns the number of leaf mappings cleared (matching frame refs).
    fn unmap_frame_sized(space: u64, frame: u64, size: u64) -> usize;
    /// Explicitly split the huge leaf (2 MiB or 1 GiB) covering `vaddr` one
    /// level (2 MiB -> 512 x 4 KiB pages; 1 GiB -> 512 x 2 MiB blocks),
    /// preserving physical backing and permissions. Returns true on success.
    fn split_huge(space: u64, vaddr: u64) -> bool;
    /// Leaf mapping size covering `vaddr` (PAGE / 2 MiB / 1 GiB), 0 if unmapped.
    fn probe_mapped_size(space: u64, vaddr: u64) -> u64;
    /// Send a TLB-shootdown IPI to core `core` (x86 LAPIC fixed IPI / aarch64 GIC
    /// SGI / riscv CLINT MSIP). The target's IRQ handler flushes its current
    /// address space's TLB. No-op before IPIs/SMP are usable.
    fn send_tlb_shootdown(core: usize);
    fn new_kernel_space() -> u64;
    fn read_space() -> u64;
    fn free_user_space(space: u64);
    /// Physical PA of the page-table page at `level` covering `vaddr`.
    fn pt_table_at(space: u64, level: u64, vaddr: u64) -> Option<u64>;
    /// True if the parent-table slot for a PageTable at `level` is occupied at
    /// `vaddr` (default: any table at that level present).
    fn slot_present_at(space: u64, level: u64, vaddr: u64) -> bool {
        Self::pt_table_at(space, level, vaddr).is_some()
    }
    /// Install a PageTable's page into the parent table at `level` for `vaddr`.
    fn attach_table(space: u64, level: u64, vaddr: u64, child_pa: u64) -> bool;
    /// Remove a PageTable's page from its parent table at `level` for `vaddr`
    /// (only if the parent entry currently points to `child_pa`).
    fn detach_table(space: u64, level: u64, vaddr: u64, child_pa: u64) -> bool;
    /// seL4 auto-level PageTableMap (aarch64 `lookupPTSlot`/riscv): install
    /// `child_pa` at the first free level along the walk; returns the level.
    /// Default: not supported (x86 has per-level Map/Unmap labels instead).
    fn attach_table_auto(_space: u64, _vaddr: u64, _child_pa: u64) -> Option<u64> { None }
    /// Auto-level PageTableUnmap counterpart of `attach_table_auto`.
    fn detach_table_auto(_space: u64, _vaddr: u64, _child_pa: u64) -> bool { false }
    /// Resolve the leaf mapping covering `vaddr` as `(paddr, leaf_size, writable)`
    /// for seL4 `Page_CleanInvalidate` / cache-op invocations.
    fn resolve_leaf(_space: u64, _vaddr: u64) -> Option<(u64, u64, bool)> { None }

    #[allow(dead_code)] // used only on non-x86 bulk-map paths
    fn tlb_flush_all();


    /// Monotonic arch counter value (x86 TSC / aarch64 CNTVCT / riscv time).
    /// Minimal arch counter read (x86 TSC / aarch64 CNTVCT / riscv time).
    fn counter() -> u64;
    /// Frequency (Hz) of `counter()`, 0 if unavailable.
    fn counter_hz() -> u64;
    /// seL4 `setDeadline`: arm this core's one-shot timer at an absolute
    /// hardware-counter deadline (MCS setNextInterrupt).
    fn set_deadline_ticks(counter_deadline: u64);
}

#[cfg(target_arch = "x86_64")]
use crate::arch::x86_64::X86_64 as Impl;
#[cfg(target_arch = "aarch64")]
use crate::arch::aarch64::AArch64 as Impl;
#[cfg(target_arch = "riscv64")]
use crate::arch::riscv64::Riscv64 as Impl;

// ---- free-function forwarders so the core can call crate::arch::map_page(..) ----
// (Delegating to Impl avoids naming the concrete arch at every call site.)

/// Physical <-> kernel virtual pointer conversion (seL4 `ptrFromPAddr` /
/// `addrFromPPtr`): each arch's paging module is the single owner of the
/// direct-map rule and the kernel address-space constants.
///   * x86_64: seL4 high-half layout (`PPTR_BASE = 0xffffff8000000000` direct
///     map, `PPTR_TOP = 0xffffffff80000000` kernel ELF window);
///   * aarch64 / riscv64: identity direct map (`pptr == paddr`), see the
///     ABI decision in docs/KERNEL-ABI.md "Kernel address-space layout".
#[inline]
pub fn pa_to_va(pa: u64) -> u64 {
    #[cfg(target_arch = "x86_64")]
    { crate::arch::x86_64::paging::pa_to_va(pa) }
    #[cfg(target_arch = "aarch64")]
    { crate::arch::aarch64::paging::pa_to_va(pa) }
    #[cfg(target_arch = "riscv64")]
    { crate::arch::riscv64::paging::pa_to_va(pa) }
}
#[inline]
pub fn va_to_pa(va: u64) -> u64 {
    #[cfg(target_arch = "x86_64")]
    { crate::arch::x86_64::paging::va_to_pa(va) }
    #[cfg(target_arch = "aarch64")]
    { crate::arch::aarch64::paging::va_to_pa(va) }
    #[cfg(target_arch = "riscv64")]
    { crate::arch::riscv64::paging::va_to_pa(va) }
}
/// Physical address of a kernel-image symbol (seL4 `addrFromKPPtr`).
/// x86_64 links the image in its own high window (PPTR_TOP/KERNEL_ELF_BASE);
/// aarch64/riscv64 are identity-linked.
#[inline]
pub fn kimg_pa(va: u64) -> u64 {
    #[cfg(target_arch = "x86_64")]
    { crate::arch::x86_64::paging::kimg_pa(va) }
    #[cfg(target_arch = "aarch64")]
    { crate::arch::aarch64::paging::kimg_pa(va) }
    #[cfg(target_arch = "riscv64")]
    { crate::arch::riscv64::paging::kimg_pa(va) }
}

#[inline]
pub fn counter() -> u64 { Impl::counter() }
#[inline]
pub fn counter_hz() -> u64 { Impl::counter_hz() }
#[inline]
pub fn set_deadline_ticks(counter_deadline: u64) { Impl::set_deadline_ticks(counter_deadline) }
#[inline]
pub const fn page_size() -> u64 { Impl::PAGE }
#[inline]
pub fn map_page(space: u64, vaddr: u64, paddr: u64, perms: u64) {
    Impl::map_page(space, vaddr, paddr, perms)
}
#[inline]
pub fn map_page_existing(space: u64, vaddr: u64, paddr: u64, perms: u64) -> bool {
    Impl::map_page_existing(space, vaddr, paddr, perms)
}
#[inline]
pub fn init_vspace_root(base: u64) -> bool { Impl::init_vspace_root(base) }
#[inline]
pub fn missing_leaf_bits(space: u64, vaddr: u64, size: u64) -> Option<u64> {
    Impl::missing_leaf_bits(space, vaddr, size)
}
#[inline]
pub fn table_parent_missing_bits(space: u64, level: u64, vaddr: u64) -> Option<u64> {
    Impl::table_parent_missing_bits(space, level, vaddr)
}
#[inline]
pub fn unmap_frame(space: u64, frame: u64) -> usize { Impl::unmap_frame(space, frame) }
#[inline]
pub fn unmap_va(space: u64, vaddr: u64) -> bool { Impl::unmap_va(space, vaddr) }
#[inline]
pub fn protect_va(space: u64, vaddr: u64, perms: u64, attrs: u64) -> bool { Impl::protect_va(space, vaddr, perms, attrs) }
#[inline]
pub fn map_page_size(space: u64, vaddr: u64, paddr: u64, perms: u64, attrs: u64, size: u64) -> bool {
    Impl::map_page_size(space, vaddr, paddr, perms, attrs, size)
}
#[inline]
pub fn map_device_page(space: u64, vaddr: u64, paddr: u64, perms: u64, attrs: u64) -> bool {
    Impl::map_device_page(space, vaddr, paddr, perms, attrs)
}
#[inline]
pub fn detach_table(space: u64, level: u64, vaddr: u64, child_pa: u64) -> bool {
    Impl::detach_table(space, level, vaddr, child_pa)
}
/// Write the current thread's TLS base into the hardware register (seL4
/// `setRegister(thread, TLS_BASE, ...)` writes the saved TCB context; for the
/// currently running thread the arch switch/return path must publish it to
/// hardware now: x86 FS_BASE MSR, aarch64 TPIDR_EL0, riscv tp).
/// Halt the machine (seL4 `halt()` for debug syscall validation failures).
#[inline]
pub fn arch_halt() -> ! {
    #[cfg(target_arch = "x86_64")]
    unsafe { loop { core::arch::asm!("cli; hlt", options(nomem, nostack)); } }
    #[cfg(not(target_arch = "x86_64"))]
    loop { idle_halt(); }
}

/// Arch-specific register sanitisation (seL4 `sanitiseRegister`).
/// x86: canonical RIP/FS_BASE/GS_BASE, FLAGS mask; aarch64: SPSR_EL1 mode
/// sanitation (EL1 modes allowed only with arch_info, i.e. a bound VCPU);
/// riscv: identity.
#[inline]
pub fn sanitise_register_info(reg: i32, v: u64, arch_info: bool) -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        let _ = arch_info;
        use crate::regs;
        // seL4 Mode_sanitiseRegister: FaultIP, NextIP, FS_BASE and GS_BASE
        // must be canonical 48-bit addresses; non-canonical becomes 0.
        if reg == regs::FAULT_IP as i32
            || reg == regs::TLS_BASE
            || reg == regs::GS_BASE
        {
            let canon = ((v << 16) as i64) >> 16;
            return if canon as u64 == v { v } else { 0 };
        }
        if reg == regs::FLAGS as i32 {
            // seL4 sanitiseRegister (x86): v |= FLAGS_HIGH; v &= ~FLAGS_LOW
            // (bits 3,5); v |= FLAGS_IF; v &= ~FLAGS_TF; v &= FLAGS_MASK (12 bits).
            const FLAGS_MASK: u64 = 0xfff;
            const FLAGS_HIGH: u64 = 1 << 1;
            const FLAGS_LOW: u64 = (1 << 3) | (1 << 5);
            const FLAGS_IF: u64 = 1 << 9;
            const FLAGS_TF: u64 = 1 << 8;
            let mut f = v | FLAGS_HIGH;
            f &= !FLAGS_LOW;
            f |= FLAGS_IF;
            f &= !FLAGS_TF;
            return f & FLAGS_MASK;
        }
        v
    }
    #[cfg(target_arch = "aarch64")]
    {
        use crate::regs;
        if reg == regs::FLAGS as i32 {
            // seL4 sanitiseRegister (aarch64): with archInfo (bound VCPU) allow
            // EL0t/EL1t/EL1h modes; otherwise force EL0t with interrupts open.
            // seL4's PSTATE_USER masks its unused line (PMODE_FIRQ or
            // PMODE_SERROR); easyos runs at secure EL1 with Group-0 GIC lines
            // signalled as FIQ, so both FIQ and IRQ must stay unmasked and only
            // the high condition-flag bits are preserved.
            #[allow(non_upper_case_globals)]
            #[allow(non_upper_case_globals)]
            const PMODE_EL0t: u64 = 0;
            #[allow(non_upper_case_globals)]
            const PMODE_EL1t: u64 = 4;
            #[allow(non_upper_case_globals)]
            const PMODE_EL1h: u64 = 5;
            const PSTATE_USER: u64 = 0;
            if arch_info {
                #[allow(non_upper_case_globals)]
                match v & 0x1f {
                    PMODE_EL0t | PMODE_EL1t | PMODE_EL1h => return v,
                    _ => {}
                }
            }
            return (v & 0xf000_0000) | PSTATE_USER;
        }
        v
    }
    #[cfg(target_arch = "riscv64")]
    {
        let _ = (reg, arch_info);
        v
    }
}

#[inline]
pub fn sanitise_register(reg: i32, v: u64) -> u64 {
    sanitise_register_info(reg, v, false)
}

/// True if a TLS-base value is acceptable for the arch (x86 canonical).
#[inline]
pub fn tls_base_valid(v: u64) -> bool {
    #[cfg(target_arch = "x86_64")]
    { ((v << 16) as i64) >> 16 == v as i64 }
    #[cfg(not(target_arch = "x86_64"))]
    { let _ = v; true }
}

pub fn set_hw_tls_base(v: u64) {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        if crate::cpu::fsgsbase_enabled() {
            // seL4 CONFIG_FSGSBASE_INST: x86_write_fs_base_impl = wrfsbase.
            core::arch::asm!("wrfsbase {}", in(reg) v, options(nomem, nostack, preserves_flags));
        } else {
            let lo = v as u32; let hi = (v >> 32) as u32;
            core::arch::asm!("wrmsr", in("ecx") 0xc000_0100u32, in("eax") lo, in("edx") hi, options(nomem, nostack));
        }
    }
    #[cfg(target_arch = "aarch64")]
    unsafe { core::arch::asm!("msr tpidr_el0, {}", in(reg) v, options(nomem, nostack)); }
    #[cfg(target_arch = "riscv64")]
    unsafe { core::arch::asm!("mv tp, {}", in(reg) v, options(nomem, nostack)); }
}

/// Publish the arch's extra GP context register (x86_64 user GS_BASE stored in
/// IA32_KERNEL_GS_BASE while the kernel runs with the per-CPU GS base;
/// aarch64 TPIDRRO_EL0; riscv has no extra register).
pub fn set_hw_extra_gp(v: u64) {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        #[cfg(easyos_up)]
        {
            // UP: the kernel does not use GS for per-CPU state, so user GS lives
            // directly in GS_BASE (seL4 UP x86_write_gs_base_impl = wrgsbase).
            if crate::cpu::fsgsbase_enabled() {
                core::arch::asm!("wrgsbase {}", in(reg) v, options(nomem, nostack, preserves_flags));
            } else {
                let lo = v as u32; let hi = (v >> 32) as u32;
                core::arch::asm!("wrmsr", in("ecx") 0xc000_0101u32, in("eax") lo, in("edx") hi, options(nomem, nostack));
            }
        }
        #[cfg(not(easyos_up))]
        {
            // In kernel mode the user GS base lives in IA32_KERNEL_GS_BASE (the
            // per-CPU kernel base is in GS_BASE). Writing it with one wrmsr avoids
            // a swapgs round-trip; the next user return swaps it into GS_BASE.
            let lo = v as u32; let hi = (v >> 32) as u32;
            core::arch::asm!("wrmsr", in("ecx") 0xc000_0102u32, in("eax") lo, in("edx") hi, options(nomem, nostack));
        }
    }
    #[cfg(target_arch = "aarch64")]
    unsafe { core::arch::asm!("msr tpidrro_el0, {}", in(reg) v, options(nomem, nostack)); }
    #[cfg(target_arch = "riscv64")]
    { let _ = v; }
}

/// seL4 `arch_c_entry_hook` (x86) / trap-entry TLS save (aarch64) / TP sync
/// (riscv): capture the GP context registers user mode can change directly
/// into the current TCB context.
#[inline]
pub fn save_user_gp_state(t: &mut crate::sched::Task) {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        // With CR4.FSGSBASE off user mode cannot change FS/GS base
        // (wrfsbase/rdgsbase #UD), so the kernel cache stays authoritative on
        // this path and the entry read is skipped (seL4 CONFIG_FSGSBASE_MSR
        // mode caches instead of reading back; reading MSRs on every syscall
        // is also a KVM VM-exit where the hypervisor does not virtualise them).
        if !crate::cpu::fsgsbase_enabled() { return; }
        // On entry swapgs has already run: GS_BASE = per-CPU, KERNEL_GS_BASE =
        // user GS_BASE. FS_BASE is not swapped. Read FS with rdfsbase (seL4
        // CONFIG_FSGSBASE_INST) and the user GS with rdgsbase under a swapgs
        // pair; reading KERNEL_GS_BASE via rdmsr is slower on the KVM
        // benchmark runners. Trap entry runs with IF=0.
        let fs: u64;
        core::arch::asm!("rdfsbase {}", out(reg) fs, options(nomem, nostack, preserves_flags));
        let gs: u64;
        #[cfg(easyos_up)]
        {
            // UP: user GS is directly in GS_BASE (no swapgs / no KERNEL_GS_BASE).
            core::arch::asm!("rdgsbase {}", out(reg) gs,
                              options(nomem, nostack, preserves_flags));
        }
        #[cfg(not(easyos_up))]
        {
            core::arch::asm!("swapgs", "rdgsbase {}", "swapgs", out(reg) gs,
                              options(nomem, nostack, preserves_flags));
        }
        t.tls_base = fs;
        t.extra_gp = gs;
        // The per-core caches track the last values published to hardware;
        // return paths compare them with the task fields and reload only when
        // the user changed FS/GS or the scheduler switched tasks.
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let tls: u64;
        let tpro: u64;
        core::arch::asm!("mrs {}, tpidr_el0", out(reg) tls, options(nomem, nostack));
        core::arch::asm!("mrs {}, tpidrro_el0", out(reg) tpro, options(nomem, nostack));
        t.tls_base = tls;
        t.extra_gp = tpro;
    }
    #[cfg(target_arch = "riscv64")]
    {
        // The trap vector already saved x4 (tp) in regs[3]; keep TLS_BASE
        // (seL4 `tp`) in sync with the saved register.
        use crate::regs;
        if (regs::TLS_BASE as usize) < t.regs.len() {
            t.tls_base = t.regs[regs::TLS_BASE as usize];
        }
    }
    let _ = t;
}

/// seL4 `enableFpu` / `disableFpu` (x86 CR0.TS): when disabled, any FPU
/// instruction in user mode raises #NM so the kernel can lazily load the
/// thread's FPU state (lazyFPURestore).
#[inline]
pub fn fpu_enable_hw() {
    #[cfg(target_arch = "x86_64")]
    unsafe { core::arch::asm!("clts", options(nostack)); }
}
#[inline]
pub fn fpu_disable_hw() {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        // seL4 disableFpu writes CR0.TS via read-modify-write; the x86 `stts`
        // instruction (0F 06) sets CR0.TS without the CR0 read/write round-trip.
        core::arch::asm!(".byte 0x0f, 0x06", options(nostack));
    }
}

/// Reset the current core's FPU to the architectural default (seL4
/// `fpuRelease`/`fpuInitState` when TCB_SetFlags sets fpuDisabled).
#[inline]
pub fn fpu_reset_current() {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("fninit", options(nostack));
        let mxcsr: u32 = 0x1f80;
        core::arch::asm!("ldmxcsr [{}]", in(reg) &mxcsr, options(nostack));
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("msr fpcr, {0}", "msr fpsr, {0}", in(reg) 0u64, options(nostack));
    }
    #[cfg(target_arch = "riscv64")]
    unsafe {
        // Default fcsr (rounding mode RNE) and frm.
        core::arch::asm!("csrw fcsr, {0}", in(reg) 0u64, options(nostack));
    }
}

/// Arch default VM attributes (seL4 `seL4_*_Default_VMAttributes`).
#[inline]
pub const fn default_attrs() -> u64 {
    #[cfg(target_arch = "aarch64")] { crate::abi::vm_attr::DEFAULT }
    #[cfg(not(target_arch = "aarch64"))] { 0 }
}
#[inline]
pub fn unmap_frame_sized(space: u64, frame: u64, size: u64) -> usize {
    Impl::unmap_frame_sized(space, frame, size)
}
#[inline]
pub fn split_huge(space: u64, vaddr: u64) -> bool { Impl::split_huge(space, vaddr) }
#[inline]
pub fn probe_mapped_size(space: u64, vaddr: u64) -> u64 { Impl::probe_mapped_size(space, vaddr) }
#[inline]
pub fn send_tlb_shootdown(core: usize) { Impl::send_tlb_shootdown(core) }
#[inline]
pub fn new_kernel_space() -> u64 { Impl::new_kernel_space() }
#[inline]
pub fn read_space() -> u64 { Impl::read_space() }
/// Load the kernel/idle address space root (used when no task is runnable).
#[inline]
pub fn load_kernel_cr3(root: u64) {
    // `root` is the kernel VSpace root pointer (seL4 workspace root pptr).
    #[cfg(target_arch = "x86_64")]
    unsafe { crate::arch::x86_64::paging::load_cr3_value(crate::arch::x86_64::paging::cr3_value(root, 0)); }
    #[cfg(target_arch = "aarch64")]
    unsafe { crate::arch::aarch64::paging::load_cr3(root); }
    #[cfg(target_arch = "riscv64")]
    unsafe { crate::arch::riscv64::paging::load_cr3(root); }
}
#[inline]
pub fn free_user_space(space: u64) { Impl::free_user_space(space) }
#[inline]
pub fn pt_table_at(space: u64, level: u64, vaddr: u64) -> Option<u64> { Impl::pt_table_at(space, level, vaddr) }
#[inline]
pub fn slot_present_at(space: u64, level: u64, vaddr: u64) -> bool { Impl::slot_present_at(space, level, vaddr) }
#[inline]
pub fn attach_table(space: u64, level: u64, vaddr: u64, child_pa: u64) -> bool { Impl::attach_table(space, level, vaddr, child_pa) }
#[inline]
pub fn attach_table_auto(space: u64, vaddr: u64, child_pa: u64) -> Option<u64> { Impl::attach_table_auto(space, vaddr, child_pa) }
#[inline]
pub fn detach_table_auto(space: u64, vaddr: u64, child_pa: u64) -> bool { Impl::detach_table_auto(space, vaddr, child_pa) }
#[inline]
pub fn resolve_leaf(space: u64, vaddr: u64) -> Option<(u64, u64, bool)> { Impl::resolve_leaf(space, vaddr) }
#[allow(dead_code)]
pub fn tlb_flush_all() { Impl::tlb_flush_all() }
/// Full physical address (base + in-page offset) for `vaddr` in `space`, or None.
/// Arch-neutral: used by cross-address-space supervisor access (READMEM/WRITEMEM).
pub fn probe_paddr(space: u64, vaddr: u64) -> Option<u64> {
    #[cfg(target_arch = "x86_64")]
    { crate::arch::x86_64::paging::probe_paddr(space, vaddr) }
    #[cfg(target_arch = "aarch64")]
    { crate::arch::aarch64::paging::probe_paddr(space, vaddr) }
    #[cfg(target_arch = "riscv64")]
    { crate::arch::riscv64::paging::probe_paddr(space, vaddr) }
}

/// Physical address of a USER-accessible mapping for `vaddr` in `space`, or
/// None if unmapped / supervisor-only. When `write` is true the leaf must also
/// be writable. Used by all kernel user-memory helpers so the kernel never
/// dereferences an untrusted user VA directly (a bad pointer yields a clean
/// error instead of a kernel-mode page fault).
pub fn probe_user_paddr(space: u64, vaddr: u64, write: bool) -> Option<u64> {
    #[cfg(target_arch = "x86_64")]
    { crate::arch::x86_64::paging::probe_user_paddr(space, vaddr, write) }
    #[cfg(target_arch = "aarch64")]
    { crate::arch::aarch64::paging::probe_user_paddr(space, vaddr, write) }
    #[cfg(target_arch = "riscv64")]
    { crate::arch::riscv64::paging::probe_user_paddr(space, vaddr, write) }
}

/// Classify a user trap into a seL4 fault. `vector`/`err` follow the arch's
/// trap-frame convention (x86: vector + error code; aarch64: ESR EC + ESR;
/// riscv: scause + scause). Returns `(is_vm_fault, instruction_fault,
/// fsr_or_code, number)` so shared code never hard-codes x86 vector numbers.
// ---- arch-specific VMM / IRQ / stage-2 forwarding (syscall.rs stays arch-neutral)

/// seL4 `ARMIRQIssueIRQHandlerTrigger` / riscv IRQ trigger (per-arch SGI/PLIC).
#[inline]
pub fn irq_trigger_arch(irq: u64, target: u64) -> Result<(), u64> {
    #[cfg(target_arch = "x86_64")] { let _ = (irq, target); Err(crate::abi::SE_ILLEGAL_OPERATION) }
    #[cfg(target_arch = "aarch64")]
    {
        if target > crate::arch::aarch64::smp::MAX_CPUS as u64 || irq > 15 { return Err(crate::abi::SE_INVALID_ARGUMENT); }
        crate::arch::aarch64::smp::send_sgi(target as usize, irq as u32);
        Ok(())
    }
    #[cfg(target_arch = "riscv64")]
    {
        let _ = target;
        if crate::arch::riscv64::plic::route(irq as u32) { Ok(()) } else { Err(crate::abi::SE_INVALID_ARGUMENT) }
    }
}
/// seL4 `ARMIRQIssueIRQHandlerTriggerCore` / riscv IRQ trigger on a core.
#[inline]
pub fn irq_trigger_core_arch(irq: u64, target: u64) -> Result<(), u64> {
    #[cfg(target_arch = "aarch64")]
    {
        crate::arch::aarch64::timer::gic_route_core(irq as u32, target as u32);
        let _ = irq;
        Ok(())
    }
    #[cfg(target_arch = "riscv64")]
    { let _ = (irq, target); Ok(()) }
    #[cfg(target_arch = "x86_64")]
    { let _ = (irq, target); Err(crate::abi::SE_ILLEGAL_OPERATION) }
}
/// seL4 `AckIRQ` path: per-arch interrupt-controller acknowledge.
#[inline]
pub fn irq_ack_arch(irq: u64) {
    #[cfg(target_arch = "aarch64")]
    { crate::arch::aarch64::timer::gic_mask(irq as u32, false); }
    #[cfg(target_arch = "riscv64")]
    { crate::arch::riscv64::plic::complete(irq as u32); }
    #[cfg(target_arch = "x86_64")]
    { let _ = irq; }
}
/// aarch64 stage-2 (SMMU/VCPU) helpers; x86 uses EPT, riscv has no VCPU.
/// Map a guest frame into the stage-2/EPT root for MAP_EPT.
#[inline]
pub fn stage2_map_attr(root: u64, gpa: u64, hpa: u64, size: u64, rights: u64, attr: u64) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        let mut perms = crate::extension::aarch64::stage2::S2_R;
        if rights & 2 != 0 { perms |= crate::extension::aarch64::stage2::S2_W; }
        if rights & 1 != 0 { perms |= crate::extension::aarch64::stage2::S2_X; }
        crate::extension::aarch64::stage2::map_attr(root, gpa, hpa, size, perms, attr)
    }
    #[cfg(not(target_arch = "aarch64"))]
    { let _ = (root, gpa, hpa, size, rights, attr); false }
}
/// Map_EPT unmap on the stage-2/EPT root (aarch64 stage2; x86 via ept_unmap).
#[inline]
pub fn stage2_unmap(root: u64, gpa: u64) -> bool {
    #[cfg(target_arch = "aarch64")]
    { crate::extension::aarch64::stage2::unmap(root, gpa) }
    #[cfg(not(target_arch = "aarch64"))]
    { let _ = (root, gpa); false }
}

// ---- EPT / IOAPIC forwarding (x86_64-only mechanism; stubs on other arches)

/// seL4 `eptUnmap`: remove the EPT mapping covering `gpa` in EPT root `root`
/// (a kernel pointer). Returns true if a mapping was removed.
#[inline]
pub fn ept_unmap(root: u64, gpa: u64) -> bool {
    #[cfg(target_arch = "x86_64")]
    { crate::arch::x86_64::ept::unmap(root, gpa) }
    #[cfg(not(target_arch = "x86_64"))]
    { let _ = (root, gpa); false }
}
/// seL4 `unmapEPTPDPT/PD/PT`: detach a lower EPT table at `gpa`.
#[inline]
pub fn ept_detach_table(root: u64, level: u32, gpa: u64, child_pa: u64) -> bool {
    #[cfg(target_arch = "x86_64")]
    { crate::arch::x86_64::ept::detach_table(root, level, gpa, child_pa) }
    #[cfg(not(target_arch = "x86_64"))]
    { let _ = (root, level, gpa, child_pa); false }
}
/// seL4 `attachEPTPDPT/PD/PT`: install a lower EPT table at `gpa`.
#[inline]
pub fn ept_attach_table(root: u64, level: u32, gpa: u64, child_pa: u64) -> bool {
    #[cfg(target_arch = "x86_64")]
    { crate::arch::x86_64::ept::attach_table(root, level, gpa, child_pa) }
    #[cfg(not(target_arch = "x86_64"))]
    { let _ = (root, level, gpa, child_pa); false }
}
/// seL4 `lookupEPTPDPTSlot/...`: is an EPT table installed at `gpa`/`level`?
#[inline]
pub fn ept_table_at(root: u64, level: u32, gpa: u64) -> Option<u64> {
    #[cfg(target_arch = "x86_64")]
    { crate::arch::x86_64::ept::table_at(root, level, gpa) }
    #[cfg(not(target_arch = "x86_64"))]
    { let _ = (root, level, gpa); None }
}
/// seL4 `makeEPTPTE`: map an EPT leaf (`size` 4K/2M/1G) with the given VM
/// rights + memory type (`vm_attributes_t`, seL4 `eptCacheFromVmAttr`).
/// `perms` uses seL4 VM rights bits (READ=1, WRITE=2, EXEC=4).
#[inline]
pub fn ept_map_attr(root: u64, gpa: u64, hpa: u64, size: u64, perms: u64, attr: u64) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        let mem_type = crate::arch::x86_64::ept::ept_cache_from_attr(attr);
        let mut p = 0u64;
        if perms & 1 != 0 { p |= crate::arch::x86_64::ept::EPT_R; }
        if perms & 2 != 0 { p |= crate::arch::x86_64::ept::EPT_W; }
        if perms & 4 != 0 { p |= crate::arch::x86_64::ept::EPT_X; }
        crate::arch::x86_64::ept::map_attr(root, gpa, hpa, size, p, mem_type)
    }
    #[cfg(not(target_arch = "x86_64"))]
    { let _ = (root, gpa, hpa, size, perms, attr); false }
}
/// seL4 `decodeIRQControlInvocation` IOAPIC pin decode (x86 only).
#[inline]
pub fn ioapic_decode_map_pin(ioapic: u64, pin: u64, level: u64, polarity: u64) -> Result<(), u64> {
    #[cfg(target_arch = "x86_64")]
    { crate::arch::x86_64::ioapic::decode_map_pin(ioapic, pin, level, polarity) }
    #[cfg(not(target_arch = "x86_64"))]
    { let _ = (ioapic, pin, level, polarity); Err(crate::abi::SE_ILLEGAL_OPERATION) }
}
/// seL4 `ioapic_map_pin_to_vector`.
#[inline]
pub fn ioapic_map_pin(ioapic: u32, pin: u32, level: u32, polarity: u32, vector: u8) -> bool {
    #[cfg(target_arch = "x86_64")]
    { crate::arch::x86_64::ioapic::map_pin(ioapic, pin, level, polarity, vector) }
    #[cfg(not(target_arch = "x86_64"))]
    { let _ = (ioapic, pin, level, polarity, vector); false }
}
/// seL4 `ioapic_mask`.
#[inline]
pub fn ioapic_mask_pin(ioapic: u32, pin: u32, mask: bool) {
    #[cfg(target_arch = "x86_64")]
    { let _ = crate::arch::x86_64::ioapic::mask_pin(ioapic, pin, mask); }
    #[cfg(not(target_arch = "x86_64"))]
    { let _ = (ioapic, pin, mask); }
}

/// Highest valid user virtual address (exclusive). seL4 USER_TOP.
pub const fn user_top() -> u64 {
    // seL4 `seL4_UserTop` (libsel4/sel4_arch_include/*/sel4_arch/constants.h).
    #[cfg(target_arch = "x86_64")]
    { 0x0000_7fff_ffff_f000 } // x86_64: 0x00007ffffffff000
    #[cfg(target_arch = "aarch64")]
    { 0x0000_7fff_ffff_ffff } // aarch64 (non-hypervisor): 0x00007fffffffffff
    #[cfg(target_arch = "riscv64")]
    { 0x0000_003f_ffff_f000 } // riscv64: 0x0000003ffffff000
}

/// Returns `(is_vm_fault, instruction_fault, fsr_or_code, exception_number)`.
/// Field normalization follows seL4 `handleVMFault` / `handleUserLevelFault`:
///   * x86: #PF (vector 14) -> fsr = error code; other traps -> UserException
///     number = vector, code = error code.
///   * aarch64: EC 0x20/0x24 (lower-EL instruction/data abort) -> VMFault with
///     fsr = full ESR_EL1; other exceptions -> UserException number = ESR,
///     code = 0 (c_traps.c passes `(esr, 0)`).
///   * riscv: page/access faults are normalized to seL4's
///     RISCVInstructionAccessFault=1 / RISCVLoadAccessFault=5 /
///     RISCVStoreAccessFault=7; other traps -> UserException number = scause,
///     code = 0.
pub fn classify_fault(vector: u64, err: u64) -> (bool, bool, u64, u64) {
    #[cfg(target_arch = "x86_64")]
    {
        if vector == 14 { (true, err & 16 != 0, err, vector) }
        else { (false, false, err, vector) }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let ec = vector & 0x3f;
        if ec == 0x20 || ec == 0x24 {
            let instr = ec == 0x20;
            (true, instr, err, ec)
        } else {
            (false, false, 0, err)
        }
    }
    #[cfg(target_arch = "riscv64")]
    {
        let _ = err;
        let c = vector & 0x7fff_ffff;
        match c {
            12 | 5 => (true, false, 5, c),   // Load page/access fault
            13 | 15 | 7 => (true, false, 7, c), // Store/AMO page/access fault
            1 => (true, true, 1, c),         // Instruction access fault
            _ => (false, false, 0, c),
        }
    }
}

/// Halt this CPU until the next interrupt (arch-neutral; used by idle loops).
#[inline]
pub fn idle_halt() {
    #[cfg(target_arch = "x86_64")] unsafe { core::arch::asm!("hlt", options(nomem, nostack)); }
    #[cfg(target_arch = "aarch64")] unsafe { core::arch::asm!("wfe", options(nomem, nostack)); }
    #[cfg(target_arch = "riscv64")] unsafe { core::arch::asm!("wfi", options(nomem, nostack)); }
}

// ---- Unix-syscall delegation register indices (issue #4, option A) ----------
// A delegated task's saved register frame is a raw copy of its arch TrapFrame
// words. These locate the return register and the program counter within it, plus
// the syscall instruction length (to advance RIP past it on resume).
 // TrapFrame.rax word index
#[cfg(target_arch = "x86_64")]
pub const UNIX_PC_IDX: usize = 17;  // TrapFrame.rip word index (18 is cs)
#[cfg(target_arch = "x86_64")]
pub const UNIX_SYSCALL_LEN: u64 = 0; // int 0x80/syscall: HW-saved RIP is already the next insn

#[cfg(target_arch = "aarch64")]
pub const UNIX_PC_IDX: usize = 31;  // elr (after x[0..31])
#[cfg(target_arch = "aarch64")]
pub const UNIX_SYSCALL_LEN: u64 = 0; // svc: saved ELR is already the next insn

#[cfg(target_arch = "riscv64")]
pub const UNIX_PC_IDX: usize = 31;  // mepc (after regs[0..31])
#[cfg(target_arch = "riscv64")]
pub const UNIX_SYSCALL_LEN: u64 = 4; // ecall: saved mepc points AT ecall -> +4

/// Number of u64 words in the arch TrapFrame (TCB register context layout).
#[cfg(target_arch = "x86_64")]
pub const TRAP_WORDS: usize = 22;
#[cfg(target_arch = "aarch64")]
pub const TRAP_WORDS: usize = 36;
#[cfg(target_arch = "riscv64")]
pub const TRAP_WORDS: usize = 35;
