//! easyos extensions — deliberate behaviour beyond the seL4 ABI / mechanism model.
//!
//! Everything in this module is an **easyos extension** (see
//! `docs/sel4-vs-easyos-comparison.md`, "➕ easyos 扩展"): it is not part of
//! upstream seL4 and exists to make the product configuration work on the
//! targets easyos ships (QEMU/KVM nested virtualization, SMMUv3, riscv G-stage
//! IOMMU, PMM-backed kernel metadata, auto-allocated IPC buffers, ...).
//!
//! Build the kernel with `--cfg easyos_strict_sel4` to compile the extensions
//! out (or to their seL4-only stubs) — `extension::ENABLED` is then `false`
//! and the call sites reject/ignore the extension-only paths. The default
//! product build keeps `ENABLED == true`.
//!
//! What lives here:
//!   * `aarch64::stage2`  — stage-2 translation for aarch64 VCPUs / SMMUv3
//!     (seL4 aarch64 has stage-2 only for the VCPU object; easyos exposes an
//!     `OT_ARM_STAGE2` root object + `TCB_SetEPTRoot` on aarch64, which is an
//!     extension of the seL4 aarch64 object model);
//!   * `aarch64::iommu`   — ARM SMMUv3 DMA domains (seL4 uses SMMUv2 SID/CB
//!     capability objects; easyos uses the VT-d-style IOSpace + SMMUv3
//!     stream-table model, see comparison §7.1);
//!   * `riscv64::stage2` / `riscv64::iommu` / `riscv64::vmm` — riscv64 G-stage
//!     (hgatp/Sv39x4) page tables used by the IOSpace/IOMMU hooks (seL4 riscv
//!     has no VCPU object; the helpers stay internal);
//!   * `boot` — the PMM kernel-metadata reserve (2% of RAM, min 32 MiB,
//!     max 256 MiB) kept out of the boot untyped list (seL4 hands all free
//!     RAM to the root task as untypeds);
//!   * `ipc_buffer` — kernel-chosen IPC buffer VAs (`IPC_BUF_VA + tid*4096`)
//!     for tasks created by the kernel (seL4 leaves the buffer VA to
//!     `TCB_SetIPCBuffer`);
//!   * `vmm` — x86 nested-KVM compatibility (guest MSR shadows, host MSR
//!     save/restore, VM-exit ring / CR2 diagnostics) and the x86 VCPU/EPT
//!     mechanism (seL4-aligned, kept here because it is not part of the
//!     portable seL4 core).

/// `true` in the product build; `false` when built with
/// `--cfg easyos_strict_sel4` (all easyos extensions compiled out / stubbed).
pub const ENABLED: bool = !cfg!(easyos_strict_sel4);

#[cfg(all(not(easyos_strict_sel4), target_arch = "aarch64"))]
pub mod aarch64;
#[cfg(all(not(easyos_strict_sel4), target_arch = "riscv64"))]
pub mod riscv64;

/// seL4-only stubs used when `easyos_strict_sel4` is set: the extension APIs
/// stay callable (so the shared core compiles) but never create a mapping or
/// an IOMMU domain.
#[cfg(all(easyos_strict_sel4, target_arch = "aarch64"))]
pub mod aarch64 {
    pub mod stage2 {
        pub const S2_R: u64 = 1;
        pub const S2_W: u64 = 2;
        pub const S2_X: u64 = 4;
        pub fn create_root() -> Option<u64> { None }
        pub fn destroy_root(_root: u64) {}
        pub fn destroy_root_children(_root: u64) {}
        pub fn tlbi_stage2() {}
        pub fn map(_root: u64, _gpa: u64, _hpa: u64, _size: u64, _perms: u64) -> bool { false }
        pub fn map_attr(_root: u64, _gpa: u64, _hpa: u64, _size: u64, _perms: u64, _attrs: u64) -> bool { false }
        pub fn unmap(_root: u64, _gpa: u64) -> bool { false }
        pub fn translate(_root: u64, _gpa: u64) -> Option<(u64, u64)> { None }
        pub fn vttbr(_root: u64) -> u64 { 0 }
    }
    pub mod iommu {
        pub const MAX_DOMAINS: usize = 0;
        pub fn install_boot_root(_root: u64) {}
        pub fn boot_root() -> u64 { 0 }
        pub fn create() -> Option<u64> { None }
        pub fn destroy(_root: u64) {}
        pub fn map(_root: u64, _iova: u64, _hpa: u64, _size: u64, _perms: u64) -> bool { false }
        pub fn unmap(_root: u64, _iova: u64) -> bool { false }
        pub fn translate(_root: u64, _iova: u64) -> Option<(u64, u64)> { None }
        pub fn attach_device(_root: u64, _sid: u16) -> bool { false }
        pub fn context_entry(_root: u64, _sid: u16) -> Option<(bool, u64, u64)> { None }
        pub fn invalidate_ste(_base: u64, _sid: u16) -> bool { false }
        pub fn invalidate_iotlb(_base: u64, _vmid: u16, _ipa: u64) -> bool { false }
        pub fn evtq_drain(_base: u64, _first: Option<&mut (u8, u32, u64)>) -> usize { 0 }
        pub fn platform_attach_at(_root: u64, _override_base: u64) -> bool { false }
        pub fn smmu_regs(_base: u64) -> Option<(u32, u32, u32, u64, u32)> { None }
        pub fn smmu_gerror(_base: u64) -> Option<(u32, u32)> { None }
        pub fn smmu_clear_gerror(_base: u64) -> bool { false }
        pub fn ste_parse(_w0: u64, _w1: u64) -> (bool, u32, u64, u64) { (false, 0, 0, 0) }
    }
}

#[cfg(all(easyos_strict_sel4, target_arch = "riscv64"))]
pub mod riscv64 {
    pub mod stage2 {
        pub const S2_R: u64 = 1;
        pub const S2_W: u64 = 2;
        pub const S2_X: u64 = 4;
        pub fn create_root() -> Option<u64> { None }
        pub fn destroy_root(_root: u64) {}
        pub fn destroy_root_children(_root: u64) {}
        pub fn tlbi_stage2() {}
        pub fn map(_root: u64, _gpa: u64, _hpa: u64, _size: u64, _perms: u64) -> bool { false }
        pub fn unmap(_root: u64, _gpa: u64) -> bool { false }
        pub fn translate(_root: u64, _gpa: u64) -> Option<(u64, u64)> { None }
        pub fn hgatp(_root: u64) -> u64 { 0 }
    }
    pub mod iommu {
        pub const MAX_DOMAINS: usize = 0;
        pub fn create() -> Option<u64> { None }
        pub fn destroy(_root: u64) {}
        pub fn map(_root: u64, _iova: u64, _hpa: u64, _size: u64, _perms: u64) -> bool { false }
        pub fn unmap(_root: u64, _iova: u64) -> bool { false }
        pub fn translate(_root: u64, _iova: u64) -> Option<(u64, u64)> { None }
        pub fn attach_device(_root: u64, _did: u16) -> bool { false }
        pub fn context_entry(_root: u64, _did: u16) -> Option<(bool, u64, u64)> { None }
        pub fn platform_attach_at(_root: u64, _override_base: u64) -> bool { false }
    }
    pub mod vmm {
        pub fn ept_create() -> Option<u64> { None }
        pub fn ept_destroy(_root: u64) {}
        pub fn ept_destroy_children(_root: u64) {}
        pub fn ept_map(_root: u64, _gpa: u64, _hpa: u64, _size: u64, _perms: u64) -> bool { false }
        pub fn ept_unmap(_root: u64, _gpa: u64) -> bool { false }
        pub fn ept_translate(_root: u64, _gpa: u64) -> Option<(u64, u64)> { None }
        pub fn iommu_create() -> Option<u64> { None }
        pub fn iommu_destroy(_root: u64) {}
        pub fn iommu_map(_root: u64, _iova: u64, _hpa: u64, _size: u64, _perms: u64) -> bool { false }
        pub fn iommu_unmap(_root: u64, _iova: u64) -> bool { false }
        pub fn iommu_translate(_root: u64, _iova: u64) -> Option<(u64, u64)> { None }
        pub fn iommu_attach(_root: u64, _rid: u16) -> bool { false }
        pub fn iommu_context(_root: u64, _rid: u16) -> Option<(bool, u64, u64)> { None }
        pub fn iommu_platform_attach_at(_root: u64, _base: u64) -> bool { false }
        // riscv64 has no VCPU object in seL4: the generic VCPU hooks stay as
        // no-op stubs so the shared core compiles.
        pub fn create() -> Option<u64> { None }
        pub fn destroy(_id: u64) -> bool { false }
        pub fn set_tcb(_id: u64, _tcb_id: u64) -> bool { false }
        pub fn get_tcb(_id: u64) -> Option<u64> { None }
        pub fn vmread_field(_id: u64, _field: u32) -> Option<u64> { None }
        pub fn vmwrite_field(_id: u64, _field: u32, _val: u64) -> bool { false }
        pub fn write_registers(_id: u64, _regs: &[u64; 15]) -> bool { false }
        pub fn write_registers_from_mr(_id: u64, _tid: usize) -> bool { false }
        pub fn set_io_bitmap(_id: u64, _low: u16, _high: u16, _trap: bool) -> bool { false }
        pub fn set_ept_root(_id: u64, _root: u64, _obj: u64) -> bool { false }
        pub fn set_guest_msr_shadow(_id: u64, _which: u32, _val: u64) {}
        pub fn get_guest_msr_shadow(_id: u64, _which: u32) -> Option<u64> { None }
        pub fn inject_irq(_id: u64, _vector: u8) -> bool { false }
        pub fn prepare_vmenter(_id: u64, _a: u64, _b: u64, _c: u64) {}
        pub fn run(_id: u64) -> Option<u64> { None }
        pub fn exit_reason(_id: u64) -> Option<u64> { None }
        pub fn exit_qual(_id: u64) -> Option<u64> { None }
        pub fn fault_gpa(_id: u64) -> Option<u64> { None }
        pub fn exit_instruction_len(_id: u64) -> Option<u64> { None }
        pub fn guest_rip(_id: u64) -> Option<u64> { None }
        pub fn guest_primary_controls(_id: u64) -> Option<u64> { None }
        pub fn guest_entry_int_info(_id: u64) -> Option<u64> { None }
        pub fn guest_rflags(_id: u64) -> Option<u64> { None }
        pub fn guest_int_state(_id: u64) -> Option<u64> { None }
        pub fn guest_cr3(_id: u64) -> Option<u64> { None }
        pub fn read_guest_gprs(_id: u64) -> [u64; 15] { [0; 15] }
        pub fn vcpu_read_reg(_id: u64, _field: u32) -> Option<u64> { None }
        pub fn vcpu_write_reg(_id: u64, _field: u32, _val: u64) -> bool { false }
        pub fn set_ept_root_noop() {}
    }
}

// ---------------------------------------------------------------------------
// Small extension policy helpers (all compiled out under `easyos_strict_sel4`)
// ---------------------------------------------------------------------------

/// Boot / PMM extension: seL4 hands all free RAM to the root task as untypeds.
/// easyos keeps a kernel-metadata reserve out of the untyped list because the
/// kernel allocates page tables / VCPU pages from the PMM at runtime.
pub mod boot {
    /// Frames to keep out of the boot untyped list for kernel runtime use:
    /// 2% of RAM, min 32 MiB, max 256 MiB (0 in strict seL4 mode).
    pub fn reserve_frames(ram_frames: usize) -> usize {
        if !super::ENABLED { return 0; }
        let scaled = ram_frames / 50;
        scaled.max(8192).min(65536)
    }
}

/// Kernel-chosen IPC buffer VA for tasks the kernel creates itself
/// (`IPC_BUF_VA + tid * 4096`). seL4 leaves the IPC buffer VA to
/// `TCB_SetIPCBuffer`; in strict mode no VA is auto-assigned.
pub mod ipc_buffer {
    pub fn auto_va(tid: usize, base: u64) -> Option<u64> {
        if !super::ENABLED { return None; }
        Some(base + ((tid as u64) << 12))
    }
    /// Root task: BootInfo.ipcBuffer is a fixed VA chosen by the kernel.
    pub fn root_va_enabled() -> bool { super::ENABLED }
}

/// aarch64 extension: expose the stage-2 root as a first-class `OT_ARM_STAGE2`
/// object with `TCB_SetEPTRoot` + Frame_Map into a stage-2 root. seL4 aarch64
/// has no EPT object (stage-2 is internal to the VCPU/ARM_HYPERVISOR model).
pub mod arm_stage2 {
    pub fn object_enabled() -> bool { super::ENABLED }
    pub fn tcb_set_eptroot_enabled() -> bool { super::ENABLED }
}

/// x86 extension: nested-KVM compatibility in the VMX entry/exit path
/// (launch-state emulation, guest GS/FS/KERNEL_GS_BASE MSR shadows).
pub mod x86_vmx {
    pub fn nested_kvm_compat() -> bool { super::ENABLED }
    pub fn diag_ring_enabled() -> bool { super::ENABLED }
}


/// x86 VCPU/EPT mechanism: seL4-aligned, but kept out of the portable core
/// (`arch/x86_64/vmm.rs` is the x86 implementation; riscv64 has no VCPU).
pub mod x86_vcpu {
    pub fn object_enabled() -> bool { super::ENABLED }
}


// ---------------------------------------------------------------------------
// P0/P1 performance extensions (all gated by `ENABLED`)
// ---------------------------------------------------------------------------

/// P0-1: syscall delegation — see `syscall_delegate.rs`.
#[cfg(not(easyos_strict_sel4))]
pub mod syscall_delegate;
#[cfg(easyos_strict_sel4)]
pub mod syscall_delegate {
    pub const TCB_FLAG_SYSCALL_DELEGATE: u64 = 1 << 16;
    #[inline] pub fn delegated(_tid: usize) -> bool { false }
    #[inline] pub fn deliver(_tid: usize, scno: u64) -> u64 { scno }
}

/// P0-2: extra fastpaths beyond seL4's fastpath_call / fastpath_reply_recv /
/// fastpath_signal: fastpath_send (Send to a waiting receiver), fastpath_recv
/// (Recv/Wait that finds a queued sender), fastpath_yield (Yield for the
/// round-robin / unbound-SC case).
pub mod fastpath_ext {
    pub fn enabled() -> bool { super::ENABLED }
}

/// P1-1: batched Page_Map / Page_Unmap — see `page_range.rs`.
#[cfg(not(easyos_strict_sel4))]
pub mod page_range;
#[cfg(easyos_strict_sel4)]
pub mod page_range {
    pub const MAX_PAGES: u64 = 64;
    pub const INV_EXT_PAGEMAPRANGE: u32 = 0xE000_0001;
    pub const INV_EXT_PAGEUNMAPRANGE: u32 = 0xE000_0002;
    #[inline] pub fn is_ext_label(_label: u32) -> bool { false }
    pub(crate) fn frame_invoke(
        _a: &crate::syscall::Args, _cap: crate::cap::Cap, _slot: crate::cspace::SlotRef,
        _length: u64, _is_call: bool,
    ) -> Result<(), u64> { Err(crate::abi::SE_ILLEGAL_OPERATION) }
}

/// P1-2: timer notification — see `timer_notify.rs`.
#[cfg(not(easyos_strict_sel4))]
pub mod timer_notify;
#[cfg(easyos_strict_sel4)]
pub mod timer_notify {
    pub const SYS_EXT_NTFN_TIMEOUT: i64 = -1000;
    #[inline] pub fn arm(_ntfn_id: u64, _timeout_us: u64) -> u64 { 3 }
    #[inline] pub fn fire_due(_now: u64) -> bool { false }
    #[inline] pub fn next_deadline() -> Option<u64> { None }
    #[inline] pub fn cancel(_ntfn_id: u64) {}
}

/// P1-3: VSpace clone — see `vspace_clone.rs`.
#[cfg(not(easyos_strict_sel4))]
pub mod vspace_clone;
#[cfg(easyos_strict_sel4)]
pub mod vspace_clone {
    pub const INV_EXT_VSPACECLONE: u32 = 0xE000_0003;
    #[inline] pub fn is_ext_label(_label: u32) -> bool { false }
    pub(crate) fn vspace_invoke(
        _a: &crate::syscall::Args, _vs_id: u64, _length: u64,
        _slot: crate::cspace::SlotRef,
    ) -> Result<(), u64> { Err(crate::abi::SE_ILLEGAL_OPERATION) }
}
