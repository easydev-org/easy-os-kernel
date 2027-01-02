//! aarch64 EL2 virtualization mechanism (VCPU objects).
//!
//! The kernel runs at EL2 (Secure, with VHE: HCR_EL2.E2H=1, TGE=1) when the
//! machine implements EL2 (`qemu -machine virt,virtualization=on`); otherwise
//! this module is inert (`create()` returns None). Same pure-mechanism contract
//! as the x86 VMX module: ring 3 configures guest state via vmwrite/vmread and
//! `run()` enters the guest at EL1, returning the raw exit reason/qualification
//! and guest registers; no instruction emulation or policy lives in the kernel.
//!
//! Field numbers (pseudo-VMCS, stable for the aarch64 VMM):
//!   0x4000 guest PC (ELR_EL2)        0x4001 guest PSTATE (SPSR_EL2)
//!   0x4100 + i guest X[i] (i=0..30)  0x4200 SP_EL0   0x4201 SP_EL1
//!   0x4202 HCR_EL2 (read-only)       0x4203 guest SCTLR (read-only 0)
//! Exit: last_exit_reason = ESR_EL2.EC, last_exit_qual = ESR_EL2, marker = guest PC.
#![allow(dead_code)]

use core::sync::atomic::{AtomicBool, Ordering};

/// seL4 `seL4_ARM_VCPUBits = 12`: the VCPU object is one 4 KiB page and the
/// whole `Vcpu` state lives inside the object's untyped memory (seL4
/// `Arch_createObject(seL4_ARM_VCPUObject)`).
pub const VCPU_OBJECT_BYTES: u64 = 1 << 12;
/// The last 64 bytes of the VCPU object hold its bookkeeping `Entry` record
/// (written by the object layer at retype time).
pub const VCPU_ENTRY_OFF: u64 = VCPU_OBJECT_BYTES - 64;
const VCPU_LIVE_MAGIC: u64 = 0x5643_5055;

/// seL4 aarch64 `seL4_VCPUReg` enum values (libsel4/sel4_arch_include/aarch64/
/// sel4/sel4_arch/constants.h). The legacy pseudo-VMCS field numbers that
/// easyos used before are not part of the seL4 ABI (audit A26).
pub const VCPUREG_SCTLR: u32 = 0;
pub const VCPUREG_CPACR: u32 = 1;
pub const VCPUREG_TCR: u32 = 2;
pub const VCPUREG_TTBR0: u32 = 3;
pub const VCPUREG_TTBR1: u32 = 4;
pub const VCPUREG_MAIR: u32 = 5;
pub const VCPUREG_AMAIR: u32 = 6;
pub const VCPUREG_CIDR: u32 = 7;
pub const VCPUREG_AFSR0: u32 = 8;
pub const VCPUREG_AFSR1: u32 = 9;
pub const VCPUREG_ESR: u32 = 10;
pub const VCPUREG_FAR: u32 = 11;
pub const VCPUREG_PAR: u32 = 12;
pub const VCPUREG_VBAR: u32 = 13;
pub const VCPUREG_TPIDR_EL1: u32 = 14;
pub const VCPUREG_VMPIDR_EL2: u32 = 15;
pub const VCPUREG_SP_EL1: u32 = 16;
pub const VCPUREG_ELR_EL1: u32 = 17;
pub const VCPUREG_SPSR_EL1: u32 = 18;
pub const VCPUREG_CSSELR_EL1: u32 = 19;
pub const VCPUREG_VDISR_EL2: u32 = 20;
pub const VCPUREG_CNTV_CTL: u32 = 21;
pub const VCPUREG_CNTV_CVAL: u32 = 22;
pub const VCPUREG_CNTVOFF: u32 = 23;
pub const VCPUREG_CNTKCTL_EL1: u32 = 24;
pub const VCPUREG_NUM: u32 = 25;

/// seL4 `gic_vcpu_num_list_regs = VGIC_VTR_NLISTREGS(get_gic_vcpu_ctrl_vtr())`;
/// qemu-arm-virt GICv2/GICv3 reports 4 list registers (VGIC_VTR_NLISTREGS min).
pub const VCPU_NUM_LR: usize = 4;

#[repr(C)]
pub struct Vcpu {
    pub x: [u64; 31],      // 0..247
    pub sp_el0: u64,       // 248
    pub sp_el1: u64,       // 256
    pub pc: u64,           // 264
    pub spsr: u64,         // 272
    pub esr: u64,          // 280
    pub exit_pc: u64,      // 288
    pub live: u64,         // 296
    pub last_exit_reason: u64, // 304
    pub last_exit_qual: u64,   // 312
    pub bound_tcb: u64,        // 320
    pub hcr: u64,              // 328
    pub marker: u64,           // 336
    pub saved_hcr: u64,        // 344
    pub vttbr: u64,            // 352 (stage-2 root PA, 0 = none)
    pub regs: [u64; VCPUREG_NUM as usize], // guest EL1 system registers
    pub lr: [u64; VCPU_NUM_LR],            // vGIC list registers
    pub vppi_masked: u64,                  // vppi events masked until AckVPPI
    /// Host EL1 state saved across guest execution (seL4 vcpu_save/restore):
    /// sctlr, ttbr0, ttbr1, tcr, mair, amair, esr, far, vbar, tpidr_el1,
    /// cntv_ctl, cntv_cval, cntkctl_el1.
    pub host_el1: [u64; 13],
    /// vGIC virtual CPU interface state: hcr, vmcr, apr, lr[4].
    pub vgic_hcr: u64,
    pub vgic_vmcr: u64,
    pub vgic_apr: u64,
    /// FAR_EL2 at the last guest exit (seL4 getFAR() under hyp support). The
    /// guest's own FAR_EL1 is regs[seL4_VCPUReg_FAR].
    pub far: u64,
}

const ZERO_VCPU: Vcpu = Vcpu {
    x: [0; 31], sp_el0: 0, sp_el1: 0, pc: 0, spsr: 0, esr: 0, exit_pc: 0, live: 0,
    last_exit_reason: 0, last_exit_qual: 0, bound_tcb: 0, hcr: 0, marker: 0, saved_hcr: 0, vttbr: 0,
    regs: [0; VCPUREG_NUM as usize], lr: [0; VCPU_NUM_LR], vppi_masked: 0,
    host_el1: [0; 13], vgic_hcr: 0, vgic_vmcr: 0, vgic_apr: 0, far: 0,
};
const _: () = assert!(core::mem::size_of::<Vcpu>() <= VCPU_ENTRY_OFF as usize);
const _: () = assert!(core::mem::offset_of!(Vcpu, far) == 728);
const _: () = assert!(core::mem::offset_of!(Vcpu, regs) == 360);

// The VCPU state lives in the VCPU object's untyped memory (at the object
// base); no global side table. All access is protected by the BKL
// (object create/destroy/invoke), as in seL4.
const _: () = assert!(core::mem::size_of::<Vcpu>() <= VCPU_ENTRY_OFF as usize);

/// Per-core current-vcpu pointer (asm symbol, written by the exit trampoline).
#[no_mangle]
pub static VCPU_CUR: crate::sync::SyncCell<[u64; 8]> = crate::sync::SyncCell::new([0; 8]);

/// True when EL2 is available and the kernel is running at EL2 with VHE.
static EL2_READY: AtomicBool = AtomicBool::new(false);

fn el_is_el2() -> bool {
    let cur: u64;
    unsafe { core::arch::asm!("mrs {}, CurrentEL", out(reg) cur, options(nomem, nostack)); }
    ((cur >> 2) & 3) == 2
}

pub fn init() {
    let pfr0: u64;
    unsafe { core::arch::asm!("mrs {}, id_aa64pfr0_el1", out(reg) pfr0, options(nomem, nostack)); }
    let has_el2 = ((pfr0 >> 8) & 0xf) != 0;
    EL2_READY.store(has_el2 && el_is_el2(), Ordering::SeqCst);
}

/// seL4 `cpu_has_ras()`: ID_AA64PFR0_EL1.RAS (bits 31:28) != 0.
fn cpu_has_ras() -> bool {
    let pfr0: u64;
    unsafe { core::arch::asm!("mrs {}, id_aa64pfr0_el1", out(reg) pfr0, options(nomem, nostack)); }
    ((pfr0 >> 28) & 0xf) != 0
}

/// Initialise a Vcpu in the 4 KiB object memory at `base` (seL4
/// Arch_createObject(seL4_ARM_VCPUObject)); returns the handle (= base PA),
/// or None when EL2 is unavailable. No side-table allocation.
pub fn create(base: u64) -> Option<u64> {
    if !EL2_READY.load(Ordering::SeqCst) { return None; }
    if base == 0 || base & (VCPU_OBJECT_BYTES - 1) != 0 { return None; }
    let v = base as *mut Vcpu;
    unsafe {
        core::ptr::write(v, ZERO_VCPU);
        let v = &mut *v;
        v.live = VCPU_LIVE_MAGIC;
        v.pc = 0;
        // Guest PSTATE: EL1h, DAIF masked (interrupts stay with the host).
        v.spsr = 0x3c5;
        // Guest HCR: E2H(34) | RW(31) (VHE host, EL2&0 regime stays
        // intact), TGE=0 so EL1 runs as a guest with its own EL1 register
        // file, plus TWI(13) | TWE(14) (trap WFI/WFE to EL2) and TID3(29)
        // (trap ID-register reads). HVC is UNDEFINED from Secure EL1, so
        // WFI/WFE is the synchronous exit used by ktest (seL4 uses the same
        // trap controls for its VCPU exits).
        // seL4 HCR_VCPU (include/arch/arm/armv/armv8-a/64/armv/vcpu.h:116-120):
        // HCR_COMMON = VM(0)|AMO(5)|IMO(4)|FMO(3)|TSC(19)|TIDCP(20)|TACR(21)|
        //              SWIO(1)|RW(31)|TLOR(35)|TERR(36)|TID5(58)
        // plus HCR_TWI(13)|HCR_TWE(14). E2H(34) stays 1 so the host keeps
        // VHE; TGE(27) is 0 for the guest.
        // seL4 vcpu_init: GICH/ICH VCPU interface control = EN | TALL0.
        v.vgic_hcr = (1 << 0) | (1 << 1);
        v.hcr = (1 << 0) | (1 << 1) | (1 << 3) | (1 << 4) | (1 << 5)
            | (1 << 13) | (1 << 14) | (1 << 19) | (1 << 20) | (1 << 21)
            | (1 << 31) | (1 << 34) | (1 << 35) | (1 << 36) | (1 << 58);
    }
    Some(base)
}

pub fn destroy(id: u64) -> bool {
    match vcpu(id) {
        Some(v) => { unsafe { core::ptr::write(v as *mut Vcpu, ZERO_VCPU); } true }
        None => false,
    }
}

/// Resolve a VCPU handle (the untyped object base physical address) to its
/// in-object `Vcpu` state struct. Returns None if not a live VCPU object.
fn vcpu(id: u64) -> Option<&'static mut Vcpu> {
    // `id` is the VCPU object's kernel pointer (pptr); the object page is
    // 4 KiB aligned and directly mapped in the high half.
    if id < VCPU_OBJECT_BYTES || id & (VCPU_OBJECT_BYTES - 1) != 0 { return None; }
    let p = id as *mut Vcpu;
    unsafe {
        if core::ptr::read_volatile(core::ptr::addr_of!((*p).live)) != VCPU_LIVE_MAGIC { return None; }
        Some(&mut *p)
    }
}

/// seL4 `vcpu_write_reg`: set a `seL4_VCPUReg` value on the VCPU.
pub fn vcpu_write_reg(id: u64, field: u32, val: u64) -> bool {
    if field >= VCPUREG_NUM { return false; }
    let v = match vcpu(id) { Some(v) => v, None => return false };
    match field {
        VCPUREG_SP_EL1 => { v.sp_el1 = val; v.regs[field as usize] = val; }
        VCPUREG_ELR_EL1 => { v.pc = val; v.regs[field as usize] = val; }
        VCPUREG_SPSR_EL1 => { v.spsr = val; v.regs[field as usize] = val; }
        _ => { v.regs[field as usize] = val; }
    }
    true
}

/// seL4 `vcpu_read_reg`: read a `seL4_VCPUReg` value from the VCPU.
pub fn vcpu_read_reg(id: u64, field: u32) -> Option<u64> {
    if field >= VCPUREG_NUM { return None; }
    let v = vcpu(id)?;
    Some(match field {
        VCPUREG_SP_EL1 => v.sp_el1,
        VCPUREG_ELR_EL1 => v.pc,
        VCPUREG_SPSR_EL1 => v.spsr,
        _ => v.regs[field as usize],
    })
}

/// seL4 `decodeVCPUInjectIRQ` (aarch64): MR0 packs vid[15:0], priority[23:16],
/// group[31:24], index[39:32]. Stores the vGIC list register and validates
/// the ranges exactly as seL4 does.
pub fn inject_irq_mr0(id: u64, mr0: u64) -> Result<(), u64> {
    let v = match vcpu(id) { Some(v) => v, None => return Err(crate::abi::SE_ILLEGAL_OPERATION) };
    let vid = (mr0 & 0xffff) as u64;
    let priority = ((mr0 >> 16) & 0xff) as u64;
    let group = ((mr0 >> 24) & 0xff) as u64;
    let index = ((mr0 >> 32) & 0xff) as usize;
    if vid > (1 << 10) - 1 {
        crate::error::set_range_error(0, (1 << 10) - 1);
        return Err(crate::abi::SE_RANGE_ERROR);
    }
    if priority > 31 {
        crate::error::set_range_error(0, 31);
        return Err(crate::abi::SE_RANGE_ERROR);
    }
    if group > 1 {
        crate::error::set_range_error(0, 1);
        return Err(crate::abi::SE_RANGE_ERROR);
    }
    if index >= VCPU_NUM_LR {
        crate::error::set_range_error(0, (VCPU_NUM_LR - 1) as u64);
        return Err(crate::abi::SE_RANGE_ERROR);
    }
    // seL4 `virq_virq_pending_new(group, priority, state=Pending, vid)` with
    // the non-GICv3 `virq_pending` bitfield layout (structures.bf):
    //   IRQ[9:0], EOIIRQEN[19], priority[27:23], type[29:28]=1(Pending), group[30].
    let virq = (vid & 0x3ff)
        | (1u64 << 19)
        | ((priority & 0x1f) << 23)
        | (1u64 << 28)
        | ((group & 1) << 30);
    v.lr[index] = virq;
    // vGIC interrupt routing uses the list registers; do not drive HCR.VI
    // directly (seL4 only lends the PPI via VCPU_AckVPPI masking).
    Ok(())
}

/// seL4 `VGICMaintenance`: decode the GICH_EISR (EOI status) to the list
/// register index that needs maintenance. Returns (idx, idxValid).
pub fn vgic_maintenance_idx() -> (u64, bool) {
    if !gic_virt_present() { return (0, false); }
    let eisr: u64;
    if crate::arch::aarch64::timer::gic_v3() {
        eisr = ich_read_eisr();
    } else {
        eisr = unsafe {
            core::ptr::read_volatile((gich() + 0x020) as *const u32) as u64
                | (core::ptr::read_volatile((gich() + 0x024) as *const u32) as u64) << 32
        };
    }
    for i in 0..VCPU_NUM_LR {
        if eisr & (1u64 << i) != 0 {
            // seL4 VGICMaintenance: clear the LR's EOIIRQEN bit (bit 19) so
            // the guest can inject the next interrupt into this LR.
            if crate::arch::aarch64::timer::gic_v3() {
                let lr = ich_read_lr(i);
                let lr2 = lr & !(1u64 << 19);
                ich_write_lr(i, lr2);
                if let Some(v) = vcpu_from_cur() { v.lr[i] = lr2; }
            } else {
                let lr_off = gich() + 0x100 + i * 4;
                let lr = unsafe { core::ptr::read_volatile(lr_off as *const u32) };
                let lr2 = lr & !(1u32 << 19);
                unsafe { core::ptr::write_volatile(lr_off as *mut u32, lr2); }
                // Sync the shadow LR used by decodeVCPUInjectIRQ.
                if let Some(v) = vcpu_from_cur() {
                    v.lr[i] = lr2 as u64;
                }
            }
            return (i as u64, true);
        }
    }
    (0, false)
}

/// Current core's active VCPU (if any), for shadow sync from IRQ context.
fn vcpu_from_cur() -> Option<&'static mut Vcpu> {
    let c = crate::smp::this_cpu() & 7;
    let id = unsafe { (*VCPU_CUR.get())[c] };
    if id == 0 { return None; }
    vcpu(id)
}

/// seL4 aarch64 lower-EL exception classification (`src/arch/arm/64/traps.S`
/// lower_el_sync + `src/arch/arm/object/vcpu.c` handleVCPUFault +
/// `include/arch/arm/armv/armv8-a/64/armv/vcpu.h` armv_handleVCPUFault):
///   * EC 0x24 (data abort from lower EL) -> VMFault(addr = IPA, FSR = ESR,
///     instruction_fault = false) (`handleVMFault`, vspace.c:817-834);
///   * EC 0x20 (instruction abort from lower EL) -> VMFault(addr = IPA,
///     FSR = ESR, instruction_fault = true) (vspace.c:836-848);
///   * anything else -> VCPUFault(HSR = ESR) (vcpu.c:578), except the
///     UNKNOWN_FAULT value 0x2000000 which armv_handleVCPUFault turns into a
///     UserException (armv_handleVCPUFault -> handleUserLevelFault(esr, 0)).
/// `addr` is the IPA: seL4 translates the guest VA through stage-1 with
/// `addressTranslateS1` (`at s1e1r` + PAR_EL1) when a VCPU is active.
pub fn exit_fault(esr: u64, far: u64) -> crate::object::FaultInfo {
    let ec = (esr >> 26) & 0x3f;
    match ec {
        0x24 => crate::object::FaultInfo {
            ty: crate::abi::FAULT_VM,
            addr: far,
            instruction_fault: false,
            fsr: esr & 0xffff_ffff,
            ..crate::object::FaultInfo::null()
        },
        0x20 => crate::object::FaultInfo {
            ty: crate::abi::FAULT_VM,
            addr: far,
            instruction_fault: true,
            fsr: esr & 0xffff_ffff,
            ..crate::object::FaultInfo::null()
        },
        _ => {
            // seL4 armv_handleVCPUFault: UNKNOWN_FAULT (0x2000000) is a
            // UserException, everything else a VCPUFault carrying the HSR.
            if esr == 0x200_0000 {
                crate::object::FaultInfo {
                    ty: crate::abi::FAULT_USER_EXCEPTION,
                    number: esr,
                    ..crate::object::FaultInfo::null()
                }
            } else {
                crate::object::FaultInfo {
                    ty: crate::abi::FAULT_VCPU_FAULT,
                    fsr: esr,
                    ..crate::object::FaultInfo::null()
                }
            }
        }
    }
}

/// seL4 `VPPIEvent()`: on delivery of a virtual PPI event (virtual timer PPI
/// 27), mask the interrupt in the GIC and record it in `vppi_masked` until
/// the VMM calls `VCPU_AckVPPI`.
pub fn mask_vppi_event(id: u64, irq: u64) {
    if irq != 27 { return; }
    let _ = crate::arch::aarch64::timer::gic_mask(irq as u32, true);
    if let Some(v) = vcpu(id) { v.vppi_masked |= 1u64 << 0; }
}

/// seL4 `decodeVCPUAckVPPI`: clear the masked-vPPI bit for `irq` (only the
/// virtual timer PPI 27 is a valid VPPI event on the reference ARM platform)
/// and unmask the interrupt, matching `invokeVCPUAckVPPI`.
pub fn ack_vppi(id: u64, irq: u64) -> Result<(), u64> {
    // seL4 decodeVCPUAckVPPI: Arch_checkIRQ(irq) first (maxIRQ 159 on
    // qemu-arm-virt), then irqVPPIEventIndex(irq): only the virtual timer PPI
    // (27, INTERRUPT_VTIMER_EVENT) is a VPPI event, else InvalidArgument(0).
    if irq > 159 {
        crate::error::set_range_error(0, 159);
        return Err(crate::abi::SE_RANGE_ERROR);
    }
    let v = match vcpu(id) { Some(v) => v, None => return Err(crate::abi::SE_ILLEGAL_OPERATION) };
    if irq != 27 {
        crate::error::set_invalid_argument(0);
        return Err(crate::abi::SE_INVALID_ARGUMENT);
    }
    v.vppi_masked &= !(1u64 << 0);
    let _ = crate::arch::aarch64::timer::gic_mask(irq as u32, false);
    Ok(())
}

pub fn exit_reason(id: u64) -> Option<u64> { vcpu(id).map(|v| v.last_exit_reason) }
pub fn exit_qual(id: u64) -> Option<u64> { vcpu(id).map(|v| v.last_exit_qual) }
/// FAR_EL2 (guest fault address) saved at exit: seL4 handleVCPUFault passes
/// the HSR to VCPUFault and the FAR to VMFault.
pub fn vcpu_far(id: u64) -> u64 { vcpu(id).map(|v| v.far).unwrap_or(0) }
/// Guest PC at the last exit (ELR_EL2 saved on exit): seL4 `handleVMFault`
/// ARMPrefetchAbort uses `getRestartPC(thread)` (the faulting PC), not FAR.
pub fn vcpu_pc(id: u64) -> u64 { vcpu(id).map(|v| v.pc).unwrap_or(0) }
/// seL4 `handleVMFault` address: data abort (EC 0x24) = translate(getFAR());
/// instruction abort (EC 0x20) = translate(getRestartPC()) — the guest PC.
/// `addressTranslateS1` is only meaningful while the guest's stage-1 is
/// active; for the PC-based abort the caller passes the PC and the IPA is
/// its translation (identity here: the guest runs with SCTLR.M=0).
pub fn vm_fault_ipa(esr: u64, far: u64, pc: u64) -> u64 {
    let ec = (esr >> 26) & 0x3f;
    if ec == 0x20 { translate_guest_va(pc) } else { translate_guest_va(far) }
}

/// seL4 `addressTranslateS1` (`include/arch/arm/arch/64/mode/machine.h:387`):
/// translate a guest VA through stage-1 (`at s1e1r` + `par_el1`), preserving
/// par_el1, and return the IPA (PAR_EL1 address mask 0x0000_ffff_ffff_f000)
/// with the page offset preserved (`GET_PAR_ADDR(x) | (x & 0xfff)`).
/// Under VHE the guest's EL1&0 translation regime is the active one.
pub fn translate_guest_va(va: u64) -> u64 {
    let saved_par: u64;
    let par: u64;
    unsafe {
        // seL4 addressTranslateS1 preserves par_el1 under hyp support.
        core::arch::asm!("mrs {}, par_el1", out(reg) saved_par, options(nostack));
        core::arch::asm!("at s1e1r, {va}", va = in(reg) va, options(nostack));
        core::arch::asm!("isb", options(nostack));
        core::arch::asm!("mrs {}, par_el1", out(reg) par, options(nostack));
        core::arch::asm!("msr par_el1, {}", in(reg) saved_par, options(nostack));
    }
    // PAR_EL1: bit 0 = F (fault), bits 12..47 = PA/IPA. On a fault keep the VA
    // (seL4 handleVMFault uses the translated address regardless; a fault in
    // the walk is itself unusual — keep the original VA so the VMM sees it).
    if par & 1 != 0 { return va; }
    (par & 0x0000_ffff_ffff_f000) | (va & 0xfff)
}
pub fn fault_gpa(id: u64) -> Option<u64> { vcpu(id).map(|v| v.marker) }
pub fn host_cr3(_id: u64) -> Option<u64> { None }
pub fn last_cr2(_id: u64) -> Option<u64> { None }
pub fn last_pgs(_id: u64) -> Option<u64> { None }
pub fn last_pkgs(_id: u64) -> Option<u64> { None }
pub fn io_qual(id: u64) -> Option<u64> { vcpu(id).map(|v| v.last_exit_qual) }
pub fn set_guest_esi(id: u64, esi: u64) { if let Some(v) = vcpu(id) { v.x[4] = esi; } }
pub fn set_guest_msr_shadow(_id: u64, _which: u32, _val: u64) {}
pub fn cap_msr(_msr: u32) -> u64 { 0 }
pub fn trap_io(_id: u64, _port: u16, _trap: bool) {}
pub fn msr_passthrough(_id: u64, _msr: u32) {}
pub fn msr_read(_msr: u32) -> u64 { 0 }
pub fn msr_write(_msr: u32, _val: u64) {}
pub fn guest_rax(id: u64) -> Option<u64> { vcpu(id).map(|v| v.x[0]) }
pub fn guest_rbx(id: u64) -> Option<u64> { vcpu(id).map(|v| v.x[1]) }
pub fn guest_rcx(id: u64) -> Option<u64> { vcpu(id).map(|v| v.x[2]) }
pub fn guest_rdx(id: u64) -> Option<u64> { vcpu(id).map(|v| v.x[3]) }
pub fn guest_rsi(id: u64) -> Option<u64> { vcpu(id).map(|v| v.x[4]) }
pub fn guest_rdi(id: u64) -> Option<u64> { vcpu(id).map(|v| v.x[5]) }
pub fn guest_rbp(id: u64) -> Option<u64> { vcpu(id).map(|v| v.x[6]) }
pub fn guest_r8(id: u64) -> Option<u64> { vcpu(id).map(|v| v.x[8]) }
pub fn guest_r9(id: u64) -> Option<u64> { vcpu(id).map(|v| v.x[9]) }
pub fn guest_r10(id: u64) -> Option<u64> { vcpu(id).map(|v| v.x[10]) }
pub fn guest_r11(id: u64) -> Option<u64> { vcpu(id).map(|v| v.x[11]) }
pub fn guest_r12(id: u64) -> Option<u64> { vcpu(id).map(|v| v.x[12]) }
pub fn guest_r13(id: u64) -> Option<u64> { vcpu(id).map(|v| v.x[13]) }
/// Guest GPR index 0..30 = X0..X30 (aarch64 encoding).
pub fn guest_gpr(id: u64, idx: u64) -> Option<u64> {
    let v = vcpu(id)?;
    if idx < 31 { Some(v.x[idx as usize]) } else { Some(0) }
}
pub fn set_guest_gpr(id: u64, idx: u64, val: u64) {
    if let Some(v) = vcpu(id) { if idx < 31 { v.x[idx as usize] = val; } }
}

pub fn set_tcb(id: u64, tcb_id: u64) -> bool {
    match vcpu(id) { Some(v) => { v.bound_tcb = tcb_id; true } None => false }
}
pub fn get_tcb(id: u64) -> Option<u64> { vcpu(id).map(|v| v.bound_tcb) }

/// Inject a virtual IRQ into the guest on the next entry (sets HCR_EL2.VI).
/// Legacy helper kept for the generic IRQ injection path (not exposed as a
/// seL4 invocation; ARMVCPUInjectIRQ uses `inject_irq_mr0`).
pub fn inject_irq(id: u64, vector: u8) -> bool {
    match vcpu(id) {
        Some(v) => { if vector == 0 { v.hcr &= !(1 << 7); } else { v.hcr |= 1 << 7; } true }
        None => false,
    }
}

// ---- stage-2 (VTTBR_EL2) object model: the aarch64 analogue of x86 EPT ----
pub fn ept_create() -> Option<u64> { crate::extension::aarch64::stage2::create_root() }
pub fn ept_destroy(root: u64) { crate::extension::aarch64::stage2::destroy_root(root) }
pub fn ept_destroy_children(root: u64) { crate::extension::aarch64::stage2::destroy_root_children(root) }
pub fn ept_map(root: u64, gpa: u64, hpa: u64, size: u64, perms: u64) -> bool {
    crate::extension::aarch64::stage2::map(root, gpa, hpa, size, perms)
}
pub fn ept_unmap(root: u64, gpa: u64) -> bool { crate::extension::aarch64::stage2::unmap(root, gpa) }
pub fn ept_translate(root: u64, gpa: u64) -> Option<(u64, u64)> { crate::extension::aarch64::stage2::translate(root, gpa) }

/// Program the vCPU's VTTBR_EL2 to the stage-2 root (seL4 VCPU_SetEPTP):
/// the kernel validates the Ept object's root and writes the register.
pub fn set_eptp(id: u64, root: u64) -> bool {
    if root == 0 { return false; }
    match vcpu(id) {
        Some(v) => { v.vttbr = crate::extension::aarch64::stage2::vttbr(root); true }
        None => false,
    }
}
pub fn get_eptp(id: u64) -> Option<u64> { vcpu(id).map(|v| v.vttbr) }
pub fn iommu_create() -> Option<u64> { crate::extension::aarch64::iommu::create() }
pub fn iommu_destroy(root: u64) { crate::extension::aarch64::iommu::destroy(root) }
pub fn iommu_map(root: u64, iova: u64, hpa: u64, size: u64, perms: u64) -> bool {
    crate::extension::aarch64::iommu::map(root, iova, hpa, size, perms)
}
pub fn iommu_unmap(root: u64, iova: u64) -> bool { crate::extension::aarch64::iommu::unmap(root, iova) }
pub fn iommu_translate(root: u64, iova: u64) -> Option<(u64, u64)> { crate::extension::aarch64::iommu::translate(root, iova) }
pub fn iommu_attach(root: u64, rid: u16) -> bool { crate::extension::aarch64::iommu::attach_device(root, rid) }
pub fn iommu_context(root: u64, rid: u16) -> Option<(bool, u64, u64)> { crate::extension::aarch64::iommu::context_entry(root, rid) }
pub fn iommu_platform_attach_at(root: u64, base: u64) -> bool { crate::extension::aarch64::iommu::platform_attach_at(root, base) }
// ---- EL1 system register save/restore (seL4 vcpu_save/restore) ----
// The kernel runs at EL2 with HCR_EL2.E2H=1 (VHE); the *_el12 aliases access
// the guest EL1 register bank, and SP_EL1/ELR_EL1/SPSR_EL1 are already handled
// by the entry asm (v.pc/v.spsr/v.sp_el1 + x[]).
fn save_host_el1(v: &mut Vcpu) {
    // Read the current (host) EL1 registers into host_el1.
    let mut h = [0u64; 13];
    unsafe {
        core::arch::asm!("mrs {}, sctlr_el1", out(reg) h[0], options(nomem, nostack));
        core::arch::asm!("mrs {}, ttbr0_el1", out(reg) h[1], options(nomem, nostack));
        core::arch::asm!("mrs {}, ttbr1_el1", out(reg) h[2], options(nomem, nostack));
        core::arch::asm!("mrs {}, tcr_el1", out(reg) h[3], options(nomem, nostack));
        core::arch::asm!("mrs {}, mair_el1", out(reg) h[4], options(nomem, nostack));
        core::arch::asm!("mrs {}, amair_el1", out(reg) h[5], options(nomem, nostack));
        core::arch::asm!("mrs {}, esr_el1", out(reg) h[6], options(nomem, nostack));
        core::arch::asm!("mrs {}, far_el1", out(reg) h[7], options(nomem, nostack));
        core::arch::asm!("mrs {}, vbar_el1", out(reg) h[8], options(nomem, nostack));
        core::arch::asm!("mrs {}, tpidr_el1", out(reg) h[9], options(nomem, nostack));
        core::arch::asm!("mrs {}, cntv_ctl_el0", out(reg) h[10], options(nomem, nostack));
        core::arch::asm!("mrs {}, cntv_cval_el0", out(reg) h[11], options(nomem, nostack));
        core::arch::asm!("mrs {}, cntkctl_el1", out(reg) h[12], options(nomem, nostack));
    }
    v.host_el1 = h;
}

fn restore_host_el1(v: &Vcpu) {
    let h = v.host_el1;
    unsafe {
        core::arch::asm!("msr sctlr_el1, {}", in(reg) h[0], options(nomem, nostack));
        core::arch::asm!("msr ttbr0_el1, {}", in(reg) h[1], options(nomem, nostack));
        core::arch::asm!("msr ttbr1_el1, {}", in(reg) h[2], options(nomem, nostack));
        core::arch::asm!("msr tcr_el1, {}", in(reg) h[3], options(nomem, nostack));
        core::arch::asm!("msr mair_el1, {}", in(reg) h[4], options(nomem, nostack));
        core::arch::asm!("msr amair_el1, {}", in(reg) h[5], options(nomem, nostack));
        core::arch::asm!("msr esr_el1, {}", in(reg) h[6], options(nomem, nostack));
        core::arch::asm!("msr far_el1, {}", in(reg) h[7], options(nomem, nostack));
        core::arch::asm!("msr vbar_el1, {}", in(reg) h[8], options(nomem, nostack));
        core::arch::asm!("msr tpidr_el1, {}", in(reg) h[9], options(nomem, nostack));
        core::arch::asm!("msr cntv_ctl_el0, {}", in(reg) h[10], options(nomem, nostack));
        core::arch::asm!("msr cntv_cval_el0, {}", in(reg) h[11], options(nomem, nostack));
        core::arch::asm!("msr cntkctl_el1, {}", in(reg) h[12], options(nomem, nostack));
        core::arch::asm!("isb", options(nomem, nostack));
    }
}

fn restore_guest_el1(v: &Vcpu) {
    let g = &v.regs;
    unsafe {
        core::arch::asm!("msr s3_5_c1_c0_0, {}", in(reg) g[VCPUREG_SCTLR as usize], options(nomem, nostack));
        core::arch::asm!("msr s3_5_c1_c0_2, {}", in(reg) g[VCPUREG_CPACR as usize], options(nomem, nostack));
        // CSSELR_EL1 has no _EL12 alias (S3_5_C0_C0_0 is UNDEFINED); seL4
        // accesses it by its EL1 name (`REG_CSSELR_EL1 "csselr_el1"`).
        core::arch::asm!("msr csselr_el1, {}", in(reg) g[VCPUREG_CSSELR_EL1 as usize], options(nomem, nostack));
        core::arch::asm!("msr s3_5_c5_c1_0, {}", in(reg) g[VCPUREG_AFSR0 as usize], options(nomem, nostack));
        core::arch::asm!("msr s3_5_c5_c1_1, {}", in(reg) g[VCPUREG_AFSR1 as usize], options(nomem, nostack));
        core::arch::asm!("msr s3_0_c7_c4_0, {}", in(reg) g[VCPUREG_PAR as usize], options(nomem, nostack));
        core::arch::asm!("msr s3_4_c14_c0_3, {}", in(reg) g[VCPUREG_CNTVOFF as usize], options(nomem, nostack));
        core::arch::asm!("msr s3_4_c0_c0_5, {}", in(reg) g[VCPUREG_VMPIDR_EL2 as usize], options(nomem, nostack));
        core::arch::asm!("msr s3_5_c2_c0_0, {}", in(reg) g[VCPUREG_TTBR0 as usize], options(nomem, nostack));
        core::arch::asm!("msr s3_5_c2_c0_1, {}", in(reg) g[VCPUREG_TTBR1 as usize], options(nomem, nostack));
        core::arch::asm!("msr s3_5_c2_c0_2, {}", in(reg) g[VCPUREG_TCR as usize], options(nomem, nostack));
        core::arch::asm!("msr s3_5_c10_c2_0, {}", in(reg) g[VCPUREG_MAIR as usize], options(nomem, nostack));
        core::arch::asm!("msr s3_5_c10_c3_0, {}", in(reg) g[VCPUREG_AMAIR as usize], options(nomem, nostack));
        core::arch::asm!("msr s3_5_c5_c2_0, {}", in(reg) g[VCPUREG_ESR as usize], options(nomem, nostack));
        core::arch::asm!("msr s3_5_c6_c0_0, {}", in(reg) g[VCPUREG_FAR as usize], options(nomem, nostack));
        core::arch::asm!("msr s3_5_c12_c0_0, {}", in(reg) g[VCPUREG_VBAR as usize], options(nomem, nostack));
        // TPIDR_EL1 has no _EL12 alias (S3_5_C13_C0_2 is UNDEFINED); seL4
        // uses the EL1 name (`REG_TPIDR_EL1 "tpidr_el1"`).
        core::arch::asm!("msr tpidr_el1, {}", in(reg) g[VCPUREG_TPIDR_EL1 as usize], options(nomem, nostack));
        // seL4 writeVDISR_EL2: VDISR_EL2 is UNDEFINED without FEAT_RAS.
        if cpu_has_ras() {
            core::arch::asm!("msr s3_4_c12_c1_1, {}", in(reg) g[VCPUREG_VDISR_EL2 as usize], options(nomem, nostack));
        }
        core::arch::asm!("msr cntv_ctl_el0, {}", in(reg) g[VCPUREG_CNTV_CTL as usize], options(nomem, nostack));
        core::arch::asm!("msr cntv_cval_el0, {}", in(reg) g[VCPUREG_CNTV_CVAL as usize], options(nomem, nostack));
        core::arch::asm!("msr s3_4_c14_c1_0, {}", in(reg) g[VCPUREG_CNTKCTL_EL1 as usize], options(nomem, nostack));
        core::arch::asm!("isb", options(nomem, nostack));
    }
}

fn save_guest_el1(v: &mut Vcpu) {
    unsafe {
        core::arch::asm!("mrs {}, s3_5_c1_c0_0", out(reg) v.regs[VCPUREG_SCTLR as usize], options(nomem, nostack));
        core::arch::asm!("mrs {}, s3_5_c1_c0_2", out(reg) v.regs[VCPUREG_CPACR as usize], options(nomem, nostack));
        core::arch::asm!("mrs {}, csselr_el1", out(reg) v.regs[VCPUREG_CSSELR_EL1 as usize], options(nomem, nostack));
        core::arch::asm!("mrs {}, s3_5_c5_c1_0", out(reg) v.regs[VCPUREG_AFSR0 as usize], options(nomem, nostack));
        core::arch::asm!("mrs {}, s3_5_c5_c1_1", out(reg) v.regs[VCPUREG_AFSR1 as usize], options(nomem, nostack));
        core::arch::asm!("mrs {}, s3_0_c7_c4_0", out(reg) v.regs[VCPUREG_PAR as usize], options(nomem, nostack));
        core::arch::asm!("mrs {}, s3_4_c14_c0_3", out(reg) v.regs[VCPUREG_CNTVOFF as usize], options(nomem, nostack));
        core::arch::asm!("mrs {}, s3_4_c0_c0_5", out(reg) v.regs[VCPUREG_VMPIDR_EL2 as usize], options(nomem, nostack));
        core::arch::asm!("mrs {}, s3_5_c2_c0_0", out(reg) v.regs[VCPUREG_TTBR0 as usize], options(nomem, nostack));
        core::arch::asm!("mrs {}, s3_5_c2_c0_1", out(reg) v.regs[VCPUREG_TTBR1 as usize], options(nomem, nostack));
        core::arch::asm!("mrs {}, s3_5_c2_c0_2", out(reg) v.regs[VCPUREG_TCR as usize], options(nomem, nostack));
        core::arch::asm!("mrs {}, s3_5_c10_c2_0", out(reg) v.regs[VCPUREG_MAIR as usize], options(nomem, nostack));
        core::arch::asm!("mrs {}, s3_5_c10_c3_0", out(reg) v.regs[VCPUREG_AMAIR as usize], options(nomem, nostack));
        core::arch::asm!("mrs {}, s3_5_c5_c2_0", out(reg) v.regs[VCPUREG_ESR as usize], options(nomem, nostack));
        core::arch::asm!("mrs {}, s3_5_c6_c0_0", out(reg) v.regs[VCPUREG_FAR as usize], options(nomem, nostack));
        core::arch::asm!("mrs {}, s3_5_c12_c0_0", out(reg) v.regs[VCPUREG_VBAR as usize], options(nomem, nostack));
        core::arch::asm!("mrs {}, tpidr_el1", out(reg) v.regs[VCPUREG_TPIDR_EL1 as usize], options(nomem, nostack));
        // seL4 readVDISR_EL2: returns 0 without FEAT_RAS.
        if cpu_has_ras() {
            core::arch::asm!("mrs {}, s3_4_c12_c1_1", out(reg) v.regs[VCPUREG_VDISR_EL2 as usize], options(nomem, nostack));
        } else {
            v.regs[VCPUREG_VDISR_EL2 as usize] = 0;
        }
        core::arch::asm!("mrs {}, cntv_ctl_el0", out(reg) v.regs[VCPUREG_CNTV_CTL as usize], options(nomem, nostack));
        core::arch::asm!("mrs {}, cntv_cval_el0", out(reg) v.regs[VCPUREG_CNTV_CVAL as usize], options(nomem, nostack));
        core::arch::asm!("mrs {}, s3_4_c14_c1_0", out(reg) v.regs[VCPUREG_CNTKCTL_EL1 as usize], options(nomem, nostack));
    }
}

// ---- vGIC virtual CPU interface save/restore (GICv2 GICH/GICV, GICv3 ICH_*) ----
// qemu-arm-virt (GICv2) maps GICV at 0x0804_0000 and GICH at 0x0803_0000.
const GICH_PA: usize = 0x0803_0000;
const GICV_PA: usize = 0x0804_0000;
#[inline(always)] fn gich() -> usize { crate::arch::aarch64::paging::pa_to_va(GICH_PA as u64) as usize }
#[inline(always)] fn gicv() -> usize { crate::arch::aarch64::paging::pa_to_va(GICV_PA as u64) as usize }
fn gic_virt_present() -> bool {
    if crate::arch::aarch64::timer::gic_v3() { return true; }
    // GICH_HCR at offset 0; a zero VTR means no virtual interface.
    unsafe { core::ptr::read_volatile((gich() + 0x000) as *const u32) != 0
        || core::ptr::read_volatile((gich() + 0x004) as *const u32) != 0 }
}

// GICv3 virtual CPU interface (system registers, seL4 gic_v3.h):
//   ICH_HCR_EL2   S3_4_C12_C11_0
//   ICH_VTR_EL2   S3_4_C12_C11_1
//   ICH_VMCR_EL2  S3_4_C12_C11_7
//   ICH_AP0R0..3  S3_4_C12_C8_0..3
//   ICH_AP1R0..3  S3_4_C12_C9_0..3
//   ICH_LR0..15   S3_4_C12_C12_0..15  (64-bit)
//   ICH_MISR_EL2  S3_4_C12_C11_2
//   ICH_EISR_EL2  S3_4_C12_C11_3
const ICH_HCR_EL2: u32 = 0; // encoded via s3_4_c12_c11_0 below
fn ich_read_hcr() -> u64 { let v; unsafe { core::arch::asm!("mrs {}, s3_4_c12_c11_0", out(reg) v, options(nomem, nostack)); } v }
fn ich_write_hcr(v: u64) { unsafe { core::arch::asm!("msr s3_4_c12_c11_0, {}", in(reg) v, options(nomem, nostack)); } }
fn ich_read_vtr() -> u64 { let v; unsafe { core::arch::asm!("mrs {}, s3_4_c12_c11_1", out(reg) v, options(nomem, nostack)); } v }
fn ich_read_vmcr() -> u64 { let v; unsafe { core::arch::asm!("mrs {}, s3_4_c12_c11_7", out(reg) v, options(nomem, nostack)); } v }
fn ich_write_vmcr(v: u64) { unsafe { core::arch::asm!("msr s3_4_c12_c11_7, {}", in(reg) v, options(nomem, nostack)); } }
fn ich_read_apr(i: usize) -> u64 {
    let v;
    unsafe {
        match i {
            0 => core::arch::asm!("mrs {}, s3_4_c12_c8_0", out(reg) v, options(nomem, nostack)),
            1 => core::arch::asm!("mrs {}, s3_4_c12_c8_1", out(reg) v, options(nomem, nostack)),
            2 => core::arch::asm!("mrs {}, s3_4_c12_c8_2", out(reg) v, options(nomem, nostack)),
            _ => core::arch::asm!("mrs {}, s3_4_c12_c8_3", out(reg) v, options(nomem, nostack)),
        }
    }
    v
}
fn ich_write_apr(i: usize, v: u64) {
    unsafe {
        match i {
            0 => core::arch::asm!("msr s3_4_c12_c8_0, {}", in(reg) v, options(nomem, nostack)),
            1 => core::arch::asm!("msr s3_4_c12_c8_1, {}", in(reg) v, options(nomem, nostack)),
            2 => core::arch::asm!("msr s3_4_c12_c8_2, {}", in(reg) v, options(nomem, nostack)),
            _ => core::arch::asm!("msr s3_4_c12_c8_3, {}", in(reg) v, options(nomem, nostack)),
        }
    }
}
fn ich_read_ap1(i: usize) -> u64 {
    let v;
    unsafe {
        match i {
            0 => core::arch::asm!("mrs {}, s3_4_c12_c9_0", out(reg) v, options(nomem, nostack)),
            1 => core::arch::asm!("mrs {}, s3_4_c12_c9_1", out(reg) v, options(nomem, nostack)),
            2 => core::arch::asm!("mrs {}, s3_4_c12_c9_2", out(reg) v, options(nomem, nostack)),
            _ => core::arch::asm!("mrs {}, s3_4_c12_c9_3", out(reg) v, options(nomem, nostack)),
        }
    }
    v
}
fn ich_write_ap1(i: usize, v: u64) {
    unsafe {
        match i {
            0 => core::arch::asm!("msr s3_4_c12_c9_0, {}", in(reg) v, options(nomem, nostack)),
            1 => core::arch::asm!("msr s3_4_c12_c9_1, {}", in(reg) v, options(nomem, nostack)),
            2 => core::arch::asm!("msr s3_4_c12_c9_2, {}", in(reg) v, options(nomem, nostack)),
            _ => core::arch::asm!("msr s3_4_c12_c9_3, {}", in(reg) v, options(nomem, nostack)),
        }
    }
}
fn ich_read_lr(i: usize) -> u64 {
    let v;
    unsafe {
        match i {
            0 => core::arch::asm!("mrs {}, s3_4_c12_c12_0", out(reg) v, options(nomem, nostack)),
            1 => core::arch::asm!("mrs {}, s3_4_c12_c12_1", out(reg) v, options(nomem, nostack)),
            2 => core::arch::asm!("mrs {}, s3_4_c12_c12_2", out(reg) v, options(nomem, nostack)),
            _ => core::arch::asm!("mrs {}, s3_4_c12_c12_3", out(reg) v, options(nomem, nostack)),
        }
    }
    v
}
fn ich_write_lr(i: usize, v: u64) {
    unsafe {
        match i {
            0 => core::arch::asm!("msr s3_4_c12_c12_0, {}", in(reg) v, options(nomem, nostack)),
            1 => core::arch::asm!("msr s3_4_c12_c12_1, {}", in(reg) v, options(nomem, nostack)),
            2 => core::arch::asm!("msr s3_4_c12_c12_2, {}", in(reg) v, options(nomem, nostack)),
            _ => core::arch::asm!("msr s3_4_c12_c12_3, {}", in(reg) v, options(nomem, nostack)),
        }
    }
}
fn ich_read_eisr() -> u64 { let v; unsafe { core::arch::asm!("mrs {}, s3_4_c12_c11_3", out(reg) v, options(nomem, nostack)); } v }

fn vgic_save_host(v: &mut Vcpu) {
    if !gic_virt_present() { return; }
    if crate::arch::aarch64::timer::gic_v3() {
        v.vgic_hcr = ich_read_hcr();
        v.vgic_vmcr = ich_read_vmcr();
        v.vgic_apr = ich_read_apr(0);
        return;
    }
    unsafe {
        v.vgic_hcr = core::ptr::read_volatile((gich() + 0x000) as *const u32) as u64;
        v.vgic_vmcr = core::ptr::read_volatile((gicv() + 0x008) as *const u32) as u64;
        v.vgic_apr = core::ptr::read_volatile((gicv() + 0x070) as *const u32) as u64;
    }
}
fn vgic_restore_host(v: &Vcpu) {
    if !gic_virt_present() { return; }
    if crate::arch::aarch64::timer::gic_v3() {
        ich_write_hcr(v.vgic_hcr);
        ich_write_vmcr(v.vgic_vmcr);
        ich_write_apr(0, v.vgic_apr);
        return;
    }
    unsafe {
        core::ptr::write_volatile((gich() + 0x000) as *mut u32, v.vgic_hcr as u32);
        core::ptr::write_volatile((gich() + 0x004) as *mut u32, 0); // VTR stays ROS
        core::ptr::write_volatile((gicv() + 0x008) as *mut u32, v.vgic_vmcr as u32);
        core::ptr::write_volatile((gicv() + 0x070) as *mut u32, v.vgic_apr as u32);
    }
}
fn vgic_restore_guest(v: &Vcpu) {
    if !gic_virt_present() { return; }
    if crate::arch::aarch64::timer::gic_v3() {
        // seL4 vcpu_restore: turn off the VGIC, restore VMCR/APR/LR, then HCR.
        ich_write_hcr(0);
        unsafe { core::arch::asm!("isb", options(nomem, nostack)); }
        ich_write_vmcr(v.vgic_vmcr);
        for i in 0..VCPU_NUM_LR { ich_write_lr(i, v.lr[i]); }
        ich_write_hcr(v.vgic_hcr);
        return;
    }
    unsafe {
        // List registers: low 32 bits at GICH_LR0..n (stride 4), high bits at
        // GICH_APR? GICv2 gich() LR stride is 4 bytes for 32-bit, 8 for 64-bit
        // LR without GICH_VTR.LRStride. Use 4-byte stride (GICv2).
        for i in 0..VCPU_NUM_LR {
            core::ptr::write_volatile((gich() + 0x100 + i * 4) as *mut u32, v.lr[i] as u32);
        }
        core::ptr::write_volatile((gicv() + 0x008) as *mut u32, v.vgic_vmcr as u32);
        core::ptr::write_volatile((gicv() + 0x070) as *mut u32, v.vgic_apr as u32);
        core::ptr::write_volatile((gich() + 0x000) as *mut u32, v.vgic_hcr as u32);
    }
}
fn vgic_save_guest(v: &mut Vcpu) {
    if !gic_virt_present() { return; }
    if crate::arch::aarch64::timer::gic_v3() {
        v.vgic_vmcr = ich_read_vmcr();
        v.vgic_apr = ich_read_apr(0);
        for i in 0..VCPU_NUM_LR { v.lr[i] = ich_read_lr(i); }
        v.vgic_hcr = ich_read_hcr();
        return;
    }
    unsafe {
        for i in 0..VCPU_NUM_LR {
            let lo = core::ptr::read_volatile((gich() + 0x100 + i * 4) as *const u32) as u64;
            v.lr[i] = lo;
        }
    }
}

extern "C" { fn vcpu_run_asm(v: *mut Vcpu, guest_hcr: u64) -> u64; }

/// Enter the guest at EL1 and return the exit reason (ESR_EL2.EC).
pub fn run(id: u64) -> Option<u64> {
    let v = vcpu(id)?;
    // Per-entry HCR is stored in v.hcr (E2H|RW|TWI|TWE|TID3, TGE=0).
    // seL4 HCR_VCPU: HCR_EL2.VM (bit 0) is always set for a vCPU; the
    // guest's EL1&0 accesses are translated through stage-2 (VTTBR_EL2).
    // Program VTTBR_EL2 when a stage-2 table was attached. Without one the
    // guest must not run with VM=0: at EL1 that would use the HOST's
    // TTBR0_EL1 (kernel page tables), not guest VA==PA.
    // A VCPU must have an explicit stage-2 root (VCPU_SetTCB applied the
    // TCB's TCB_SetEPTRoot root, or set_eptp programmed it). Without one the
    // guest cannot run: return None (the caller faults the thread), matching
    // seL4 where a VCPU's VSpace is the stage-2 root and unmapped accesses
    // fault rather than being auto-mapped.
    if v.vttbr == 0 { return None; }
    let guest_hcr = v.hcr | 1;
    // seL4 arch_clean_invalidate_caches (src/arch/arm/machine/cache.c):
    // cleanCaches_PoU + invalidate I PoU. The VMM writes guest code with
    // normal stores, so clean D-cache lines to PoU (dc cvau) and invalidate
    // the I-cache (ic ialluis) before entry; without this a guest fetch can
    // see stale bytes (we saw an occasional HVC read back as UNDEF).
    unsafe {
        core::arch::asm!(
            "dsb ish",
            "mov x9, {base}",
            "mov x10, {end}",
            "1:",
            "dc cvau, x9",
            "add x9, x9, #64",
            "cmp x9, x10",
            "b.lo 1b",
            "dsb ish",
            "ic ialluis",
            "dsb ish",
            "isb",
            base = in(reg) (v.pc & !63u64),
            end = in(reg) ((v.pc & !63u64) + 0x1000),
            out("x9") _, out("x10") _,
            options(nomem, nostack),
        );
    }
    // seL4 vcpu_restore: load the guest EL1 system registers (via the EL12
    // aliases active under VHE) and the vGIC virtual CPU interface state;
    // save the host's EL1 state for vcpu_save on exit.
    save_host_el1(v);
    restore_guest_el1(v);
    vgic_save_host(v);
    vgic_restore_guest(v);
    unsafe {
        if v.vttbr != 0 {
            // seL4 VTTBR/VTCR: 4 KiB granule, inner/outer WB, SH inner,
            // 40-bit PA. easyos stage2 builds a 4-level 48-bit IPA tree
            // (L0 indexed by IPA[47:39]), so T0SZ=16 (48-bit IPA) and
            // SL0=2 (4K, start at level 0).
            // IRGN0=01 (WB), ORGN0=01 (WB), SH0=11 (inner shareable),
            // TG0=00 (4 KiB), PS=010 (40-bit PA). Bit 31 is RES1.
            const VTCR_EL2_VAL: u64 = (1u64 << 31) | 16 | (2 << 6) | (1 << 8) | (1 << 10)
                | (3 << 12) | (2 << 16);
            core::arch::asm!("msr vtcr_el2, {}", in(reg) VTCR_EL2_VAL, options(nomem, nostack));
            core::arch::asm!("msr vttbr_el2, {}", in(reg) v.vttbr, options(nomem, nostack));
            core::arch::asm!("isb", options(nomem, nostack));
        }
        let r = vcpu_run_asm(v as *mut Vcpu, guest_hcr);
        // seL4 vcpu_save: capture the guest EL1/vGIC state and restore host.
        vgic_save_guest(v);
        vgic_restore_host(v);
        save_guest_el1(v);
        restore_host_el1(v);
        // A trapped WFI/WFE (EC=1) leaves ELR_EL2 pointing AT the instruction
        // (unlike HVC/aborts which point after it): advance the guest PC by 4
        // so the next entry resumes after the wait. The VMM sees the exit
        // reason and decides, exactly like x86's VM-exit instruction length.
        if r == 1 { v.pc = v.pc.wrapping_add(4); }
        Some(r)
    }
}

core::arch::global_asm!(r#"
.section .text
.global vcpu_run_asm
vcpu_run_asm:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-16]!
    stp x21, x22, [sp, #-16]!
    stp x23, x24, [sp, #-16]!
    stp x25, x26, [sp, #-16]!
    stp x27, x28, [sp, #-16]!
    mov x19, x0
    mov x20, x1                    // guest HCR_EL2 for this entry
    // VCPU_CUR[core] = vcpu
    mrs x1, mpidr_el1
    and x1, x1, #0xff
    adrp x2, VCPU_CUR
    add x2, x2, :lo12:VCPU_CUR
    str x0, [x2, x1, lsl #3]
    // VBAR_EL2 = vcpu vector table (guest EL1 exits land here)
    adrp x2, vcpu_vecs
    add x2, x2, :lo12:vcpu_vecs
    msr vbar_el2, x2
    isb
    // Save host HCR_EL2 (VHE: TGE|RW|E2H), then run the guest with TGE=0
    // (E2H stays 1 so the host keeps its EL2&0 translation regime and page
    // tables): EL1 then executes as a guest with its own EL1 register file.
    mrs x2, hcr_el2
    str x2, [x19, #344]
    msr hcr_el2, x20
    isb
    // guest PC / PSTATE / SPs
    ldr x2, [x19, #264]
    msr elr_el2, x2
    ldr x2, [x19, #272]
    msr spsr_el2, x2
    ldr x2, [x19, #256]
    msr sp_el1, x2
    ldr x2, [x19, #248]
    msr sp_el0, x2
    // guest X0..X30 (X19 loaded last: it is our base pointer)
    ldp x0, x1, [x19, #0]
    ldp x2, x3, [x19, #16]
    ldp x4, x5, [x19, #32]
    ldp x6, x7, [x19, #48]
    ldp x8, x9, [x19, #64]
    ldp x10, x11, [x19, #80]
    ldp x12, x13, [x19, #96]
    ldp x14, x15, [x19, #112]
    ldp x16, x17, [x19, #128]
    ldr x18, [x19, #144]
    ldp x20, x21, [x19, #160]
    ldp x22, x23, [x19, #176]
    ldp x24, x25, [x19, #192]
    ldp x26, x27, [x19, #208]
    ldp x28, x29, [x19, #224]
    ldr x30, [x19, #240]
    ldr x19, [x19, #152]
    eret

    .balign 2048
vcpu_vecs:
    // Current EL with SP0 / SPx (host bugs: sync, IRQ, FIQ, SError)
    .balign 0x80
    b vcpu_bad
    .balign 0x80
    b vcpu_bad
    .balign 0x80
    b vcpu_bad
    .balign 0x80
    b vcpu_bad
    .balign 0x80
    b vcpu_bad
    .balign 0x80
    b vcpu_bad
    .balign 0x80
    b vcpu_bad
    .balign 0x80
    b vcpu_bad
    // Lower EL AArch64 (the guest): sync/IRQ/FIQ/SError all exit to the host
    .balign 0x80
    b vcpu_exit
    .balign 0x80
    b vcpu_exit
    .balign 0x80
    b vcpu_exit
    .balign 0x80
    b vcpu_exit
    .balign 0x80
    b vcpu_exit
    .balign 0x80
    b vcpu_exit
    .balign 0x80
    b vcpu_exit
    .balign 0x80
    b vcpu_exit

vcpu_bad:
    mov w2, #'?'
    str w2, [x1]
    mov w2, #'\n'
    str w2, [x1]
    b vcpu_bad

vcpu_exit:
    // Guest X0..X30 live; SP_EL2 is the host stack. Spill X0/X1 to free two regs.
    stp x0, x1, [sp, #-16]!
    mrs x0, mpidr_el1
    and x0, x0, #0xff
    adrp x1, VCPU_CUR
    add x1, x1, :lo12:VCPU_CUR
    ldr x0, [x1, x0, lsl #3]      // x0 = vcpu ptr
    // save guest x2..x30
    stp x2, x3, [x0, #16]
    stp x4, x5, [x0, #32]
    stp x6, x7, [x0, #48]
    stp x8, x9, [x0, #64]
    stp x10, x11, [x0, #80]
    stp x12, x13, [x0, #96]
    stp x14, x15, [x0, #112]
    stp x16, x17, [x0, #128]
    str x18, [x0, #144]
    stp x20, x21, [x0, #160]
    stp x22, x23, [x0, #176]
    stp x24, x25, [x0, #192]
    stp x26, x27, [x0, #208]
    stp x28, x29, [x0, #224]
    str x30, [x0, #240]
    // restore saved guest x0,x1 from stack into struct
    ldp x1, x2, [sp], #16
    stp x1, x2, [x0, #0]
    // guest PC / PSTATE / ESR
    mrs x1, elr_el2
    mrs x2, spsr_el2
    str x1, [x0, #264]
    str x2, [x0, #272]
    mrs x3, esr_el2
    str x3, [x0, #280]
    // FAR_EL2 (seL4 getFAR -> far_el2 under CONFIG_ARM_HYPERVISOR_SUPPORT):
    // save the exception's guest fault address in the Vcpu `marker` slot
    // (offset 336). NOT in regs[seL4_VCPUReg_FAR]: that slot is the guest's
    // FAR_EL1 (context-switched by save_guest_el1 after the asm), which would
    // overwrite the exit FAR with 0.
    mrs x5, far_el2
    str x5, [x0, #728]
    lsr x4, x3, #26
    str x4, [x0, #304]
    str x3, [x0, #312]
    str x1, [x0, #336]
    str x1, [x0, #288]
    // clear VCPU_CUR[core]
    mrs x1, mpidr_el1
    and x1, x1, #0xff
    adrp x2, VCPU_CUR
    add x2, x2, :lo12:VCPU_CUR
    str xzr, [x2, x1, lsl #3]
    // restore kernel vector table
    adrp x1, _vectors
    add x1, x1, :lo12:_vectors
    msr vbar_el2, x1
    isb
    // restore the host HCR_EL2 saved on entry (VHE: TGE|RW|E2H)
    ldr x1, [x0, #344]
    msr hcr_el2, x1
    isb
    // return exit reason in x0
    mov x0, x4
    ldp x27, x28, [sp], #16
    ldp x25, x26, [sp], #16
    ldp x23, x24, [sp], #16
    ldp x21, x22, [sp], #16
    ldp x19, x20, [sp], #16
    ldp x29, x30, [sp], #16
    ret
"#);

/// seL4 VCPU_WriteRegisters (aarch64/riscv pseudo-VMCS GP registers).
pub fn write_registers(id: u64, regs: &[u64; 15]) -> bool {
    match vcpu(id) {
        Some(v) => { for i in 0..15 { v.x[i] = regs[i]; } true }
        None => false,
    }
}
pub fn set_io_bitmap(_id: u64, _low: u16, _high: u16, _trap: bool) -> bool { false }
pub fn set_ept_root(id: u64, vttbr: u64, _obj: u64) -> bool {
    match vcpu(id) { Some(v) => { v.vttbr = vttbr; true } None => false }
}

pub const VMFAIL: u64 = 0xFFFF;
pub fn read_guest_gprs(_id: u64) -> [u64; 15] { [0; 15] }
pub fn exit_instruction_len(_id: u64) -> Option<u64> { None }
pub fn guest_rflags(_id: u64) -> Option<u64> { None }
pub fn guest_cr3(_id: u64) -> Option<u64> { None }
pub fn guest_rip(_id: u64) -> Option<u64> { None }
pub fn guest_int_state(_id: u64) -> Option<u64> { None }
pub fn guest_primary_controls(_id: u64) -> Option<u64> { None }
pub fn guest_entry_int_info(_id: u64) -> Option<u64> { None }
pub fn write_registers_from_mr(_id: u64, _tid: usize) -> bool { false }
pub fn prepare_vmenter(_id: u64, _a: u64, _b: u64, _c: u64) {}

// seL4 aarch64/riscv have no x86 VT-d IOMMU capability API; these are the
// x86-only IOPageTable / IOSpace operations (unreachable on this arch).
pub fn iommu_map_iopt(_rid: u16, _did: u16, _ioaddr: u64, _table_pa: u64) -> Result<u8, u64> {
    Err(crate::abi::SE_ILLEGAL_OPERATION)
}
pub fn iommu_map_iopage(_rid: u16, _ioaddr: u64, _hpa: u64, _write: bool, _read: bool) -> Result<(), u64> {
    Err(crate::abi::SE_ILLEGAL_OPERATION)
}
pub fn iommu_unmap_iopage(_rid: u16, _ioaddr: u64, _pa: u64) {}
pub fn iommu_delete_iopt(_rid: u16, _ioaddr: u64, _level: u8, _table_pa: u64) {}
pub fn iommu_unmap_context(_rid: u16) {}

pub fn clear_eptp(id: u64) {
    if let Some(v) = vcpu(id) { v.vttbr = 0; }
}

pub fn vcpu_valid(id: u64) -> bool { vcpu(id).is_some() }
