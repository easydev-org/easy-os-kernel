//! riscv64 H-extension virtualization mechanism (VCPU objects).
//!
//! The kernel runs in M-mode (qemu `-bios none`). When the CPU implements the
//! H extension (misa.H, default on QEMU virt), a Vcpu object lets ring 3 run a
//! guest in VS-mode and trap back to M-mode on `ecall` (mcause=10, ECALL from
//! VS-mode). Same pure-mechanism contract as the x86 VMX and aarch64 EL2
//! modules: the VMM configures guest state via vmwrite/vmread and `run()`
//! returns the raw trap cause and guest registers; no emulation lives here.
//!
//! Pseudo-VMCS field numbers (identical to the aarch64 VMM):
//!   0x4000 guest PC (mepc)            0x4001 guest PSTATE (vsstatus)
//!   0x4100 + i guest X[i] (i=0..31)   0x4200 guest SP (x2)
//!   0x4202 guest HSTATUS              0x4203 guest MSTATUS template
//! Exit: last_exit_reason = mcause, last_exit_qual = mtval, marker = guest PC.

use core::sync::atomic::{AtomicBool, Ordering};

pub const MAX_VCPU: usize = 8;

pub const F_PC: u32 = 0x4000;
pub const F_PSTATE: u32 = 0x4001;
pub const F_X0: u32 = 0x4100;
pub const F_SP: u32 = 0x4200;
pub const F_HSTATUS: u32 = 0x4202;
pub const F_MSTATUS: u32 = 0x4203;

#[repr(C)]
pub struct Vcpu {
    pub x: [u64; 32],          // 0..255
    pub pc: u64,               // 256
    pub pstate: u64,           // 264 (vsstatus)
    pub hstatus: u64,          // 272
    pub mstatus_tmpl: u64,     // 280
    pub live: u64,             // 288
    pub last_exit_reason: u64, // 296
    pub last_exit_qual: u64,   // 304
    pub bound_tcb: u64,        // 312
    pub marker: u64,           // 320
    pub saved_mstatus: u64,    // 328
    pub saved_mtvec: u64,      // 336
    pub hgatp: u64,            // 344 (G-stage root encoding, 0 = none)
}

const ZERO_VCPU: Vcpu = Vcpu {
    x: [0; 32], pc: 0, pstate: 0, hstatus: 0, mstatus_tmpl: 0, live: 0,
    last_exit_reason: 0, last_exit_qual: 0, bound_tcb: 0, marker: 0,
    saved_mstatus: 0, saved_mtvec: 0, hgatp: 0,
};

/// VCPU table; protected by the BKL (object create/destroy/invoke).
static VCPUS: crate::sync::SyncCell<[Vcpu; MAX_VCPU]> = crate::sync::SyncCell::new([ZERO_VCPU; MAX_VCPU]);

/// Per-core host state saved across a guest entry.
#[no_mangle]
pub static VCPU_CUR: crate::sync::SyncCell<[u64; 8]> = crate::sync::SyncCell::new([0; 8]);      // vcpu pointer
#[no_mangle]
pub static VCPU_HOST_SP: crate::sync::SyncCell<[u64; 8]> = crate::sync::SyncCell::new([0; 8]);  // host sp
#[no_mangle]
pub static VCPU_HOST_SCRATCH: crate::sync::SyncCell<[u64; 8]> = crate::sync::SyncCell::new([0; 8]);

static H_READY: AtomicBool = AtomicBool::new(false);

fn has_h() -> bool {
    let misa: u64;
    unsafe { core::arch::asm!("csrr {}, misa", out(reg) misa, options(nomem, nostack)); }
    (misa & (1 << 7)) != 0 // 'H' = bit 7
}

pub fn init() { H_READY.store(has_h(), Ordering::SeqCst); }

pub fn create() -> Option<u64> {
    if !H_READY.load(Ordering::SeqCst) { return None; }
    unsafe {
        let vcpus = &mut *VCPUS.get();
        for i in 0..MAX_VCPU {
            if vcpus[i].live == 0 {
                vcpus[i] = ZERO_VCPU;
                vcpus[i].live = 1;
                // mstatus template for VS-mode: MPP=S(01) bits 12:11, MPV=1
                // (bit 39), MPIE=0 (bit 7 clear) so mret leaves MIE=0: the
                // timer/IPI M-mode interrupts must not preempt the host while
                // the guest runs (the trap vector would use mscratch, which
                // holds the vcpu pointer during guest execution).
                vcpus[i].mstatus_tmpl = (1 << 11) | (1 << 39);
                return Some(i as u64);
            }
        }
    }
    None
}

pub fn destroy(id: u64) -> bool {
    let i = id as usize;
    if i >= MAX_VCPU { return false; }
    unsafe {
        let vcpus = &mut *VCPUS.get();
        if vcpus[i].live == 0 { return false; }
        vcpus[i] = ZERO_VCPU;
    }
    true
}

fn vcpu(id: u64) -> Option<&'static mut Vcpu> {
    let i = id as usize;
    if i >= MAX_VCPU { return None; }
    unsafe { let vcpus = &mut *VCPUS.get(); if vcpus[i].live != 0 { Some(&mut vcpus[i]) } else { None } }
}

pub fn vmwrite_field(id: u64, field: u32, val: u64) -> bool {
    let v = match vcpu(id) { Some(v) => v, None => return false };
    if field == F_PC { v.pc = val; return true; }
    if field == F_PSTATE { v.pstate = val; return true; }
    if field == F_SP { v.x[2] = val; return true; }
    if field == F_HSTATUS { v.hstatus = val; return true; }
    if field == F_MSTATUS { v.mstatus_tmpl = val; return true; }
    if field >= F_X0 && field < F_X0 + 32 {
        v.x[(field - F_X0) as usize] = val;
        return true;
    }
    false
}

pub fn vmread_field(id: u64, field: u32) -> Option<u64> {
    let v = vcpu(id)?;
    if field == F_PC { return Some(v.pc); }
    if field == F_PSTATE { return Some(v.pstate); }
    if field == F_SP { return Some(v.x[2]); }
    if field == F_HSTATUS { return Some(v.hstatus); }
    if field == F_MSTATUS { return Some(v.mstatus_tmpl); }
    if field >= F_X0 && field < F_X0 + 32 { return Some(v.x[(field - F_X0) as usize]); }
    None
}

pub fn exit_reason(id: u64) -> Option<u64> { vcpu(id).map(|v| v.last_exit_reason) }
pub fn exit_qual(id: u64) -> Option<u64> { vcpu(id).map(|v| v.last_exit_qual) }
pub fn fault_gpa(id: u64) -> Option<u64> { vcpu(id).map(|v| v.marker) }
pub fn host_cr3(_id: u64) -> Option<u64> { None }
pub fn last_cr2(_id: u64) -> Option<u64> { None }
pub fn last_pgs(_id: u64) -> Option<u64> { None }
pub fn last_pkgs(_id: u64) -> Option<u64> { None }
pub fn io_qual(id: u64) -> Option<u64> { vcpu(id).map(|v| v.last_exit_qual) }
pub fn set_guest_esi(id: u64, esi: u64) { if let Some(v) = vcpu(id) { v.x[10] = esi; } }
pub fn set_guest_msr_shadow(_id: u64, _which: u32, _val: u64) {}
pub fn cap_msr(_msr: u32) -> u64 { 0 }
pub fn trap_io(_id: u64, _port: u16, _trap: bool) {}
pub fn msr_passthrough(_id: u64, _msr: u32) {}
pub fn msr_read(_msr: u32) -> u64 { 0 }
pub fn msr_write(_msr: u32, _val: u64) {}
pub fn guest_rax(id: u64) -> Option<u64> { vcpu(id).map(|v| v.x[10]) }
pub fn guest_rbx(id: u64) -> Option<u64> { vcpu(id).map(|v| v.x[11]) }
pub fn guest_rcx(id: u64) -> Option<u64> { vcpu(id).map(|v| v.x[12]) }
pub fn guest_rdx(id: u64) -> Option<u64> { vcpu(id).map(|v| v.x[13]) }
pub fn guest_rsi(id: u64) -> Option<u64> { vcpu(id).map(|v| v.x[14]) }
pub fn guest_rdi(id: u64) -> Option<u64> { vcpu(id).map(|v| v.x[15]) }
pub fn guest_rbp(id: u64) -> Option<u64> { vcpu(id).map(|v| v.x[8]) }
pub fn guest_r8(id: u64) -> Option<u64> { vcpu(id).map(|v| v.x[16]) }
pub fn guest_r9(id: u64) -> Option<u64> { vcpu(id).map(|v| v.x[17]) }
pub fn guest_r10(id: u64) -> Option<u64> { vcpu(id).map(|v| v.x[5]) }
pub fn guest_r11(id: u64) -> Option<u64> { vcpu(id).map(|v| v.x[6]) }
pub fn guest_r12(id: u64) -> Option<u64> { vcpu(id).map(|v| v.x[7]) }
pub fn guest_r13(id: u64) -> Option<u64> { vcpu(id).map(|v| v.x[28]) }
/// Guest GPR index 0..15 uses the cross-arch convention (index 0 = first
/// argument/return register a0 = x10; then a1..a7, then temporaries).
pub fn guest_gpr(id: u64, idx: u64) -> Option<u64> {
    let v = vcpu(id)?;
    Some(match idx {
        0 => v.x[10], 1 => v.x[11], 2 => v.x[12], 3 => v.x[13],
        4 => v.x[14], 5 => v.x[15], 6 => v.x[16], 7 => v.x[17],
        8 => v.x[5], 9 => v.x[6], 10 => v.x[7], 11 => v.x[28],
        12 => v.x[29], 13 => v.x[30], 14 => v.x[8], 15 => v.x[9],
        _ => 0,
    })
}
pub fn set_guest_gpr(id: u64, idx: u64, val: u64) {
    if let Some(v) = vcpu(id) {
        let r = match idx {
            0 => 10, 1 => 11, 2 => 12, 3 => 13, 4 => 14, 5 => 15, 6 => 16, 7 => 17,
            8 => 5, 9 => 6, 10 => 7, 11 => 28, 12 => 29, 13 => 30, 14 => 8, 15 => 9,
            _ => return,
        };
        v.x[r] = val;
    }
}

pub fn set_tcb(id: u64, tcb_id: u64) -> bool {
    match vcpu(id) { Some(v) => { v.bound_tcb = tcb_id; true } None => false }
}
pub fn get_tcb(id: u64) -> Option<u64> { vcpu(id).map(|v| v.bound_tcb) }

/// Inject a virtual supervisor external interrupt (hvip.VSEIP) into the guest.
pub fn inject_irq(id: u64, vector: u8) -> bool {
    match vcpu(id) {
        Some(_) => {
            unsafe {
                if vector == 0 {
                    core::arch::asm!("csrc hvip, {}", in(reg) (1u64 << 2), options(nomem, nostack));
                } else {
                    core::arch::asm!("csrs hvip, {}", in(reg) (1u64 << 2), options(nomem, nostack));
                }
            }
            true
        }
        None => false,
    }
}

// ---- G-stage (hgatp Sv39x4) object model: the riscv64 analogue of x86 EPT ----
pub fn ept_create() -> Option<u64> { crate::arch::riscv64::stage2::create_root() }
pub fn ept_destroy(root: u64) { crate::arch::riscv64::stage2::destroy_root(root) }
pub fn ept_map(root: u64, gpa: u64, hpa: u64, size: u64, perms: u64) -> bool {
    crate::arch::riscv64::stage2::map(root, gpa, hpa, size, perms)
}
pub fn ept_unmap(root: u64, gpa: u64) -> bool { crate::arch::riscv64::stage2::unmap(root, gpa) }
pub fn ept_translate(root: u64, gpa: u64) -> Option<(u64, u64)> { crate::arch::riscv64::stage2::translate(root, gpa) }

/// Store the validated G-stage root for this vCPU (seL4 VCPU_SetEPTP).
pub fn set_eptp(id: u64, root: u64) -> bool {
    if root == 0 { return false; }
    match vcpu(id) {
        Some(v) => { v.hgatp = crate::arch::riscv64::stage2::hgatp(root); true }
        None => false,
    }
}
pub fn get_eptp(id: u64) -> Option<u64> { vcpu(id).map(|v| v.hgatp) }
pub fn iommu_create() -> Option<u64> { crate::arch::riscv64::iommu::create() }
pub fn iommu_destroy(root: u64) { crate::arch::riscv64::iommu::destroy(root) }
pub fn iommu_map(root: u64, iova: u64, hpa: u64, size: u64, perms: u64) -> bool {
    crate::arch::riscv64::iommu::map(root, iova, hpa, size, perms)
}
pub fn iommu_unmap(root: u64, iova: u64) -> bool { crate::arch::riscv64::iommu::unmap(root, iova) }
pub fn iommu_translate(root: u64, iova: u64) -> Option<(u64, u64)> { crate::arch::riscv64::iommu::translate(root, iova) }
pub fn iommu_attach(root: u64, rid: u16) -> bool { crate::arch::riscv64::iommu::attach_device(root, rid) }
pub fn iommu_context(root: u64, rid: u16) -> Option<(bool, u64, u64)> { crate::arch::riscv64::iommu::context_entry(root, rid) }
pub fn iommu_platform_attach_at(root: u64, base: u64) -> bool { crate::arch::riscv64::iommu::platform_attach_at(root, base) }
extern "C" { fn vcpu_run_asm(v: *mut Vcpu) -> u64; }

pub fn run(id: u64) -> Option<u64> {
    let v = vcpu(id)?;
    unsafe {
        // Program hgatp when a G-stage table is attached (0 = bare, guest
        // physical addresses are used directly as HPAs).
        if v.hgatp != 0 {
            // hgatp/hfence.gvma need the H extension; encode via .insn so the
            // kernel still assembles for a non-H target (the H extension is
            // checked at runtime by create()).
            let hv = v.hgatp;
            core::arch::asm!(
                ".word 0x68029073", // csrw hgatp, t0 (hgatp = 0x680)
                inout("t0") hv => _,
                options(nomem, nostack),
            );
            core::arch::asm!(".word 0x22000073", options(nomem, nostack)); // hfence.gvma
        }
        let cause = vcpu_run_asm(v as *mut Vcpu);
        // ECALL from VS-mode (mcause=10): mepc points AT the ecall instruction.
        // Advance the guest PC by 4 so the next entry resumes after it.
        if cause == 10 { v.pc = v.pc.wrapping_add(4); }
        Some(cause)
    }
}

core::arch::global_asm!(r#"
.section .text
.global vcpu_run_asm
vcpu_run_asm:
    // Save host callee-saved registers (s0-s11, ra) on the host stack.
    addi sp, sp, -112
    sd ra, 0(sp)
    sd s0, 8(sp)
    sd s1, 16(sp)
    sd s2, 24(sp)
    sd s3, 32(sp)
    sd s4, 40(sp)
    sd s5, 48(sp)
    sd s6, 56(sp)
    sd s7, 64(sp)
    sd s8, 72(sp)
    sd s9, 80(sp)
    sd s10, 88(sp)
    sd s11, 96(sp)
    // per-core host state: mhartid & 7
    csrr t0, mhartid
    andi t0, t0, 7
    la t1, VCPU_CUR
    slli t2, t0, 3
    add t1, t1, t2
    sd a0, 0(t1)                 // VCPU_CUR[core] = vcpu ptr
    la t1, VCPU_HOST_SP
    add t1, t1, t2
    sd sp, 0(t1)                 // VCPU_HOST_SP[core] = host sp
    la t1, VCPU_HOST_SCRATCH
    add t1, t1, t2
    csrr t3, mscratch
    sd t3, 0(t1)                 // save host mscratch
    // save host mtvec/mstatus in vcpu struct
    csrr t3, mtvec
    sd t3, 336(a0)               // saved_mtvec
    csrr t3, mstatus
    sd t3, 328(a0)               // saved_mstatus
    // mtvec = vcpu_vecs; mscratch = vcpu ptr (used as base on trap)
    la t3, vcpu_vecs
    csrw mtvec, t3
    csrw mscratch, a0
    // Guest GPRs: load all except t6 (x31) using t6 as base.
    mv t6, a0
    ld x1, 8(t6)
    ld x2, 16(t6)
    ld x3, 24(t6)
    ld x4, 32(t6)
    ld x5, 40(t6)
    ld x6, 48(t6)
    ld x7, 56(t6)
    ld x8, 64(t6)
    ld x9, 72(t6)
    ld x10, 80(t6)
    ld x11, 88(t6)
    ld x12, 96(t6)
    ld x13, 104(t6)
    ld x14, 112(t6)
    ld x15, 120(t6)
    ld x16, 128(t6)
    ld x17, 136(t6)
    ld x18, 144(t6)
    ld x19, 152(t6)
    ld x20, 160(t6)
    ld x21, 168(t6)
    ld x22, 176(t6)
    ld x23, 184(t6)
    ld x24, 192(t6)
    ld x25, 200(t6)
    ld x26, 208(t6)
    ld x27, 216(t6)
    ld x28, 224(t6)
    ld x29, 232(t6)
    ld x30, 240(t6)
    // guest pc / mstatus / hstatus
    ld t0, 256(t6)
    csrw mepc, t0
    ld t0, 328(t6)
    // mstatus: keep host base but set MPP=S, MPV=1, MPIE=1, MIE=0.
    li t1, ~(3 << 11)
    and t0, t0, t1
    li t1, (1 << 11) | (1 << 39)
    or t0, t0, t1
    li t1, (1 << 3)
    not t1, t1
    and t0, t0, t1
    csrw mstatus, t0
    ld t0, 272(t6)
    csrw hstatus, t0
    // load guest t6 last
    ld x31, 248(t6)
    mret

    .balign 4
vcpu_vecs:
    // Trap from the guest: mscratch holds the vcpu pointer, t6 is guest x31.
    // Swap t6 with mscratch to get the base pointer without clobbering guest t6.
    csrrw t6, mscratch, t6
    // Save guest GPRs (t6 now holds the base; guest t6 is in mscratch).
    sd x1, 8(t6)
    sd x2, 16(t6)
    sd x3, 24(t6)
    sd x4, 32(t6)
    sd x5, 40(t6)
    sd x6, 48(t6)
    sd x7, 56(t6)
    sd x8, 64(t6)
    sd x9, 72(t6)
    sd x10, 80(t6)
    sd x11, 88(t6)
    sd x12, 96(t6)
    sd x13, 104(t6)
    sd x14, 112(t6)
    sd x15, 120(t6)
    sd x16, 128(t6)
    sd x17, 136(t6)
    sd x18, 144(t6)
    sd x19, 152(t6)
    sd x20, 160(t6)
    sd x21, 168(t6)
    sd x22, 176(t6)
    sd x23, 184(t6)
    sd x24, 192(t6)
    sd x25, 200(t6)
    sd x26, 208(t6)
    sd x27, 216(t6)
    sd x28, 224(t6)
    sd x29, 232(t6)
    sd x30, 240(t6)
    // guest t6 is in mscratch
    csrr t0, mscratch
    sd t0, 248(t6)
    // guest pc / mstatus / cause / tval
    csrr t0, mepc
    sd t0, 256(t6)
    csrr t0, mstatus
    sd t0, 328(t6)
    csrr t0, mcause
    sd t0, 296(t6)
    csrr t1, mtval
    sd t1, 304(t6)
    csrr t1, mepc
    sd t1, 320(t6)
    // Restore host mtvec and mscratch, and host sp.
    ld t0, 336(t6)
    csrw mtvec, t0
    csrr t0, mhartid
    andi t0, t0, 7
    slli t1, t0, 3
    la t2, VCPU_HOST_SCRATCH
    add t2, t2, t1
    ld t3, 0(t2)
    csrw mscratch, t3
    la t2, VCPU_HOST_SP
    add t2, t2, t1
    ld sp, 0(t2)
    // return cause in a0
    csrr a0, mcause
    // restore host callee-saved registers
    ld ra, 0(sp)
    ld s0, 8(sp)
    ld s1, 16(sp)
    ld s2, 24(sp)
    ld s3, 32(sp)
    ld s4, 40(sp)
    ld s5, 48(sp)
    ld s6, 56(sp)
    ld s7, 64(sp)
    ld s8, 72(sp)
    ld s9, 80(sp)
    ld s10, 88(sp)
    ld s11, 96(sp)
    addi sp, sp, 112
    ret
"#);

/// seL4 VCPU_WriteRegisters (aarch64/riscv pseudo-VMCS GP registers).
pub fn write_registers(id: u64, regs: &[u64; 15]) -> bool {
    for i in 0..15 { if !vmwrite_field(id, 0x4100 + i as u32, regs[i]) { return false; } }
    true
}
pub fn set_io_bitmap(_id: u64, _low: u16, _high: u16, _trap: bool) -> bool { false }
pub fn set_ept_root(_id: u64, _root: u64, _obj: u64) -> bool { false }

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
