//! IDT + trap handling, built on the uniform stack layout from interrupts.S.

use core::arch::asm;
use core::mem;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::sched;
use crate::serial;

#[repr(C)]
#[derive(Clone, Copy)]
struct IdtEntry {
    off_lo: u16,
    sel: u16,
    ist: u8,
    flags: u8,
    off_mid: u16,
    off_hi: u32,
    zero: u32,
}
impl IdtEntry {
    const fn zero() -> Self {
        IdtEntry { off_lo: 0, sel: 0, ist: 0, flags: 0, off_mid: 0, off_hi: 0, zero: 0 }
    }
    fn set(&mut self, handler: u64, sel: u16, flags: u8, ist: u8) {
        self.off_lo = handler as u16;
        self.sel = sel;
        self.ist = ist;
        self.flags = flags;
        self.off_mid = (handler >> 16) as u16;
        self.off_hi = (handler >> 32) as u32;
        self.zero = 0;
    }
}

#[repr(C, align(16))]
struct Idt([IdtEntry; 256]);
static mut IDT: Idt = Idt([IdtEntry::zero(); 256]);

#[repr(C, packed)]
struct IdtPtr {
    limit: u16,
    base: u64,
}

/// Descriptor for `SYS_CALLV` (vector Call): full multi-word + capability RPC.
/// Layout must match the user-side struct (repr C, all u64/u32).
#[repr(C)]
pub struct CallDesc {
    pub send_ep: u64,
    pub reply_ep: u64,
    pub in_words: u64,   // *const u64, in_nwords entries
    pub in_nwords: u64,
    pub in_caps: u64,    // *const u64, in_ncaps cap slots
    pub in_ncaps: u64,
    pub out_words: u64,  // *mut u64, out_nwords capacity
    pub out_nwords: u64,
    pub out_caps: u64,   // *mut u64, out_ncaps capacity (receives slots)
    pub out_ncaps: u64,
}

/// Register state on entry to `isr_dispatch` (see interrupts.S).
#[repr(C)]
pub struct TrapFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    pub vector: u64,
    pub error: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

pub static PAGE_FAULTS: AtomicU64 = AtomicU64::new(0);
pub static GPAULTS: AtomicU64 = AtomicU64::new(0);
/// Userspace init test: set when a ring-3 init supervised its manifest services.
pub static INIT_RS_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// M1 VFS load-by-path: set when init loaded a service FROM disk by path.
pub static M1VFS_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// M2 VFS: set when the fd-style open(create)+write+readback test passed (tag 0xDE20).
pub static M2VFS_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// M3: set when servman spawned a path program with argv and the process table listed it.
pub static M3_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static M3_ARGV_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// One-shot reply-capability test: set when the server replied only via the
/// kernel-installed binding (first ok, second denied).
pub static REPLY_CAP_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Untyped/retype test: set when carved frames are real, distinct, usable memory.
pub static UNTYPED_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// TCB/SC-as-first-class-objects test: set when retyped TCB+SC were configured and
/// bound to a live task.
pub static TCB_SC_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// VSpace-as-first-class-object test.
pub static VSPACE_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static LAST_FAULT_ADDR: AtomicU64 = AtomicU64::new(0);

// Syscall numbers.
#[repr(C, align(16))]
struct IstStack([u8; 16384]);
static mut IST1: IstStack = IstStack([0; 16384]);

extern "C" {
    fn isr_page_fault();
    fn isr_gp();
    fn isr_df();
    fn isr_tlb();
    fn isr_de();
    fn isr_ud();
    fn isr_nm();
    fn isr_mf();
    fn isr_xm();
    fn isr_syscall();
    fn isr_timer();
    fn isr_spurious();
    fn isr_dev40();
    fn isr_dev41();
    fn isr_dev42();
    fn isr_dev43();
    fn isr_dev44();
    fn isr_dev45();
    fn isr_dev46();
    fn isr_dev47();
    fn isr_dev48();
    fn isr_dev49();
    fn isr_dev4a();
    fn isr_dev4b();
    fn isr_dev4c();
    fn isr_dev4d();
    fn isr_dev4e();
    fn isr_dev4f();
    fn isr_dev50();
    fn isr_dev51();
    fn isr_dev52();
    fn isr_dev53();
    fn isr_dev54();
    fn isr_dev55();
    fn isr_dev56();
    fn isr_dev57();
    fn isr_dev58();
    fn isr_dev59();
    fn isr_dev5a();
    fn isr_dev5b();
    fn isr_dev5c();
    fn isr_dev5d();
    fn isr_dev5e();
    fn isr_dev5f();
}

pub fn init() {
    unsafe {
        // #PF uses a present interrupt gate on the task's own kernel stack (IST=0),
        // NOT the shared IST1 stack: a delegated task parks inside its #PF handler
        // (schedule() switches away and later resumes here), so multiple tasks can
        // have live #PF frames simultaneously. With a single shared IST1 stack the
        // second faulting task's frame overwrote the parked first task's frame and
        // it resumed with the wrong registers (issue #18, COW fork trap-frame
        // corruption). Each task's kernel stack is private (task.kstack_top).
        IDT.0[14].set(isr_page_fault as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[13].set(isr_gp as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[8].set(isr_df as u64, crate::gdt::KCODE, 0x8E, 1);
        // User-fault delegation exceptions: #DE, #UD, #NM, #MF, #XM. Without
        // these, an unhandled vector falls into isr_spurious which iretq's back
        // to the same instruction (infinite spin, e.g. xgetbv #UD in glibc).
        IDT.0[0].set(isr_de as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[6].set(isr_ud as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[7].set(isr_nm as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[16].set(isr_mf as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[19].set(isr_xm as u64, crate::gdt::KCODE, 0x8E, 0);
        // Trap gate (0xEF) so IF stays set on entry: the timer must keep firing
        // even while a syscall runs (e.g. a task blocks in SYS_SLEEP and the CPU
        // idles). Preemption only happens on ring3 (checked in the tick handler),
        // so kernel syscall code is still never preempted.
        IDT.0[0x80].set(isr_syscall as u64, crate::gdt::KCODE, 0xEF, 0);
        IDT.0[0x20].set(isr_timer as u64, crate::gdt::KCODE, 0x8E, 0);
        // TLB shootdown IPI (vector 0x30): flush the current space's TLB.
        IDT.0[0x30].set(isr_tlb as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x40].set(isr_dev40 as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x41].set(isr_dev41 as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x42].set(isr_dev42 as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x43].set(isr_dev43 as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x44].set(isr_dev44 as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x45].set(isr_dev45 as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x46].set(isr_dev46 as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x47].set(isr_dev47 as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x48].set(isr_dev48 as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x49].set(isr_dev49 as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x4a].set(isr_dev4a as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x4b].set(isr_dev4b as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x4c].set(isr_dev4c as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x4d].set(isr_dev4d as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x4e].set(isr_dev4e as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x4f].set(isr_dev4f as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x50].set(isr_dev50 as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x51].set(isr_dev51 as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x52].set(isr_dev52 as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x53].set(isr_dev53 as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x54].set(isr_dev54 as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x55].set(isr_dev55 as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x56].set(isr_dev56 as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x57].set(isr_dev57 as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x58].set(isr_dev58 as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x59].set(isr_dev59 as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x5a].set(isr_dev5a as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x5b].set(isr_dev5b as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x5c].set(isr_dev5c as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x5d].set(isr_dev5d as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x5e].set(isr_dev5e as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[0x5f].set(isr_dev5f as u64, crate::gdt::KCODE, 0x8E, 0);

        // Catch-all: any vector not explicitly populated above gets a present
        // interrupt gate to isr_spurious, so a stray hardware interrupt (e.g. an
        // APIC vector we did not expect) is delivered and safely discarded instead
        // of raising a kernel #GP (selector/IDT error) that halts the machine.
        for v in 0..256usize {
            if IDT.0[v].flags & 0x80 == 0 {
                IDT.0[v].set(isr_spurious as u64, crate::gdt::KCODE, 0x8E, 0);
            }
        }

        let ist_top = (&raw const IST1 as u64) + 16384;
        core::ptr::write_unaligned((crate::gdt::tss_base() + 36) as *mut u64, ist_top);

        let ptr = IdtPtr {
            limit: (mem::size_of::<Idt>() - 1) as u16,
            base: &raw const IDT as u64,
        };
        asm!("lidt [{}]", in(reg) &ptr, options(readonly, nostack, preserves_flags));
    }
}

/// Load the (already-initialised) IDT on the current CPU. Used by APs.
pub fn reload() {
    unsafe {
        let ptr = IdtPtr {
            limit: (mem::size_of::<Idt>() - 1) as u16,
            base: &raw const IDT as u64,
        };
        asm!("lidt [{}]", in(reg) &ptr, options(readonly, nostack, preserves_flags));
    }
}

/// Rust dispatcher called from isr_common with `frame` = current RSP.
#[no_mangle]
pub extern "C" fn isr_dispatch(frame: *mut TrapFrame) {
    let f = unsafe { &mut *frame };
    match f.vector {
        0x80 => syscall(f),
        0x20 => {
            crate::clock::tick();
            let me = crate::smp::this_cpu();
            crate::percpu::bump_tick(me);
            if me != 0 {
                // AP: acknowledge its own LAPIC and service its own scheduler
                // (preempt user code running on this core), then return.
                unsafe { crate::smp::lapic_eoi() };
                sched::preempt(f.cs & 3 == 3);
                return;
            }
            sched::wake_sleepers();
            // Deliver the timer IRQ (line 0) to any notification bound to it.
            if let Some(nid) = crate::object::notification_for_irq(0) {
                sched::notify(nid);
            }
            crate::timer::eoi();
            // MCS: charge the running task's scheduling-context budget each tick.
            // The budget is enforced in the scheduler's pick step (an exhausted
            // task is skipped until replenished) rather than by forcing an unsafe
            // kernel-context preemption here.
            let _ = sched::sc_tick(crate::clock::now());
            sched::preempt(f.cs & 3 == 3);
        }
        0x30 => {
            // TLB shootdown IPI: flush this core's TLB for the current address
            // space (the source core mutated a PTE while we were running it).
            crate::paging::flush_current_tlb();
            unsafe { crate::smp::lapic_eoi() };
        }
        0x40..=0x5f => {
            // Device IRQ: GSI = vector - 0x40. Deliver to the Notification a
            // ring-3 driver bound to this GSI (irq_bind), then EOI the LAPIC.
            let gsi = (f.vector - 0x40) as u8;
            if let Some(nid) = crate::object::notification_for_irq(gsi) {
                sched::notify(nid);
            }
            unsafe { crate::smp::lapic_eoi() };
        }
        14 => page_fault(f),
        0 | 6 | 7 | 16 | 19 => user_exception(f),
        13 => {
            GPAULTS.fetch_add(1, Ordering::SeqCst);
            serial::write_str("[mk]   #GP rip=");
            serial::write_hex(f.rip);
            serial::write_str(" err=");
            serial::write_hex(f.error);
            serial::write_str(" cs=");
            serial::write_hex(f.cs);
            if f.cs & 3 == 3 {
                // A user-mode #GP must not take the kernel down: delegate/kill the
                // offending task exactly like a page fault, then return to `iretq`
                // (the task re-executes the faulting instruction if resumed).
                serial::write_str(" rsp="); serial::write_hex(f.rsp);
                serial::write_str(" ss="); serial::write_hex(f.ss);
                serial::write_str(" rflags="); serial::write_hex(f.rflags);
                serial::write_str(" (user) -> delegate/kill task\n");
                crate::vmm::dump_exit_log();
                if sched::is_delegated(crate::sched::cur_tid()) {
                    let w = trapwords(f);
                    sched::delegate_fault_park(&w, 0, f.rip, f.error);
                    if let Some(sw) = sched::delegated_frame(crate::sched::cur_tid()) {
                        words_apply(f, &sw);
                    }
                } else {
                    sched::fault_current(0, f.rip, f.error);
                }
                return;
            }
            crate::vmm::dump_exit_log();
            let cr3: u64;
            unsafe { core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack)); }
            serial::write_str(" cr3=");
            serial::write_hex(cr3);
            // Full frame dump so a kernel-mode #GP (rare/intermittent) can be
            // diagnosed: esp. rsp/ss catch a corrupt iret frame (SS must be 0x1b).
            serial::write_str(" rsp=");
            serial::write_hex(f.rsp);
            serial::write_str(" ss=");
            serial::write_hex(f.ss);
            serial::write_str(" rflags=");
            serial::write_hex(f.rflags);
            serial::write_str(" rax=");
            serial::write_hex(f.rax);
            unsafe {
                let idt_base = &raw const IDT as *const u8 as u64;
                let mut bad = 0u32;
                for vec in 0..256u64 {
                    let g = idt_base + vec * 16;
                    let lo = core::ptr::read_volatile(g as *const u64);
                    let sel = ((lo >> 16) & 0xffff) as u16;
                    let flags = ((lo >> 40) & 0xff) as u8;
                    if (flags & 0x80) != 0 && sel != crate::gdt::KCODE {
                        serial::write_str(" BADV="); serial::write_u32(vec as u32);
                        serial::write_str(" sel="); serial::write_hex(sel as u64);
                        bad += 1;
                        if bad >= 6 { break; }
                    }
                }
                serial::write_str(" badgates="); serial::write_u32(bad);
            }
            serial::write_str(" (kernel) -> halt\n");
            halt();
        }
        8 => {
            serial::write_str("[mk]   #DF double fault rip=");
            serial::write_hex(f.rip);
            serial::write_str(" cs=");
            serial::write_hex(f.cs);
            serial::write_str(" err=");
            serial::write_hex(f.error);
            serial::write_str(" -> halt\n");
            halt();
        }
        0xff => {
            // Spurious/unexpected hardware vector (catch-all gate): acknowledge any
            // in-service LAPIC interrupt and return. Must not halt the machine.
            if f.cs & 3 == 3 {
                unsafe { crate::smp::lapic_eoi() };
            } else {
                unsafe { crate::smp::lapic_eoi() };
            }
        }
        v => {
            serial::write_str("[mk]   unexpected vector ");
            serial::write_u32(v as u32);
            serial::write_str("\n");
            halt();
        }
    }
}

/// Parse a user grant descriptor array into a Plan. Returns None if malformed.

fn trapwords(f: &TrapFrame) -> [u64; crate::sched::TF_PAGE_WORDS] {
    // Copy the TrapFrame as raw u64 words. Field order matches the struct layout
    // (see TrapFrame); indices used by delegation live in crate::arch::LINUX_*.
    let p = f as *const TrapFrame as *const u64;
    let mut w = [0u64; crate::sched::TF_PAGE_WORDS];
    for i in 0..22 { w[i] = unsafe { core::ptr::read(p.add(i)) }; }
    w
}
fn words_apply(f: &mut TrapFrame, w: &[u64]) {
    let p = f as *mut TrapFrame as *mut u64;
    for i in 0..22 { if i < w.len() { unsafe { core::ptr::write(p.add(i), w[i]) }; } }
}

fn syscall(f: &mut TrapFrame) {
    // Syscall delegation: if this task has a shared trap-frame page bound, do NOT
    // run it as an easyos syscall. Write the trap frame + syscall event into the
    // shared page, park the task, and signal the handler notification. The handler
    // edits the shared frame and resumes the task (TCB.Resume); on return we reload
    // the (handler-edited) frame and iretq continues at the advanced RIP.
    let tid = crate::sched::cur_tid();
    if crate::sched::is_delegated(tid) {
        let w = trapwords(f);
        if crate::sched::delegate_syscall_park(&w) {
            crate::sched::schedule();
            if let Some(sw) = crate::sched::delegated_frame(tid) {
                words_apply(f, &sw);
            }
            return;
        }
    }
    // Arch-neutral dispatch lives in crate::syscall; this shim only
    // extracts the x86_64 ABI registers and writes the result back.
    let r = crate::syscall::dispatch(f.rax, f.rdi, f.rsi, f.rdx, f.r10, f.r8);
    f.rax = r;
}

/// CPU exceptions that carry no error code and can be raised by user code
/// (#DE 0, #UD 6, #NM 7, #MF 16, #XM 19). A user-mode exception is delegated to
/// the task's fault supervisor/handler (shared trap frame) exactly like #PF/#GP;
/// a kernel-mode one is a kernel bug -> diagnostic + halt.
fn user_exception(f: &mut TrapFrame) {
    let v = f.vector;
    serial::write_str("[mk]   user exception vector ");
    serial::write_u32(v as u32);
    serial::write_str(" rip=");
    serial::write_hex(f.rip);
    serial::write_str(" err=");
    serial::write_hex(f.error);
    serial::write_str("\n");
    if f.cs & 3 == 3 {
        if sched::is_delegated(crate::sched::cur_tid()) {
            let w = trapwords(f);
            sched::delegate_fault_park(&w, 0, f.rip, f.error);
            if let Some(sw) = sched::delegated_frame(crate::sched::cur_tid()) {
                words_apply(f, &sw);
            }
        } else {
            sched::fault_current(0, f.rip, f.error);
        }
    } else {
        serial::write_str("[mk]   (kernel) -> halt\n");
        halt();
    }
}

fn page_fault(f: &mut TrapFrame) {
    PAGE_FAULTS.fetch_add(1, Ordering::SeqCst);
    let cr2: u64;
    unsafe { asm!("mov {}, cr2", out(reg) cr2, options(nostack, preserves_flags)) };
    LAST_FAULT_ADDR.store(cr2, Ordering::SeqCst);
    let from_user = f.cs & 3 == 3;
    serial::write_str("[mk]   #PF addr=");
    serial::write_hex(cr2);
    if from_user {
        serial::write_str(" (user) -> delegate/kill task\n");
        // A user fault is not a kernel bug: delegate to the task's supervisor if
        // it has one (which may fix memory and resume), else kill only this task.
        // A delegated task's trap frame is first written into its shared page so
        // the handler sees the faulting context and can fix it (pager).
        if sched::is_delegated(crate::sched::cur_tid()) {
            let w = trapwords(f);
            sched::delegate_fault_park(&w, cr2, f.rip, f.error);
            if let Some(sw) = sched::delegated_frame(crate::sched::cur_tid()) {
                words_apply(f, &sw);
            }
        } else {
            sched::fault_current(cr2, f.rip, f.error);
        }
    } else {
        serial::write_str(" (kernel) -> halt\n");
        halt();
    }
}

fn halt() -> ! {
    loop {
        unsafe { asm!("hlt", options(nomem, nostack)) }
    }
}
