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
/// IDT: built once at boot, then read-only (APs load the same IDT base).
static IDT: crate::sync::SyncCell<Idt> = crate::sync::SyncCell::new(Idt([IdtEntry::zero(); 256]));

#[repr(C, packed)]
struct IdtPtr {
    limit: u16,
    base: u64,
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

// Syscall numbers.
#[repr(C, align(16))]
struct IstStack([u8; 16384]);
/// Dedicated IST stack for double-fault handling (only entered from #DF).
static IST1: crate::sync::SyncCell<IstStack> = crate::sync::SyncCell::new(IstStack([0; 16384]));

extern "C" {
    fn isr_page_fault();
    fn isr_gp();
    fn isr_df();
    fn isr_tlb();
    fn isr_resched();
    fn isr_de();
    fn isr_ud();
    fn isr_nm();
    fn isr_mf();
    fn isr_xm();
    fn isr_syscall();
    fn isr_timer();
    fn isr_spurious();
    fn isr_dev40();
    fn isr_iommu();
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
        // #PF uses a present interrupt gate on the per-CPU kernel stack (IST=0),
        // NOT the shared IST1 stack: seL4-style, trap entry saves the user frame
        // into the TCB and the kernel stack is per CPU (not per task), so a
        // faulting task never parks a kernel stack frame across a context switch.
        (*IDT.get()).0[14].set(isr_page_fault as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[13].set(isr_gp as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[8].set(isr_df as *const () as u64, crate::gdt::KCODE, 0x8E, 1);
        // User-fault delegation exceptions: #DE, #UD, #NM, #MF, #XM. Without
        // these, an unhandled vector falls into isr_spurious which iretq's back
        // to the same instruction (infinite spin, e.g. xgetbv #UD in glibc).
        (*IDT.get()).0[0].set(isr_de as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[6].set(isr_ud as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[7].set(isr_nm as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[16].set(isr_mf as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[19].set(isr_xm as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        // Interrupt gate (0x8E): IF is cleared on entry so no timer IRQ can
        // land between the ring-3 entry and the `swapgs` in isr_common (the
        // kernel GS base must be installed first). Preemption happens on the
        // return to ring 3, and idle enables IF explicitly. This matches seL4
        // running kernel code with interrupts disabled.
        (*IDT.get()).0[0x80].set(isr_syscall as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x20].set(isr_timer as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        // TLB shootdown IPI (vector 0x30): flush the current space's TLB.
        (*IDT.get()).0[0x30].set(isr_tlb as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        // Reschedule IPI (vector 0x31): cross-core wakeup.
        (*IDT.get()).0[0x31].set(isr_resched as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x40].set(isr_dev40 as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        // seL4 int_iommu = 156 (0x9c): VT-d fault event interrupt. The kernel
        // prints and clears fault records (vtd_handle_fault); not a user IRQ.
        (*IDT.get()).0[0x9c].set(isr_iommu as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x41].set(isr_dev41 as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x42].set(isr_dev42 as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x43].set(isr_dev43 as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x44].set(isr_dev44 as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x45].set(isr_dev45 as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x46].set(isr_dev46 as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x47].set(isr_dev47 as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x48].set(isr_dev48 as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x49].set(isr_dev49 as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x4a].set(isr_dev4a as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x4b].set(isr_dev4b as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x4c].set(isr_dev4c as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x4d].set(isr_dev4d as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x4e].set(isr_dev4e as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x4f].set(isr_dev4f as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x50].set(isr_dev50 as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x51].set(isr_dev51 as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x52].set(isr_dev52 as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x53].set(isr_dev53 as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x54].set(isr_dev54 as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x55].set(isr_dev55 as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x56].set(isr_dev56 as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x57].set(isr_dev57 as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x58].set(isr_dev58 as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x59].set(isr_dev59 as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x5a].set(isr_dev5a as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x5b].set(isr_dev5b as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x5c].set(isr_dev5c as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x5d].set(isr_dev5d as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x5e].set(isr_dev5e as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
        (*IDT.get()).0[0x5f].set(isr_dev5f as *const () as u64, crate::gdt::KCODE, 0x8E, 0);

        // Catch-all: any vector not explicitly populated above gets a present
        // interrupt gate to isr_spurious, so a stray hardware interrupt (e.g. an
        // APIC vector we did not expect) is delivered and safely discarded instead
        // of raising a kernel #GP (selector/IDT error) that halts the machine.
        for v in 0..256usize {
            if ((*IDT.get()).0[v].flags & 0x80) == 0 {
                (*IDT.get()).0[v].set(isr_spurious as *const () as u64, crate::gdt::KCODE, 0x8E, 0);
            }
        }

        let ist_top = (IST1.get() as u64) + 16384;
        core::ptr::write_unaligned((crate::gdt::tss_base() + 36) as *mut u64, ist_top);

        let ptr = IdtPtr {
            limit: (mem::size_of::<Idt>() - 1) as u16,
            base: IDT.get() as u64,
        };
        asm!("lidt [{}]", in(reg) &ptr, options(readonly, nostack, preserves_flags));
    }
}

/// Load the (already-initialised) IDT on the current CPU. Used by APs.
pub fn reload() {
    unsafe {
        let ptr = IdtPtr {
            limit: (mem::size_of::<Idt>() - 1) as u16,
            base: IDT.get() as u64,
        };
        asm!("lidt [{}]", in(reg) &ptr, options(readonly, nostack, preserves_flags));
    }
}

/// Rust dispatcher called from isr_common/syscall_entry with `frame` = current
/// RSP. Traps taken from ring 3 save the user register/FPU context into the
/// current TCB, run the handler, then reschedule and return to user mode via
/// `return_to_user` on this CPU's static kernel stack. Kernel-mode traps (e.g.
/// the idle loop's timer) return normally to the interrupted kernel frame.
#[no_mangle]
pub extern "C" fn isr_dispatch(frame: *mut TrapFrame) {
    // seL4 c_entry_hook (interrupt / exception entry).
    crate::benchmark::entry_hook();
    let f = unsafe { &mut *frame };
    let from_user = (f.cs & 3) == 3;
    if from_user && f.vector == 0x80 {
        // Capture FS/GS base right at entry (seL4 arch_c_entry_hook) before
        // dispatch or any context switch can run.
        let tid = crate::sched::cur_tid();
        crate::sched::save_current_user_gp_state(tid);
        syscall(f);
        crate::sched::finish_user_trap();
    }
    if from_user {
        // Exception vectors that go through deliver_user_fault copy the
        // register frame into the Task there; only the GP context (FS/GS base)
        // needs capturing here. Other user entries (interrupts) save the full
        // context now because they may reschedule without a fault path.
        let fault_vector = matches!(f.vector, 0 | 6 | 13 | 14 | 16 | 19);
        if fault_vector {
            let tid = crate::sched::cur_tid();
            crate::sched::save_current_user_gp_state(tid);
        } else {
            let w = trapwords(f);
            crate::sched::save_current_user_context(&w);
        }
    }
    isr_dispatch_inner(f);
    if from_user {
        crate::sched::finish_user_trap();
    }
}

fn isr_dispatch_inner(f: &mut TrapFrame) {
    match f.vector {
        0x80 => syscall(f),
        0x20 => {
            let me = crate::smp::this_cpu();
            crate::percpu::bump_tick(me);
            if me != 0 {
                // AP: acknowledge its own LAPIC and service its own scheduler
                // (preempt user code running on this core), then return. MCS
                // budget accounting/replenishment applies on APs too.
                //
                // The global wall clock is advanced ONLY by the BSP's PIT
                // (100 Hz). The AP's LAPIC timer is a much faster preemption
                // source; letting it call clock::tick() inflated guest time by
                // ~30x under -smp 2 (and raced the non-atomic tick counter),
                // breaking every guest sleep/timeout.
                 { crate::smp::lapic_eoi() };
                let _ = sched::sc_tick(crate::clock::now());
                // seL4 timerTick calls checkDomainTime on every core, so AP
                // domain accounting advances too (A64).
                let _ = sched::domain_tick();
                // easyos extension P1-2: the notification timer may be armed
                // on this (AP) core (arm()/set_next_interrupt() program the
                // local LAPIC of the arming core); fire due timers here too or
                // a sleeping task scheduled on an AP never wakes (issue #29
                // analysis: timerd sleep_ms hung when timerd ran on CPU 1).
                let _ = crate::extension::timer_notify::fire_due(crate::clock::now());
                sched::preempt(f.cs & 3 == 3);
                return;
            }
            crate::clock::tick();
            // The PIT timer line is kernel-owned (seL4 IRQTimer, irq 0 is
            // reserved and cannot be issued as a user IRQHandler).
            crate::timer::eoi();
            // seL4 apic EOI: the same vector is also the LAPIC TSC-deadline
            // one-shot timer (setNextInterrupt -> IA32_TSC_DEADLINE).
            if crate::arch::x86_64::smp::LAPIC_READY.load(core::sync::atomic::Ordering::Relaxed) {
                crate::smp::lapic_eoi();
            }
            // MCS: charge the running task's scheduling-context budget each tick.
            // The budget is enforced in the scheduler's pick step (an exhausted
            // task is skipped until replenished) rather than by forcing an unsafe
            // kernel-context preemption here.
            let _ = sched::sc_tick(crate::clock::now());
            let _ = sched::domain_tick();
            // easyos extension P1-2: fire armed notification timers whose
            // deadline passed (they request a reschedule via notify_signal).
            let _ = crate::extension::timer_notify::fire_due(crate::clock::now());
            sched::preempt(f.cs & 3 == 3);
        }
        0x31 => {
             { crate::smp::lapic_eoi() };
            sched::request_resched();
            sched::preempt(f.cs & 3 == 3);
        }
        0x30 => {
            // TLB shootdown IPI (seL4 ipi_remote_call / Mode_handleRemoteCall):
            // invalidate the target PCID carried in the per-CPU argument
            // (seL4 invalidateLocalPCID(type, vaddr, asid) -> INVPCID), or
            // this core's current address space when no argument was set
            // (FPU-release / stall IPIs share this vector).
            // Load the epoch BEFORE flushing so the page-table writes are
            // visible to this core, then ACK after the flush (synchronous
            // shootdown, seL4 ipi_remote_call semantics).
            let ep = crate::sched::tlb_shootdown_begin();
            let (typ, pcid, va) = crate::arch::x86_64::smp::take_shootdown_arg();
            if pcid != 0 && crate::cpu::INVPCID_ENABLED.load(core::sync::atomic::Ordering::Relaxed) {
                unsafe { crate::paging::invpcid_pcid(typ, pcid, va) };
            } else {
                crate::paging::flush_current_tlb();
            }
            crate::sched::service_fpu_release();
            crate::sched::tlb_shootdown_ack(ep);
            // A stall request may ride this IPI: if so, park the current user
            // task and reschedule away (we are in kernel context here).
            if crate::sched::service_stall_request(f.cs & 3 == 3) {
                 { crate::smp::lapic_eoi() };
                crate::sched::preempt(true);
                return;
            }
             { crate::smp::lapic_eoi() };
        }
        0x40..=0x5f => {
            // Device IRQ: GSI = vector - 0x40. Deliver to the Notification a
            // ring-3 driver bound to this GSI, then mask the source (seL4
            // handleInterrupt IRQSignal: sendSignal then maskInterrupt(true))
            // and EOI the LAPIC. AckIRQ unmasks again.
            let gsi = (f.vector - 0x40) as u8;
            if let Some(nid) = crate::object::notification_for_irq(gsi) {
                crate::object::notify(nid);
            }
            crate::arch::x86_64::ioapic::mask(gsi as u32, true);
            { crate::smp::lapic_eoi() };
        }
        0x9c => {
            // seL4 handleReservedIRQ(irq_iommu) -> vtd_handle_fault: print
            // each fault record and clear its F bit; no user notification.
            crate::arch::x86_64::iommu::handle_fault();
            { crate::smp::lapic_eoi() };
        }
        14 => page_fault(f),
        7 => {
            // #NM: lazy FPU restore (seL4 lazyFPURestore). If the current
            // thread has the FPU disabled, #NM is a genuine user exception
            // (seL4 delegates it); otherwise load its FPU state and retry.
            let tid = crate::sched::cur_tid();
            if tid != 0 && (f.cs & 3) == 3 && !crate::sched::task_ref(tid).fpu_disabled {
                crate::sched::lazy_fpu_restore(tid);
                return;
            }
            user_exception(f);
        }
        0 | 6 | 16 | 19 => user_exception(f),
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
                let w = trapwords(f);
                sched::deliver_user_fault(&w, f.vector, 0, f.rip, f.error);
                // seL4: fault delivery may switch away; the saved trap frame
                // stays authoritative for this thread (handler register
                // changes flow through the reply path, not trap entry).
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
                let idt_base = IDT.get() as *const u8 as u64;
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
                 { crate::smp::lapic_eoi() };
            } else {
                 { crate::smp::lapic_eoi() };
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

fn trapwords(f: &TrapFrame) -> [u64; crate::arch::TRAP_WORDS] {
    // Copy the TrapFrame as raw u64 words. Field order matches the struct layout
    // (see TrapFrame); indices used by delegation live in crate::arch::UNIX_*.
    let p = f as *const TrapFrame as *const u64;
    let mut w = [0u64; crate::arch::TRAP_WORDS];
    for i in 0..crate::arch::TRAP_WORDS { w[i] = unsafe { core::ptr::read(p.add(i)) }; }
    w
}
#[allow(dead_code)]
fn words_apply(f: &mut TrapFrame, w: &[u64]) {
    let p = f as *mut TrapFrame as *mut u64;
    for i in 0..crate::arch::TRAP_WORDS { if i < w.len() { unsafe { core::ptr::write(p.add(i), w[i]) }; } }
}

/// Entry from `syscall_entry` (x86 `syscall` fastpath): the asm stub already
/// stored the user registers directly into the current task's saved frame.
#[inline(always)]
fn fastpath_try_inline(tid: usize) -> bool {
    // easyos extension P0-1: delegated TCBs take the UnknownSyscall path.
    if crate::extension::syscall_delegate::delegated(tid) { return false; }
    let t = crate::sched::task_fast(tid);
    let scno = t.regs[crate::regs::SCNO_REG] as i64;
    let info = t.regs[crate::regs::MSGINFO_REG];
    let cptr = t.regs[crate::regs::CAP_REG];
    // seL4 c_traps.c: record the entry word BEFORE calling the fastpath
    // (a fastpath hit returns to user mode directly via fastpath_restore).
    if scno == crate::abi::SYS_CALL {
        crate::benchmark::set_kernel_entry(crate::benchmark::syscall_entry_word(
            (-scno) as u64, 0, true, crate::abi::mi_label(info)));
        crate::sched::fastpath_call(tid, cptr, info)
    } else if scno == crate::abi::SYS_REPLY_RECV {
        crate::benchmark::set_kernel_entry(crate::benchmark::syscall_entry_word(
            (-scno) as u64, 0, true, crate::abi::mi_label(info)));
        let reply_cptr = t.regs[crate::regs::REPLY_REG];
        crate::sched::fastpath_reply_recv(tid, cptr, info, reply_cptr)
    } else if scno == crate::abi::SYS_SEND {
        crate::benchmark::set_kernel_entry(crate::benchmark::syscall_entry_word(
            (-scno) as u64, 0, true, crate::abi::mi_label(info)));
        crate::sched::fastpath_signal(tid, cptr)
            || crate::sched::fastpath_send(tid, cptr, info)
    } else if scno == crate::abi::SYS_WAIT {
        crate::benchmark::set_kernel_entry(crate::benchmark::syscall_entry_word(
            (-scno) as u64, 0, true, crate::abi::mi_label(info)));
        crate::sched::fastpath_recv(tid, cptr, true, 0)
    } else if scno == crate::abi::SYS_YIELD {
        crate::benchmark::set_kernel_entry(crate::benchmark::syscall_entry_word(
            (-scno) as u64, 0, true, crate::abi::mi_label(info)));
        let core = crate::smp::this_cpu() & (crate::smp::MAX_CPUS - 1);
        crate::sched::fastpath_yield(tid, core)
    } else {
        false
    }
}

/// Entry from `syscall_entry` (x86 `syscall` fastpath): the asm stub already
/// stored the user registers directly into the current task's saved frame.
/// The fastpath dispatch and handlers are inlined here so a fastpath syscall
/// is one straight-line code path (seL4 c_handle_syscall -> fastpath_*).
#[no_mangle]
pub extern "C" fn syscall_dispatch_entry() -> ! {
    // seL4 c_entry_hook (CONFIG_BENCHMARK_TRACK_KERNEL_ENTRIES): entry timestamp.
    crate::benchmark::entry_hook();
    let tid = crate::sched::cur_tid();
    if tid != 0 && crate::sched::valid_tid(tid) {
        // seL4 arch_c_entry_hook: capture user FS/GS base before any fastpath
        // switch (FSGSBASE mode reads rdfsbase/rdgsbase on entry).
        crate::sched::save_current_user_gp_state_checked(tid);
        if fastpath_try_inline(tid) {
            crate::sched::finish_user_trap();
        }
        let scno = crate::regs::get(&crate::sched::task_ref(tid).regs, crate::regs::SCNO_REG);
        crate::syscall::dispatch(tid, scno);
    } else if tid != 0 {
        let scno = crate::regs::get(&crate::sched::task_ref(tid).regs, crate::regs::SCNO_REG);
        crate::syscall::dispatch(tid, scno);
    }
    crate::sched::finish_user_trap();
}

fn syscall(f: &mut TrapFrame) {
    crate::benchmark::entry_hook();
    // seL4 syscall entry: the caller's register context is kept in the TCB so
    // the arch-neutral dispatcher can read/write it, then copied back into the
    // trap frame before returning to user mode.
    let tid = crate::sched::cur_tid();
    if tid == 0 { return; }
    // Copy the TrapFrame straight into the task's saved register context (the
    // scheduler may switch away during dispatch). The TrapFrame layout is the
    // register context layout, so this is a single 22-word copy.
    let scno;
    {
        let t = crate::sched::task_mut(tid);
        let dst = t.regs.as_mut_ptr();
        let src = f as *const TrapFrame as *const u64;
        unsafe { core::ptr::copy_nonoverlapping(src, dst, crate::arch::TRAP_WORDS); }
        t.regs_valid = true;
        scno = crate::regs::get(&t.regs, crate::regs::SCNO_REG);
    }
    crate::syscall::dispatch(tid, scno);
    // dispatch may have switched away and back; always reload the context.
    {
        let t = crate::sched::task_ref(tid);
        let src = t.regs.as_ptr();
        let dst = f as *mut TrapFrame as *mut u64;
        unsafe { core::ptr::copy_nonoverlapping(src, dst, crate::arch::TRAP_WORDS); }
    }
}

/// CPU exceptions that carry no error code and can be raised by user code
/// (#DE 0, #UD 6, #NM 7, #MF 16, #XM 19). A user-mode exception is delegated to
/// the task's fault supervisor/handler (shared trap frame) exactly like #PF/#GP;
/// a kernel-mode one is a kernel bug -> diagnostic + halt.
fn user_exception(f: &mut TrapFrame) {
    let v = f.vector;
    if f.cs & 3 == 3 {
        // User-mode exception: deliver it to the task's fault endpoint
        // (kind 2 = user exception); the handler inspects the TCB registers.
        let w = trapwords(f);
        sched::deliver_user_fault(&w, v, 0, f.rip, f.error);
    } else {
        serial::write_str("[mk]   user exception vector ");
        serial::write_u32(v as u32);
        serial::write_str(" rip=");
        serial::write_hex(f.rip);
        serial::write_str(" err=");
        serial::write_hex(f.error);
        serial::write_str(" (kernel) -> halt\n");
        halt();
    }
}

fn page_fault(f: &mut TrapFrame) {
    PAGE_FAULTS.fetch_add(1, Ordering::SeqCst);
    let cr2: u64;
    unsafe { asm!("mov {}, cr2", out(reg) cr2, options(nostack, preserves_flags)) };
    let from_user = f.cs & 3 == 3;
    if from_user {
        // A user fault is not a kernel bug: delegate it to the task's fault
        // endpoint / supervisor (which may fix memory and resume), else kill
        // only this task. This is the normal demand-paging path for a Linux
        // server, so it must not log to the (slow) serial console.
        let w = trapwords(f);
        sched::deliver_user_fault(&w, 14, cr2, f.rip, f.error);
    } else {
        serial::write_str("[mk]   #PF addr=");
        serial::write_hex(cr2);
        serial::write_str(" (kernel) -> halt\n");
        halt();
    }
}

fn halt() -> ! {
    loop {
        unsafe { asm!("hlt", options(nomem, nostack)) }
    }
}
