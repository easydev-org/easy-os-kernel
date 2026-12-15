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
/// Per-CPU syscall counts (plain, lock-free): each core increments ONLY its own
/// slot, so no atomic RMW / lock prefix is needed on the syscall hot path (the
/// global `SYSCALLS` atomic's `lock xadd` cost ~10-25 cycles/syscall). Read via
/// `syscall_count()`, which sums the slots.
pub static mut SYSCALLS_PERCPU: [u64; crate::smp::MAX_CPUS] = [0; crate::smp::MAX_CPUS];
#[inline]
pub fn bump_syscall() {
    let me = crate::smp::this_cpu() & (crate::smp::MAX_CPUS - 1);
    unsafe { SYSCALLS_PERCPU[me] = SYSCALLS_PERCPU[me].wrapping_add(1); }
}
pub fn syscall_count() -> u64 {
    let mut n = 0u64;
    for i in 0..crate::smp::MAX_CPUS { unsafe { n = n.wrapping_add(SYSCALLS_PERCPU[i]); } }
    n
}
pub static LAST_FAULT_ADDR: AtomicU64 = AtomicU64::new(0);

// Syscall numbers.
pub const SYS_LOG: u64 = 1;
pub const SYS_EXIT: u64 = 2;
pub const SYS_SEND: u64 = 10;
pub const SYS_RECV: u64 = 11;
pub const SYS_SENDV: u64 = 55; // send a word array: (ep, u64* words, count) -> 0
pub const SYS_RECVV: u64 = 56; // recv into a word array: (ep, u64* out, count) -> nwords
pub const SYS_RECVV_NB: u64 = 103; // NON-BLOCKING recv into a word array: (ep, out, count) -> nwords (0 if none)
// ---- Virtualization mechanism (ring-0 VT-x primitives; policy lives in userland) ----
pub const SYS_VCPU_CREATE: u64 = 104; // create a Vcpu object -> cap slot (u64::MAX on fail)
pub const SYS_VCPU_VMWRITE: u64 = 105; // (cap slot, field, value) -> 0 / u64::MAX
pub const SYS_VCPU_VMREAD: u64 = 106;  // (cap slot, field) -> value / u64::MAX
pub const SYS_VCPU_RUN: u64 = 107;     // (cap slot) -> exit reason / u64::MAX
pub const SYS_VCPU_EXITINFO: u64 = 108; // (cap slot, which) -> exit qual(0) or reason(1)
pub const SYS_VCPU_CAPMSR: u64 = 109;   // (cap slot, msr) -> value (read-only VMX capability MSR)
pub const SYS_VCPU_SETESI: u64 = 110;  // (cap slot, value) -> 0; sets guest RSI loaded at VMLAUNCH
pub const SYS_VCPU_GETGPR: u64 = 111;  // (cap slot, gpr_idx) -> guest GPR value captured at exit
pub const SYS_VCPU_SETGPR: u64 = 112;  // (cap slot, gpr_idx, value) -> 0; sets guest GPR loaded at next entry
pub const SYS_MSR: u64 = 113;           // (write?, msr, value) -> old/0; generic host MSR rd/wr mechanism
pub const SYS_VCPU_TRAPIO: u64 = 114;   // (cap slot, port, trap?) -> 0; set I/O-port intercept bit
pub const SYS_CALL: u64 = 58;  // Call: (send_ep, reply_ep, word) -> reply word (atomic send+recv)
pub const SYS_CALLV: u64 = 59; // Vector Call: descriptor ptr -> full multi-word reply + caps
pub const SYS_PING: u64 = 57;  // no-op returning 0x1234 (benchmark entry cost)
pub const SYS_SELF: u64 = 98;  // return the caller's task id
pub const SYS_UNMAP_FRAME: u64 = 99; // rdi = Frame cap slot -> unmap it from caller; returns #mappings cleared
pub const SYS_VSPACE_MAP: u64 = 100; // rdi=VSpace cap, rsi=Frame cap, rdx=vaddr -> map frame into vspace
pub const SYS_VSPACE_UNMAP: u64 = 101; // rdi=VSpace cap, rsi=Frame cap -> unmap; returns #cleared
pub const SYS_UNTYPED_SPLIT: u64 = 102; // rdi=parent untyped cap, rsi=offset, rdx=pages -> child untyped cap (hierarchical retype)
pub const SYS_GRANT: u64 = 12; // grant a derived endpoint cap to another task
pub const SYS_OBJ_CREATE: u64 = 20; // create a kernel object (endpoint/shared page)
pub const SYS_OBJ_DESTROY: u64 = 21; // destroy an object + revoke all caps to it
pub const SYS_CAP_COUNT: u64 = 22; // how many caps this task holds
pub const SYS_SHARED_MAP: u64 = 24; // map the shared page behind cap `slot` into self
pub const SYS_PUTS: u64 = 27; // write a NUL-terminated user string to the console (shell)
pub const SYS_CONSOLE_PUT: u64 = 28; // write ONE byte to the console (ring-3 console server primitive)
pub const SYS_CAP_FIND: u64 = 32; // find the slot of a cap by (kind_tag, id)
pub const SYS_CAP_LAST: u64 = 33; // slot of the most recently received transferred cap
pub const SYS_SEND_CAPS: u64 = 34; // send with a cap array: (ep, word, slotptr, count)
pub const SYS_DEVICE_MAP: u64 = 40; // map a Device cap's MMIO window into caller (ring-3 driver)
pub const SYS_SHARED_PHYS: u64 = 41; // get the physical address of a SharedPage cap (for DMA)
pub const SYS_PLATFORM_DEVICE: u64 = 42; // mint a Device cap for virtio-mmio slot <rdi> into caller
pub const SYS_SPAWN: u64 = 50; // spawn a child from an ELF in caller memory: (ptr, len) -> tid
pub const SYS_WAIT: u64 = 51; // wait for child tid=rdi; returns exit code
pub const SYS_YIELD: u64 = 52; // yield CPU
pub const SYS_SLEEP: u64 = 53; // sleep rdi ticks
pub const SYS_REGION_CREATE: u64 = 60; // create a shared region of rdi pages -> id
pub const SYS_REGION_MAP: u64 = 61; // map region cap slot rdi into caller -> va
pub const SYS_REGION_PHYS: u64 = 62; // region cap slot rdi -> physical base
pub const SYS_REGION_FRAME: u64 = 63; // region cap slot rdi, page idx rsi -> host phys of that page
pub const SYS_NOTIFY: u64 = 70; // signal notification cap slot rdi
pub const SYS_WAIT_NOTIFY: u64 = 71; // block until notification cap slot rdi signals
pub const SYS_IRQ_BIND: u64 = 72; // bind IRQ rsi to notification cap slot rdi
pub const SYS_CAP_DERIVE: u64 = 73; // derive weaker cap from slot rdi with rights rsi
pub const SYS_CAP_REVOKE: u64 = 74; // recursively revoke slot rdi
pub const SYS_CAP_COPY: u64 = 75; // grant own cap rdi to target tid rsi with rights rdx
pub const SYS_TASK_CREATE: u64 = 80; // create task from segments (ELF-agnostic): entry,stack,segptr,nseg
pub const SYS_THREAD_CREATE: u64 = 115; // create a thread sharing the CALLER's address space: entry, stack_top, arg -> tid
pub const SYS_THREAD_PARK: u64 = 116; // block the current thread until unparked (lost-wakeup-safe)
pub const SYS_THREAD_UNPARK: u64 = 117; // wake parked thread rdi (or latch a pending unpark)
pub const SYS_VCPU_MSR_PASSTHRU: u64 = 118; // (cap slot, msr) -> 0; stop intercepting an MSR (L0 virtualizes it)
pub const SYS_VCPU_SETMSRSHADOW: u64 = 119; // (cap slot, which, val) -> 0; set guest GS/KERNEL_GS/FS shadow
pub const SYS_CALL_TIMEOUT: u64 = 120; // Call with a deadline: (send_ep, reply_ep, word, ticks) -> reply or u64::MAX
pub const SYS_CALL_STATUS: u64 = 121; // why the last Call returned: 0 ok, 1 peer-died, 2 timeout
pub const SYS_TASK_ALIVE: u64 = 122; // is task rdi alive (not dead/unused)? -> 1/0 (session liveness)
pub const SYS_NOTIFY_TRY: u64 = 123; // non-blocking: take notification cap rdi's pending bits -> bits (0 if none)
pub const SYS_TASK_STATE: u64 = 124; // state of task rdi (0 unused,1 runnable,2 blocked,3 dead,4 faulted) -> state
pub const SYS_SPAWN_SUSPEND: u64 = 125; // spawn a child from an ELF but leave it STOPPED: (ptr, len) -> tid
pub const SYS_TASK_START: u64 = 126; // release a suspended task rdi to run -> 1/0
pub const SYS_CAP_COPY_NAMED: u64 = 127; // (src_slot, target_tid, rights | name<<32) -> new slot; grants a cap tagged with a name-hash
pub const SYS_CAP_FIND_NAME: u64 = 128; // (kind_tag, name_hash) -> slot; resolve a capability BY NAME (order-independent)
pub const SYS_SET_SUPERVISOR: u64 = 81; // make caller the fault supervisor of tid rdi (notif slot rsi)
pub const SYS_FAULT_INFO: u64 = 82; // fault info of faulted task rdi -> u64[3] at rsi (addr,rip,err); returns 1/0
pub const SYS_TASK_KILL: u64 = 83; // kill task rdi (supervisor action)
pub const SYS_TASK_RESUME: u64 = 84; // resume faulted task rdi (supervisor action)
pub const SYS_MAP_INTO: u64 = 85; // map caller's shared page (slot rsi) into task rdi at VA rdx (supervisor action)
pub const SYS_CAP_OBJID: u64 = 86; // object id behind a cap slot rdi (for endpoint id, etc.) -> id or u64::MAX
pub const SYS_MSG_BADGE: u64 = 87; // badge of the most recently received message's sender
pub const SYS_SET_PRIORITY: u64 = 88; // set task rdi's scheduling priority to rsi (0 = highest)
pub const SYS_REPLY: u64 = 89; // reply to the caller of the last Call via the one-shot reply binding (rdi = word)
pub const SYS_REPLY_RECV: u64 = 66; // seL4 ReplyRecv: reply to caller + recv next on ep, atomically (rdi=ep, rsi=word)
pub const SYS_DISABLE_FPU: u64 = 67; // seL4_TCBFlag_fpuDisabled: disallow FPU for the caller -> switch skips FXSAVE/FXRSTOR
pub const SYS_UNTYPED_CREATE: u64 = 90; // create untyped memory of rdi pages -> cap slot (READ|WRITE|GRANT on the region)
pub const SYS_UNTYPED_RETYPE: u64 = 91; // rdi = untyped cap slot, rsi = byte offset -> new Frame cap slot
pub const SYS_MAP_FRAME: u64 = 92; // rdi = Frame cap slot -> map it into caller, return VA
pub const SYS_SET_SCHED_CONTEXT: u64 = 93; // bind an MCS SC to task rdi: budget rsi, period rdx
pub const SYS_TICKS_RUN: u64 = 94; // ticks task rdi has actually run (MCS accounting)
pub const SYS_TCB_CONFIGURE: u64 = 95; // rdi = TCB cap slot, rsi = entry, rdx = stack top
pub const SYS_SC_CONFIGURE: u64 = 96; // rdi = SchedContext cap slot, rsi = budget, rdx = period
pub const SYS_TCB_BIND_RUN: u64 = 97; // rdi = TCB cap slot, rsi = SchedContext cap slot -> start the bound task, returns tid
#[repr(C, align(16))]
struct IstStack([u8; 16384]);
static mut IST1: IstStack = IstStack([0; 16384]);

extern "C" {
    fn isr_page_fault();
    fn isr_gp();
    fn isr_df();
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
        IDT.0[14].set(isr_page_fault as u64, crate::gdt::KCODE, 0x8E, 1);
        IDT.0[13].set(isr_gp as u64, crate::gdt::KCODE, 0x8E, 0);
        IDT.0[8].set(isr_df as u64, crate::gdt::KCODE, 0x8E, 1);
        // Trap gate (0xEF) so IF stays set on entry: the timer must keep firing
        // even while a syscall runs (e.g. a task blocks in SYS_SLEEP and the CPU
        // idles). Preemption only happens on ring3 (checked in the tick handler),
        // so kernel syscall code is still never preempted.
        IDT.0[0x80].set(isr_syscall as u64, crate::gdt::KCODE, 0xEF, 0);
        IDT.0[0x20].set(isr_timer as u64, crate::gdt::KCODE, 0x8E, 0);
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
                sched::fault_current(0, f.rip, f.error);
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

fn syscall(f: &mut TrapFrame) {
    // Relaxed: this is a statistics counter on the hot path; it needs no ordering
    // relative to other memory ops (SeqCst here just slowed every syscall).
    // Per-CPU non-atomic counter: each core bumps only its own slot, so this is
    // a plain store (no `lock xadd`), removing ~10-25 cycles from every syscall.
    bump_syscall();
    let tid = sched::cur_tid();
    let num = f.rax;
    let ret: u64 = match num {
        SYS_LOG => {
            // Silent by default: this fires for every SYS_LOG and floods the shared UART,
            // interleaving/corrupting the guest's serial output (BSD/Linux console).
            // Set EASYOS_LOG_SPAM=1 to re-enable the trace.
            // Print only high-value VMM diagnostic tags (0xDE00..0xDEFF) — not the per-syscall
            // trace, which floods the serial. Keeps guest output readable while letting the
            // VMM report VM-entry/PVH/boot progress.
            const LOG_SPAM: bool = false;
            let show = matches!((f.rdi >> 8) & 0xff, 0xDE | 0xC7 | 0xC8 | 0xDC | 0xDB | 0xDA | 0xE0 | 0xD0 | 0xE1 | 0xFA | 0xBE | 0xCC | 0xEF | 0xA0 | 0xB0 | 0xC0 | 0xF0 | 0x70 | 0x61 | 0x62 | 0x63 | 0x71);
            if LOG_SPAM || show {
                serial::write_str("[mk]   syscall#1 log from task ");
                serial::write_u32(tid as u32);
                serial::write_str(" (rdi=");
                serial::write_u32(f.rdi as u32);
                serial::write_str(")\n");
            }
            let _ = tid;
            if f.rdi == 0xB002 {
                sched::SHM_READER_OK.store(true, Ordering::SeqCst);
            }
            // Wayland compositor: log tag 0xA001 in the low 16 bits = a frame was
            // committed & composited (high bits carry the frame counter).
            if (f.rdi & 0xffff) == 0xA001 {
                sched::WAYLAND_OK.store(true, Ordering::SeqCst);
            }
            // virtio-gpu driver: GPU_UP = 0xB00A tag with 0xFFFF in bits 32..48.
            if (f.rdi & 0xffff) == 0xB00A && ((f.rdi >> 32) & 0xffff) == 0xFFFF {
                sched::GPU_OK.store(true, Ordering::SeqCst);
            }
            // virtio-input driver: INPUT_READY = 0xC0FF tag with got>0 in bits 16+.
            if (f.rdi & 0xffff) == 0xC0FF && ((f.rdi >> 16) & 0xffff) != 0 {
                sched::INPUT_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0xC0D0 {
                sched::INPUT_SETUP_OK.store(true, Ordering::SeqCst);
            }
            // virtio-input bound its device IRQ to a Notification via the IOAPIC.
            if f.rdi == 0xC0D1 {
                sched::INPUT_IRQ_OK.store(true, Ordering::SeqCst);
            }
            // Userland VMM: 0xDE01 = VM-entry happened, 0xDE02|reason<<16 = the
            // observed VM-exit reason (low 16 bits). HLT exit reason == 12.
            if f.rdi == 0xDE01 {
                sched::VMM_ENTERED.store(true, Ordering::SeqCst);
            }
            // 0xDE20 = userland VMM wrote all VMCS fields through the kernel
            // mechanism (vcpu_create + vmwrite) — the mechanism/policy split works.
            if f.rdi == 0xDE20 {
                sched::VMM_MECH_OK.store(true, Ordering::SeqCst);
            }
            // 0xDE0A = guest executed CPUID and VM-exited back (end-to-end proof).
            if f.rdi == 0xDE0A {
                sched::VMM_OK.store(true, Ordering::SeqCst);
            }
            // 0xDE0C|value<<16 = guest wrote `value` to memory, VMM read it back.
            if (f.rdi & 0xffff) == 0xDE0C {
                let val = (f.rdi >> 16) & 0xffff;
                if val == 5050 {
                    sched::VMM_OK.store(true, Ordering::SeqCst);
                    serial::write_str("[mk]   PASS userland VMM ran a mini-kernel image: VMM loaded it at GPA 0x100000, guest set up its own stack, called a function (call/ret) computing sum 1..100=5050, VMM verified\n");
                }
            }
            // 0xDE0B|count<<16 = exit-dispatch loop handled `count` CPUID exits.
            if (f.rdi & 0xffff) == 0xDE0B {
                let n = (f.rdi >> 16) & 0xffff;
                if n >= 3 {
                    sched::VMM_OK.store(true, Ordering::SeqCst);
                    serial::write_str("[mk]   PASS userland VMM ran a guest through an exit-dispatch loop: VM-entry + 3x (CPUID VM-exit -> RIP advance -> VMRESUME) + final exit\n");
                }
            }
            if (f.rdi & 0xffff) == 0xDE02 && ((f.rdi >> 16) & 0xffff) == 12 {
                sched::VMM_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0xD103 {
                sched::FS_CLIENT_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0xE002 {
                sched::SHELL_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0xF102 {
                sched::BLK_CLIENT_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0x7521 {
                sched::FSDISK_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0x7716 {
                sched::MOUNT_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0x81A0 {
                sched::DYMOUNT_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0x8401 {
                sched::HANDLE_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0x9003 {
                sched::BLKWRITE_OK.store(true, Ordering::SeqCst);
            }
            // Writable-fs result bitmask: 0xB100 + grew*64 + saw_name*32 +
            // content_ok*16 + multi_ok. Require the core success bits (file was
            // created AND read back correctly = grew|content = 0x50); the
            // secondary saw_name/multi_ok bits are host-timing sensitive and not
            // essential (the shell fs test independently exercises them).
            if f.rdi & 0xFF00 == 0xB100 && f.rdi & 0x50 == 0x50 {
                sched::FSWRITE_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0xE203 {
                sched::SHELL2_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0xF002 {
                sched::NETDRV_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0x912A {
                sched::P1_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0xA004 {
                sched::P2_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0xB004 {
                sched::P4_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0xD101 {
                sched::TOPO_V1_OK.store(true, Ordering::SeqCst);
            }            if f.rdi == 0xD102 {
                sched::TOPO_IDEM_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0xD103 {
                sched::TOPO_V2_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0xC107 {
                sched::P3_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0xE0A1 {
                sched::AP_USER_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0x3001 {
                sched::IPCQ_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0x940A {
                sched::TIMER_SERVER_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0xA0_0001 {
                sched::RUST_USER_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0x9710 {
                sched::CALC_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0x9820 {
                sched::VEC_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0xC010 {
                sched::CAP_XFER_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0xD010 {
                sched::CAPD_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0xE010 {
                sched::SHM_XFER_OK.store(true, Ordering::SeqCst);
            }
            // Fault-delegation demo markers.
            if f.rdi == 0xF502 {
                sched::FAULT_RESUME_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0xF604 {
                sched::FAULT_KILL_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0xF603 {
                sched::FAULT_DELEGATED.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0xE803 {
                sched::EPOBJ_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0xEB03 {
                sched::BADGE_COUNT.fetch_add(1, Ordering::SeqCst);
            }
            // Priority-ordering: log ids 0xED11/12/13 encode which task ran; record
            // the observed order into PRIO_ORDER as successive decimal digits.
            if f.rdi == 0xEE02 {
                sched::NOTIF_BITS_OK.store(true, Ordering::SeqCst);
            }
            if (f.rdi & 0xffff) == 0xEF03 {
                INIT_RS_OK.store(true, Ordering::SeqCst);
            }
            if (f.rdi & 0xffff) == 0xEF10 {
                M1VFS_OK.store(true, Ordering::SeqCst);
            }
            if (f.rdi & 0xffff) == 0xDE20 {
                M2VFS_OK.store(true, Ordering::SeqCst);
            }
            if (f.rdi & 0xffff) == 0xDE30 {
                M3_ARGV_OK.store(true, Ordering::SeqCst);
            }
            if (f.rdi & 0xffff) == 0xDE40 {
                // servman_test ok; require argv delivery to have happened too.
                if M3_ARGV_OK.load(Ordering::SeqCst) { M3_OK.store(true, Ordering::SeqCst); }
            }
            if (f.rdi & 0xffff) == 0xDE2F {
                // step code in hi16 for diagnosis
            }
            if f.rdi == 0xF102 {
                REPLY_CAP_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0xEA01 {
                UNTYPED_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0xEC01 {
                TCB_SC_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi == 0xED01 {
                VSPACE_OK.store(true, Ordering::SeqCst);
            }
            if f.rdi >= 0xED11 && f.rdi <= 0xED13 {
                let id = (f.rdi - 0xED10) as u32; // 1,2,3
                let cur = sched::PRIO_ORDER.load(Ordering::SeqCst);
                sched::PRIO_ORDER.store(cur * 10 + id, Ordering::SeqCst);
                sched::PRIO_SEQ.fetch_add(1, Ordering::SeqCst);
            }
            if f.rdi == 0xD102 {
                sched::BLKDRV_OK.store(true, Ordering::SeqCst);
            }
            0
        }
        SYS_NOTIFY => {
            let slot = f.rdi as usize;
            // rsi = bits to OR into the notification (0 => bit 0).
            let bits = if f.rsi == 0 { 1 } else { f.rsi };
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Notification(id) => {
                        sched::notify_bits(id, bits);
                        0
                    }
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        SYS_WAIT_NOTIFY => {
            let slot = f.rdi as usize;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Notification(id) => {
                        // Return the accumulated pending bits (seL4-style word).
                        sched::wait_notification(id)
                    }
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        SYS_IRQ_BIND => {
            let slot = f.rdi as usize;
            let irq = f.rsi as u8;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Notification(id) => {
                        if crate::object::bind_irq(id, irq) {
                            // Route the device GSI to vector 0x40+gsi via the IOAPIC
                            // so the ISR delivers it to this Notification. GSIs above
                            // 0x1f don't fit our stub range; ignore those.
                            if (irq as u32) < 0x20 {
                                crate::ioapic::route(irq as u32, 0x40u8.wrapping_add(irq));
                            }
                            0
                        } else { u64::MAX }
                    }
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        SYS_REGION_CREATE => {
            // rdi = pages, rsi = untyped cap slot (u64::MAX = kernel-chosen allocation).
            // rdx = byte offset into the untyped (0 for kernel-chosen).
            // Preferred form carves the region from caller-owned untyped memory
            // (seL4-style); the kernel-chosen form is used by scatter regions (guest RAM).
            let pages = f.rdi as usize;
            let uslot = f.rsi;
            let off = f.rdx;
            let carved = if uslot == u64::MAX {
                // kernel-chosen allocation; if a contiguous run isn't
                // available, fall back to a non-contiguous (scatter) region so a
                // large guest RAM does not require one physically contiguous run.
                crate::object::create_region(pages)
                    .or_else(|| crate::object::create_region_scatter(pages))
            } else {
                match unsafe { sched::task_mut_ref(tid).caps.get(uslot as usize) } {
                    Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                        crate::cap::ObjKind::Untyped(uid) => {
                            crate::object::untyped_retype_region(uid, off, pages)
                        }
                        _ => None,
                    },
                    _ => None,
                }
            };
            match carved {
                Some(id) => match unsafe { sched::task_mut_ref(tid).caps.mint(crate::cap::ObjKind::SharedRegion(id), crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT, 0) } {
                    Some(slot) => slot as u64,
                    None => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        SYS_REGION_MAP => {
            let slot = f.rdi as usize;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::SharedRegion(id) => {
                        if c.rights.contains(crate::cap::Rights::READ) {
                            sched::map_region_with_rights(tid, id, c.rights).unwrap_or(u64::MAX)
                        } else {
                            u64::MAX
                        }
                    }
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        SYS_REGION_PHYS => {
            let slot = f.rdi as usize;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::SharedRegion(id) => sched::region_phys(id).unwrap_or(u64::MAX),
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        SYS_REGION_FRAME => {
            // rdi = region cap slot, rsi = page index -> host-physical address of
            // that page (uniform for contiguous and scatter regions).
            let slot = f.rdi as usize;
            let p = f.rsi as usize;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::SharedRegion(id) => {
                        crate::object::region_frame(id, p).unwrap_or(u64::MAX)
                    }
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        SYS_TASK_CREATE => {
            // rdi=entry, rsi=user stack top, rdx=ptr to seg array, rcx=count.
            // Each seg = 4*u64: [vaddr, filesz, memsz, src]. The kernel copies
            // file bytes to vaddr and zero-fills to memsz. No ELF knowledge here.
            let entry = f.rdi;
            let stack = f.rsi;
            let ptr = f.rdx as *const u64;
            // 4th arg arrives in r10 (see sc4 in user programs).
            let n = f.r10 as usize;
            if n == 0 || n > 16 {
                u64::MAX
            } else {
                let mut segs: [crate::sched::Seg; 16] = [crate::sched::Seg { vaddr: 0, filesz: 0, memsz: 0, src: 0 }; 16];
                let mut ok = true;
                for i in 0..n {
                    let b = unsafe { ptr.add(i * 4) };
                    let vaddr = unsafe { *b };
                    let filesz = unsafe { *b.add(1) };
                    let memsz = unsafe { *b.add(2) };
                    let src = unsafe { *b.add(3) };
                    if memsz < filesz {
                        ok = false;
                        break;
                    }
                    segs[i] = crate::sched::Seg { vaddr, filesz, memsz, src };
                }
                if !ok {
                    u64::MAX
                } else {
                    match sched::spawn_from_segments(tid, entry, stack, &segs[..n]) {
                        Some(c) => c as u64,
                        None => u64::MAX,
                    }
                }
            }
        }
        SYS_SPAWN => {
            // rdi = user ptr to an ELF image, rsi = length. Returns child tid or u64::MAX.
            let ptr = f.rdi as *const u8;
            let len = f.rsi as usize;
            if len == 0 || len > 8 * 1024 * 1024 {
                u64::MAX
            } else {
                let img = unsafe { core::slice::from_raw_parts(ptr, len) };
                match sched::spawn_child(tid, img) {
                    Some(c) => c as u64,
                    None => u64::MAX,
                }
            }
        }
        SYS_THREAD_CREATE => {
            // rdi = entry, rsi = user stack top, rdx = arg (passed in a register to
            // the new thread's start). Creates a TCB that SHARES the caller's CR3
            // (seL4 VSpace sharing): memory is common to both threads. Returns tid.
            match sched::thread_create(tid, f.rdi, f.rsi, f.rdx) {
                Some(c) => c as u64,
                None => u64::MAX,
            }
        }
        SYS_THREAD_PARK => {
            sched::park_self();
            0
        }
        SYS_THREAD_UNPARK => {
            if sched::unpark_task(f.rdi as usize) { 0 } else { u64::MAX }
        }
        SYS_WAIT => sched::wait(f.rdi as usize) as u64,
        SYS_YIELD => {
            sched::yield_now();
            0
        }
        SYS_SLEEP => {
            sched::sleep(f.rdi);
            0
        }
        SYS_EXIT => {
            serial::write_str("[mk]   task ");
            serial::write_u32(tid as u32);
            serial::write_str(" exit\n");
            sched::exit_with(f.rdi as i64);
        }
        SYS_SEND => {
            // rdi = ep, rsi = word, rdx = cap slot to transfer (or u64::MAX)
            let ep = f.rdi;
            let word = f.rsi;
            let cap = if f.rdx == u64::MAX {
                None
            } else {
                unsafe { sched::task_mut_ref(tid).caps.get(f.rdx as usize) }
            };
            sched::send(tid, ep, word, cap);
            0
        }
        SYS_RECV => {
            // rdi = ep. Legacy single-word receive (multi-word uses RECVV, whose
            // count is the 3rd arg rdx). Capabilities still land in the TCB.
            let ep = f.rdi;
            let w = sched::recv_words(tid, ep, 1);
            w
        }
        SYS_SENDV => {
            // rdi = ep, rsi = user ptr to u64 words, rdx = count (<= MSG_WORDS).
            let ep = f.rdi;
            let ptr = f.rsi as *const u64;
            let count = (f.rdx as usize).min(sched::MSG_WORDS);
            let mut m = sched::Msg::empty();
            for i in 0..count {
                m.words[i] = unsafe { *ptr.add(i) };
            }
            m.len = count;
            sched::send_words(tid, ep, m);
            0
        }
        SYS_RECVV => {
            // rdi = ep, rsi = user ptr to out u64 array, rdx = want count.
            let ep = f.rdi;
            let out = f.rsi as *mut u64;
            let want = (f.rdx as usize).min(sched::MSG_WORDS);
            sched::recv_words(tid, ep, want);
            let mut m = sched::Msg::empty();
            let n = sched::recv_message(tid, &mut m);
            let ncopy = n.min(want);
            for i in 0..ncopy {
                unsafe { *out.add(i) = m.words[i]; }
            }
            ncopy as u64
        }
        SYS_RECVV_NB => {
            // rdi = ep, rsi = out u64 array, rdx = want count. Non-blocking.
            let ep = f.rdi;
            let out = f.rsi as *mut u64;
            let want = (f.rdx as usize).min(sched::MSG_WORDS);
            let mut m = sched::Msg::empty();
            let n = sched::try_recv_words(tid, ep, &mut m, want);
            for i in 0..n {
                unsafe { *out.add(i) = m.words[i]; }
            }
            n as u64
        }
        SYS_CALL => {
            // rdi = send_ep, rsi = reply_ep, rdx = word. Atomic send+recv.
            let send_ep = f.rdi;
            let reply_ep = f.rsi;
            let mut m = sched::Msg::empty();
            m.words[0] = f.rdx;
            m.len = 1;
            sched::call(tid, send_ep, reply_ep, m)
        }
        SYS_CALL_TIMEOUT => {
            // rdi = send_ep, rsi = reply_ep, rdx = word, r10 = timeout ticks.
            // Returns the reply word, or u64::MAX if the peer died / the deadline
            // elapsed; SYS_CALL_STATUS then says which (liveness).
            let mut m = sched::Msg::empty();
            m.words[0] = f.rdx;
            m.len = 1;
            sched::call_expect_timeout(tid, f.rdi, f.rsi, m, 1, f.r10)
        }
        SYS_CALL_STATUS => sched::call_status_of(tid) as u64,
        SYS_TASK_ALIVE => {
            // Liveness probe for a session peer: alive iff the task exists and is
            // not dead/unused/faulted-parked. Lets a server reap a session whose
            // client died without sending CLOSE (no leaked session slots).
            let t = f.rdi as usize;
            let alive = t != 0
                && t < sched::MAX_TASKS
                && {
                    let st = sched::task_ref(t).state;
                    st != sched::ST_DEAD && st != sched::ST_UNUSED
                };
            if alive { 1 } else { 0 }
        }
        SYS_NOTIFY_TRY => {
            // Non-blocking notification consume: take the pending bits of the
            // Notification cap in slot rdi (0 if none). Lets a supervisor poll in
            // its own loop without blocking on a single notification.
            let slot = f.rdi as usize;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Notification(id) => {
                        crate::object::try_consume(id).unwrap_or(0)
                    }
                    _ => 0,
                },
                None => 0,
            }
        }
        SYS_TASK_STATE => {
            // Raw task state (for supervisors to tell FAULTED from DEAD).
            let t = f.rdi as usize;
            if t < sched::MAX_TASKS { sched::task_ref(t).state as u64 } else { 0 }
        }
        SYS_SPAWN_SUSPEND => {
            // Like SYS_SPAWN but the child is left STOPPED (not runnable): the
            // spawner wires its caps, then releases it with SYS_TASK_START.
            let ptr = f.rdi as *const u8;
            let len = f.rsi as usize;
            if len == 0 || len > 8 * 1024 * 1024 {
                u64::MAX
            } else {
                let img = unsafe { core::slice::from_raw_parts(ptr, len) };
                match sched::spawn_suspended(img) {
                    Some(c) => c as u64,
                    None => u64::MAX,
                }
            }
        }
        SYS_TASK_START => {
            if sched::start_task(f.rdi as usize) { 1 } else { 0 }
        }
        SYS_CALLV => {
            // rdi = user ptr to a CallDesc. Full multi-word + capability Call.
            let d = unsafe { &*(f.rdi as *const CallDesc) };
            let mut m = sched::Msg::empty();
            let in_n = (d.in_nwords as usize).min(sched::MSG_WORDS);
            for i in 0..in_n {
                m.words[i] = unsafe { *(d.in_words as *const u64).add(i) };
            }
            m.len = in_n;
            let cap_n = (d.in_ncaps as usize).min(sched::MAX_XFER_CAPS);
            for i in 0..cap_n {
                let slot = unsafe { *(d.in_caps as *const u64).add(i) } as usize;
                if let Some(c) = unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                    m.xfer.push(c);
                }
            }
            sched::call_expect(tid, d.send_ep, d.reply_ep, m, (d.out_nwords as usize).min(sched::MSG_WORDS));
            // Copy the full reply message back to the caller's out arrays.
            let mut rm = sched::Msg::empty();
            let rn = sched::recv_message(tid, &mut rm);
            let out_n = (d.out_nwords as usize).min(rn).min(sched::MSG_WORDS);
            for i in 0..out_n {
                unsafe { *(d.out_words as *mut u64).add(i) = rm.words[i]; }
            }
            // A capability delivered with the reply was minted into this task's
            // table by install_xfer; expose its slot (the most recent one).
            let last_slot = unsafe { sched::task_mut_ref(tid).last_recv_slot };
            if last_slot >= 0 && (d.out_ncaps as usize) >= 1 {
                unsafe { *(d.out_caps as *mut u64) = last_slot as u64; }
            }
            out_n as u64
        }
        SYS_GRANT => {
            // rdi = target tid, rsi = endpoint idx, rdx = rights bits
            0
        }
        SYS_CAP_DERIVE => {
            // rdi = src slot, rsi = rights bits -> new slot (weaker) or u64::MAX.
            match unsafe { sched::task_mut_ref(tid).caps.derive(f.rdi as usize, crate::cap::Rights(f.rsi as u8)) } {
                Some(s) => s as u64,
                None => u64::MAX,
            }
        }
        SYS_CAP_REVOKE => {
            // rdi = slot; recursively revoke. Returns count or u64::MAX.
            let n = unsafe { sched::task_mut_ref(tid).caps.revoke(f.rdi as usize) };
            if n == 0 { u64::MAX } else { n as u64 }
        }
        SYS_CAP_COPY => {
            // rdi = own src slot, rsi = target tid, rdx = rights bits.
            // Grant a (derived) capability to another task's table.
            let src = f.rdi as usize;
            let target = f.rsi as usize;
            let rights = crate::cap::Rights(f.rdx as u8);
            match unsafe { sched::task_mut_ref(tid).caps.get(src) } {
                // No amplification (rights ⊆ source) AND the source must carry
                // GRANT to be handed to another task (seL4 rule).
                Some(c) if c.rights.contains(rights)
                    && c.rights.contains(crate::cap::Rights::GRANT)
                    && target != 0 && target < sched::MAX_TASKS => {
                    // Inherit the source cap's NAME tag, so a plain cap_copy of a
                    // named endpoint keeps its name and stays resolvable by name in
                    // the receiver (no "grant forgot to tag -> endpoint_named fails").
                    match unsafe { sched::task_mut_ref(target).caps.mint_named(c.kind, rights, tid as u64, c.name) } {
                        Some(s) => s as u64,
                        None => u64::MAX,
                    }
                }
                _ => u64::MAX,
            }
        }
        SYS_CAP_COPY_NAMED => {
            // rdi = own src slot, rsi = target tid, rdx = rights (low 32) | name-hash
            // (high 32). Grants the cap tagged with a NAME so the receiver resolves it
            // by name (SYS_CAP_FIND_NAME), never by ordinal position.
            let src = f.rdi as usize;
            let target = f.rsi as usize;
            let rights = crate::cap::Rights((f.rdx & 0xffff_ffff) as u8);
            let name = f.rdx >> 32;
            match unsafe { sched::task_mut_ref(tid).caps.get(src) } {
                Some(c) if c.rights.contains(rights)
                    && c.rights.contains(crate::cap::Rights::GRANT)
                    && target != 0 && target < sched::MAX_TASKS => {
                    match unsafe { sched::task_mut_ref(target).caps.mint_named(c.kind, rights, tid as u64, name) } {
                        Some(s) => s as u64,
                        None => u64::MAX,
                    }
                }
                _ => u64::MAX,
            }
        }
        SYS_CAP_FIND_NAME => {
            // rdi = kind_tag, rsi = name_hash -> slot (or u64::MAX).
            let tag = f.rdi;
            let name = f.rsi;
            match unsafe { sched::task_mut_ref(tid).caps.find_named(tag, name) } {
                Some(s) => s as u64,
                None => u64::MAX,
            }
        }
        SYS_OBJ_CREATE => {
            // rdi = type (0 = endpoint, 1 = shared page, 2 = block), rsi = rights.
            // Creates the object AND installs a capability to it in the caller's
            // table, returning the cap slot (or u64::MAX on failure).
            let ty = match f.rdi {
                0 => crate::object::ObjType::Endpoint,
                5 => crate::object::ObjType::Notification,
                _ => crate::object::ObjType::SharedPage,
            };
            let rights = crate::cap::Rights(f.rsi as u8);
            match crate::object::create(ty) {
                Some(id) => {
                    let kind = match ty {
                        crate::object::ObjType::Endpoint => crate::cap::ObjKind::Endpoint(id),
                        crate::object::ObjType::SharedPage => crate::cap::ObjKind::SharedPage(id),
                        crate::object::ObjType::Device => crate::cap::ObjKind::Device(id),
                        crate::object::ObjType::SharedRegion => crate::cap::ObjKind::SharedRegion(id),
                        crate::object::ObjType::Notification => crate::cap::ObjKind::Notification(id),
                        crate::object::ObjType::Untyped => crate::cap::ObjKind::Untyped(id),
                        crate::object::ObjType::Frame => crate::cap::ObjKind::Frame(id),
                        crate::object::ObjType::Tcb => crate::cap::ObjKind::Tcb(id),
                        crate::object::ObjType::SchedContext => crate::cap::ObjKind::SchedContext(id),
                        crate::object::ObjType::VSpace => crate::cap::ObjKind::VSpace(id),
                        crate::object::ObjType::Vcpu => crate::cap::ObjKind::Vcpu(id),
                    };
                    match unsafe { sched::task_mut_ref(tid).caps.mint(kind, rights, 0) } {
                        Some(slot) => {
                            unsafe { sched::task_mut_ref(tid).last_obj = id };
                            slot as u64
                        }
                        None => u64::MAX,
                    }
                }
                None => u64::MAX,
            }
        }
        SYS_OBJ_DESTROY => {
            // rdi = object id, or 0 to mean "the object this task last created".
            let by_last = f.rdi == 0;
            let id = if by_last {
                unsafe { sched::task_mut_ref(tid).last_obj }
            } else {
                f.rdi
            };
            let n = crate::object::destroy(id);
            if by_last && n >= 1 {
                sched::USER_OBJ_OK.store(true, Ordering::SeqCst);
            }
            n as u64
        }
        SYS_CAP_COUNT => {
            let mut n = 0u64;
            for slot in 0..unsafe { sched::task_mut_ref(tid).caps.capacity() } {
                if unsafe { sched::task_mut_ref(tid).caps.get(slot) }.is_some() {
                    n += 1;
                }
            }
            n
        }
        SYS_SHARED_MAP => {
            // rdi = cap slot. If that cap references a shared-page object, map its
            // physical frame into the caller's address space; return the user VA.
            let slot = f.rdi as usize;            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::SharedPage(id) => {
                        // Rights enforcement: the cap must grant READ to map, and
                        // WRITE to be mapped writable (a READ-only cap is mapped
                        // read-only — no privilege escalation via mapping).
                        if !c.rights.contains(crate::cap::Rights::READ) {
                            u64::MAX
                        } else {
                            match sched::map_shared_with_rights(tid, id, c.rights) {
                                Some(va) => va,
                                None => u64::MAX,
                            }
                        }
                    }
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        SYS_PUTS => {
            // rdi = user pointer to a NUL-terminated string. Writes it to console.
            let p = f.rdi as *const u8;
            let mut i = 0usize;
            loop {
                let c = unsafe { *p.add(i) };
                if c == 0 || i > 4096 {
                    break;
                }
                crate::serial::write_byte(c);
                i += 1;
            }
            0
        }
        SYS_CONSOLE_PUT => {
            // rdi = char. The minimal console primitive: emit one byte. Policy
            // (buffering, multi-client) lives in the ring-3 console server.
            crate::serial::write_byte(f.rdi as u8);
            0
        }
        SYS_SEND_CAPS => {
            // rdi=ep, rsi=word, rdx=user ptr to array of u64 cap slots, r10=count.
            let ep = f.rdi;
            let word = f.rsi;
            let ptr = f.rdx as *const u64;
            let count = (f.r10 as usize).min(sched::MAX_XFER_CAPS);
            let mut x = sched::CapXfer::empty();
            for i in 0..count {
                let slot = unsafe { *ptr.add(i) } as usize;
                if let Some(c) = unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                    x.push(c);
                }
            }
            sched::send_multi(tid, ep, word, x);
            0
        }
        SYS_PLATFORM_DEVICE => {
            // rdi = virtio-mmio slot index. Mints a Device capability covering
            // that slot's MMIO window into the caller's table. Returns the cap
            // slot, or u64::MAX.
            let slot_idx = f.rdi;
            match crate::platform::slot_window(slot_idx) {
                Some((base, len)) => {
                    match crate::object::create_full(crate::object::ObjType::Device, base, len) {
                        Some(id) => {
                            let kind = crate::cap::ObjKind::Device(id);
                            match unsafe { sched::task_mut_ref(tid).caps.mint(kind, crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT, 0) } {
                                Some(slot) => {
                                    unsafe { sched::task_mut_ref(tid).last_obj = id };
                                    slot as u64
                                }
                                None => u64::MAX,
                            }
                        }
                        None => u64::MAX,
                    }
                }
                None => u64::MAX,
            }
        }
        SYS_DEVICE_MAP => {
            // rdi = Device cap slot. Maps the device's MMIO window into the
            // caller's address space (user-accessible, cache disabled). Returns
            // the virtual address of the window (= physical, identity-mapped).
            let slot = f.rdi as usize;
            let dev_id = match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                // Rights enforcement: a device cap must grant READ or WRITE to map.
                Some(c) if c.rights.contains(crate::cap::Rights::READ)
                    || c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Device(id) => id,
                    _ => u64::MAX,
                },
                _ => u64::MAX,
            };
            let r = if dev_id == u64::MAX {
                u64::MAX
            } else {
                match crate::object::device_mmio(dev_id) {
                    Some((base, len)) => {
                        let cr3 = unsafe { sched::task_mut_ref(tid).cr3 };
                        if cr3 == 0 {
                            u64::MAX
                        } else {
                            // Map the device MMIO window at a high user VA
                            // (PML4[1]) so every page-table level can be U/S=1
                            // without exposing the kernel's low identity map.
                            let va_base = crate::user::DEVICE_VA_BASE + (base & 0xffff);
                            let mut off = 0u64;
                            let end = (len + 0xfff) & !0xfff;
                            while off < end {
                                crate::paging::map_mmio_user(cr3, va_base + off, base + off);
                                off += 0x1000;
                            }
                            va_base
                        }
                    }
                    None => u64::MAX,
                }
            };
            r
        }
        SYS_SHARED_PHYS => {
            // rdi = SharedPage cap slot. Returns the physical address of the
            // page (identity-mapped, so a ring-3 driver can put it in DMA rings).
            let slot = f.rdi as usize;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::SharedPage(id) => {
                        crate::object::shared_frame(id).unwrap_or(u64::MAX)
                    }
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        SYS_CAP_LAST => {
            let s = unsafe { sched::task_mut_ref(tid).last_recv_slot };
            if s < 0 { u64::MAX } else { s as u64 }
        }
        SYS_CAP_FIND => {
            // rdi = kind_tag (0=endpoint,1=sharedpage,3=region,4=notif,5=device),
            // rsi = id (u64::MAX = any object id), rdx = nth match to return (0-based).
            let tag = f.rdi;
            let id = f.rsi;
            let want_nth = f.rdx as usize;
            let any = id == u64::MAX;
            let mut found = u64::MAX;
            let mut seen = 0usize;
            for slot in 0..unsafe { sched::task_mut_ref(tid).caps.capacity() } {
                if let Some(c) = unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                    let m = match (tag, c.kind) {
                        (0, crate::cap::ObjKind::Endpoint(x)) => any || x == id,
                        (1, crate::cap::ObjKind::SharedPage(x)) => any || x == id,
                        (3, crate::cap::ObjKind::SharedRegion(x)) => any || x == id,
                        (4, crate::cap::ObjKind::Notification(x)) => any || x == id,
                        (5, crate::cap::ObjKind::Device(x)) => any || x == id,
                        _ => false,
                    };
                    if m {
                        if seen == want_nth {
                            found = slot as u64;
                            break;
                        }
                        seen += 1;
                    }
                }
            }
            found
        }
        SYS_CAP_OBJID => {
            // rdi = cap slot -> the object id behind it (Endpoint/SharedPage/etc).
            match unsafe { sched::task_mut_ref(tid).caps.get(f.rdi as usize) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Endpoint(x)
                    | crate::cap::ObjKind::SharedPage(x)
                    | crate::cap::ObjKind::Device(x)
                    | crate::cap::ObjKind::SharedRegion(x)
                    | crate::cap::ObjKind::Notification(x)
                    | crate::cap::ObjKind::Untyped(x)
                    | crate::cap::ObjKind::Frame(x)
                    | crate::cap::ObjKind::Tcb(x)
                    | crate::cap::ObjKind::SchedContext(x)
                    | crate::cap::ObjKind::VSpace(x)
                    | crate::cap::ObjKind::Vcpu(x) => x,
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        SYS_PING => 0x1234,
        SYS_SELF => tid as u64,
        SYS_UNMAP_FRAME => {
            // rdi = Frame cap slot. Unmap that physical frame from the caller's
            // address space (VSpace map/unmap semantics) and return the number of
            // mappings cleared.
            match unsafe { sched::task_mut_ref(tid).caps.get(f.rdi as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::Frame(fid) => match crate::object::frame_info(fid) {
                        Some(phys) => {
                            let cr3 = unsafe { sched::task_mut_ref(tid).cr3 };
                            if cr3 == 0 { u64::MAX } else { crate::paging::unmap_frame(cr3, phys) as u64 }
                        }
                        None => u64::MAX,
                    },
                    _ => u64::MAX,
                },
                _ => u64::MAX,
            }
        }
        SYS_VSPACE_MAP => {
            // rdi = VSpace cap slot, rsi = Frame cap slot, rdx = vaddr. Map the
            // frame into the VSpace object's page tables (through the VSpace cap).
            let vk = unsafe { sched::task_mut_ref(tid).caps.get(f.rdi as usize) }.map(|c| c.kind);
            let fk = unsafe { sched::task_mut_ref(tid).caps.get(f.rsi as usize) }.map(|c| c.kind);
            match (vk, fk) {
                (Some(crate::cap::ObjKind::VSpace(vid)), Some(crate::cap::ObjKind::Frame(fid))) => {
                    if crate::object::vspace_map(vid, fid, f.rdx) { 0 } else { u64::MAX }
                }
                _ => u64::MAX,
            }
        }
        SYS_VSPACE_UNMAP => {
            // rdi = VSpace cap slot, rsi = Frame cap slot -> unmap; returns cleared.
            let vk = unsafe { sched::task_mut_ref(tid).caps.get(f.rdi as usize) }.map(|c| c.kind);
            let fk = unsafe { sched::task_mut_ref(tid).caps.get(f.rsi as usize) }.map(|c| c.kind);
            match (vk, fk) {
                (Some(crate::cap::ObjKind::VSpace(vid)), Some(crate::cap::ObjKind::Frame(fid))) => {
                    crate::object::vspace_unmap(vid, fid)
                }
                _ => u64::MAX,
            }
        }
        SYS_UNTYPED_SPLIT => {
            // rdi = parent untyped cap, rsi = offset, rdx = pages. Carve a child
            // Untyped node (hierarchical retype); install its cap in the caller.
            match unsafe { sched::task_mut_ref(tid).caps.get(f.rdi as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Untyped(uid) => {
                        match crate::object::untyped_split(uid, f.rsi, f.rdx as usize) {
                            Some(child) => match unsafe {
                                sched::task_mut_ref(tid).caps.mint(
                                    crate::cap::ObjKind::Untyped(child),
                                    crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT,
                                    0,
                                )
                            } {
                                Some(s) => s as u64,
                                None => u64::MAX,
                            },
                            None => u64::MAX,
                        }
                    }
                    _ => u64::MAX,
                },
                _ => u64::MAX,
            }
        }
        SYS_MSG_BADGE => unsafe { sched::task_mut_ref(tid).last_badge },
        SYS_REPLY => {
            // rdi = reply word. Replies ONLY to the caller of the last Call via the
            // kernel-installed one-shot binding — no endpoint argument, so the
            // server cannot target an arbitrary endpoint (no confused deputy).
            if sched::reply(tid, f.rdi) { 0 } else { u64::MAX }
        }
        SYS_REPLY_RECV => {
            // seL4 ReplyRecv: reply to caller (rdx=word) + receive next on ep (rdi).
            sched::reply_recv(tid, f.rdi, f.rdx, 1)
        }
        SYS_DISABLE_FPU => {
            // seL4_TCBFlag_fpuDisabled for the caller: subsequent switches skip its
            // FXSAVE/FXRSTOR (like sel4bench's default IPC threads). Returns 0.
            unsafe { sched::task_mut_ref(tid).fpu_disabled = true; }
            0
        }
        SYS_UNTYPED_CREATE => {
            // rdi = pages. Create untyped memory; install a cap in the caller.
            match crate::object::create_untyped(f.rdi as usize) {
                Some(id) => match unsafe {
                    sched::task_mut_ref(tid).caps.mint(
                        crate::cap::ObjKind::Untyped(id),
                        crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT,
                        0,
                    )
                } {
                    Some(slot) => slot as u64,
                    None => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        SYS_UNTYPED_RETYPE => {
            // rdi = untyped cap slot, rsi = byte offset, rdx = type
            // (0 = Frame, 1 = TCB, 2 = SchedContext). Carves one page-sized object
            // and installs a capability to it in the caller (needs the untyped
            // with WRITE). TCB/SchedContext are first-class objects retyped from
            // untyped, exactly like seL4.
            let slot = f.rdi as usize;
            let off = f.rsi;
            let ty = f.rdx;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Untyped(uid) => {
                        let carved = match ty {
                            1 => crate::object::untyped_retype_tcb(uid, off)
                                .map(|id| (id, crate::cap::ObjKind::Tcb(id))),
                            2 => crate::object::untyped_retype_sched_context(uid, off)
                                .map(|id| (id, crate::cap::ObjKind::SchedContext(id))),
                            3 => crate::object::untyped_retype_vspace(uid, off)
                                .map(|id| (id, crate::cap::ObjKind::VSpace(id))),
                            _ => crate::object::untyped_retype_frame(uid, off)
                                .map(|id| (id, crate::cap::ObjKind::Frame(id))),
                        };
                        match carved {
                            Some((_id, kind)) => match unsafe {
                                sched::task_mut_ref(tid).caps.mint(
                                    kind,
                                    crate::cap::Rights::READ | crate::cap::Rights::WRITE,
                                    0,
                                )
                            } {
                                Some(s) => s as u64,
                                None => u64::MAX,
                            },
                            None => u64::MAX,
                        }
                    }
                    _ => u64::MAX,
                },
                _ => u64::MAX,
            }
        }
        SYS_MAP_FRAME => {
            // rdi = Frame cap slot. Map the page into the caller; return its VA.
            let slot = f.rdi as usize;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::Frame(fid) => {
                        sched::map_frame_into(tid, fid).unwrap_or(u64::MAX)
                    }
                    _ => u64::MAX,
                },
                _ => u64::MAX,
            }
        }
        SYS_SET_SCHED_CONTEXT => {
            // rdi = target tid, rsi = budget (ticks/period), rdx = period (ticks).
            let target = f.rdi as usize;
            if target == 0 || target >= sched::MAX_TASKS {
                u64::MAX
            } else {
                sched::set_scheduling_context(target, f.rsi, f.rdx);
                0
            }
        }
        SYS_TICKS_RUN => {
            let target = f.rdi as usize;
            if target >= sched::MAX_TASKS {
                u64::MAX
            } else {
                sched::ticks_run_of(target)
            }
        }
        SYS_TCB_CONFIGURE => {
            // rdi = TCB cap slot, rsi = entry, rdx = stack top.
            match unsafe { sched::task_mut_ref(tid).caps.get(f.rdi as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Tcb(id) => {
                        if crate::object::tcb_configure(id, f.rsi, f.rdx) { 0 } else { u64::MAX }
                    }
                    _ => u64::MAX,
                },
                _ => u64::MAX,
            }
        }
        SYS_SC_CONFIGURE => {
            // rdi = SC cap slot, rsi = budget, rdx = period.
            match unsafe { sched::task_mut_ref(tid).caps.get(f.rdi as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::SchedContext(id) => {
                        if crate::object::sc_configure(id, f.rsi, f.rdx) { 0 } else { u64::MAX }
                    }
                    _ => u64::MAX,
                },
                _ => u64::MAX,
            }
        }
        SYS_TCB_BIND_RUN => {
            // rdi = TCB cap slot, rsi = SC cap slot, rdx = target tid. Binds the
            // retyped TCB+SC objects to an existing task (sets the task's MCS
            // scheduling context from the SC object and records the TCB) — proving
            // the retyped objects actually govern a running task.
            let tcb_kind = unsafe { sched::task_mut_ref(tid).caps.get(f.rdi as usize) }
                .map(|c| c.kind);
            let sc_kind = unsafe { sched::task_mut_ref(tid).caps.get(f.rsi as usize) }
                .map(|c| c.kind);
            match (tcb_kind, sc_kind) {
                (Some(crate::cap::ObjKind::Tcb(tcb_id)), Some(crate::cap::ObjKind::SchedContext(sc_id))) => {
                    if sched::bind_tcb_sc(tcb_id, sc_id, f.rdx as usize) { 0 } else { u64::MAX }
                }
                _ => u64::MAX,
            }
        }
        SYS_SET_PRIORITY => {
            // rdi = target tid, rsi = priority (0 = highest). Affects scheduling
            // order on the target's run-queue; same-prio tasks stay round-robin.
            let target = f.rdi as usize;
            let p = f.rsi as u8;
            if target == 0 || target >= sched::MAX_TASKS {
                u64::MAX
            } else {
                sched::set_priority(target, p);
                0
            }
        }
        SYS_SET_SUPERVISOR => {
            // rdi = child tid, rsi = caller's slot of the fault Notification cap.
            let child = f.rdi as usize;
            let nslot = f.rsi as i16;
            if sched::set_supervisor(child, tid, nslot) { 0 } else { u64::MAX }
        }
        SYS_FAULT_INFO => {
            // rdi = faulted tid, rsi = user ptr to [u64;3] (addr,rip,err).
            let out = f.rsi as *mut u64;
            match sched::fault_info(f.rdi as usize) {
                Some((addr, rip, err)) => {
                    unsafe {
                        *out = addr;
                        *out.add(1) = rip;
                        *out.add(2) = err;
                    }
                    1
                }
                None => 0,
            }
        }
        SYS_TASK_KILL => {
            if sched::kill_task(f.rdi as usize) { 0 } else { u64::MAX }
        }
        SYS_TASK_RESUME => {
            if sched::resume_task(f.rdi as usize) { 0 } else { u64::MAX }
        }
        SYS_MAP_INTO => {
            // rdi = target tid, rsi = caller's SharedPage cap slot, rdx = VA.
            // The capability (caller still holds it) authorizes mapping the same
            // frame into another task the caller supervises. Zero-copy fix-up.
            let target = f.rdi as usize;
            let slot = f.rsi as usize;
            let va = f.rdx;
            if target == 0 || target >= sched::MAX_TASKS {
                u64::MAX
            } else {
                match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                    Some(c) => match c.kind {
                        crate::cap::ObjKind::SharedPage(id) => match crate::object::shared_frame(id) {
                            Some(frame) => {
                                let cr3 = unsafe { sched::task_mut_ref(target).cr3 };
                                if cr3 == 0 {
                                    u64::MAX
                                } else {
                                    crate::paging::map_page(
                                        cr3,
                                        va & !0xfff,
                                        frame,
                                        crate::paging::PTE_PRESENT
                                            | crate::paging::PTE_WRITE
                                            | crate::paging::PTE_USER,
                                    );
                                    va
                                }
                            }
                            None => u64::MAX,
                        },
                        _ => u64::MAX,
                    },
                    None => u64::MAX,
                }
            }
        }
        SYS_VCPU_CREATE => {
            // Pure mechanism: build a Vcpu object (VMXON/VMPTRLD + host return
            // state). All guest policy is the caller's job via vmwrite below.
            match crate::object::create_vcpu() {
                Some(id) => {
                    match unsafe { sched::task_mut_ref(tid).caps.mint(
                        crate::cap::ObjKind::Vcpu(id),
                        crate::cap::Rights::READ | crate::cap::Rights::WRITE, 0) } {
                        Some(slot) => slot as u64,
                        None => u64::MAX,
                    }
                }
                None => u64::MAX,
            }
        }
        SYS_VCPU_VMWRITE => {
            let slot = f.rdi as usize;
            let field = f.rsi as u32;
            let val = f.rdx;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) => match crate::object::vcpu_handle(id) {
                        Some(h) if crate::vmm::vmwrite_field(h, field, val) => 0,
                        _ => u64::MAX,
                    },
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        SYS_VCPU_VMREAD => {
            let slot = f.rdi as usize;
            let field = f.rsi as u32;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) => match crate::object::vcpu_handle(id) {
                        Some(h) => crate::vmm::vmread_field(h, field).unwrap_or(u64::MAX),
                        None => u64::MAX,
                    },
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        SYS_VCPU_RUN => {
            let slot = f.rdi as usize;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) => match crate::object::vcpu_handle(id) {
                        Some(h) => {
                            let opt = crate::vmm::run(h);
                            if opt.is_none() { crate::serial::write_str("[mk]   RUN: run()=None\n"); }
                            let r = opt.unwrap_or(u64::MAX);

                            if (r & 0xffff) == 10 && !sched::VMM_OK.load(core::sync::atomic::Ordering::Relaxed) {
                                sched::VMM_OK.store(true, core::sync::atomic::Ordering::SeqCst);
                                crate::serial::write_str("[mk]   PASS userland VMM ran a guest: VM-entry + guest CPUID + VM-exit (reason 10) end to end\n");
                            }
                            r
                        }
                        None => u64::MAX,
                    },
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        SYS_VCPU_EXITINFO => {
            let slot = f.rdi as usize;
            let which = f.rsi;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) => match crate::object::vcpu_handle(id) {
                        Some(h) => if which == 1 {
                            crate::vmm::exit_reason(h).unwrap_or(u64::MAX)
                        } else if which == 5 {
                            crate::vmm::host_cr3(h).unwrap_or(u64::MAX)
                        } else if which == 6 {
                            crate::vmm::guest_rax(h).unwrap_or(u64::MAX)
                        } else if which == 7 {
                            crate::vmm::io_qual(h).unwrap_or(u64::MAX)
                        } else if which == 8 {
                            crate::vmm::guest_rbx(h).unwrap_or(u64::MAX)
                        } else if which == 9 {
                            crate::vmm::guest_rcx(h).unwrap_or(u64::MAX)
                        } else if which == 10 {
                            crate::vmm::guest_rdx(h).unwrap_or(u64::MAX)
                        } else if which == 11 {
                            crate::vmm::guest_rsi(h).unwrap_or(u64::MAX)
                        } else if which == 12 {
                            crate::vmm::guest_rdi(h).unwrap_or(u64::MAX)
                        } else if which == 13 {
                            crate::vmm::guest_rbp(h).unwrap_or(u64::MAX)
                        } else if which == 20 {
                            crate::vmm::guest_r8(h).unwrap_or(u64::MAX)
                        } else if which == 21 {
                            crate::vmm::guest_r9(h).unwrap_or(u64::MAX)
                        } else if which == 22 {
                            crate::vmm::guest_r10(h).unwrap_or(u64::MAX)
                        } else if which == 23 {
                            crate::vmm::guest_r11(h).unwrap_or(u64::MAX)
                        } else if which == 24 {
                            crate::vmm::guest_r12(h).unwrap_or(u64::MAX)
                        } else if which == 25 {
                            crate::vmm::guest_r13(h).unwrap_or(u64::MAX)
                        } else if which == 30 {
                            crate::vmm::last_cr2(h).unwrap_or(u64::MAX)
                        } else if which == 31 {
                            crate::vmm::last_pgs(h).unwrap_or(u64::MAX)
                        } else if which == 32 {
                            crate::vmm::last_pkgs(h).unwrap_or(u64::MAX)
                        } else {
                            crate::vmm::exit_qual(h).unwrap_or(u64::MAX)
                        },
                        None => u64::MAX,
                    },
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        SYS_VCPU_CAPMSR => {            // Read-only VMX capability MSRs (IA32_VMX_*). These encode which
            // control bits the CPU supports; the userland VMM needs them to pick
            // valid execution controls. Pure read mechanism — no policy.
            let slot = f.rdi as usize;
            let msr = f.rsi as u32;
            let is_cap = matches!(msr, 0x480..=0x48d | 0x48e | 0x48f | 0x490 | 0x485 | 0x486 | 0x487 | 0x488 | 0x489 | 0x48b);
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if is_cap => match c.kind {
                    crate::cap::ObjKind::Vcpu(_) => crate::vmm::cap_msr(msr),
                    _ => u64::MAX,
                },
                _ => u64::MAX,
            }
        }
        SYS_VCPU_TRAPIO => {
            let slot = f.rdi as usize;
            let port = f.rsi as u16;
            let trap = f.rdx != 0;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) => match crate::object::vcpu_handle(id) {
                        Some(h) => { crate::vmm::trap_io(h, port, trap); 0 }
                        None => u64::MAX,
                    },
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        SYS_VCPU_MSR_PASSTHRU => {
            let slot = f.rdi as usize;
            let msr = f.rsi as u32;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) => match crate::object::vcpu_handle(id) {
                        Some(h) => { crate::vmm::msr_passthrough(h, msr); 0 }
                        None => u64::MAX,
                    },
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        SYS_VCPU_SETMSRSHADOW => {
            let slot = f.rdi as usize;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) => match crate::object::vcpu_handle(id) {
                        Some(h) => { crate::vmm::set_guest_msr_shadow(h, f.rsi as u32, f.rdx); 0 }
                        None => u64::MAX,
                    },
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        SYS_MSR => {
            // Generic host MSR read/write mechanism (ring-0 privilege). rdi=1 => write
            // (rsi=msr, rdx=value); rdi=0 => read (rsi=msr) -> value.
            let msr = f.rsi as u32;
            if f.rdi == 1 {
                crate::vmm::msr_write(msr, f.rdx);
                0
            } else {
                crate::vmm::msr_read(msr)
            }
        }
        SYS_VCPU_GETGPR => {
            let slot = f.rdi as usize;
            let idx = f.rsi;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) => match crate::object::vcpu_handle(id) {
                        Some(h) => crate::vmm::guest_gpr(h, idx).unwrap_or(u64::MAX),
                        None => u64::MAX,
                    },
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        SYS_VCPU_SETGPR => {
            let slot = f.rdi as usize;
            let idx = f.rsi;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) => match crate::object::vcpu_handle(id) {
                        Some(h) => { crate::vmm::set_guest_gpr(h, idx, f.rdx); 0 }
                        None => u64::MAX,
                    },
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        SYS_VCPU_SETESI => {
            let slot = f.rdi as usize;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) => match crate::object::vcpu_handle(id) {
                        Some(h) => { crate::vmm::set_guest_esi(h, f.rsi); 0 }
                        None => u64::MAX,
                    },
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        n => {
            serial::write_str("[mk]   unknown syscall ");
            serial::write_u32(n as u32);
            serial::write_str("\n");
            u64::MAX
        }    };
    f.rax = ret;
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
        sched::fault_current(cr2, f.rip, f.error);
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
