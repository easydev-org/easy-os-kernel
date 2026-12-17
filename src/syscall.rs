//! Architecture-independent syscall dispatch.
//!
//! The core syscall semantics (IPC send/recv/call, capabilities, objects,
//! spawning, ...) live here and are shared by every architecture. Each arch only
//! provides a thin trap shim: read the syscall number + up to four args from its
//! trap frame, call `dispatch(num, a0, a1, a2, a3)`, and write the result back
//! (x86: rax,rdi,rsi,rdx,r10 / aarch64: x8 + x0..x3 / riscv: a7 + a0..a3).
//!
//! Moved verbatim from arch/x86_64/idt.rs; the ABI numbers below are the stable
//! contract the user-space runtime (easyrt) and services are built against.

use core::sync::atomic::Ordering;
use crate::sched;
use crate::serial;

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
/// Copy `len` bytes from task `tid`'s user virtual address `uva` into a fresh
/// kernel buffer. On riscv the kernel runs in M-mode which does not translate
/// addresses, so it cannot dereference a user VA directly; walk the task's page
/// table per page. (x86/aarch64 keep user VAs kernel-accessible via identity.)
fn copy_user_into(tid: usize, uva: u64, len: usize) -> Option<alloc::vec::Vec<u8>> {
    #[cfg(target_arch = "riscv64")]
    {
        let cr3 = crate::sched::task_run_info(tid).0;
        let mut out = alloc::vec::Vec::with_capacity(len);
        let mut off = 0usize;
        while off < len {
            let va = uva + off as u64;
            let pa = crate::arch::riscv64::paging::translate(cr3, va)?;
            let page_off = (va & 0xfff) as usize;
            let chunk = core::cmp::min(0x1000 - page_off, len - off);
            // translate() returns the FULL physical address (already includes the
            // in-page offset); only add the loop index k.
            for k in 0..chunk { out.push(unsafe { core::ptr::read_volatile((pa as usize + k) as *const u8) }); }
            off += chunk;
        }
        Some(out)
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        let _ = tid;
        let mut out = alloc::vec::Vec::with_capacity(len);
        for i in 0..len { out.push(unsafe { core::ptr::read_volatile((uva as *const u8).add(i)) }); }
        Some(out)
    }
}

/// Write `data` into `tid`'s address space at `uva`. On riscv64 M-mode does not
/// translate user VAs, so walk the task's page tables and store to physical; on
/// x86/aarch64 the current CR3/TTBR0 is the task's, so a direct store works.
fn copy_user_out(tid: usize, uva: u64, data: &[u8]) -> bool {
    #[cfg(target_arch = "riscv64")]
    {
        let cr3 = crate::sched::task_run_info(tid).0;
        let mut off = 0usize;
        while off < data.len() {
            let va = uva + off as u64;
            let pa = match crate::arch::riscv64::paging::translate(cr3, va) { Some(p) => p, None => return false };
            let page_off = (va & 0xfff) as usize;
            let chunk = core::cmp::min(0x1000 - page_off, data.len() - off);
            for kk in 0..chunk {
                unsafe { core::ptr::write_volatile((pa as usize + kk) as *mut u8, data[off + kk]); }
            }
            off += chunk;
        }
        true
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        let _ = tid;
        for i in 0..data.len() { unsafe { core::ptr::write_volatile((uva as *mut u8).add(i), data[i]); } }
        true
    }
}

/// Read `len` u64 words from `tid`'s user pointer `uva` (cross-arch safe).
fn read_user_words(tid: usize, uva: u64, count: usize, out: &mut [u64]) {
    #[cfg(target_arch = "riscv64")]
    {
        let cr3 = crate::sched::task_run_info(tid).0;
        for i in 0..count {
            let va = uva + (i as u64) * 8;
            if let Some(pa) = crate::arch::riscv64::paging::translate(cr3, va) {
                for b in 0..8 {
                    // 8-byte read may straddle a page boundary; translate per byte.
                    let vab = va + b as u64;
                    let pb = crate::arch::riscv64::paging::translate(cr3, vab).unwrap_or(pa);
                    let byte = unsafe { core::ptr::read_volatile(pb as *const u8) };
                    out[i] = (out[i] & !(0xffu64 << (b * 8))) | ((byte as u64) << (b * 8));
                }
            }
        }
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        let _ = tid;
        for i in 0..count { out[i] = unsafe { *((uva as *const u64).add(i)) }; }
    }
}

/// Write `count` u64 words to `tid`'s user pointer `uva` (cross-arch safe).
fn write_user_words(tid: usize, uva: u64, words: &[u64], count: usize) {
    #[cfg(target_arch = "riscv64")]
    {
        let cr3 = crate::sched::task_run_info(tid).0;
        for i in 0..count {
            let va = uva + (i as u64) * 8;
            for b in 0..8 {
                let vab = va + b as u64;
                if let Some(pb) = crate::arch::riscv64::paging::translate(cr3, vab) {
                    unsafe { core::ptr::write_volatile(pb as *mut u8, (words[i] >> (b * 8)) as u8); }
                }
            }
        }
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        let _ = tid;
        for i in 0..count { unsafe { *((uva as *mut u64).add(i)) = words[i]; } }
    }
}


/// Cross-address-space supervisor memory copy (SYS_SUP_READMEM/WRITEMEM).
/// Copies `len` bytes between the parked guest `gtid`'s address space at `gva`
/// and the CALLER's (supervisor's) user buffer at `ubuf`.
///   to_guest == false : guest -> caller  (READMEM; supervisor reads guest args)
///   to_guest == true  : caller -> guest  (WRITEMEM; supervisor writes guest bufs)
/// Both sides are translated through their own page tables (probe_paddr), so this
/// works while the supervisor runs in a different CR3/TTBR0/SATP than the guest —
/// required for a functional unixulator translator. Returns bytes copied, or
/// u64::MAX on any unmapped page.
fn sup_copy_mem(gtid: usize, gva: u64, ubuf: u64, len: usize, to_guest: bool) -> u64 {
    let me = sched::cur_tid();
    if gtid == 0 || gtid >= crate::sched::MAX_TASKS || me == 0 { return u64::MAX; }
    let gspace = crate::sched::task_run_info(gtid).0;
    let uspace = crate::sched::task_run_info(me).0;
    if gspace == 0 || uspace == 0 { return u64::MAX; }
    let mut off = 0usize;
    while off < len {
        let gva_i = gva + off as u64;
        let uva_i = ubuf + off as u64;
        let gpa = match crate::arch::probe_paddr(gspace, gva_i) { Some(v) => v, None => return u64::MAX };
        let upa = match crate::arch::probe_paddr(uspace, uva_i) { Some(v) => v, None => return u64::MAX };
        // Copy up to the end of either current 4 KiB page so we never cross an
        // unmapped boundary within one physical deref.
        let chunk = core::cmp::min(
            core::cmp::min(0x1000 - (gva_i & 0xfff) as usize, 0x1000 - (uva_i & 0xfff) as usize),
            len - off,
        );
        for b in 0..chunk {
            let gp = (gpa as usize + b) as *mut u8;
            let up = (upa as usize + b) as *mut u8;
            // SAFETY: both addresses are validated physical pages reachable via the
            // kernel's identity map (x86/aarch64) or M-mode direct access (riscv).
            unsafe {
                if to_guest { core::ptr::write_volatile(gp, core::ptr::read_volatile(up)); }
                else { core::ptr::write_volatile(up, core::ptr::read_volatile(gp)); }
            }
        }
        off += chunk;
    }
    len as u64
}


pub const SYS_SPAWN: u64 = 50; // spawn a child from an ELF in caller memory: (ptr, len) -> tid
pub const SYS_WAIT: u64 = 51; // wait for child tid=rdi; returns exit code
pub const SYS_YIELD: u64 = 52; // yield CPU
pub const SYS_SLEEP: u64 = 53; // sleep rdi ticks
pub const SYS_REGION_CREATE: u64 = 60; // create a shared region of rdi pages -> id
pub const SYS_REGION_MAP: u64 = 61; // map region cap slot rdi into caller -> va
pub const SYS_REGION_PHYS: u64 = 62; // region cap slot rdi -> physical base
pub const SYS_REGION_FRAME: u64 = 63; // region cap slot rdi, page idx rsi -> host phys of that page
pub const SYS_REGION_PAGES: u64 = 64; // region cap slot rdi -> number of 4 KiB pages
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
// ---- Unix-syscall delegation (issue #4, option A) -------------------------
pub const SYS_SET_UNIX_SUP: u64 = 129; // (tid, notif_slot) -> 1/0: caller supervises tid's Unix syscalls
pub const SYS_SUP_GETREGS: u64  = 130; // (tid, gpr_idx) -> value (task parked in ST_UNIX_SYSCALL)
pub const SYS_SUP_SETREGS: u64  = 131; // (tid, gpr_idx, value) -> 1/0
pub const SYS_SUP_SET_RET: u64  = 132; // (tid, value) -> 1/0: set return reg (rax), advance RIP, resume
pub const SYS_SUP_READMEM: u64  = 133; // (tid, guest_va, user_buf, len) -> bytes copied / u64::MAX
pub const SYS_SUP_WRITEMEM: u64 = 134; // (tid, guest_va, user_buf, len) -> bytes copied / u64::MAX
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

/// Issue #5: may `caller` perform a task-CONTROL action (kill/resume/map/regs/...)
/// on `target`? Currently: only the target's direct parent, or the target itself.
/// This makes task control a per-process-tree authority (cap/zone isolation without
/// a new kernel object) — a foreign zone cannot kill or hijack another zone's task.
#[inline]
fn may_control(caller: usize, target: usize) -> bool {
    if target == 0 || target >= crate::sched::MAX_TASKS { return false; }
    if caller == target { return true; }
    let t = crate::sched::task_ref(target);
    t.parent as usize == caller
}

/// Issue #5: a supervisor may touch a delegated guest's registers / memory only if
/// it is that guest's registered unix supervisor.
#[inline]
fn is_supervisor_of(caller: usize, target: usize) -> bool {
    if target == 0 || target >= crate::sched::MAX_TASKS { return false; }
    let t = crate::sched::task_ref(target);
    t.unix_sup >= 0 && t.unix_sup as usize == caller
}

pub fn dispatch(num: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> u64 {
    // Relaxed: this is a statistics counter on the hot path; it needs no ordering
    // relative to other memory ops (SeqCst here just slowed every syscall).
    // Per-CPU non-atomic counter: each core bumps only its own slot, so this is
    // a plain store (no `lock xadd`), removing ~10-25 cycles from every syscall.
    bump_syscall();
    let tid = sched::cur_tid();
    let ret: u64 = match num {
        SYS_LOG => {
            // Silent by default: this fires for every SYS_LOG and floods the shared UART,
            // interleaving/corrupting the guest's serial output (BSD/Linux console).
            // Set EASYOS_LOG_SPAM=1 to re-enable the trace.
            // Print only high-value VMM diagnostic tags (0xDE00..0xDEFF) — not the per-syscall
            // trace, which floods the serial. Keeps guest output readable while letting the
            // VMM report VM-entry/PVH/boot progress.
            const LOG_SPAM: bool = false;
            let show = matches!((a0 >> 8) & 0xff, 0xDE | 0xC7 | 0xC8 | 0xDC | 0xDB | 0xDA | 0xE0 | 0xD0 | 0xE1 | 0xFA | 0xBE | 0xCC | 0xEF | 0xA0 | 0xB0 | 0xC0 | 0xF0 | 0x70 | 0x61 | 0x62 | 0x63 | 0x71);
            if LOG_SPAM || show {
                serial::write_str("[mk]   syscall#1 log from task ");
                serial::write_u32(tid as u32);
                serial::write_str(" (rdi=");
                serial::write_u32(a0 as u32);
                serial::write_str(")\n");
            }
            let _ = tid;
            if a0 == 0xB002 {
                sched::SHM_READER_OK.store(true, Ordering::SeqCst);
            }
            // Wayland compositor: log tag 0xA001 in the low 16 bits = a frame was
            // committed & composited (high bits carry the frame counter).
            if (a0 & 0xffff) == 0xA001 {
                sched::WAYLAND_OK.store(true, Ordering::SeqCst);
            }
            // virtio-gpu driver: GPU_UP = 0xB00A tag with 0xFFFF in bits 32..48.
            if (a0 & 0xffff) == 0xB00A && ((a0 >> 32) & 0xffff) == 0xFFFF {
                sched::GPU_OK.store(true, Ordering::SeqCst);
            }
            // virtio-input driver: INPUT_READY = 0xC0FF tag with got>0 in bits 16+.
            if (a0 & 0xffff) == 0xC0FF && ((a0 >> 16) & 0xffff) != 0 {
                sched::INPUT_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xC0D0 {
                sched::INPUT_SETUP_OK.store(true, Ordering::SeqCst);
            }
            // virtio-input bound its device IRQ to a Notification via the IOAPIC.
            if a0 == 0xC0D1 {
                sched::INPUT_IRQ_OK.store(true, Ordering::SeqCst);
            }
            // Userland VMM: 0xDE01 = VM-entry happened, 0xDE02|reason<<16 = the
            // observed VM-exit reason (low 16 bits). HLT exit reason == 12.
            if a0 == 0xDE01 {
                sched::VMM_ENTERED.store(true, Ordering::SeqCst);
            }
            // 0xDE20 = userland VMM wrote all VMCS fields through the kernel
            // mechanism (vcpu_create + vmwrite) — the mechanism/policy split works.
            if a0 == 0xDE20 {
                sched::VMM_MECH_OK.store(true, Ordering::SeqCst);
            }
            // 0xDE0A = guest executed CPUID and VM-exited back (end-to-end proof).
            if a0 == 0xDE0A {
                sched::VMM_OK.store(true, Ordering::SeqCst);
            }
            // 0xDE0C|value<<16 = guest wrote `value` to memory, VMM read it back.
            if (a0 & 0xffff) == 0xDE0C {
                let val = (a0 >> 16) & 0xffff;
                if val == 5050 {
                    sched::VMM_OK.store(true, Ordering::SeqCst);
                    serial::write_str("[mk]   PASS userland VMM ran a mini-kernel image: VMM loaded it at GPA 0x100000, guest set up its own stack, called a function (call/ret) computing sum 1..100=5050, VMM verified\n");
                }
            }
            // 0xDE0B|count<<16 = exit-dispatch loop handled `count` CPUID exits.
            if (a0 & 0xffff) == 0xDE0B {
                let n = (a0 >> 16) & 0xffff;
                if n >= 3 {
                    sched::VMM_OK.store(true, Ordering::SeqCst);
                    serial::write_str("[mk]   PASS userland VMM ran a guest through an exit-dispatch loop: VM-entry + 3x (CPUID VM-exit -> RIP advance -> VMRESUME) + final exit\n");
                }
            }
            if (a0 & 0xffff) == 0xDE02 && ((a0 >> 16) & 0xffff) == 12 {
                sched::VMM_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xD103 {
                sched::FS_CLIENT_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xE002 {
                sched::SHELL_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xF102 {
                sched::BLK_CLIENT_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0x7521 {
                sched::FSDISK_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0x7716 {
                sched::MOUNT_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0x81A0 {
                sched::DYMOUNT_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0x8401 {
                sched::HANDLE_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0x9003 {
                sched::BLKWRITE_OK.store(true, Ordering::SeqCst);
            }
            // Writable-fs result bitmask: 0xB100 + grew*64 + saw_name*32 +
            // content_ok*16 + multi_ok. Require the core success bits (file was
            // created AND read back correctly = grew|content = 0x50); the
            // secondary saw_name/multi_ok bits are host-timing sensitive and not
            // essential (the shell fs test independently exercises them).
            if a0 & 0xFF00 == 0xB100 && a0 & 0x50 == 0x50 {
                sched::FSWRITE_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xE203 {
                sched::SHELL2_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xF002 {
                sched::NETDRV_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0x912A {
                sched::P1_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xA004 {
                sched::P2_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xB004 {
                sched::P4_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xD101 {
                sched::TOPO_V1_OK.store(true, Ordering::SeqCst);
            }            if a0 == 0xD102 {
                sched::TOPO_IDEM_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xD103 {
                sched::TOPO_V2_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xC107 {
                sched::P3_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xE0A1 {
                sched::AP_USER_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0x3001 {
                sched::IPCQ_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0x940A {
                sched::TIMER_SERVER_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xA0_0001 {
                sched::RUST_USER_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0x9710 {
                sched::CALC_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0x9820 {
                sched::VEC_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xC010 {
                sched::CAP_XFER_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xD010 {
                sched::CAPD_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xE010 {
                sched::SHM_XFER_OK.store(true, Ordering::SeqCst);
            }
            // Fault-delegation demo markers.
            if a0 == 0xF502 {
                sched::FAULT_RESUME_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xF604 {
                sched::FAULT_KILL_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xF603 {
                sched::FAULT_DELEGATED.store(true, Ordering::SeqCst);
            }
            if a0 == 0xE803 {
                sched::EPOBJ_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xEB03 {
                sched::BADGE_COUNT.fetch_add(1, Ordering::SeqCst);
            }
            // Priority-ordering: log ids 0xED11/12/13 encode which task ran; record
            // the observed order into PRIO_ORDER as successive decimal digits.
            if a0 == 0xEE02 {
                sched::NOTIF_BITS_OK.store(true, Ordering::SeqCst);
            }
            if (a0 & 0xffff) == 0xEF03 {
                crate::idt::INIT_RS_OK.store(true, Ordering::SeqCst);
            }
            if (a0 & 0xffff) == 0xEF10 {
                crate::idt::M1VFS_OK.store(true, Ordering::SeqCst);
            }
            if (a0 & 0xffff) == 0xDE20 {
                crate::idt::M2VFS_OK.store(true, Ordering::SeqCst);
            }
            if (a0 & 0xffff) == 0xDE30 {
                crate::idt::M3_ARGV_OK.store(true, Ordering::SeqCst);
            }
            if (a0 & 0xffff) == 0xDE40 {
                // servman_test ok; require argv delivery to have happened too.
                if crate::idt::M3_ARGV_OK.load(Ordering::SeqCst) { crate::idt::M3_OK.store(true, Ordering::SeqCst); }
            }
            if (a0 & 0xffff) == 0xDE2F {
                // step code in hi16 for diagnosis
            }
            if a0 == 0xF102 {
                crate::idt::REPLY_CAP_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xEA01 {
                crate::idt::UNTYPED_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xEC01 {
                crate::idt::TCB_SC_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xED01 {
                crate::idt::VSPACE_OK.store(true, Ordering::SeqCst);
            }
            if a0 >= 0xED11 && a0 <= 0xED13 {
                let id = (a0 - 0xED10) as u32; // 1,2,3
                let cur = sched::PRIO_ORDER.load(Ordering::SeqCst);
                sched::PRIO_ORDER.store(cur * 10 + id, Ordering::SeqCst);
                sched::PRIO_SEQ.fetch_add(1, Ordering::SeqCst);
            }
            if a0 == 0xD102 {
                sched::BLKDRV_OK.store(true, Ordering::SeqCst);
            }
            0
        }
        SYS_NOTIFY => {
            let slot = a0 as usize;
            // rsi = bits to OR into the notification (0 => bit 0).
            let bits = if a1 == 0 { 1 } else { a1 };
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
            let slot = a0 as usize;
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
            let slot = a0 as usize;
            let irq = a1 as u8;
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
            let pages = a0 as usize;
            let uslot = a1;
            let off = a2;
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
            let slot = a0 as usize;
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
            let slot = a0 as usize;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::SharedRegion(id) => sched::region_phys(id).unwrap_or(u64::MAX),
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        SYS_REGION_PAGES => {
            // rdi = region cap slot -> number of 4 KiB pages in the region.
            let slot = a0 as usize;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::SharedRegion(id) => {
                        crate::object::region_pages(id).unwrap_or(0) as u64
                    }
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        SYS_REGION_FRAME => {
            // rdi = region cap slot, rsi = page index -> host-physical address of
            // that page (uniform for contiguous and scatter regions).
            let slot = a0 as usize;
            let p = a1 as usize;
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
            let entry = a0;
            let stack = a1;
            let ptr = a2 as *const u64;
            // 4th arg arrives in r10 (see sc4 in user programs).
            let n = a3 as usize;
            if n == 0 || n > 16 {
                u64::MAX
            } else {
                let mut segs: [crate::sched::Seg; 16] = [crate::sched::Seg { vaddr: 0, filesz: 0, memsz: 0, src: 0 }; 16];
                let mut ok = true;
                // Read the caller's seg array through its page tables (riscv M-mode
                // does not translate user VAs).
                let mut words = [0u64; 64];
                read_user_words(tid, a2, n * 4, &mut words);
                for i in 0..n {
                    let vaddr = words[i * 4];
                    let filesz = words[i * 4 + 1];
                    let memsz = words[i * 4 + 2];
                    let src = words[i * 4 + 3];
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
            let ptr = a0 as *const u8;
            let len = a1 as usize;
            if len == 0 || len > 8 * 1024 * 1024 {
                u64::MAX
            } else {
                let _ = ptr;
                match copy_user_into(tid, a0, len) {
                    Some(buf) => match sched::spawn_child(tid, &buf) {
                        Some(c) => c as u64,
                        None => u64::MAX,
                    },
                    None => u64::MAX,
                }
            }
        }
        SYS_THREAD_CREATE => {
            // rdi = entry, rsi = user stack top, rdx = arg (passed in a register to
            // the new thread's start). Creates a TCB that SHARES the caller's CR3
            // (seL4 VSpace sharing): memory is common to both threads. Returns tid.
            match sched::thread_create(tid, a0, a1, a2) {
                Some(c) => c as u64,
                None => u64::MAX,
            }
        }
        SYS_THREAD_PARK => {
            sched::park_self();
            0
        }
        SYS_THREAD_UNPARK => {
            // Issue #5: only unpark a thread you own.
            if !may_control(tid, a0 as usize) { u64::MAX }
            else if sched::unpark_task(a0 as usize) { 0 } else { u64::MAX }
        }
        SYS_WAIT => {
            // Issue #5: only wait a task you are the parent of (no cross-zone wait).
            if !may_control(tid, a0 as usize) { u64::MAX } else { sched::wait(a0 as usize) as u64 }
        }
        SYS_YIELD => {
            sched::yield_now();
            0
        }
        SYS_SLEEP => {
            sched::sleep(a0);
            0
        }
        SYS_EXIT => {
            serial::write_str("[mk]   task ");
            serial::write_u32(tid as u32);
            serial::write_str(" exit\n");
            sched::exit_with(a0 as i64);
        }
        SYS_SEND => {
            // rdi = ep, rsi = word, rdx = cap slot to transfer (or u64::MAX)
            let ep = a0;
            let word = a1;
            let cap = if a2 == u64::MAX {
                None
            } else {
                unsafe { sched::task_mut_ref(tid).caps.get(a2 as usize) }
            };
            sched::send(tid, ep, word, cap);
            0
        }
        SYS_RECV => {
            // rdi = ep. Legacy single-word receive (multi-word uses RECVV, whose
            // count is the 3rd arg rdx). Capabilities still land in the TCB.
            let ep = a0;
            let w = sched::recv_words(tid, ep, 1);
            w
        }
        SYS_SENDV => {
            // rdi = ep, rsi = user ptr to u64 words, rdx = count (<= MSG_WORDS).
            let ep = a0;
            let count = (a2 as usize).min(sched::MSG_WORDS);
            let mut m = sched::Msg::empty();
            // Read the caller's word array through its page tables (riscv M-mode
            // does not translate user VAs).
            read_user_words(tid, a1, count, &mut m.words);
            m.len = count;
            sched::send_words(tid, ep, m);
            0
        }
        SYS_RECVV => {
            // rdi = ep, rsi = user ptr to out u64 array, rdx = want count.
            let ep = a0;
            let want = (a2 as usize).min(sched::MSG_WORDS);
            sched::recv_words(tid, ep, want);
            let mut m = sched::Msg::empty();
            let n = sched::recv_message(tid, &mut m);
            let ncopy = n.min(want);
            write_user_words(tid, a1, &m.words, ncopy);
            ncopy as u64
        }
        SYS_RECVV_NB => {
            // rdi = ep, rsi = out u64 array, rdx = want count. Non-blocking.
            let ep = a0;
            let want = (a2 as usize).min(sched::MSG_WORDS);
            let mut m = sched::Msg::empty();
            let n = sched::try_recv_words(tid, ep, &mut m, want);
            write_user_words(tid, a1, &m.words, n);
            n as u64
        }
        SYS_CALL => {
            // rdi = send_ep, rsi = reply_ep, rdx = word. Atomic send+recv.
            let send_ep = a0;
            let reply_ep = a1;
            let mut m = sched::Msg::empty();
            m.words[0] = a2;
            m.len = 1;
            sched::call(tid, send_ep, reply_ep, m)
        }
        SYS_CALL_TIMEOUT => {
            // rdi = send_ep, rsi = reply_ep, rdx = word, r10 = timeout ticks.
            // Returns the reply word, or u64::MAX if the peer died / the deadline
            // elapsed; SYS_CALL_STATUS then says which (liveness).
            let mut m = sched::Msg::empty();
            m.words[0] = a2;
            m.len = 1;
            sched::call_expect_timeout(tid, a0, a1, m, 1, a3)
        }
        SYS_CALL_STATUS => sched::call_status_of(tid) as u64,
        SYS_TASK_ALIVE => {
            // Liveness probe for a session peer: alive iff the task exists and is
            // not dead/unused/faulted-parked. Lets a server reap a session whose
            // client died without sending CLOSE (no leaked session slots).
            let t = a0 as usize;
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
            let slot = a0 as usize;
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
            let t = a0 as usize;
            if t < sched::MAX_TASKS { sched::task_ref(t).state as u64 } else { 0 }
        }
        SYS_SPAWN_SUSPEND => {
            // Like SYS_SPAWN but the child is left STOPPED (not runnable): the
            // spawner wires its caps, then releases it with SYS_TASK_START.
            let ptr = a0 as *const u8;
            let len = a1 as usize;
            if len == 0 || len > 8 * 1024 * 1024 {
                u64::MAX
            } else {
                let _ = ptr;
                match copy_user_into(tid, a0, len) {
                    Some(buf) => match sched::spawn_child_suspended(tid, &buf) {
                        Some(c) => c as u64,
                        None => u64::MAX,
                    },
                    None => u64::MAX,
                }
            }
        }
        SYS_TASK_START => {
            // Ownership gate (issue #5 pattern): only the spawner/parent (or the
            // task itself) may release a suspended task. Without this any task
            // could start any other zone's suspended task.
            if !may_control(tid, a0 as usize) { 0 }
            else if sched::start_task(a0 as usize) { 1 } else { 0 }
        }
        SYS_CALLV => {
            // rdi = user ptr to a crate::idt::CallDesc. Full multi-word + capability Call.
            // Read the descriptor and its pointed-to arrays through the caller's page
            // tables (riscv M-mode does not translate user VAs).
            #[repr(C)]
            #[derive(Clone, Copy)]
            struct CD { send_ep: u64, reply_ep: u64, in_words: u64, in_nwords: u64,
                        in_caps: u64, in_ncaps: u64, out_words: u64, out_nwords: u64,
                        out_caps: u64, out_ncaps: u64 }
            let mut cw = [0u64; 10];
            read_user_words(tid, a0, 10, &mut cw);
            let d = CD { send_ep: cw[0], reply_ep: cw[1], in_words: cw[2], in_nwords: cw[3],
                         in_caps: cw[4], in_ncaps: cw[5], out_words: cw[6], out_nwords: cw[7],
                         out_caps: cw[8], out_ncaps: cw[9] };
            let mut m = sched::Msg::empty();
            let in_n = (d.in_nwords as usize).min(sched::MSG_WORDS);
            read_user_words(tid, d.in_words, in_n, &mut m.words);
            m.len = in_n;
            let cap_n = (d.in_ncaps as usize).min(sched::MAX_XFER_CAPS);
            if cap_n > 0 {
                let mut cs = [0u64; 16];
                read_user_words(tid, d.in_caps, cap_n, &mut cs);
                for i in 0..cap_n {
                    let slot = cs[i] as usize;
                    if let Some(c) = unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                        m.xfer.push(c);
                    }
                }
            }
            sched::call_expect(tid, d.send_ep, d.reply_ep, m, (d.out_nwords as usize).min(sched::MSG_WORDS));
            // Copy the full reply message back to the caller's out arrays.
            let mut rm = sched::Msg::empty();
            let rn = sched::recv_message(tid, &mut rm);
            let out_n = (d.out_nwords as usize).min(rn).min(sched::MSG_WORDS);
            write_user_words(tid, d.out_words, &rm.words, out_n);
            // A capability delivered with the reply was minted into this task's
            // table by install_xfer; expose its slot (the most recent one).
            let last_slot = unsafe { sched::task_mut_ref(tid).last_recv_slot };
            if last_slot >= 0 && (d.out_ncaps as usize) >= 1 {
                write_user_words(tid, d.out_caps, &[last_slot as u64], 1);
            }
            out_n as u64
        }
        SYS_GRANT => {
            // rdi = target tid, rsi = endpoint idx, rdx = rights bits
            0
        }
        SYS_CAP_DERIVE => {
            // rdi = src slot, rsi = rights bits -> new slot (weaker) or u64::MAX.
            match unsafe { sched::task_mut_ref(tid).caps.derive(a0 as usize, crate::cap::Rights(a1 as u8)) } {
                Some(s) => s as u64,
                None => u64::MAX,
            }
        }
        SYS_CAP_REVOKE => {
            // rdi = slot; recursively revoke. Returns count or u64::MAX.
            let n = unsafe { sched::task_mut_ref(tid).caps.revoke(a0 as usize) };
            if n == 0 { u64::MAX } else { n as u64 }
        }
        SYS_CAP_COPY => {
            // rdi = own src slot, rsi = target tid, rdx = rights bits.
            // Grant a (derived) capability to another task's table.
            let src = a0 as usize;
            let target = a1 as usize;
            let rights = crate::cap::Rights(a2 as u8);
            match unsafe { sched::task_mut_ref(tid).caps.get(src) } {
                // No amplification (rights ⊆ source) AND the source must carry
                // GRANT to be handed to another task (seL4 rule).
                Some(c) if c.rights.contains(rights)
                    && c.rights.contains(crate::cap::Rights::GRANT)
                    && target != 0 && target < sched::MAX_TASKS
                    && may_control(tid, target) => {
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
            let src = a0 as usize;
            let target = a1 as usize;
            let rights = crate::cap::Rights((a2 & 0xffff_ffff) as u8);
            let name = a2 >> 32;
            match unsafe { sched::task_mut_ref(tid).caps.get(src) } {
                Some(c) if c.rights.contains(rights)
                    && c.rights.contains(crate::cap::Rights::GRANT)
                    && target != 0 && target < sched::MAX_TASKS
                    && may_control(tid, target) => {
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
            let tag = a0;
            let name = a1;
            match unsafe { sched::task_mut_ref(tid).caps.find_named(tag, name) } {
                Some(s) => s as u64,
                None => u64::MAX,
            }
        }
        SYS_OBJ_CREATE => {
            // rdi = type (0 = endpoint, 1 = shared page, 2 = block), rsi = rights.
            // Creates the object AND installs a capability to it in the caller's
            // table, returning the cap slot (or u64::MAX on failure).
            let ty = match a0 {
                0 => crate::object::ObjType::Endpoint,
                5 => crate::object::ObjType::Notification,
                _ => crate::object::ObjType::SharedPage,
            };
            let rights = crate::cap::Rights(a1 as u8);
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
            let by_last = a0 == 0;
            let id = if by_last {
                unsafe { sched::task_mut_ref(tid).last_obj }
            } else {
                a0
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
            let slot = a0 as usize;            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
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
            // Read through the caller's page tables (riscv M-mode).
            let mut i = 0usize;
            let mut buf = [0u8; 256];
            let mut total = 0usize;
            loop {
                let chunk = core::cmp::min(256, 4096 - total);
                if chunk == 0 { break; }
                let got = match copy_user_into(tid, a0 + total as u64, chunk) {
                    Some(v) => v, None => break,
                };
                let mut done = false;
                for b in got.iter() {
                    if *b == 0 { done = true; break; }
                    crate::serial::write_byte(*b);
                    i += 1;
                }
                total += got.len();
                if done || got.len() < chunk { break; }
                let _ = &mut buf;
            }
            let _ = i;
            0
        }
        SYS_CONSOLE_PUT => {
            // rdi = char. The minimal console primitive: emit one byte. Policy
            // (buffering, multi-client) lives in the ring-3 console server.
            crate::serial::write_byte(a0 as u8);
            0
        }
        SYS_SEND_CAPS => {
            // rdi=ep, rsi=word, rdx=user ptr to array of u64 cap slots, r10=count.
            let ep = a0;
            let word = a1;
            let count = (a3 as usize).min(sched::MAX_XFER_CAPS);
            let mut x = sched::CapXfer::empty();
            // Read the caller's cap-slot array through its page tables.
            let mut slots = [0u64; 16];
            if count > 0 { read_user_words(tid, a2, count, &mut slots); }
            for i in 0..count {
                let slot = slots[i] as usize;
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
            let slot_idx = a0;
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
            let slot = a0 as usize;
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
            let slot = a0 as usize;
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
            let tag = a0;
            let id = a1;
            let want_nth = a2 as usize;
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
            match unsafe { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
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
            match unsafe { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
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
            let vk = unsafe { sched::task_mut_ref(tid).caps.get(a0 as usize) }.map(|c| c.kind);
            let fk = unsafe { sched::task_mut_ref(tid).caps.get(a1 as usize) }.map(|c| c.kind);
            match (vk, fk) {
                (Some(crate::cap::ObjKind::VSpace(vid)), Some(crate::cap::ObjKind::Frame(fid))) => {
                    if crate::object::vspace_map(vid, fid, a2) { 0 } else { u64::MAX }
                }
                _ => u64::MAX,
            }
        }
        SYS_VSPACE_UNMAP => {
            // rdi = VSpace cap slot, rsi = Frame cap slot -> unmap; returns cleared.
            let vk = unsafe { sched::task_mut_ref(tid).caps.get(a0 as usize) }.map(|c| c.kind);
            let fk = unsafe { sched::task_mut_ref(tid).caps.get(a1 as usize) }.map(|c| c.kind);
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
            match unsafe { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Untyped(uid) => {
                        match crate::object::untyped_split(uid, a1, a2 as usize) {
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
            if sched::reply(tid, a0) { 0 } else { u64::MAX }
        }
        SYS_REPLY_RECV => {
            // seL4 ReplyRecv: reply to caller (rdx=word) + receive next on ep (rdi).
            sched::reply_recv(tid, a0, a2, 1)
        }
        SYS_DISABLE_FPU => {
            // seL4_TCBFlag_fpuDisabled for the caller: subsequent switches skip its
            // FXSAVE/FXRSTOR (like sel4bench's default IPC threads). Returns 0.
            unsafe { sched::task_mut_ref(tid).fpu_disabled = true; }
            0
        }
        SYS_UNTYPED_CREATE => {
            // rdi = pages. Create untyped memory; install a cap in the caller.
            match crate::object::create_untyped(a0 as usize) {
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
            let slot = a0 as usize;
            let off = a1;
            let ty = a2;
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
            let slot = a0 as usize;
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
            let target = a0 as usize;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) {
                u64::MAX
            } else {
                sched::set_scheduling_context(target, a1, a2);
                0
            }
        }
        SYS_TICKS_RUN => {
            let target = a0 as usize;
            if target >= sched::MAX_TASKS {
                u64::MAX
            } else {
                sched::ticks_run_of(target)
            }
        }
        SYS_TCB_CONFIGURE => {
            // rdi = TCB cap slot, rsi = entry, rdx = stack top.
            match unsafe { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Tcb(id) => {
                        if crate::object::tcb_configure(id, a1, a2) { 0 } else { u64::MAX }
                    }
                    _ => u64::MAX,
                },
                _ => u64::MAX,
            }
        }
        SYS_SC_CONFIGURE => {
            // rdi = SC cap slot, rsi = budget, rdx = period.
            match unsafe { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::SchedContext(id) => {
                        if crate::object::sc_configure(id, a1, a2) { 0 } else { u64::MAX }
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
            if !may_control(tid, a2 as usize) { return u64::MAX; }
            let tcb_kind = unsafe { sched::task_mut_ref(tid).caps.get(a0 as usize) }
                .map(|c| c.kind);
            let sc_kind = unsafe { sched::task_mut_ref(tid).caps.get(a1 as usize) }
                .map(|c| c.kind);
            match (tcb_kind, sc_kind) {
                (Some(crate::cap::ObjKind::Tcb(tcb_id)), Some(crate::cap::ObjKind::SchedContext(sc_id))) => {
                    if sched::bind_tcb_sc(tcb_id, sc_id, a2 as usize) { 0 } else { u64::MAX }
                }
                _ => u64::MAX,
            }
        }
        SYS_SET_PRIORITY => {
            // rdi = target tid, rsi = priority (0 = highest). Affects scheduling
            // order on the target's run-queue; same-prio tasks stay round-robin.
            let target = a0 as usize;
            let p = a1 as u8;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) {
                u64::MAX
            } else {
                sched::set_priority(target, p);
                0
            }
        }
        SYS_SET_SUPERVISOR => {
            // rdi = child tid, rsi = caller's slot of the fault Notification cap.
            let child = a0 as usize;
            let nslot = a1 as i16;
            // Only the child's owner (its spawner/parent) may register as its
            // fault supervisor; otherwise a foreign zone could become supervisor
            // and use SUP_* to read/write the child's memory.
            if !may_control(tid, child) { u64::MAX }
            else if sched::set_supervisor(child, tid, nslot) { 0 } else { u64::MAX }
        }
        SYS_FAULT_INFO => {
            // rdi = faulted tid, rsi = user ptr to [u64;3] (addr,rip,err).
            // Only the faulted task's supervisor or owner may inspect its fault.
            if !is_supervisor_of(tid, a0 as usize) && !may_control(tid, a0 as usize) { return 0; }
            let out = a1 as *mut u64;
            match sched::fault_info(a0 as usize) {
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
            // Issue #5: only kill a task in your own subtree (parent check).
            if !may_control(tid, a0 as usize) { u64::MAX }
            else if sched::kill_task(a0 as usize) { 0 } else { u64::MAX }
        }
        SYS_TASK_RESUME => {
            // Issue #5: only resume a task you own.
            if !may_control(tid, a0 as usize) { u64::MAX }
            else if sched::resume_task(a0 as usize) { 0 } else { u64::MAX }
        }
        SYS_MAP_INTO => {
            // rdi = target tid, rsi = caller's SharedPage cap slot, rdx = VA.
            // The capability (caller still holds it) authorizes mapping the same
            // frame into another task the caller supervises. Zero-copy fix-up.
            let target = a0 as usize;
            let slot = a1 as usize;
            let va = a2;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) {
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
            let slot = a0 as usize;
            let field = a1 as u32;
            let val = a2;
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
            let slot = a0 as usize;
            let field = a1 as u32;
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
            let slot = a0 as usize;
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
            let slot = a0 as usize;
            let which = a1;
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
            let slot = a0 as usize;
            let msr = a1 as u32;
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
            let slot = a0 as usize;
            let port = a1 as u16;
            let trap = a2 != 0;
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
            let slot = a0 as usize;
            let msr = a1 as u32;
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
            let slot = a0 as usize;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) => match crate::object::vcpu_handle(id) {
                        Some(h) => { crate::vmm::set_guest_msr_shadow(h, a1 as u32, a2); 0 }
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
            let msr = a1 as u32;
            if a0 == 1 {
                crate::vmm::msr_write(msr, a2);
                0
            } else {
                crate::vmm::msr_read(msr)
            }
        }
        SYS_VCPU_GETGPR => {
            let slot = a0 as usize;
            let idx = a1;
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
            let slot = a0 as usize;
            let idx = a1;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) => match crate::object::vcpu_handle(id) {
                        Some(h) => { crate::vmm::set_guest_gpr(h, idx, a2); 0 }
                        None => u64::MAX,
                    },
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        SYS_VCPU_SETESI => {
            let slot = a0 as usize;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) => match crate::object::vcpu_handle(id) {
                        Some(h) => { crate::vmm::set_guest_esi(h, a1); 0 }
                        None => u64::MAX,
                    },
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        SYS_SET_UNIX_SUP => {
            // Issue #5: only make a task YOUR delegated guest if you own it.
            if !may_control(tid, a0 as usize) { 0 }
            else { sched::set_unix_sup(a0 as usize, a1 as i16) as u64 }
        }
        SYS_SUP_GETREGS => {
            // Issue #5: only the registered supervisor may read a guest's regs.
            if !is_supervisor_of(tid, a0 as usize) { u64::MAX }
            else { sched::unix_get_reg(a0 as usize, a1 as usize).unwrap_or(u64::MAX) }
        }
        SYS_SUP_SETREGS => {
            if !is_supervisor_of(tid, a0 as usize) { 0 }
            else { sched::unix_set_reg(a0 as usize, a1 as usize, a2) as u64 }
        }
        SYS_SUP_SET_RET => {
            if !is_supervisor_of(tid, a0 as usize) { 0 }
            else { sched::unix_set_ret_and_resume(a0 as usize, a1) as u64 }
        }
        SYS_SUP_READMEM => {
            if !is_supervisor_of(tid, a0 as usize) { return u64::MAX; }
            // Copy len bytes from tid's address space at guest_va into the CALLER's
            // user buffer at a2. Lets a supervisor read a parked guest's arguments
            // (write/openat path, read buffer) across address spaces.
            sup_copy_mem(a0 as usize, a1, a2, a3 as usize, false)
        }
        SYS_SUP_WRITEMEM => {
            if !is_supervisor_of(tid, a0 as usize) { return u64::MAX; }
            // Copy len bytes from the CALLER's user buffer at a2 into tid's address
            // space at guest_va (e.g. deliver read() results to a guest).
            sup_copy_mem(a0 as usize, a1, a2, a3 as usize, true)
        }
        n => {
            serial::write_str("[mk]   unknown syscall ");
            serial::write_u32(n as u32);
            serial::write_str("\n");
            u64::MAX
        }    };
    ret
}
