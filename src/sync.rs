//! SMP primitives.
//!
//! Two lock flavours:
//!  * `SpinLock` — a simple test-and-set lock (used for the cool/contended paths
//!    that aren't on a per-syscall hot loop).
//!  * `McsLock` — a queue (MCS/CLH-style) lock. This is what seL4's SMP kernel
//!    uses for its big kernel lock, and for a concrete reason: with a plain
//!    test-and-set spinlock every waiter spins on the SAME cache line as the
//!    holder, so the line ping-pongs between all cores on every release (cache-
//!    line "herding"). A queue lock instead has each waiter spin on its OWN
//!    node's line and hands the lock directly to the next waiter, so the contended
//!    line is touched only twice per acquisition, not continuously. The scheduler
//!    lock sits on the IPC fastpath and is taken by every core, so it uses this.
//!
//! Both locks disable local interrupts on acquire (so an IRQ on the same CPU
//! can't try to re-take a lock the interrupted code holds) and restore the prior
//! IF on release. They are NEVER held across a context switch or blocking IPC.
#![allow(dead_code)]

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

pub struct SpinLock {
    locked: AtomicBool,
}

pub struct Guard {
    lock: &'static SpinLock,
    if_was: bool,
}

impl SpinLock {
    pub const fn new() -> Self {
        SpinLock { locked: AtomicBool::new(false) }
    }

    pub fn lock(&'static self) -> Guard {
        // Save IF and disable local interrupts, then acquire the lock.
        let if_was = crate::cpu::interrupts_enabled();
        crate::cpu::disable_interrupts();
        while self.locked.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            core::hint::spin_loop();
        }
        Guard { lock: self, if_was }
    }

    fn unlock(&self) {
        self.locked.store(false, Ordering::Release);
    }
}

impl Drop for Guard {
    #[inline(always)]
    fn drop(&mut self) {
        self.lock.unlock();
        if self.if_was {
            crate::cpu::enable_interrupts();
        }
    }
}

// ---- MCS queue lock -------------------------------------------------------

const MAX_CORES: usize = 8;

/// One MCS queue node, on its own cache line so a waiter spinning on `locked`
/// doesn't false-share with any other waiter or the lock's `tail`.
#[repr(C, align(64))]
struct McsNode {
    /// true = the lock is held-by/predecessor-not-yet-released; the owner clears
    /// its successor's `locked` to hand off.
    locked: AtomicBool,
    /// Next node in the queue, encoded as `core + 1` (0 = no successor).
    next: AtomicUsize,
}

impl McsNode {
    const fn new() -> Self {
        McsNode { locked: AtomicBool::new(false), next: AtomicUsize::new(0) }
    }
}

/// MCS queue lock. `tail` is the enqueue point (encoded `core + 1`, 0 = empty);
/// `nodes[i]` is core i's queue node. Each core owns exactly one node, so a core
/// must never hold (or contend for) the lock re-entrantly — guaranteed here since
/// every user of it runs with interrupts disabled and never nests.
pub struct McsLock {
    tail: AtomicUsize,
    nodes: [McsNode; MAX_CORES],
}

pub struct McsGuard {
    lock: &'static McsLock,
    core: usize,
    if_was: bool,
}

impl McsLock {
    pub const fn new() -> Self {
        McsLock { tail: AtomicUsize::new(0), nodes: [const { McsNode::new() }; MAX_CORES] }
    }

    // SAFETY: `&'static self` — fixed address for the program lifetime.
    fn inner(&'static self) -> &'static McsLock { self }

    pub fn lock(&'static self) -> McsGuard {
        let if_was = crate::cpu::interrupts_enabled();
        crate::cpu::disable_interrupts();
        let me = crate::smp::this_cpu() & (MAX_CORES - 1);
        let l: &'static McsLock = self.inner();
        let n = &l.nodes[me];
        n.next.store(0, Ordering::Relaxed);
        n.locked.store(true, Ordering::Relaxed);
        // Enqueue: swap myself in as the new tail, getting my predecessor.
        let prev = l.tail.swap(me + 1, Ordering::AcqRel);
        if prev != 0 {
            // Link myself after the predecessor, then spin on MY OWN node's line
            // (not the shared tail) until the predecessor hands the lock to me.
            l.nodes[prev - 1].next.store(me + 1, Ordering::Release);
            while n.locked.load(Ordering::Acquire) {
                core::hint::spin_loop();
            }
        }
        McsGuard { lock: l, core: me, if_was }
    }

    fn unlock(&self, me: usize) {
        let n = &self.nodes[me];
        let mut nxt = n.next.load(Ordering::Acquire);
        if nxt == 0 {
            // No successor linked yet. Try to empty the queue; if that fails, a
            // successor is mid-enqueue and will link itself shortly — wait for it.
            if self.tail.compare_exchange(me + 1, 0, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                return;
            }
            loop {
                nxt = n.next.load(Ordering::Acquire);
                if nxt != 0 { break; }
                core::hint::spin_loop();
            }
        }
        // Hand the lock directly to the next waiter (clears ITS spin line).
        self.nodes[nxt - 1].locked.store(false, Ordering::Release);
    }
}

impl Drop for McsGuard {
    fn drop(&mut self) {
        self.lock.unlock(self.core);
        if self.if_was {
            crate::cpu::enable_interrupts();
        }
    }
}

/// The Big Kernel Lock (BKL): a single global lock serializing cross-core access
/// to shared, non-per-CPU kernel state (the object table, capability tables that
/// span tasks). Coarse by design (seL4-style): correctness first; hot per-CPU
/// paths and the PMM's own spinlock don't take it.
pub static BKL: SpinLock = SpinLock::new();

/// The scheduler lock: serializes access to the shared task table (`TASKS`) and
/// per-core scheduling state during pick/update. It is on the IPC fastpath and
/// taken by every core, so it is an MCS *queue* lock (like seL4's SMP kernel
/// lock) rather than a test-and-set spinlock — avoiding cache-line herding among
/// the cores. Held only for the short critical section in `schedule()` / state
/// transitions — NEVER across a context switch or an IPC block.
pub static SCHED: McsLock = McsLock::new();

/// Per-core scheduler locks — the SMP fast path. The IPC/switch fastpath of a
/// core touches ONLY that core's current task, its run-queue, and the TCBs/
/// endpoints of tasks PINNED to it (a same-core Call/ReplyRecv pair shares nothing
/// with other cores: distinct tasks, distinct endpoints, distinct run-queue). A
/// single global lock therefore serializes genuinely independent work — seL4's
/// SMP big-lock regime. Guarding each core's fastpath state with its own lock lets
/// independent pairs run in parallel. Cross-core setup (pin/enqueue a task onto
/// another core) takes the TARGET core's lock; whole-table management (spawn,
/// rebalance, kill) keeps `SCHED`, done before the concurrent phase.
/// Per-core scheduler lock: only the owning core ever acquires it (kernel
/// runs with interrupts disabled, so no IRQ can re-enter on this core), hence
/// a plain flag with interrupt save/restore is enough — no atomic RMW / MCS
/// queue traffic on every syscall.
pub struct CoreLock {
    held: core::cell::UnsafeCell<bool>,
}
unsafe impl Sync for CoreLock {}
pub struct CoreGuard {
    lock: &'static CoreLock,
    if_was: bool,
}
impl CoreLock {
    pub const fn new() -> Self { CoreLock { held: core::cell::UnsafeCell::new(false) } }
    /// Acquire for a caller that already runs with interrupts disabled (the
    /// syscall fastpath: seL4 keeps IF=0 for the whole kernel entry). The
    /// entry path has already executed `cli` (syscall_entry / isr_common), so
    /// no further interrupt-flag instruction is needed here.
    #[inline(always)]
    pub fn lock_nosave(&'static self) -> CoreGuard {
        unsafe {
            debug_assert!(!*self.held.get());
            *self.held.get() = true;
        }
        CoreGuard { lock: self, if_was: false }
    }
    #[inline(always)]
    pub fn lock(&'static self) -> CoreGuard {
        // Kernel entries run with IF=0 (seL4 FMASK semantics); only the owning
        // core can reach this lock, so a plain flag suffices. Still save IF in
        // case an interrupt window was opened (preempt_point / boot paths).
        let if_was = crate::cpu::interrupts_enabled();
        if if_was { crate::cpu::disable_interrupts(); }
        unsafe {
            debug_assert!(!*self.held.get());
            *self.held.get() = true;
        }
        CoreGuard { lock: self, if_was }
    }
}
impl Drop for CoreGuard {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { *self.lock.held.get() = false; }
        if self.if_was { crate::cpu::enable_interrupts(); }
    }
}
pub static SCHED_CORE: [CoreLock; MAX_CORES] = [
    CoreLock::new(), CoreLock::new(), CoreLock::new(), CoreLock::new(),
    CoreLock::new(), CoreLock::new(), CoreLock::new(), CoreLock::new(),
];
#[inline(always)]
pub fn sched_lock() -> CoreGuard { SCHED_CORE[crate::smp::this_cpu() & (MAX_CORES - 1)].lock() }
#[inline(always)]
pub fn sched_lock_nosave() -> CoreGuard { SCHED_CORE[crate::smp::this_cpu() & (MAX_CORES - 1)].lock_nosave() }
#[inline(always)]
pub fn sched_lock_core(core: usize) -> CoreGuard { SCHED_CORE[core & (MAX_CORES - 1)].lock() }

/// Interior-mutable cell for kernel global state.
///
/// Replaces `static mut` so taking a pointer/reference is not undefined
/// behaviour under Rust's aliasing rules. The caller MUST uphold the lock or
/// per-core-ownership assumption documented next to each cell: this type only
/// encodes "mutation goes through a raw pointer", not mutual exclusion.
pub struct SyncCell<T>(core::cell::UnsafeCell<T>);

// SAFETY: the kernel serializes access to each SyncCell with BKL/SCHED/PMM LOCK
// or per-core ownership as documented at the declaration.
unsafe impl<T> Sync for SyncCell<T> {}

impl<T> SyncCell<T> {
    #[inline]
    pub const fn new(v: T) -> Self { SyncCell(core::cell::UnsafeCell::new(v)) }
    #[inline]
    pub fn get(&self) -> *mut T { self.0.get() }
}
