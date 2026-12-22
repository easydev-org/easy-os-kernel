//! First-class kernel objects and their lifecycle.
//!
//! Endpoints and shared pages are real kernel objects with an identity and a
//! lifetime: `create` mints an object id, `destroy` invalidates it and revokes
//! every capability that references it.
//!
//! Shared pages (M12) additionally own one physical frame. Any task holding a
//! capability to the page can have that *same physical frame* mapped into its
//! address space — a zero-copy data plane between tasks. No data is ever copied
//! through IPC; only the capability (the authorization) is passed.

use crate::cap::{CapTable, ObjKind, Rights};
use crate::pmm;

pub const MAX_OBJ: usize = 512;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ObjType {
    Endpoint,
    SharedPage,
    /// A device-MMIO window (physical base+len) that can be mapped into the
    /// holder's address space so a ring-3 driver can program the device itself.
    Device,
    /// A contiguous multi-page shared region (DMA rings, large buffers).
    SharedRegion,
    /// A notification object: a wake-up primitive, optionally bound to an IRQ.
    Notification,
    /// seL4-style untyped memory: a contiguous physical region the holder may
    /// carve into typed objects (currently frames) with SYS_UNTYPED_RETYPE.
    Untyped,
    /// A single 4 KiB page carved from an Untyped (does not own its memory).
    Frame,
    /// A thread control block object (seL4 TCB), carved from untyped. Configured
    /// with an entry/stack and run; the scheduler task it creates is bound to this
    /// object. First-class: it is retyped from untyped like any kernel object.
    Tcb,
    /// A scheduling-context object (seL4 SchedContext), carved from untyped. Holds
    /// budget/period/remaining/replenishment and is bound to a TCB.
    SchedContext,
    /// A virtual address space (seL4 VSpace) — a page-table root carved from
    /// untyped. First-class: frames are mapped into / unmapped from it through its
    /// capability (SYS_VSPACE_MAP / SYS_VSPACE_UNMAP).
    VSpace,
    /// A virtualization CPU object (VMX): VMCS + VMXON + bitmaps + host stack.
    /// The capability is the only authority to run/vmwrite this vCPU.
    Vcpu,
    /// A one-shot reply capability object (seL4 MCS `reply_t`): saved by a
    /// server from the last received Call (`TCB_SaveCaller`) so the reply
    /// binding becomes a first-class, transferable, revocable capability.
    Reply,
    /// A CNode object (seL4 CNode): a capability table owned by an object.
    CNode,
    /// An IRQ handler object (seL4 IRQHandler): authority over one IRQ line.
    IrqHandler,
    /// An Intel EPT page-table root (seL4 EPT page table): maps GPA->HPA for a
    /// vCPU. The kernel owns the EPT tables; ring-3 maps/unmaps through the
    /// Ept capability methods (EPT_MAP/UNMAP/TRANSLATE).
    Ept,
    /// A DMA domain / I/O page-table root (seL4/NOVA DMA object): maps
    /// IOVA->HPA for devices. Kernel-owned tables; IOMMU_MAP/UNMAP/TRANSLATE.
    Iommu,
    /// A seL4-style PageTable object: one page-table page at a level of the
    /// paging structure (owned by its capability; see pagetable.rs).
    PageTable,
}

/// Maximum refill entries in a SchedContext object's refill list.
pub const MAX_SC_REFILL: usize = 4;

#[derive(Clone, Copy)]
struct Entry {
    live: bool,
    ty: ObjType,
    /// Physical frame backing a SharedPage (0 for endpoints).
    frame: u64,
    /// Device MMIO base + length (for Device objects), or region length.
    mmio_base: u64,
    mmio_len: u64,
    /// Notification: pending signal bits (seL4-style bitmap; OR-accumulated by
    /// notify, atomically returned+cleared by wait).
    pending: u64,
    /// Notification: task blocked waiting on it (-1 none).
    waiter: i16,
    /// Notification: TCB bound to it via Notification_Bind (seL4 bound-TCB
    /// notification): signalling wakes this task even when it is not the
    /// registered waiter (-1 none).
    bound_tcb: i16,
    /// Notification: bound IRQ number (255 = none).
    irq: u8,
    /// True if this object's physical memory was carved from an Untyped (so it
    /// must not free the frames on destroy — the untyped owns them).
    from_untyped: bool,
    /// TCB objects: the scheduler task id this TCB is bound to (-1 = none yet),
    /// its configure-time entry/stack, and the kernel-stack physical base the
    /// TCB object owns (0 = kernel-allocated fallback).
    tcb_tid: i16,
    tcb_entry: u64,
    tcb_stack: u64,
    tcb_kstack: u64,
    /// SchedContext objects: budget/period in ticks (bound TCB inherits these),
    /// and the task tid this SC is bound to (-1 = unbound).
    sc_budget: u64,
    sc_period: u64,
    sc_tcb: i16,
    /// seL4 MCS refill list: up to MAX_SC_REFILL (budget, period) pairs applied
    /// in sequence, each granting `budget` ticks per `period` ticks. Refill 0 is
    /// the primary (seL4 SchedControl_Configure) refill; further refills are
    /// appended with SC_M_ADD_REFILL.
    sc_refill: [(u64, u64); MAX_SC_REFILL],
    sc_refill_n: u8,
    /// Frame reference count: number of live VSpace mappings of a Frame-backed
    /// object (seL4-style frame cap sharing). A Frame is not freed while mapped.
    frame_refs: u32,
    /// Frame object size in bytes: 4096 (4 KiB), 0x20_0000 (2 MiB) or 0x4000_0000
    /// (1 GiB) — seL4-style sized frame objects. 0 for non-Frame kinds.
    frame_size: u64,
    /// VSpace: generation bumped on every map/unmap/protect performed from a
    /// different address space (the target VSpace's TLB must be flushed before
    /// its task runs). 0 for other object kinds.
    tlb_gen: u32,
    /// SharedRegion: a UNIQUE, monotonic slot used to derive its user VA. This is
    /// deliberately NOT the object-table index (which is reused on destroy): reusing
    /// the index for a new region would give it the SAME VA as a dead region whose
    /// PTEs may still be present in some task -> aliasing and spurious #PF. A fresh
    /// monotonic slot per region guarantees distinct VAs for the life of the system.
    va_slot: u32,
    /// Reply object: the caller tid this reply capability targets, and the caller's
    /// call sequence number at the time the binding was saved (a later Call from the
    /// same caller has a different seq, so a stale saved reply cap cannot deliver
    /// into an unrelated call).
    reply_to: i16,
    reply_seq: u64,
    /// CNode object: heap-allocated capability table (null for other kinds).
    cnode: *mut crate::cap::CapTable,
}

const DEAD: Entry = Entry {
    live: false,
    ty: ObjType::Endpoint,
    frame: 0,
    mmio_base: 0,
    mmio_len: 0,
    pending: 0,
    waiter: -1,
    bound_tcb: -1,
    irq: 255,
    from_untyped: false,
    tcb_tid: -1,
    tcb_entry: 0,
    tcb_stack: 0,
    tcb_kstack: 0,
    sc_budget: 0,
    sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0, frame_refs: 0, frame_size: 0, tlb_gen: 0, va_slot: 0,
    reply_to: -1,
    reply_seq: 0,
    cnode: core::ptr::null_mut(),
};

/// The object table: a lazily-grown heap vector of Entry (id-indexed). This removes
/// the former fixed MAX_OBJ static-array cap — the object table grows on demand as
/// the root task creates objects (like cap slots), instead of a hard build-time
/// limit. Initial capacity == MAX_OBJ (kept as a starting size), grows by doubling.
static mut OBJS: Option<alloc::vec::Vec<Entry>> = None;

/// Access the object table, initialising it to the starting capacity on first use.
#[inline]
fn objs() -> &'static mut alloc::vec::Vec<Entry> {
    unsafe {
        if OBJS.is_none() {
            let mut v = alloc::vec::Vec::with_capacity(MAX_OBJ);
            for _ in 0..MAX_OBJ {
                v.push(DEAD);
            }
            OBJS = Some(v);
        }
        OBJS.as_mut().unwrap()
    }
}

/// Number of live objects and the free-slot hint (issue #25). Previously every
/// create did `reserve_one_obj()`'s `all(|e| e.live)` scan plus a from-0 scan
/// for the first dead slot -> O(N^2) across N creations (30k cycles per Frame
/// at 5000 live frames). Now: live count decides growth in O(1), and
/// `FreeObjSlots` scans from the hint; destroy/reset moves the hint back.
static mut LIVE_OBJS: usize = 0;
static mut OBJ_HINT: usize = 0;

/// Ensure the object table has at least one dead slot, growing it (doubling)
/// when every slot is live (O(1) via LIVE_OBJS; no full-table scan).
fn reserve_one_obj() {
    let len = objs().len();
    if unsafe { LIVE_OBJS } >= len {
        let n = len * 2;
        reserve_objs(n.max(MAX_OBJ));
    }
}

/// Mark object slot `i` dead and let future allocations reuse it.
fn free_obj_slot(i: usize) {
    unsafe {
        if (*objs())[i].live {
            (*objs())[i].live = false;
            if LIVE_OBJS > 0 { LIVE_OBJS -= 1; }
        }
        if i < OBJ_HINT { OBJ_HINT = i; }
    }
}

/// Iterator over dead object-table slots starting at the hint. Each yielded
/// slot is marked live and counted; callers overwrite the entry with the new
/// object. Stops after one full pass (the table is guaranteed to have at least
/// one dead slot after reserve_one_obj()).
struct FreeObjSlots { idx: usize, end: usize }
impl FreeObjSlots {
    fn new() -> Self {
        let len = objs().len();
        FreeObjSlots { idx: unsafe { OBJ_HINT }, end: len }
    }
}
impl Iterator for FreeObjSlots {
    type Item = usize;
    fn next(&mut self) -> Option<usize> {
        unsafe {
            let v = objs();
            while self.idx < self.end && self.idx < v.len() {
                let i = self.idx;
                self.idx += 1;
                if !v[i].live {
                    // Leave live=false: the caller body guards on that and then
                    // overwrites the whole Entry with live=true. Count it now and
                    // advance the hint so the next allocation starts past it.
                    LIVE_OBJS += 1;
                    OBJ_HINT = self.idx;
                    return Some(i);
                }
            }
            None
        }
    }
}
fn reserve_objs(n: usize) {
    let v = objs();
    if v.len() < n {
        let mut newlen = v.len().max(MAX_OBJ);
        while newlen < n {
            newlen *= 2;
        }
        v.resize(newlen, DEAD);
    }
    let ub = ubits();
    if ub.len() < v.len() {
        ub.resize_with(v.len(), alloc::vec::Vec::new);
    }
    let rf = rframes();
    if rf.len() < v.len() {
        rf.resize_with(v.len(), alloc::vec::Vec::new);
    }
    let eq = epq();
    if eq.len() < v.len() {
        eq.resize(v.len(), core::ptr::null_mut());
    }
}

/// Allocation bitmap for untyped objects (which of their pages have been carved
/// into typed objects). Indexed by object slot; 4×u64 = up to 256 pages, matching
/// the untyped page limit. Bit set = page already retyped (so a second retype of
/// the same offset is refused — no overlapping typed objects). This is the core of
/// a retype-on-demand model: the untyped tracks its own subdivision.
/// Per-untyped page bitmap, DYNAMICALLY sized to the region's page count (one bit
/// per 4 KiB page). No fixed upper bound: a 512 MiB untyped gets a 131072-bit map.
static mut UNTYPED_BITS: Option<alloc::vec::Vec<alloc::vec::Vec<u64>>> = None;

/// Per-object endpoint wait-queue POINTERS (parallel to `objs()`): only
/// Endpoint objects own a queue. Each Endpoint's wait queue (two 64-entry
/// WaitQs, ~1 KiB) is allocated individually on the kernel heap when the
/// Endpoint object is created and freed when it is destroyed; the side table
/// itself is just one pointer per object-table slot (8 bytes). This replaces
/// the former static `EPS[1024]` array AND the earlier `Vec<Endpoint>` side
/// table, whose resize needed a single multi-MB physically-contiguous heap
/// allocation once the object table grew past 512 slots — under memory
/// fragmentation that allocation failed and `Vec::resize` panicked with
/// "allocation failed" (issue #22). Endpoints are still bounded only by
/// memory (seL4: endpoint objects retyped from untyped), not by MAX_EP.
static mut EPQ: Option<alloc::vec::Vec<*mut crate::sched::Endpoint>> = None;

fn epq() -> &'static mut alloc::vec::Vec<*mut crate::sched::Endpoint> {
    unsafe {
        if EPQ.is_none() {
            let mut v = alloc::vec::Vec::with_capacity(MAX_OBJ);
            for _ in 0..MAX_OBJ { v.push(core::ptr::null_mut()); }
            EPQ = Some(v);
        }
        EPQ.as_mut().unwrap()
    }
}

/// Make sure the endpoint-pointer side table covers object index `i`.
fn ensure_epq(i: usize) -> bool {
    let q = epq();
    if q.len() <= i {
        let mut newlen = q.len().max(MAX_OBJ);
        while newlen <= i { newlen *= 2; }
        q.resize(newlen, core::ptr::null_mut());
    }
    true
}

/// Allocate a fresh Endpoint wait-queue object on the kernel heap. Returns
/// null if the allocator has no memory (caller fails object creation cleanly
/// instead of panicking).
fn alloc_ep_queue() -> *mut crate::sched::Endpoint {
    let layout = core::alloc::Layout::new::<crate::sched::Endpoint>();
    unsafe {
        let p = alloc::alloc::alloc(layout) as *mut crate::sched::Endpoint;
        if p.is_null() { return core::ptr::null_mut(); }
        core::ptr::write(p, crate::sched::Endpoint::new());
        p
    }
}

/// Free an Endpoint wait-queue object previously returned by alloc_ep_queue.
fn free_ep_queue(p: *mut crate::sched::Endpoint) {
    if p.is_null() { return; }
    unsafe {
        core::ptr::drop_in_place(p);
        alloc::alloc::dealloc(p as *mut u8, core::alloc::Layout::new::<crate::sched::Endpoint>());
    }
}

/// Per-object scatter frame lists. A SharedRegion may be backed by NON-contiguous
/// physical frames (issue #1: guest RAM is physically fragmented / has MMIO holes).
/// For such regions this holds the host-physical frame of each page in order; an
/// empty list means the region is one contiguous physical run (classic path).
static mut REGION_FRAMES: Option<alloc::vec::Vec<alloc::vec::Vec<u64>>> = None;

#[inline]
fn rframes() -> &'static mut alloc::vec::Vec<alloc::vec::Vec<u64>> {
    unsafe {
        if REGION_FRAMES.is_none() {
            let mut v = alloc::vec::Vec::with_capacity(MAX_OBJ);
            for _ in 0..MAX_OBJ { v.push(alloc::vec::Vec::new()); }
            REGION_FRAMES = Some(v);
        }
        REGION_FRAMES.as_mut().unwrap()
    }
}


#[inline]
fn ubits() -> &'static mut alloc::vec::Vec<alloc::vec::Vec<u64>> {
    unsafe {
        if UNTYPED_BITS.is_none() {
            let mut v = alloc::vec::Vec::with_capacity(MAX_OBJ);
            for _ in 0..MAX_OBJ { v.push(alloc::vec::Vec::new()); }
            UNTYPED_BITS = Some(v);
        }
        UNTYPED_BITS.as_mut().unwrap()
    }
}

/// Object ids live in a high range so they never collide with the small
/// endpoint indices (1, 3, 10, 11) used directly as `ObjKind::Endpoint(n)`.
const OBJ_ID_BASE: u64 = 0x1000_0000;
/// Monotonic SharedRegion VA-slot allocator (never reused). Region VAs are
/// REGION_VA_BASE + va_slot*stride; using a fresh slot per region prevents two
/// regions from ever sharing a VA (the old `id & 0xffff` scheme collided when an
/// object-table index was reused, giving a live region the dead region's VA).
static mut NEXT_VA_SLOT: u32 = 1; // 0 reserved as "none"
/// Recycled region VA slots. Sv39 (riscv64) has a 256 GiB user VA window and a
/// 256 MiB region stride, so only ~384 distinct slots exist; a monotonic,
/// never-reused allocator ran past the Sv39 canonical limit (VA 0x40_0000_0000)
/// in concurrent fs clients that create/destroy a SharedBuffer per read. Slots
/// are returned on destroy AFTER unmap_frame_everywhere cleared the PTEs.
static mut FREE_VA_SLOTS: Option<alloc::vec::Vec<u32>> = None;
fn alloc_va_slot() -> u32 {
    unsafe {
        if FREE_VA_SLOTS.is_none() { FREE_VA_SLOTS = Some(alloc::vec::Vec::new()); }
        if let Some(f) = FREE_VA_SLOTS.as_mut() {
            if let Some(v) = f.pop() { return v; }
        }
        let v = NEXT_VA_SLOT; NEXT_VA_SLOT = NEXT_VA_SLOT.wrapping_add(1);
        v
    }
}
fn free_va_slot(v: u32) {
    if v == 0 { return; }
    unsafe {
        if FREE_VA_SLOTS.is_none() { FREE_VA_SLOTS = Some(alloc::vec::Vec::new()); }
        if let Some(f) = FREE_VA_SLOTS.as_mut() { f.push(v); }
    }
}
/// The unique VA slot of a live SharedPage (used by PAGE_MAP).
pub fn shared_va_slot(id: u64) -> Option<u32> {
    let i = idx(id)?;
    unsafe {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::SharedPage {
            Some((*objs())[i].va_slot)
        } else { None }
    }
}

/// The unique VA slot of a live SharedRegion (used by the mapping code).
pub fn region_va_slot(id: u64) -> Option<u32> {
    let i = idx(id)?;
    unsafe {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::SharedRegion {
            Some((*objs())[i].va_slot)
        } else { None }
    }
}

/// Create a new object of `ty`; returns its object id (used in `ObjKind`).
/// A SharedPage allocates and owns one physical frame here.
pub fn create(ty: ObjType) -> Option<u64> {
    match ty {
        ObjType::Frame => {
            // A fresh zeroed 4 KiB Frame owned by this object (freed on destroy).
            let f = pmm::alloc_frame()?;
            unsafe { core::ptr::write_bytes(f as *mut u8, 0, pmm::FRAME_SIZE) };
            unsafe {
                reserve_one_obj();
                for i in FreeObjSlots::new() {
                    if !(*objs())[i].live {
                        (*objs())[i] = Entry {
                            live: true, ty: ObjType::Frame, frame: f, mmio_base: 0, mmio_len: 0,
                            pending: 0, waiter: -1, bound_tcb: -1, irq: 255, from_untyped: false,
                            tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0,
                            frame_refs: 0, frame_size: 4096, tlb_gen: 0, va_slot: 0, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                        return Some(OBJ_ID_BASE + (i as u64) + 1);
                    }
                }
            }
            pmm::free_frame(f);
            None
        }
        ObjType::VSpace => {
            // A fresh page-table root (destroy frees the tables via free_user_space).
            let root = crate::arch::new_kernel_space();
            unsafe {
                reserve_one_obj();
                for i in FreeObjSlots::new() {
                    if !(*objs())[i].live {
                        (*objs())[i] = Entry {
                            live: true, ty: ObjType::VSpace, frame: 0, mmio_base: root, mmio_len: 0,
                            pending: 0, waiter: -1, bound_tcb: -1, irq: 255, from_untyped: false,
                            tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0,
                            frame_refs: 0, frame_size: 4096, tlb_gen: 0, va_slot: 0, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                        return Some(OBJ_ID_BASE + (i as u64) + 1);
                    }
                }
            }
            None
        }
        ObjType::Reply => {
            // A Reply object is pure metadata (no physical frame): caller tid and
            // call sequence are filled by TCB_SaveCaller.
            create_full(ObjType::Reply, 0, 0)
        }
        ObjType::IrqHandler => create_full(ObjType::IrqHandler, 0, 0),
        ObjType::PageTable => {
            let frame = crate::pagetable::alloc_table_frame()?;
            unsafe {
                reserve_one_obj();
                for i in FreeObjSlots::new() {
                    if !(*objs())[i].live {
                        (*objs())[i] = Entry {
                            live: true, ty: ObjType::PageTable, frame, mmio_base: 0, mmio_len: 0,
                            pending: 0, waiter: -1, bound_tcb: -1, irq: 255, from_untyped: false,
                            tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0,
                            frame_refs: 0, frame_size: 4096, tlb_gen: 0, va_slot: 0, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                        return Some(OBJ_ID_BASE + (i as u64) + 1);
                    }
                }
            }
            pmm::free_frame(frame);
            None
        }
        ObjType::Iommu => {
            let root = crate::vmm::iommu_create()?;
            unsafe {
                reserve_one_obj();
                for i in FreeObjSlots::new() {
                    if !(*objs())[i].live {
                        (*objs())[i] = Entry {
                            live: true, ty: ObjType::Iommu, frame: root, mmio_base: 0, mmio_len: 0,
                            pending: 0, waiter: -1, bound_tcb: -1, irq: 255, from_untyped: false,
                            tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0,
                            frame_refs: 0, frame_size: 4096, tlb_gen: 0, va_slot: 0, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                        return Some(OBJ_ID_BASE + (i as u64) + 1);
                    }
                }
            }
            crate::vmm::iommu_destroy(root);
            None
        }
        ObjType::Ept => {
            // EPT root table: a zeroed PMM frame; lower tables are allocated
            // on demand by ept::map. Freed by destroy() (ept::destroy_root).
            let root = crate::vmm::ept_create()?;
            unsafe {
                reserve_one_obj();
                for i in FreeObjSlots::new() {
                    if !(*objs())[i].live {
                        (*objs())[i] = Entry {
                            live: true, ty: ObjType::Ept, frame: root, mmio_base: 0, mmio_len: 0,
                            pending: 0, waiter: -1, bound_tcb: -1, irq: 255, from_untyped: false,
                            tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0,
                            frame_refs: 0, frame_size: 4096, tlb_gen: 0, va_slot: 0, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                        return Some(OBJ_ID_BASE + (i as u64) + 1);
                    }
                }
            }
            crate::vmm::ept_destroy(root);
            None
        }
        ObjType::CNode => {
            // A CNode owns a heap-allocated capability table (seL4 CNode).
            if let Some(id) = create_full(ObjType::CNode, 0, 0) {
                if let Some(i) = idx(id) {
                    let t = alloc::boxed::Box::new(crate::cap::CapTable::new());
                    let ptr = alloc::boxed::Box::into_raw(t);
                    unsafe { (*objs())[i].cnode = ptr; }
                    return Some(id);
                }
                let _ = destroy(id);
                return None;
            }
            None
        }
        _ => create_full(ty, 0, 0),
    }
}

/// Create a Vcpu object (VMX). The kernel-side Vcpu handle is stored in the
/// object Entry's `mmio_base` (unused for Vcpu); `vcpu_handle(id)` retrieves it.
pub fn create_vcpu() -> Option<u64> {
    let h = crate::vmm::create()?;
    let _bkl = crate::sync::BKL.lock();
    unsafe {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                (*objs())[i] = Entry {
                    live: true, ty: ObjType::Vcpu, frame: 0, mmio_base: h, mmio_len: 0,
                    pending: 0, waiter: -1, bound_tcb: -1, irq: 255, from_untyped: false,
                    tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0, frame_refs: 0, frame_size: 4096, tlb_gen: 0, va_slot: 0, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    None
}

/// The kernel Vcpu handle behind a Vcpu object id.
pub fn vcpu_handle(id: u64) -> Option<u64> {
    match idx(id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Vcpu {
                Some((*objs())[i].mmio_base)
            } else { None }
        },
        None => None,
    }
}

/// Create a notification object; returns its id.
pub fn create_notification() -> Option<u64> {
    let id = create(ObjType::Notification)?;
    Some(id)
}

/// Leaf lock serializing notification `pending`/`waiter`/`bound_tcb` access.
/// Callers may hold SCHED/BKL while taking it (lock order: SCHED/BKL ->
/// NOTIFY); it never takes any other lock, so it cannot deadlock. Without it,
/// `pending |= bits` in notify_bits and `let p = pending; pending = 0` in
/// try_consume are unlocked read-modify-writes: on SMP a parent polling
/// NOTIFY_TRY can clear a bit the event source just set, or race a signal from
/// another core (lost wakeup / lost notification).
static NOTIFY_LOCK: crate::sync::SpinLock = crate::sync::SpinLock::new();

fn entry(id: u64) -> Option<&'static mut Entry> {
    let i = idx(id)?;
    unsafe {
        if (*objs())[i].live {
            Some(&mut (*objs())[i])
        } else {
            None
        }
    }
}

/// Signal a notification with bit `bits` (seL4-style: bits OR into the pending
/// word). Defaults to bit 0 for IRQ/tick signalling. Returns the waiter to wake.
pub fn notify_bits(id: u64, bits: u64) -> Option<usize> {
    let _l = NOTIFY_LOCK.lock();
    let e = entry(id)?;
    if e.ty != ObjType::Notification {
        return None;
    }
    // OR the new bits into the pending word; they accumulate until consumed.
    e.pending |= bits;
    if e.waiter >= 0 {
        // Wake the waiter; the wait will atomically take the whole pending word.
        let w = e.waiter as usize;
        e.waiter = -1;
        return Some(w);
    }
    // Bound-TCB notification (seL4 Notification_Bind): a signal wakes the bound
    // TCB directly even if it registered no waiter (the pending bits stay set
    // for the task to consume on its next wait/notify_try).
    if e.bound_tcb >= 0 {
        let w = e.bound_tcb as usize;
        return Some(w);
    }
    None
}

/// Bind (or unbind, tid < 0) a TCB to a Notification object.
pub fn bind_notification_tcb(notif_id: u64, tid: i16) -> bool {
    let _l = NOTIFY_LOCK.lock();
    match entry(notif_id) {
        Some(e) if e.ty == ObjType::Notification => {
            // seL4 TCB_BindNotification: a TCB has at most ONE bound
            // notification. Binding this notification to `tid` first unbinds any
            // other notification currently bound to `tid` (and a notification is
            // bound to at most one TCB, which the single bound_tcb field already
            // enforces per notification).
            if tid >= 0 {
                unsafe {
                    for i in 0..objs().len() {
                        if (*objs())[i].live && (*objs())[i].ty == ObjType::Notification
                            && (*objs())[i].bound_tcb == tid
                            && OBJ_ID_BASE + (i as u64) + 1 != notif_id
                        {
                            (*objs())[i].bound_tcb = -1;
                        }
                    }
                }
            }
            e.bound_tcb = tid;
            true
        }
        _ => false,
    }
}

/// The notification currently bound to TCB `tid` (if any) — diagnostic/invariant.
pub fn notification_bound_to(tid: i16) -> Option<u64> {
    if tid < 0 { return None; }
    let _l = NOTIFY_LOCK.lock();
    unsafe {
        for i in 0..objs().len() {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Notification
                && (*objs())[i].bound_tcb == tid
            {
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    None
}

/// Signal bit 0 (the default notification bit).
pub fn notify(id: u64) -> Option<usize> {
    notify_bits(id, 1)
}

/// Atomically take (return + clear) the pending signal word (non-blocking).
pub fn try_consume(id: u64) -> Option<u64> {
    let _l = NOTIFY_LOCK.lock();
    if let Some(e) = entry(id) {
        if e.ty == ObjType::Notification {
            let p = e.pending;
            e.pending = 0;
            return Some(p);
        }
    }
    None
}

/// Like `try_consume`, but only returns Some when at least one bit was pending
/// (so a blocking wait blocks when nothing is signalled yet).
pub fn try_consume_nonzero(id: u64) -> Option<u64> {
    let _l = NOTIFY_LOCK.lock();
    if let Some(e) = entry(id) {
        if e.ty == ObjType::Notification && e.pending != 0 {
            let p = e.pending;
            e.pending = 0;
            return Some(p);
        }
    }
    None
}

/// Create an IRQHandler object for IRQ line `irq` (seL4 IRQControl_Get).
pub fn create_irq_handler(irq: u8) -> Option<u64> {
    let id = create(ObjType::IrqHandler)?;
    let i = idx(id)?;
    unsafe {
        (*objs())[i].irq = irq;
        (*objs())[i].waiter = -1;
        (*objs())[i].bound_tcb = -1;
    }
    Some(id)
}

/// The IRQ line an IRQHandler object controls (255 if not a live handler).
pub fn irq_of_handler(id: u64) -> u8 {
    match idx(id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::IrqHandler { (*objs())[i].irq } else { 255 }
        },
        None => 255,
    }
}

/// Bind a Notification object to the IRQ line of an IRQHandler object (seL4
/// IRQHandler_SetNotification — the handler capability authorizes the binding).
/// Any previous notification on that IRQ is detached; returns true on success.
pub fn bind_irq_via_handler(handler_id: u64, notif_id: u64) -> bool {
    let irq = irq_of_handler(handler_id);
    if irq == 255 { return false; }
    match idx(notif_id) {
        Some(ni) => unsafe {
            if !(*objs())[ni].live || (*objs())[ni].ty != ObjType::Notification { return false; }
            // Detach any other notification already bound to this IRQ.
            for i in 0..objs().len() {
                if i != ni && (*objs())[i].live && (*objs())[i].ty == ObjType::Notification
                    && (*objs())[i].irq == irq
                {
                    (*objs())[i].irq = 255;
                }
            }
            (*objs())[ni].irq = irq;
            true
        },
        None => false,
    }
}

/// Unbind a Notification from its IRQ (seL4 IRQHandler_UnbindNotification).
pub fn unbind_notification_irq(notif_id: u64) -> bool {
    match idx(notif_id) {
        Some(ni) => unsafe {
            if (*objs())[ni].live && (*objs())[ni].ty == ObjType::Notification {
                (*objs())[ni].irq = 255;
                true
            } else { false }
        },
        None => false,
    }
}

/// Atomically either consume pending bits (return Some(bits)) or register `tid`
/// as the waiter (-1 on no pending). Both happen under NOTIFY_LOCK, closing the
/// lost-wakeup race where a signal arriving between `try_consume_nonzero` and
/// `set_waiter` set pending without a waiter (the waiter then blocked forever
/// until another signal arrived). Returns None if the object is not a live
/// Notification.
pub fn wait_or_consume(id: u64, tid: i16) -> Option<u64> {
    let _l = NOTIFY_LOCK.lock();
    let e = entry(id)?;
    if e.ty != ObjType::Notification { return None; }
    if e.pending != 0 {
        let p = e.pending;
        e.pending = 0;
        // We consumed bits, so we will not block; make sure no stale waiter is
        // left behind for this task.
        if e.waiter == tid { e.waiter = -1; }
        return Some(p);
    }
    e.waiter = tid;
    Some(0)
}

/// Register `tid` as the waiter (-1 to clear). Used when blocking on notify.
pub fn set_waiter(id: u64, tid: i16) {
    let _l = NOTIFY_LOCK.lock();
    if let Some(e) = entry(id) {
        if e.ty == ObjType::Notification {
            e.waiter = tid;
        }
    }
}

/// Clear the registered waiter if it is still `tid` (a task that woke
/// spuriously / was killed must not leave a stale waiter registered).
pub fn clear_waiter_if(id: u64, tid: i16) {
    let _l = NOTIFY_LOCK.lock();
    if let Some(e) = entry(id) {
        if e.ty == ObjType::Notification && e.waiter == tid {
            e.waiter = -1;
        }
    }
}

/// Bind IRQ `irq` to notification `id`. Returns true on success.
/// Find the notification object bound to `irq` (for IRQ delivery in the kernel).
pub fn notification_for_irq(irq: u8) -> Option<u64> {
    unsafe {
        for i in 0..objs().len() {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Notification && (*objs())[i].irq == irq {
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    None
}

/// Create an untyped memory region of `pages` frames (seL4-style); returns its id.
/// The holder can carve frames out of it with `untyped_retype_frame`.
/// Upper bound (in pages) for a single allocation: it can never exceed the whole
/// managed physical RAM. This replaces the old hard-coded 262144-page (1 GiB) cap,
/// so with the dynamic PMM a single untyped/region may now span all of RAM.
#[inline]
fn max_alloc_pages() -> usize {
    (pmm::ram_top() / pmm::FRAME_SIZE as u64) as usize
}

pub fn create_untyped(pages: usize) -> Option<u64> {
    if pages == 0 || pages > max_alloc_pages() {
        return None;
    }
    // seL4-style untyped alignment: a power-of-two-sized untyped is itself
    // aligned to its size (up to 16 MiB, so a 512-page = 2 MiB untyped starts on
    // a 2 MiB boundary and can back 2 MiB large Frame objects). Non-power-of-two
    // sizes stay 4 KiB aligned.
    let align = if pages.is_power_of_two() && pages <= 4096 {
        (pages as u64) * pmm::FRAME_SIZE as u64
    } else {
        pmm::FRAME_SIZE as u64
    };
    let base = pmm::alloc_contiguous_aligned(pages, align)?;
    if base == 0 {
        return None;
    }
    unsafe { core::ptr::write_bytes(base as *mut u8, 0, pages * pmm::FRAME_SIZE) };
    unsafe {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                (*ubits())[i] = alloc::vec![0u64; (pages + 63) / 64];
                (*objs())[i] = Entry {
                    live: true,
                    ty: ObjType::Untyped,
                    frame: base,
                    mmio_base: 0,
                    mmio_len: (pages * pmm::FRAME_SIZE) as u64,
                    pending: 0,
                    waiter: -1, bound_tcb: -1,
                    irq: 255,
                    from_untyped: false,
                    tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0, frame_refs: 0, frame_size: 4096, tlb_gen: 0, va_slot: 0, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    None
}

/// The boot untyped: the single Untyped object covering all RAM the kernel
/// gives to the root task at boot (seL4: all memory comes from untyped caps).
static mut BOOT_UNTYPED_ID: u64 = 0;

/// Create the boot untyped over the physical range `[base, base + bytes)` which
/// the caller has ALREADY claimed from the PMM (pmm::take_run). The kernel's
/// own PMM pool is the complement of this range. Returns the object id.
pub fn create_boot_untyped(base: u64, bytes: u64) -> Option<u64> {
    crate::pmm::set_boot_untyped_range(base, bytes);
    if base == 0 || bytes == 0 || bytes % pmm::FRAME_SIZE as u64 != 0 { return None; }
    let pages = (bytes / pmm::FRAME_SIZE as u64) as usize;
    unsafe {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                (*ubits())[i] = alloc::vec![0u64; (pages + 63) / 64];
                (*objs())[i] = Entry {
                    live: true,
                    ty: ObjType::Untyped,
                    frame: base,
                    mmio_base: 0,
                    mmio_len: bytes,
                    pending: 0,
                    waiter: -1, bound_tcb: -1,
                    irq: 255,
                    from_untyped: false,
                    tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0, frame_refs: 0, frame_size: 4096, tlb_gen: 0, va_slot: 0, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                let id = OBJ_ID_BASE + (i as u64) + 1;
                BOOT_UNTYPED_ID = id;
                return Some(id);
            }
        }
    }
    None
}

/// Object id of the boot untyped (0 before boot_init_untyped runs).
pub fn boot_untyped_id() -> u64 { unsafe { BOOT_UNTYPED_ID } }

/// (base, total bytes) of an untyped region, or None.
pub fn untyped_info(id: u64) -> Option<(u64, u64)> {
    match idx(id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Untyped {
                Some(((*objs())[i].frame, (*objs())[i].mmio_len))
            } else {
                None
            }
        },
        None => None,
    }
}

/// Supported Frame object sizes (seL4-sized frames): 4 KiB, 2 MiB, 1 GiB.
pub const FRAME_SIZE_SMALL: u64 = 4096;
pub const FRAME_SIZE_LARGE: u64 = 0x20_0000;
pub const FRAME_SIZE_HUGE: u64 = 0x4000_0000;

/// Carve a single 4 KiB Frame out of the untyped region `untyped_id` at byte
/// `offset`.
pub fn untyped_retype_frame(untyped_id: u64, offset: u64) -> Option<u64> {
    untyped_retype_frame_sized(untyped_id, offset, FRAME_SIZE_SMALL)
}

/// Carve a Frame of `size` bytes (4096, 2 MiB, 1 GiB) out of the untyped region
/// `untyped_id` at byte `offset` (aligned to `size`, within the region). All
/// pages of the frame are marked as subdivided in the untyped bitmap; the
/// physical base must be aligned to `size` (the untyped base is page-aligned, so
/// we verify the resulting physical address alignment as well).
pub fn untyped_retype_frame_sized(untyped_id: u64, offset: u64, size: u64) -> Option<u64> {
    if size != FRAME_SIZE_SMALL && size != FRAME_SIZE_LARGE && size != FRAME_SIZE_HUGE {
        return None;
    }
    let (base, len) = untyped_info(untyped_id)?;
    if offset % size != 0 || offset + size > len {
        return None;
    }
    let phys = base + offset;
    if phys % size != 0 {
        return None; // hardware requires a leaf's PA aligned to its size
    }
    let uidx = idx(untyped_id)?;
    let first_page = (offset / pmm::FRAME_SIZE as u64) as usize;
    let npages = (size / pmm::FRAME_SIZE as u64) as usize;
    // Retype-on-demand: refuse to carve pages already subdivided (no overlap).
    unsafe {
        for p in 0..npages {
            let pg = first_page + p;
            if pg / 64 >= (*ubits())[uidx].len() || ((*ubits())[uidx][pg / 64] >> (pg % 64)) & 1 != 0 {
                return None;
            }
        }
        for p in 0..npages {
            let pg = first_page + p;
            (*ubits())[uidx][pg / 64] |= 1 << (pg % 64);
        }
        // seL4 retype clearing: zero the whole frame so no stale data from a
        // previous owner is readable by the new capability holder.
        core::ptr::write_bytes(phys as *mut u8, 0, size as usize);
    }
    unsafe {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                (*objs())[i] = Entry {
                    live: true,
                    ty: ObjType::Frame,
                    frame: phys,
                    mmio_base: 0,
                    mmio_len: 0,
                    pending: 0,
                    waiter: -1, bound_tcb: -1,
                    irq: 255,
                    from_untyped: true,
                    tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0, frame_refs: 0, frame_size: size, tlb_gen: 0, va_slot: 0, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    None
}

/// Size in bytes of a Frame object (4096 for non-Frame / unknown).
pub fn frame_size(id: u64) -> u64 {
    match idx(id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Frame {
                let sz = (*objs())[i].frame_size;
                if sz == 0 { FRAME_SIZE_SMALL } else { sz }
            } else { FRAME_SIZE_SMALL }
        },
        None => FRAME_SIZE_SMALL,
    }
}

/// (physical base) of a Frame object, or None.
pub fn frame_info(id: u64) -> Option<u64> {
    match idx(id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Frame {
                Some((*objs())[i].frame)
            } else {
                None
            }
        },
        None => None,
    }
}

/// Carve a contiguous SharedRegion of `pages` pages from untyped `untyped_id` at
/// byte `offset`. Returns the region object id. The region aliases the untyped's
/// physical memory (like a Frame); it doesn't own it.
pub fn untyped_retype_region(untyped_id: u64, offset: u64, pages: usize) -> Option<u64> {
    let (base, len) = untyped_info(untyped_id)?;
    let bytes = (pages * pmm::FRAME_SIZE) as u64;
    if pages == 0
        || offset % pmm::FRAME_SIZE as u64 != 0
        || offset + bytes > len
    {
        return None;
    }
    let uidx = idx(untyped_id)?;
    let first = (offset / pmm::FRAME_SIZE as u64) as usize;
    // Reserve all `pages` pages; refuse if any is already subdivided.
    unsafe {
        for p in 0..pages {
            let pg = first + p;
            if pg / 64 >= (*ubits())[uidx].len() || ((*ubits())[uidx][pg / 64] >> (pg % 64)) & 1 != 0 {
                return None;
            }
        }
        for p in 0..pages {
            let pg = first + p;
            (*ubits())[uidx][pg / 64] |= 1 << (pg % 64);
        }
    }
    let phys = base + offset;
    unsafe { core::ptr::write_bytes(phys as *mut u8, 0, bytes as usize) };
    unsafe {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                (*objs())[i] = Entry {
                    live: true,
                    ty: ObjType::SharedRegion,
                    frame: phys,
                    mmio_base: 0,
                    mmio_len: bytes,
                    pending: 0,
                    waiter: -1, bound_tcb: -1,
                    irq: 255,
                    from_untyped: true,
                    tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0, frame_refs: 0, frame_size: 0, tlb_gen: 0, va_slot: alloc_va_slot(), reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    None
}

/// Kernel boot untyped pool (the root task's memory). The kernel, acting as the
/// seL4/Genode root task, carves its boot-internal image regions from this pool
/// instead of calling the allocator directly — so boot allocation is
/// untyped-backed (like a root task's untyped). A bump pointer hands out
/// sub-ranges; the pool is permanent (root-task untyped is never freed).
static mut BOOT_UNTYPED_BASE: u64 = 0;
static mut BOOT_UNTYPED_OFF: u64 = 0;
static mut BOOT_UNTYPED_LEN: u64 = 0;

/// Initialise the boot untyped pool with `pages` pages (called once at boot).
pub fn init_boot_untyped(pages: usize) {
    if pages == 0 || pages > max_alloc_pages() {
        return;
    }
    if let Some(base) = pmm::alloc_contiguous(pages) {
        unsafe {
            BOOT_UNTYPED_BASE = base;
            BOOT_UNTYPED_OFF = 0;
            BOOT_UNTYPED_LEN = (pages * pmm::FRAME_SIZE) as u64;
        }
    }
}

/// Carve a contiguous region of `pages` pages from the boot untyped pool, if it
/// has room. Returns (phys_base, true) for a pool-carved region, or None if the
/// pool is exhausted/uninitialised (caller falls back to direct allocation).
fn carve_boot_untyped(pages: usize) -> Option<u64> {
    let need = (pages * pmm::FRAME_SIZE) as u64;
    unsafe {
        if BOOT_UNTYPED_BASE == 0 || BOOT_UNTYPED_OFF + need > BOOT_UNTYPED_LEN {
            return None;
        }
        let phys = BOOT_UNTYPED_BASE + BOOT_UNTYPED_OFF;
        BOOT_UNTYPED_OFF += need;
        Some(phys)
    }
}

/// Retype a page of the untyped as a first-class TCB object OR SchedContext. We
/// reserve one page's worth of the untyped bitmap (the object metadata itself
/// lives in the object table, like every kernel object; the untyped page is the
/// "backing store" seL4 consumes per TCB/SC).
fn retype_metadata_obj(untyped_id: u64, offset: u64, ty: ObjType) -> Option<u64> {
    let (base, len) = untyped_info(untyped_id)?;
    if offset % pmm::FRAME_SIZE as u64 != 0 || offset + pmm::FRAME_SIZE as u64 > len {
        return None;
    }
    let uidx = idx(untyped_id)?;
    let page = (offset / pmm::FRAME_SIZE as u64) as usize;
    unsafe {
        if page / 64 >= (*ubits())[uidx].len() || ((*ubits())[uidx][page / 64] >> (page % 64)) & 1 != 0 {
            return None;
        }
        (*ubits())[uidx][page / 64] |= 1 << (page % 64);
    }
    let phys = base + offset;
    // seL4: retype clears the object memory before handing it to the new owner,
    // so a page recycled from another security domain never leaks its old
    // contents (issue: untyped_retype previously left stale bytes readable).
    unsafe { core::ptr::write_bytes(phys as *mut u8, 0, pmm::FRAME_SIZE) };
    // A TCB object also owns its kernel stack, carved from the SAME untyped
    // right after the TCB page (seL4: the TCB's stack is part of the object's
    // untyped allocation). Reserve and zero the stack pages now.
    let mut kstack = 0u64;
    if ty == ObjType::Tcb {
        let kpages = (crate::sched::KSTACK + pmm::FRAME_SIZE - 1) / pmm::FRAME_SIZE;
        let first = page + 1;
        if first + kpages > (*ubits())[uidx].len() * 64 {
            return None;
        }
        unsafe {
            for p in 0..kpages {
                let pg = first + p;
                if pg / 64 >= (*ubits())[uidx].len()
                    || ((*ubits())[uidx][pg / 64] >> (pg % 64)) & 1 != 0
                {
                    return None;
                }
                (*ubits())[uidx][pg / 64] |= 1 << (pg % 64);
            }
        }
        kstack = base + offset + pmm::FRAME_SIZE as u64;
        unsafe {
            core::ptr::write_bytes(kstack as *mut u8, 0, kpages * pmm::FRAME_SIZE);
        }
    }
    unsafe {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                (*objs())[i] = Entry {
                    live: true,
                    ty,
                    frame: phys,
                    tcb_kstack: kstack,
                    mmio_base: 0,
                    mmio_len: 0,
                    pending: 0,
                    waiter: -1, bound_tcb: -1,
                    irq: 255,
                    from_untyped: true,
                    tcb_tid: -1, tcb_entry: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0, frame_refs: 0, frame_size: 4096, tlb_gen: 0, va_slot: 0, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    None
}

/// Retype an untyped page as a first-class TCB object (seL4 TCB).
pub fn untyped_retype_tcb(untyped_id: u64, offset: u64) -> Option<u64> {
    retype_metadata_obj(untyped_id, offset, ObjType::Tcb)
}

/// Retype an untyped page as a first-class SchedContext object (seL4 SchedContext).
pub fn untyped_retype_sched_context(untyped_id: u64, offset: u64) -> Option<u64> {
    retype_metadata_obj(untyped_id, offset, ObjType::SchedContext)
}

/// Set a TCB object's entry/stack (seL4 TCB_Configure).
pub fn tcb_configure(tcb_id: u64, entry: u64, stack: u64) -> bool {
    match idx(tcb_id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb {
                (*objs())[i].tcb_entry = entry;
                (*objs())[i].tcb_stack = stack;
                true
            } else { false }
        },
        None => false,
    }
}

/// Physical base of the kernel stack owned by a TCB object (0 if none).
pub fn tcb_kstack(tcb_id: u64) -> u64 {
    match idx(tcb_id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb { (*objs())[i].tcb_kstack } else { 0 }
        },
        None => 0,
    }
}

/// (entry, stack) of a configured TCB object.
pub fn tcb_config(tcb_id: u64) -> Option<(u64, u64)> {
    match idx(tcb_id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb {
                Some(((*objs())[i].tcb_entry, (*objs())[i].tcb_stack))
            } else { None }
        },
        None => None,
    }
}

/// Task tid bound to a Tcb object (-1 if unbound / not a Tcb).
pub fn tcb_bound_tid(tcb_id: u64) -> i16 {
    match idx(tcb_id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb { (*objs())[i].tcb_tid } else { -1 }
        },
        None => -1,
    }
}

/// Record the scheduler task id associated with a TCB object.
pub fn tcb_set_tid(tcb_id: u64, tid: i16) {
    if let Some(i) = idx(tcb_id) {
        unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb {
                (*objs())[i].tcb_tid = tid;
            }
        }
    }
}

/// Set a SchedContext object's budget/period (seL4 SC_Configure).
pub fn sc_configure(sc_id: u64, budget: u64, period: u64) -> bool {
    match idx(sc_id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext
                && (*objs())[i].sc_tcb < 0
            {
                (*objs())[i].sc_budget = budget;
                (*objs())[i].sc_period = period;
                (*objs())[i].sc_refill[0] = (budget, period);
                (*objs())[i].sc_refill_n = 1;
                true
            } else { false }
        },
        None => false,
    }
}

/// Append a (budget, period) refill to the SC object's refill list (seL4 MCS
/// refill list; SchedControl_Configure with multiple refills). Refused once the
/// SC is bound or when the list is full. The first refill comes from
/// sc_configure; a zero budget or period is refused.
pub fn sc_add_refill(sc_id: u64, budget: u64, period: u64) -> bool {
    if budget == 0 || period == 0 { return false; }
    match idx(sc_id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext
                && (*objs())[i].sc_tcb < 0
            {
                let n = (*objs())[i].sc_refill_n as usize;
                if n == 0 || n >= MAX_SC_REFILL { return false; }
                (*objs())[i].sc_refill[n] = (budget, period);
                (*objs())[i].sc_refill_n = (n + 1) as u8;
                true
            } else { false }
        },
        None => false,
    }
}

/// Refill list of a SchedContext object: `(entries, count)`. Entries beyond
/// `count` are zero.
pub fn sc_refills(sc_id: u64) -> Option<([(u64, u64); MAX_SC_REFILL], usize)> {
    match idx(sc_id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext {
                Some(((*objs())[i].sc_refill, (*objs())[i].sc_refill_n as usize))
            } else { None }
        },
        None => None,
    }
}

/// Is SC object `sc_id` still live? (Used by replenishment to detect a deleted
/// SC and fall back to the task's cached single budget/period.)
pub fn sc_live(sc_id: u64) -> bool {
    match idx(sc_id) {
        Some(i) => unsafe { (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext },
        None => false,
    }
}

/// Bind SC object `sc_id` to task `tid` (seL4 SchedContext_Bind). Refuses when
/// the SC is already bound to a different task.
pub fn sc_bind(sc_id: u64, tid: usize) -> bool {
    match idx(sc_id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext {
                let cur = (*objs())[i].sc_tcb;
                if cur >= 0 && cur as usize != tid { return false; }
                (*objs())[i].sc_tcb = tid as i16;
                true
            } else { false }
        },
        None => false,
    }
}
/// Release object back-pointers owned by a task that is dying (seL4 finalise):
/// the Tcb object bound to `tid` clears its tcb_tid (so the object may be
/// re-created/re-bound without pointing at a dead slot), the SC object bound
/// to `tid` is unbound (sc_tcb = -1, so the SC can be configured/bound again),
/// and notification objects bound to `tid` are unbound (a bound-TCB
/// notification must not wake a recycled task slot).
pub fn release_task_objects(tid: usize) {
    if tid == 0 || tid >= crate::sched::MAX_TASKS { return; }
    let t = tid as i16;
    unsafe {
        for i in 0..objs().len() {
            if !(*objs())[i].live { continue; }
            match (*objs())[i].ty {
                ObjType::Tcb => {
                    if (*objs())[i].tcb_tid == t { (*objs())[i].tcb_tid = -1; }
                }
                ObjType::SchedContext => {
                    if (*objs())[i].sc_tcb == t { (*objs())[i].sc_tcb = -1; }
                }
                ObjType::Notification => {
                    if (*objs())[i].bound_tcb == t { (*objs())[i].bound_tcb = -1; }
                    // A stale registered waiter on a dying task must be cleared:
                    // if the slot is later recycled and blocked elsewhere, a
                    // notification signal would otherwise spuriously wake it.
                    let _nl = NOTIFY_LOCK.lock();
                    if (*objs())[i].waiter == t { (*objs())[i].waiter = -1; }
                }
                _ => {}
            }
        }
    }
}

/// Unbind the SC object currently bound to `tid` (clear sc_tcb on any SC that
/// names `tid`). Returns the SC object id that was unbound, or 0.
pub fn sc_unbind_task(tid: usize) -> u64 {
    if tid == 0 || tid >= crate::sched::MAX_TASKS { return 0; }
    unsafe {
        for i in 0..objs().len() {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext
                && (*objs())[i].sc_tcb == tid as i16
            {
                (*objs())[i].sc_tcb = -1;
                return OBJ_ID_BASE + (i as u64) + 1;
            }
        }
    }
    0
}
/// Task tid an SC object is bound to (-1 = unbound / not an SC).
pub fn sc_bound_task(sc_id: u64) -> i16 {
    match idx(sc_id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext {
                (*objs())[i].sc_tcb
            } else { -1 }
        },
        None => -1,
    }
}

/// (budget, period) of a SchedContext object.
pub fn sc_config(sc_id: u64) -> Option<(u64, u64)> {
    match idx(sc_id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext {
                Some(((*objs())[i].sc_budget, (*objs())[i].sc_period))
            } else { None }
        },
        None => None,
    }
}

/// Retype a page of the untyped as a first-class VSpace object (seL4 VSpace): a
/// page-table root. The untyped page backs the object; the actual PML4 root is
/// allocated fresh (zero-filled) so the VSpace starts empty.
pub fn untyped_retype_vspace(untyped_id: u64, offset: u64) -> Option<u64> {
    // Reserve the untyped page (ownership accounting), then create the object.
    let (base, len) = untyped_info(untyped_id)?;
    if offset % pmm::FRAME_SIZE as u64 != 0 || offset + pmm::FRAME_SIZE as u64 > len {
        return None;
    }
    let uidx = idx(untyped_id)?;
    let page = (offset / pmm::FRAME_SIZE as u64) as usize;
    unsafe {
        if page / 64 >= (*ubits())[uidx].len() || ((*ubits())[uidx][page / 64] >> (page % 64)) & 1 != 0 {
            return None;
        }
        (*ubits())[uidx][page / 64] |= 1 << (page % 64);
    }
    // A new, zeroed page-table root for this VSpace (identity low map so kernel is
    // reachable if it's ever loaded; user mappings go above 1 GiB).
    let root = crate::arch::new_kernel_space();
    unsafe {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                (*objs())[i] = Entry {
                    live: true,
                    ty: ObjType::VSpace,
                    frame: base + offset, // the untyped page backing this object
                    mmio_base: root,      // the PML4 root physical address
                    mmio_len: 0,
                    pending: 0,
                    waiter: -1, bound_tcb: -1,
                    irq: 255,
                    from_untyped: true,
                    tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0, frame_refs: 0, frame_size: 4096, tlb_gen: 0, va_slot: 0, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    None
}

/// Retype a 4 KiB page of the untyped as a first-class Endpoint (seL4
/// Endpoint) or Notification object. The page is reserved in the untyped bitmap
/// and zeroed; destroying the object later clears the bitmap page again
/// (Untyped_Revoke / destroy reclaim path).
pub fn untyped_retype_pagetable(untyped_id: u64, offset: u64) -> Option<u64> {
    let (base, len) = untyped_info(untyped_id)?;
    if offset % pmm::FRAME_SIZE as u64 != 0 || offset + pmm::FRAME_SIZE as u64 > len { return None; }
    let uidx = idx(untyped_id)?;
    let page = (offset / pmm::FRAME_SIZE as u64) as usize;
    unsafe {
        if page / 64 >= (*ubits())[uidx].len() || ((*ubits())[uidx][page / 64] >> (page % 64)) & 1 != 0 { return None; }
        (*ubits())[uidx][page / 64] |= 1 << (page % 64);
    }
    let frame = crate::pagetable::alloc_table_frame()?;
    unsafe {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                (*objs())[i] = Entry {
                    live: true, ty: ObjType::PageTable, frame, mmio_base: 0, mmio_len: 0,
                    pending: 0, waiter: -1, bound_tcb: -1, irq: 255, from_untyped: true,
                    tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0,
                    frame_refs: 0, frame_size: 4096, tlb_gen: 0, va_slot: 0, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    pmm::free_frame(frame);
    None
}

pub fn untyped_retype_iommu(untyped_id: u64, offset: u64) -> Option<u64> {
    let (base, len) = untyped_info(untyped_id)?;
    if offset % pmm::FRAME_SIZE as u64 != 0 || offset + pmm::FRAME_SIZE as u64 > len { return None; }
    let uidx = idx(untyped_id)?;
    let page = (offset / pmm::FRAME_SIZE as u64) as usize;
    unsafe {
        if page / 64 >= (*ubits())[uidx].len() || ((*ubits())[uidx][page / 64] >> (page % 64)) & 1 != 0 { return None; }
        (*ubits())[uidx][page / 64] |= 1 << (page % 64);
    }
    let root = crate::vmm::iommu_create()?;
    unsafe {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                (*objs())[i] = Entry {
                    live: true, ty: ObjType::Iommu, frame: root, mmio_base: 0, mmio_len: 0,
                    pending: 0, waiter: -1, bound_tcb: -1, irq: 255, from_untyped: true,
                    tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0,
                    frame_refs: 0, frame_size: 4096, tlb_gen: 0, va_slot: 0, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    crate::vmm::iommu_destroy(root);
    None
}

pub fn untyped_retype_ept(untyped_id: u64, offset: u64) -> Option<u64> {
    // Reserve one untyped page as the Ept object's backing slot, then allocate
    // the EPT root table (like VSpace/NOTIF) from PMM.
    let (base, len) = untyped_info(untyped_id)?;
    if offset % pmm::FRAME_SIZE as u64 != 0 || offset + pmm::FRAME_SIZE as u64 > len { return None; }
    let uidx = idx(untyped_id)?;
    let page = (offset / pmm::FRAME_SIZE as u64) as usize;
    unsafe {
        if page / 64 >= (*ubits())[uidx].len() || ((*ubits())[uidx][page / 64] >> (page % 64)) & 1 != 0 { return None; }
        (*ubits())[uidx][page / 64] |= 1 << (page % 64);
    }
    let root = crate::vmm::ept_create()?;
    unsafe {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                (*objs())[i] = Entry {
                    live: true, ty: ObjType::Ept, frame: root, mmio_base: 0, mmio_len: 0,
                    pending: 0, waiter: -1, bound_tcb: -1, irq: 255, from_untyped: true,
                    tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0,
                    frame_refs: 0, frame_size: 4096, tlb_gen: 0, va_slot: 0, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    crate::vmm::ept_destroy(root);
    None
}

pub fn untyped_retype_ep_notif(untyped_id: u64, offset: u64, ty: ObjType) -> Option<u64> {
    if ty != ObjType::Endpoint && ty != ObjType::Notification
        && ty != ObjType::Reply && ty != ObjType::CNode
        && ty != ObjType::SharedPage && ty != ObjType::IrqHandler { return None; }
    let (base, len) = untyped_info(untyped_id)?;
    if offset % pmm::FRAME_SIZE as u64 != 0 || offset + pmm::FRAME_SIZE as u64 > len {
        return None;
    }
    let uidx = idx(untyped_id)?;
    let page = (offset / pmm::FRAME_SIZE as u64) as usize;
    unsafe {
        if page / 64 >= (*ubits())[uidx].len() || ((*ubits())[uidx][page / 64] >> (page % 64)) & 1 != 0 {
            return None;
        }
        (*ubits())[uidx][page / 64] |= 1 << (page % 64);
    }
    let phys = base + offset;
    unsafe { core::ptr::write_bytes(phys as *mut u8, 0, pmm::FRAME_SIZE) };
    unsafe {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                // SharedPage needs a unique user VA slot (same rule as create_full);
                // IrqHandler retyped from untyped defaults to IRQ line 0.
                let vslot = if ty == ObjType::SharedPage { alloc_va_slot() } else { 0 };
                let irq0 = if ty == ObjType::IrqHandler { 0u8 } else { 255u8 };
                (*objs())[i] = Entry {
                    live: true,
                    ty,
                    frame: phys,
                    mmio_base: 0,
                    mmio_len: 0,
                    pending: 0,
                    waiter: -1, bound_tcb: -1,
                    irq: irq0,
                    from_untyped: true,
                    tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0, frame_refs: 0, frame_size: 0, tlb_gen: 0, va_slot: vslot, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                if ty == ObjType::Endpoint {
                    if !ensure_epq(i) { free_obj_slot(i); return None; }
                    let q = alloc_ep_queue();
                    if q.is_null() { (*epq())[i] = core::ptr::null_mut(); free_obj_slot(i); return None; }
                    (*epq())[i] = q;
                }
                if ty == ObjType::CNode {
                    // A CNode owns a heap-allocated capability table (seL4 CNode).
                    let t = alloc::boxed::Box::new(crate::cap::CapTable::new());
                    let ptr = alloc::boxed::Box::into_raw(t);
                    (*objs())[i].cnode = ptr;
                }
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    None
}

/// Remove capability instance `root_id` and its whole derivation subtree from
/// every task's capability table (seL4 MDB revoke across CSpace trees). The
/// derivation tree is the `parent_id` chain on each `Cap`; we collect the
/// descendant id set with a fixpoint over the live tables, then clear those
/// caps in each table. Returns the total number of capabilities revoked.
pub fn revoke_cap_subtree(root_id: u64) -> usize {
    use alloc::vec::Vec;
    if root_id == 0 { return 0; }
    // Collect all descendant ids (including root_id). Iterate until no growth.
    let mut ids: Vec<u64> = Vec::new();
    ids.push(root_id);
    loop {
        let mut changed = false;
        // Scan every task capability table AND every CNode object table: a cap in
        // a CNode is a child of the same global derivation tree.
        for t in 0..crate::sched::MAX_TASKS {
            let caps = &crate::sched::task_ref(t).caps;
            let cap = caps.capacity();
            for s in 0..cap {
                if let Some(c) = caps.get(s) {
                    if c.kind == crate::cap::ObjKind::Empty { continue; }
                    if ids.contains(&c.id) { continue; }
                    if ids.contains(&c.parent_id) {
                        ids.push(c.id);
                        changed = true;
                    }
                }
            }
        }
        unsafe {
            for i in 0..objs().len() {
                let e = &(*objs())[i];
                if !e.live || e.ty != ObjType::CNode || e.cnode.is_null() { continue; }
                let caps = &*e.cnode;
                let cap = caps.capacity();
                for s in 0..cap {
                    if let Some(c) = caps.get(s) {
                        if c.kind == crate::cap::ObjKind::Empty { continue; }
                        if ids.contains(&c.id) { continue; }
                        if ids.contains(&c.parent_id) {
                            ids.push(c.id);
                            changed = true;
                        }
                    }
                }
            }
        }
        if !changed { break; }
        // Safety valve: bounded by total caps in the system, but guard against a
        // cyclic corruption.
        if ids.len() > 1_000_000 { break; }
    }
    let mut n = 0;
    let pred = |id: u64| ids.contains(&id);
    for t in 0..crate::sched::MAX_TASKS {
        let caps = &mut crate::sched::task_mut_ref(t).caps;
        n += caps.revoke_descendants(root_id, &pred);
    }
    // Also remove the descendants from every CNode object table.
    unsafe {
        for i in 0..objs().len() {
            let e = &mut (*objs())[i];
            if !e.live || e.ty != ObjType::CNode || e.cnode.is_null() { continue; }
            n += (*e.cnode).revoke_descendants(root_id, &pred);
        }
    }
    n
}

/// Per-root TLB generation + canonical PCID (ASID). A VSpace's PCID belongs to
/// the VSpace, not to a task (seL4: ASID is a property of the address space), so
/// every task sharing the same page-table root uses the same PCID. The
/// generation is bumped on EVERY map/unmap/protect (seL4-style: an address-space
/// modification always invalidates the TLB view of every core running it), and
/// `arch` flushes active mappings + sends a shootdown IPI to cores running the
/// space.
/// Per-VSpace record: (root, tlb_gen, pcid, tlbbitmap). `tlbbitmap` is seL4's
/// x86 TLB bitmap: a mask of the cores that currently have this VSpace loaded
/// (maintained on every context switch). A shootdown reads the mask directly
/// instead of scanning other cores' current task, eliminating the race where a
/// core switches into the VSpace between the scan and the IPI.
struct VSpaceInfo { root: u64, gen: u32, pcid: u16, tlbbitmap: u64 }
static mut VSPACE_GENS: Option<alloc::vec::Vec<VSpaceInfo>> = None;
/// Protects VSPACE_GENS: map/unmap/protect and context switches on several cores
/// touch it concurrently, and the Vec may reallocate. Held only for the short
/// table lookup/update — never across a shootdown or any lock the shootdown
/// path acquires.
static VSPACE_LOCK: crate::sync::SpinLock = crate::sync::SpinLock::new();
fn vspace_gens() -> &'static mut alloc::vec::Vec<VSpaceInfo> {
    unsafe {
        if VSPACE_GENS.is_none() { VSPACE_GENS = Some(alloc::vec::Vec::new()); }
        VSPACE_GENS.as_mut().unwrap()
    }
}
pub fn vspace_tlb_gen(root: u64) -> u32 {
    let _l = VSPACE_LOCK.lock();
    let v = vspace_gens();
    for e in v.iter() { if e.root == root { return e.gen; } }
    0
}
/// The canonical PCID for a VSpace root (allocated lazily, monotonic, never
/// reused). 0 means "no PCID" (CPU lacks PCID or pool exhausted).
pub fn vspace_pcid(root: u64) -> u16 {
    let _l = VSPACE_LOCK.lock();
    let v = vspace_gens();
    for e in v.iter() { if e.root == root { return e.pcid; } }
    let p = crate::sched::alloc_pcid();
    v.push(VSpaceInfo { root, gen: 0, pcid: p, tlbbitmap: 0 });
    p
}
/// A VSpace object was destroyed: drop its gen/PCID record (the PCID is never
/// reissued, so stale TLB entries under it remain unreachable).
pub fn forget_vspace(root: u64) {
    let _l = VSPACE_LOCK.lock();
    let v = vspace_gens();
    if let Some(pos) = v.iter().position(|e| e.root == root) { v.remove(pos); }
}
pub fn bump_vspace_tlb(root: u64) {
    let _l = VSPACE_LOCK.lock();
    let v = vspace_gens();
    for e in v.iter_mut() {
        if e.root == root { e.gen = e.gen.wrapping_add(1); return; }
    }
    v.push(VSpaceInfo { root, gen: 1, pcid: 0, tlbbitmap: 0 });
}
/// Record that core `core` now has VSpace `root` loaded (context switch in).
/// Also returns the VSpace's PCID (one lock acquisition for both).
pub fn vspace_switch_in(root: u64, core: usize) -> u16 {
    if root == 0 { return 0; }
    let _l = VSPACE_LOCK.lock();
    let v = vspace_gens();
    let bit = 1u64 << (core & 63);
    for e in v.iter_mut() {
        if e.root == root {
            e.tlbbitmap |= bit;
            return e.pcid;
        }
    }
    let p = crate::sched::alloc_pcid();
    v.push(VSpaceInfo { root, gen: 0, pcid: p, tlbbitmap: bit });
    p
}
/// Record that core `core` no longer has VSpace `root` loaded (context switch out).
pub fn vspace_switch_out(root: u64, core: usize) {
    if root == 0 { return; }
    let _l = VSPACE_LOCK.lock();
    let v = vspace_gens();
    let bit = 1u64 << (core & 63);
    for e in v.iter_mut() {
        if e.root == root { e.tlbbitmap &= !bit; return; }
    }
}
/// Current TLB-bitmap mask for VSpace `root` (cores with it loaded).
pub fn vspace_tlbbitmap(root: u64) -> u64 {
    let _l = VSPACE_LOCK.lock();
    let v = vspace_gens();
    for e in v.iter() { if e.root == root { return e.tlbbitmap; } }
    0
}
#[inline]
fn note_vspace_mutation(root: u64) {
    // Revocation/permission change or replacement of an existing mapping: MUST
    // be globally effective before the syscall returns (seL4: unmapping/protect
    // is synchronous across cores). Bump the generation, then flush locally and
    // wait for every core currently running this VSpace to acknowledge.
    bump_vspace_tlb(root);
    crate::sched::shootdown_vspace_sync(root, vspace_pcid(root));
}
#[inline]
fn note_vspace_fresh_map(root: u64) {
    // A mapping installed into a previously non-present slot is NOT visible in
    // any core's TLB (translations are only cached for present mappings). No
    // remote invalidation is required: just bump the generation so a core that
    // later switches into this VSpace refreshes its TLB. This removes the
    // per-page IPI storm when a supervisor materialises guest pages while the
    // guest runs on another core (issue #23).
    bump_vspace_tlb(root);
}

/// The PML4 root address of a VSpace object.
/// Set the level (0..3) of a PageTable object.
pub fn pagetable_set_level(id: u64, level: u64) -> bool {
    match idx(id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::PageTable {
                (*objs())[i].frame_size = level;
                true
            } else { false }
        },
        None => false,
    }
}

/// Level (0=root .. 3=PT) of a PageTable object; defaults to 3 (leaf PT)
/// when the object was not explicitly configured via PT_M_LEVEL.
pub fn pagetable_level(id: u64) -> Option<u64> {
    match idx(id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::PageTable {
                let l = (*objs())[i].frame_size & 0x7;
                Some(if l > 3 { 3 } else { l })
            } else { None }
        },
        None => None,
    }
}

/// Register a page-table page that the paging walker just allocated as a live
/// PageTable object (level 0=root..3=PT) so the kernel's implicit intermediate
/// tables are first-class PageTable objects in the object table (the
/// VSpace/PageTable split): ring 3 can look them up by physical address with
/// VSPACE_PT_CAP / PT_* methods, and the object is revoked when the VSpace is
/// destroyed. The VSpace still owns/frees the frame (borrowed flag set), so the
/// object does not free it on destroy.
pub fn register_pagetable_page(pa: u64, level: u64) -> Option<u64> {
    if pa == 0 || level > 3 { return None; }
    // The kernel's boot page tables are built before pmm::init on aarch64
    // (mmu_on runs before the PMM/heap exist): skip registration then, the
    // boot root is not a user VSpace anyway.
    if crate::pmm::ram_top() == 0 { return None; }
    // Reuse an existing object for the same page/level if already registered.
    unsafe {
        for i in 0..objs().len() {
            let e = &(*objs())[i];
            if e.live && e.ty == ObjType::PageTable && e.frame == pa
                && ((e.frame_size & 0x100) != 0) && ((e.frame_size & 0x7) == (level & 0x7)) {
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    create_pagetable_borrowed(pa, level)
}

/// Remove PageTable objects whose table page belongs to a VSpace being
/// destroyed (called from free_user_space before the frames are freed).
pub fn forget_pagetable_pages() {
    if crate::pmm::ram_top() == 0 { return; }
    unsafe {
        for i in 0..objs().len() {
            let e = &mut (*objs())[i];
            if e.live && e.ty == ObjType::PageTable && ((e.frame_size & 0x100) != 0) {
                e.live = false;
                e.ty = ObjType::Endpoint;
                e.frame = 0;
                e.frame_size = 0;
                if LIVE_OBJS > 0 { LIVE_OBJS -= 1; }
                if i < OBJ_HINT { OBJ_HINT = i; }
            }
        }
    }
}

/// Borrow an existing page-table page (owned by a VSpace) as a PageTable
/// object: `pa` is the table page, `level` 0..3. The object does not own the
/// page (destroying it will not free the frame; the VSpace still owns it).
pub fn create_pagetable_borrowed(pa: u64, level: u64) -> Option<u64> {
    if pa == 0 || level > 3 { return None; }
    unsafe {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                (*objs())[i] = Entry {
                    live: true, ty: ObjType::PageTable, frame: pa, mmio_base: 0, mmio_len: 0,
                    pending: 0, waiter: -1, bound_tcb: -1, irq: 255, from_untyped: false,
                    tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0,
                    frame_refs: 0, frame_size: 0x100 | (level & 0x7), tlb_gen: 0, va_slot: 0, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    None
}

/// Mark a PageTable object as borrowed (the VSpace owns its page now, so
/// destroying the PageTable cap must not free the frame).
pub fn mark_pagetable_borrowed(id: u64) {
    if let Some(i) = idx(id) {
        unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::PageTable {
                (*objs())[i].frame_size |= 0x100;
            }
        }
    }
}

/// True if a PageTable object borrows a VSpace-owned table page (destroy must
/// not free the frame).
pub fn pagetable_borrowed(id: u64) -> bool {
    match idx(id) {
        Some(i) => unsafe {
            (*objs())[i].live && (*objs())[i].ty == ObjType::PageTable && ((*objs())[i].frame_size & 0x100) != 0
        },
        None => false,
    }
}

/// Physical address of a PageTable object's table page.
pub fn pagetable_pa(id: u64) -> Option<u64> {
    match idx(id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::PageTable { Some((*objs())[i].frame) } else { None }
        },
        None => None,
    }
}

/// Physical address of an Iommu (DMA domain) object's root table.
pub fn iommu_root(id: u64) -> Option<u64> {
    match idx(id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Iommu { Some((*objs())[i].frame) } else { None }
        },
        None => None,
    }
}

/// Physical address of an Ept object's root table.
pub fn ept_root(id: u64) -> Option<u64> {
    match idx(id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Ept { Some((*objs())[i].frame) } else { None }
        },
        None => None,
    }
}

pub fn vspace_root(id: u64) -> Option<u64> {
    match idx(id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::VSpace {
                Some((*objs())[i].mmio_base)
            } else { None }
        },
        None => None,
    }
}

/// Map a Frame object's physical page into a VSpace at `vaddr` with explicit
/// arch-neutral permissions (map::READ|WRITE|USER). Returns true on success.
/// Set/clear a VSpace's explicit-pagetable mode: when set, VSpace_Map requires
/// the leaf page table (and intermediate tables) to have been installed by
/// ring 3 through PageTable objects (VSPACE_M_ATTACH_PT / PT_M_*); the kernel
/// no longer allocates intermediate tables implicitly for that VSpace.
pub fn vspace_set_explicit(vspace_id: u64, on: bool) -> bool {
    match idx(vspace_id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::VSpace {
                (*objs())[i].mmio_len = if on { 1 } else { 0 };
                true
            } else { false }
        },
        None => false,
    }
}

/// True when a VSpace is in explicit-pagetable mode.
pub fn vspace_is_explicit(vspace_id: u64) -> bool {
    match idx(vspace_id) {
        Some(i) => unsafe {
            (*objs())[i].live && (*objs())[i].ty == ObjType::VSpace && (*objs())[i].mmio_len == 1
        },
        None => false,
    }
}

pub fn vspace_map_rights(vspace_id: u64, frame_id: u64, vaddr: u64, perms: u64) -> bool {
    let root = match vspace_root(vspace_id) { Some(r) => r, None => return false };
    // Explicit mode: the leaf page table must already exist (installed by ring
    // 3 via VSPACE_M_ATTACH_PT / PageTable objects); refuse implicit allocation.
    if vspace_is_explicit(vspace_id) {
        let size = frame_size(frame_id);
        let leaf_level = if size == crate::object::FRAME_SIZE_SMALL { 3 } else { 2 };
        if crate::arch::pt_table_at(root, leaf_level, vaddr).is_none() { return false; }
    }
    let replacing = match vspace_map_one(root, frame_id, vaddr, perms) {
        Some(r) => r,
        None => return false,
    };
    if replacing { note_vspace_mutation(root); } else { note_vspace_fresh_map(root); }
    true
}

/// Map one Frame into raw VSpace root `root` without a TLB notification.
/// Returns Some(true) when an existing mapping of the same size was replaced
/// (caller must perform a synchronous shootdown), Some(false) for a fresh map
/// (generation bump only), or None on failure.
fn vspace_map_one(root: u64, frame_id: u64, vaddr: u64, perms: u64) -> Option<bool> {
    let phys = frame_info(frame_id)?;
    let size = frame_size(frame_id);
    if vaddr & (size - 1) != 0 { return None; }
    // Overwriting an existing mapping is allowed only when the existing leaf has
    // the SAME size (replaces the old mapping, e.g. COW break map-over-VA for
    // 4 KiB pages). A mapping that would overlap a huge leaf of a different size
    // is refused instead (no implicit splitting).
    let existing = crate::arch::probe_mapped_size(root, vaddr);
    let replacing = existing != 0;
    if replacing {
        if existing != size { return None; }
        if let Some(old) = crate::arch::probe_paddr(root, vaddr) {
            if let Some(old_id) = frame_id_by_phys(old) { bump_frame_refs(old_id, -1); }
        }
        if !crate::arch::unmap_va(root, vaddr) { return None; }
    }
    if !crate::arch::map_page_size(root, vaddr, phys, perms, size) { return None; }
    bump_frame_refs(frame_id, 1);
    Some(replacing)
}

/// Batch map (seL4 mechanism batching, like batched Untyped_Retype): map
/// `frames` as consecutive 4 KiB pages starting at `vaddr`. The caller has
/// already validated each Frame cap's rights against `perms` (no amplification).
/// All-or-nothing: every frame is validated before anything is mapped. One TLB
/// notification is issued for the whole batch: a synchronous shootdown only if
/// a page replaced an existing mapping, otherwise a single generation bump
/// (fresh mappings cannot be cached in any TLB). Returns the number of pages
/// mapped, or 0 on validation failure (nothing mapped).
pub fn vspace_map_range(vspace_id: u64, frames: &[u64], vaddr: u64, perms: u64) -> u64 {
    let root = match vspace_root(vspace_id) { Some(r) => r, None => return 0 };
    if frames.is_empty() || frames.len() > 64 { return 0; }
    if vaddr & (FRAME_SIZE_SMALL - 1) != 0 { return 0; }
    if vaddr.checked_add((frames.len() as u64) * FRAME_SIZE_SMALL).is_none() { return 0; }
    for (i, &fid) in frames.iter().enumerate() {
        match frame_info(fid) {
            Some(p) if p & (FRAME_SIZE_SMALL - 1) == 0 => {}
            _ => return 0,
        }
        if frame_size(fid) != FRAME_SIZE_SMALL { return 0; }
        let va = vaddr + (i as u64) * FRAME_SIZE_SMALL;
        // No implicit split: refuse a target that overlaps a huge leaf.
        if crate::arch::probe_mapped_size(root, va) > FRAME_SIZE_SMALL { return 0; }
    }
    let mut any_replacing = false;
    let mut mapped = 0u64;
    for (i, &fid) in frames.iter().enumerate() {
        let va = vaddr + (i as u64) * FRAME_SIZE_SMALL;
        match vspace_map_one(root, fid, va, perms) {
            Some(replacing) => { if replacing { any_replacing = true; } mapped += 1; }
            None => break,
        }
    }
    if mapped > 0 {
        if any_replacing { note_vspace_mutation(root); } else { note_vspace_fresh_map(root); }
    }
    mapped
}

/// Map a Frame object's physical page into a VSpace at `vaddr` (read/write/user).
/// Returns true on success.
pub fn vspace_map(vspace_id: u64, frame_id: u64, vaddr: u64) -> bool {
    vspace_map_rights(vspace_id, frame_id, vaddr,
        crate::arch::map::READ | crate::arch::map::WRITE | crate::arch::map::USER)
}

/// Map a Frame object (any size) into a raw VSpace root at `vaddr` with RW+USER
/// and bump its mapping refcount. Used by FRAME_MAP (caller's own space).
pub fn vspace_map_frame_into_root(root: u64, frame_id: u64, vaddr: u64, size: u64) -> bool {
    vspace_map_frame_into_root_rights(root, frame_id, vaddr, size,
        crate::arch::map::READ | crate::arch::map::WRITE | crate::arch::map::USER)
}

/// Like vspace_map_frame_into_root but with explicit mapping permissions
/// (FRAME_MAP must not amplify the Frame cap's rights: a read-only Frame cap
/// maps read-only, not writable).
pub fn vspace_map_frame_into_root_rights(root: u64, frame_id: u64, vaddr: u64, size: u64, perms: u64) -> bool {
    let phys = match frame_info(frame_id) { Some(p) => p, None => return false };
    let perms = perms | crate::arch::map::USER;
    // Refuse cross-size overlap (no implicit split), and never overwrite a
    // mapping of a DIFFERENT frame: FRAME_MAP requires a free or same-frame VA
    // (map_frame_into picks one). Silently replacing another frame's PTE would
    // alias that frame's VA to this one and drop its mapping ref.
    let existing = crate::arch::probe_mapped_size(root, vaddr);
    if existing != 0 {
        if existing != size { return false; }
        let same = crate::arch::probe_paddr(root, vaddr)
            .map(|p| p & !0xfff) == Some(phys & !0xfff);
        if !same { return false; }
        // Idempotent re-map of the same Frame: keep the existing mapping/ref.
        return true;
    }
    if !crate::arch::map_page_size(root, vaddr, phys, perms, size) { return false; }
    bump_frame_refs(frame_id, 1);
    note_vspace_fresh_map(root);
    true
}

/// Unmap `frame_id`'s physical page from a VSpace. Returns the number of mappings
/// cleared.
pub fn vspace_unmap(vspace_id: u64, frame_id: u64) -> u64 {
    let root = match vspace_root(vspace_id) { Some(r) => r, None => return 0 };
    vspace_unmap_in_root(root, frame_id)
}

/// Unmap `frame_id`'s physical mappings from a raw page-table root, dropping
/// the frame mapping refs and performing a synchronous TLB shootdown when any
/// mapping was removed. Shared by VSPACE_UNMAP_FRAME and UNMAP_FRAME so no unmap
/// path can skip revocation semantics.
pub fn vspace_unmap_in_root(root: u64, frame_id: u64) -> u64 {
    if root == 0 { return 0; }
    let phys = match frame_info(frame_id) { Some(p) => p, None => return 0 };
    let sz = frame_size(frame_id);
    let n = crate::arch::unmap_frame_sized(root, phys, sz) as u64;
    // unmap_frame returns the number of leaf mappings cleared (1 per huge leaf,
    // one per 4 KiB mapping); each counted mapping holds one frame ref.
    if n > 0 { bump_frame_refs(frame_id, -(n as i32)); note_vspace_mutation(root); }
    n
}

/// Unmap the single page at `vaddr` from the VSpace (page granularity). If the
/// page was backed by a Frame object, drop its mapping refcount.
pub fn vspace_unmap_va(vspace_id: u64, vaddr: u64) -> bool {
    let root = match vspace_root(vspace_id) { Some(r) => r, None => return false };
    if vspace_unmap_one(root, vaddr) {
        note_vspace_mutation(root);
        true
    } else {
        false
    }
}

/// Unmap one leaf at `vaddr` without a TLB notification; drops its Frame ref.
fn vspace_unmap_one(root: u64, vaddr: u64) -> bool {
    let size = crate::arch::probe_mapped_size(root, vaddr);
    let phys = crate::arch::probe_paddr(root, vaddr);
    if !crate::arch::unmap_va(root, vaddr) { return false; }
    if let Some(p) = phys {
        if let Some(fid) = frame_id_by_phys(p) {
            // Unmapping a huge leaf drops that one leaf mapping; a 4 KiB leaf
            // inside a split huge Frame drops one of its 512 page refs.
            let _ = size;
            bump_frame_refs(fid, -1);
        }
    }
    true
}

/// Batch unmap (seL4 mechanism batching): unmap `count` consecutive 4 KiB pages
/// starting at `vaddr`, drop their Frame references, and perform ONE
/// synchronous TLB shootdown for the whole range. Returns the number of pages
/// unmapped.
pub fn vspace_unmap_range(vspace_id: u64, vaddr: u64, count: u64) -> u64 {
    let root = match vspace_root(vspace_id) { Some(r) => r, None => return 0 };
    if count == 0 || count > 4096 { return 0; }
    if vaddr & (FRAME_SIZE_SMALL - 1) != 0 { return 0; }
    if vaddr.checked_add(count * FRAME_SIZE_SMALL).is_none() { return 0; }
    let mut n = 0u64;
    for i in 0..count {
        let va = vaddr + i * FRAME_SIZE_SMALL;
        if vspace_unmap_one(root, va) { n += 1; }
    }
    if n > 0 { note_vspace_mutation(root); }
    n
}

/// Find the Frame object id backed by physical page `phys` (if any).
fn frame_id_by_phys(phys: u64) -> Option<u64> {
    let f = phys & !0xfff;
    unsafe {
        for i in 0..objs().len() {
            let e = &(*objs())[i];
            if e.live && e.ty == ObjType::Frame && e.frame != 0 {
                let sz = if e.frame_size == 0 { FRAME_SIZE_SMALL } else { e.frame_size };
                if f >= e.frame && f < e.frame + sz {
                    return Some(OBJ_ID_BASE + (i as u64) + 1);
                }
            }
        }
    }
    None
}

/// Change permissions of the page at `vaddr` in the VSpace.
pub fn vspace_protect(vspace_id: u64, vaddr: u64, perms: u64) -> bool {
    let root = match vspace_root(vspace_id) { Some(r) => r, None => return false };
    let ok = crate::arch::protect_va(root, vaddr, perms);
    if ok { note_vspace_mutation(root); }
    ok
}

/// Batch protect (seL4 mechanism batching): change the permissions of `count`
/// consecutive 4 KiB pages starting at `vaddr`, with ONE synchronous TLB
/// shootdown for the whole range. Pages that are not mapped are skipped.
/// Returns the number of pages whose permissions were changed.
pub fn vspace_protect_range(vspace_id: u64, vaddr: u64, count: u64, perms: u64) -> u64 {
    let root = match vspace_root(vspace_id) { Some(r) => r, None => return 0 };
    if count == 0 || count > 4096 { return 0; }
    if vaddr & (FRAME_SIZE_SMALL - 1) != 0 { return 0; }
    if vaddr.checked_add(count * FRAME_SIZE_SMALL).is_none() { return 0; }
    let mut n = 0u64;
    for i in 0..count {
        let va = vaddr + i * FRAME_SIZE_SMALL;
        if crate::arch::probe_mapped_size(root, va) > FRAME_SIZE_SMALL { continue; }
        if crate::arch::protect_va(root, va, perms) { n += 1; }
    }
    if n > 0 { note_vspace_mutation(root); }
    n
}

/// Explicitly split the huge leaf covering `vaddr` one level (2 MiB -> 512 x
/// 4 KiB pages, 1 GiB -> 512 x 2 MiB blocks), preserving backing and
/// permissions. A split raises the backing Frame's mapping refcount from 1 to
/// 512 so later per-page unmaps release it only after the last leaf goes.
pub fn vspace_split(vspace_id: u64, vaddr: u64) -> bool {
    let root = match vspace_root(vspace_id) { Some(r) => r, None => return false };
    let size = crate::arch::probe_mapped_size(root, vaddr);
    if size <= crate::arch::page_size() { return false; }
    let fid = crate::arch::probe_paddr(root, vaddr).and_then(frame_id_by_phys);
    if !crate::arch::split_huge(root, vaddr) { return false; }
    if let Some(f) = fid { bump_frame_refs(f, 511); }
    note_vspace_mutation(root);
    true
}

/// Frames whose owning Frame object was destroyed while still mapped: freed
/// when the last VSpace mapping drops (it is the unmap path that parks the PTE
/// cleanup, so destroy stays O(1) and never scans other tasks' page tables).
static mut DEFERRED_FREE: Option<alloc::vec::Vec<(u64, u64)>> = None; // (phys_base, size)
fn deferred_free() -> &'static mut alloc::vec::Vec<(u64, u64)> {
    unsafe {
        if DEFERRED_FREE.is_none() { DEFERRED_FREE = Some(alloc::vec::Vec::new()); }
        DEFERRED_FREE.as_mut().unwrap()
    }
}
fn defer_free_frame(phys: u64, size: u64) {
    let f = phys & !0xfff;
    let v = deferred_free();
    if !v.iter().any(|&(p, _)| p == f) { v.push((f, size)); }
}
fn is_deferred_free(phys: u64) -> bool {
    let f = phys & !0xfff;
    deferred_free().iter().any(|&(p, _)| p == f)
}
fn drop_deferred_free(phys: u64) -> u64 {
    let f = phys & !0xfff;
    let v = deferred_free();
    if let Some(pos) = v.iter().position(|&(p, _)| p == f) {
        let (_, sz) = v.remove(pos);
        sz
    } else { 0 }
}
/// Count live Frame objects backed by physical page `phys`.
fn frame_refs_of(phys: u64) -> u32 {
    let f = phys & !0xfff;
    let mut n = 0u32;
    unsafe {
        for i in 0..objs().len() {
            let e = &(*objs())[i];
            if e.live && e.ty == ObjType::Frame && e.frame != 0 && (e.frame & !0xfff) == f {
                n = n.saturating_add(e.frame_refs);
            }
        }
    }
    n
}

/// Frame reference-count bump (saturating at 0). Caller holds the BKL.
fn bump_frame_refs(frame_id: u64, delta: i32) {
    let mut phys = 0u64;
    let mut became_zero = false;
    if let Some(i) = idx(frame_id) {
        unsafe {
            if (*objs())[i].live {
                let cur = (*objs())[i].frame_refs as i32;
                let next = (cur + delta).max(0) as u32;
                (*objs())[i].frame_refs = next;
                if next == 0 && delta < 0 { became_zero = true; phys = (*objs())[i].frame; }
            }
        }
    }
    if became_zero && phys != 0 && is_deferred_free(phys) {
        // Last mapping of a destroyed-but-mapped Frame is gone: free it now.
        let sz = drop_deferred_free(phys);
        let pages = core::cmp::max(1, (sz as usize) / pmm::FRAME_SIZE);
        // A huge frame may still be mapped in other spaces via unmap_frame-based
        // paths; unmap the whole range first, then free every 4 KiB page.
        for p in 0..pages {
            let f = phys + (p * pmm::FRAME_SIZE) as u64;
            crate::sched::unmap_frame_everywhere(f);
        }
        for p in 0..pages {
            pmm::free_frame(phys + (p * pmm::FRAME_SIZE) as u64);
        }
    }
}

/// Account one live mapping of a Frame object (used by TCB.MAP_INTO / FRAME_MAP).
pub fn frame_map_ref(frame_id: u64) { bump_frame_refs(frame_id, 1); }
/// Drop one live mapping reference of a Frame object.
pub fn frame_unmap_ref(frame_id: u64) { bump_frame_refs(frame_id, -1); }

/// Reference count of a Frame object.
pub fn frame_refs(frame_id: u64) -> u32 {
    match idx(frame_id) {
        Some(i) => unsafe {
            if (*objs())[i].live { (*objs())[i].frame_refs } else { 0 }
        },
        None => 0,
    }
}

/// Split off a child Untyped object from a parent untyped: the child covers
/// `pages` pages at `offset` within the parent and becomes an independent untyped
/// node (seL4's hierarchical retype — the untyped forms a capability graph, not a
/// single flat bitmap). The child's pages are reserved in the parent's bitmap; on
/// child destroy they're returned to the parent. Returns the child object id.
pub fn untyped_split(parent_id: u64, offset: u64, pages: usize) -> Option<u64> {
    let (base, len) = untyped_info(parent_id)?;
    let bytes = (pages * pmm::FRAME_SIZE) as u64;
    if pages == 0 || pages > 4096
        || offset % pmm::FRAME_SIZE as u64 != 0
        || offset + bytes > len
    {
        return None;
    }
    let pidx = idx(parent_id)?;
    let first = (offset / pmm::FRAME_SIZE as u64) as usize;
    unsafe {
        for p in 0..pages {
            let pg = first + p;
            if pg / 64 >= (*ubits())[pidx].len() || ((*ubits())[pidx][pg / 64] >> (pg % 64)) & 1 != 0 {
                return None;
            }
        }
        // Reserve the child's pages in the parent's bitmap (the parent now owns a
        // sub-tree; these pages are accounted to the child).
        for p in 0..pages {
            let pg = first + p;
            (*ubits())[pidx][pg / 64] |= 1 << (pg % 64);
        }
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                (*ubits())[i] = alloc::vec![0u64; (pages + 63) / 64];
                (*objs())[i] = Entry {
                    live: true,
                    ty: ObjType::Untyped,
                    frame: base + offset,
                    mmio_base: parent_id, // back-pointer: capability-graph parent
                    mmio_len: bytes,
                    pending: 0,
                    waiter: -1, bound_tcb: -1,
                    irq: 255,
                    from_untyped: true,
                    tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0, frame_refs: 0, frame_size: 4096, tlb_gen: 0, va_slot: 0, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    None
}

/// Parent untyped id of a (possibly split) untyped child, or None for a root
/// untyped. Lets callers walk the untyped capability graph.
pub fn untyped_parent(id: u64) -> Option<u64> {
    match idx(id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Untyped && (*objs())[i].mmio_base != 0 {
                Some((*objs())[i].mmio_base)
            } else { None }
        },
        None => None,
    }
}

/// seL4 Untyped_Revoke: destroy every object retyped from `untyped_id` (its
/// whole retype subtree) and clear their pages in the untyped bitmap so the
/// memory can be retyped again. Split child untyped caps are left intact (their
/// own page ranges stay reserved in this untyped); the untyped itself and any
/// parent untyped in the capability graph are never destroyed. Returns the
/// number of derived objects revoked.
pub fn untyped_revoke(untyped_id: u64) -> usize {
    let (base, len) = match untyped_info(untyped_id) {
        Some(v) => v,
        None => return 0,
    };
    let mut total = 0usize;
    // Repeated passes: destroying an object can revoke caps and in turn make
    // more work (e.g. a TCB finalise); loop until no live derived object remains
    // in this untyped's physical range.
    loop {
        let mut victims = alloc::vec::Vec::new();
        unsafe {
            for i in 0..objs().len() {
                let e = &(*objs())[i];
                if !e.live || !e.from_untyped || e.frame == 0 { continue; }
                // Never destroy an untyped container from here (the revoke
                // target itself or a split child shares the physical range).
                if e.ty == ObjType::Untyped { continue; }
                if e.frame >= base && e.frame < base + len {
                    victims.push(OBJ_ID_BASE + (i as u64) + 1);
                }
            }
        }
        if victims.is_empty() { break; }
        for id in victims {
            let n = destroy(id);
            total += 1;
            let _ = n;
        }
        // Defensive: if a victim could not be destroyed (should not happen), bail
        // rather than loop forever.
        if total > 1024 { break; }
    }
    total
}

/// Clear the untyped allocation bits covering [frame, frame+pages*4K) in the
/// INNERMOST untyped that owns that physical range (retype-on-demand reclaim on
/// destroy).
///
/// When an untyped has been split (`untyped_split`), the child range is a
/// sub-range of the parent's, and the parent's bitmap keeps the child's pages
/// reserved so the parent can never hand out a page owned by a live child. A
/// destroyed object carved from the child must therefore clear ONLY the child
/// bitmap (the innermost covering untyped = the smallest range); clearing the
/// parent too would free pages that the child still owns and allow the parent
/// to retype them (double allocation of the same physical page).
fn clear_untyped_bits_for(frame: u64, pages: usize) {
    unsafe {
        let mut best: Option<usize> = None;
        let mut best_len = u64::MAX;
        for i in 0..objs().len() {
            let e = &(*objs())[i];
            if e.live && e.ty == ObjType::Untyped && e.frame != 0 {
                let ub = e.frame;
                let ul = e.mmio_len;
                if frame >= ub && frame < ub + ul && ul < best_len {
                    best = Some(i);
                    best_len = ul;
                }
            }
        }
        if let Some(i) = best {
            let ub = (*objs())[i].frame;
            if frame >= ub {
                let first = ((frame - ub) / pmm::FRAME_SIZE as u64) as usize;
                for p in 0..pages {
                    let pg = first + p;
                    if pg / 64 < (*ubits())[i].len() {
                        (*ubits())[i][pg / 64] &= !(1u64 << (pg % 64));
                    }
                }
            }
        }
    }
}

/// Create a contiguous shared region of `pages` frames; returns its id.
pub fn create_region(pages: usize) -> Option<u64> {
    if pages == 0 || pages > max_alloc_pages() {
        return None;
    }
    // Prefer carving from the boot untyped pool (root-task style). If it is
    // exhausted, fall back to a direct contiguous allocation.
    let (base, from_untyped) = match carve_boot_untyped(pages) {
        Some(b) => (b, true),
        None => (pmm::alloc_contiguous(pages)?, false),
    };
    if base == 0 {
        return None;
    }
    unsafe { core::ptr::write_bytes(base as *mut u8, 0, pages * pmm::FRAME_SIZE) };
    unsafe {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                (*objs())[i] = Entry {
                    live: true,
                    ty: ObjType::SharedRegion,
                    frame: base,
                    mmio_base: 0,
                    mmio_len: (pages * pmm::FRAME_SIZE) as u64,
                    pending: 0,
                    waiter: -1, bound_tcb: -1,
                    irq: 255,
                    // A pool-carved region doesn't free its pages on destroy (the
                    // root untyped owns them; root untyped is permanent).
                    from_untyped,
                    tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0, frame_refs: 0, frame_size: 0, tlb_gen: 0, va_slot: alloc_va_slot(), reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    None
}

/// (physical base, total bytes) of a live SharedRegion.
pub fn region_info(id: u64) -> Option<(u64, u64)> {
    match idx(id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::SharedRegion {
                Some(((*objs())[i].frame, (*objs())[i].mmio_len))
            } else {
                None
            }
        },
        None => None,
    }
}

/// Number of frames backing region `id`.
pub fn region_pages(id: u64) -> Option<usize> {
    let i = idx(id)?;
    unsafe {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::SharedRegion {
            Some(((*objs())[i].mmio_len as usize + pmm::FRAME_SIZE - 1) / pmm::FRAME_SIZE)
        } else {
            None
        }
    }
}

/// Host-physical frame of page `p` of region `id`. For a contiguous region this is
/// base + p*FRAME_SIZE; for a scatter region it is the p-th recorded frame.
pub fn region_frame(id: u64, p: usize) -> Option<u64> {
    let i = idx(id)?;
    let contiguous_base = unsafe {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::SharedRegion {
            (*objs())[i].frame
        } else {
            return None;
        }
    };
    let list = unsafe { &(*rframes())[i] };
    if list.is_empty() {
        Some(contiguous_base + (p as u64) * pmm::FRAME_SIZE as u64)
    } else {
        list.get(p).copied()
    }
}

/// True if region `id` is backed by a (non-contiguous) frame list.
pub fn region_is_scatter(id: u64) -> bool {
    match idx(id) {
        Some(i) => unsafe { !(*rframes())[i].is_empty() },
        None => false,
    }
}

/// Create a SharedRegion of `pages` pages backed by `pages` INDIVIDUAL frames
/// (non-contiguous). This is the seL4 root-task pattern: a region is a set of
/// frames, not one physical run. Returns the region id or None.
pub fn create_region_scatter(pages: usize) -> Option<u64> {
    if pages == 0 || pages > max_alloc_pages() {
        return None;
    }
    let mut frames: alloc::vec::Vec<u64> = alloc::vec::Vec::with_capacity(pages);
    for _ in 0..pages {
        match pmm::alloc_frame() {
            Some(f) => frames.push(f),
            None => {
                // roll back the partial allocation
                for &g in frames.iter() { pmm::free_frame(g); }
                return None;
            }
        }
    }
    // Zero each frame (the kernel identity-maps all RAM, so this dereferences fine).
    for &f in frames.iter() {
        unsafe { core::ptr::write_bytes(f as *mut u8, 0, pmm::FRAME_SIZE) };
    }
    unsafe {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                (*objs())[i] = Entry {
                    live: true,
                    ty: ObjType::SharedRegion,
                    frame: frames[0],
                    mmio_base: 0,
                    mmio_len: (pages * pmm::FRAME_SIZE) as u64,
                    pending: 0,
                    waiter: -1, bound_tcb: -1,
                    irq: 255,
                    from_untyped: false,
                    tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0, frame_refs: 0, frame_size: 0, tlb_gen: 0, va_slot: alloc_va_slot(), reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                (*rframes())[i] = frames;
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    None
}

/// Is `frame` inside any live shared region OR untyped region (for
/// free_user_space)? A frame carved from untyped is owned by the untyped, so it
/// must not be freed here (that would double-free when the untyped is destroyed).
pub fn is_region_frame(frame: u64) -> bool {
    let f = frame & !0xfff;
    unsafe {
        for i in 0..objs().len() {
            if (*objs())[i].live
                && ((*objs())[i].ty == ObjType::SharedRegion || (*objs())[i].ty == ObjType::Untyped)
                && (*objs())[i].frame != 0
            {
                let b = (*objs())[i].frame & !0xfff;
                if f >= b && f < b + (*objs())[i].mmio_len {
                    return true;
                }
            }
        }
    }
    false
}

/// Create an object; for Device, pass the MMIO phys base+len.
pub fn create_full(ty: ObjType, mmio_base: u64, mmio_len: u64) -> Option<u64> {
    let _bkl = crate::sync::BKL.lock();
    let frame = if ty == ObjType::SharedPage {
        let f = pmm::alloc_frame()?;
        unsafe { core::ptr::write_bytes(f as *mut u8, 0, pmm::FRAME_SIZE) };
        f
    } else {
        0
    };
    unsafe {
        reserve_one_obj();
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                // A SharedPage gets a unique monotonic VA slot (never reused) so
                // two live shared pages never map at the same user VA (the old
                // `id % 256` scheme collided for objects 256 apart and with
                // FRAME_MAP's 4 KiB window; a destroyed page's VA is not reused
                // while another task's PCID-tagged TLB may still hold it).
                let vslot = if ty == ObjType::SharedPage { alloc_va_slot() } else { 0 };
                (*objs())[i] = Entry {
                    live: true, ty, frame, mmio_base, mmio_len,
                    pending: 0, waiter: -1, bound_tcb: -1, irq: 255, from_untyped: false, tcb_tid: -1, tcb_entry: 0, tcb_kstack: 0, tcb_stack: 0, sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_refill: [(0,0); MAX_SC_REFILL], sc_refill_n: 0, frame_refs: 0, frame_size: 4096, tlb_gen: 0, va_slot: vslot, reply_to: -1, reply_seq: 0, cnode: core::ptr::null_mut() };
                if ty == ObjType::Endpoint {
                    if !ensure_epq(i) { free_obj_slot(i); return None; }
                    let q = alloc_ep_queue();
                    if q.is_null() { (*epq())[i] = core::ptr::null_mut(); free_obj_slot(i); return None; }
                    (*epq())[i] = q;
                }
                return Some(OBJ_ID_BASE + (i as u64) + 1);
            }
        }
    }
    None
}

/// The object-table index of an Endpoint object id (None if not a live endpoint).
/// The endpoint's wait queue is the heap object pointed to by `epq()[idx]`.
pub fn endpoint_index(id: u64) -> Option<usize> {
    match idx(id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Endpoint {
                Some(i)
            } else {
                None
            }
        },
        None => None,
    }
}

/// The wait-queue object for Endpoint `id` (None if not a live endpoint).
pub fn endpoint_queue(id: u64) -> Option<&'static mut crate::sched::Endpoint> {
    let i = endpoint_index(id)?;
    if !ensure_epq(i) { return None; }
    unsafe {
        let p = (*epq())[i];
        if p.is_null() { None } else { Some(&mut *p) }
    }
}

/// The wait-queue object for an object-table index (used by the scheduler's
/// dequeue/timeout paths that store object indices in the TCB).
pub fn endpoint_queue_by_index(i: usize) -> Option<&'static mut crate::sched::Endpoint> {
    if i >= objs().len() { return None; }
    unsafe {
        // Deliberately no `live` check: object::destroy calls this after marking
        // the endpoint dead in order to abort its waiters.
        if (*objs())[i].ty != ObjType::Endpoint { return None; }
    }
    if !ensure_epq(i) { return None; }
    unsafe {
        let p = (*epq())[i];
        if p.is_null() { None } else { Some(&mut *p) }
    }
}

/// Fill a freshly-created Reply object with its target caller and call sequence.
pub fn reply_obj_set(id: u64, caller: i16, seq: u64) -> bool {
    match idx(id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Reply {
                (*objs())[i].reply_to = caller;
                (*objs())[i].reply_seq = seq;
                true
            } else { false }
        },
        None => false,
    }
}

/// (caller tid, call sequence) of a live Reply object.
pub fn reply_obj_info(id: u64) -> Option<(i16, u64)> {
    match idx(id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Reply && (*objs())[i].reply_to >= 0 {
                Some(((*objs())[i].reply_to, (*objs())[i].reply_seq))
            } else { None }
        },
        None => None,
    }
}

/// Number of object table entries (for scanners that must walk them).
pub fn object_count() -> usize {
    unsafe { objs().len() }
}

/// Capability table of a live CNode object by raw table index.
pub fn cnode_table_at(i: usize) -> Option<&'static mut crate::cap::CapTable> {
    unsafe {
        let e = &mut (*objs())[i];
        if e.live && e.ty == ObjType::CNode && !e.cnode.is_null() {
            Some(&mut *e.cnode)
        } else { None }
    }
}

/// Capability table of a live CNode object (mutable).
pub fn cnode_table(id: u64) -> Option<&'static mut crate::cap::CapTable> {
    match idx(id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::CNode && !(*objs())[i].cnode.is_null() {
                Some(&mut *(*objs())[i].cnode)
            } else { None }
        },
        None => None,
    }
}

/// Device MMIO base+len for a Device object.
/// Set the platform IRQ line of a Device object (from the DTB/fixed table).
pub fn set_device_irq(id: u64, irq: u8) {
    if let Some(i) = idx(id) {
        unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Device {
                (*objs())[i].irq = irq;
            }
        }
    }
}

/// The platform IRQ line (GSI / GIC INTID / PLIC source) of a Device object.
pub fn device_irq(id: u64) -> Option<u8> {
    match idx(id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Device {
                let irq = (*objs())[i].irq;
                if irq != 255 { Some(irq) } else { None }
            } else { None }
        },
        None => None,
    }
}

pub fn device_mmio(id: u64) -> Option<(u64, u64)> {
    match idx(id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Device {
                Some(((*objs())[i].mmio_base, (*objs())[i].mmio_len))
            } else {
                None
            }
        },
        None => None,
    }
}

fn idx(id: u64) -> Option<usize> {
    if id < OBJ_ID_BASE {
        return None;
    }
    let i = (id - OBJ_ID_BASE - 1) as usize;
    if i < objs().len() {
        Some(i)
    } else {
        None
    }
}

pub fn is_live(id: u64) -> bool {
    match idx(id) {
        Some(i) => unsafe { (*objs())[i].live },
        None => false,
    }
}

pub fn obj_type(id: u64) -> Option<ObjType> {
    match idx(id) {
        Some(i) => unsafe {
            if (*objs())[i].live {
                Some((*objs())[i].ty)
            } else {
                None
            }
        },
        None => None,
    }
}

/// The physical frame backing a live SharedPage object, if any.
pub fn shared_frame(id: u64) -> Option<u64> {
    match idx(id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::SharedPage {
                Some((*objs())[i].frame)
            } else {
                None
            }
        },
        None => None,
    }
}

/// Destroy an object: mark it dead, free its frame (for shared pages), and
/// revoke every capability in every task that references it. Returns the number
/// of capabilities revoked.
pub fn destroy(id: u64) -> usize {
    let _bkl = crate::sync::BKL.lock();
    let i = match idx(id) {
        Some(i) => i,
        None => return 0,
    };
    let (frame, ty, region_len, from_untyped, vspace_root, scatter_frames, dead_va_slot, dead_refs, dead_fsize) = unsafe {
        if !(*objs())[i].live {
            return 0;
        }
        let dr = (*objs())[i].frame_refs;
        let dfs = (*objs())[i].frame_size;
        free_obj_slot(i);
        let vs = if (*objs())[i].ty == ObjType::SharedRegion { (*objs())[i].va_slot } else { 0 };
        // Move the scatter frame list out (if any) so we can free those exact frames.
        let sf = core::mem::take(&mut (*rframes())[i]);
        let f = (*objs())[i].frame;
        let t = (*objs())[i].ty;
        let rl = (*objs())[i].mmio_len;
        let fu = (*objs())[i].from_untyped;
        let vr = if (*objs())[i].ty == ObjType::VSpace { (*objs())[i].mmio_base } else { 0 };
        // Deleting a CNode drops its capability table (all caps in it are
        // revoked with the object; the derivation tree cleanup follows below).
        if t == ObjType::CNode {
            let cp = (*objs())[i].cnode;
            (*objs())[i].cnode = core::ptr::null_mut();
            if !cp.is_null() {
                unsafe { drop(alloc::boxed::Box::from_raw(cp)); }
            }
        }
        // Deleting a SchedContext unbinds it from its task (seL4: the thread
        // loses its scheduling context and becomes passive/unbounded).
        if t == ObjType::SchedContext {
            let bound = (*objs())[i].sc_tcb;
            if bound > 0 && (bound as usize) < crate::sched::MAX_TASKS {
                crate::sched::unbind_sc_from_task(bound as usize);
            }
        }
        // Deleting a TCB object destroys the thread bound to it (seL4 TCB
        // finalise: the thread is removed from scheduling and its wait queues).
        if t == ObjType::Tcb {
            let bound = (*objs())[i].tcb_tid;
            if bound > 0 && (bound as usize) < crate::sched::MAX_TASKS {
                let _ = crate::sched::kill_task(bound as usize);
            }
        }
        // Deleting a Vcpu object releases its kernel-side VMX resources (VMCS,
        // bitmaps, host stack frames) and frees the vmm side-table slot.
        if t == ObjType::Vcpu {
            let h = (*objs())[i].mmio_base;
            if h != 0 { let _ = crate::vmm::destroy(h); }
        }
        // Deleting an IRQHandler detaches any Notification bound to its IRQ line
        // (seL4: finalising the handler removes the IRQ binding).
        if t == ObjType::IrqHandler {
            let irq = (*objs())[i].irq;
            unsafe {
                for k in 0..objs().len() {
                    if k != i && (*objs())[k].live && (*objs())[k].ty == ObjType::Notification
                        && (*objs())[k].irq == irq
                    {
                        (*objs())[k].irq = 255;
                    }
                }
            }
        }
        // Deleting a Notification aborts a thread blocked waiting on it (seL4:
        // finalising a Notification wakes the waiting thread with a fault/error
        // result). The single registered waiter is recorded in Entry.waiter.
        if t == ObjType::Notification {
            let w = (*objs())[i].waiter;
            (*objs())[i].waiter = -1;
            if w >= 0 && (w as usize) < crate::sched::MAX_TASKS {
                crate::sched::abort_notification_waiter(w as usize);
            }
        }
        // Destroying an endpoint wakes every blocked sender/receiver queued on
        // it (seL4: deleting an endpoint aborts blocked threads). Its wait
        // queues live in the per-object EPQ side table.
        if (*objs())[i].ty == ObjType::Endpoint {
            if let Some(q) = endpoint_queue_by_index(i) {
                crate::sched::abort_endpoint_waiters(q);
            }
            // Release the per-endpoint wait-queue heap object and clear the
            // side-table pointer so the slot can be reused cleanly.
            if i < epq().len() {
                let p = (*epq())[i];
                (*epq())[i] = core::ptr::null_mut();
                free_ep_queue(p);
            }
        }
        (*objs())[i].frame = 0;
        (*objs())[i].va_slot = 0;
        (*objs())[i].frame_size = 0;
        (f, t, rl, fu, vr, sf, vs, dr, dfs)
    };
    // Free an EPT / Iommu object's whole table tree (root + reachable tables).
    if ty == ObjType::Ept && frame != 0 {
        crate::vmm::ept_destroy(frame);
        let n = crate::sched::revoke_object_everywhere(id);
        return n;
    }
    if ty == ObjType::Iommu && frame != 0 {
        crate::vmm::iommu_destroy(frame);
        let n = crate::sched::revoke_object_everywhere(id);
        return n;
    }
    if ty == ObjType::PageTable && frame != 0 {
        if !pagetable_borrowed(id) { pmm::free_meta_or_frame(frame); }
        let n = crate::sched::revoke_object_everywhere(id);
        return n;
    }
    // Free a VSpace's page-table root and any tables it holds (allocated
    // separately from the untyped backing page).
    if vspace_root != 0 {
        // Detach every task still pointing at this root BEFORE freeing its
        // page-table frames, so no task is left with a stale cr3 into reused
        // frames (page-table reuse/UAF).
        crate::sched::detach_vspace(vspace_root);
        crate::arch::free_user_space(vspace_root);
        forget_vspace(vspace_root);
    }
    let n = crate::sched::revoke_object_everywhere(id);
    if !scatter_frames.is_empty() {
        // Non-contiguous region: unmap + free each recorded frame.
        for &f in scatter_frames.iter() {
            crate::sched::unmap_frame_everywhere(f);
            pmm::free_frame(f);
        }
        #[cfg(target_arch = "riscv64")]
        if dead_va_slot != 0 { free_va_slot(dead_va_slot); }
        let _ = dead_va_slot;
        return n;
    }
    if frame != 0 && from_untyped {
        // Carved from untyped: unmap but do NOT free the frames (the untyped owns
        // them). Frame/Tcb/SchedContext occupy one page; a SharedRegion occupies
        // region_len/FRAME_SIZE.
        let pages = match ty {
            ObjType::Frame => core::cmp::max(1, (dead_fsize as usize) / pmm::FRAME_SIZE),
            // A TCB retyped from untyped also reserved its kernel-stack pages
            // immediately after the object page (KSTACK bytes): release both so
            // the whole untyped range can be retyped again (seL4 Untyped_Revoke).
            ObjType::Tcb => 1 + (crate::sched::KSTACK + pmm::FRAME_SIZE - 1) / pmm::FRAME_SIZE,
            ObjType::SchedContext => 1,
            ObjType::Endpoint | ObjType::Notification | ObjType::Reply | ObjType::CNode
            | ObjType::SharedPage | ObjType::IrqHandler | ObjType::VSpace => 1,
            _ => (region_len as usize + pmm::FRAME_SIZE - 1) / pmm::FRAME_SIZE,
        };
        for p in 0..pages {
            crate::sched::unmap_frame_everywhere(frame + (p * pmm::FRAME_SIZE) as u64);
        }
        // Retype-on-demand reclaim: clear this range's bits in whichever untyped
        // owns the physical memory, so the pages can be retyped again later.
        clear_untyped_bits_for(frame, pages);
    } else if frame != 0 {
        match ty {
            // SharedRegion and Untyped own a contiguous physical range: unmap and
            // free every page of it.
            ObjType::SharedRegion | ObjType::Untyped => {
                let pages = (region_len as usize + pmm::FRAME_SIZE - 1) / pmm::FRAME_SIZE;
                for p in 0..pages {
                    let f = frame + (p * pmm::FRAME_SIZE) as u64;
                    crate::sched::unmap_frame_everywhere(f);
                    pmm::free_frame(f);
                }
            }
            // Frame: a PMM-backed Frame (OBJ_CREATE type 6) owns its page.
            // seL4-style teardown: destroying the last Frame cap does NOT walk
            // every task's page tables; if the frame is still mapped (frame_refs
            // > 0) it stays alive until the last unmap drops the refcount to 0
            // (deferred_free). Callers must unmap before/after destroy; a leaked
            // mapping keeps the page valid-but-orphaned instead of UAF/dangling PTE.
            ObjType::Frame => {
                // dead_refs was captured before marking the object dead.
                if dead_refs > 0 {
                    defer_free_frame(frame, dead_fsize);
                } else {
                    let fsz = if dead_fsize == 0 { FRAME_SIZE_SMALL } else { dead_fsize };
                    let pages = (fsz / pmm::FRAME_SIZE as u64) as usize;
                    for p in 0..pages {
                        crate::sched::unmap_frame_everywhere(frame + (p * pmm::FRAME_SIZE) as u64);
                    }
                    for p in 0..pages {
                        pmm::free_frame(frame + (p * pmm::FRAME_SIZE) as u64);
                    }
                }
            }
            // SharedPage owns a single frame.
            _ => {
                crate::sched::unmap_frame_everywhere(frame);
                pmm::free_frame(frame);
            }
        }
    }
    // Recycle the VA slot only on riscv64, where Sv39 has ~384 slots below the
    // 39-bit user VA limit and concurrent fs clients otherwise exhaust them.
    // On x86/aarch64 the slot space is huge; recycling there reuses a VA while
    // other tasks' PCID-tagged TLB entries may still point at the old frame
    // (unmap_frame only invlpg's the active address space), which showed up as
    // rare cross-client data mismatches in fs_conc_regress on x86.
    #[cfg(target_arch = "riscv64")]
    if dead_va_slot != 0 { free_va_slot(dead_va_slot); }
    let _ = dead_va_slot;
    n
}

/// Is `frame` the backing frame of any live object that owns it (SharedPage or
/// a Frame carved from PMM)? free_user_space must never free such a page: the
/// object's capability holder still owns it (seL4: Frame is an independent
/// object; VSpace does not own mapped Frames).
pub fn is_live_object_frame(frame: u64) -> bool {
    let f = frame & !0xfff;
    unsafe {
        for i in 0..objs().len() {
            let e = &(*objs())[i];
            if e.live && (e.ty == ObjType::SharedPage || e.ty == ObjType::Frame) && e.frame != 0 {
                let sz = if e.ty == ObjType::Frame && e.frame_size != 0 { e.frame_size } else { FRAME_SIZE_SMALL };
                if f >= (e.frame & !0xfff) && f < e.frame + sz { return true; }
            }
        }
    }
    false
}

/// True if `frame` is owned by any live object (Frame, SharedPage, SharedRegion
/// or Untyped backing range) and therefore must NOT be freed by page-table
/// teardown. One pass over the object table instead of three separate scans
/// (free_user_space calls this for every leaf PTE of a dying VSpace).
pub fn frame_owned_by_object(frame: u64) -> bool {
    let f = frame & !0xfff;
    unsafe {
        for i in 0..objs().len() {
            let e = &(*objs())[i];
            if !e.live || e.frame == 0 { continue; }
            match e.ty {
                ObjType::SharedPage => {
                    if f == (e.frame & !0xfff) { return true; }
                }
                ObjType::Frame => {
                    let sz = if e.frame_size != 0 { e.frame_size } else { FRAME_SIZE_SMALL };
                    let b = e.frame & !0xfff;
                    if f >= b && f < b + sz { return true; }
                }
                ObjType::SharedRegion | ObjType::Untyped => {
                    let b = e.frame & !0xfff;
                    if f >= b && f < b + e.mmio_len { return true; }
                }
                _ => {}
            }
        }
    }
    false
}

/// Snapshot of every physical range owned by a live object (Frame, SharedPage,
/// SharedRegion, Untyped), sorted by base. Page-table teardown of a large
/// VSpace then tests each leaf with a binary search instead of an O(objects)
/// scan per leaf (O(leaves * objects) -> O(objects log objects + leaves log)).
pub fn owned_frame_ranges() -> alloc::vec::Vec<(u64, u64)> {
    let mut v: alloc::vec::Vec<(u64, u64)> = alloc::vec::Vec::new();
    unsafe {
        for i in 0..objs().len() {
            let e = &(*objs())[i];
            if !e.live || e.frame == 0 { continue; }
            match e.ty {
                ObjType::SharedPage => {
                    let b = e.frame & !0xfff;
                    v.push((b, b + FRAME_SIZE_SMALL));
                }
                ObjType::Frame => {
                    let sz = if e.frame_size != 0 { e.frame_size } else { FRAME_SIZE_SMALL };
                    let b = e.frame & !0xfff;
                    v.push((b, b + sz));
                }
                ObjType::SharedRegion | ObjType::Untyped => {
                    let b = e.frame & !0xfff;
                    if e.mmio_len != 0 { v.push((b, b + e.mmio_len)); }
                }
                _ => {}
            }
        }
    }
    v.sort_unstable();
    // Merge overlapping/adjacent ranges.
    let mut out: alloc::vec::Vec<(u64, u64)> = alloc::vec::Vec::new();
    for (b, e) in v {
        if let Some(last) = out.last_mut() {
            if b <= last.1 { if e > last.1 { last.1 = e; } continue; }
        }
        out.push((b, e));
    }
    out
}

/// True if `frame` lies in one of the sorted ranges from `owned_frame_ranges`.
#[inline]
pub fn frame_in_ranges(ranges: &[(u64, u64)], frame: u64) -> bool {
    let f = frame & !0xfff;
    let mut lo = 0usize;
    let mut hi = ranges.len();
    while lo < hi {
        let mid = (lo + hi) / 2;
        let (b, e) = ranges[mid];
        if f < b { hi = mid; } else if f >= e { lo = mid + 1; } else { return true; }
    }
    false
}

/// True if `frame` lies inside an Untyped region (so it is owned by the untyped
/// bitmap, NOT by a standalone PMM allocation). Page-table teardown must not call
/// pmm::free_frame on such a page: doing so would hand an untyped-owned frame to
/// the PMM allocator while the untyped can still retype it (double ownership ->
/// later reuse corrupts the new owner; exec VSpace swap segfault, issue #22).
pub fn is_untyped_frame(frame: u64) -> bool {
    let f = frame & !0xfff;
    unsafe {
        for i in 0..objs().len() {
            let e = &(*objs())[i];
            if e.live && e.ty == ObjType::Untyped && e.frame != 0 && e.mmio_len != 0 {
                if f >= (e.frame & !0xfff) && f < e.frame + e.mmio_len { return true; }
            }
        }
    }
    false
}

/// Revoke matching capabilities from a specific table (e.g. the kernel's own).
pub fn revoke_in(table: &mut CapTable, id: u64) -> usize {
    table.revoke_object(id)
}

#[allow(dead_code)]
pub fn kinds() -> [ObjKind; 0] {
    let _ = Rights::NONE;
    []
}
