//! Object subsystem: table.

use super::*;
use crate::pmm;
use crate::cap::{CapTable, ObjKind, Rights};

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
pub(crate) struct Entry {
    pub(crate) live: bool,
    pub(crate) ty: ObjType,
    /// Physical frame backing a SharedPage (0 for endpoints).
    pub(crate) frame: u64,
    /// Device MMIO base + length (for Device objects), or region length.
    pub(crate) mmio_base: u64,
    pub(crate) mmio_len: u64,
    /// Notification: pending signal bits (seL4-style bitmap; OR-accumulated by
    /// notify, atomically returned+cleared by wait).
    pub(crate) pending: u64,
    /// Notification: task blocked waiting on it (-1 none).
    pub(crate) waiter: i16,
    /// Notification: TCB bound to it via Notification_Bind (seL4 bound-TCB
    /// notification): signalling wakes this task even when it is not the
    /// registered waiter (-1 none).
    pub(crate) bound_tcb: i16,
    /// Notification: bound IRQ number (255 = none).
    pub(crate) irq: u8,
    /// True if this object's physical memory was carved from an Untyped (so it
    /// must not free the frames on destroy — the untyped owns them).
    pub(crate) from_untyped: bool,
    /// TCB objects: the scheduler task id this TCB is bound to (-1 = none yet),
    /// its configure-time entry/stack, and the kernel-stack physical base the
    /// TCB object owns (0 = kernel-allocated fallback).
    pub(crate) tcb_tid: i16,
    pub(crate) tcb_entry: u64,
    pub(crate) tcb_stack: u64,
    pub(crate) tcb_kstack: u64,
    /// SchedContext objects: budget/period in ticks (bound TCB inherits these),
    /// and the task tid this SC is bound to (-1 = unbound).
    pub(crate) sc_budget: u64,
    pub(crate) sc_period: u64,
    pub(crate) sc_tcb: i16,
    /// seL4 MCS refill list: up to MAX_SC_REFILL (budget, period) pairs applied
    /// in sequence, each granting `budget` ticks per `period` ticks. Refill 0 is
    /// the primary (seL4 SchedControl_Configure) refill; further refills are
    /// appended with SC_M_ADD_REFILL.
    pub(crate) sc_refill: [(u64, u64); MAX_SC_REFILL],
    pub(crate) sc_refill_n: u8,
    /// Frame reference count: number of live VSpace mappings of a Frame-backed
    /// object (seL4-style frame cap sharing). A Frame is not freed while mapped.
    pub(crate) frame_refs: u32,
    /// Frame object size in bytes: 4096 (4 KiB), 0x20_0000 (2 MiB) or 0x4000_0000
    /// (1 GiB) — seL4-style sized frame objects. 0 for non-Frame kinds.
    pub(crate) frame_size: u64,
    /// VSpace: generation bumped on every map/unmap/protect performed from a
    /// different address space (the target VSpace's TLB must be flushed before
    /// its task runs). 0 for other object kinds.
    pub(crate) tlb_gen: u32,
    /// SharedRegion: a UNIQUE, monotonic slot used to derive its user VA. This is
    /// deliberately NOT the object-table index (which is reused on destroy): reusing
    /// the index for a new region would give it the SAME VA as a dead region whose
    /// PTEs may still be present in some task -> aliasing and spurious #PF. A fresh
    /// monotonic slot per region guarantees distinct VAs for the life of the system.
    pub(crate) va_slot: u32,
    /// Reply object: the caller tid this reply capability targets, and the caller's
    /// call sequence number at the time the binding was saved (a later Call from the
    /// same caller has a different seq, so a stale saved reply cap cannot deliver
    /// into an unrelated call).
    pub(crate) reply_to: i16,
    pub(crate) reply_seq: u64,
    /// CNode object: heap-allocated capability table (null for other kinds).
    pub(crate) cnode: *mut crate::cap::CapTable,
}

pub(crate) const DEAD: Entry = Entry {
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
pub(crate) static mut OBJS: Option<alloc::vec::Vec<Entry>> = None;

/// Access the object table, initialising it to the starting capacity on first use.
#[inline]
pub(crate) fn objs() -> &'static mut alloc::vec::Vec<Entry> {
    unsafe {
        if (*core::ptr::addr_of!(OBJS)).is_none() {
            let mut v = alloc::vec::Vec::with_capacity(MAX_OBJ);
            for _ in 0..MAX_OBJ {
                v.push(DEAD);
            }
            OBJS = Some(v);
        }
        (*core::ptr::addr_of_mut!(OBJS)).as_mut().unwrap()
    }
}

/// Number of live objects and the free-slot hint (issue #25). Previously every
/// create did `reserve_one_obj()`'s `all(|e| e.live)` scan plus a from-0 scan
/// for the first dead slot -> O(N^2) across N creations (30k cycles per Frame
/// at 5000 live frames). Now: live count decides growth in O(1), and
/// `FreeObjSlots` scans from the hint; destroy/reset moves the hint back.
pub(crate) static mut LIVE_OBJS: usize = 0;

pub(crate) static mut OBJ_HINT: usize = 0;

/// Ensure the object table has at least one dead slot, growing it (doubling)
/// when every slot is live (O(1) via LIVE_OBJS; no full-table scan).
pub(crate) fn reserve_one_obj() {
    let len = objs().len();
    if unsafe { LIVE_OBJS } >= len {
        let n = len * 2;
        reserve_objs(n.max(MAX_OBJ));
    }
}

/// Mark object slot `i` dead and let future allocations reuse it.
pub(crate) fn free_obj_slot(i: usize) {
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
pub(crate) struct FreeObjSlots { idx: usize, end: usize }

impl FreeObjSlots {
    pub(crate) fn new() -> Self {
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

pub(crate) fn reserve_objs(n: usize) {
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
pub(crate) static mut UNTYPED_BITS: Option<alloc::vec::Vec<alloc::vec::Vec<u64>>> = None;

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
pub(crate) static mut EPQ: Option<alloc::vec::Vec<*mut crate::sched::Endpoint>> = None;

pub(crate) fn epq() -> &'static mut alloc::vec::Vec<*mut crate::sched::Endpoint> {
    unsafe {
        if (*core::ptr::addr_of!(EPQ)).is_none() {
            let mut v = alloc::vec::Vec::with_capacity(MAX_OBJ);
            for _ in 0..MAX_OBJ { v.push(core::ptr::null_mut()); }
            EPQ = Some(v);
        }
        (*core::ptr::addr_of_mut!(EPQ)).as_mut().unwrap()
    }
}

/// Make sure the endpoint-pointer side table covers object index `i`.
pub(crate) fn ensure_epq(i: usize) -> bool {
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
pub(crate) fn alloc_ep_queue() -> *mut crate::sched::Endpoint {
    let layout = core::alloc::Layout::new::<crate::sched::Endpoint>();
    unsafe {
        let p = alloc::alloc::alloc(layout) as *mut crate::sched::Endpoint;
        if p.is_null() { return core::ptr::null_mut(); }
        core::ptr::write(p, crate::sched::Endpoint::new());
        p
    }
}

/// Free an Endpoint wait-queue object previously returned by alloc_ep_queue.
pub(crate) fn free_ep_queue(p: *mut crate::sched::Endpoint) {
    if p.is_null() { return; }
    unsafe {
        alloc::alloc::dealloc(p as *mut u8, core::alloc::Layout::new::<crate::sched::Endpoint>());
    }
}

/// Per-object scatter frame lists. A SharedRegion may be backed by NON-contiguous
/// physical frames (issue #1: guest RAM is physically fragmented / has MMIO holes).
/// For such regions this holds the host-physical frame of each page in order; an
/// empty list means the region is one contiguous physical run (classic path).
pub(crate) static mut REGION_FRAMES: Option<alloc::vec::Vec<alloc::vec::Vec<u64>>> = None;

#[inline]
pub(crate) fn rframes() -> &'static mut alloc::vec::Vec<alloc::vec::Vec<u64>> {
    unsafe {
        if (*core::ptr::addr_of!(REGION_FRAMES)).is_none() {
            let mut v = alloc::vec::Vec::with_capacity(MAX_OBJ);
            for _ in 0..MAX_OBJ { v.push(alloc::vec::Vec::new()); }
            REGION_FRAMES = Some(v);
        }
        (*core::ptr::addr_of_mut!(REGION_FRAMES)).as_mut().unwrap()
    }
}

#[inline]
pub(crate) fn ubits() -> &'static mut alloc::vec::Vec<alloc::vec::Vec<u64>> {
    unsafe {
        if (*core::ptr::addr_of!(UNTYPED_BITS)).is_none() {
            let mut v = alloc::vec::Vec::with_capacity(MAX_OBJ);
            for _ in 0..MAX_OBJ { v.push(alloc::vec::Vec::new()); }
            UNTYPED_BITS = Some(v);
        }
        (*core::ptr::addr_of_mut!(UNTYPED_BITS)).as_mut().unwrap()
    }
}

/// Object ids live in a high range so they never collide with the small
/// endpoint indices (1, 3, 10, 11) used directly as `ObjKind::Endpoint(n)`.
pub(crate) const OBJ_ID_BASE: u64 = 0x1000_0000;

/// Monotonic SharedRegion VA-slot allocator (never reused). Region VAs are
/// REGION_VA_BASE + va_slot*stride; using a fresh slot per region prevents two
/// regions from ever sharing a VA (the old `id & 0xffff` scheme collided when an
/// object-table index was reused, giving a live region the dead region's VA).
pub(crate) static mut NEXT_VA_SLOT: u32 = 1; // 0 reserved as "none"

/// Recycled region VA slots. Sv39 (riscv64) has a 256 GiB user VA window and a
/// 256 MiB region stride, so only ~384 distinct slots exist; a monotonic,
/// never-reused allocator ran past the Sv39 canonical limit (VA 0x40_0000_0000)
/// in concurrent fs clients that create/destroy a SharedBuffer per read. Slots
/// are returned on destroy AFTER unmap_frame_everywhere cleared the PTEs.
pub(crate) static mut FREE_VA_SLOTS: Option<alloc::vec::Vec<u32>> = None;

pub(crate) fn alloc_va_slot() -> u32 {
    unsafe {
        if (*core::ptr::addr_of!(FREE_VA_SLOTS)).is_none() { FREE_VA_SLOTS = Some(alloc::vec::Vec::new()); }
        if let Some(f) = (*core::ptr::addr_of_mut!(FREE_VA_SLOTS)).as_mut() {
            if let Some(v) = f.pop() { return v; }
        }
        let v = NEXT_VA_SLOT; NEXT_VA_SLOT = NEXT_VA_SLOT.wrapping_add(1);
        v
    }
}

pub(crate) fn free_va_slot(v: u32) {
    if v == 0 { return; }
    unsafe {
        if (*core::ptr::addr_of!(FREE_VA_SLOTS)).is_none() { FREE_VA_SLOTS = Some(alloc::vec::Vec::new()); }
        if let Some(f) = (*core::ptr::addr_of_mut!(FREE_VA_SLOTS)).as_mut() { f.push(v); }
    }
}

/// The unique VA slot of a live SharedPage (used by PAGE_MAP).
pub fn shared_va_slot(id: u64) -> Option<u32> {
    let i = idx(id)?;
     {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::SharedPage {
            Some((*objs())[i].va_slot)
        } else { None }
    }
}

/// The unique VA slot of a live SharedRegion (used by the mapping code).
pub fn region_va_slot(id: u64) -> Option<u32> {
    let i = idx(id)?;
     {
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
             {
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
             {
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
             {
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
             {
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
             {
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
                     { (*objs())[i].cnode = ptr; }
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
     {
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
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Vcpu {
                Some((*objs())[i].mmio_base)
            } else { None }
        },
        None => None,
    }
}

pub(crate) fn entry(id: u64) -> Option<&'static mut Entry> {
    let i = idx(id)?;
     {
        if (*objs())[i].live {
            Some(&mut (*objs())[i])
        } else {
            None
        }
    }
}

/// The boot untyped: the single Untyped object covering all RAM the kernel
/// gives to the root task at boot (seL4: all memory comes from untyped caps).
pub(crate) static mut BOOT_UNTYPED_ID: u64 = 0;

/// Kernel boot untyped pool (the root task's memory). The kernel, acting as the
/// seL4/Genode root task, carves its boot-internal image regions from this pool
/// instead of calling the allocator directly — so boot allocation is
/// untyped-backed (like a root task's untyped). A bump pointer hands out
/// sub-ranges; the pool is permanent (root-task untyped is never freed).
pub(crate) static mut BOOT_UNTYPED_BASE: u64 = 0;

pub(crate) static mut BOOT_UNTYPED_OFF: u64 = 0;

pub(crate) static mut BOOT_UNTYPED_LEN: u64 = 0;

pub(crate) static mut VSPACE_GENS: Option<alloc::vec::Vec<VSpaceInfo>> = None;

/// Frames whose owning Frame object was destroyed while still mapped: freed
/// when the last VSpace mapping drops (it is the unmap path that parks the PTE
/// cleanup, so destroy stays O(1) and never scans other tasks' page tables).
pub(crate) static mut DEFERRED_FREE: Option<alloc::vec::Vec<(u64, u64)>> = None; // (phys_base, size)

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
     {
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
        Some(i) =>  {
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
     {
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
        Some(i) =>  {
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
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Reply && (*objs())[i].reply_to >= 0 {
                Some(((*objs())[i].reply_to, (*objs())[i].reply_seq))
            } else { None }
        },
        None => None,
    }
}

/// Number of object table entries (for scanners that must walk them).
pub fn object_count() -> usize {
     objs().len()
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
         {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Device {
                (*objs())[i].irq = irq;
            }
        }
    }
}

/// The platform IRQ line (GSI / GIC INTID / PLIC source) of a Device object.
pub fn device_irq(id: u64) -> Option<u8> {
    match idx(id) {
        Some(i) =>  {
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
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Device {
                Some(((*objs())[i].mmio_base, (*objs())[i].mmio_len))
            } else {
                None
            }
        },
        None => None,
    }
}

pub(crate) fn idx(id: u64) -> Option<usize> {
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
        Some(i) =>  { (*objs())[i].live },
        None => false,
    }
}

pub fn obj_type(id: u64) -> Option<ObjType> {
    match idx(id) {
        Some(i) =>  {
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
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::SharedPage {
                Some((*objs())[i].frame)
            } else {
                None
            }
        },
        None => None,
    }
}

/// Is `frame` the backing frame of any live object that owns it (SharedPage or
/// a Frame carved from PMM)? free_user_space must never free such a page: the
/// object's capability holder still owns it (seL4: Frame is an independent
/// object; VSpace does not own mapped Frames).
pub fn is_live_object_frame(frame: u64) -> bool {
    let f = frame & !0xfff;
     {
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
     {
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
     {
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
     {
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

pub(crate) struct VSpaceInfo { pub(crate) root: u64, pub(crate) gen: u32, pub(crate) pcid: u16, pub(crate) tlbbitmap: u64 }
