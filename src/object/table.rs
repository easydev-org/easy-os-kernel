//! Object table: first-class kernel objects (seL4 object model).
#![allow(dead_code)]

use super::*;
use crate::pmm;
use crate::sync::SyncCell;
use core::sync::atomic::AtomicU64;

pub const MAX_OBJ: usize = 512;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ObjType {
    Endpoint,
    Notification,
    Untyped,
    Frame,
    Tcb,
    SchedContext,
    VSpace,
    Vcpu,
    Reply,
    CNode,
    IrqHandler,
    PageTable,
    IrqControl,
    AsidPool,
    IoPort,
    IoPageTable,
    EptPml4,
    EptPdpt,
    EptPd,
    EptPt,
    IosSpace,
}

pub const MAX_SC_REFILL: usize = 16;

/// Endpoint object state (seL4 `endpoint_t`): send/receive wait queues.
#[derive(Clone, Copy)]
pub(crate) struct EpState {
    pub(crate) q: crate::sched::Endpoint,
}
impl EpState {
    pub(crate) const fn new() -> Self { EpState { q: crate::sched::Endpoint::new() } }
}

/// Notification object state (seL4 `notification_t`).
#[derive(Clone, Copy)]
pub(crate) struct NtfnState {
    /// Bound SchedContext object id.
    pub(crate) sc: u64,
    /// seL4 NtfnState (0=Idle,1=Waiting,2=Active).
    pub(crate) state: u8,
    pub(crate) q: crate::sched::WaitQ,
    pub(crate) badge: u64,
}
impl NtfnState {
    pub(crate) const fn new() -> Self { NtfnState { sc: 0, state: 0, q: crate::sched::WaitQ::new(), badge: 0 } }
}

/// SchedContext object state (seL4 `sched_context_t`): budget/period, refill
/// circular queue and binding fields.
#[derive(Clone, Copy)]
pub(crate) struct ScState {
    pub(crate) budget: u64,
    pub(crate) period: u64,
    pub(crate) tcb: i32,
    pub(crate) badge: u64,
    pub(crate) sporadic: bool,
    pub(crate) max_refills: u8,
    pub(crate) consumed: u64,
    pub(crate) ntfn: u64,
    pub(crate) refill_n: u8,
    pub(crate) refill_head: u8,
    pub(crate) refill_tail: u8,
    pub(crate) refill_max: u8,
    pub(crate) core: u64,
}
impl ScState {
    pub(crate) const fn new() -> Self {
        ScState {
            budget: 0, period: 0, tcb: -1, badge: 0, sporadic: false, max_refills: 0,
            consumed: 0, ntfn: 0, refill_n: 0,
            refill_head: 0, refill_tail: 0, refill_max: 0, core: 0,
        }
    }
}

/// VSpace object state (seL4 `vspace_t`): TLB generation, canonical PCID and
/// per-core TLB bitmap.
#[derive(Clone, Copy)]
pub(crate) struct VsState {
    pub(crate) gen: u32,
    pub(crate) pcid: u16,
    pub(crate) tlbbitmap: u64,
}
impl VsState {
    pub(crate) const fn new() -> Self { VsState { gen: 0, pcid: 0, tlbbitmap: 0 } }
}

/// Reply object state (seL4 `reply_t`, 32 bytes = 1 << REPLY_BITS): replyTCB
/// (tid + canGrant), replySC, replyPrev, replyNext plus the call sequence used
/// to reject stale reply reuse.
#[derive(Clone, Copy)]
#[repr(C)]
pub(crate) struct ReplyState {
    /// replyTCB.replyTCBPtr (tid; -1 = none) | replyTCB.replyCanGrant in bit 32.
    pub(crate) tcb_grant: u64,
    pub(crate) sc: u64,
    pub(crate) prev: u64,
    pub(crate) next: u64,
}
impl ReplyState {
    pub(crate) const fn new() -> Self {
        ReplyState { tcb_grant: u64::MAX, sc: 0, prev: 0, next: 0 }
    }
    #[inline] pub(crate) fn to(&self) -> i32 { self.tcb_grant as u32 as i32 }
    #[inline] pub(crate) fn set_to(&mut self, tid: i32) {
        self.tcb_grant = (self.tcb_grant & 0xffff_ffff_0000_0000) | (tid as u32 as u64);
    }
    #[inline] pub(crate) fn can_grant(&self) -> bool { (self.tcb_grant >> 32) & 1 != 0 }
    #[inline] pub(crate) fn set_can_grant(&mut self, g: bool) {
        self.tcb_grant = (self.tcb_grant & !(1 << 32)) | ((g as u64) << 32);
    }
}

/// IRQ handler object state (seL4 `irq_handler` / interrupt_t).
#[derive(Clone, Copy)]
pub(crate) struct IrqHandlerState {
    pub(crate) irq: u8,
    pub(crate) active: bool,
    pub(crate) ioapic: u8,
    pub(crate) pin: u8,
    pub(crate) trigger: bool,
    pub(crate) bus: u8,
    pub(crate) dev: u8,
    pub(crate) func: u8,
    pub(crate) handle: u8,
}
impl IrqHandlerState {
    pub(crate) const fn new() -> Self {
        IrqHandlerState { irq: 255, active: false, ioapic: 255, pin: 255,
            trigger: false, bus: 0, dev: 0, func: 0, handle: 0 }
    }
}

/// ASID pool object state (seL4 `asid_pool_t`).
#[derive(Clone, Copy)]
pub(crate) struct AsidPoolState {
    pub(crate) base: u64,
    pub(crate) used: u64,
}
impl AsidPoolState {
    pub(crate) const fn new() -> Self { AsidPoolState { base: 0, used: 0 } }
}

/// ASID pool object state (seL4 `asid_pool_t` = 4 KiB: 512 asid_map_t
/// entries). easyos keeps the pool's base ASID and allocated-slot bitmap; for
/// an AsidPool carved from untyped they live in the object's own memory at
/// `Entry.frame` (zeroed on retype). VSpace/EptPml4 (stored ASID) and IoPort
/// (first/last port) reuse the Entry `asid` field directly.
pub(crate) const ASID_POOL_STATE_BYTES: usize = 16;
const _: () = assert!(core::mem::size_of::<AsidPoolState>() <= ASID_POOL_STATE_BYTES);
const _: () = assert!(ASID_POOL_STATE_BYTES <= (1usize << crate::abi::ASID_POOL_BITS));

#[inline]
pub(crate) fn asid_pool_state_mut(e: &Entry) -> &'static mut AsidPoolState {
    if e.ty == ObjType::AsidPool && e.from_untyped && e.frame != 0
        && e.mmio_len >= ASID_POOL_STATE_BYTES as u64
    {
        unsafe { &mut *(e.frame as *mut AsidPoolState) }
    } else {
        let p = core::ptr::addr_of!(e.asid) as *mut AsidPoolState;
        unsafe { &mut *p }
    }
}

/// Initialise an ASID pool object's memory (seL4 createObject(ASIDPool)):
/// zero the 4 KiB object page and write the pool base.
pub fn init_asid_pool_memory(base: u64, base_asid: u64) {
    if base == 0 { return; }
    unsafe {
        core::ptr::write_bytes(base as *mut u8, 0, 1usize << crate::abi::ASID_POOL_BITS);
        core::ptr::write(base as *mut AsidPoolState, AsidPoolState { base: base_asid, used: 0 });
    }
}

/// Frame object state (seL4 `user_data_t` page frame).
#[derive(Clone, Copy)]
pub(crate) struct FrameState {
    pub(crate) refs: u32,
    pub(crate) size: u64,
    pub(crate) device: bool,
}
impl FrameState {
    pub(crate) const fn new() -> Self { FrameState { refs: 0, size: 0, device: false } }
}

/// PageTable / EPT / IOPageTable object mapping state.
#[derive(Clone, Copy)]
pub(crate) struct TableState {
    /// Explicit PageTable: parent VSpace object id + mapped VA.
    pub(crate) parent_vspace: u64,
    pub(crate) mapped_addr: u64,
    /// EPT: parent EPT PML4 object id + mapped GPA.
    pub(crate) ept_parent: u64,
    pub(crate) ept_gpa: u64,
    /// IOPageTable: IOSpace object id + level.
    pub(crate) iopt_ios: u64,
    pub(crate) iopt_level: i8,
}
impl TableState {
    pub(crate) const fn new() -> Self {
        TableState { parent_vspace: 0, mapped_addr: 0, ept_parent: 0, ept_gpa: 0,
            iopt_ios: 0, iopt_level: -1 }
    }
}

pub(crate) struct Entry {
    pub(crate) live: bool,
    pub(crate) ty: ObjType,
    pub(crate) frame: u64,
    pub(crate) mmio_base: u64,
    pub(crate) mmio_len: u64,
    pub(crate) bound_tcb: i32,
    pub(crate) from_untyped: bool,
    /// Untyped ownership: id of the parent untyped (0 if not carved from one)
    /// and number of live child objects carved from this untyped.
    pub(crate) untyped_parent: u64,
    pub(crate) untyped_children: u32,
    pub(crate) sc: ScState,
    pub(crate) fr: FrameState,
    pub(crate) reply: ReplyState,
    pub(crate) cnode: crate::cap::CapTable,
    /// Per-type object state (split out of the Entry union).
    pub(crate) ntfn: NtfnState,
    pub(crate) ep: EpState,
    pub(crate) vs: VsState,
    pub(crate) asid: AsidPoolState,
    pub(crate) irq_h: IrqHandlerState,
    pub(crate) tbl: TableState,
    pub(crate) vcpu_tcb: u64,
    /// Reply object call sequence (stale-reply-reuse guard; the seL4 reply_t
    /// fields themselves live in the reply object's untyped memory).
    pub(crate) reply_seq: u64,
}

/// Fault record stored in a TCB (seL4 `seL4_Fault_t` + lookup failure).
#[derive(Clone, Copy)]
pub struct FaultInfo {
    pub ty: u64,
    pub addr: u64,
    pub in_receive_phase: bool,
    pub fsr: u64,
    pub instruction_fault: bool,
    pub number: u64,
    pub code: u64,
    pub syscall_number: u64,
    pub badge: u64,
    /// seL4 Fault_Timeout consumed microseconds (set on delivery).
    pub consumed: u64,
}

impl FaultInfo {
    pub const fn null() -> Self {
        FaultInfo { ty: 0, addr: 0, in_receive_phase: false, fsr: 0,
            instruction_fault: false, number: 0, code: 0, syscall_number: 0, badge: 0, consumed: 0 }
    }
}

pub(crate) const DEAD: Entry = Entry {
    live: false, ty: ObjType::Endpoint, frame: 0, mmio_base: 0, mmio_len: 0,
    bound_tcb: -1, from_untyped: false,
    untyped_parent: 0, untyped_children: 0,
    sc: ScState::new(), fr: FrameState::new(), reply: ReplyState::new(),
    cnode: crate::cap::CapTable::new(),
    ntfn: NtfnState::new(), ep: EpState::new(), vs: VsState::new(),
    asid: AsidPoolState::new(), irq_h: IrqHandlerState::new(), tbl: TableState::new(),
    vcpu_tcb: 0,
    reply_seq: 0,
};

/// Entries per PMM page slab. A slab is one 4 KiB page filled with `Entry`
/// slots, allocated directly from the PMM (32 B/slot-level charging, no
/// 1024-byte KernelHeap size-class rounding, issue #33).
const ENTRIES_PER_SLAB: usize = crate::pmm::FRAME_SIZE / core::mem::size_of::<Entry>();

/// Slab-backed object table (seL4 keeps objects inside untyped memory; the
/// kernel-side bookkeeping table must not require a single multi-MiB
/// contiguous kernel-heap block to grow — issues #31/#33). Entries live in
/// 4 KiB PMM slabs (`ENTRIES_PER_SLAB` per page); only the slab pointer list
/// grows. Allocation failure is reported as `None` (NotEnoughMemory).
pub(crate) struct ObjTable {
    /// Packed slab pages, each holding `ENTRIES_PER_SLAB` `Entry` slots.
    slabs: alloc::vec::Vec<*mut Entry>,
    /// Open-addressing map from page frame number to slab index:
    /// `(page_num + 1) << 32 | slab_index`, 0 = empty. Resolves an object
    /// pointer (Entry address) back to its slot index in O(1).
    page_map: alloc::vec::Vec<u64>,
    len: usize,
}

impl ObjTable {
    const fn new() -> Self { ObjTable { slabs: alloc::vec::Vec::new(), page_map: alloc::vec::Vec::new(), len: 0 } }
    #[allow(dead_code)]
    pub(crate) fn clear(&mut self) {
        for p in self.slabs.drain(..) {
            crate::pmm::free_frame(p as u64);
        }
        self.page_map.clear();
        self.len = 0;
    }
    #[inline]
    pub(crate) fn len(&self) -> usize { self.len }

    fn map_slot(&mut self, page_num: u64) -> &mut u64 {
        let cap = self.page_map.len();
        let mut h = ((page_num.wrapping_mul(0x9E37_79B9_7F4A_7C15)) >> 32) as usize & (cap - 1);
        loop {
            let e = &self.page_map[h];
            if *e == 0 || (*e >> 32) == page_num + 1 { return &mut self.page_map[h]; }
            h = (h + 1) & (cap - 1);
        }
    }

    fn map_grow(&mut self) -> bool {
        let new_cap = if self.page_map.is_empty() { 64 } else { self.page_map.len() * 2 };
        let mut new = alloc::vec::Vec::new();
        if new.try_reserve_exact(new_cap).is_err() { return false; }
        new.resize(new_cap, 0u64);
        let old = core::mem::replace(&mut self.page_map, new);
        for e in old {
            if e != 0 {
                let page_num = (e >> 32) - 1;
                let h = self.map_slot(page_num);
                *h = e;
            }
        }
        true
    }

    fn map_insert(&mut self, page_num: u64, slab_idx: u32) -> bool {
        if self.page_map.is_empty() || (self.slabs.len() * 2) >= self.page_map.len() {
            if !self.map_grow() { return false; }
        }
        let slot = self.map_slot(page_num);
        *slot = ((page_num + 1) << 32) | (slab_idx as u64);
        true
    }

    fn map_find(&self, page_num: u64) -> Option<u32> {
        let cap = self.page_map.len();
        if cap == 0 { return None; }
        let mut h = ((page_num.wrapping_mul(0x9E37_79B9_7F4A_7C15)) >> 32) as usize & (cap - 1);
        loop {
            let e = self.page_map[h];
            if e == 0 { return None; }
            if (e >> 32) == page_num + 1 { return Some(e as u32); }
            h = (h + 1) & (cap - 1);
        }
    }

    /// Resolve an object pointer (Entry address) to its slot index.
    #[inline]
    pub(crate) fn index_of_ptr(&self, id: u64) -> Option<usize> {
        let page_num = id >> 12;
        let off = (id & 0xfff) as usize;
        let esz = core::mem::size_of::<Entry>();
        if off % esz != 0 { return None; }
        let k = off / esz;
        if k >= ENTRIES_PER_SLAB { return None; }
        let si = self.map_find(page_num)? as usize;
        let i = si * ENTRIES_PER_SLAB + k;
        if i < self.len { Some(i) } else { None }
    }

    /// Grow by one slab (a 4 KiB PMM page) when the current last slab is full.
    fn grow_one(&mut self) -> bool {
        if self.len % ENTRIES_PER_SLAB != 0 {
            // Current slab still has room: only the index must extend.
            if self.slabs.try_reserve(0).is_err() { return false; }
            self.len += 1;
            return true;
        }
        if self.slabs.try_reserve(1).is_err() { return false; }
        let page = match crate::pmm::alloc_frame() { Some(p) => p, None => return false };
        let slab_idx = self.slabs.len() as u32;
        if !self.map_insert(page >> 12, slab_idx) {
            crate::pmm::free_frame(page);
            return false;
        }
        let p = page as *mut Entry;
        unsafe {
            for i in 0..ENTRIES_PER_SLAB { core::ptr::write(p.add(i), DEAD); }
        }
        self.slabs.push(p);
        self.len += 1;
        true
    }
    #[inline]
    fn get(&self, i: usize) -> &Entry {
        let si = i / ENTRIES_PER_SLAB;
        let off = i % ENTRIES_PER_SLAB;
        unsafe { &*self.slabs[si].add(off) }
    }
    #[inline]
    fn get_mut(&mut self, i: usize) -> &mut Entry {
        let si = i / ENTRIES_PER_SLAB;
        let off = i % ENTRIES_PER_SLAB;
        unsafe { &mut *self.slabs[si].add(off) }
    }
}

impl core::ops::Index<usize> for ObjTable {
    type Output = Entry;
    #[inline]
    fn index(&self, i: usize) -> &Entry { self.get(i) }
}
impl core::ops::IndexMut<usize> for ObjTable {
    #[inline]
    fn index_mut(&mut self, i: usize) -> &mut Entry { self.get_mut(i) }
}

pub(crate) static OBJS: SyncCell<Option<ObjTable>> = SyncCell::new(None);

#[inline]
pub(crate) fn objs() -> &'static mut ObjTable {
    unsafe {
        if (*OBJS.get()).is_none() {
            *OBJS.get() = Some(ObjTable::new());
        }
        (*OBJS.get()).as_mut().unwrap()
    }
}

pub(crate) static LIVE_OBJS: SyncCell<usize> = SyncCell::new(0);
pub(crate) static OBJ_HINT: SyncCell<usize> = SyncCell::new(0);

pub(crate) fn reserve_one_obj() {
    let len = objs().len();
    if unsafe { *LIVE_OBJS.get() } >= len {
        let n = if len == 0 { MAX_OBJ } else { len * 2 };
        reserve_objs(n.max(MAX_OBJ));
    }
}

/// Allocate a free object slot, growing the paged table by one entry when
/// full. Returns None on allocation failure (seL4 NotEnoughMemory) instead of
/// aborting the kernel (issue #31).
pub(crate) fn alloc_obj_slot() -> Option<usize> {
    loop {
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live { return Some(i); }
        }
        let v = objs();
        if !v.grow_one() { return None; }
    }
}

pub(crate) fn free_obj_slot(i: usize) {
    unsafe {
        if (*objs())[i].live {
            (*objs())[i].live = false;
            if *LIVE_OBJS.get() > 0 { *LIVE_OBJS.get() -= 1; }
        }
        if i < *OBJ_HINT.get() { *OBJ_HINT.get() = i; }
    }
}

pub(crate) struct FreeObjSlots { idx: usize, end: usize }
impl FreeObjSlots {
    pub(crate) fn new() -> Self {
        let len = objs().len();
        FreeObjSlots { idx: unsafe { *OBJ_HINT.get() }, end: len }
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
                    *LIVE_OBJS.get() += 1;
                    *OBJ_HINT.get() = self.idx;
                    return Some(i);
                }
            }
            None
        }
    }
}

pub(crate) fn reserve_objs(n: usize) {
    let v = objs();
    while v.len() < n {
        if !v.grow_one() { break; }
    }
}

/// Object id = the Entry's address (seL4 object-pointer model): the identity
/// mapped physical address of the object's table entry.
#[inline]
pub(crate) fn obj_id_at(i: usize) -> u64 {
    let e = &(*objs())[i] as *const Entry;
    e as u64
}

fn new_entry(ty: ObjType) -> Entry {
    let mut e = DEAD;
    e.live = true;
    e.ty = ty;
    e.bound_tcb = -1;
    e.irq_h.irq = 255;
    e
}

fn alloc_slot(ty: ObjType, mut init: impl FnMut(&mut Entry)) -> Option<u64> {
    let i = alloc_obj_slot()?;
    let mut e = new_entry(ty);
    init(&mut e);
    (*objs())[i] = e;
    Some(obj_id_at(i))
}

/// Create a Frame object backed by an already-owned physical page `pa`
/// (seL4 boot: the frame is carved from existing memory without allocating a
/// new PMM page). `from_untyped` marks kernel-owned boot memory that must not
/// be returned to the PMM on destroy. Avoids the PMM page leak of calling
/// `create(Frame)` and overwriting `e.frame` (A43/A44/B6).
pub fn create_frame_at(pa: u64, size: u64, from_untyped: bool) -> Option<u64> {
    let _bkl = crate::sync::BKL.lock();
    alloc_slot(ObjType::Frame, |e| {
        e.frame = pa;
        e.fr.size = size;
        e.from_untyped = from_untyped;
    })
}

/// Create a new object of `ty`; returns its object id.
pub fn create(ty: ObjType) -> Option<u64> {
    match ty {
        ObjType::Frame => {
            let f = pmm::alloc_frame()?;
            unsafe { core::ptr::write_bytes(f as *mut u8, 0, pmm::FRAME_SIZE) };
            let id = alloc_slot(ObjType::Frame, |e| { e.frame = f; e.fr.size = 4096; });
            if id.is_none() { pmm::free_frame(f); }
            id
        }
        ObjType::VSpace => {
            let root = crate::arch::new_kernel_space();
            alloc_slot(ObjType::VSpace, |e| { e.mmio_base = root; e.fr.size = 4096; })
        }
        ObjType::Reply | ObjType::IrqHandler | ObjType::IrqControl | ObjType::AsidPool => {
            alloc_slot(ty, |_| {})
        }
        ObjType::SchedContext => {
            // Kernel-created SchedContext (boot init SC): give it an object page
            // from the kernel metadata pool so its core + refill queue live in
            // object memory like retyped SCs (seL4 boot creates it from untyped).
            let page = pmm::alloc_meta_contiguous(1)?;
            let id = alloc_slot(ObjType::SchedContext, |e| {
                e.frame = page;
                e.mmio_len = pmm::FRAME_SIZE as u64;
                e.from_untyped = false;
            });
            if id.is_none() { pmm::free_frame(page); return None; }
            crate::object::init_sched_context_memory(page, 12);
            id
        }
        ObjType::PageTable => {
            let frame = crate::pagetable::alloc_table_frame()?;
            let id = alloc_slot(ObjType::PageTable, |e| { e.frame = frame; e.fr.size = 4096; });
            if id.is_none() { pmm::free_frame(frame); }
            id
        }
        ObjType::CNode => {
            let id = alloc_slot(ObjType::CNode, |_| {})?;
            if let Some(i) = idx(id) {
                if !(*objs())[i].cnode.init(crate::abi::ROOT_CNODE_SIZE_BITS as u8) {
                    free_obj_slot(i);
                    return None;
                }
            }
            Some(id)
        }
        ObjType::Tcb => {
            // seL4 TCB object memory: cte_t[TCB_CNODE_SLOTS] at offset 0 plus
            // tcb_t state at TCB_OFFSET, inside 1<<TCB_BITS contiguous bytes.
            let bytes = 1usize << crate::abi::TCB_BITS;
            let frames = (bytes + pmm::FRAME_SIZE - 1) / pmm::FRAME_SIZE;
            let base = pmm::alloc_meta_contiguous(frames)?;
            unsafe { core::ptr::write_bytes(base as *mut u8, 0, bytes); }
            let id = alloc_slot(ObjType::Tcb, |e| {
                e.frame = base;
                e.mmio_len = bytes as u64;
                e.from_untyped = false;
            });
            if id.is_none() {
                for f in 0..frames { pmm::free_frame(base + (f * pmm::FRAME_SIZE) as u64); }
                return None;
            }
            crate::object::init_tcb_object_memory(base);
            id
        }
        ObjType::Endpoint => alloc_slot(ObjType::Endpoint, |_| {}),
        _ => create_full(ty, 0, 0),
    }
}

pub fn create_vspace_for_root(root: u64) -> Option<u64> {
    let _bkl = crate::sync::BKL.lock();
    alloc_slot(ObjType::VSpace, |e| { e.mmio_base = root; e.fr.size = 4096; })
}

pub fn create_vcpu() -> Option<u64> {
    let _ = crate::vmm::create;
    None
}

pub fn vcpu_handle(id: u64) -> Option<u64> {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Vcpu => Some((*objs())[i].mmio_base),
        _ => None,
    }
}

pub(crate) fn entry(id: u64) -> Option<&'static mut Entry> {
    let i = idx(id)?;
    if (*objs())[i].live { Some(&mut (*objs())[i]) } else { None }
}

pub(crate) static BOOT_UNTYPED_ID: AtomicU64 = AtomicU64::new(0);

pub(crate) static BOOT_UNTYPED_BASE: AtomicU64 = AtomicU64::new(0);
pub(crate) static BOOT_UNTYPED_OFF: SyncCell<u64> = SyncCell::new(0);
pub(crate) static BOOT_UNTYPED_LEN: AtomicU64 = AtomicU64::new(0);


/// Create an object of `ty` with a preallocated MMIO base/len (used by the
/// root task's device/IO-space plumbing).
pub fn create_full(ty: ObjType, mmio_base: u64, mmio_len: u64) -> Option<u64> {
    let _bkl = crate::sync::BKL.lock();
    alloc_slot(ty, |e| {
        e.mmio_base = mmio_base; e.mmio_len = mmio_len;
    })
}

pub fn endpoint_index(id: u64) -> Option<usize> {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Endpoint => Some(i),
        _ => None,
    }
}

/// seL4 `endpoint_t`: an endpoint's send/receive wait queues live in the
/// endpoint object's own untyped memory at `Entry.frame` (16 bytes, zeroed on
/// retype => empty queues). Kernel-created endpoints without untyped backing
/// fall back to the Entry copy.
#[inline]
pub(crate) fn ep_queue_mut(e: &mut Entry) -> &'static mut crate::sched::Endpoint {
    if e.ty == ObjType::Endpoint && e.frame != 0 {
        unsafe { &mut *(e.frame as *mut crate::sched::Endpoint) }
    } else {
        unsafe { &mut *(&mut e.ep.q as *mut crate::sched::Endpoint) }
    }
}

/// seL4 `notification_t` (MCS, 64 bytes): notification state, badge and wait
/// queue live in the notification object's own untyped memory at `Entry.frame`
/// (zeroed on retype == idle/empty). Falls back to the Entry copy when the
/// object has no untyped backing.
#[inline]
pub(crate) fn ntfn_state_mut(e: &mut Entry) -> &'static mut NtfnState {
    if e.ty == ObjType::Notification && e.frame != 0
        && e.mmio_len >= core::mem::size_of::<NtfnState>() as u64
    {
        unsafe { &mut *(e.frame as *mut NtfnState) }
    } else {
        unsafe { &mut *(&mut e.ntfn as *mut NtfnState) }
    }
}

/// SchedContext object layout (seL4 `sched_context_t` + refill array): the
/// core state sits at the object base and the `(rTime, rAmount)` refill queue
/// immediately after it, both inside the object's untyped memory. The core is
/// smaller than seL4's 96-byte sched_context_t; compile-time asserts keep it
/// within the seL4 core size and the minimum 128-byte SC object able to hold
/// the two MIN_REFILLS entries.
pub(crate) const SC_CORE_SIZE: usize = core::mem::size_of::<ScState>();
const _: () = assert!(SC_CORE_SIZE <= 96);
const _: () = assert!(SC_CORE_SIZE + 2 * 16 <= (1usize << crate::abi::MIN_SCHED_CONTEXT_BITS));

#[inline]
pub(crate) fn sc_state_mut(e: &Entry) -> &'static mut ScState {
    if e.ty == ObjType::SchedContext && e.frame != 0 && e.mmio_len >= SC_CORE_SIZE as u64 {
        unsafe { &mut *(e.frame as *mut ScState) }
    } else {
        let p = core::ptr::addr_of!(e.sc) as *mut ScState;
        unsafe { &mut *p }
    }
}

/// Refill capacity of an SC object: `(size - core) / 16`, capped at
/// `MAX_SC_REFILL` (seL4 `seL4_MaxExtraRefills` limits the user-visible
/// capacity to the same object-size formula).
#[inline]
pub(crate) fn sc_refill_cap(e: &Entry) -> usize {
    if e.ty == ObjType::SchedContext && e.frame != 0 && e.mmio_len > SC_CORE_SIZE as u64 {
        (((e.mmio_len - SC_CORE_SIZE as u64) / 16) as usize).min(MAX_SC_REFILL)
    } else { 0 }
}

#[inline]
pub(crate) fn sc_refill_get(e: &Entry, idx: usize) -> (u64, u64) {
    if idx >= sc_refill_cap(e) { return (0, 0); }
    unsafe { *((e.frame + SC_CORE_SIZE as u64) as *const (u64, u64)).add(idx) }
}

#[inline]
pub(crate) fn sc_refill_set(e: &Entry, idx: usize, v: (u64, u64)) {
    if idx >= sc_refill_cap(e) { return; }
    unsafe { *((e.frame + SC_CORE_SIZE as u64) as *mut (u64, u64)).add(idx) = v; }
}

/// Initialise a SchedContext object's memory (seL4 createObject(SchedContext)):
/// core state at base (tcb = -1) and a zeroed refill queue after it.
pub fn init_sched_context_memory(base: u64, size_bits: u32) {
    if base == 0 || size_bits < crate::abi::MIN_SCHED_CONTEXT_BITS || size_bits > 20 { return; }
    let bytes = 1usize << size_bits;
    unsafe {
        core::ptr::write_bytes(base as *mut u8, 0, bytes);
        core::ptr::write(base as *mut ScState, ScState::new());
    }
}

/// seL4 `reply_t` (32 bytes = 1 << REPLY_BITS): reply state lives in the
/// reply object's own untyped memory at `Entry.frame` (zeroed on retype, then
/// `to = -1` is written by `init_reply_object_memory`). Falls back to the
/// Entry copy when the object has no untyped backing.
#[inline]
pub(crate) fn reply_state_mut(e: &mut Entry) -> &'static mut ReplyState {
    if e.ty == ObjType::Reply && e.frame != 0
        && e.mmio_len >= core::mem::size_of::<ReplyState>() as u64
    {
        unsafe { &mut *(e.frame as *mut ReplyState) }
    } else {
        unsafe { &mut *(&mut e.reply as *mut ReplyState) }
    }
}

/// Initialise a reply object's in-untyped state (seL4 createObject(Reply)).
pub fn init_reply_object_memory(base: u64) {
    if base == 0 { return; }
    unsafe { core::ptr::write(base as *mut ReplyState, ReplyState::new()); }
}

const _: () = assert!(core::mem::size_of::<ReplyState>()
    <= (1usize << crate::abi::REPLY_BITS));
const _: () = assert!(core::mem::size_of::<crate::sched::Endpoint>()
    <= (1usize << crate::abi::ENDPOINT_BITS));
const _: () = assert!(core::mem::size_of::<NtfnState>()
    <= (1usize << crate::abi::NOTIFICATION_BITS));

pub fn endpoint_queue(id: u64) -> Option<&'static mut crate::sched::Endpoint> {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Endpoint =>
            Some(ep_queue_mut(&mut (*objs())[i])),
        _ => None,
    }
}

pub fn endpoint_queue_by_index(i: usize) -> Option<&'static mut crate::sched::Endpoint> {
    if i >= objs().len() { return None; }
    if !(*objs())[i].live || (*objs())[i].ty != ObjType::Endpoint { return None; }
    Some(ep_queue_mut(&mut (*objs())[i]))
}

pub fn reply_obj_set(id: u64, caller: i32, seq: u64) -> bool {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Reply => {
            reply_state_mut(&mut (*objs())[i]).set_to(caller);
            (*objs())[i].reply_seq = seq;
            true
        }
        _ => false,
    }
}

/// seL4 MCS `reply_tcb.replyCanGrant`: set when the call is linked.
pub fn reply_obj_set_grant(id: u64, can_grant: bool) {
    if let Some(i) = idx(id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::Reply {
            reply_state_mut(&mut (*objs())[i]).set_can_grant(can_grant);
        }
    }
}
pub fn reply_obj_can_grant(id: u64) -> bool {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Reply => reply_state_mut(&mut (*objs())[i]).can_grant(),
        _ => false,
    }
}

pub fn reply_obj_info(id: u64) -> Option<(i32, u64)> {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Reply && reply_state_mut(&mut (*objs())[i]).to() >= 0 => {
            Some((reply_state_mut(&mut (*objs())[i]).to(), (*objs())[i].reply_seq))
        }
        _ => None,
    }
}

pub fn object_count() -> usize { objs().len() }

pub fn cnode_table_at(i: usize) -> Option<&'static mut crate::cap::CapTable> {
    unsafe {
        let e = &mut (*objs())[i];
        if e.live && e.ty == ObjType::CNode && e.cnode.capacity() != 0 { Some(&mut e.cnode) } else { None }
    }
}

pub fn cnode_table(id: u64) -> Option<&'static mut crate::cap::CapTable> {
    match idx(id) {
        Some(i) => unsafe {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::CNode && (*objs())[i].cnode.capacity() != 0 {
                Some(&mut (*objs())[i].cnode)
            } else { None }
        },
        None => None,
    }
}

pub(crate) fn idx(id: u64) -> Option<usize> {
    if id < 0x1000 { return None; }
    objs().index_of_ptr(id)
}

/// Allocation-free check: is physical frame `frame` owned by a live Frame or
/// Untyped object (so a dying VSpace must not free it to the PMM)? Replaces
/// `owned_frame_ranges()`'s heap Vec, which was allocated on every VSpace
/// destroy and fragmented the kernel heap under a desktop workload (issue #31).
pub fn frame_is_owned(frame: u64) -> bool {
    let f = frame & !0xfff;
    for i in 0..objs().len() {
        let e = &(*objs())[i];
        if !e.live || e.frame == 0 || e.fr.device { continue; }
        match e.ty {
            ObjType::Frame => {
                let sz = if e.fr.size != 0 { e.fr.size } else { FRAME_SIZE_SMALL };
                let b = e.frame & !0xfff;
                if f >= b && f < b.saturating_add(sz) { return true; }
            }
            ObjType::Untyped => {
                let b = e.frame & !0xfff;
                if e.mmio_len != 0 && f >= b && f < b.saturating_add(e.mmio_len) { return true; }
            }
            _ => {}
        }
    }
    false
}

#[inline]
/// True when `addr` lies inside any live untyped object (RAM or device).
pub fn in_any_untyped(addr: u64) -> bool {
    for i in 0..objs().len() {
        let e = &(*objs())[i];
        if e.live && e.ty == ObjType::Untyped && e.frame != 0
            && addr >= e.frame && addr < e.frame.saturating_add(e.mmio_len) {
            return true;
        }
    }
    false
}

/// True if `frame` is device memory (a live device Frame or inside a device
/// untyped). Device frames are never returned to the PMM.
pub fn is_device_frame(frame: u64) -> bool {
    let f = frame & !0xfff;
    for i in 0..objs().len() {
        let e = &(*objs())[i];
        if !e.live { continue; }
        if e.ty == ObjType::Frame && e.fr.device && (e.frame & !0xfff) == f { return true; }
        if e.ty == ObjType::Untyped && e.fr.device && f >= e.frame && f < e.frame + e.mmio_len { return true; }
    }
    false
}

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

/// seL4 `reply_push`: link a newly created reply `new` behind `prev` in the
/// call chain (prev.replyNext = new; new.replyPrev = prev).
pub fn reply_chain_push(prev: u64, new: u64) -> bool {
    let (mi, ni) = match (idx(prev), idx(new)) { (Some(a), Some(b)) => (a, b), _ => return false };
    if !(*objs())[mi].live || (*objs())[mi].ty != ObjType::Reply { return false; }
    if !(*objs())[ni].live || (*objs())[ni].ty != ObjType::Reply { return false; }
    reply_state_mut(&mut (*objs())[mi]).next = new;
    reply_state_mut(&mut (*objs())[ni]).prev = prev;
    true
}

/// seL4 `break_reply_chain_at`: unlink a reply from its neighbours.
pub fn reply_chain_break(id: u64) {
    let i = match idx(id) { Some(i) => i, None => return };
    if !(*objs())[i].live || (*objs())[i].ty != ObjType::Reply { return; }
    let prev = reply_state_mut(&mut (*objs())[i]).prev;
    let next = reply_state_mut(&mut (*objs())[i]).next;
    if prev != 0 {
        if let Some(pi) = idx(prev) { if (*objs())[pi].live && (*objs())[pi].ty == ObjType::Reply { reply_state_mut(&mut (*objs())[pi]).next = 0; } }
    }
    if next != 0 {
        if let Some(ni) = idx(next) { if (*objs())[ni].live && (*objs())[ni].ty == ObjType::Reply { reply_state_mut(&mut (*objs())[ni]).prev = 0; } }
    }
    reply_state_mut(&mut (*objs())[i]).prev = 0;
    reply_state_mut(&mut (*objs())[i]).next = 0;
}

/// seL4 `reply_pop`: remove the head reply of a chain and return the next link.
pub fn reply_chain_pop(id: u64) -> u64 {
    let i = match idx(id) { Some(i) => i, None => return 0 };
    if !(*objs())[i].live || (*objs())[i].ty != ObjType::Reply { return 0; }
    let next = reply_state_mut(&mut (*objs())[i]).next;
    reply_chain_break(id);
    next
}
