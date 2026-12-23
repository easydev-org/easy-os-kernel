//! Object table: first-class kernel objects (seL4 object model).

use super::*;
use crate::pmm;
use crate::sync::SyncCell;
use core::sync::atomic::AtomicU64;

pub const MAX_OBJ: usize = 512;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ObjType {
    Endpoint,
    SharedPage,
    Device,
    SharedRegion,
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
    Ept,
    Iommu,
    PageTable,
    IrqControl,
    AsidPool,
    IoPort,
    IoPageTable,
}

pub const MAX_SC_REFILL: usize = 4;

#[derive(Clone, Copy)]
pub(crate) struct Entry {
    pub(crate) live: bool,
    pub(crate) ty: ObjType,
    pub(crate) frame: u64,
    pub(crate) mmio_base: u64,
    pub(crate) mmio_len: u64,
    pub(crate) pending: u64,
    pub(crate) waiter: i16,
    pub(crate) bound_tcb: i16,
    pub(crate) irq: u8,
    pub(crate) from_untyped: bool,
    pub(crate) tcb_tid: i16,
    pub(crate) tcb_entry: u64,
    pub(crate) tcb_stack: u64,
    pub(crate) tcb_kstack: u64,
    pub(crate) tcb_vspace: u64,
    pub(crate) tcb_cspace: u64,
    /// seL4 TCB embedded CNode slots: [CTable, VTable, Buffer, FaultHandler, TimeoutHandler]
    pub(crate) tcb_slots: [crate::cap::Cap; 5],
    pub(crate) tcb_ipcbuf_va: u64,
    /// Unbound TCB register context (arch TrapFrame layout) + TLS base.
    pub(crate) tcb_regs: [u64; crate::arch::TRAP_WORDS],
    pub(crate) tcb_tls_base: u64,
    /// Untyped ownership: id of the parent untyped (0 if not carved from one)
    /// and number of live child objects carved from this untyped.
    pub(crate) untyped_parent: u64,
    pub(crate) untyped_children: u32,
    pub(crate) tcb_prio: u8,
    pub(crate) tcb_mcp: u8,
    pub(crate) tcb_domain: u8,
    pub(crate) tcb_flags: u64,
    pub(crate) tcb_bound_ntfn: u64,
    pub(crate) tcb_sc: u64,
    pub(crate) tcb_fault: FaultInfo,
    pub(crate) tcb_lookup_fault: crate::error::LookupFault,
    pub(crate) sc_budget: u64,
    pub(crate) sc_period: u64,
    pub(crate) sc_tcb: i16,
    pub(crate) sc_badge: u64,
    pub(crate) sc_sporadic: bool,
    pub(crate) sc_max_refills: u8,
    pub(crate) sc_consumed: u64,
    pub(crate) sc_ntfn: u64,
    pub(crate) sc_refill: [(u64, u64); MAX_SC_REFILL],
    pub(crate) sc_refill_n: u8,
    pub(crate) frame_refs: u32,
    pub(crate) frame_size: u64,
    pub(crate) va_slot: u32,
    pub(crate) reply_to: i16,
    pub(crate) reply_seq: u64,
    pub(crate) reply_can_grant: bool,
    pub(crate) cnode: *mut crate::cap::CapTable,
    pub(crate) badge: u64,
    /// Notification: bound SchedContext object id.
    pub(crate) ntfn_sc: u64,
    /// Notification: seL4 NtfnState (0=Idle,1=Waiting,2=Active) and wait queue.
    pub(crate) ntfn_state: u8,
    pub(crate) ntfn_q: crate::sched::WaitQ,
    /// ASID pool: base ASID and allocation bitmap.
    pub(crate) asid_base: u64,
    pub(crate) asid_used: u64,
    /// IRQ handler: whether the handler is active/acknowledged.
    pub(crate) irq_active: bool,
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
}

impl FaultInfo {
    pub const fn null() -> Self {
        FaultInfo { ty: 0, addr: 0, in_receive_phase: false, fsr: 0,
            instruction_fault: false, number: 0, code: 0, syscall_number: 0, badge: 0 }
    }
}

pub(crate) const DEAD: Entry = Entry {
    live: false, ty: ObjType::Endpoint, frame: 0, mmio_base: 0, mmio_len: 0,
    pending: 0, waiter: -1, bound_tcb: -1, irq: 255, from_untyped: false,
    tcb_tid: -1, tcb_entry: 0, tcb_stack: 0, tcb_kstack: 0, tcb_vspace: 0, tcb_cspace: 0,
    tcb_slots: [crate::cap::EMPTY_CAP; 5], tcb_ipcbuf_va: 0,
    tcb_regs: [0u64; crate::arch::TRAP_WORDS], tcb_tls_base: 0,
    untyped_parent: 0, untyped_children: 0,
    tcb_prio: 0, tcb_mcp: 0,
    tcb_domain: 0, tcb_flags: 0, tcb_bound_ntfn: 0, tcb_sc: 0,
    tcb_fault: FaultInfo::null(), tcb_lookup_fault: crate::error::LookupFault::none(),
    sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_badge: 0, sc_sporadic: false,
    sc_max_refills: 0, sc_consumed: 0, sc_ntfn: 0, sc_refill: [(0, 0); MAX_SC_REFILL], sc_refill_n: 0,
    frame_refs: 0, frame_size: 0, va_slot: 0, reply_to: -1, reply_seq: 0,
    reply_can_grant: false, cnode: core::ptr::null_mut(), badge: 0, ntfn_sc: 0,
    ntfn_state: 0, ntfn_q: crate::sched::WaitQ::new(),
    asid_base: 0, asid_used: 0, irq_active: false,
};

pub(crate) static OBJS: SyncCell<Option<alloc::vec::Vec<Entry>>> = SyncCell::new(None);

#[inline]
pub(crate) fn objs() -> &'static mut alloc::vec::Vec<Entry> {
    unsafe {
        if (*OBJS.get()).is_none() {
            let mut v = alloc::vec::Vec::with_capacity(MAX_OBJ);
            for _ in 0..MAX_OBJ { v.push(DEAD); }
            *OBJS.get() = Some(v);
        }
        (*OBJS.get()).as_mut().unwrap()
    }
}

pub(crate) static LIVE_OBJS: SyncCell<usize> = SyncCell::new(0);
pub(crate) static OBJ_HINT: SyncCell<usize> = SyncCell::new(0);

pub(crate) fn reserve_one_obj() {
    let len = objs().len();
    if unsafe { *LIVE_OBJS.get() } >= len {
        let n = len * 2;
        reserve_objs(n.max(MAX_OBJ));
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
    if v.len() < n {
        let mut newlen = v.len().max(MAX_OBJ);
        while newlen < n { newlen *= 2; }
        v.resize(newlen, DEAD);
    }
    let ub = ubits();
    if ub.len() < v.len() { ub.resize_with(v.len(), alloc::vec::Vec::new); }
    let rf = rframes();
    if rf.len() < v.len() { rf.resize_with(v.len(), alloc::vec::Vec::new); }
    let eq = epq();
    if eq.len() < v.len() { eq.resize(v.len(), core::ptr::null_mut()); }
}

pub(crate) static UNTYPED_BITS: SyncCell<Option<alloc::vec::Vec<alloc::vec::Vec<u64>>>> = SyncCell::new(None);

pub(crate) static EPQ: SyncCell<Option<alloc::vec::Vec<*mut crate::sched::Endpoint>>> = SyncCell::new(None);

pub(crate) fn epq() -> &'static mut alloc::vec::Vec<*mut crate::sched::Endpoint> {
    unsafe {
        if (*EPQ.get()).is_none() {
            let mut v = alloc::vec::Vec::with_capacity(MAX_OBJ);
            for _ in 0..MAX_OBJ { v.push(core::ptr::null_mut()); }
            *EPQ.get() = Some(v);
        }
        (*EPQ.get()).as_mut().unwrap()
    }
}

pub(crate) fn ensure_epq(i: usize) -> bool {
    let q = epq();
    if q.len() <= i {
        let mut newlen = q.len().max(MAX_OBJ);
        while newlen <= i { newlen *= 2; }
        q.resize(newlen, core::ptr::null_mut());
    }
    true
}

pub(crate) fn alloc_ep_queue() -> *mut crate::sched::Endpoint {
    let layout = core::alloc::Layout::new::<crate::sched::Endpoint>();
    unsafe {
        let p = alloc::alloc::alloc(layout) as *mut crate::sched::Endpoint;
        if p.is_null() { return core::ptr::null_mut(); }
        core::ptr::write(p, crate::sched::Endpoint::new());
        p
    }
}

pub(crate) fn free_ep_queue(p: *mut crate::sched::Endpoint) {
    if p.is_null() { return; }
    unsafe { alloc::alloc::dealloc(p as *mut u8, core::alloc::Layout::new::<crate::sched::Endpoint>()); }
}

pub(crate) static REGION_FRAMES: SyncCell<Option<alloc::vec::Vec<alloc::vec::Vec<u64>>>> = SyncCell::new(None);

#[inline]
pub(crate) fn rframes() -> &'static mut alloc::vec::Vec<alloc::vec::Vec<u64>> {
    unsafe {
        if (*REGION_FRAMES.get()).is_none() {
            let mut v = alloc::vec::Vec::with_capacity(MAX_OBJ);
            for _ in 0..MAX_OBJ { v.push(alloc::vec::Vec::new()); }
            *REGION_FRAMES.get() = Some(v);
        }
        (*REGION_FRAMES.get()).as_mut().unwrap()
    }
}

#[inline]
pub(crate) fn ubits() -> &'static mut alloc::vec::Vec<alloc::vec::Vec<u64>> {
    unsafe {
        if (*UNTYPED_BITS.get()).is_none() {
            let mut v = alloc::vec::Vec::with_capacity(MAX_OBJ);
            for _ in 0..MAX_OBJ { v.push(alloc::vec::Vec::new()); }
            *UNTYPED_BITS.get() = Some(v);
        }
        (*UNTYPED_BITS.get()).as_mut().unwrap()
    }
}

pub(crate) const OBJ_ID_BASE: u64 = 0x1000_0000;

pub(crate) static NEXT_VA_SLOT: SyncCell<u32> = SyncCell::new(1);
pub(crate) static FREE_VA_SLOTS: SyncCell<Option<alloc::vec::Vec<u32>>> = SyncCell::new(None);

pub(crate) fn alloc_va_slot() -> u32 {
    unsafe {
        if (*FREE_VA_SLOTS.get()).is_none() { *FREE_VA_SLOTS.get() = Some(alloc::vec::Vec::new()); }
        if let Some(f) = (*FREE_VA_SLOTS.get()).as_mut() {
            if let Some(v) = f.pop() { return v; }
        }
        let v = *NEXT_VA_SLOT.get(); *NEXT_VA_SLOT.get() = v.wrapping_add(1);
        v
    }
}

#[allow(dead_code)]
pub(crate) fn free_va_slot(v: u32) {
    if v == 0 { return; }
    unsafe {
        if (*FREE_VA_SLOTS.get()).is_none() { *FREE_VA_SLOTS.get() = Some(alloc::vec::Vec::new()); }
        if let Some(f) = (*FREE_VA_SLOTS.get()).as_mut() { f.push(v); }
    }
}

pub fn shared_va_slot(id: u64) -> Option<u32> {
    let i = idx(id)?;
    if (*objs())[i].live && (*objs())[i].ty == ObjType::SharedPage { Some((*objs())[i].va_slot) } else { None }
}

pub fn region_va_slot(id: u64) -> Option<u32> {
    let i = idx(id)?;
    if (*objs())[i].live && (*objs())[i].ty == ObjType::SharedRegion { Some((*objs())[i].va_slot) } else { None }
}

fn new_entry(ty: ObjType) -> Entry {
    let mut e = DEAD;
    e.live = true;
    e.ty = ty;
    e.waiter = -1;
    e.bound_tcb = -1;
    e.irq = 255;
    e.tcb_tid = -1;
    e.sc_tcb = -1;
    e.reply_to = -1;
    e
}

fn alloc_slot(ty: ObjType, mut init: impl FnMut(&mut Entry)) -> Option<u64> {
    reserve_one_obj();
    for i in FreeObjSlots::new() {
        if !(*objs())[i].live {
            let mut e = new_entry(ty);
            init(&mut e);
            (*objs())[i] = e;
            return Some(OBJ_ID_BASE + (i as u64) + 1);
        }
    }
    None
}

/// Create a new object of `ty`; returns its object id.
pub fn create(ty: ObjType) -> Option<u64> {
    match ty {
        ObjType::Frame => {
            let f = pmm::alloc_frame()?;
            unsafe { core::ptr::write_bytes(f as *mut u8, 0, pmm::FRAME_SIZE) };
            let id = alloc_slot(ObjType::Frame, |e| { e.frame = f; e.frame_size = 4096; });
            if id.is_none() { pmm::free_frame(f); }
            id
        }
        ObjType::VSpace => {
            let root = crate::arch::new_kernel_space();
            alloc_slot(ObjType::VSpace, |e| { e.mmio_base = root; e.frame_size = 4096; })
        }
        ObjType::Reply | ObjType::IrqHandler | ObjType::IrqControl | ObjType::AsidPool => {
            alloc_slot(ty, |_| {})
        }
        ObjType::PageTable => {
            let frame = crate::pagetable::alloc_table_frame()?;
            let id = alloc_slot(ObjType::PageTable, |e| { e.frame = frame; e.frame_size = 4096; });
            if id.is_none() { pmm::free_frame(frame); }
            id
        }
        ObjType::Iommu => {
            let root = crate::vmm::iommu_create()?;
            let id = alloc_slot(ObjType::Iommu, |e| { e.frame = root; e.frame_size = 4096; });
            if id.is_none() { crate::vmm::iommu_destroy(root); }
            id
        }
        ObjType::Ept => {
            let root = crate::vmm::ept_create()?;
            let id = alloc_slot(ObjType::Ept, |e| { e.frame = root; e.frame_size = 4096; });
            if id.is_none() { crate::vmm::ept_destroy(root); }
            id
        }
        ObjType::CNode => {
            alloc_slot(ObjType::CNode, |e| {
                let t = alloc::boxed::Box::new(crate::cap::CapTable::new());
                e.cnode = alloc::boxed::Box::into_raw(t);
            })
        }
        ObjType::Endpoint => {
            alloc_slot(ObjType::Endpoint, |_| {}).and_then(|id| {
                let i = idx(id)?;
                if !ensure_epq(i) { free_obj_slot(i); return None; }
                let q = alloc_ep_queue();
                if q.is_null() { free_obj_slot(i); return None; }
                (*epq())[i] = q;
                Some(id)
            })
        }
        _ => create_full(ty, 0, 0),
    }
}

pub fn create_vspace_for_root(root: u64) -> Option<u64> {
    let _bkl = crate::sync::BKL.lock();
    alloc_slot(ObjType::VSpace, |e| { e.mmio_base = root; e.frame_size = 4096; })
}

pub fn create_vcpu() -> Option<u64> {
    let h = crate::vmm::create()?;
    let _bkl = crate::sync::BKL.lock();
    alloc_slot(ObjType::Vcpu, |e| { e.mmio_base = h; e.frame_size = 4096; })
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

pub(crate) static VSPACE_GENS: SyncCell<Option<alloc::vec::Vec<VSpaceInfo>>> = SyncCell::new(None);
pub(crate) static DEFERRED_FREE: SyncCell<Option<alloc::vec::Vec<(u64, u64)>>> = SyncCell::new(None);

/// Create an object; for Device, pass the MMIO phys base+len.
pub fn create_full(ty: ObjType, mmio_base: u64, mmio_len: u64) -> Option<u64> {
    let _bkl = crate::sync::BKL.lock();
    let frame = if ty == ObjType::SharedPage {
        let f = pmm::alloc_frame()?;
        unsafe { core::ptr::write_bytes(f as *mut u8, 0, pmm::FRAME_SIZE) };
        f
    } else { 0 };
    let vslot = if ty == ObjType::SharedPage { alloc_va_slot() } else { 0 };
    let id = alloc_slot(ty, |e| {
        e.frame = frame; e.mmio_base = mmio_base; e.mmio_len = mmio_len;
        e.frame_size = if frame != 0 { 4096 } else { 0 };
        e.va_slot = vslot;
    });
    if id.is_none() && frame != 0 { pmm::free_frame(frame); }
    if let Some(id) = id {
        let i = idx(id).unwrap();
        if ty == ObjType::Endpoint {
            if !ensure_epq(i) { free_obj_slot(i); return None; }
            let q = alloc_ep_queue();
            if q.is_null() { free_obj_slot(i); return None; }
            (*epq())[i] = q;
        }
        if ty == ObjType::CNode {
            let t = alloc::boxed::Box::new(crate::cap::CapTable::new());
            (*objs())[i].cnode = alloc::boxed::Box::into_raw(t);
        }
    }
    id
}

pub fn endpoint_index(id: u64) -> Option<usize> {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Endpoint => Some(i),
        _ => None,
    }
}

pub fn endpoint_queue(id: u64) -> Option<&'static mut crate::sched::Endpoint> {
    let i = endpoint_index(id)?;
    if !ensure_epq(i) { return None; }
    unsafe {
        let p = (*epq())[i];
        if p.is_null() { None } else { Some(&mut *p) }
    }
}

pub fn endpoint_queue_by_index(i: usize) -> Option<&'static mut crate::sched::Endpoint> {
    if i >= objs().len() { return None; }
    if (*objs())[i].ty != ObjType::Endpoint { return None; }
    if !ensure_epq(i) { return None; }
    unsafe {
        let p = (*epq())[i];
        if p.is_null() { None } else { Some(&mut *p) }
    }
}

pub fn reply_obj_set(id: u64, caller: i16, seq: u64) -> bool {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Reply => {
            (*objs())[i].reply_to = caller;
            (*objs())[i].reply_seq = seq;
            true
        }
        _ => false,
    }
}

pub fn reply_obj_info(id: u64) -> Option<(i16, u64)> {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Reply && (*objs())[i].reply_to >= 0 => {
            Some(((*objs())[i].reply_to, (*objs())[i].reply_seq))
        }
        _ => None,
    }
}

pub fn object_count() -> usize { objs().len() }

pub fn cnode_table_at(i: usize) -> Option<&'static mut crate::cap::CapTable> {
    unsafe {
        let e = &mut (*objs())[i];
        if e.live && e.ty == ObjType::CNode && !e.cnode.is_null() { Some(&mut *e.cnode) } else { None }
    }
}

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

pub fn set_device_irq(id: u64, irq: u8) {
    if let Some(i) = idx(id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::Device { (*objs())[i].irq = irq; }
    }
}

pub fn device_irq(id: u64) -> Option<u8> {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Device => {
            let irq = (*objs())[i].irq;
            if irq != 255 { Some(irq) } else { None }
        }
        _ => None,
    }
}

pub fn device_mmio(id: u64) -> Option<(u64, u64)> {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Device => {
            Some(((*objs())[i].mmio_base, (*objs())[i].mmio_len))
        }
        _ => None,
    }
}

pub(crate) fn idx(id: u64) -> Option<usize> {
    if id < OBJ_ID_BASE { return None; }
    let i = (id - OBJ_ID_BASE - 1) as usize;
    if i < objs().len() { Some(i) } else { None }
}

pub fn shared_frame(id: u64) -> Option<u64> {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SharedPage => Some((*objs())[i].frame),
        _ => None,
    }
}

pub fn owned_frame_ranges() -> alloc::vec::Vec<(u64, u64)> {
    let mut v: alloc::vec::Vec<(u64, u64)> = alloc::vec::Vec::new();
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
    v.sort_unstable();
    let mut out: alloc::vec::Vec<(u64, u64)> = alloc::vec::Vec::new();
    for (b, e) in v {
        if let Some(last) = out.last_mut() {
            if b <= last.1 { if e > last.1 { last.1 = e; } continue; }
        }
        out.push((b, e));
    }
    out
}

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

pub(crate) struct VSpaceInfo { pub(crate) root: u64, pub(crate) gen: u32, pub(crate) pcid: u16, pub(crate) tlbbitmap: u64 }
