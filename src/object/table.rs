//! Object table: first-class kernel objects (seL4 object model).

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

#[derive(Clone, Copy)]
pub(crate) struct Entry {
    pub(crate) live: bool,
    pub(crate) ty: ObjType,
    pub(crate) frame: u64,
    pub(crate) mmio_base: u64,
    pub(crate) mmio_len: u64,
    pub(crate) pending: u64,
    pub(crate) waiter: i32,
    pub(crate) bound_tcb: i32,
    pub(crate) irq: u8,
    pub(crate) from_untyped: bool,
    pub(crate) tcb_tid: i32,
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
    pub(crate) sc_tcb: i32,
    pub(crate) sc_badge: u64,
    pub(crate) sc_sporadic: bool,
    pub(crate) sc_max_refills: u8,
    pub(crate) sc_consumed: u64,
    pub(crate) sc_ntfn: u64,
    pub(crate) sc_refill: [(u64, u64); MAX_SC_REFILL],
    pub(crate) sc_refill_n: u8,
    /// Refill circular queue indices (seL4 scRefillHead/Tail) and max.
    pub(crate) sc_refill_head: u8,
    pub(crate) sc_refill_tail: u8,
    pub(crate) sc_refill_max: u8,
    pub(crate) frame_refs: u32,
    pub(crate) frame_size: u64,
    /// true when this object backs device memory (MMIO) rather than RAM
    /// (seL4: Frame retyped from a device untyped; never zeroed, never freed).
    pub(crate) is_device: bool,
    pub(crate) reply_to: i32,
    pub(crate) reply_seq: u64,
    pub(crate) reply_can_grant: bool,
    /// seL4 reply chain links (`replyPrev` / `replyNext` Reply object ids).
    pub(crate) reply_prev: u64,
    pub(crate) reply_next: u64,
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
    /// IRQ handler: IOAPIC index and pin (255 = no IOAPIC mapping, e.g. MSI).
    pub(crate) irq_ioapic: u8,
    pub(crate) irq_pin: u8,
    /// IRQ handler: level/edge trigger configuration (ARM/riscv issue).
    pub(crate) irq_trigger: bool,
    /// IRQ handler: MSI PCI bus/dev/func + handle (seL4 x86_irq_state_irq_msi).
    pub(crate) irq_bus: u8,
    pub(crate) irq_dev: u8,
    pub(crate) irq_func: u8,
    pub(crate) irq_handle: u8,
    /// EPT table objects: parent EPT PML4 object id and mapped GPA (0 = unmapped).
    pub(crate) ept_parent: u64,
    pub(crate) ept_gpa: u64,
    /// TCB: bound VCPU object id and EPT root object id (TCB_SetEPTRoot).
    pub(crate) tcb_vcpu: u64,
    pub(crate) tcb_ept: u64,
    /// Explicit PageTable object mapping: parent VSpace object id + VA.
    pub(crate) pt_parent_vspace: u64,
    pub(crate) pt_mapped_addr: u64,
    /// IOPageTable object: IOSpace object id it is mapped under.
    pub(crate) iopt_ios: u64,
    /// TCB debug name (`seL4_DebugNameThread`).
    pub(crate) tcb_name: [u8; 16],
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
    pending: 0, waiter: -1, bound_tcb: -1, irq: 255, from_untyped: false,
    tcb_tid: -1, tcb_entry: 0, tcb_stack: 0, tcb_kstack: 0, tcb_vspace: 0, tcb_cspace: 0,
    tcb_slots: [crate::cap::EMPTY_CAP; 5], tcb_ipcbuf_va: 0,
    tcb_regs: [0u64; crate::arch::TRAP_WORDS], tcb_tls_base: 0,
    untyped_parent: 0, untyped_children: 0,
    tcb_prio: 0, tcb_mcp: 0,
    tcb_domain: 0, tcb_flags: 0, tcb_bound_ntfn: 0, tcb_sc: 0,
    tcb_fault: FaultInfo::null(), tcb_lookup_fault: crate::error::LookupFault::none(),
    sc_budget: 0, sc_period: 0, sc_tcb: -1, sc_badge: 0, sc_sporadic: false,
    sc_max_refills: 0, sc_consumed: 0, sc_ntfn: 0, sc_refill: [(0, 0); MAX_SC_REFILL], sc_refill_n: 0, sc_refill_head: 0, sc_refill_tail: 0, sc_refill_max: 0,
    frame_refs: 0, frame_size: 0, is_device: false, reply_to: -1, reply_seq: 0,
    reply_can_grant: false, reply_prev: 0, reply_next: 0, cnode: core::ptr::null_mut(), badge: 0, ntfn_sc: 0,
    ntfn_state: 0, ntfn_q: crate::sched::WaitQ::new(),
    asid_base: 0, asid_used: 0, irq_active: false, irq_ioapic: 255, irq_pin: 255, irq_trigger: false, irq_bus: 0, irq_dev: 0, irq_func: 0, irq_handle: 0,
    ept_parent: 0, ept_gpa: 0,
    tcb_vcpu: 0, tcb_ept: 0, pt_parent_vspace: 0, pt_mapped_addr: 0, iopt_ios: 0, tcb_name: [0; 16],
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

/// Create a Frame object backed by an already-owned physical page `pa`
/// (seL4 boot: the frame is carved from existing memory without allocating a
/// new PMM page). `from_untyped` marks kernel-owned boot memory that must not
/// be returned to the PMM on destroy. Avoids the PMM page leak of calling
/// `create(Frame)` and overwriting `e.frame` (A43/A44/B6).
pub fn create_frame_at(pa: u64, size: u64, from_untyped: bool) -> Option<u64> {
    let _bkl = crate::sync::BKL.lock();
    alloc_slot(ObjType::Frame, |e| {
        e.frame = pa;
        e.frame_size = size;
        e.from_untyped = from_untyped;
    })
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

/// Create an object of `ty` with a preallocated MMIO base/len (used by the
/// root task's device/IO-space plumbing).
pub fn create_full(ty: ObjType, mmio_base: u64, mmio_len: u64) -> Option<u64> {
    let _bkl = crate::sync::BKL.lock();
    let id = alloc_slot(ty, |e| {
        e.mmio_base = mmio_base; e.mmio_len = mmio_len;
    });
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

pub fn reply_obj_set(id: u64, caller: i32, seq: u64) -> bool {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Reply => {
            (*objs())[i].reply_to = caller;
            (*objs())[i].reply_seq = seq;
            true
        }
        _ => false,
    }
}

pub fn reply_obj_info(id: u64) -> Option<(i32, u64)> {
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

pub(crate) fn idx(id: u64) -> Option<usize> {
    if id < OBJ_ID_BASE { return None; }
    let i = (id - OBJ_ID_BASE - 1) as usize;
    if i < objs().len() { Some(i) } else { None }
}

pub fn owned_frame_ranges() -> alloc::vec::Vec<(u64, u64)> {
    let mut v: alloc::vec::Vec<(u64, u64)> = alloc::vec::Vec::new();
    for i in 0..objs().len() {
        let e = &(*objs())[i];
        if !e.live || e.frame == 0 || e.is_device { continue; }
        match e.ty {
            ObjType::Frame => {
                let sz = if e.frame_size != 0 { e.frame_size } else { FRAME_SIZE_SMALL };
                let b = e.frame & !0xfff;
                v.push((b, b + sz));
            }
            ObjType::Untyped => {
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
        if e.ty == ObjType::Frame && e.is_device && (e.frame & !0xfff) == f { return true; }
        if e.ty == ObjType::Untyped && e.is_device && f >= e.frame && f < e.frame + e.mmio_len { return true; }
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

pub(crate) struct VSpaceInfo { pub(crate) root: u64, pub(crate) gen: u32, pub(crate) pcid: u16, pub(crate) tlbbitmap: u64 }

/// seL4 `reply_push`: link a newly created reply `new` behind `prev` in the
/// call chain (prev.replyNext = new; new.replyPrev = prev).
pub fn reply_chain_push(prev: u64, new: u64) -> bool {
    let (mi, ni) = match (idx(prev), idx(new)) { (Some(a), Some(b)) => (a, b), _ => return false };
    if !(*objs())[mi].live || (*objs())[mi].ty != ObjType::Reply { return false; }
    if !(*objs())[ni].live || (*objs())[ni].ty != ObjType::Reply { return false; }
    (*objs())[mi].reply_next = new;
    (*objs())[ni].reply_prev = prev;
    true
}

/// seL4 `break_reply_chain_at`: unlink a reply from its neighbours.
pub fn reply_chain_break(id: u64) {
    let i = match idx(id) { Some(i) => i, None => return };
    if !(*objs())[i].live || (*objs())[i].ty != ObjType::Reply { return; }
    let prev = (*objs())[i].reply_prev;
    let next = (*objs())[i].reply_next;
    if prev != 0 {
        if let Some(pi) = idx(prev) { if (*objs())[pi].live && (*objs())[pi].ty == ObjType::Reply { (*objs())[pi].reply_next = 0; } }
    }
    if next != 0 {
        if let Some(ni) = idx(next) { if (*objs())[ni].live && (*objs())[ni].ty == ObjType::Reply { (*objs())[ni].reply_prev = 0; } }
    }
    (*objs())[i].reply_prev = 0;
    (*objs())[i].reply_next = 0;
}

/// seL4 `reply_pop`: remove the head reply of a chain and return the next link.
pub fn reply_chain_pop(id: u64) -> u64 {
    let i = match idx(id) { Some(i) => i, None => return 0 };
    if !(*objs())[i].live || (*objs())[i].ty != ObjType::Reply { return 0; }
    let next = (*objs())[i].reply_next;
    reply_chain_break(id);
    next
}
