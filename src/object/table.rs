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

/// Notification object state (seL4 `notification_t`, 32 bytes so it fits
/// before the object's Entry at NOTIFICATION_ENTRY_OFF). The 2-bit signal
/// state is packed into the low bits of the wait-queue head word (TCB state
/// pointers are >= 64-byte aligned), so the object stays within 32 bytes.
#[derive(Clone, Copy)]
#[repr(C)]
pub(crate) struct NtfnState {
    /// Bound SchedContext object id.
    pub(crate) sc: u64,
    /// Wait-queue head (`tcb_t*` in bits 2..) | signal state in bits 0..1.
    pub(crate) q_word: u64,
    /// seL4 `ntfnBoundTCB` (tcb_t*; 0 = none): lives in the notification object.
    pub(crate) bound_tcb: u64,
    pub(crate) badge: u64,
}
impl NtfnState {
    pub(crate) const fn new() -> Self { NtfnState { sc: 0, q_word: 0, bound_tcb: 0, badge: 0 } }
    #[inline] pub(crate) fn state(&self) -> u8 { (self.q_word & 3) as u8 }
    #[inline] pub(crate) fn set_state(&mut self, s: u8) { self.q_word = (self.q_word & !3) | (s as u64 & 3); }
    #[inline] pub(crate) fn q_head(&self) -> u64 { self.q_word & !3 }
    #[inline] pub(crate) fn set_q_head(&mut self, h: u64) { self.q_word = (self.q_word & 3) | (h & !3); }
    #[inline] pub(crate) fn q_is_empty(&self) -> bool { self.q_head() == 0 }
    #[inline] pub(crate) fn q(pub_head: u64) -> crate::sched::WaitQ { crate::sched::WaitQ::from_head(pub_head) }
    #[inline] pub(crate) fn q_mut(&mut self) -> crate::sched::WaitQ { crate::sched::WaitQ::from_head(self.q_head()) }
    #[inline] pub(crate) fn set_q(&mut self, q: crate::sched::WaitQ) { self.set_q_head(q.head()); }
    #[inline] pub(crate) fn q_push(&mut self, tid: usize) { let mut q = self.q_mut(); q.push(tid); self.set_q(q); }
    #[inline] pub(crate) fn q_remove(&mut self, tid: usize) { let mut q = self.q_mut(); q.remove(tid); self.set_q(q); }
    #[inline] pub(crate) fn q_pop(&mut self) -> Option<usize> { let mut q = self.q_mut(); let r = q.pop(); self.set_q(q); r }
}

/// SchedContext object state (seL4 `sched_context_t`): budget/period, refill
/// circular queue and binding fields.
#[derive(Clone, Copy)]
#[repr(C)]
pub(crate) struct ScState {
    // 64-byte layout: all u64 fields first, then the small fields, so an SC
    // at the minimum size can hold core + MIN_REFILLS + Entry + slot tag.
    pub(crate) budget: u64,
    pub(crate) period: u64,
    pub(crate) badge: u64,
    pub(crate) consumed: u64,
    pub(crate) ntfn: u64,
    /// seL4 `scReply`: head reply object of this SC's call stack (0 = none).
    /// `reply->replySC` is non-NULL only for the head (seL4 reply_push/pop).
    pub(crate) reply: u64,
    pub(crate) tcb: u64,
    pub(crate) core: u8,
    pub(crate) sporadic: bool,
    pub(crate) refill_n: u8,
    pub(crate) refill_head: u8,
    pub(crate) refill_tail: u8,
    pub(crate) refill_max: u8,
}
impl ScState {
    pub(crate) const fn new() -> Self {
        ScState {
            budget: 0, period: 0, tcb: 0, badge: 0, sporadic: false,
            consumed: 0, ntfn: 0, reply: 0, refill_n: 0,
            refill_head: 0, refill_tail: 0, refill_max: 0, core: 0,
        }
    }
}

/// Reply object state (seL4 `reply_t`, 32 bytes = 1 << REPLY_BITS): replyTCB
/// (tid + canGrant), replySC, replyPrev, replyNext plus the call sequence used
/// to reject stale reply reuse.
#[derive(Clone, Copy)]
#[repr(C)]
pub(crate) struct ReplyState {
    /// replyTCB.replyTCBPtr (tcb_t*; 0 = none) | replyTCB.replyCanGrant in bit 0
    /// (TCB state pointers are >= 64-byte aligned).
    pub(crate) tcb_grant: u64,
    pub(crate) sc: u64,
    pub(crate) prev: u64,
    pub(crate) next: u64,
}
impl ReplyState {
    pub(crate) const fn new() -> Self {
        ReplyState { tcb_grant: 0, sc: 0, prev: 0, next: 0 }
    }
    #[inline] pub(crate) fn to(&self) -> u64 { self.tcb_grant & !1 }
    #[inline] pub(crate) fn set_to(&mut self, tcb: u64) {
        self.tcb_grant = (self.tcb_grant & 1) | (tcb & !1);
    }
    #[inline] pub(crate) fn can_grant(&self) -> bool { self.tcb_grant & 1 != 0 }
    #[inline] pub(crate) fn set_can_grant(&mut self, g: bool) {
        self.tcb_grant = (self.tcb_grant & !1) | (g as u64);
    }
}

/// seL4 `asid_pool_t` (4 KiB = 512 `asid_map_t` entries): each entry carries
/// the mapping type (bits 62..63: 0 none, 1 VSpace, 2 EPT) and the root page
/// pointer (low 48 bits). The array is the pool object's own untyped memory;
/// the object id is the page address and the pool's base ASID is in the
/// kernel ASID table (seL4 `x86KSASIDTable`).
pub(crate) const ASID_POOL_ENTRIES: usize = 1usize << crate::abi::ASID_POOL_INDEX_BITS;
const _: () = assert!(ASID_POOL_ENTRIES * 8 == (1usize << crate::abi::ASID_POOL_BITS));

/// The `asid_map_t` array of an ASID pool object at `base`: the pool is the
/// untyped page itself (seL4 asid_pool_t*), resolved from the kernel ASID
/// table (x86KSASIDTable) — no registry.
#[inline]
pub(crate) fn asid_pool_array_at(base: u64) -> Option<&'static mut [u64; ASID_POOL_ENTRIES]> {
    if base == 0 { None } else { Some(unsafe { &mut *(base as *mut [u64; ASID_POOL_ENTRIES]) }) }
}

/// Initialise an ASID pool object's memory (seL4 createObject(ASIDPool)):
/// the 4 KiB object page is the asid_map_t array (all entries `asid_map_none`).
pub fn init_asid_pool_memory(base: u64, _base_asid: u64) {
    if base == 0 { return; }
    unsafe { core::ptr::write_bytes(base as *mut u8, 0, 1usize << crate::abi::ASID_POOL_BITS); }
}

/// PageTable / EPT / IOPageTable mapping metadata lives in the capability
/// (`page_table_cap`, `ept_*_cap`, `io_page_table_cap`: isMapped, mappedASID,
/// mappedAddress, level, IOASID), exactly as in seL4. The object keeps only
/// its intrinsic properties (PageTable level / borrowed flag in
/// `FrameState.size`, backing page in `Entry.frame`); the old side-table copy
/// of the mapping info has been removed.

#[repr(C)]
pub(crate) struct Entry {
    /// Validity marker stored in the object's own untyped memory: an object id
    /// is the address of this Entry, and `idx(id)` accepts it only while the
    /// magic is `ENTRY_MAGIC` and `live` is set (cleared on finalisation, so a
    /// stale pointer can never alias a reused address).
    pub(crate) magic: u32,
    pub(crate) live: bool,
    pub(crate) ty: ObjType,
    /// Frame/Untyped carved from a device (MMIO) untyped.
    pub(crate) device: bool,
    /// Intrusive list of live Entry-backed objects (`ENTRY_LIST_HEAD`), or 0.
    pub(crate) next_live: u64,
    /// Object base / backing page: Frame PA, Untyped base, VSpace root page,
    /// VCPU object base (also its vmm handle), IoPort first port, PageTable
    /// page, TCB object base, Endpoint/Notification/Reply/SC/ASID-pool object
    /// base. (seL4: the object address itself.)
    pub(crate) frame: u64,
    /// Object length / second scalar: Frame size, Untyped region size, IoPort
    /// last port, SchedContext object size, PageTable level (bit 0x100 =
    /// borrowed), Vcpu object size, CNode radix; 0 otherwise.
    pub(crate) mmio_len: u64,
}

/// Fault record stored in a TCB (seL4 `seL4_Fault_t` + lookup failure).
#[derive(Clone, Copy)]
pub struct FaultInfo {
    pub ty: u64,
    pub addr: u64,
    pub in_receive_phase: bool,
    /// VMFault FSR / aarch64 VCPUFault HSR.
    pub fsr: u64,
    pub instruction_fault: bool,
    /// UserException number / VGICMaintenance IDX / VPPIEvent IRQ.
    pub number: u64,
    /// UserException code / VGICMaintenance idxValid (1 = valid).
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

pub(crate) const ENTRY_BYTES: usize = core::mem::size_of::<Entry>();
const _: () = assert!(core::mem::size_of::<Entry>() == 32);
/// Magic stored in a live Entry (see `Entry::magic`).
pub(crate) const ENTRY_MAGIC: u32 = 0x454e_5452; // "ENTR"
/// Offset of the bookkeeping Entry inside a Notification object page: the
/// seL4 `notification_t` state is 32 B, the object is 64 B (1<<NOTIFICATION_BITS).
pub(crate) const NOTIFICATION_ENTRY_OFF: usize = 32;
const _: () = assert!(NOTIFICATION_ENTRY_OFF + core::mem::size_of::<Entry>()
    <= (1usize << crate::abi::NOTIFICATION_BITS));
// The Notification state lives at offset 0 and the bookkeeping Entry at
// NOTIFICATION_ENTRY_OFF: the state must not overlap the Entry.
const _: () = assert!(core::mem::size_of::<NtfnState>() <= NOTIFICATION_ENTRY_OFF);
pub(crate) const DEAD: Entry = Entry {
    magic: 0, live: false, ty: ObjType::Endpoint, device: false,
    next_live: 0, frame: 0, mmio_len: 0,
};

// ---- Untyped (seL4 model: an untyped is only a capability)

// There is no kernel-global untyped table. An untyped capability carries
// capPtr (base), capBlockSize, capFreeIndex and capIsDevice; allocation state
// lives in the capability itself plus the MDB derivation tree (seL4
// `cap_untyped_cap` / `Untyped_Retype` / `ensureNoChildren` /
// `resetUntypedCap`). Boot RAM untyped ranges are kept only in `pmm` for the
// PMM's "never return untyped memory to the free pool" guard.

// ---- Kernel-owned RAM frames -------------------------------------------
// seL4: a Frame object is the physical page itself — no object state and no
// global registry (base/size/device live in the capability). A frame the
// kernel itself allocated from the PMM (bootinfo, root IPC buffer, extra
// bootinfo pages) is a RAM page that belongs to no untyped; guest frames are
// carved from an untyped (boot untyped range) and must never be returned to
// the PMM. Ownership is derived from PMM state, no bookkeeping list.

/// True when `base` is a kernel-allocated RAM frame (inside RAM, not in any
/// untyped range and not kernel metadata) that finalisation returns to the PMM.
pub fn is_kernel_frame(base: u64) -> bool {
    base != 0 && pmm::overlaps_ram(base, pmm::FRAME_SIZE as u64)
        && !pmm::in_boot_untyped(base) && !pmm::in_kernel_meta(base)
}

// ---- Kernel-global Endpoint/Reply registries (seL4: the 16 B endpoint_t and
// 32 B reply_t live in the object's own untyped memory; the object id is the
// memory address and the capability carries the pointer, so the kernel needs
// only the set of live object bases for liveness checks and teardown) ----

// seL4 endpoint_t / reply_t live in untyped memory and the kernel keeps no
// global registry: the capability payload is the object pointer. easyos stores
// the Endpoint wait queues / ReplyState in the object's own memory too, so the
// base address *is* the object and no per-object registry bookkeeping (heap
// Vec push/scan/swap_remove) is needed on create/teardown.
pub fn endpoint_register(base: u64) -> bool { base != 0 }
pub fn endpoint_unregister(_base: u64) -> bool { false }
pub fn endpoint_index(_base: u64) -> Option<usize> { None }
pub fn endpoint_is_live(base: u64) -> bool { base != 0 }
pub fn endpoint_base_at(_i: usize) -> Option<u64> { None }

pub fn reply_register(base: u64) -> bool { base != 0 }
pub fn reply_unregister(_base: u64) -> bool { false }
pub fn reply_is_live(base: u64) -> bool { base != 0 }
pub fn reply_for_each(_f: impl FnMut(u64)) {}

// ---- Kernel-global PageTable table (seL4: a PageTable object is the 4 KiB
// page-table page itself; the cap carries the level and mapping info, and the
// kernel keeps the live table registry keyed by page address for ownership
// checks and teardown) ----

/// seL4 `from_untyped` is not stored: an object's untyped ownership is
/// derived from its type and backing address. Frames/PageTables created by
/// the kernel use the kernel metadata pool (never mapped as untyped memory);
/// all other object types exist only inside untyped memory (or a boot kernel
/// page for the root CNode/TCB/SC).
#[inline]
pub(crate) fn entry_from_untyped(e: &Entry) -> bool {
    // `e.frame` is the object's kernel pointer (pptr); the kernel metadata
    // pool is tracked in physical addresses, so convert at this boundary.
    let pa = crate::arch::va_to_pa(e.frame);
    match e.ty {
        ObjType::Untyped => true,
        ObjType::Frame => !pmm::in_kernel_meta(pa),
        // A PageTable object is the page itself; kernel-allocated tables live
        // in the kernel metadata pool, retyped ones in an untyped.
        ObjType::PageTable => !pmm::in_kernel_meta(pa),
        ObjType::CNode => e.frame != 0 && !pmm::in_kernel_meta(pa),
        ObjType::Tcb => e.frame != 0 && !pmm::in_kernel_meta(pa),
        ObjType::SchedContext => e.frame != 0 && !pmm::in_kernel_meta(pa),
        _ => e.frame != 0,
    }
}

// ---- Kernel-global EPT / I/O page-table / I/O-port / IOSpace registries ----
// These object kinds are 4 KiB table pages or small metadata records; their
// object id is the page address (or a tagged registry id) and no Entry-pool
// record is allocated.

// seL4: the VT-d root/context tables are kernel-global state
// (x86KSvtdRootTable), not per-object memory — an IOSpace capability is only
// CapData (domainID, pci_request_id). `iospace_is_live` reports the global
// root table's presence; IOSpace finalisation only clears the device context
// entry (unmapVTDContextEntry).
pub fn iospace_register(_root: u64) -> bool { true }
pub fn iospace_unregister(_root: u64) -> bool { false }
pub fn iospace_is_live(root: u64) -> bool {
    #[cfg(target_arch = "x86_64")]
    { root != 0 && root == crate::arch::x86_64::iommu::root_table() }
    #[cfg(target_arch = "aarch64")]
    { root != 0 && root == crate::extension::aarch64::iommu::boot_root() }
    #[cfg(target_arch = "riscv64")]
    { let _ = root; false }
}

// ---- CNode CTE views (seL4: a CNode object is its cte_t array in its own
// untyped memory; the capability carries the radix). No registry: a CNode
// lookup builds a derived CapTable descriptor (ctes, bits, owned) from the
// object pointer; the radix is stored in the CNode object's Entry (mmio_len)
// and the descriptor cache is validated against the live Entry. ----

struct CnodeView { base: u64, tbl: crate::cap::CapTable }
impl CnodeView { const fn empty() -> Self { CnodeView { base: 0, tbl: crate::cap::CapTable::new() } } }
static CNODE_VIEWS: SyncCell<[CnodeView; 1024]> =
    SyncCell::new([const { CnodeView::empty() }; 1024]);

fn cnode_view_find(id: u64) -> Option<&'static mut crate::cap::CapTable> {
    let views = unsafe { &mut *CNODE_VIEWS.get() };
    for v in views.iter_mut() {
        if v.base == id { return Some(unsafe { &mut *(&mut v.tbl as *mut crate::cap::CapTable) }); }
    }
    None
}

fn cnode_view_install(id: u64, bits: u8) -> Option<&'static mut crate::cap::CapTable> {
    let views = unsafe { &mut *CNODE_VIEWS.get() };
    for v in views.iter_mut() {
        if v.base == id {
            v.tbl = crate::cap::CapTable::new();
            if !v.tbl.init_in_place(id, bits) { return None; }
            return Some(unsafe { &mut *(&mut v.tbl as *mut crate::cap::CapTable) });
        }
    }
    let mut k = None;
    for (j, v) in views.iter().enumerate() { if v.base == 0 { k = Some(j); break; } }
    let k = match k {
        Some(j) => j,
        None => return None,
    };
    views[k].base = id;
    views[k].tbl = crate::cap::CapTable::new();
    if !views[k].tbl.init_in_place(id, bits) { views[k].base = 0; return None; }
    Some(unsafe { &mut *(&mut views[k].tbl as *mut crate::cap::CapTable) })
}

/// Install a view that owns its PMM frames (kernel-created root CNode). The
/// CapTable is moved into the view slot so its Drop frees the frames when the
/// CNode is destroyed.
fn cnode_view_install_owned(id: u64, table: crate::cap::CapTable) -> Option<()> {
    let views = unsafe { &mut *CNODE_VIEWS.get() };
    let mut k = None;
    for (j, v) in views.iter().enumerate() { if v.base == 0 { k = Some(j); break; } }
    let k = match k {
        Some(j) => j,
        None => return None,
    };
    views[k].tbl = table;
    views[k].base = id;
    Some(())
}

/// A CNode view slot is released only by `cnode_remove` (called on final
/// destruction): live CNodes must never be evicted because a retyped CNode
/// object has no in-object Entry to re-derive its radix from.
fn cnode_view_live(id: u64) -> bool { id != 0 }

/// Register a CNode's capability table under its object id: installs the
/// derived view (no global descriptor list; the CTE array is object memory).
pub fn cnode_register(id: u64, table: crate::cap::CapTable) -> bool {
    if id == 0 || table.capacity() == 0 { return false; }
    if cnode_view_find(id).is_some() { return true; }
    // seL4: a CNode object is its cte_t[] array; the radix is a property of
    // the capability. The derived view is seeded with the capability's radix.
    cnode_view_install(id, table.bits).is_some()
}

fn table_bits_from_id(id: u64) -> u8 {
    // Find the CNode Entry (ty == CNode, frame == id) for its radix.
    let mut cur = unsafe { *ENTRY_LIST_HEAD.get() };
    while cur != 0 {
        let e = unsafe { &*(cur as *const Entry) };
        if e.live && e.ty == ObjType::CNode && e.frame == id { return e.mmio_len as u8; }
        cur = e.next_live;
    }
    0
}

/// Unregister a CNode's capability table (called on destroy).
pub fn cnode_remove(id: u64) -> bool {
    let views = unsafe { &mut *CNODE_VIEWS.get() };
    for v in views.iter_mut() {
        if v.base == id {
            v.base = 0;
            v.tbl = crate::cap::CapTable::new();
            // Drop cached CapTable pointers for tasks whose CSpace was this CNode.
            for t in crate::sched::all_tids() {
                if crate::sched::task_ref(t).cspace == id {
                    crate::sched::task_mut(t).cnode_tbl = core::ptr::null_mut();
                }
            }
            return true;
        }
    }
    false
}

/// Resolve an MDB token (seL4 `CTE_REF` pointer: CNode base pptr + index*32)
/// back to `(CNode object id, slot index)` by finding the live CTE table whose
/// range contains it. Allocation-free (called on every MDB link walk); the
/// flat scans only touch the live CNode/TCB-embedded tables (typically a few).
#[inline]
pub fn cte_token_to_slot(token: u64) -> Option<(u64, usize)> {
    for v in unsafe { &*CNODE_VIEWS.get() }.iter() {
        if v.base != 0 {
            let cap = v.tbl.capacity() as u64;
            if cap > 0 && token >= v.base && token < v.base + (cap << 5) {
                return Some((v.base, ((token - v.base) >> 5) as usize));
            }
        }
    }
    for v in unsafe { &*TCB_CTE_VIEWS.get() }.iter() {
        if v.base != 0 {
            let cap = v.tbl.capacity() as u64;
            if cap > 0 && token >= v.base && token < v.base + (cap << 5) {
                return Some((v.base, ((token - v.base) >> 5) as usize));
            }
        }
    }
    None
}

/// CNode capability table by object id (CNode id = CTE array base).
pub fn cnode_table(id: u64) -> Option<&'static mut crate::cap::CapTable> {
    if id == 0 { return None; }
    if let Some(v) = cnode_view_find(id) { return Some(v); }
    // Fall back to an Entry-backed CNode record (kernel-created CNodes have
    // one); retyped CNodes are seeded by cnode_register at creation.
    let bits = table_bits_from_id(id);
    if bits == 0 { return None; }
    cnode_view_install(id, bits)
}

/// TCB embedded CNode (`TCB_PTR_CTE_PTR(tcb, i)`): the TCB object's own
/// `cte_t[TCB_CNODE_SLOTS]` array at offset 0, viewed as a fixed CapTable
/// whose "cnode id" is the TCB object base (seL4 derives the CTE from the TCB
/// pointer the same way). There is no object registry: the view is a derived
/// descriptor (`CapTable` is {ctes, bits, owned}) validated against the TCB's
/// live in-object Entry on every lookup and dropped when the TCB is destroyed.
struct TcbCteView { base: u64, tbl: crate::cap::CapTable }
impl TcbCteView {
    const fn empty() -> Self { TcbCteView { base: 0, tbl: crate::cap::CapTable::new() } }
}
static TCB_CTE_VIEWS: SyncCell<[TcbCteView; 256]> =
    SyncCell::new([const { TcbCteView::empty() }; 256]);

/// No-op: a TCB's embedded CTE view is derived on demand from object memory.
pub fn tcb_cte_register(_base: u64) -> bool { true }

/// Drop the derived view for TCB base `base` (called on TCB destroy).
pub fn tcb_cte_unregister(base: u64) {
    let views = unsafe { &mut *TCB_CTE_VIEWS.get() };
    for v in views.iter_mut() {
        if v.base == base { v.base = 0; v.tbl = crate::cap::CapTable::new(); }
    }
}

/// CTE table view of a live TCB object's embedded slots (derived from the
/// object memory; no registry entry is kept for the TCB object itself).
pub fn tcb_cte_lookup(base: u64) -> Option<&'static mut crate::cap::CapTable> {
    if base == 0 || (base as usize) & 7 != 0 { return None; }
    let ep = base + crate::cap::tcb_entry_offset() as u64;
    match idx(ep) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb && (*objs())[i].frame == base => {}
        _ => return None,
    }
    let views = unsafe { &mut *TCB_CTE_VIEWS.get() };
    for v in views.iter_mut() {
        if v.base == base { return Some(unsafe { &mut *(&mut v.tbl as *mut crate::cap::CapTable) }); }
    }
    let mut k = None;
    for (j, v) in views.iter().enumerate() {
        if v.base == 0 { k = Some(j); break; }
    }
    let k = match k {
        Some(j) => j,
        None => {
            let mut victim = 0usize;
            for (j, v) in views.iter().enumerate() {
                let ep = v.base + crate::cap::tcb_entry_offset() as u64;
                if idx(ep).map(|i| !(*objs())[i].live).unwrap_or(true) { victim = j; break; }
            }
            victim
        }
    };
    views[k].base = base;
    views[k].tbl = crate::cap::CapTable::new();
    views[k].tbl.init_in_place(base, crate::cap::TCB_CNODE_RADIX);
    Some(unsafe { &mut *(&mut views[k].tbl as *mut crate::cap::CapTable) })
}

/// CNode radix (bits) by object id.
#[inline]
pub fn cnode_radix(id: u64) -> Option<u8> {
    cnode_table(id).map(|t| t.bits)
}

/// Offset of the bookkeeping `Entry` record inside a VSpace root page: the
/// root page's reserved upper entries 496..503 (64 bytes), unused by user
/// mappings (user VAs only reach entries 0..255) and by the kernel identity
/// map (entry 0). Metadata entries 509..511 sit after it. 64-byte aligned.
pub(crate) const VSPACE_ENTRY_OFF: usize = 496 * 8;
const _: () = assert!(VSPACE_ENTRY_OFF + core::mem::size_of::<Entry>() <= 508 * 8);
const _: () = assert!(VSPACE_ENTRY_OFF % 64 == 0);

/// Write `e` as the object's bookkeeping Entry at `ptr` (inside the object's
/// own untyped memory) and link it into the live-object list. Object ids are
/// the Entry addresses themselves (seL4 object-pointer model): the object
/// directory is only the intrusive list head — there is no slot pointer vector
/// and no Entry-address hash table.
pub(crate) fn place_object_entry(_i: usize, mut e: Entry, ptr: u64) -> bool {
    if ptr == 0 || (ptr & 7) != 0 { return false; }
    e.magic = ENTRY_MAGIC;
    e.live = true;
    unsafe {
        e.next_live = *ENTRY_LIST_HEAD.get();
        core::ptr::write(ptr as *mut Entry, e);
        *ENTRY_LIST_HEAD.get() = ptr;
        if *LIVE_OBJS.get() < usize::MAX { *LIVE_OBJS.get() += 1; }
    }
    true
}

static ENTRY_LIST_HEAD: SyncCell<u64> = SyncCell::new(0);
pub(crate) static LIVE_OBJS: SyncCell<usize> = SyncCell::new(0);

/// Remove `addr` from the intrusive live-object list (caller holds BKL).
unsafe fn unlink_live(addr: u64) {
    let head = ENTRY_LIST_HEAD.get();
    if *head == addr {
        *head = (*(addr as *const Entry)).next_live;
        return;
    }
    let mut cur = *head;
    let mut guard = 0u64;
    while cur != 0 && guard < 1_000_000 {
        guard += 1;
        let e = &mut *(cur as *mut Entry);
        if e.next_live == addr {
            e.next_live = (*(addr as *const Entry)).next_live;
            return;
        }
        cur = e.next_live;
    }
}

/// Initialise the object directory (no Entry pool, no slot vector: live objects
/// are linked through their own in-object `Entry::next_live`).
pub fn init_object_table() -> bool { true }

/// Single global object-list helper. The directory has no per-slot storage:
/// `objs()[i]` treats `i` as the object's Entry address (`idx(id)` returns the
/// address itself), and `len()` is the number of live Entry-backed objects.
pub(crate) struct ObjTable;
pub(crate) static OBJS: SyncCell<ObjTable> = SyncCell::new(ObjTable);
#[inline]
pub(crate) fn objs() -> &'static mut ObjTable { unsafe { &mut *OBJS.get() } }

impl ObjTable {
    #[inline]
    pub(crate) fn len(&self) -> usize { unsafe { *LIVE_OBJS.get() } }
    #[inline]
    pub(crate) fn cap(&self) -> usize { self.len() }
    #[inline]
    pub(crate) fn index_of_ptr(&self, id: u64) -> Option<usize> {
        if id < 0x1000 || (id & 7) != 0 { return None; }
        let e = unsafe { &*(id as *const Entry) };
        if e.magic != ENTRY_MAGIC || !e.live { return None; }
        Some(id as usize)
    }
    #[inline]
    fn get(&self, i: usize) -> &Entry { unsafe { &*(i as *const Entry) } }
    #[inline]
    fn get_mut(&mut self, i: usize) -> &mut Entry { unsafe { &mut *(i as *mut Entry) } }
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

/// Snapshot of all live Entry addresses (allocation-free callers avoid this;
/// scanners that may mutate the object list during iteration use the snapshot).
/// Iterate the live TCB objects' in-memory thread-state pointers (seL4
/// thread enumeration; no scheduler task table).
/// Set the self-handle (`tcb_t*`) of a freshly created TCB object.
#[inline]
pub fn tcb_bind_self(tcb_id: u64) {
    if let Some(i) = idx(tcb_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb && (*objs())[i].frame != 0 {
            let sp = (*objs())[i].frame + crate::cap::tcb_state_offset() as u64;
            unsafe {
                let t = &mut *(sp as *mut crate::sched::Task);
                t.tcb_self = sp;
                t.tcb_obj = tcb_id;
            }
        }
    }
}

pub fn tcb_states() -> impl Iterator<Item = u64> {
    let addrs = live_entry_addrs();
    let mut k = 0usize;
    core::iter::from_fn(move || {
        while k < addrs.len() {
            let i = addrs[k];
            k += 1;
            let e = unsafe { &*(i as *const Entry) };
            if e.live && e.ty == ObjType::Tcb && e.frame != 0 {
                return Some(e.frame + crate::cap::tcb_state_offset() as u64);
            }
        }
        None
    })
}

pub(crate) fn live_entry_addrs() -> alloc::vec::Vec<usize> {
    let mut out = alloc::vec::Vec::new();
    let mut cur = unsafe { *ENTRY_LIST_HEAD.get() };
    let mut guard = 0u64;
    while cur != 0 && guard < 1_000_000 {
        guard += 1;
        let e = unsafe { &*(cur as *const Entry) };
        if e.magic != ENTRY_MAGIC || !e.live { break; }
        out.push(cur as usize);
        cur = e.next_live;
    }
    out
}

pub(crate) fn reserve_one_obj() {}

/// Object allocation no longer needs a directory slot: identity is the Entry
/// address. `alloc_obj_slot` is kept as a trivial success marker for the
/// retype/create call sites.
pub(crate) fn alloc_obj_slot() -> Option<usize> { Some(0) }

/// Finalise step: clear the Entry's magic/live flags and unlink it from the
/// live list. `i` is the Entry address (as returned by `idx`).
pub(crate) fn free_obj_slot(i: usize) {
    if i < 0x1000 { return; }
    unsafe {
        let e = &mut *(i as *mut Entry);
        if e.magic == ENTRY_MAGIC && e.live {
            e.live = false;
            e.magic = 0;
            unlink_live(i as u64);
            if *LIVE_OBJS.get() > 0 { *LIVE_OBJS.get() -= 1; }
        }
    }
}

/// Initialise the boot object bookkeeping.
pub fn init_boot_objects() -> bool { init_object_table() }

/// Object id = the Entry's address (seL4 object-pointer model).
#[inline]
pub(crate) fn obj_id_at(i: usize) -> u64 { i as u64 }

/// Resolve an object pointer to its Entry address (identity): validates the
/// Entry magic and `live` flag stored in the object's own memory.
#[inline(always)]
pub(crate) fn idx(id: u64) -> Option<usize> {
    if id < 0x1000 || (id & 7) != 0 { return None; }
    let e = unsafe { &*(id as *const Entry) };
    if e.magic != ENTRY_MAGIC || !e.live { return None; }
    Some(id as usize)
}

fn new_entry(ty: ObjType) -> Entry {
    let mut e = DEAD;
    e.live = true;
    e.ty = ty;
    e
}

/// Create a Frame object backed by an already-owned physical page `pa`
/// (seL4 boot: the frame is carved from existing memory without allocating a
/// new PMM page). `from_untyped` marks kernel-owned boot memory that must not
/// be returned to the PMM on destroy. Avoids the PMM page leak of calling
/// `create(Frame)` and overwriting `e.frame` (A43/A44/B6).
pub fn create_frame_at(pa: u64, size: u64, _pmm_owned: bool) -> Option<u64> {
    if pa == 0 || size == 0 { return None; }
    // seL4: a Frame object is just the physical page (id = pptr). Whether
    // finalisation returns it to the PMM is derived from PMM ownership
    // (is_kernel_frame), not from a registry.
    Some(crate::arch::pa_to_va(pa))
}

/// Create a new object of `ty`; returns its object id.
pub fn create(ty: ObjType) -> Option<u64> {
    match ty {
        ObjType::Frame => {
            let f = crate::arch::pa_to_va(pmm::alloc_frame()?);
            unsafe { core::ptr::write_bytes(f as *mut u8, 0, pmm::FRAME_SIZE) };
            Some(f)
        }
        ObjType::VSpace => {
            let root = crate::arch::new_kernel_space();
            let mut e = new_entry(ObjType::VSpace);
            e.frame = root;
            let ep = root + VSPACE_ENTRY_OFF as u64;
            if !place_object_entry(0, e, ep) { return None; }
            Some(ep)
        }
        ObjType::SchedContext => {
            // Kernel-created SchedContext (boot init SC): give it an object page
            // from the kernel metadata pool so its core + refill queue live in
            // object memory like retyped SCs (seL4 boot creates it from untyped).
            // Its bookkeeping Entry record lives in the last 24 bytes of the page.
            let page = crate::arch::pa_to_va(pmm::alloc_meta_contiguous(1)?);
            let mut e = new_entry(ObjType::SchedContext);
            e.frame = page;
            e.mmio_len = pmm::FRAME_SIZE as u64;
            crate::object::init_sched_context_memory(page, 12);
            let ep = page + pmm::FRAME_SIZE as u64 - ENTRY_BYTES as u64;
            if !place_object_entry(0, e, ep) {
                pmm::free_meta_or_frame(crate::arch::va_to_pa(page));
                return None;
            }
            Some(ep)
        }
        ObjType::PageTable => {
            // seL4 createObject(PageTable): the object is the table page; its
            // level lives in the capability (x86) or is derived from the tree
            // walk (aarch64/riscv). No registry.
            crate::pagetable::alloc_table_frame()
        }
        ObjType::CNode => {
            // seL4 createObject(CNode): the CTE array is the CNode object; its
            // id is the CTE array base address (registered in the global CNode
            // table; no Entry-pool record).
            let mut t = crate::cap::CapTable::new();
            if !t.init(crate::abi::ROOT_CNODE_SIZE_BITS as u8) { return None; }
            let id = t.base();
            if id == 0 { return None; }
            // The kernel-created root CNode owns its PMM frames: keep the
            // owned CapTable as a view (its Drop frees the frames).
            cnode_view_install_owned(id, t)?;
            Some(id)
        }
        ObjType::Tcb => {
            // seL4 TCB object memory: cte_t[TCB_CNODE_SLOTS] at offset 0 plus
            // tcb_t state at TCB_OFFSET, inside 1<<TCB_BITS contiguous bytes.
            let bytes = 1usize << crate::abi::TCB_BITS;
            let frames = (bytes + pmm::FRAME_SIZE - 1) / pmm::FRAME_SIZE;
            let base = crate::arch::pa_to_va(pmm::alloc_meta_contiguous(frames)?);
            unsafe { core::ptr::write_bytes(base as *mut u8, 0, bytes); }
            let mut e = new_entry(ObjType::Tcb);
            e.frame = base;
            e.mmio_len = bytes as u64;
            let ep = base + crate::cap::tcb_entry_offset() as u64;
            if !place_object_entry(0, e, ep) {
                for f in 0..frames { pmm::free_frame(crate::arch::va_to_pa(base) + (f * pmm::FRAME_SIZE) as u64); }
                return None;
            }
            crate::object::init_tcb_object_memory(base);
            crate::object::tcb_bind_self(ep);
            crate::object::tcb_cte_register(base);
            Some(ep)
        }
        // Reply / IrqHandler / IoPort / IosSpace / EPT / IoPageTable / AsidPool
        // are created from untyped memory or their kernel-global registries,
        // not through the generic Entry-backed `create`.
        _ => None,
    }
}

pub fn create_vspace_for_root(root: u64) -> Option<u64> {
    let _bkl = crate::sync::BKL.lock();
    let mut e = new_entry(ObjType::VSpace);
    e.frame = root;
    let ep = root + VSPACE_ENTRY_OFF as u64;
    if !place_object_entry(0, e, ep) { return None; }
    Some(ep)
}

pub fn create_vcpu() -> Option<u64> {
    let _ = crate::vmm::create;
    None
}

pub fn vcpu_handle(id: u64) -> Option<u64> {
    match idx(id) {
        // The VCPU handle is the object base (the vmm state lives in the
        // object page); on x86/aarch64 vmm::create(base) returns `base`.
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Vcpu => {
            let h = (*objs())[i].frame;
            if h != 0 { Some(h) } else { None }
        }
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


/// seL4 `endpoint_t`: an endpoint's send/receive wait queues live in the
/// endpoint object's own untyped memory at the object base (16 bytes, zeroed
/// on retype => empty queues).
static EMPTY_EP: SyncCell<crate::sched::Endpoint> = SyncCell::new(crate::sched::Endpoint::new());

/// seL4 `endpoint_t` lives in the endpoint object's own untyped memory.
#[inline(always)]
pub(crate) fn ep_queue_at(base: u64) -> &'static mut crate::sched::Endpoint {
    if base != 0 {
        unsafe { &mut *(base as *mut crate::sched::Endpoint) }
    } else {
        unsafe { &mut *EMPTY_EP.get() }
    }
}

/// seL4 `notification_t` (MCS, 64 bytes): notification state, badge and wait
/// queue live in the notification object's own untyped memory at `Entry.frame`
/// (zeroed on retype == idle/empty). Falls back to the Entry copy when the
/// object has no untyped backing.
static EMPTY_NTFN: SyncCell<NtfnState> = SyncCell::new(NtfnState::new());

/// Initialise a notification object's in-untyped state (seL4
/// createObject(Notification)): idle, no bound TCB (bound_tcb = -1), empty
/// wait queue. Retype zeroes the object memory, so bound_tcb must be set.
pub fn init_notification_object_memory(base: u64) {
    if base == 0 { return; }
    unsafe { core::ptr::write(base as *mut NtfnState, NtfnState::new()); }
}

/// seL4 `notification_t` lives in the notification object's own untyped memory.
pub(crate) fn ntfn_state_mut(e: &mut Entry) -> &'static mut NtfnState {
    if e.ty == ObjType::Notification && e.frame != 0
        && e.mmio_len >= core::mem::size_of::<NtfnState>() as u64
    {
        unsafe { &mut *(e.frame as *mut NtfnState) }
    } else {
        unsafe { &mut *EMPTY_NTFN.get() }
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
const _: () = assert!(SC_CORE_SIZE == 64);
const _: () = assert!(SC_CORE_SIZE + 2 * 16 + ENTRY_BYTES
    <= (1usize << crate::abi::MIN_SCHED_CONTEXT_BITS));

static EMPTY_SC: SyncCell<ScState> = SyncCell::new(ScState::new());

/// seL4 `sched_context_t` lives in the SC object's own untyped memory.
pub(crate) fn sc_state_mut(e: &Entry) -> &'static mut ScState {
    if e.ty == ObjType::SchedContext && e.frame != 0 && e.mmio_len >= SC_CORE_SIZE as u64 {
        unsafe { &mut *(e.frame as *mut ScState) }
    } else {
        unsafe { &mut *EMPTY_SC.get() }
    }
}

/// Refill capacity of an SC object: `(size - core) / 16`, capped at
/// `MAX_SC_REFILL` (seL4 `seL4_MaxExtraRefills` limits the user-visible
/// capacity to the same object-size formula).
#[inline]
pub(crate) fn sc_refill_cap(e: &Entry) -> usize {
    // The last `size_of::<Entry>()` bytes of the SC page hold the object's
    // Entry record; refills occupy the space between the core and the Entry.
    if e.ty == ObjType::SchedContext && e.frame != 0
        && e.mmio_len > (SC_CORE_SIZE + ENTRY_BYTES) as u64
    {
        (((e.mmio_len - SC_CORE_SIZE as u64 - ENTRY_BYTES as u64) / 16) as usize)
            .min(MAX_SC_REFILL)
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

/// Raw `*mut ScState` for a live SC object id (null if not live): the
/// scheduler Task caches this pointer so a scheduling-context ownership move
/// (IPC donation) is a pointer swap, as in seL4 `tcbSchedContext`/`scTcb`.
#[inline(always)]
pub(crate) fn sc_state_ptr(sc_id: u64) -> *mut ScState {
    match sc_state_of(sc_id) { Some(s) => s as *mut ScState, None => core::ptr::null_mut() }
}

/// Current head refill amount of an SC (0 when unconfigured/round-robin tail).
#[inline(always)]
pub(crate) fn sc_head_remaining(sc: *const ScState) -> u64 {
    if sc.is_null() { return 0; }
    let s = unsafe { &*sc };
    if s.refill_max == 0 { return 0; }
    let base = unsafe { (sc as *const u8).add(SC_CORE_SIZE) as *const (u64, u64) };
    unsafe { (*base.add(s.refill_head as usize)).1 }
}

/// seL4 `reply_t` (32 bytes = 1 << REPLY_BITS): reply state lives in the
/// reply object's own untyped memory at the object base.
static EMPTY_REPLY: SyncCell<ReplyState> = SyncCell::new(ReplyState::new());

/// seL4 `reply_t` lives in the reply object's own untyped memory.
#[inline(always)]
pub(crate) fn reply_state_at(base: u64) -> &'static mut ReplyState {
    if base != 0 {
        unsafe { &mut *(base as *mut ReplyState) }
    } else {
        unsafe { &mut *EMPTY_REPLY.get() }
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
    if id == 0 { None } else { Some(ep_queue_at(id)) }
}

pub fn endpoint_queue_by_index(_i: usize) -> Option<&'static mut crate::sched::Endpoint> { None }

#[inline(always)]
pub fn reply_obj_set(id: u64, caller: u64) -> bool {
    if id == 0 { return false; }
    reply_state_at(id).set_to(caller);
    true
}

/// seL4 MCS `reply_tcb.replyCanGrant`: set when the call is linked.
#[inline(always)]
pub fn reply_obj_set_grant(id: u64, can_grant: bool) {
    if id != 0 { reply_state_at(id).set_can_grant(can_grant); }
}
/// Set replyTCBPtr and replyCanGrant in one state write (fastpath_reply_recv
/// BlockedOnReceive: `reply_tcb_new(thread, capCanGrant)`).
#[inline(always)]
pub fn reply_obj_link_tcb_grant(id: u64, caller: u64, can_grant: bool) {
    if id != 0 {
        let r = reply_state_at(id);
        r.tcb_grant = (caller & !1) | (can_grant as u64);
    }
}
/// SchedContext state for object id `sc_id` (None if not a live SC). The SC's
/// core state lives at `Entry.frame`; validate the Entry directly in one pass.
#[inline(always)]
pub(crate) fn sc_state_of(sc_id: u64) -> Option<&'static mut ScState> {
    if sc_id < 0x1000 || (sc_id & 7) != 0 { return None; }
    let e = unsafe { &*(sc_id as *const Entry) };
    if e.magic != ENTRY_MAGIC || !e.live || e.ty != ObjType::SchedContext || e.frame == 0 { return None; }
    Some(unsafe { &mut *(e.frame as *mut ScState) })
}

/// seL4 `reply_push(sc, reply)` (MCS, include/object/reply.h): push `reply` on
/// the SC's call stack. The previous head loses its `replySC`; `reply->replySC`
/// is set only for the new head, and scReply points at it.
#[inline(always)]
pub fn reply_obj_push_sc(id: u64, sc_id: u64) {
    if id == 0 || sc_id == 0 { return; }
    let r = reply_state_at(id);
    let sc = match sc_state_of(sc_id) { Some(s) => s, None => return };
    let last = sc.reply;
    if last != 0 { reply_state_at(last).sc = 0; }
    r.next = 0;
    r.prev = last;
    if last != 0 { reply_state_at(last).next = id; }
    sc.reply = id;
    r.sc = sc_id;
}
/// seL4 `reply_set_tcb` + `reply_push` in one pass over the ReplyState: link
/// `reply` to `caller` (preserving replyCanGrant, which was set by the
/// receiver's Recv endpoint cap) and push it onto `sc_id`'s call stack.
#[inline(always)]
pub fn reply_obj_link_and_push(id: u64, caller: u64, sc_id: u64) {
    if id == 0 || sc_id == 0 { return; }
    let r = reply_state_at(id);
    let sc = match sc_state_of(sc_id) { Some(s) => s, None => return };
    reply_obj_link_and_push_sc(id, r, caller, sc_id, sc);
}

/// Same as `reply_obj_link_and_push` with the SC's `ScState` pointer already
/// loaded by the fastpath (no second Entry dereference).
#[inline(always)]
pub fn reply_obj_link_and_push_sc(id: u64, r: &'static mut ReplyState, caller: u64, sc_id: u64, sc_ptr: *mut ScState) {
    let sc = unsafe { &mut *sc_ptr };
    let last = sc.reply;
    if last != 0 { reply_state_at(last).sc = 0; }
    r.tcb_grant = (r.tcb_grant & 1) | (caller & !1);
    r.next = 0;
    r.prev = last;
    if last != 0 { reply_state_at(last).next = id; }
    sc.reply = id;
    r.sc = sc_id;
}

/// seL4 MCS ReplyRecv fastpath: the reply object is re-linked to the server
/// (BlockedOnReceive, replyCanGrant from the Recv endpoint cap) and popped
/// from the SC's call stack (it is the validated head). One pass over the
/// ReplyState instead of `reply_obj_link_tcb_grant` + `reply_obj_pop_head`.
#[inline(always)]
pub fn reply_obj_link_and_pop_head(id: u64, caller: u64, can_grant: bool, sc_id: u64) {
    if id == 0 { return; }
    let r = reply_state_at(id);
    r.tcb_grant = (caller & !1) | (can_grant as u64);
    r.sc = 0;
    r.prev = 0;
    if sc_id != 0 {
        if let Some(sc) = sc_state_of(sc_id) { sc.reply = 0; }
    }
}

/// Same as `reply_obj_link_and_pop_head` with the SC pointer already loaded.
#[inline(always)]
pub fn reply_obj_link_and_pop_head_sc(id: u64, caller: u64, can_grant: bool, sc_ptr: *mut ScState) {
    if id == 0 { return; }
    let r = reply_state_at(id);
    r.tcb_grant = (caller & !1) | (can_grant as u64);
    r.sc = 0;
    r.prev = 0;
    if !sc_ptr.is_null() { unsafe { (*sc_ptr).reply = 0; } }
}

/// seL4 `reply_pop(reply)`: unlink the head reply from its SC, make the previous
/// reply the new head (restoring its replySC) and return the SC id.
#[inline(always)]
pub fn reply_obj_pop_sc(id: u64) -> u64 {
    if id == 0 { return 0; }
    let r = reply_state_at(id);
    let sc_id = r.sc;
    let prev = r.prev;
    r.sc = 0;
    r.prev = 0;
    if prev != 0 { reply_state_at(prev).next = 0; }
    if sc_id != 0 {
        if let Some(sc) = sc_state_of(sc_id) { sc.reply = prev; }
    }
    if prev != 0 { reply_state_at(prev).sc = sc_id; }
    sc_id
}

/// seL4 fastpath `reply_pop` for a validated head reply: the caller has
/// already checked `replyPrev == NULL` and `replySC == sc_id` (fastpath
/// preconditions), so this only clears the two links and `sc->scReply`.
#[inline(always)]
pub fn reply_obj_pop_head(id: u64, sc_id: u64) {
    if id == 0 { return; }
    let r = reply_state_at(id);
    r.sc = 0;
    r.prev = 0;
    if sc_id != 0 {
        if let Some(sc) = sc_state_of(sc_id) { sc.reply = 0; }
    }
}
/// The SC a reply object is currently pushed onto (seL4 reply->replySC).
#[inline(always)]
pub fn reply_obj_sc(id: u64) -> u64 {
    if id == 0 { return 0; }
    reply_state_at(id).sc
}
pub fn reply_obj_can_grant(id: u64) -> bool {
    id != 0 && reply_state_at(id).can_grant()
}

/// True when the reply object's `replyTCBPtr` names `caller`.
#[inline(always)]
pub fn reply_obj_is(id: u64, caller: u64) -> bool {
    id != 0 && reply_state_at(id).to() == caller
}

/// Fastpath reply check (seL4 fastpath_call): the reply object's replyTCB must
/// name `caller` and its replySC must be unset (the reply is not pushed on a
/// call stack). One ReplyState load, no Entry validation (caller validated the
/// cap/reply object chain).
#[inline(always)]
pub fn reply_obj_is_fp(id: u64, caller: u64) -> bool {
    if id == 0 { return false; }
    let r = reply_state_at(id);
    (r.tcb_grant & !1) == (caller & !1) && r.sc == 0
}

#[inline(always)]
pub fn reply_obj_info(id: u64) -> Option<u64> {
    if id == 0 { return None; }
    let t = reply_state_at(id).to();
    if t != 0 { Some(t) } else { None }
}

/// Fastpath view of a reply that must be the head of its call chain
/// (replyPrev == NULL) and linked to a caller: returns `(replyTCB, replySC)`
/// with the single ReplyState read.
#[inline(always)]
pub fn reply_obj_fp_head(id: u64) -> Option<(u64, u64)> {
    if id == 0 { return None; }
    let r = reply_state_at(id);
    if r.prev != 0 { return None; }
    let to = r.to();
    if to == 0 { return None; }
    Some((to, r.sc))
}

pub fn object_count() -> usize { objs().len() }

/// Iterate every live Entry-backed object `(id, ty, frame, mmio_len, device)`.
/// Used by DebugSnapshot (capDL dump) and diagnostics.
pub fn for_each_live_object(mut f: impl FnMut(u64, ObjType, u64, u64, bool)) {
    let mut cur = unsafe { *ENTRY_LIST_HEAD.get() };
    let mut guard = 0u64;
    while cur != 0 && guard < 1_000_000 {
        guard += 1;
        let e = unsafe { &*(cur as *const Entry) };
        if e.magic != ENTRY_MAGIC || !e.live { break; }
        let next = e.next_live;
        f(cur, e.ty, e.frame, e.mmio_len, e.device);
        cur = next;
    }
}

/// Short name for an object type (capDL `print_objects` naming).
pub fn obj_type_name(ty: ObjType) -> &'static str {
    match ty {
        ObjType::Endpoint => "ep",
        ObjType::Notification => "notification",
        ObjType::Untyped => "untyped",
        ObjType::Frame => "frame",
        ObjType::Tcb => "tcb",
        ObjType::SchedContext => "sc",
        ObjType::VSpace => "vspace",
        ObjType::Vcpu => "vcpu",
        ObjType::Reply => "reply",
        ObjType::CNode => "cnode",
        ObjType::IrqHandler => "irq",
        ObjType::PageTable => "pt",
        ObjType::IrqControl => "irq_control",
        ObjType::AsidPool => "asid_pool",
        ObjType::IoPort => "io_port",
        ObjType::IoPageTable => "iopt",
        ObjType::EptPml4 => "ept_pml4",
        ObjType::EptPdpt => "ept_pdpt",
        ObjType::EptPd => "ept_pd",
        ObjType::EptPt => "ept_pt",
        ObjType::IosSpace => "io_space",
    }
}

/// Physical extent `(base, size)` of the object behind capability object id
/// `id` (the untyped memory the object was carved from, or its backing page).
/// Used by `sameRegionAs` to test whether a capability names an object inside
/// an untyped region (seL4 compares object pointers, which are physical
/// addresses; easyos resolves the object's backing extent instead).
pub fn object_extent(id: u64) -> Option<(u64, u64)> {
    // Untyped caps are compared from their own capPtr/capBlockSize in
    // `sameRegionAs`; do not consult the base-keyed bookkeeping table here
    // (a child untyped at offset 0 shares its parent's base address).
    if let Some(r) = cnode_radix(id) {
        return Some((id, 1u64 << (r as u32 + crate::abi::SLOT_BITS)));
    }
    let i = idx(id)?;
    let e = &(*objs())[i];
    if !e.live { return None; }
    let size = match e.ty {
        ObjType::Untyped => e.mmio_len,
        ObjType::Tcb => 1u64 << crate::abi::TCB_BITS,
        ObjType::Endpoint => 1u64 << crate::abi::ENDPOINT_BITS,
        ObjType::Notification => 1u64 << crate::abi::NOTIFICATION_BITS,
        ObjType::Reply => 1u64 << crate::abi::REPLY_BITS,
        ObjType::SchedContext => if e.mmio_len != 0 { e.mmio_len } else { 1u64 << crate::abi::MIN_SCHED_CONTEXT_BITS },
        ObjType::CNode => 1u64 << (e.mmio_len as u32 + crate::abi::SLOT_BITS),
        ObjType::AsidPool => 1u64 << crate::abi::ASID_POOL_BITS,
        ObjType::VSpace => 4096,
        ObjType::PageTable | ObjType::EptPml4 | ObjType::EptPdpt | ObjType::EptPd
        | ObjType::EptPt | ObjType::IoPageTable => 4096,
        ObjType::Vcpu => if e.mmio_len != 0 { e.mmio_len } else { 4096 },
        _ => 4096,
    };
    if e.frame == 0 { return None; }
    Some((e.frame, size))
}

/// seL4 `break_reply_chain_at`: unlink a reply from its neighbours and, if it
/// is the head of its SC's reply stack, clear the SC's scReply and replySC.
pub fn reply_chain_break(id: u64) {
    if id == 0 { return; }
    let r = reply_state_at(id);
    let prev = r.prev;
    let next = r.next;
    if prev != 0 { reply_state_at(prev).next = 0; }
    if next != 0 { reply_state_at(next).prev = 0; }
    r.prev = 0;
    r.next = 0;
    let sc_id = r.sc;
    if sc_id != 0 {
        if let Some(sc) = sc_state_of(sc_id) { sc.reply = 0; }
        r.sc = 0;
    }
}

/// Previous link in a reply chain (0 = this reply is the chain head).
#[inline(always)]
pub fn reply_chain_prev(id: u64) -> u64 {
    if id == 0 { return 0; }
    reply_state_at(id).prev
}

