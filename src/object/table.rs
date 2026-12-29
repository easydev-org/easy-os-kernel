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
    /// seL4 `ntfnBoundTCB` (tid, -1 = none): lives in the notification object.
    pub(crate) bound_tcb: i32,
    pub(crate) q: crate::sched::WaitQ,
    pub(crate) badge: u64,
}
impl NtfnState {
    pub(crate) const fn new() -> Self { NtfnState { sc: 0, state: 0, bound_tcb: -1, q: crate::sched::WaitQ::new(), badge: 0 } }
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
    pub(crate) tcb: i32,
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
            budget: 0, period: 0, tcb: -1, badge: 0, sporadic: false,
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

/// seL4 `asid_pool_t` (4 KiB = 512 `asid_map_t` entries): each entry carries
/// the mapping type (bits 62..63: 0 none, 1 VSpace, 2 EPT) and the root page
/// pointer (low 48 bits). The array is the pool object's own untyped memory;
/// the object id is the page address and the pool's base ASID is in the
/// kernel ASID table (seL4 `x86KSASIDTable`).
pub(crate) const ASID_POOL_ENTRIES: usize = 1usize << crate::abi::ASID_POOL_INDEX_BITS;
const _: () = assert!(ASID_POOL_ENTRIES * 8 == (1usize << crate::abi::ASID_POOL_BITS));

#[derive(Clone, Copy)]
struct AsidPoolReg {
    base: u64,
    freeable: bool,
}
static ASID_POOLS: SyncCell<Option<alloc::vec::Vec<AsidPoolReg>>> = SyncCell::new(None);
fn asid_pools() -> &'static mut alloc::vec::Vec<AsidPoolReg> {
    unsafe {
        if (*ASID_POOLS.get()).is_none() { *ASID_POOLS.get() = Some(alloc::vec::Vec::new()); }
        (*ASID_POOLS.get()).as_mut().unwrap()
    }
}

/// Register an ASID pool object at its 4 KiB page base `base`.
pub fn asid_pool_register_obj(base: u64, freeable: bool) -> bool {
    if base == 0 { return false; }
    let v = asid_pools();
    for r in v.iter_mut() {
        if r.base == base { r.freeable = freeable; return true; }
    }
    if v.try_reserve(1).is_err() { return false; }
    v.push(AsidPoolReg { base, freeable });
    true
}
/// Remove an ASID pool object; returns whether its page is kernel-freeable.
pub fn asid_pool_unregister_obj(base: u64) -> Option<bool> {
    let v = asid_pools();
    if let Some(pos) = v.iter().position(|r| r.base == base) {
        return Some(v.swap_remove(pos).freeable);
    }
    None
}
/// True when `base` is a live ASID pool object.
pub fn asid_pool_is_live(base: u64) -> bool {
    asid_pools().iter().any(|r| r.base == base)
}
/// The `asid_map_t` array of a live ASID pool at `base`.
#[inline]
pub(crate) fn asid_pool_array_at(base: u64) -> Option<&'static mut [u64; ASID_POOL_ENTRIES]> {
    if asid_pool_is_live(base) {
        Some(unsafe { &mut *(base as *mut [u64; ASID_POOL_ENTRIES]) })
    } else {
        None
    }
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
pub(crate) const DEAD: Entry = Entry {
    magic: 0, live: false, ty: ObjType::Endpoint, device: false,
    next_live: 0, frame: 0, mmio_len: 0,
};

// ---- Kernel-global Untyped table (seL4: an untyped object is the memory
// region itself; its cap carries base/blockSize/device, and the kernel needs
// only the region's size/device for teardown and ownership checks) ----

#[derive(Clone, Copy)]
struct UntypedReg {
    base: u64,
    size: u64,
    device: bool,
}

static UNTYPEDS: SyncCell<Option<alloc::vec::Vec<UntypedReg>>> = SyncCell::new(None);

fn untypeds() -> &'static mut alloc::vec::Vec<UntypedReg> {
    unsafe {
        if (*UNTYPEDS.get()).is_none() { *UNTYPEDS.get() = Some(alloc::vec::Vec::new()); }
        (*UNTYPEDS.get()).as_mut().unwrap()
    }
}

/// Register an untyped region at `base` (the untyped object id is the region
/// base address). Overwrites an existing entry with the same base (a revoked
/// child untyped region may be retyped with a different size).
pub fn untyped_register(base: u64, size: u64, device: bool) -> bool {
    if base == 0 || size == 0 { return false; }
    let v = untypeds();
    for r in v.iter_mut() {
        if r.base == base {
            // A child untyped carved at offset 0 of a parent shares the
            // parent's base address: never shrink the registered extent, or
            // subsequent retypes from the parent would be truncated.
            if size > r.size { r.size = size; }
            r.device = device;
            return true;
        }
    }
    if v.try_reserve(1).is_err() { return false; }
    v.push(UntypedReg { base, size, device });
    true
}

/// Remove an untyped region from the global table (teardown).
pub fn untyped_unregister(base: u64) -> bool {
    let v = untypeds();
    if let Some(pos) = v.iter().position(|r| r.base == base) {
        v.swap_remove(pos);
        return true;
    }
    false
}

/// `(base, size, device)` of the live untyped region starting at `base`.
#[inline]
pub fn untyped_lookup(base: u64) -> Option<(u64, u64, bool)> {
    let v = untypeds();
    for r in v.iter() {
        if r.base == base { return Some((r.base, r.size, r.device)); }
    }
    None
}

/// Remove the untyped region starting at `base` (used when an untyped cap is
/// destroyed/revoked and no live reference remains).
pub fn untyped_remove(base: u64) -> bool { untyped_unregister(base) }

/// True when `addr` lies inside any untyped region.
pub fn untyped_contains(addr: u64) -> bool {
    let v = untypeds();
    for r in v.iter() {
        if addr >= r.base && addr < r.base.saturating_add(r.size) { return true; }
    }
    false
}

/// True when `addr` lies inside a device (MMIO) untyped region.
pub fn untyped_device_contains(addr: u64) -> bool {
    let v = untypeds();
    for r in v.iter() {
        if r.device && addr >= r.base && addr < r.base.saturating_add(r.size) { return true; }
    }
    false
}

// ---- Kernel-global Frame table (seL4: a Frame object is the physical page
// itself; its id is the page base address and its size/device flag live in
// the frame capability. The kernel keeps the live-frame registry keyed by
// base for ownership checks and teardown, not an Entry-pool record) ----

#[derive(Clone, Copy)]
struct FrameReg {
    base: u64,
    size: u64,
    device: bool,
    /// True when the page came from the PMM (kernel-created Frame) and is
    /// returned to the PMM on destroy; untyped/boot-image frames are not.
    freeable: bool,
}

static FRAMES: SyncCell<Option<alloc::vec::Vec<FrameReg>>> = SyncCell::new(None);

fn frames() -> &'static mut alloc::vec::Vec<FrameReg> {
    unsafe {
        if (*FRAMES.get()).is_none() { *FRAMES.get() = Some(alloc::vec::Vec::new()); }
        (*FRAMES.get()).as_mut().unwrap()
    }
}

/// Register a Frame object at physical base `base` with `size`/`device`.
/// Overwrites an existing entry at the same base (a revoked frame region may
/// be retyped with a different size).
pub fn frame_register(base: u64, size: u64, device: bool, freeable: bool) -> bool {
    if base == 0 || size == 0 { return false; }
    let v = frames();
    for r in v.iter_mut() {
        if r.base == base {
            r.size = size; r.device = device; r.freeable = freeable;
            return true;
        }
    }
    if v.try_reserve(1).is_err() { return false; }
    v.push(FrameReg { base, size, device, freeable });
    true
}

/// Remove a Frame object from the global table (teardown).
pub fn frame_unregister(base: u64) -> Option<(u64, bool, bool)> {
    let v = frames();
    if let Some(pos) = v.iter().position(|r| r.base == base) {
        let r = v.swap_remove(pos);
        return Some((r.size, r.device, r.freeable));
    }
    None
}

/// `(base, size, device)` of the live Frame object at `base`.
#[inline]
pub fn frame_lookup(base: u64) -> Option<(u64, u64, bool)> {
    let v = frames();
    for r in v.iter() {
        if r.base == base { return Some((r.base, r.size, r.device)); }
    }
    None
}

/// `(base, size)` of the live Frame whose physical range contains `phys`.
pub fn frame_lookup_phys(phys: u64) -> Option<(u64, u64)> {
    let f = phys & !0xfff;
    let v = frames();
    for r in v.iter() {
        let b = r.base & !0xfff;
        if f >= b && f < b.saturating_add(r.size) { return Some((r.base, r.size)); }
    }
    None
}

/// Iterate every live Frame `(base, size, device)`.
pub fn frame_for_each(mut f: impl FnMut(u64, u64, bool)) {
    let v = frames();
    for r in v.iter() { f(r.base, r.size, r.device); }
}

// ---- Kernel-global Endpoint/Reply registries (seL4: the 16 B endpoint_t and
// 32 B reply_t live in the object's own untyped memory; the object id is the
// memory address and the capability carries the pointer, so the kernel needs
// only the set of live object bases for liveness checks and teardown) ----

static ENDPOINTS: SyncCell<Option<alloc::vec::Vec<u64>>> = SyncCell::new(None);
static REPLIES: SyncCell<Option<alloc::vec::Vec<u64>>> = SyncCell::new(None);

fn endpoints() -> &'static mut alloc::vec::Vec<u64> {
    unsafe {
        if (*ENDPOINTS.get()).is_none() { *ENDPOINTS.get() = Some(alloc::vec::Vec::new()); }
        (*ENDPOINTS.get()).as_mut().unwrap()
    }
}
fn replies() -> &'static mut alloc::vec::Vec<u64> {
    unsafe {
        if (*REPLIES.get()).is_none() { *REPLIES.get() = Some(alloc::vec::Vec::new()); }
        (*REPLIES.get()).as_mut().unwrap()
    }
}

/// Register an Endpoint object at `base` (its untyped memory address).
pub fn endpoint_register(base: u64) -> bool {
    if base == 0 { return false; }
    let v = endpoints();
    if v.contains(&base) { return true; }
    if v.try_reserve(1).is_err() { return false; }
    v.push(base);
    true
}
/// Remove an Endpoint object from the registry.
pub fn endpoint_unregister(base: u64) -> bool {
    let v = endpoints();
    if let Some(pos) = v.iter().position(|&b| b == base) { v.swap_remove(pos); return true; }
    false
}
/// Index of the live Endpoint at `base` (used by task queue links).
pub fn endpoint_index(base: u64) -> Option<usize> {
    let v = endpoints();
    v.iter().position(|&b| b == base)
}
/// True when `base` is a live Endpoint object.
#[inline]
pub fn endpoint_is_live(base: u64) -> bool {
    endpoints().contains(&base)
}
/// Endpoint base by registry index.
pub fn endpoint_base_at(i: usize) -> Option<u64> {
    endpoints().get(i).copied()
}

/// Register a Reply object at `base`.
pub fn reply_register(base: u64) -> bool {
    if base == 0 { return false; }
    let v = replies();
    if v.contains(&base) { return true; }
    if v.try_reserve(1).is_err() { return false; }
    v.push(base);
    true
}
/// Remove a Reply object from the registry.
pub fn reply_unregister(base: u64) -> bool {
    let v = replies();
    if let Some(pos) = v.iter().position(|&b| b == base) { v.swap_remove(pos); return true; }
    false
}
/// True when `base` is a live Reply object.
#[inline]
pub fn reply_is_live(base: u64) -> bool {
    replies().contains(&base)
}
/// Iterate every live Reply base.
pub fn reply_for_each(mut f: impl FnMut(u64)) {
    let v = replies();
    for &b in v.iter() { f(b); }
}

// ---- Kernel-global PageTable table (seL4: a PageTable object is the 4 KiB
// page-table page itself; the cap carries the level and mapping info, and the
// kernel keeps the live table registry keyed by page address for ownership
// checks and teardown) ----

#[derive(Clone, Copy)]
struct PageTableReg {
    pa: u64,
    level: u64,
    borrowed: bool,
    freeable: bool,
}

static PAGETABLES: SyncCell<Option<alloc::vec::Vec<PageTableReg>>> = SyncCell::new(None);

fn pagetables() -> &'static mut alloc::vec::Vec<PageTableReg> {
    unsafe {
        if (*PAGETABLES.get()).is_none() { *PAGETABLES.get() = Some(alloc::vec::Vec::new()); }
        (*PAGETABLES.get()).as_mut().unwrap()
    }
}

/// Register a PageTable object at page `pa` with `level`; `borrowed` marks a
/// VSpace-owned table page, `freeable` a PMM-allocated kernel table.
pub fn pagetable_register(pa: u64, level: u64, borrowed: bool, freeable: bool) -> bool {
    if pa == 0 || level > 3 { return false; }
    let v = pagetables();
    for r in v.iter_mut() {
        if r.pa == pa {
            r.level = level; r.borrowed = borrowed; r.freeable = freeable;
            return true;
        }
    }
    if v.try_reserve(1).is_err() { return false; }
    v.push(PageTableReg { pa, level, borrowed, freeable });
    true
}
/// Remove a PageTable object from the registry.
pub fn pagetable_unregister(pa: u64) -> Option<(u64, bool, bool)> {
    let v = pagetables();
    if let Some(pos) = v.iter().position(|r| r.pa == pa) {
        let r = v.swap_remove(pos);
        return Some((r.level, r.borrowed, r.freeable));
    }
    None
}
/// `(level, borrowed)` of the live PageTable at `pa`.
pub fn pagetable_lookup(pa: u64) -> Option<(u64, bool)> {
    let v = pagetables();
    for r in v.iter() {
        if r.pa == pa { return Some((r.level, r.borrowed)); }
    }
    None
}
/// True when `pa` is a live PageTable object.
pub fn pagetable_is_live(pa: u64) -> bool {
    pagetable_lookup(pa).is_some()
}
/// True when `pa` is a live PageTable object carved from untyped memory
/// (so a VSpace teardown must not free the page to the PMM).
pub fn pagetable_is_untyped_page_raw(pa: u64) -> bool {
    if pa == 0 { return false; }
    let v = pagetables();
    for r in v.iter() {
        if r.pa == pa { return !r.borrowed && !r.freeable && !pmm::in_kernel_meta(pa); }
    }
    false
}
/// Iterate every live PageTable `(pa, level, borrowed)`.
pub fn pagetable_for_each(mut f: impl FnMut(u64, u64, bool)) {
    let v = pagetables();
    for r in v.iter() { f(r.pa, r.level, r.borrowed); }
}

/// seL4 `from_untyped` is not stored: an object's untyped ownership is
/// derived from its type and backing address. Frames/PageTables created by
/// the kernel use the kernel metadata pool (never mapped as untyped memory);
/// all other object types exist only inside untyped memory (or a boot kernel
/// page for the root CNode/TCB/SC).
#[inline]
pub(crate) fn entry_from_untyped(e: &Entry) -> bool {
    match e.ty {
        ObjType::Untyped => true,
        ObjType::Frame => !pmm::in_kernel_meta(e.frame),
        ObjType::PageTable => !pmm::in_kernel_meta(e.frame) && !pagetable_borrowed_id(e),
        ObjType::CNode => e.frame != 0 && !pmm::in_kernel_meta(e.frame),
        ObjType::Tcb => e.frame != 0 && !pmm::in_kernel_meta(e.frame),
        ObjType::SchedContext => e.frame != 0 && !pmm::in_kernel_meta(e.frame),
        _ => e.frame != 0,
    }
}

// ---- Kernel-global EPT / I/O page-table / I/O-port / IOSpace registries ----
// These object kinds are 4 KiB table pages or small metadata records; their
// object id is the page address (or a tagged registry id) and no Entry-pool
// record is allocated.

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EptKind { Pml4, Pdpt, Pd, Pt }

#[derive(Clone, Copy)]
struct EptReg { pa: u64, kind: EptKind }
static EPTS: SyncCell<Option<alloc::vec::Vec<EptReg>>> = SyncCell::new(None);
fn epts() -> &'static mut alloc::vec::Vec<EptReg> {
    unsafe {
        if (*EPTS.get()).is_none() { *EPTS.get() = Some(alloc::vec::Vec::new()); }
        (*EPTS.get()).as_mut().unwrap()
    }
}
pub fn ept_register(pa: u64, kind: EptKind) -> bool {
    if pa == 0 { return false; }
    let v = epts();
    for r in v.iter_mut() {
        if r.pa == pa { r.kind = kind; return true; }
    }
    if v.try_reserve(1).is_err() { return false; }
    v.push(EptReg { pa, kind });
    true
}
pub fn ept_unregister(pa: u64) -> Option<EptKind> {
    let v = epts();
    if let Some(pos) = v.iter().position(|r| r.pa == pa) {
        return Some(v.swap_remove(pos).kind);
    }
    None
}
pub fn ept_kind_of(pa: u64) -> Option<EptKind> {
    epts().iter().find(|r| r.pa == pa).map(|r| r.kind)
}
pub fn ept_for_each(mut f: impl FnMut(u64, EptKind)) {
    for r in epts().iter() { f(r.pa, r.kind); }
}
pub fn ept_table_is_object_raw(pa: u64) -> bool {
    matches!(ept_kind_of(pa), Some(EptKind::Pdpt) | Some(EptKind::Pd) | Some(EptKind::Pt))
}

static IOPTS: SyncCell<Option<alloc::vec::Vec<u64>>> = SyncCell::new(None);
fn iopts() -> &'static mut alloc::vec::Vec<u64> {
    unsafe {
        if (*IOPTS.get()).is_none() { *IOPTS.get() = Some(alloc::vec::Vec::new()); }
        (*IOPTS.get()).as_mut().unwrap()
    }
}
pub fn iopt_register(pa: u64) -> bool {
    if pa == 0 { return false; }
    let v = iopts();
    if v.contains(&pa) { return true; }
    if v.try_reserve(1).is_err() { return false; }
    v.push(pa);
    true
}
pub fn iopt_unregister(pa: u64) -> bool {
    let v = iopts();
    if let Some(pos) = v.iter().position(|&p| p == pa) { v.swap_remove(pos); return true; }
    false
}
pub fn iopt_is_live(pa: u64) -> bool { iopts().contains(&pa) }

struct IoportReg { id: u64, first: u64, last: u64 }
static IOPORT_REGS: SyncCell<Option<alloc::vec::Vec<IoportReg>>> = SyncCell::new(None);
static IOPORT_NEXT: SyncCell<u64> = SyncCell::new(0x8000_0000_0000_0000);
fn ioport_regs() -> &'static mut alloc::vec::Vec<IoportReg> {
    unsafe {
        if (*IOPORT_REGS.get()).is_none() { *IOPORT_REGS.get() = Some(alloc::vec::Vec::new()); }
        (*IOPORT_REGS.get()).as_mut().unwrap()
    }
}
/// Register an I/O port range object and return its tagged id.
pub fn ioport_register(first: u64, last: u64) -> Option<u64> {
    if first > last || last > 0xffff { return None; }
    let v = ioport_regs();
    if v.try_reserve(1).is_err() { return None; }
    let id = unsafe { *IOPORT_NEXT.get() };
    unsafe { *IOPORT_NEXT.get() = id.wrapping_add(1); }
    v.push(IoportReg { id, first, last });
    Some(id)
}
pub fn ioport_unregister(id: u64) -> Option<(u64, u64)> {
    let v = ioport_regs();
    if let Some(pos) = v.iter().position(|r| r.id == id) {
        let r = v.swap_remove(pos);
        return Some((r.first, r.last));
    }
    None
}
pub fn ioport_lookup(id: u64) -> Option<(u64, u64)> {
    ioport_regs().iter().find(|r| r.id == id).map(|r| (r.first, r.last))
}

static IOSPACES: SyncCell<Option<alloc::vec::Vec<u64>>> = SyncCell::new(None);
fn iospaces() -> &'static mut alloc::vec::Vec<u64> {
    unsafe {
        if (*IOSPACES.get()).is_none() { *IOSPACES.get() = Some(alloc::vec::Vec::new()); }
        (*IOSPACES.get()).as_mut().unwrap()
    }
}
pub fn iospace_register(root: u64) -> bool {
    if root == 0 { return false; }
    let v = iospaces();
    if v.contains(&root) { return true; }
    if v.try_reserve(1).is_err() { return false; }
    v.push(root);
    true
}
pub fn iospace_unregister(root: u64) -> bool {
    let v = iospaces();
    if let Some(pos) = v.iter().position(|&p| p == root) { v.swap_remove(pos); return true; }
    false
}
pub fn iospace_is_live(root: u64) -> bool { iospaces().contains(&root) }

// ---- Global CNode table (seL4: a CNode object's cte_t array lives in the
// CNode's own untyped memory; the small descriptor needed to address it is
// kept in a kernel-global table keyed by CNode object id, not in `Entry`) ----

#[derive(Clone, Copy)]
struct CnodeReg {
    id: u64,
    table: *mut crate::cap::CapTable,
}

static CNODES: SyncCell<Option<alloc::vec::Vec<CnodeReg>>> = SyncCell::new(None);
/// Open-addressing map: `(id << 16) | (index + 1)`, 0 = empty.
static CNODE_MAP: SyncCell<Option<alloc::vec::Vec<u64>>> = SyncCell::new(None);

fn cnodes() -> &'static mut alloc::vec::Vec<CnodeReg> {
    unsafe {
        if (*CNODES.get()).is_none() { *CNODES.get() = Some(alloc::vec::Vec::new()); }
        (*CNODES.get()).as_mut().unwrap()
    }
}
fn cnode_map() -> &'static mut alloc::vec::Vec<u64> {
    unsafe {
        if (*CNODE_MAP.get()).is_none() { *CNODE_MAP.get() = Some(alloc::vec::Vec::new()); }
        (*CNODE_MAP.get()).as_mut().unwrap()
    }
}
fn cnode_hash(key: u64, cap: usize) -> usize {
    ((key.wrapping_mul(0x9E37_79B9_7F4A_7C15)) >> 32) as usize & (cap - 1)
}
fn cnode_map_grow() -> bool {
    let m = cnode_map();
    let new_cap = if m.is_empty() { 128 } else { m.len() * 2 };
    let mut new = alloc::vec::Vec::new();
    if new.try_reserve_exact(new_cap).is_err() { return false; }
    new.resize(new_cap, 0u64);
    for &e in m.iter() {
        if e == 0 { continue; }
        let key = e >> 16;
        let mut h = cnode_hash(key, new_cap);
        while new[h] != 0 { h = (h + 1) & (new_cap - 1); }
        new[h] = e;
    }
    *m = new;
    true
}
fn cnode_map_insert(id: u64, idx: usize) -> bool {
    let m = cnode_map();
    let used = m.iter().filter(|&&e| e != 0).count();
    if m.is_empty() || (used + 1) * 2 >= m.len() {
        if !cnode_map_grow() { return false; }
    }
    let m = cnode_map();
    let cap = m.len();
    let entry = (id << 16) | ((idx as u64) + 1);
    let mut h = cnode_hash(id, cap);
    loop {
        if m[h] == 0 { m[h] = entry; return true; }
        if (m[h] >> 16) == id { m[h] = entry; return true; }
        h = (h + 1) & (cap - 1);
    }
}
fn cnode_index_of(id: u64) -> Option<usize> {
    let m = cnode_map();
    if m.is_empty() || id == 0 { return None; }
    let cap = m.len();
    let mut h = cnode_hash(id, cap);
    loop {
        let e = m[h];
        if e == 0 { return None; }
        if (e >> 16) == id {
            let i = ((e & 0xffff) as usize).checked_sub(1)?;
            if i < cnodes().len() && cnodes()[i].id == id { return Some(i); }
            return None;
        }
        h = (h + 1) & (cap - 1);
    }
}

/// Register a CNode's capability table under its object id.
pub fn cnode_register(id: u64, table: crate::cap::CapTable) -> bool {
    if id == 0 { return false; }
    if cnode_index_of(id).is_some() { return true; }
    let b = alloc::boxed::Box::new(table);
    let ptr = alloc::boxed::Box::into_raw(b);
    let v = cnodes();
    if v.try_reserve(1).is_err() {
        unsafe { drop(alloc::boxed::Box::from_raw(ptr)); }
        return false;
    }
    let idx = v.len();
    v.push(CnodeReg { id, table: ptr });
    if !cnode_map_insert(id, idx) {
        v.pop();
        unsafe { drop(alloc::boxed::Box::from_raw(ptr)); }
        return false;
    }
    true
}

/// Unregister and drop a CNode's capability table (called on destroy).
pub fn cnode_remove(id: u64) -> bool {
    if let Some(i) = cnode_index_of(id) {
        let reg = cnodes()[i];
        let ptr = reg.table;
        // keep the slot but mark dead; compact if it is the last
        cnodes()[i] = CnodeReg { id: 0, table: core::ptr::null_mut() };
        // remove map entry by rehashing the bucket chain is overkill; point
        // the map slot at a tombstone id=u64::MAX? Instead mark map entry 0.
        let m = cnode_map();
        let cap = m.len();
        let mut h = cnode_hash(id, cap);
        loop {
            let e = m[h];
            if e == 0 { break; }
            if (e >> 16) == id { m[h] = 0; break; }
            h = (h + 1) & (cap - 1);
        }
        if !ptr.is_null() {
            unsafe { drop(alloc::boxed::Box::from_raw(ptr)); }
        }
        // Drop cached CapTable pointers for tasks whose CSpace was this CNode.
        for t in 1..crate::sched::task_count() {
            if crate::sched::task_ref(t).cspace == id {
                crate::sched::task_mut(t).cnode_tbl = core::ptr::null_mut();
            }
        }
        return true;
    }
    false
}

/// CNode capability table by object id (CNode id = CTE array base).
pub fn cnode_table(id: u64) -> Option<&'static mut crate::cap::CapTable> {
    let ci = cnode_index_of(id)?;
    let ptr = cnodes()[ci].table;
    if ptr.is_null() { return None; }
    let t = unsafe { &mut *ptr };
    if t.capacity() == 0 { return None; }
    Some(t)
}

/// TCB embedded CNode (`TCB_PTR_CTE_PTR(tcb, i)`): the TCB object's own
/// `cte_t[TCB_CNODE_SLOTS]` array at offset 0, treated as a fixed CTE table
/// whose "cnode id" is the TCB object base address (seL4 `TCB_PTR_CTE_PTR`
/// derives the CTE from the TCB pointer the same way). This makes the TCB
/// slots first-class MDB entries: `cteInsert`/`cteDelete`/`isFinalCapability`
/// link them into the global MDB list exactly like CNode slots.
///
/// The table is a view over the TCB object's untyped memory (`owned=false`,
/// no heap allocation): `tcb_cte_register` records a small CapTable descriptor
/// keyed by the TCB base, `tcb_cte_unregister` drops it on TCB destroy.
static TCB_CTES: SyncCell<Option<alloc::vec::Vec<(u64, *mut crate::cap::CapTable)>>> = SyncCell::new(None);

fn tcb_ctes() -> &'static mut alloc::vec::Vec<(u64, *mut crate::cap::CapTable)> {
    unsafe {
        if (*TCB_CTES.get()).is_none() { *TCB_CTES.get() = Some(alloc::vec::Vec::new()); }
        (*TCB_CTES.get()).as_mut().unwrap()
    }
}

/// Register the embedded CTE table of TCB object at `base` (its `cte_t[16]`
/// array). Called when the TCB object is created.
pub fn tcb_cte_register(base: u64) -> bool {
    if base == 0 || tcb_cte_lookup(base).is_some() { return base != 0; }
    let mut t = crate::cap::CapTable::new();
    if !t.init_in_place(base, crate::cap::TCB_CNODE_RADIX) { return false; }
    let ptr = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(t));
    let v = tcb_ctes();
    if v.try_reserve(1).is_err() {
        unsafe { drop(alloc::boxed::Box::from_raw(ptr)); }
        return false;
    }
    v.push((base, ptr));
    true
}

/// Drop the embedded CTE table descriptor of TCB object at `base` (the TCB
/// object memory itself is freed by the object teardown).
pub fn tcb_cte_unregister(base: u64) {
    let v = tcb_ctes();
    if let Some(pos) = v.iter().position(|&(b, _)| b == base) {
        let (_, ptr) = v.swap_remove(pos);
        if !ptr.is_null() { unsafe { drop(alloc::boxed::Box::from_raw(ptr)); } }
    }
}

/// CTE table view of a live TCB object's embedded slots.
pub fn tcb_cte_lookup(base: u64) -> Option<&'static mut crate::cap::CapTable> {
    let v = tcb_ctes();
    for &(b, ptr) in v.iter() {
        if b == base && !ptr.is_null() { return Some(unsafe { &mut *ptr }); }
    }
    None
}

/// Iterate every live TCB embedded CTE table (the `cte_t[16]` arrays of live
/// TCB objects, addressed by their TCB base). Used by the object-scan helpers
/// that walk CNodes, since TCB CTEs are not in the CNode registry.
pub fn tcb_cte_for_each(mut f: impl FnMut(&mut crate::cap::CapTable)) {
    let v = tcb_ctes();
    for &(_, ptr) in v.iter() {
        if !ptr.is_null() { unsafe { f(&mut *ptr); } }
    }
}

/// CNode radix (bits) by object id.
#[inline]
pub fn cnode_radix(id: u64) -> Option<u8> {
    cnode_table(id).map(|t| t.bits)
}

/// Iterate every registered CNode capability table.
pub fn cnode_for_each(mut f: impl FnMut(&mut crate::cap::CapTable)) {
    let v = cnodes();
    for r in v.iter_mut() {
        if r.id != 0 && !r.table.is_null() {
            unsafe { f(&mut *r.table); }
        }
    }
}

/// Clear every capability referencing object `id` in every CNode table and
/// every TCB embedded CTE table (seL4 TCB_PTR_CTE_PTR slots are MDB CTEs too).
pub fn cnode_revoke_all(id: u64) -> usize {
    let mut n = 0;
    cnode_for_each(|t| { n += t.revoke_object(id); });
    tcb_cte_for_each(|t| { n += t.revoke_object(id); });
    n
}

/// Offset of the bookkeeping `Entry` record inside a VSpace root page: the
/// root page's reserved upper entries 496..503 (64 bytes), unused by user
/// mappings (user VAs only reach entries 0..255) and by the kernel identity
/// map (entry 0). Metadata entries 509..511 sit after it. 64-byte aligned.
pub(crate) const VSPACE_ENTRY_OFF: usize = 496 * 8;
const _: () = assert!(VSPACE_ENTRY_OFF + core::mem::size_of::<Entry>() <= 509 * 8);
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

/// True when a PageTable Entry is a borrowed VSpace table page (level byte
/// carries the 0x100 borrowed flag).
#[inline]
pub(crate) fn pagetable_borrowed_id(e: &Entry) -> bool {
    e.ty == ObjType::PageTable && (e.mmio_len & 0x100) != 0
}

/// Create a Frame object backed by an already-owned physical page `pa`
/// (seL4 boot: the frame is carved from existing memory without allocating a
/// new PMM page). `from_untyped` marks kernel-owned boot memory that must not
/// be returned to the PMM on destroy. Avoids the PMM page leak of calling
/// `create(Frame)` and overwriting `e.frame` (A43/A44/B6).
pub fn create_frame_at(pa: u64, size: u64, pmm_owned: bool) -> Option<u64> {
    let _bkl = crate::sync::BKL.lock();
    if pa == 0 || size == 0 { return None; }
    if !frame_register(pa, size, false, pmm_owned) { return None; }
    Some(pa)
}

/// Create a new object of `ty`; returns its object id.
pub fn create(ty: ObjType) -> Option<u64> {
    match ty {
        ObjType::Frame => {
            let f = pmm::alloc_frame()?;
            unsafe { core::ptr::write_bytes(f as *mut u8, 0, pmm::FRAME_SIZE) };
            if !frame_register(f, 4096, false, true) { pmm::free_frame(f); return None; }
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
            let page = pmm::alloc_meta_contiguous(1)?;
            let mut e = new_entry(ObjType::SchedContext);
            e.frame = page;
            e.mmio_len = pmm::FRAME_SIZE as u64;
            crate::object::init_sched_context_memory(page, 12);
            let ep = page + pmm::FRAME_SIZE as u64 - ENTRY_BYTES as u64;
            if !place_object_entry(0, e, ep) {
                pmm::free_meta_or_frame(page);
                return None;
            }
            Some(ep)
        }
        ObjType::PageTable => {
            let frame = crate::pagetable::alloc_table_frame()?;
            if !pagetable_register(frame, 3, false, true) { pmm::free_frame(frame); return None; }
            Some(frame)
        }
        ObjType::CNode => {
            // seL4 createObject(CNode): the CTE array is the CNode object; its
            // id is the CTE array base address (registered in the global CNode
            // table; no Entry-pool record).
            let mut t = crate::cap::CapTable::new();
            if !t.init(crate::abi::ROOT_CNODE_SIZE_BITS as u8) { return None; }
            let id = t.base();
            if id == 0 || !cnode_register(id, t) { return None; }
            Some(id)
        }
        ObjType::Tcb => {
            // seL4 TCB object memory: cte_t[TCB_CNODE_SLOTS] at offset 0 plus
            // tcb_t state at TCB_OFFSET, inside 1<<TCB_BITS contiguous bytes.
            let bytes = 1usize << crate::abi::TCB_BITS;
            let frames = (bytes + pmm::FRAME_SIZE - 1) / pmm::FRAME_SIZE;
            let base = pmm::alloc_meta_contiguous(frames)?;
            unsafe { core::ptr::write_bytes(base as *mut u8, 0, bytes); }
            let mut e = new_entry(ObjType::Tcb);
            e.frame = base;
            e.mmio_len = bytes as u64;
            let ep = base + crate::cap::tcb_entry_offset() as u64;
            if !place_object_entry(0, e, ep) {
                for f in 0..frames { pmm::free_frame(base + (f * pmm::FRAME_SIZE) as u64); }
                return None;
            }
            crate::object::init_tcb_object_memory(base);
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


/// Create an object of `ty` with a preallocated MMIO base/len (legacy helper;
/// object kinds without an Entry-backed representation return None).
pub fn create_full(_ty: ObjType, _mmio_base: u64, _mmio_len: u64) -> Option<u64> { None }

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
    if endpoint_is_live(id) { Some(ep_queue_at(id)) } else { None }
}

pub fn endpoint_queue_by_index(i: usize) -> Option<&'static mut crate::sched::Endpoint> {
    endpoint_base_at(i).map(ep_queue_at)
}

#[inline(always)]
pub fn reply_obj_set(id: u64, caller: i32) -> bool {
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
pub fn reply_obj_link_tcb_grant(id: u64, caller: i32, can_grant: bool) {
    if id != 0 {
        let r = reply_state_at(id);
        let g = if can_grant { 1u64 << 32 } else { 0 };
        r.tcb_grant = g | (caller as u32 as u64);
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
pub fn reply_obj_link_and_push(id: u64, caller: i32, sc_id: u64) {
    if id == 0 || sc_id == 0 { return; }
    let r = reply_state_at(id);
    let sc = match sc_state_of(sc_id) { Some(s) => s, None => return };
    reply_obj_link_and_push_sc(id, r, caller, sc_id, sc);
}

/// Same as `reply_obj_link_and_push` with the SC's `ScState` pointer already
/// loaded by the fastpath (no second Entry dereference).
#[inline(always)]
pub fn reply_obj_link_and_push_sc(id: u64, r: &'static mut ReplyState, caller: i32, sc_id: u64, sc_ptr: *mut ScState) {
    let sc = unsafe { &mut *sc_ptr };
    let last = sc.reply;
    if last != 0 { reply_state_at(last).sc = 0; }
    r.tcb_grant = (r.tcb_grant & 0xffff_ffff_0000_0000) | (caller as u32 as u64);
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
pub fn reply_obj_link_and_pop_head(id: u64, caller: i32, can_grant: bool, sc_id: u64) {
    if id == 0 { return; }
    let r = reply_state_at(id);
    let g = if can_grant { 1u64 << 32 } else { 0 };
    r.tcb_grant = g | (caller as u32 as u64);
    r.sc = 0;
    r.prev = 0;
    if sc_id != 0 {
        if let Some(sc) = sc_state_of(sc_id) { sc.reply = 0; }
    }
}

/// Same as `reply_obj_link_and_pop_head` with the SC pointer already loaded.
#[inline(always)]
pub fn reply_obj_link_and_pop_head_sc(id: u64, caller: i32, can_grant: bool, sc_ptr: *mut ScState) {
    if id == 0 { return; }
    let r = reply_state_at(id);
    let g = if can_grant { 1u64 << 32 } else { 0 };
    r.tcb_grant = g | (caller as u32 as u64);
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
pub fn reply_obj_is(id: u64, caller: i32) -> bool {
    id != 0 && reply_state_at(id).to() == caller
}

/// Fastpath reply check (seL4 fastpath_call): the reply object's replyTCB must
/// name `caller` and its replySC must be unset (the reply is not pushed on a
/// call stack). One ReplyState load, no Entry validation (caller validated the
/// cap/reply object chain).
#[inline(always)]
pub fn reply_obj_is_fp(id: u64, caller: i32) -> bool {
    if id == 0 { return false; }
    let r = reply_state_at(id);
    r.tcb_grant as u32 as i32 == caller && r.sc == 0
}

#[inline(always)]
pub fn reply_obj_info(id: u64) -> Option<i32> {
    if id == 0 { return None; }
    let t = reply_state_at(id).to();
    if t >= 0 { Some(t) } else { None }
}

/// Fastpath view of a reply that must be the head of its call chain
/// (replyPrev == NULL) and linked to a caller: returns `(replyTCB, replySC)`
/// with the single ReplyState read.
#[inline(always)]
pub fn reply_obj_fp_head(id: u64) -> Option<(i32, u64)> {
    if id == 0 { return None; }
    let r = reply_state_at(id);
    if r.prev != 0 { return None; }
    let to = r.to();
    if to < 0 { return None; }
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
    if let Some((base, size, _)) = frame_lookup(id) { return Some((base, size)); }
    if pagetable_is_live(id) { return Some((id, 4096)); }
    if asid_pool_is_live(id) { return Some((id, 1u64 << crate::abi::ASID_POOL_BITS)); }
    if let Some(r) = cnode_radix(id) {
        return Some((id, 1u64 << (r as u32 + crate::abi::SLOT_BITS)));
    }
    if ept_kind_of(id).is_some() || iopt_is_live(id) || iospace_is_live(id) {
        return Some((id, 4096));
    }
    let i = idx(id)?;
    let e = &(*objs())[i];
    if !e.live { return None; }
    let size = match e.ty {
        ObjType::Untyped => e.mmio_len,
        ObjType::Frame => { if e.mmio_len == 0 { FRAME_SIZE_SMALL } else { e.mmio_len } }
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

/// Sorted snapshot of physical ranges owned by live Frame/Untyped objects and
/// live Untyped object entries, built once per VSpace teardown (issue #39:
/// `free_user_space` called `frame_is_owned` per leaf, which linearly scanned
/// untypeds() + frames() + every live object entry — O(pages * entries)).
/// Building the snapshot once and binary-searching makes teardown
/// O(entries log entries + pages log entries).
pub struct OwnedFrameIndex {
    ranges: alloc::vec::Vec<(u64, u64)>,
}

impl OwnedFrameIndex {
    pub fn build() -> OwnedFrameIndex {
        let mut ranges: alloc::vec::Vec<(u64, u64)> = alloc::vec::Vec::new();
        for r in untypeds().iter() {
            if r.device { continue; }
            let b = r.base & !0xfff;
            ranges.push((b, b.saturating_add(r.size)));
        }
        for r in frames().iter() {
            if r.device { continue; }
            let b = r.base & !0xfff;
            ranges.push((b, b.saturating_add(r.size)));
        }
        for i in crate::object::live_entry_addrs() {
            let e = &(*objs())[i];
            if !e.live || e.frame == 0 || e.device { continue; }
            if e.ty == ObjType::Untyped && e.mmio_len != 0 {
                let b = e.frame & !0xfff;
                ranges.push((b, b.saturating_add(e.mmio_len)));
            }
        }
        ranges.sort_unstable_by_key(|&(b, _)| b);
        // Merge overlapping/adjacent ranges so the binary search only needs a
        // single containment test.
        let mut merged: alloc::vec::Vec<(u64, u64)> = alloc::vec::Vec::with_capacity(ranges.len());
        for (b, e) in ranges {
            if let Some(last) = merged.last_mut() {
                if b <= last.1 {
                    if e > last.1 { last.1 = e; }
                    continue;
                }
            }
            merged.push((b, e));
        }
        OwnedFrameIndex { ranges: merged }
    }

    #[inline]
    pub fn contains(&self, frame: u64) -> bool {
        let f = frame & !0xfff;
        let ranges = &self.ranges;
        let mut lo = 0usize;
        let mut hi = ranges.len();
        while lo < hi {
            let mid = (lo + hi) / 2;
            let (b, e) = ranges[mid];
            if f < b { hi = mid; }
            else if f >= e { lo = mid + 1; }
            else { return true; }
        }
        false
    }
}

/// Sorted snapshot of physical pages that are live PageTable objects carved
/// from untyped memory (so VSpace teardown must not free them to the PMM).
/// Built once per teardown (issue #39: `pagetable_is_untyped_page` linearly
/// scanned the PageTable registry per table page).
pub struct UntypedPageIndex {
    pages: alloc::vec::Vec<u64>,
}

impl UntypedPageIndex {
    pub fn build() -> UntypedPageIndex {
        let mut pages: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
        for r in pagetables().iter() {
            if !r.borrowed && !r.freeable && !pmm::in_kernel_meta(r.pa) {
                pages.push(r.pa);
            }
        }
        pages.sort_unstable();
        pages.dedup();
        UntypedPageIndex { pages }
    }

    #[inline]
    pub fn contains(&self, pa: u64) -> bool {
        self.pages.binary_search(&pa).is_ok()
    }
}

/// Allocation-free check: is physical frame `frame` owned by a live Frame or
/// Untyped object (so a dying VSpace must not free it to the PMM)? Replaces
/// `owned_frame_ranges()`'s heap Vec, which was allocated on every VSpace
/// destroy and fragmented the kernel heap under a desktop workload (issue #31).
pub fn frame_is_owned(frame: u64) -> bool {
    let f = frame & !0xfff;
    {
        let v = untypeds();
        for r in v.iter() {
            if r.device { continue; }
            let b = r.base & !0xfff;
            if f >= b && f < b.saturating_add(r.size) { return true; }
        }
    }
    {
        let v = frames();
        for r in v.iter() {
            if r.device { continue; }
            let b = r.base & !0xfff;
            if f >= b && f < b.saturating_add(r.size) { return true; }
        }
    }
    for i in crate::object::live_entry_addrs() {
        let e = &(*objs())[i];
        if !e.live || e.frame == 0 || e.device { continue; }
        if e.ty == ObjType::Untyped {
            let b = e.frame & !0xfff;
            if e.mmio_len != 0 && f >= b && f < b.saturating_add(e.mmio_len) { return true; }
        }
    }
    false
}

#[inline]
/// True when `addr` lies inside any live untyped object (RAM or device).
pub fn in_any_untyped(addr: u64) -> bool {
    if untyped_contains(addr) { return true; }
    for i in crate::object::live_entry_addrs() {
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
    if untyped_device_contains(f) { return true; }
    let v = frames();
    for r in v.iter() {
        if r.device && (r.base & !0xfff) == f { return true; }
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

