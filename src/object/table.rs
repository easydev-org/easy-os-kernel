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
    pub(crate) live: bool,
    pub(crate) ty: ObjType,
    /// Frame/Untyped carved from a device (MMIO) untyped.
    pub(crate) device: bool,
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
const _: () = assert!(core::mem::size_of::<Entry>() == 24);
/// Offset of the bookkeeping Entry inside a Notification object page: the
/// seL4 `notification_t` state is 32 B, the object is 64 B (1<<NOTIFICATION_BITS).
pub(crate) const NOTIFICATION_ENTRY_OFF: usize = 32;
const _: () = assert!(NOTIFICATION_ENTRY_OFF + core::mem::size_of::<Entry>()
    <= (1usize << crate::abi::NOTIFICATION_BITS));
pub(crate) const DEAD: Entry = Entry {
    live: false, ty: ObjType::Endpoint, device: false,
    frame: 0, mmio_len: 0,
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
            r.size = size; r.device = device;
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

/// Clear every capability referencing object `id` in every CNode table.
pub fn cnode_revoke_all(id: u64) -> usize {
    let mut n = 0;
    cnode_for_each(|t| { n += t.revoke_object(id); });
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
/// own untyped memory) and register it in the object directory slot `i`.
pub(crate) fn place_object_entry(i: usize, e: Entry, ptr: u64) -> bool {
    let p = ptr as *mut Entry;
    unsafe { core::ptr::write(p, e); }
    objs().set_entry_ptr(i, p)
}

/// Object directory: maps object pointers (Entry addresses) to directory
/// slots. Every live object's Entry record lives in the object's own untyped
/// memory (TCB/VSpace/VCPU/Notification/SchedContext); the directory only
/// holds the pointer vector plus an open-addressing hash from Entry address
/// to slot index (stale entries are validated against `slots[]`). There is
/// no kernel Entry pool.
pub(crate) struct ObjTable {
    /// Entry pointer per directory slot (or the shared dead sentinel once freed).
    slots: alloc::vec::Vec<*mut Entry>,
    /// Open-addressing set: slot+1 indexed by `Entry address >> 3`.
    entry_map: alloc::vec::Vec<u64>,
    map_used: usize,
    /// Shared dead sentinel for freed slots.
    dead: Entry,
    len: usize,
}

impl ObjTable {
    const fn new() -> Self {
        ObjTable { slots: alloc::vec::Vec::new(),
            entry_map: alloc::vec::Vec::new(), map_used: 0, dead: DEAD, len: 0 }
    }

    #[allow(dead_code)]
    pub(crate) fn clear(&mut self) { self.len = 0; self.slots.clear(); self.entry_map.clear(); self.map_used = 0; }
    #[inline]
    pub(crate) fn len(&self) -> usize { self.len }
    #[inline]
    pub(crate) fn cap(&self) -> usize { self.len }

    #[inline]
    fn map_hash(key: u64, cap: usize) -> usize {
        ((key.wrapping_mul(0x9E37_79B9_7F4A_7C15)) >> 32) as usize & (cap - 1)
    }

    fn map_grow(&mut self) -> bool {
        let new_cap = if self.entry_map.is_empty() { 256 } else { self.entry_map.len() * 2 };
        let mut new = alloc::vec::Vec::new();
        if new.try_reserve_exact(new_cap).is_err() { return false; }
        new.resize(new_cap, 0u64);
        for &e in self.entry_map.iter() {
            if e == 0 { continue; }
            let i = (e - 1) as usize;
            let key = (self.slots[i] as u64) >> 3;
            let mut h = Self::map_hash(key, new_cap);
            while new[h] != 0 { h = (h + 1) & (new_cap - 1); }
            new[h] = e;
        }
        self.entry_map = new;
        true
    }

    fn map_insert(&mut self, addr: u64, slot: usize) -> bool {
        if self.entry_map.is_empty() || (self.map_used + 1) * 2 >= self.entry_map.len() {
            if !self.map_grow() { return false; }
        }
        let key = addr >> 3;
        let entry = (slot as u64) + 1;
        let cap = self.entry_map.len();
        let mut h = Self::map_hash(key, cap);
        loop {
            let e = self.entry_map[h];
            if e == 0 {
                self.entry_map[h] = entry;
                self.map_used += 1;
                return true;
            }
            if e == entry { return true; }
            h = (h + 1) & (cap - 1);
        }
    }

    /// Resolve an object pointer (Entry address) to its slot index.
    #[inline]
    pub(crate) fn index_of_ptr(&self, id: u64) -> Option<usize> {
        if self.entry_map.is_empty() || (id & 0x7) != 0 { return None; }
        let key = id >> 3;
        let cap = self.entry_map.len();
        let mut h = Self::map_hash(key, cap);
        loop {
            let e = self.entry_map[h];
            if e == 0 { return None; }
            let i = (e - 1) as usize;
            if i < self.slots.len() && self.slots[i] as u64 == id {
                if unsafe { (*self.slots[i]).live } { return Some(i); }
            }
            h = (h + 1) & (cap - 1);
        }
    }

    /// Grow the directory by one empty slot (no Entry pool: the slot stays
    /// pointed at the shared dead sentinel until an object places its Entry).
    fn grow_one(&mut self) -> bool {
        if self.slots.try_reserve(1).is_err() { return false; }
        let dead = &mut self.dead as *mut Entry;
        self.slots.push(dead);
        self.len += 1;
        true
    }

    /// Install `entry` (in object memory) as slot `i`'s Entry.
    pub(crate) fn set_entry_ptr(&mut self, i: usize, ptr: *mut Entry) -> bool {
        let addr = ptr as u64;
        if !self.map_insert(addr, i) { return false; }
        self.slots[i] = ptr;
        true
    }
    #[inline]
    fn get(&self, i: usize) -> &Entry {
        unsafe { &*self.slots[i] }
    }
    #[inline]
    fn get_mut(&mut self, i: usize) -> &mut Entry {
        unsafe { &mut *self.slots[i] }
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

/// Initialise the object directory (no Entry pool: every live object's Entry
/// lives in its own untyped memory; the directory is just the slot pointer
/// vector + hash map).
pub fn init_object_table() -> bool {
    unsafe {
        if (*OBJS.get()).is_none() { *OBJS.get() = Some(ObjTable::new()); }
    }
    true
}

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

pub(crate) fn reserve_one_obj() {}

/// Allocate a free object slot, growing the paged table by one entry when
/// full. Returns None on allocation failure (seL4 NotEnoughMemory) instead of
/// aborting the kernel (issue #31).
pub(crate) fn alloc_obj_slot() -> Option<usize> {
    loop {
        for i in FreeObjSlots::new() {
            if !(*objs())[i].live {
                // The slot is empty; the caller places the object's in-memory
                // Entry via `place_object_entry` (no pool record).
                let v = objs();
                let dead = &mut v.dead as *mut Entry;
                v.slots[i] = dead;
                return Some(i);
            }
        }
        let v = objs();
        if !v.grow_one() { return None; }
    }
}

pub(crate) fn free_obj_slot(i: usize) {
    unsafe {
        let v = objs();
        if (*v)[i].live {
            (*v)[i].live = false;
            if *LIVE_OBJS.get() > 0 { *LIVE_OBJS.get() -= 1; }
            // Point the slot at the shared dead sentinel so no later access
            // dereferences object memory that may already be freed.
            let dead = &mut v.dead as *mut Entry;
            v.slots[i] = dead;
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

/// Initialise the boot object bookkeeping: allocate the fixed Entry region
/// from kernel untyped memory before any object is created.
pub fn init_boot_objects() -> bool { init_object_table() }

/// Object id = the Entry's address (seL4 object-pointer model): the identity
/// mapped physical address of the object's table entry.
#[inline]
pub(crate) fn obj_id_at(i: usize) -> u64 {
    objs().slots[i] as u64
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
            let i = alloc_obj_slot()?;
            let mut e = new_entry(ObjType::VSpace);
            e.frame = root;
            if !place_object_entry(i, e, root + VSPACE_ENTRY_OFF as u64) {
                free_obj_slot(i);
                return None;
            }
            Some(obj_id_at(i))
        }
        ObjType::SchedContext => {
            // Kernel-created SchedContext (boot init SC): give it an object page
            // from the kernel metadata pool so its core + refill queue live in
            // object memory like retyped SCs (seL4 boot creates it from untyped).
            // Its bookkeeping Entry record lives in the last 24 bytes of the page.
            let page = pmm::alloc_meta_contiguous(1)?;
            let i = alloc_obj_slot()?;
            let mut e = new_entry(ObjType::SchedContext);
            e.frame = page;
            e.mmio_len = pmm::FRAME_SIZE as u64;
            crate::object::init_sched_context_memory(page, 12);
            let ep = page + pmm::FRAME_SIZE as u64 - ENTRY_BYTES as u64;
            if !place_object_entry(i, e, ep) {
                free_obj_slot(i);
                pmm::free_meta_or_frame(page);
                return None;
            }
            Some(obj_id_at(i))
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
            let i = alloc_obj_slot()?;
            let mut e = new_entry(ObjType::Tcb);
            e.frame = base;
            e.mmio_len = bytes as u64;
            let ep = (base + crate::cap::tcb_entry_offset() as u64) as *mut Entry;
            unsafe { core::ptr::write(ep, e); }
            if !objs().set_entry_ptr(i, ep) {
                free_obj_slot(i);
                for f in 0..frames { pmm::free_frame(base + (f * pmm::FRAME_SIZE) as u64); }
                return None;
            }
            crate::object::init_tcb_object_memory(base);
            Some(obj_id_at(i))
        }
        // Reply / IrqHandler / IoPort / IosSpace / EPT / IoPageTable / AsidPool
        // are created from untyped memory or their kernel-global registries,
        // not through the generic Entry-backed `create`.
        _ => None,
    }
}

pub fn create_vspace_for_root(root: u64) -> Option<u64> {
    let _bkl = crate::sync::BKL.lock();
    let i = alloc_obj_slot()?;
    let mut e = new_entry(ObjType::VSpace);
    e.frame = root;
    if !place_object_entry(i, e, root + VSPACE_ENTRY_OFF as u64) {
        free_obj_slot(i);
        return None;
    }
    Some(obj_id_at(i))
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
const _: () = assert!(SC_CORE_SIZE + 2 * 16 + core::mem::size_of::<Entry>()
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
        && e.mmio_len > (SC_CORE_SIZE + core::mem::size_of::<Entry>()) as u64
    {
        (((e.mmio_len - SC_CORE_SIZE as u64 - core::mem::size_of::<Entry>() as u64) / 16) as usize)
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

/// seL4 `reply_t` (32 bytes = 1 << REPLY_BITS): reply state lives in the
/// reply object's own untyped memory at the object base.
static EMPTY_REPLY: SyncCell<ReplyState> = SyncCell::new(ReplyState::new());

/// seL4 `reply_t` lives in the reply object's own untyped memory.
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

pub fn reply_obj_set(id: u64, caller: i32, _seq: u64) -> bool {
    if reply_is_live(id) {
        reply_state_at(id).set_to(caller);
        true
    } else { false }
}

/// seL4 MCS `reply_tcb.replyCanGrant`: set when the call is linked.
pub fn reply_obj_set_grant(id: u64, can_grant: bool) {
    if reply_is_live(id) {
        reply_state_at(id).set_can_grant(can_grant);
    }
}
pub fn reply_obj_can_grant(id: u64) -> bool {
    reply_is_live(id) && reply_state_at(id).can_grant()
}

pub fn reply_obj_info(id: u64) -> Option<(i32, u64)> {
    if reply_is_live(id) && reply_state_at(id).to() >= 0 {
        Some((reply_state_at(id).to(), 0))
    } else { None }
}

pub fn object_count() -> usize { objs().len() }

/// Iterate every live Entry-backed object `(id, ty, frame, mmio_len, device)`.
/// Used by DebugSnapshot (capDL dump) and diagnostics.
pub fn for_each_live_object(mut f: impl FnMut(u64, ObjType, u64, u64, bool)) {
    let t = objs();
    for i in 0..t.len() {
        let e = &t[i];
        if !e.live { continue; }
        f(obj_id_at(i), e.ty, e.frame, e.mmio_len, e.device);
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

pub(crate) fn idx(id: u64) -> Option<usize> {
    if id < 0x1000 { return None; }
    objs().index_of_ptr(id)
}

/// Physical extent `(base, size)` of the object behind capability object id
/// `id` (the untyped memory the object was carved from, or its backing page).
/// Used by `sameRegionAs` to test whether a capability names an object inside
/// an untyped region (seL4 compares object pointers, which are physical
/// addresses; easyos resolves the object's backing extent instead).
pub fn object_extent(id: u64) -> Option<(u64, u64)> {
    if let Some((base, size, _)) = untyped_lookup(id) { return Some((base, size)); }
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
    for i in 0..objs().len() {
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

/// seL4 `reply_push`: link a newly created reply `new` behind `prev` in the
/// call chain (prev.replyNext = new; new.replyPrev = prev).
pub fn reply_chain_push(prev: u64, new: u64) -> bool {
    if !reply_is_live(prev) || !reply_is_live(new) { return false; }
    reply_state_at(prev).next = new;
    reply_state_at(new).prev = prev;
    true
}

/// seL4 `break_reply_chain_at`: unlink a reply from its neighbours.
pub fn reply_chain_break(id: u64) {
    if !reply_is_live(id) { return; }
    let prev = reply_state_at(id).prev;
    let next = reply_state_at(id).next;
    if prev != 0 && reply_is_live(prev) { reply_state_at(prev).next = 0; }
    if next != 0 && reply_is_live(next) { reply_state_at(next).prev = 0; }
    reply_state_at(id).prev = 0;
    reply_state_at(id).next = 0;
}

/// seL4 `reply_pop`: remove the head reply of a chain and return the next link.
pub fn reply_chain_pop(id: u64) -> u64 {
    if !reply_is_live(id) { return 0; }
    let next = reply_state_at(id).next;
    reply_chain_break(id);
    next
}
