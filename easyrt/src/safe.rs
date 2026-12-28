//! Safe, typed capability and RAII facade over the raw seL4 ABI.
//!
//! The raw functions in the crate root (`call`, `untyped_retype`,
//! `frame_map`, `cnode_delete`, ...) are `unsafe` and take raw `CPtr` numbers.
//! This module wraps them in typed capabilities with ownership:
//!
//!   * [`Untyped`] owns an untyped cap and retypes typed objects from it;
//!   * [`Frame`] owns a Frame cap, [`MappedFrame`] unmaps it on `Drop` and
//!     gives safe `&[u8]` / `&mut [u8]` access to the mapped page;
//!   * [`VSpace`] owns (or borrows the initial) VSpace root; `map` creates the
//!     explicit PageTable path on demand;
//!   * [`Endpoint`], [`Reply`], [`Notification`] implement typed IPC;
//!   * every owned capability deletes its CNode slot on `Drop`.
//!
//! Service crates can therefore be `#![deny(unsafe_code)]`; the `unsafe`
//! blocks live here and in the other foundational crates (`easy-svc`,
//! `easy-alloc`, drivers).

use core::sync::atomic::{AtomicU64, Ordering};
use crate::error::{Error, Result};
use crate::*;

/// Reserved receive slot for transferred capabilities (matches
/// `easy_svc::ipc::RECV_SLOT`). The dynamic slot allocator never hands it out.
pub const RECV_SLOT: u64 = 128;

// ---------------------------------------------------------------------------
// Slot ownership and allocation
// ---------------------------------------------------------------------------

const CLAIM_WORDS: usize = 64; // 4096 slots
static CLAIMED: [AtomicU64; CLAIM_WORDS] = [const { AtomicU64::new(0) }; CLAIM_WORDS];

fn claim_slot(slot: u64) -> bool {
    if slot >= (CLAIM_WORDS as u64) * 64 { return false; }
    let word = &CLAIMED[(slot / 64) as usize];
    let bit = 1u64 << (slot % 64);
    let old = word.fetch_or(bit, Ordering::AcqRel);
    old & bit == 0
}

fn unclaim_slot(slot: u64) {
    if slot >= (CLAIM_WORDS as u64) * 64 { return; }
    CLAIMED[(slot / 64) as usize].fetch_and(!(1u64 << (slot % 64)), Ordering::AcqRel);
}

static NEXT_SLOT: AtomicU64 = AtomicU64::new(64);

/// Allocate a free CNode slot for a newly created capability.
fn alloc_slot() -> Option<u64> {
    loop {
        let s = NEXT_SLOT.fetch_add(1, Ordering::Relaxed);
        if s >= 4096 { return None; }
        if s == RECV_SLOT { continue; }
        // Occupied slots (initial caps, startup caps, or caps created through
        // the raw API) answer Debug_CapIdentify with a non-zero cap type.
        if unsafe { debug_cap_identify(s) } != 0 { continue; }
        if !claim_slot(s) { continue; }
        return Some(s);
    }
}

/// A capability slot that is freed (and its object finalised when it was the
/// last reference) on `Drop`. Constructed only by this module.
struct OwnedSlot {
    slot: u64,
}

impl OwnedSlot {
    fn new(slot: u64) -> OwnedSlot {
        OwnedSlot { slot }
    }
    fn raw(&self) -> u64 { self.slot }
}

impl Drop for OwnedSlot {
    fn drop(&mut self) {
        unsafe { let _ = cnode_delete(self.slot, ROOT_DEPTH as u64); }
        unclaim_slot(self.slot);
    }
}

/// A slot that must not be deleted on drop (the initial root caps).
struct BorrowedSlot(u64);

// ---------------------------------------------------------------------------
// Untyped
// ---------------------------------------------------------------------------

/// An owned RAM untyped capability.
pub struct Untyped {
    slot: OwnedSlot,
    bits: u8,
}

#[cfg(target_arch = "x86_64")]
const OT_FRAME_4K: u64 = OT_X86_4K;
#[cfg(target_arch = "aarch64")]
const OT_FRAME_4K: u64 = OT_ARM_SMALL_PAGE;
#[cfg(target_arch = "riscv64")]
const OT_FRAME_4K: u64 = OT_RISCV_4K_PAGE;

#[cfg(target_arch = "x86_64")]
const OT_FRAME_LARGE: u64 = OT_X86_LARGE_PAGE;
#[cfg(target_arch = "aarch64")]
const OT_FRAME_LARGE: u64 = OT_ARM_LARGE_PAGE;
#[cfg(target_arch = "riscv64")]
const OT_FRAME_LARGE: u64 = OT_RISCV_MEGA_PAGE;

#[cfg(target_arch = "x86_64")]
const OT_VSPACE_ROOT: (u64, u64) = (OT_X64_PML4, 12);
#[cfg(target_arch = "aarch64")]
const OT_VSPACE_ROOT: (u64, u64) = (OT_ARM_VSPACE, 12);
#[cfg(target_arch = "riscv64")]
const OT_VSPACE_ROOT: (u64, u64) = (OT_RISCV_PAGE_TABLE, 0);

fn pt_type_for_level(level: u8) -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        match level {
            1 => OT_X86_PDPT,
            2 => OT_X86_PAGE_DIRECTORY,
            _ => OT_X86_PAGE_TABLE,
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = level;
        OT_ARM_PAGE_TABLE
    }
    #[cfg(target_arch = "riscv64")]
    {
        let _ = level;
        OT_RISCV_PAGE_TABLE
    }
}

impl Untyped {
    /// Take ownership of an untyped capability slot already present in this
    /// task's CSpace (e.g. a startup-page `untyped` requirement). Fails when
    /// the slot does not hold an untyped cap or is already owned.
    pub fn from_slot(slot: u64) -> Result<Untyped> {
        if slot == 0 || unsafe { debug_cap_identify(slot) } != 2 {
            return Err(Error::InvalidCapability);
        }
        if !claim_slot(slot) { return Err(Error::DeleteFirst); }
        Ok(Untyped { slot: OwnedSlot::new(slot), bits: 0 })
    }

    /// Same as [`from_slot`](Self::from_slot), recording the declared size in
    /// bits (`1 << bits` bytes) for bookkeeping and child splitting.
    pub fn from_slot_with_bits(slot: u64, bits: u8) -> Result<Untyped> {
        let mut u = Self::from_slot(slot)?;
        u.bits = bits;
        Ok(u)
    }

    /// Declared size in bits (0 when the untyped was adopted without a size).
    pub fn size_bits(&self) -> u8 { self.bits }

    /// Size in bytes when known.
    pub fn size_bytes(&self) -> Option<u64> {
        if self.bits == 0 { None } else { Some(1u64 << self.bits) }
    }

    fn retype_raw(&self, ty: u64, size_bits: u64) -> Result<u64> {
        let slot = alloc_slot().ok_or(Error::NotEnoughMemory)?;
        match unsafe { untyped_retype(self.slot.raw(), ty, size_bits, SELF_CNODE, 0, 0, slot, 1) } {
            Ok(()) => Ok(slot),
            Err(e) => { unclaim_slot(slot); Err(e) }
        }
    }

    /// Carve a 4 KiB Frame.
    pub fn retype_frame(&self) -> Result<Frame> {
        let slot = self.retype_raw(OT_FRAME_4K, 12)?;
        Ok(Frame { slot: OwnedSlot::new(slot), size: 4096 })
    }

    /// Carve a 2 MiB large Frame.
    pub fn retype_frame_large(&self) -> Result<Frame> {
        let slot = self.retype_raw(OT_FRAME_LARGE, 21)?;
        Ok(Frame { slot: OwnedSlot::new(slot), size: 2 << 20 })
    }

    /// Carve a child untyped of `bits` bytes (`1 << bits`).
    pub fn retype_child(&self, bits: u8) -> Result<Untyped> {
        let slot = self.retype_raw(OT_UNTYPED, bits as u64)?;
        Ok(Untyped { slot: OwnedSlot::new(slot), bits })
    }

    /// Carve a new Endpoint.
    pub fn retype_endpoint(&self) -> Result<Endpoint> {
        let slot = self.retype_raw(OT_ENDPOINT, 4)?;
        Ok(Endpoint { slot: SlotKind::Owned(OwnedSlot::new(slot)) })
    }

    /// Carve a new Notification.
    pub fn retype_notification(&self) -> Result<Notification> {
        let slot = self.retype_raw(OT_NOTIFICATION, 6)?;
        Ok(Notification { slot: OwnedSlot::new(slot) })
    }

    /// Carve a new Reply object.
    pub fn retype_reply(&self) -> Result<Reply> {
        let slot = self.retype_raw(OT_REPLY, 5)?;
        Ok(Reply { slot: OwnedSlot::new(slot) })
    }

    /// Carve a new TCB.
    pub fn retype_tcb(&self) -> Result<Tcb> {
        let slot = self.retype_raw(OT_TCB, 0)?;
        Ok(Tcb { slot: SlotKind::Owned(OwnedSlot::new(slot)) })
    }

    /// Carve a new CNode with `1 << radix_bits` slots.
    pub fn retype_cnode(&self, radix_bits: u8) -> Result<CNode> {
        if radix_bits == 0 || radix_bits > 20 { return Err(Error::InvalidArgument); }
        let slot = self.retype_raw(OT_CAP_TABLE, radix_bits as u64)?;
        Ok(CNode { slot: SlotKind::Owned(OwnedSlot::new(slot)), radix: radix_bits })
    }

    /// Carve a new SchedContext (`size_bits` bytes; minimum 7 = 128 B).
    pub fn retype_sched_context(&self, size_bits: u8) -> Result<SchedContext> {
        if size_bits < crate::MIN_SCHED_CONTEXT_BITS as u8 { return Err(Error::RangeError); }
        let slot = self.retype_raw(OT_SCHED_CONTEXT, size_bits as u64)?;
        Ok(SchedContext { slot: OwnedSlot::new(slot) })
    }

    /// Carve a new VSpace root and assign it an ASID from the initial pool.
    pub fn retype_vspace(&self) -> Result<VSpace> {
        let slot = self.retype_raw(OT_VSPACE_ROOT.0, OT_VSPACE_ROOT.1)?;
        if let Err(e) = unsafe { asid_pool_assign(ASIDPOOL_SLOT, slot) } {
            unsafe { let _ = cnode_delete(slot, ROOT_DEPTH as u64); }
            unclaim_slot(slot);
            return Err(e);
        }
        Ok(VSpace { slot: SlotKind::Owned(OwnedSlot::new(slot)) })
    }
}

// ---------------------------------------------------------------------------
// Frame / VSpace / mapped memory
// ---------------------------------------------------------------------------

/// An owned Frame capability (not mapped).
pub struct Frame {
    slot: OwnedSlot,
    size: u64,
}

impl Frame {
    /// Take ownership of a Frame cap already present in this task's CSpace
    /// (for example a capability delivered through the receive slot).
    pub fn from_slot(slot: u64) -> Result<Frame> {
        if slot == 0 || unsafe { debug_cap_identify(slot) } != 1 {
            return Err(Error::InvalidCapability);
        }
        if !claim_slot(slot) { return Err(Error::DeleteFirst); }
        Ok(Frame { slot: OwnedSlot::new(slot), size: 4096 })
    }

    /// Frame size in bytes (4 KiB for adopted frames).
    pub fn size(&self) -> u64 { self.size }

    /// Physical address of the frame (`Page_GetAddress`).
    pub fn phys_addr(&self) -> Result<u64> {
        unsafe { frame_get_address(self.slot.raw()) }
    }

    /// Map this frame into `vspace` at `vaddr` with `rights`, creating the
    /// explicit PageTable path from `pt_untyped` when needed. The returned
    /// [`MappedFrame`] unmaps on drop; the Frame cap is consumed.
    pub fn map(self, vspace: &VSpace, vaddr: u64, rights: Rights, pt_untyped: &Untyped) -> Result<MappedFrame> {
        map_checked(self, vspace, vaddr, rights, Some(pt_untyped))
    }

    /// Map into the calling task's own VSpace using `pt_untyped` for page
    /// tables (the common service case).
    pub fn map_self(self, vaddr: u64, rights: Rights, pt_untyped: &Untyped) -> Result<MappedFrame> {
        let vs = VSpace::root();
        map_checked(self, &vs, vaddr, rights, Some(pt_untyped))
    }
}

fn map_checked(frame: Frame, vspace: &VSpace, vaddr: u64, rights: Rights, pt_untyped: Option<&Untyped>) -> Result<MappedFrame> {
    let raw = frame.slot.raw();
    let len = frame.size as usize;
    let vs = vspace.raw();
    let mut last = Error::FailedLookup;
    for attempt in 0..4u8 {
        match unsafe { frame_map(raw, vs, vaddr, rights.word(), 0) } {
            Ok(()) => {
                return Ok(MappedFrame { frame, va: vaddr, len });
            }
            Err(Error::FailedLookup) => {
                last = Error::FailedLookup;
                let Some(ut) = pt_untyped else { break; };
                #[cfg(target_arch = "x86_64")]
                let level = (attempt + 1).min(3);
                #[cfg(not(target_arch = "x86_64"))]
                let level = 3u8;
                let ty = pt_type_for_level(level);
                if let Ok(pt_slot) = ut.retype_raw(ty, 12) {
                    if pt_map_raw(pt_slot, vs, vaddr, level).is_err() {
                        unsafe { let _ = cnode_delete(pt_slot, ROOT_DEPTH as u64); }
                        unclaim_slot(pt_slot);
                    }
                }
            }
            Err(e) => { last = e; break; }
        }
    }
    // The frame cap is consumed; delete it if the mapping failed.
    drop(frame);
    Err(last)
}

#[cfg(target_arch = "x86_64")]
fn pt_map_raw(pt_slot: u64, vspace: u64, va: u64, level: u8) -> Result<()> {
    let label = match level {
        1 => arch_labels::INV_X86PDPTMAP,
        2 => arch_labels::INV_X86PAGEDIRECTORYMAP,
        _ => arch_labels::INV_X86PAGETABLEMAP,
    };
    unsafe { invoke(pt_slot, label, &[va, 0], &[vspace]) }
}
#[cfg(target_arch = "aarch64")]
fn pt_map_raw(pt_slot: u64, vspace: u64, va: u64, _level: u8) -> Result<()> {
    unsafe { invoke(pt_slot, arch_labels::INV_ARMPAGETABLEMAP, &[va, 0], &[vspace]) }
}
#[cfg(target_arch = "riscv64")]
fn pt_map_raw(pt_slot: u64, vspace: u64, va: u64, _level: u8) -> Result<()> {
    unsafe { invoke(pt_slot, arch_labels::INV_RISCVPAGETABLEMAP, &[va, 0], &[vspace]) }
}

/// A Frame mapped into a VSpace. Unmaps on drop, then frees the Frame cap.
pub struct MappedFrame {
    frame: Frame,
    va: u64,
    len: usize,
}

impl MappedFrame {
    /// Virtual address the frame is mapped at.
    pub fn va(&self) -> u64 { self.va }
    /// Length of the mapping in bytes.
    pub fn len(&self) -> usize { self.len }
    pub fn is_empty(&self) -> bool { self.len == 0 }

    /// Read-only view of the mapped bytes.
    pub fn bytes(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.va as *const u8, self.len) }
    }

    /// Mutable view of the mapped bytes.
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(self.va as *mut u8, self.len) }
    }

    /// Borrow the underlying Frame capability (e.g. to pass it to
    /// [`Tcb::configure`] as the IPC buffer frame).
    pub fn frame_cap(&self) -> &Frame { &self.frame }
}

impl Drop for MappedFrame {
    fn drop(&mut self) {
        unsafe { let _ = frame_unmap(self.frame.slot.raw()); }
    }
}

/// A safely mapped MMIO (device register) window: volatile 8/16/32/64-bit
/// register accesses with bounds checks, no raw pointers in caller code.
pub struct Mmio {
    map: MappedFrame,
}

impl Mmio {
    /// Take over an existing mapping as an MMIO window (the frame should be a
    /// device frame mapped with device attributes).
    pub fn from_mapped(map: MappedFrame) -> Mmio {
        Mmio { map }
    }

    /// Map a device Frame at `vaddr` (device frames are mapped with device
    /// attributes by the kernel) and wrap it as an MMIO window.
    pub fn map(frame: Frame, vaddr: u64, rights: Rights, pt_untyped: &Untyped) -> Result<Mmio> {
        Ok(Mmio { map: frame.map_self(vaddr, rights, pt_untyped)? })
    }

    pub fn len(&self) -> usize { self.map.len() }
    pub fn va(&self) -> u64 { self.map.va() }

    #[inline]
    fn check(&self, off: usize, size: usize) -> Result<()> {
        if off.checked_add(size).map(|e| e <= self.map.len()).unwrap_or(false) {
            Ok(())
        } else {
            Err(Error::InvalidArgument)
        }
    }

    pub fn read8(&self, off: usize) -> Result<u8> {
        self.check(off, 1)?;
        Ok(unsafe { core::ptr::read_volatile((self.map.va() + off as u64) as *const u8) })
    }
    pub fn read16(&self, off: usize) -> Result<u16> {
        self.check(off, 2)?;
        if off & 1 != 0 { return Err(Error::AlignmentError); }
        Ok(unsafe { core::ptr::read_volatile((self.map.va() + off as u64) as *const u16) })
    }
    pub fn read32(&self, off: usize) -> Result<u32> {
        self.check(off, 4)?;
        if off & 3 != 0 { return Err(Error::AlignmentError); }
        Ok(unsafe { core::ptr::read_volatile((self.map.va() + off as u64) as *const u32) })
    }
    pub fn read64(&self, off: usize) -> Result<u64> {
        self.check(off, 8)?;
        if off & 7 != 0 { return Err(Error::AlignmentError); }
        Ok(unsafe { core::ptr::read_volatile((self.map.va() + off as u64) as *const u64) })
    }
    pub fn write8(&self, off: usize, v: u8) -> Result<()> {
        self.check(off, 1)?;
        unsafe { core::ptr::write_volatile((self.map.va() + off as u64) as *mut u8, v) };
        Ok(())
    }
    pub fn write16(&self, off: usize, v: u16) -> Result<()> {
        self.check(off, 2)?;
        if off & 1 != 0 { return Err(Error::AlignmentError); }
        unsafe { core::ptr::write_volatile((self.map.va() + off as u64) as *mut u16, v) };
        Ok(())
    }
    pub fn write32(&self, off: usize, v: u32) -> Result<()> {
        self.check(off, 4)?;
        if off & 3 != 0 { return Err(Error::AlignmentError); }
        unsafe { core::ptr::write_volatile((self.map.va() + off as u64) as *mut u32, v) };
        Ok(())
    }
    pub fn write64(&self, off: usize, v: u64) -> Result<()> {
        self.check(off, 8)?;
        if off & 7 != 0 { return Err(Error::AlignmentError); }
        unsafe { core::ptr::write_volatile((self.map.va() + off as u64) as *mut u64, v) };
        Ok(())
    }
}

/// A DMA-capable buffer: a mapped frame plus its physical address (the device
/// side of the mapping). The mapping stays valid until drop (Page_Unmap).
pub struct Dma {
    map: MappedFrame,
    phys: u64,
}

impl Dma {
    /// Map `frame` at `vaddr` and record its physical address.
    pub fn new(frame: Frame, vaddr: u64, rights: Rights, pt_untyped: &Untyped) -> Result<Dma> {
        let phys = frame.phys_addr()?;
        let map = frame.map_self(vaddr, rights, pt_untyped)?;
        Ok(Dma { map, phys })
    }

    pub fn phys(&self) -> u64 { self.phys }
    pub fn va(&self) -> u64 { self.map.va() }
    pub fn len(&self) -> usize { self.map.len() }
    pub fn as_slice(&self) -> &[u8] { self.map.bytes() }
    pub fn as_mut_slice(&mut self) -> &mut [u8] { self.map.bytes_mut() }
    /// Physical address of byte offset `off` inside this DMA buffer.
    pub fn phys_at(&self, off: usize) -> Result<u64> {
        if off < self.len() { Ok(self.phys + off as u64) } else { Err(Error::InvalidArgument) }
    }
}

/// A VSpace root capability: owned when created via
/// [`Untyped::retype_vspace`], borrowed for [`VSpace::root`].
pub struct VSpace {
    slot: SlotKind,
}

enum SlotKind {
    Owned(OwnedSlot),
    Borrowed(BorrowedSlot),
}

impl VSpace {
    /// The calling task's own VSpace root (initial capability).
    pub fn root() -> VSpace {
        VSpace { slot: SlotKind::Borrowed(BorrowedSlot(SELF_VSPACE)) }
    }

    /// Take ownership of a VSpace root cap already present in this task's
    /// CSpace (e.g. a capability transferred over IPC).
    pub fn from_slot(slot: u64) -> Result<VSpace> {
        if slot == 0 || unsafe { debug_cap_identify(slot) } != 9 {
            return Err(Error::InvalidCapability);
        }
        if !claim_slot(slot) { return Err(Error::DeleteFirst); }
        Ok(VSpace { slot: SlotKind::Owned(OwnedSlot::new(slot)) })
    }

    pub(crate) fn raw(&self) -> u64 {
        match &self.slot {
            SlotKind::Owned(s) => s.raw(),
            SlotKind::Borrowed(s) => s.0,
        }
    }

    /// Map an owned frame into this VSpace.
    pub fn map(&self, frame: Frame, vaddr: u64, rights: Rights, pt_untyped: &Untyped) -> Result<MappedFrame> {
        map_checked(frame, self, vaddr, rights, Some(pt_untyped))
    }
}

/// Capability rights for `Page_Map`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Rights(u64);

impl Rights {
    pub const READ: Rights = Rights(CAP_READ);
    pub const WRITE: Rights = Rights(CAP_WRITE);
    pub const READ_WRITE: Rights = Rights(CAP_READ | CAP_WRITE);

    pub const fn word(self) -> u64 { self.0 }
}

impl Rights {
    /// All capability rights (read/write/grant/grant-reply).
    pub const ALL: Rights = Rights(CAP_ALL_RIGHTS);
}

// ---------------------------------------------------------------------------
// IPC: Endpoint / Reply / Notification / Message
// ---------------------------------------------------------------------------

/// A capability delivered with a message into [`RECV_SLOT`].
pub enum ReceivedCap {
    Frame(Frame),
    Untyped(Untyped),
    Other(u64),
}

/// A received or sent message: label, inline words and (on receive) at most
/// one capability installed into [`RECV_SLOT`].
pub struct Message {
    pub label: u64,
    pub words: [u64; 16],
    pub len: usize,
    pub badge: u64,
    pub cap: Option<ReceivedCap>,
}

impl Message {
    pub fn word(&self, i: usize) -> u64 {
        if i < self.len { self.words[i] } else { 0 }
    }
}

impl core::fmt::Debug for Message {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Message(label={}, len={}, badge={:#x})", self.label, self.len, self.badge)
    }
}

unsafe fn collect_safe(info: u64) -> Message {
    let mut words = [0u64; 16];
    let (_, n) = ipc_get_msg(&mut words);
    let len = n.min(16);
    let label = mi_label(info);
    let badge = last_badge();
    let extra = (mi_extra_caps(info) as usize).min(MSG_MAX_EXTRA_CAPS);
    let unwrapped = mi_caps_unwrapped(info);
    let mut cap = None;
    for i in 0..extra {
        if (unwrapped >> i) & 1 == 0 {
            // The kernel installed the derived capability into RECV_SLOT.
            let kind = debug_cap_identify(RECV_SLOT);
            cap = Some(match kind {
                1 => match Frame::from_slot(RECV_SLOT) { Ok(f) => ReceivedCap::Frame(f), Err(_) => ReceivedCap::Other(RECV_SLOT) },
                2 => match Untyped::from_slot(RECV_SLOT) { Ok(u) => ReceivedCap::Untyped(u), Err(_) => ReceivedCap::Other(RECV_SLOT) },
                _ => ReceivedCap::Other(RECV_SLOT),
            });
            break;
        }
    }
    Message { label, words, len, badge, cap }
}

/// An Endpoint capability: owned (deleted on drop) when adopted with
/// [`Endpoint::from_slot`], borrowed for a startup interface cap when
/// accessed via [`Endpoint::borrow_slot`].
pub struct Endpoint {
    slot: SlotKind,
}

impl Endpoint {
    /// Take ownership of an endpoint cap already present in this task's
    /// CSpace (e.g. a startup-page `interface` requirement).
    pub fn from_slot(slot: u64) -> Result<Endpoint> {
        if slot == 0 || unsafe { debug_cap_identify(slot) } != 4 {
            return Err(Error::InvalidCapability);
        }
        if !claim_slot(slot) { return Err(Error::DeleteFirst); }
        Ok(Endpoint { slot: SlotKind::Owned(OwnedSlot::new(slot)) })
    }

    /// Borrow an endpoint cap at `slot` without taking ownership (the cap is
    /// not deleted on drop). Used when several typed clients share one
    /// startup interface capability.
    pub fn borrow_slot(slot: u64) -> Result<Endpoint> {
        if slot == 0 || unsafe { debug_cap_identify(slot) } != 4 {
            return Err(Error::InvalidCapability);
        }
        Ok(Endpoint { slot: SlotKind::Borrowed(BorrowedSlot(slot)) })
    }

    fn raw(&self) -> u64 {
        match &self.slot {
            SlotKind::Owned(s) => s.raw(),
            SlotKind::Borrowed(s) => s.0,
        }
    }

    /// Call the endpoint with `label` and `words`; blocks until a reply
    /// arrives. A capability returned with the reply is adopted into
    /// `Message::cap`.
    pub fn call(&self, label: u64, words: &[u64]) -> Message {
        let n = words.len().min(16);
        let info = mi_new(label, 0, 0, n as u64);
        unsafe {
            ipc_set_receive_slot(SELF_CNODE, RECV_SLOT, ROOT_DEPTH as u64);
            let out = call(self.raw(), info, &words[..n], &[]);
            collect_safe(out)
        }
    }

    /// Non-blocking send.
    pub fn send(&self, label: u64, words: &[u64]) {
        let n = words.len().min(16);
        let info = mi_new(label, 0, 0, n as u64);
        unsafe { send(self.raw(), info, &words[..n], &[]); }
    }

    /// Blocking receive with `reply` as the per-request reply object.
    pub fn recv(&self, reply: &Reply) -> Message {
        unsafe {
            ipc_set_receive_slot(SELF_CNODE, RECV_SLOT, ROOT_DEPTH as u64);
            let info = recv(self.raw(), reply.slot.raw());
            collect_safe(info)
        }
    }
}

/// An owned Reply object capability.
pub struct Reply {
    slot: OwnedSlot,
}

impl Reply {
    /// Take ownership of a Reply object cap already present in this task's
    /// CSpace (the startup-page `own_reply` requirement).
    pub fn from_slot(slot: u64) -> Result<Reply> {
        if slot == 0 || unsafe { debug_cap_identify(slot) } != 8 {
            return Err(Error::InvalidCapability);
        }
        if !claim_slot(slot) { return Err(Error::DeleteFirst); }
        Ok(Reply { slot: OwnedSlot::new(slot) })
    }

    /// Reply with `label` and `words`.
    pub fn reply(&self, label: u64, words: &[u64]) {
        let n = words.len().min(16);
        let info = mi_new(label, 0, 0, n as u64);
        unsafe { reply_send(self.slot.raw(), info, &words[..n], &[]); }
    }

    /// Reply and transfer a copy of `cap` (a child Untyped with no children,
    /// or a Frame) to the caller's receive slot.
    pub fn reply_with_untyped(&self, label: u64, words: &[u64], cap: &Untyped) {
        let n = words.len().min(16);
        let info = mi_new(label, 0, 1, n as u64);
        let caps = [cap.slot.raw()];
        unsafe { reply_send(self.slot.raw(), info, &words[..n], &caps); }
    }

    /// Reply and transfer a copy of `frame`.
    pub fn reply_with_frame(&self, label: u64, words: &[u64], frame: &Frame) {
        let n = words.len().min(16);
        let info = mi_new(label, 0, 1, n as u64);
        let caps = [frame.slot.raw()];
        unsafe { reply_send(self.slot.raw(), info, &words[..n], &caps); }
    }
}

/// An owned Notification capability.
pub struct Notification {
    slot: OwnedSlot,
}

impl Notification {
    /// Take ownership of a notification cap already present in this task's
    /// CSpace.
    pub fn from_slot(slot: u64) -> Result<Notification> {
        if slot == 0 || unsafe { debug_cap_identify(slot) } != 6 {
            return Err(Error::InvalidCapability);
        }
        if !claim_slot(slot) { return Err(Error::DeleteFirst); }
        Ok(Notification { slot: OwnedSlot::new(slot) })
    }

    /// Signal the notification (badge 0).
    pub fn signal(&self) {
        unsafe { send(self.slot.raw(), mi_new(0, 0, 0, 0), &[], &[]); }
    }

    /// Block until signalled; returns the accumulated badge.
    pub fn wait(&self) -> u64 {
        unsafe {
            let _ = syscall_raw(SYS_WAIT, self.slot.raw(), 0, [0; 4], 0, 0);
            last_badge()
        }
    }

    /// Non-blocking poll; returns the accumulated badge (0 if not signalled).
    pub fn poll(&self) -> u64 {
        unsafe {
            let _ = syscall_raw(SYS_NB_WAIT, self.slot.raw(), 0, [0; 4], 0, 0);
            last_badge()
        }
    }
}

/// A TCB capability: owned when created via [`Untyped::retype_tcb`], borrowed
/// for the calling task's own TCB ([`Tcb::self_tcb`], used as the authority
/// for `TCB_SetSchedParams`).
pub struct Tcb {
    slot: SlotKind,
}

impl Tcb {
    /// Take ownership of a TCB cap already present in this task's CSpace.
    pub fn from_slot(slot: u64) -> Result<Tcb> {
        if slot == 0 || unsafe { debug_cap_identify(slot) } != 12 {
            return Err(Error::InvalidCapability);
        }
        if !claim_slot(slot) { return Err(Error::DeleteFirst); }
        Ok(Tcb { slot: SlotKind::Owned(OwnedSlot::new(slot)) })
    }

    /// The calling task's own TCB capability (borrowed; not deleted on drop).
    pub fn self_tcb() -> Tcb {
        Tcb { slot: SlotKind::Borrowed(BorrowedSlot(SELF_TCB)) }
    }

    pub(crate) fn raw(&self) -> u64 {
        match &self.slot {
            SlotKind::Owned(s) => s.raw(),
            SlotKind::Borrowed(s) => s.0,
        }
    }

    /// Suspend the thread.
    pub fn suspend(&self) -> Result<()> {
        unsafe { tcb_suspend(self.raw()) }
    }
    /// Resume the thread.
    pub fn resume(&self) -> Result<()> {
        unsafe { tcb_resume(self.raw()) }
    }
    /// Set the thread's TLS base.
    pub fn set_tls_base(&self, base: u64) -> Result<()> {
        unsafe { tcb_set_tls_base(self.raw(), base) }
    }

    /// Configure the thread's CSpace, VSpace and IPC buffer.
    /// `cspace_data` is the CNode guard encoding `(guard << 6) | guard_size`
    /// (0 to use the CNode cap's own guard).
    pub fn configure(&self, cspace: &CNode, cspace_data: u64, vspace: &VSpace,
                     ipc_buffer_va: u64, ipc_frame: &Frame) -> Result<()> {
        unsafe {
            tcb_configure(self.raw(), cspace.raw(), cspace_data, vspace.raw(), 0,
                          ipc_buffer_va, ipc_frame.slot.raw())
        }
    }

    /// Set MCPriority, priority, SchedContext and fault endpoint using
    /// `authority` (normally [`Tcb::self_tcb`]) as the authority cap.
    pub fn set_sched_params(&self, authority: &Tcb, mcp: u64, priority: u64,
                            sc: &SchedContext) -> Result<()> {
        unsafe { tcb_set_sched_params(self.raw(), authority.raw(), mcp, priority, sc.slot.raw(), 0) }
    }

    /// Set the thread's initial user context: program counter `entry`, stack
    /// pointer `stack`, and the arch default user flags (IF set on x86_64).
    pub fn set_entry(&self, entry: u64, stack: u64) -> Result<()> {
        #[cfg(target_arch = "riscv64")]
        let regs: &[u64] = &[entry, 0, stack, 0];
        #[cfg(target_arch = "x86_64")]
        let regs: &[u64] = &[entry, stack, 0x202];
        #[cfg(target_arch = "aarch64")]
        let regs: &[u64] = &[entry, stack, 0];
        unsafe { tcb_write_registers(self.raw(), false, regs.len() as u64, regs) }
    }
}

/// An owned CNode capability (a child CSpace).
pub struct CNode {
    slot: SlotKind,
    radix: u8,
}

impl CNode {
    /// Take ownership of a CNode cap already present in this task's CSpace.
    pub fn from_slot(slot: u64, radix_bits: u8) -> Result<CNode> {
        if slot == 0 || unsafe { debug_cap_identify(slot) } != 10 {
            return Err(Error::InvalidCapability);
        }
        if !claim_slot(slot) { return Err(Error::DeleteFirst); }
        Ok(CNode { slot: SlotKind::Owned(OwnedSlot::new(slot)), radix: radix_bits })
    }

    pub(crate) fn raw(&self) -> u64 {
        match &self.slot {
            SlotKind::Owned(s) => s.raw(),
            SlotKind::Borrowed(s) => s.0,
        }
    }

    pub fn radix_bits(&self) -> u8 { self.radix }

    /// Guard encoding for a root CNode of this radix: guard_size = 64 - radix,
    /// guard = 0, so 64-bit CPtrs resolve directly to slots.
    pub fn root_guard_data(&self) -> u64 { (64u64 - self.radix as u64) & 0x3f }

    /// Mint a guarded capability to this CNode into a fresh slot of the
    /// calling task's root CNode (with `rights`). The returned CNode owns the
    /// new slot (deleted on drop).
    pub fn mint_view(&self, rights: Rights, guard_data: u64) -> Result<CNode> {
        let dest_slot = alloc_slot().ok_or(Error::NotEnoughMemory)?;
        match unsafe {
            cnode_mint(dest_slot, ROOT_DEPTH as u64, SELF_CNODE, self.raw(),
                       ROOT_DEPTH as u64, rights.word(), guard_data, SELF_CNODE)
        } {
            Ok(()) => Ok(CNode { slot: SlotKind::Owned(OwnedSlot::new(dest_slot)), radix: self.radix }),
            Err(e) => { unclaim_slot(dest_slot); Err(e) }
        }
    }
}

/// An owned SchedContext capability.
pub struct SchedContext {
    slot: OwnedSlot,
}

impl SchedContext {
    /// Take ownership of a SchedContext cap already present in this task's CSpace.
    pub fn from_slot(slot: u64) -> Result<SchedContext> {
        if slot == 0 || unsafe { debug_cap_identify(slot) } != 22 {
            return Err(Error::InvalidCapability);
        }
        if !claim_slot(slot) { return Err(Error::DeleteFirst); }
        Ok(SchedContext { slot: OwnedSlot::new(slot) })
    }

    /// Configure a round-robin schedule: budget == period in microseconds.
    pub fn configure_round_robin(&self, ctrl: &SchedControl, budget_us: u64, period_us: u64) -> Result<()> {
        if budget_us == 0 || period_us == 0 || budget_us > period_us { return Err(Error::RangeError); }
        unsafe {
            sched_control_configure_flags(ctrl.slot.0, self.slot.raw(), budget_us, period_us, 0, 0, 0)
        }
    }

    /// Configure a sporadic schedule with an explicit budget/period (us).
    pub fn configure(&self, ctrl: &SchedControl, budget_us: u64, period_us: u64,
                     extra_refills: u64, flags: u64) -> Result<()> {
        unsafe {
            sched_control_configure_flags(ctrl.slot.0, self.slot.raw(), budget_us, period_us,
                                          extra_refills, 0, flags)
        }
    }
}

/// A borrowed SchedControl capability (used to configure SchedContexts).
pub struct SchedControl {
    slot: BorrowedSlot,
}

impl SchedControl {
    /// Take the SchedControl capability from the task's BootInfo
    /// (`BI_SCHEDCONTROL`, installed by init at a fixed slot).
    pub fn from_bootinfo() -> Result<SchedControl> {
        let slot = unsafe { crate::bi(crate::BI_SCHEDCONTROL) };
        if slot == 0 || unsafe { debug_cap_identify(slot) } != 24 {
            return Err(Error::InvalidCapability);
        }
        Ok(SchedControl { slot: BorrowedSlot(slot) })
    }

    /// Wrap a SchedControl cap already present at `slot`.
    pub fn from_slot(slot: u64) -> Result<SchedControl> {
        if slot == 0 || unsafe { debug_cap_identify(slot) } != 24 {
            return Err(Error::InvalidCapability);
        }
        Ok(SchedControl { slot: BorrowedSlot(slot) })
    }
}

/// A capability that can issue IRQ handler capabilities (the initial
/// `IRQControl` capability, slot 4).
pub struct IrqControl {
    slot: u64,
}

impl IrqControl {
    /// The calling task's IRQControl capability (if granted at the seL4
    /// initial slot).
    pub fn new() -> IrqControl { IrqControl { slot: IRQCONTROL_SLOT } }

    /// x86 `IRQControl_GetIOAPIC`: issue a handler for an IOAPIC pin.
    /// `irq` is relative to the user IRQ base (vector = irq + 0x28).
    #[cfg(target_arch = "x86_64")]
    pub fn issue_ioapic(&self, ioapic: u64, pin: u64, level: u64, polarity: u64,
                        irq: u64) -> Result<IrqHandler> {
        let slot = alloc_slot().ok_or(Error::NotEnoughMemory)?;
        match unsafe {
            irq_control_get_ioapic(slot, ROOT_DEPTH as u64, ioapic, pin, level, polarity,
                                   irq, SELF_CNODE)
        } {
            Ok(()) => Ok(IrqHandler { slot: OwnedSlot::new(slot) }),
            Err(e) => { unclaim_slot(slot); Err(e) }
        }
    }

    /// x86 `IRQControl_GetMSI`: issue a handler for an MSI vector.
    #[cfg(target_arch = "x86_64")]
    pub fn issue_msi(&self, pci_bus: u64, pci_dev: u64, pci_func: u64, handle: u64,
                     irq: u64) -> Result<IrqHandler> {
        let slot = alloc_slot().ok_or(Error::NotEnoughMemory)?;
        match unsafe {
            irq_control_get_msi(slot, ROOT_DEPTH as u64, pci_bus, pci_dev, pci_func,
                                handle, irq, SELF_CNODE)
        } {
            Ok(()) => Ok(IrqHandler { slot: OwnedSlot::new(slot) }),
            Err(e) => { unclaim_slot(slot); Err(e) },
        }
    }

    /// ARM `IRQIssueIRQHandlerTrigger`: issue a handler for `irq`.
    #[cfg(target_arch = "aarch64")]
    pub fn issue_trigger(&self, irq: u64, trigger: bool) -> Result<IrqHandler> {
        let slot = alloc_slot().ok_or(Error::NotEnoughMemory)?;
        let label = arch_labels::INV_ARMIRQISSUEIRQHANDLERTRIGGER;
        let args = [irq, trigger as u64, slot, ROOT_DEPTH as u64];
        match unsafe { invoke(self.slot, label, &args, &[SELF_CNODE]) } {
            Ok(()) => Ok(IrqHandler { slot: OwnedSlot::new(slot) }),
            Err(e) => { unclaim_slot(slot); Err(e) },
        }
    }

    /// RISC-V `IRQIssueIRQHandlerTrigger`: issue a handler for `irq`.
    #[cfg(target_arch = "riscv64")]
    pub fn issue_trigger(&self, irq: u64, trigger: bool) -> Result<IrqHandler> {
        let slot = alloc_slot().ok_or(Error::NotEnoughMemory)?;
        let label = arch_labels::INV_RISCVIRQISSUEIRQHANDLERTRIGGER;
        let args = [irq, trigger as u64, slot, ROOT_DEPTH as u64];
        match unsafe { invoke(self.slot, label, &args, &[SELF_CNODE]) } {
            Ok(()) => Ok(IrqHandler { slot: OwnedSlot::new(slot) }),
            Err(e) => { unclaim_slot(slot); Err(e) },
        }
    }
}

/// An owned IRQ handler capability: binds an IRQ line to a Notification and
/// acknowledges it from user space.
pub struct IrqHandler {
    slot: OwnedSlot,
}

impl IrqHandler {
    /// Take ownership of an IRQ handler cap already present in this task's CSpace.
    pub fn from_slot(slot: u64) -> Result<IrqHandler> {
        if slot == 0 || unsafe { debug_cap_identify(slot) } != 16 {
            return Err(Error::InvalidCapability);
        }
        if !claim_slot(slot) { return Err(Error::DeleteFirst); }
        Ok(IrqHandler { slot: OwnedSlot::new(slot) })
    }

    /// Bind the IRQ to `notification` (delivered as a notification signal).
    pub fn bind_notification(&self, notification: &Notification) -> Result<()> {
        unsafe { irq_handler_set_notification(self.slot.raw(), notification.slot.raw()) }
    }

    /// Clear the notification binding (mask the line).
    pub fn clear(&self) -> Result<()> {
        unsafe { irq_handler_clear(self.slot.raw()) }
    }

    /// Acknowledge the IRQ (unmask the line for the next delivery).
    pub fn ack(&self) -> Result<()> {
        unsafe { irq_handler_ack(self.slot.raw()) }
    }
}

/// Builder for a child thread/process using seL4's object model: allocates a
/// CNode, TCB and SchedContext from an `Untyped`, maps an IPC buffer and stack,
/// configures the thread and starts it in the caller's VSpace (or a supplied
/// one). All operations are safe; the resulting [`Process`] owns the caps.
pub struct ProcessBuilder<'a> {
    untyped: &'a Untyped,
    vspace: Option<&'a VSpace>,
    cnode_radix: u8,
    priority: u64,
    budget_us: u64,
    period_us: u64,
    ipc_va: u64,
    stack_va: u64,
    stack_pages: usize,
    entry: u64,
}

impl<'a> ProcessBuilder<'a> {
    /// Start building a process with the given entry point, allocating from
    /// `untyped`. Defaults: 8-bit CNode (256 slots), priority 100, round-robin
    /// 100 ms, caller's VSpace.
    pub fn new(untyped: &'a Untyped, entry: u64) -> ProcessBuilder<'a> {
        ProcessBuilder {
            untyped,
            vspace: None,
            cnode_radix: 8,
            priority: 100,
            budget_us: 100_000,
            period_us: 100_000,
            ipc_va: 0x6000_0000_5000,
            stack_va: 0x6000_0000_6000,
            stack_pages: 1,
            entry,
        }
    }

    pub fn vspace(mut self, v: &'a VSpace) -> Self { self.vspace = Some(v); self }
    pub fn cnode_radix(mut self, bits: u8) -> Self { self.cnode_radix = bits; self }
    pub fn priority(mut self, prio: u64) -> Self { self.priority = prio; self }
    pub fn schedule(mut self, budget_us: u64, period_us: u64) -> Self {
        self.budget_us = budget_us; self.period_us = period_us; self
    }
    pub fn ipc_buffer_va(mut self, va: u64) -> Self { self.ipc_va = va; self }
    pub fn stack(mut self, va: u64, pages: usize) -> Self {
        self.stack_va = va; self.stack_pages = pages; self
    }

    /// Allocate and configure the process, returning its owned capabilities.
    /// The thread is configured but not yet resumed ([`Process::start`]).
    pub fn build(self) -> Result<Process> {
        let cnode = self.untyped.retype_cnode(self.cnode_radix)?;
        let tcb = self.untyped.retype_tcb()?;
        let sc = self.untyped.retype_sched_context(crate::MIN_SCHED_CONTEXT_BITS as u8)?;
        let ctrl = SchedControl::from_bootinfo()?;
        sc.configure_round_robin(&ctrl, self.budget_us, self.period_us)?;

        // IPC buffer frame mapped in the target VSpace.
        let ipc_frame = self.untyped.retype_frame()?;
        let ipc_va = self.ipc_va;
        let vspace_ref = self.vspace;
        let ipc_map = match vspace_ref {
            Some(vs) => ipc_frame.map(vs, ipc_va, Rights::READ_WRITE, self.untyped)?,
            None => ipc_frame.map_self(ipc_va, Rights::READ_WRITE, self.untyped)?,
        };

        // Stack: up to MAX_STACK_PAGES mapped frames starting at stack VA.
        if self.stack_pages == 0 || self.stack_pages > MAX_STACK_PAGES {
            return Err(Error::RangeError);
        }
        let mut stack_maps: [Option<MappedFrame>; MAX_STACK_PAGES] = [None, None, None, None];
        let mut stack_count = 0usize;
        for i in 0..self.stack_pages {
            let f = self.untyped.retype_frame()?;
            let va = self.stack_va + (i as u64) * 4096;
            let m = match vspace_ref {
                Some(vs) => f.map(vs, va, Rights::READ_WRITE, self.untyped)?,
                None => f.map_self(va, Rights::READ_WRITE, self.untyped)?,
            };
            stack_maps[i] = Some(m);
            stack_count = i + 1;
        }
        let stack_top = self.stack_va + (self.stack_pages as u64) * 4096 - 16;

        // Configure the TCB with a guarded view of the child CNode (seL4 root
        // CNode caps carry guard_size = wordBits - radix so full-depth CPtrs
        // resolve directly into the child's slots).
        let view = cnode.mint_view(Rights::ALL, cnode.root_guard_data())?;
        match vspace_ref {
            Some(vs) => tcb.configure(&view, 0, vs, ipc_va, ipc_frame_cap(&ipc_map))?,
            None => {
                let root = VSpace::root();
                tcb.configure(&view, 0, &root, ipc_va, ipc_frame_cap(&ipc_map))?;
            }
        }
        drop(view);
        let auth = Tcb::self_tcb();
        tcb.set_sched_params(&auth, self.priority, self.priority, &sc)?;
        tcb.set_entry(self.entry, stack_top)?;
        Ok(Process { tcb, sc, cnode, ipc_map, stack_maps, stack_count })
    }
}

/// The IPC buffer Frame capability held inside a [`MappedFrame`]. The mapping
/// keeps the frame cap alive; `Tcb::configure` needs the frame cap itself.
fn ipc_frame_cap(map: &MappedFrame) -> &Frame {
    &map.frame
}

/// Maximum stack frames [`ProcessBuilder::stack`] supports.
pub const MAX_STACK_PAGES: usize = 4;

/// A configured child thread/process produced by [`ProcessBuilder`].
pub struct Process {
    tcb: Tcb,
    sc: SchedContext,
    cnode: CNode,
    ipc_map: MappedFrame,
    stack_maps: [Option<MappedFrame>; MAX_STACK_PAGES],
    stack_count: usize,
}

impl Process {
    /// Resume (start) the thread.
    pub fn start(&self) -> Result<()> {
        self.tcb.resume()
    }
    /// Suspend the thread.
    pub fn suspend(&self) -> Result<()> {
        self.tcb.suspend()
    }
    /// Stack top virtual address.
    pub fn stack_top(&self) -> u64 {
        if self.stack_count == 0 { return 0; }
        match self.stack_maps[self.stack_count - 1] {
            Some(ref m) => m.va() + m.len() as u64 - 16,
            None => 0,
        }
    }
    /// IPC buffer virtual address.
    pub fn ipc_va(&self) -> u64 { self.ipc_map.va() }
    /// TCB capability.
    pub fn tcb(&self) -> &Tcb { &self.tcb }
    /// SchedContext capability.
    pub fn sched_context(&self) -> &SchedContext { &self.sc }
    /// CSpace root capability.
    pub fn cspace(&self) -> &CNode { &self.cnode }
}

// ---------------------------------------------------------------------------
// Free functions
// ---------------------------------------------------------------------------

/// Slot of the boot RAM untyped from BootInfo (`BI_UNTYPED`), for root tasks
/// that start with the seL4 initial CSpace.
pub fn boot_untyped_slot() -> u64 {
    unsafe { crate::bi(crate::BI_UNTYPED) }
}

/// Yield the current thread.
pub fn yield_now() {
    unsafe {
        let _ = syscall_raw(SYS_YIELD, 0, 0, [0; 4], 0, 0);
    }
}

/// Terminate this task with `code`.
pub fn exit(code: i64) -> ! { crate::exit(code) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rights_words() {
        assert_eq!(Rights::READ.word(), CAP_READ);
        assert_eq!(Rights::READ_WRITE.word(), CAP_READ | CAP_WRITE);
    }
}
