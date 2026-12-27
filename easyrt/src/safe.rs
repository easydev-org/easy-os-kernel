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
        Ok(Endpoint { slot: OwnedSlot::new(slot) })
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
        Ok(Tcb { slot: OwnedSlot::new(slot) })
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
}

impl Drop for MappedFrame {
    fn drop(&mut self) {
        unsafe { let _ = frame_unmap(self.frame.slot.raw()); }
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

    fn raw(&self) -> u64 {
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

/// An owned Endpoint capability.
pub struct Endpoint {
    slot: OwnedSlot,
}

impl Endpoint {
    /// Take ownership of an endpoint cap already present in this task's
    /// CSpace (e.g. a startup-page `interface` requirement).
    pub fn from_slot(slot: u64) -> Result<Endpoint> {
        if slot == 0 || unsafe { debug_cap_identify(slot) } != 4 {
            return Err(Error::InvalidCapability);
        }
        if !claim_slot(slot) { return Err(Error::DeleteFirst); }
        Ok(Endpoint { slot: OwnedSlot::new(slot) })
    }

    /// Call the endpoint with `label` and `words`; blocks until a reply
    /// arrives. A capability returned with the reply is adopted into
    /// `Message::cap`.
    pub fn call(&self, label: u64, words: &[u64]) -> Message {
        let n = words.len().min(16);
        let info = mi_new(label, 0, 0, n as u64);
        unsafe {
            ipc_set_receive_slot(SELF_CNODE, RECV_SLOT, ROOT_DEPTH as u64);
            let out = call(self.slot.raw(), info, &words[..n], &[]);
            collect_safe(out)
        }
    }

    /// Non-blocking send.
    pub fn send(&self, label: u64, words: &[u64]) {
        let n = words.len().min(16);
        let info = mi_new(label, 0, 0, n as u64);
        unsafe { send(self.slot.raw(), info, &words[..n], &[]); }
    }

    /// Blocking receive with `reply` as the per-request reply object.
    pub fn recv(&self, reply: &Reply) -> Message {
        unsafe {
            ipc_set_receive_slot(SELF_CNODE, RECV_SLOT, ROOT_DEPTH as u64);
            let info = recv(self.slot.raw(), reply.slot.raw());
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

/// An owned TCB capability.
pub struct Tcb {
    slot: OwnedSlot,
}

impl Tcb {
    /// Take ownership of a TCB cap already present in this task's CSpace.
    pub fn from_slot(slot: u64) -> Result<Tcb> {
        if slot == 0 || unsafe { debug_cap_identify(slot) } != 12 {
            return Err(Error::InvalidCapability);
        }
        if !claim_slot(slot) { return Err(Error::DeleteFirst); }
        Ok(Tcb { slot: OwnedSlot::new(slot) })
    }

    /// Suspend the thread.
    pub fn suspend(&self) -> Result<()> {
        unsafe { tcb_suspend(self.slot.raw()) }
    }
    /// Resume the thread.
    pub fn resume(&self) -> Result<()> {
        unsafe { tcb_resume(self.slot.raw()) }
    }
    /// Set the thread's TLS base.
    pub fn set_tls_base(&self, base: u64) -> Result<()> {
        unsafe { tcb_set_tls_base(self.slot.raw(), base) }
    }
}

// ---------------------------------------------------------------------------
// Free functions
// ---------------------------------------------------------------------------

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
