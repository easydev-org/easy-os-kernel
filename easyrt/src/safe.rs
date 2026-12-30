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

/// Reserved receive slot for transferred capabilities. Must match
/// `easy_svc::ipc::RECV_SLOT = 4095` (kernel #44: the coreland slot allocator
/// starts at slot 64 and otherwise hands out 128 to the first object, so a
/// safe-mode receiver waiting at 128 collides with an unrelated cap). The
/// dynamic slot allocator reserves this slot.
pub const RECV_SLOT: u64 = 4095;

// ---------------------------------------------------------------------------
// Slot ownership and allocation
// ---------------------------------------------------------------------------

/// The safe layer tracks slot ownership for the full 20-bit root-CNode range
/// (1,048,576 slots = 128 KiB of bitmap in .bss) so services with a large
/// root CNode are not capped at 4096 live capabilities.
const MAX_SAFE_SLOTS: u64 = 1 << 20;
const CLAIM_WORDS: usize = (MAX_SAFE_SLOTS / 64) as usize;
static CLAIMED: [AtomicU64; CLAIM_WORDS] = [const { AtomicU64::new(0) }; CLAIM_WORDS];
/// Slots that were claimed once and released again: reused before the
/// high-water mark is advanced so a long-lived service (heap pages) recycles
/// CNode slots instead of exhausting the CSpace.
static FREE_WORDS: [AtomicU64; CLAIM_WORDS] = [const { AtomicU64::new(0) }; CLAIM_WORDS];

fn claim_slot(slot: u64) -> bool {
    if slot >= MAX_SAFE_SLOTS { return false; }
    let word = &CLAIMED[(slot / 64) as usize];
    let bit = 1u64 << (slot % 64);
    let old = word.fetch_or(bit, Ordering::AcqRel);
    old & bit == 0
}

fn unclaim_slot(slot: u64) {
    if slot >= MAX_SAFE_SLOTS { return; }
    let word = (slot / 64) as usize;
    let bit = 1u64 << (slot % 64);
    // Only slots actually owned by the safe allocator are offered for reuse.
    if CLAIMED[word].fetch_and(!bit, Ordering::AcqRel) & bit == 0 { return; }
    if slot >= 64 && slot != RECV_SLOT {
        FREE_WORDS[word].fetch_or(bit, Ordering::Release);
    }
}

static NEXT_SLOT: AtomicU64 = AtomicU64::new(64);

/// Pop a previously released slot (lowest index first). Returns None when no
/// released slot is pending.
fn take_free_slot() -> Option<u64> {
    for w in 0..CLAIM_WORDS {
        loop {
            let bits = FREE_WORDS[w].load(Ordering::Acquire);
            if bits == 0 { break; }
            let b = bits.trailing_zeros() as u64;
            let bit = 1u64 << b;
            if FREE_WORDS[w].compare_exchange(bits, bits & !bit, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
                let s = (w as u64) * 64 + b;
                if s >= MAX_SAFE_SLOTS { continue; }
                // Re-claim: the slot may already have been taken by a raw
                // allocator path; claim_slot is the authoritative guard.
                if claim_slot(s) && unsafe { debug_cap_identify(s) } == 0 {
                    return Some(s);
                }
                unclaim_slot(s);
            }
        }
    }
    None
}

/// Allocate a free CNode slot for a newly created capability.
fn alloc_slot() -> Option<u64> {
    if let Some(s) = take_free_slot() { return Some(s); }
    loop {
        let s = NEXT_SLOT.fetch_add(1, Ordering::Relaxed);
        if s >= MAX_SAFE_SLOTS { return None; }
        if s == RECV_SLOT { continue; }
        // Occupied slots (initial caps, startup caps, or caps created through
        // the raw API) answer Debug_CapIdentify with a non-zero cap type.
        if unsafe { debug_cap_identify(s) } != 0 { continue; }
        if !claim_slot(s) { continue; }
        return Some(s);
    }
}

/// Reserve a specific slot range `[base, base + count)` (used by batched
/// retype into caller-chosen slots).
fn claim_range(base: u64, count: u64) -> bool {
    if count == 0 || base.checked_add(count).map(|e| e > MAX_SAFE_SLOTS).unwrap_or(true) {
        return false;
    }
    for s in base..base + count {
        if s == RECV_SLOT || !claim_slot(s) { 
            for u in base..s { unclaim_slot(u); }
            return false;
        }
        if unsafe { debug_cap_identify(s) } != 0 {
            for u in base..=s { unclaim_slot(u); }
            return false;
        }
    }
    true
}

/// Reserve `count` contiguous free CNode slots from the safe allocator's
/// tracking without creating typed capabilities (for batched `Untyped_Retype`
/// into caller-chosen slots). The caller must release them with
/// [`release_slot`] once the capabilities are deleted.
pub fn reserve_slots(count: u64) -> Option<u64> {
    if count == 0 || count > MAX_SAFE_SLOTS { return None; }
    loop {
        let base = NEXT_SLOT.fetch_add(count, Ordering::Relaxed);
        if base.checked_add(count)? > MAX_SAFE_SLOTS { return None; }
        if base <= RECV_SLOT && RECV_SLOT < base + count { continue; }
        if !claim_range(base, count) { continue; }
        return Some(base);
    }
}

/// Reserve one free CNode slot without creating a typed capability.
pub fn reserve_slot() -> Option<u64> {
    reserve_slots(1)
}

/// Release a slot reserved with [`reserve_slot`]/[`reserve_slots`] (the
/// capability in the slot must already be deleted or moved away).
pub fn release_slot(slot: u64) {
    unclaim_slot(slot);
}

/// True when every slot in `[base, base+count)` is already claimed by the
/// safe allocator (e.g. returned by `reserve_slots`).
fn range_claimed(base: u64, count: u64) -> bool {
    if count == 0 || base.checked_add(count).map(|e| e > MAX_SAFE_SLOTS).unwrap_or(true) {
        return false;
    }
    for s in base..base + count {
        if !slot_claimed(s) { return false; }
    }
    true
}

/// True when `slot` is within the tracked range and not claimed.
fn slot_claimed(slot: u64) -> bool {
    if slot >= MAX_SAFE_SLOTS { return false; }
    CLAIMED[(slot / 64) as usize].load(Ordering::Acquire) & (1u64 << (slot % 64)) != 0
}

/// A capability slot that is freed (and its object finalised when it was the
/// last reference) on `Drop`. Constructed only by this module.
struct OwnedSlot {
    slot: u64,
    /// Delete the capability on drop (false = the cap is kept in the CSpace;
    /// the slot is merely released from the safe-layer tracking).
    delete_on_drop: bool,
}

impl OwnedSlot {
    fn new(slot: u64) -> OwnedSlot {
        OwnedSlot { slot, delete_on_drop: true }
    }
    fn kept(slot: u64) -> OwnedSlot {
        OwnedSlot { slot, delete_on_drop: false }
    }
    fn raw(&self) -> u64 { self.slot }
}

impl Drop for OwnedSlot {
    fn drop(&mut self) {
        if self.delete_on_drop {
            unsafe { let _ = cnode_delete(self.slot, ROOT_DEPTH as u64); }
            unclaim_slot(self.slot);
        }
        // Borrowed (kept) caps were never claimed: nothing to release.
    }
}

/// A slot that must not be deleted on drop (the initial root caps / borrowed
/// caps). The slot is not tracked by the safe allocator.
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

    /// Raw CPtr of this capability (interop with raw invokes / stored slot
    /// tables; the capability remains owned by `self`).
    pub fn slot(&self) -> u64 { self.slot.raw() }

    /// Wrap an existing untyped slot without taking ownership: the cap is not
    /// deleted on drop and the slot is not claimed by the safe allocator.
    pub fn from_slot_borrowed(slot: u64) -> Result<Untyped> {
        if slot == 0 || unsafe { debug_cap_identify(slot) } != 2 {
            return Err(Error::InvalidCapability);
        }
        Ok(Untyped { slot: OwnedSlot::kept(slot), bits: 0 })
    }

    /// Same as [`from_slot_borrowed`](Self::from_slot_borrowed) with a
    /// declared size in bits.
    pub fn from_slot_borrowed_with_bits(slot: u64, bits: u8) -> Result<Untyped> {
        let mut u = Self::from_slot_borrowed(slot)?;
        u.bits = bits;
        Ok(u)
    }

    /// Give up ownership of the capability without deleting it, returning its
    /// raw CPtr. The slot is released from the safe allocator's tracking.
    pub fn into_raw(self) -> u64 {
        let this = core::mem::ManuallyDrop::new(self);
        let s = this.slot.slot;
        if this.slot.delete_on_drop { unclaim_slot(s); }
        s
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

    /// `Untyped_Retype` of `count` objects of type `ty`/`size_bits` into
    /// contiguous slots starting at `dest_base` of the calling task's root
    /// CNode (seL4 `Untyped_Retype` with `nodeOffset = dest_base`). The range
    /// is reserved in the safe allocator's tracking.
    pub fn retype_at(&self, ty: u64, size_bits: u64, dest_base: u64, count: u64) -> Result<()> {
        if count == 0 { return Err(Error::DeleteFirst); }
        // The range may already have been reserved with `reserve_slots`.
        let pre_reserved = range_claimed(dest_base, count);
        if !pre_reserved && !claim_range(dest_base, count) { return Err(Error::DeleteFirst); }
        // seL4 Untyped_Retype caps a single invocation at RETYPE_FAN_OUT_LIMIT
        // (256) objects; larger requests are issued as consecutive retypes in
        // the same untyped (the free index advances across invocations).
        const BATCH: u64 = 256;
        let mut done = 0u64;
        let mut last = Error::RangeError;
        while done < count {
            let n = (count - done).min(BATCH);
            match unsafe {
                untyped_retype(self.slot.raw(), ty, size_bits, SELF_CNODE, 0, 0,
                               dest_base + done, n)
            } {
                Ok(()) => done += n,
                Err(e) => { last = e; break; }
            }
        }
        if done == count { return Ok(()); }
        // Roll back the tracking for the slots that were not populated.
        if !pre_reserved {
            for s in dest_base + done..dest_base + count { unclaim_slot(s); }
        }
        Err(last)
    }

    /// Batched retype of `count` 4 KiB Frames into contiguous slots starting
    /// at `dest_base` (the pager hot path: 64 Frames per invocation).
    pub fn retype_frames_at(&self, dest_base: u64, count: u64) -> Result<()> {
        self.retype_at(OT_FRAME_4K, 12, dest_base, count)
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

    /// Raw CPtr of this frame capability.
    pub fn slot(&self) -> u64 { self.slot.raw() }

    /// Borrow a Frame cap at `slot` without owning/deleting it (e.g. a frame
    /// also referenced by a server's own tables).
    pub fn from_slot_borrowed(slot: u64) -> Result<Frame> {
        if slot == 0 || unsafe { debug_cap_identify(slot) } != 1 {
            return Err(Error::InvalidCapability);
        }
        Ok(Frame { slot: OwnedSlot::kept(slot), size: 4096 })
    }

    /// Give up ownership without deleting the capability.
    pub fn into_raw(self) -> u64 {
        let s = self.slot.slot;
        let this = core::mem::ManuallyDrop::new(self);
        if this.slot.delete_on_drop { unclaim_slot(this.slot.slot); }
        s
    }

    /// Map this frame into `vspace` without consuming the Frame cap: the
    /// returned [`MappedRef`] unmaps the page on drop while the caller keeps
    /// the `Frame` (and its cap).
    pub fn map_ref(&self, vspace: &VSpace, vaddr: u64, rights: Rights, pt_untyped: &Untyped) -> Result<MappedRef> {
        map_checked_ref(self.slot.raw(), self.size, vspace, vaddr, rights, Some(pt_untyped))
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

/// A frame mapped by a borrowed Frame cap: unmaps on drop, does not own or
/// delete the Frame capability.
pub struct MappedRef {
    raw: u64,
    va: u64,
    len: usize,
}

impl MappedRef {
    pub fn va(&self) -> u64 { self.va }
    pub fn len(&self) -> usize { self.len }
    pub fn is_empty(&self) -> bool { self.len == 0 }
    pub fn bytes(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.va as *const u8, self.len) }
    }
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(self.va as *mut u8, self.len) }
    }
}

impl Drop for MappedRef {
    fn drop(&mut self) {
        unsafe { let _ = frame_unmap(self.raw); }
    }
}

fn map_checked_ref(raw: u64, size: u64, vspace: &VSpace, vaddr: u64, rights: Rights, pt_untyped: Option<&Untyped>) -> Result<MappedRef> {
    let len = size as usize;
    let vs = vspace.raw();
    let mut last = Error::FailedLookup;
    for attempt in 0..4u8 {
        match unsafe { frame_map(raw, vs, vaddr, rights.word(), 0) } {
            Ok(()) => return Ok(MappedRef { raw, va: vaddr, len }),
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

    /// Raw CPtr of the VSpace root capability.
    pub fn slot(&self) -> u64 { self.raw() }

    /// Borrow an existing VSpace root cap without owning it.
    pub fn from_slot_borrowed(slot: u64) -> Result<VSpace> {
        if slot == 0 || unsafe { debug_cap_identify(slot) } != 9 {
            return Err(Error::InvalidCapability);
        }
        Ok(VSpace { slot: SlotKind::Owned(OwnedSlot::kept(slot)) })
    }

    /// Give up ownership without deleting the capability.
    pub fn into_raw(self) -> u64 {
        let s = self.raw();
        let this = core::mem::ManuallyDrop::new(self);
        if let SlotKind::Owned(o) = &this.slot {
            if o.delete_on_drop { unclaim_slot(o.slot); }
        }
        s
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

impl ReceivedCap {
    /// Raw CPtr of the delivered capability (RECV_SLOT unless the message
    /// carried a cap that was adopted into a typed wrapper).
    pub fn slot(&self) -> u64 {
        match self {
            ReceivedCap::Frame(f) => f.slot(),
            ReceivedCap::Untyped(u) => u.slot(),
            ReceivedCap::Other(s) => *s,
        }
    }

    /// Move the raw slot out without deleting it (the caller takes ownership
    /// of the capability in the CSpace, e.g. moving it into its own tables).
    pub fn into_raw_slot(self) -> u64 {
        match self {
            ReceivedCap::Frame(f) => f.into_raw(),
            ReceivedCap::Untyped(u) => u.into_raw(),
            ReceivedCap::Other(s) => s,
        }
    }
}

/// A received or sent message: label, inline words and (on receive) at most
/// one capability installed into [`RECV_SLOT`].
pub struct Message {
    pub label: u64,
    pub words: [u64; MSG_MAX_LENGTH],
    pub len: usize,
    pub badge: u64,
    pub cap: Option<ReceivedCap>,
}

impl Message {
    pub fn word(&self, i: usize) -> u64 {
        if i < self.len { self.words[i] } else { 0 }
    }
    /// Raw CPtr of the capability delivered with this message, if any.
    pub fn cap_slot(&self) -> Option<u64> {
        self.cap.as_ref().map(|c| c.slot())
    }
}

impl core::fmt::Debug for Message {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Message(label={}, len={}, badge={:#x})", self.label, self.len, self.badge)
    }
}

unsafe fn collect_safe(info: u64) -> Message {
    let mut words = [0u64; MSG_MAX_LENGTH];
    let (_, n) = ipc_get_msg(&mut words);
    let len = n.min(MSG_MAX_LENGTH);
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

    /// Raw CPtr of the endpoint capability.
    pub fn slot(&self) -> u64 { self.raw() }

    /// Give up ownership without deleting the capability.
    pub fn into_raw(self) -> u64 {
        let s = self.raw();
        let this = core::mem::ManuallyDrop::new(self);
        if let SlotKind::Owned(o) = &this.slot {
            if o.delete_on_drop { unclaim_slot(o.slot); }
        }
        s
    }

    /// Call the endpoint with `label` and `words`; blocks until a reply
    /// arrives. A capability returned with the reply is adopted into
    /// `Message::cap`.
    pub fn call(&self, label: u64, words: &[u64]) -> Message {
        self.call_with_caps(label, words, &[])
    }

    /// Call the endpoint with `label`, `words` and up to 3 extra capability
    /// CPtrs sent with the message (seL4 `seL4_Call` extra caps; the receiver
    /// gets them in its receive slot). `caps` are raw CPtrs of caps the caller
    /// owns (e.g. `frame.slot()`).
    pub fn call_with_caps(&self, label: u64, words: &[u64], caps: &[u64]) -> Message {
        let n = words.len().min(MSG_MAX_LENGTH);
        let nc = caps.len().min(MSG_MAX_EXTRA_CAPS);
        let info = mi_new(label, 0, nc as u64, n as u64);
        unsafe {
            ipc_set_receive_slot(SELF_CNODE, RECV_SLOT, ROOT_DEPTH as u64);
            let out = call(self.raw(), info, &words[..n], &caps[..nc]);
            collect_safe(out)
        }
    }

    /// Non-blocking send.
    pub fn send(&self, label: u64, words: &[u64]) {
        self.send_with_caps(label, words, &[]);
    }

    /// Non-blocking send carrying extra capability CPtrs.
    pub fn send_with_caps(&self, label: u64, words: &[u64], caps: &[u64]) {
        let n = words.len().min(MSG_MAX_LENGTH);
        let nc = caps.len().min(MSG_MAX_EXTRA_CAPS);
        let info = mi_new(label, 0, nc as u64, n as u64);
        unsafe { send(self.raw(), info, &words[..n], &caps[..nc]); }
    }

    /// Blocking receive with `reply` as the per-request reply object.
    pub fn recv(&self, reply: &Reply) -> Message {
        unsafe {
            ipc_set_receive_slot(SELF_CNODE, RECV_SLOT, ROOT_DEPTH as u64);
            let info = recv(self.raw(), reply.slot.raw());
            collect_safe(info)
        }
    }

    /// Non-blocking receive (`seL4_NBRecv`) with `reply` as the reply object;
    /// returns None when no sender is waiting.
    pub fn nb_recv(&self, reply: &Reply) -> Option<Message> {
        unsafe {
            ipc_set_receive_slot(SELF_CNODE, RECV_SLOT, ROOT_DEPTH as u64);
            let info = nb_recv(self.raw(), reply.slot.raw());
            if mi_length(mi_from_word(info)) == 0 && mi_label(mi_from_word(info)) == 0
                && last_badge() == 0
            {
                // seL4 NBRecv with no sender leaves the thread Running and
                // returns an empty message with badge 0; distinguish it from a
                // real zero-length message by the kernel's badge.
                return None;
            }
            Some(collect_safe(info))
        }
    }

    /// Blocking receive of a fault message using `reply` as the one-shot
    /// Reply object; the sender's badge identifies the faulting thread.
    pub fn recv_fault(&self, reply: &Reply) -> FaultMessage {
        let m = self.recv(reply);
        FaultMessage {
            kind: m.label, words: m.words, len: m.len, badge: m.badge,
            reply_slot: reply.slot(),
        }
    }

    /// Non-blocking fault receive (`NBRecv`).
    pub fn nb_recv_fault(&self, reply: &Reply) -> Option<FaultMessage> {
        self.nb_recv(reply).map(|m| FaultMessage {
            kind: m.label, words: m.words, len: m.len, badge: m.badge,
            reply_slot: reply.slot(),
        })
    }
}

/// A received seL4 fault message (`seL4_Fault_t` in the label; payload in
/// `words`), carrying the faulting task's badge (per-TID demux) and the
/// one-shot Reply object slot the fault handler completes with
/// [`endpoint_reply_fault`](FaultMessage::reply).
#[derive(Clone, Copy)]
pub struct FaultMessage {
    /// seL4 fault type tag (`FAULT_CAP`/`FAULT_UNKNOWN_SYSCALL`/
    /// `FAULT_USER_EXCEPTION`/`FAULT_TIMEOUT`/`FAULT_VM`).
    pub kind: u64,
    pub words: [u64; MSG_MAX_LENGTH],
    pub len: usize,
    /// Badge of the faulting task's badged fault endpoint cap.
    pub badge: u64,
    /// CPtr of the server-side Reply object that was passed to `recv`.
    pub reply_slot: u64,
}

impl FaultMessage {
    /// True when the label is a seL4 fault tag (non-zero, <= 0x40).
    pub fn is_fault(&self) -> bool { self.kind != 0 && self.kind <= 0x40 }
    pub fn word(&self, i: usize) -> u64 { if i < self.len { self.words[i] } else { 0 } }

    /// VMFault payload: `(fault_ip, fault_addr, is_prefetch, fsr)`.
    pub fn vm_fault(&self) -> Option<(u64, u64, bool, u64)> {
        if self.kind != crate::FAULT_VM { return None; }
        Some((self.words[crate::VMFAULT_IP], self.words[crate::VMFAULT_ADDR],
              self.words[crate::VMFAULT_PREFETCH_FAULT] != 0, self.words[crate::VMFAULT_FSR]))
    }
    /// UserException payload: `(fault_ip, sp, flags, number, code)`.
    pub fn user_exception(&self) -> Option<(u64, u64, u64, u64, u64)> {
        if self.kind != crate::FAULT_USER_EXCEPTION { return None; }
        // Frame registers FaultIP, SP, FLAGS followed by number and code
        // (seL4 `do_fault_transfer` FAULT_USER_EXCEPTION).
        Some((self.words[0], self.words[1], self.words[2], self.words[3], self.words[4]))
    }
    /// UnknownSyscall payload: the syscall register context words before the
    /// trailing syscall number.
    pub fn unknown_syscall(&self) -> Option<(usize, u64)> {
        if self.kind != crate::FAULT_UNKNOWN_SYSCALL { return None; }
        #[cfg(target_arch = "x86_64")]
        let n = 18usize;
        #[cfg(target_arch = "aarch64")]
        let n = 12usize;
        #[cfg(target_arch = "riscv64")]
        let n = 10usize;
        Some((n, self.words[n]))
    }
    /// CapFault payload: `(ip, addr, in_receive_phase, lookup_failure_type)`.
    pub fn cap_fault(&self) -> Option<(u64, u64, bool, u64)> {
        if self.kind != crate::FAULT_CAP { return None; }
        Some((self.words[crate::CAPFAULT_IP], self.words[crate::CAPFAULT_ADDR],
              self.words[crate::CAPFAULT_IN_RECV_PHASE] != 0,
              self.words[crate::CAPFAULT_LOOKUP_FAILURE_TYPE]))
    }
    /// Timeout payload: `(badge, consumed_us)`.
    pub fn timeout(&self) -> Option<(u64, u64)> {
        if self.kind != crate::FAULT_TIMEOUT { return None; }
        Some((self.words[crate::TIMEOUT_DATA], self.words[crate::TIMEOUT_CONSUMED]))
    }

    /// Reply to the fault using the borrowed Reply object at `reply_slot`.
    /// The reply words update the faulted thread's registers per seL4
    /// `copyMRsFaultReply` (e.g. exception IP/SP/flags).
    pub fn reply(&self, words: &[u64]) -> Result<()> {
        let r = Reply::from_slot_borrowed(self.reply_slot)?;
        r.reply(0, words);
        Ok(())
    }

    /// Reply to the fault and then block receiving the next fault on `ep`
    /// as a deferred reply (`ReplyRecv`).
    pub fn reply_recv(&self, ep: &Endpoint, words: &[u64]) -> Message {
        match Reply::from_slot_borrowed(self.reply_slot) {
            Ok(r) => r.reply_recv(ep, 0, words),
            Err(_) => Message { label: 0, words: [0; MSG_MAX_LENGTH], len: 0, badge: 0, cap: None },
        }
    }
}

/// Park a received call's reply for a deferred (blocking) operation such as
/// `wait4`: the reply object stays in the server's CSpace while the server
/// serves other clients, and is completed later with [`DeferredReply::reply`].
pub struct DeferredReply {
    reply_slot: u64,
    label: u64,
    words: [u64; MSG_MAX_LENGTH],
    len: usize,
}

impl Reply {
    /// Save this Reply object's slot and reply words for a later completion.
    pub fn defer(&self, words: &[u64]) -> DeferredReply {
        let n = words.len().min(MSG_MAX_LENGTH);
        let mut w = [0u64; MSG_MAX_LENGTH];
        for i in 0..n { w[i] = words[i]; }
        DeferredReply { reply_slot: self.slot(), label: 0, words: w, len: n }
    }
}

impl DeferredReply {
    /// Complete the deferred reply (sends the saved words; with extra words
    /// overriding/appending).
    pub fn reply(&self, words: &[u64]) -> Result<()> {
        let r = Reply::from_slot_borrowed(self.reply_slot)?;
        if words.is_empty() { r.reply(self.label, &self.words[..self.len]); }
        else { r.reply(self.label, words); }
        Ok(())
    }
    /// Complete the deferred reply and receive the next call.
    pub fn reply_recv(&self, ep: &Endpoint, words: &[u64]) -> Message {
        match Reply::from_slot_borrowed(self.reply_slot) {
            Ok(r) => if words.is_empty() { r.reply_recv(ep, self.label, &self.words[..self.len]) }
                     else { r.reply_recv(ep, self.label, words) },
            Err(_) => Message { label: 0, words: [0; MSG_MAX_LENGTH], len: 0, badge: 0, cap: None },
        }
    }
    /// Saved inline words of the original request.
    pub fn words(&self) -> &[u64] { &self.words[..self.len] }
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

    /// Raw CPtr of the Reply capability.
    pub fn slot(&self) -> u64 { self.slot.raw() }

    /// Borrow a Reply cap at `slot` without owning/deleting it.
    pub fn from_slot_borrowed(slot: u64) -> Result<Reply> {
        if slot == 0 || unsafe { debug_cap_identify(slot) } != 8 {
            return Err(Error::InvalidCapability);
        }
        Ok(Reply { slot: OwnedSlot::kept(slot) })
    }

    /// Give up ownership without deleting the capability.
    pub fn into_raw(self) -> u64 {
        let s = self.slot.slot;
        let this = core::mem::ManuallyDrop::new(self);
        if this.slot.delete_on_drop { unclaim_slot(this.slot.slot); }
        s
    }

    /// `seL4_ReplyRecv` (MCS): reply with `label`/`words` through this Reply
    /// object and then block receiving on `ep` with the same reply object.
    pub fn reply_recv(&self, ep: &Endpoint, label: u64, words: &[u64]) -> Message {
        let n = words.len().min(MSG_MAX_LENGTH);
        let info = mi_new(label, 0, 0, n as u64);
        unsafe {
            ipc_set_receive_slot(SELF_CNODE, RECV_SLOT, ROOT_DEPTH as u64);
            let out = reply_recv(ep.raw(), self.slot.raw(), info, &words[..n], &[]);
            collect_safe(out)
        }
    }

    /// Reply with `label`, `words` and up to 3 extra capability CPtrs.
    pub fn reply_with_caps(&self, label: u64, words: &[u64], caps: &[u64]) {
        let n = words.len().min(MSG_MAX_LENGTH);
        let nc = caps.len().min(MSG_MAX_EXTRA_CAPS);
        let info = mi_new(label, 0, nc as u64, n as u64);
        unsafe { reply_send(self.slot.raw(), info, &words[..n], &caps[..nc]); }
    }

    /// Reply with `label` and `words`.
    pub fn reply(&self, label: u64, words: &[u64]) {
        let n = words.len().min(MSG_MAX_LENGTH);
        let info = mi_new(label, 0, 0, n as u64);
        unsafe { reply_send(self.slot.raw(), info, &words[..n], &[]); }
    }

    /// Reply and transfer a copy of `cap` (a child Untyped with no children,
    /// or a Frame) to the caller's receive slot.
    pub fn reply_with_untyped(&self, label: u64, words: &[u64], cap: &Untyped) {
        let n = words.len().min(MSG_MAX_LENGTH);
        let info = mi_new(label, 0, 1, n as u64);
        let caps = [cap.slot.raw()];
        unsafe { reply_send(self.slot.raw(), info, &words[..n], &caps); }
    }

    /// Reply and transfer a copy of `frame`.
    pub fn reply_with_frame(&self, label: u64, words: &[u64], frame: &Frame) {
        let n = words.len().min(MSG_MAX_LENGTH);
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

    /// Raw CPtr of the notification capability.
    pub fn slot(&self) -> u64 { self.slot.raw() }

    /// Borrow a Notification cap at `slot` without owning/deleting it.
    pub fn from_slot_borrowed(slot: u64) -> Result<Notification> {
        if slot == 0 || unsafe { debug_cap_identify(slot) } != 6 {
            return Err(Error::InvalidCapability);
        }
        Ok(Notification { slot: OwnedSlot::kept(slot) })
    }

    /// Give up ownership without deleting the capability.
    pub fn into_raw(self) -> u64 {
        let s = self.slot.slot;
        let this = core::mem::ManuallyDrop::new(self);
        if this.slot.delete_on_drop { unclaim_slot(this.slot.slot); }
        s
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

    /// Raw CPtr of the TCB capability.
    pub fn slot(&self) -> u64 { self.raw() }

    /// Borrow a TCB cap at `slot` without owning/deleting it.
    pub fn from_slot_borrowed(slot: u64) -> Result<Tcb> {
        if slot == 0 || unsafe { debug_cap_identify(slot) } != 12 {
            return Err(Error::InvalidCapability);
        }
        Ok(Tcb { slot: SlotKind::Owned(OwnedSlot::kept(slot)) })
    }

    /// Give up ownership without deleting the capability.
    pub fn into_raw(self) -> u64 {
        let s = self.raw();
        let this = core::mem::ManuallyDrop::new(self);
        if let SlotKind::Owned(o) = &this.slot {
            if o.delete_on_drop { unclaim_slot(o.slot); }
        }
        s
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

    /// Set MCPriority, priority, SchedContext and a fault endpoint
    /// (`TCB_SetSchedParams` with a non-null fault handler).
    pub fn set_sched_params_with_fault(&self, authority: &Tcb, mcp: u64, priority: u64,
                                       sc: &SchedContext, fault: Option<&Endpoint>) -> Result<()> {
        let fh = fault.map(|f| f.raw()).unwrap_or(0);
        unsafe { tcb_set_sched_params(self.raw(), authority.raw(), mcp, priority, sc.slot.raw(), fh) }
    }

    /// Configure the thread's CSpace, VSpace, IPC buffer and optional fault
    /// endpoint (`TCB_SetSpace` under MCS). Pass `fault: None` to clear it.
    pub fn set_space_with_fault(&self, cspace: &CNode, cspace_data: u64, vspace: &VSpace,
                                fault: Option<&Endpoint>) -> Result<()> {
        let fh = fault.map(|f| f.raw()).unwrap_or(0);
        unsafe { tcb_set_space(self.raw(), fh, cspace.raw(), cspace_data, vspace.raw(), 0) }
    }

    /// Configure the full initial thread context and space in one call:
    /// `TCB_Configure(cspace_data, 0, ipc_va)` + `TCB_SetSpace(fault, ...)`.
    pub fn configure_with_fault(&self, cspace: &CNode, cspace_data: u64, vspace: &VSpace,
                                ipc_buffer_va: u64, ipc_frame: &Frame,
                                fault: Option<&Endpoint>) -> Result<()> {
        self.configure(cspace, cspace_data, vspace, ipc_buffer_va, ipc_frame)?;
        self.set_space_with_fault(cspace, cspace_data, vspace, fault)
    }

    /// Read the full seL4 user register context (frame registers then gp
    /// registers: 20 words on x86_64, 36 on aarch64, 32 on riscv64) into
    /// `out`. Returns the number of register words delivered.
    pub fn read_registers(&self, out: &mut [u64]) -> Result<usize> {
        unsafe { tcb_read_registers_into(self.raw(), false, out) }
    }

    /// Suspend the thread, read its full register context, then resume it.
    pub fn read_registers_suspend(&self, out: &mut [u64]) -> Result<usize> {
        unsafe { tcb_read_registers_into(self.raw(), true, out) }
    }

    /// Write the full seL4 user register context (frame registers then gp
    /// registers, including TLS/GS base), optionally resuming the thread.
    pub fn write_registers(&self, regs: &[u64], resume: bool) -> Result<()> {
        unsafe { tcb_write_registers(self.raw(), resume, regs.len() as u64, regs) }
    }

    /// Configure a fault endpoint only (`TCB_SetSchedParams` with the
    /// thread's current priority/SC and the given fault handler). Pass
    /// `None` to clear the fault handler.
    pub fn set_fault_endpoint(&self, authority: &Tcb, sc: &SchedContext,
                              mcp: u64, priority: u64, fault: Option<&Endpoint>) -> Result<()> {
        self.set_sched_params_with_fault(authority, mcp, priority, sc, fault)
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

    /// Raw CPtr of the CNode capability.
    pub fn raw(&self) -> u64 {
        match &self.slot {
            SlotKind::Owned(s) => s.raw(),
            SlotKind::Borrowed(s) => s.0,
        }
    }

    /// Raw CPtr of the CNode capability.
    pub fn slot(&self) -> u64 { self.raw() }

    /// Borrow a CNode cap at `slot` without owning/deleting it.
    pub fn from_slot_borrowed(slot: u64, radix_bits: u8) -> Result<CNode> {
        if slot == 0 || unsafe { debug_cap_identify(slot) } != 10 {
            return Err(Error::InvalidCapability);
        }
        Ok(CNode { slot: SlotKind::Owned(OwnedSlot::kept(slot)), radix: radix_bits })
    }

    /// Give up ownership without deleting the capability.
    pub fn into_raw(self) -> u64 {
        let s = self.raw();
        let this = core::mem::ManuallyDrop::new(self);
        if let SlotKind::Owned(o) = &this.slot {
            if o.delete_on_drop { unclaim_slot(o.slot); }
        }
        s
    }

    pub fn radix_bits(&self) -> u8 { self.radix }

    /// Guard encoding for a root CNode of this radix: guard_size = 64 - radix,
    /// guard = 0, so 64-bit CPtrs resolve directly to slots.
    pub fn root_guard_data(&self) -> u64 { (64u64 - self.radix as u64) & 0x3f }

    /// Copy capability `src_cap` (a raw CPtr in the caller's CSpace, e.g.
    /// `frame.slot()` or `endpoint.slot()`) into this CNode at `dest_slot`
    /// with `rights` (`CNode_Copy`: extra cap = source CNode root, defaults
    /// to the caller's root CNode).
    pub fn copy_into(&self, dest_slot: u64, src_cap: u64, rights: Rights) -> Result<()> {
        self.copy_from(&CNode::root_borrowed(), dest_slot, src_cap, rights)
    }

    /// Copy capability `src_slot` from `src_root` (a CNode capability; use
    /// [`CNode::root_borrowed`] for the caller's root CSpace) into this CNode
    /// at `dest_slot` with `rights`.
    pub fn copy_from(&self, src_root: &CNode, dest_slot: u64, src_slot: u64,
                     rights: Rights) -> Result<()> {
        unsafe {
            cnode_copy(dest_slot, self.raw_depth(), src_root.raw(), src_slot,
                       ROOT_DEPTH as u64, rights.word(), self.raw())
        }
    }

    /// Mint a copy of `src_cap` into this CNode at `dest_slot` with `rights`
    /// and a `badge` (`CNode_Mint`, updating endpoint/notification badge
    /// data). `badge` is the full `updateCapData` word (for an unbadged
    /// endpoint cap it is the badge value).
    pub fn mint_into(&self, dest_slot: u64, src_cap: u64, rights: Rights, badge: u64) -> Result<()> {
        self.mint_from(&CNode::root_borrowed(), dest_slot, src_cap, rights, badge)
    }

    /// Mint from `src_root` (see [`CNode::copy_from`]).
    pub fn mint_from(&self, src_root: &CNode, dest_slot: u64, src_slot: u64,
                     rights: Rights, badge: u64) -> Result<()> {
        unsafe {
            cnode_mint(dest_slot, self.raw_depth(), src_root.raw(), src_slot,
                       ROOT_DEPTH as u64, rights.word(), badge, self.raw())
        }
    }

    /// Borrow the calling task's root CNode capability (slot `SELF_CNODE`),
    /// not deleted on drop.
    pub fn root_borrowed() -> CNode {
        CNode { slot: SlotKind::Borrowed(BorrowedSlot(SELF_CNODE)), radix: ROOT_DEPTH as u8 }
    }

    fn raw_depth(&self) -> u64 {
        // Guarded child CNode view: the CSpace root resolution depth is 64
        // (the guard data makes bit positions resolve directly to slots).
        ROOT_DEPTH as u64
    }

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

    /// Raw CPtr of the SchedContext capability.
    pub fn slot(&self) -> u64 { self.slot.raw() }

    /// Borrow a SchedContext cap at `slot` without owning/deleting it.
    pub fn from_slot_borrowed(slot: u64) -> Result<SchedContext> {
        if slot == 0 || unsafe { debug_cap_identify(slot) } != 22 {
            return Err(Error::InvalidCapability);
        }
        Ok(SchedContext { slot: OwnedSlot::kept(slot) })
    }

    /// Give up ownership without deleting the capability.
    pub fn into_raw(self) -> u64 {
        let s = self.slot.slot;
        let this = core::mem::ManuallyDrop::new(self);
        if this.slot.delete_on_drop { unclaim_slot(this.slot.slot); }
        s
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

    /// Raw CPtr of the IRQ handler capability.
    pub fn slot(&self) -> u64 { self.slot.raw() }

    /// Borrow an IRQ handler cap at `slot` without owning/deleting it.
    pub fn from_slot_borrowed(slot: u64) -> Result<IrqHandler> {
        if slot == 0 || unsafe { debug_cap_identify(slot) } != 16 {
            return Err(Error::InvalidCapability);
        }
        Ok(IrqHandler { slot: OwnedSlot::kept(slot) })
    }

    /// Give up ownership without deleting the capability.
    pub fn into_raw(self) -> u64 {
        let s = self.slot.slot;
        let this = core::mem::ManuallyDrop::new(self);
        if this.slot.delete_on_drop { unclaim_slot(this.slot.slot); }
        s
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
pub const MAX_GRANTS: usize = 8;
/// Size of the startup page (`EASYSVC1`) mapped into spawned children.
pub const STARTUP_PAGE_BYTES: usize = 4096;
/// `EASYSVC1` magic (must match `easy_svc::startup::STARTUP_MAGIC`).
pub const STARTUP_MAGIC: u64 = u64::from_le_bytes(*b"EASYSVC1");
const STARTUP_BLOB_OFF: usize = 1024;
const STARTUP_MAX_ARGS: usize = 64;
const STARTUP_MAX_CAPS: usize = 64;

struct StartupSpec {
    argv_len: usize,
    env_len: usize,
    cap_len: usize,
}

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
    fault_ep: Option<&'a Endpoint>,
    grants: [(u64, u64, Rights); MAX_GRANTS],
    gbadge: [u64; MAX_GRANTS],
    ngrants: usize,
    startup: Option<(Frame, u64, StartupSpec)>,
    startup_data: [u8; STARTUP_PAGE_BYTES],
    startup_ok: bool,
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
            fault_ep: None,
            grants: [(0, 0, Rights::ALL); MAX_GRANTS],
            gbadge: [0; MAX_GRANTS],
            ngrants: 0,
            startup: None,
            startup_data: [0; STARTUP_PAGE_BYTES],
            startup_ok: false,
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
    /// Grant the fault endpoint to the child TCB (fault delegation).
    pub fn fault_endpoint(mut self, ep: &'a Endpoint) -> Self { self.fault_ep = Some(ep); self }

    /// Install a copy of the capability at `cap_slot` (a raw CPtr in the
    /// caller's CSpace, e.g. `frame.slot()` / `endpoint.slot()`) into the
    /// child's CSpace at `child_slot` with `rights`. Multiple grants may be
    /// configured; each is applied after the child CNode is created.
    pub fn grant(mut self, child_slot: u64, cap_slot: u64, rights: Rights) -> Self {
        if self.ngrants < MAX_GRANTS { self.grants[self.ngrants] = (child_slot, cap_slot, rights); self.ngrants += 1; }
        self
    }

    /// Mint a copy of `cap_slot` into the child CSpace at `child_slot` with
    /// `rights` and `badge` (seL4 `CNode_Mint`).
    pub fn grant_badged(mut self, child_slot: u64, cap_slot: u64, rights: Rights, badge: u64) -> Self {
        if self.ngrants < MAX_GRANTS { self.grants[self.ngrants] = (child_slot, cap_slot, rights); self.gbadge[self.ngrants] = badge; self.ngrants += 1; }
        self
    }

    /// Map a startup page (an owned 4 KiB Frame) into the child VSpace at
    /// `STACK`-independent `va` and fill it with argv/env and `cap_slots`
    /// (using the shared `EASYSVC1` startup-page layout). The frame stays
    /// owned by the returned [`Process`].
    pub fn startup_page(mut self, frame: Frame, va: u64, argv: &[&[u8]], env: &[&[u8]], cap_slots: &[u64]) -> Self {
        self.startup = Some((frame, va, StartupSpec { argv_len: argv.len(), env_len: env.len(), cap_len: cap_slots.len() }));
        // Copy the strings/entries into a bounded buffer now (no allocation).
        let mut blob = [0u8; STARTUP_PAGE_BYTES];
        if startup_build(&mut blob, argv, env, cap_slots) {
            self.startup_data = blob;
            self.startup_ok = true;
        }
        self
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

        // Install initial capabilities into the child CSpace (seL4 fixed
        // slots 1 TCB, 2 root CNode, 3 VSpace, 10 IPC buffer, plus the
        // caller's grants): children reference their own kernel objects by
        // these slots (SELF_TCB/SELF_CNODE/SELF_VSPACE/SELF_IPCBUFFER).
        //
        // The freshly retyped child CNode cap is unguarded (radix 8, guard 0),
        // so resolving a slot into it needs the guarded view (guard_size =
        // 64 - radix; minted once and reused for every CNode_Copy/Mint and the
        // TCB_Configure below). Invoking the raw cap at depth 64 fails with
        // depth mismatch (FailedLookup) — that broke ProcessBuilder::build.
        let root_cnode = CNode::root_borrowed();
        let view = cnode.mint_view(Rights::ALL, cnode.root_guard_data())?;
        unsafe {
            // 1 = child TCB.
            cnode_copy(1, ROOT_DEPTH as u64, root_cnode.raw(), tcb.slot(),
                       ROOT_DEPTH as u64, Rights::ALL.word(), view.raw())?;
            // 2 = child's own root CNode.
            cnode_copy(2, ROOT_DEPTH as u64, root_cnode.raw(), cnode.slot(),
                       ROOT_DEPTH as u64, Rights::ALL.word(), view.raw())?;
            // 3 = child VSpace (or the caller's root VSpace).
            let vs_slot = match self.vspace {
                Some(v) => v.slot(),
                None => SELF_VSPACE,
            };
            cnode_copy(3, ROOT_DEPTH as u64, root_cnode.raw(), vs_slot,
                       ROOT_DEPTH as u64, Rights::ALL.word(), view.raw())?;
            // 10 = IPC buffer Frame.
            cnode_copy(10, ROOT_DEPTH as u64, root_cnode.raw(), ipc_map.frame_cap().slot(),
                       ROOT_DEPTH as u64, Rights::ALL.word(), view.raw())?;
        }
        for k in 0..self.ngrants {
            let (cslot, src, rights) = self.grants[k];
            let badge = self.gbadge[k];
            if badge != 0 {
                unsafe {
                    cnode_mint(cslot, ROOT_DEPTH as u64, root_cnode.raw(), src,
                               ROOT_DEPTH as u64, rights.word(), badge, view.raw())?;
                }
            } else {
                unsafe {
                    cnode_copy(cslot, ROOT_DEPTH as u64, root_cnode.raw(), src,
                               ROOT_DEPTH as u64, rights.word(), view.raw())?;
                }
            }
        }
        // Startup page: map the prepared EASYSVC1 frame into the child VSpace
        // and copy the pre-built page contents through a temporary mapping.
        let mut startup_maps: Option<MappedFrame> = None;
        if let Some((frame, va, _spec)) = self.startup {
            if !self.startup_ok { return Err(Error::RangeError); }
            match self.vspace {
                None => {
                    // Same VSpace: map the startup page at `va` read-write so
                    // both the parent filling it and the child read it, then
                    // fill it directly.
                    let mut m = frame.map_self(va, Rights::READ_WRITE, self.untyped)?;
                    m.bytes_mut()[..STARTUP_PAGE_BYTES].copy_from_slice(&self.startup_data);
                    startup_maps = Some(m);
                }
                Some(vs) => {
                    // Separate child VSpace: map the page read-only into the
                    // child, and fill it through a temporary mapping of the
                    // same frame in the caller's own VSpace.
                    let m = frame.map(vs, va, Rights::READ, self.untyped)?;
                    let scratch_va = if va >= 0x4000_0000_0000 { 0x3F00_0000_0000u64 } else { 0x5F00_0000_0000u64 };
                    let mut filled = false;
                    for attempt in 0..4u8 {
                        match m.frame_cap().map_ref(&VSpace::root(), scratch_va, Rights::READ_WRITE, self.untyped) {
                            Ok(mut r) => {
                                r.bytes_mut()[..STARTUP_PAGE_BYTES].copy_from_slice(&self.startup_data);
                                filled = true;
                                break;
                            }
                            Err(Error::FailedLookup) => {
                                #[cfg(target_arch = "x86_64")]
                                let level = (attempt + 1).min(3);
                                #[cfg(not(target_arch = "x86_64"))]
                                let level = 3u8;
                                let ty = pt_type_for_level(level);
                                if let Ok(pt_slot) = self.untyped.retype_raw(ty, 12) {
                                    if pt_map_raw(pt_slot, SELF_VSPACE, scratch_va, level).is_err() {
                                        unclaim_slot(pt_slot);
                                    }
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    if !filled { return Err(Error::FailedLookup); }
                    startup_maps = Some(m);
                }
            }
        }

        // Configure the TCB with the guarded view of the child CNode (seL4 root
        // CNode caps carry guard_size = wordBits - radix so full-depth CPtrs
        // resolve directly into the child's slots).
        match vspace_ref {
            Some(vs) => tcb.configure(&view, 0, vs, ipc_va, ipc_frame_cap(&ipc_map))?,
            None => {
                let root = VSpace::root();
                tcb.configure(&view, 0, &root, ipc_va, ipc_frame_cap(&ipc_map))?;
            }
        }
        drop(view);
        let auth = Tcb::self_tcb();
        if let Some(fep) = self.fault_ep {
            tcb.set_sched_params_with_fault(&auth, self.priority, self.priority, &sc, Some(fep))?;
        } else {
            tcb.set_sched_params(&auth, self.priority, self.priority, &sc)?;
        }
        tcb.set_entry(self.entry, stack_top)?;
        Ok(Process { tcb, sc, cnode, ipc_map, stack_maps, stack_count,
                     startup_map: startup_maps, killed: core::cell::Cell::new(false) })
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
    startup_map: Option<MappedFrame>,
    /// Set by [`Process::kill`] so [`Process::wait`] can report exit.
    killed: core::cell::Cell<bool>,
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

    /// Stop the child thread (`TCB_Suspend`) and mark it exited; the child
    /// can be restarted with [`start`](Self::start) if needed.
    pub fn kill(&self) -> Result<()> {
        self.killed.set(true);
        self.tcb.suspend()
    }

    /// Wait for the child to stop/exit. With the seL4 ABI there is no user
    /// exit syscall (a child ends by faulting or being killed), so this
    /// yields until the TCB capability no longer resolves or the process was
    /// killed through [`kill`](Self::kill). Returns the exit status (0).
    pub fn wait(&self) -> Result<i64> {
        loop {
            if self.killed.get() || cap_identify(self.tcb.slot()) != 12 {
                return Ok(0);
            }
            yield_now();
        }
    }

    /// True while the child TCB capability still resolves to a live thread.
    pub fn is_running(&self) -> bool {
        !self.killed.get() && cap_identify(self.tcb.slot()) == 12
    }
}

/// Build an `EASYSVC1` startup page into `dst` (mirrors the shared
/// `easy_svc::startup::build` layout): magic, argc/envc/cap_count, argv/env
/// entries, cap slot list, then the string blob at offset 1024.
pub fn startup_build(dst: &mut [u8], argv: &[&[u8]], env: &[&[u8]], cap_slots: &[u64]) -> bool {
    if dst.len() < STARTUP_PAGE_BYTES || argv.len() > STARTUP_MAX_ARGS
        || env.len() > STARTUP_MAX_ARGS || cap_slots.len() > STARTUP_MAX_CAPS
    { return false; }
    let mut off = STARTUP_BLOB_OFF;
    let mut ents = [(0u32, 0u32); STARTUP_MAX_ARGS * 2];
    let mut nent = 0usize;
    for list in [argv, env] {
        for s in list {
            if off + s.len() > dst.len() { return false; }
            dst[off..off + s.len()].copy_from_slice(s);
            ents[nent] = (off as u32, s.len() as u32);
            nent += 1;
            off += s.len();
        }
    }
    for b in dst[..32].iter_mut() { *b = 0; }
    put_le64(dst, 0, STARTUP_MAGIC);
    put_le64(dst, 8, argv.len() as u64);
    put_le64(dst, 16, env.len() as u64);
    put_le64(dst, 24, cap_slots.len() as u64);
    for i in 0..nent {
        put_le32(dst, 32 + i * 8, ents[i].0);
        put_le32(dst, 32 + i * 8 + 4, ents[i].1);
    }
    let mut ho = 32 + nent * 8;
    for &s in cap_slots {
        put_le64(dst, ho, s);
        ho += 8;
    }
    true
}

fn put_le32(b: &mut [u8], o: usize, v: u32) {
    if o + 4 <= b.len() { b[o..o + 4].copy_from_slice(&v.to_le_bytes()); }
}
fn put_le64(b: &mut [u8], o: usize, v: u64) {
    if o + 8 <= b.len() { b[o..o + 8].copy_from_slice(&v.to_le_bytes()); }
}

// ---------------------------------------------------------------------------
// Free functions
// ---------------------------------------------------------------------------

/// seL4 `Debug_CapIdentify` for a raw CPtr (0 = empty slot). Safe interop
/// helper for checking whether a slot holds a capability.
pub fn cap_identify(slot: u64) -> u64 {
    unsafe { debug_cap_identify(slot) }
}

/// Delete the capability in a raw CPtr slot (safe interop helper for slots
/// managed outside the typed wrappers, e.g. batched retype destinations).
pub fn delete_slot(slot: u64) -> Result<()> {
    unsafe { cnode_delete(slot, ROOT_DEPTH as u64) }
}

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

    #[test]
    fn slot_reuse_and_range() {
        // claim/unclaim/reuse: a released slot is handed out again.
        assert!(claim_slot(5000));
        assert!(!claim_slot(5000));
        unclaim_slot(5000);
        assert!(!slot_claimed(5000));
        assert_eq!(take_free_slot(), Some(5000));
        assert!(slot_claimed(5000));
        assert_eq!(take_free_slot(), None);
        unclaim_slot(5000);
        // ranges are claimed atomically and rolled back on overlap.
        assert!(claim_range(6000, 4));
        assert!(!claim_range(6003, 2));
        assert!(!slot_claimed(6004));
        assert!(slot_claimed(6003));
        for s in 6000..6004 { unclaim_slot(s); }
        // slots above the old 4096 limit are tracked.
        assert!(claim_slot(70000));
        assert!(slot_claimed(70000));
        unclaim_slot(70000);
    }
}
