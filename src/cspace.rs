//! seL4 CSpace lookup: guarded page-table (CNode) resolution.
//!
//! Mirrors `src/kernel/cspace.c` (`resolveAddressBits`, `lookupSlot`,
//! `lookupSlotForCNodeOp`, `lookupCap`).
#![allow(dead_code)]

use crate::cap::{Cap, CapTable, ObjKind, Rights};
use crate::error::{self, LookupFault};
use crate::abi::*;
use crate::sched;

/// Return the capability table of CNode `cnode_id`. CNode id 0 denotes the
/// calling task's root (inline) CNode table.
pub fn cnode_table(tid: usize, cnode_id: u64) -> Option<&'static mut CapTable> {
    if cnode_id == 0 {
        Some(sched::task_caps_mut(tid))
    } else {
        crate::object::cnode_table(cnode_id)
    }
}

pub fn cnode_table_ref(tid: usize, cnode_id: u64) -> Option<&'static CapTable> {
    if cnode_id == 0 {
        Some(sched::task_caps(tid))
    } else {
        crate::object::cnode_table(cnode_id).map(|t| &*t)
    }
}

/// A located capability slot.
#[derive(Clone, Copy)]
pub struct SlotRef {
    pub cnode_id: u64,
    pub index: usize,
}

impl SlotRef {
    pub fn cap(&self, tid: usize) -> Cap {
        cnode_table_ref(tid, self.cnode_id)
            .and_then(|t| t.slot_ref(self.index).copied())
            .unwrap_or(crate::cap::EMPTY_CAP)
    }
    pub fn set(&self, tid: usize, cap: Cap) -> bool {
        match cnode_table(tid, self.cnode_id) {
            Some(t) => match t.slot_mut(self.index) { Some(m) => { *m = cap; true } None => false },
            None => false,
        }
    }
    pub fn take(&self, tid: usize) -> Cap {
        match cnode_table(tid, self.cnode_id) {
            Some(t) => t.take(self.index),
            None => crate::cap::EMPTY_CAP,
        }
    }
    pub fn is_empty(&self, tid: usize) -> bool {
        cnode_table_ref(tid, self.cnode_id).map(|t| t.is_empty(self.index)).unwrap_or(true)
    }
}

/// Result of `resolveAddressBits`: slot plus bits remaining (bits that could
/// not be resolved because the next capability is not a CNode).
pub struct Resolved {
    pub slot: SlotRef,
    pub bits_remaining: u32,
}

/// seL4 `resolveAddressBits`.
pub fn resolve(tid: usize, mut node_cap: Cap, capptr: u64, mut n_bits: u32) -> Result<Resolved, LookupFault> {
    loop {
        let (cnode_id, radix, guard_bits, cap_guard) = match node_cap.kind {
            ObjKind::CNode(id) => (id, node_cap.radix as u32, node_cap.guard_size as u32, node_cap.guard),
            _ => return Err(LookupFault::invalid_root()),
        };
        let level_bits = radix + guard_bits;
        if level_bits == 0 { return Err(LookupFault::invalid_root()); }
        let guard = if guard_bits == 0 { 0 } else if guard_bits > n_bits { 0 }
                    else { (capptr >> (n_bits - guard_bits)) & ((1u64 << guard_bits) - 1) };
        if guard_bits > n_bits || guard != cap_guard {
            return Err(LookupFault::guard_mismatch(cap_guard, n_bits as u64, guard_bits as u64));
        }
        if level_bits > n_bits {
            return Err(LookupFault::depth_mismatch(level_bits as u64, n_bits as u64));
        }
        let offset = if radix == 0 { 0 } else { (capptr >> (n_bits - level_bits)) & ((1u64 << radix) - 1) };
        let slot = SlotRef { cnode_id, index: offset as usize };
        if n_bits == level_bits {
            return Ok(Resolved { slot, bits_remaining: 0 });
        }
        n_bits -= level_bits;
        let next = slot.cap(tid);
        if !matches!(next.kind, ObjKind::CNode(_)) {
            return Ok(Resolved { slot, bits_remaining: n_bits });
        }
        node_cap = next;
    }
}

/// seL4 `lookupSlot(thread, cptr)`: resolve against the thread's CSpace root.
pub fn lookup_slot(tid: usize, cptr: u64) -> Result<SlotRef, LookupFault> {
    let root = sched::task_ref(tid).root_cap;
    let r = resolve(tid, root, cptr, 64)?;
    // seL4's lookupSlot ignores bitsRemaining and returns the slot it reached.
    Ok(r.slot)
}

/// seL4 `lookupCap(thread, cptr)`.
pub fn lookup_cap(tid: usize, cptr: u64) -> Result<(Cap, SlotRef), LookupFault> {
    let slot = lookup_slot(tid, cptr)?;
    Ok((slot.cap(tid), slot))
}

/// seL4 `lookupSlotForCNodeOp(isSource, root, capptr, depth)`.
pub fn lookup_slot_for_cnode_op(
    tid: usize, is_source: bool, root: Cap, capptr: u64, depth: u64,
) -> Result<SlotRef, u64> {
    if !matches!(root.kind, ObjKind::CNode(_)) {
        error::set_failed_lookup(is_source, LookupFault::invalid_root());
        return Err(SE_FAILED_LOOKUP);
    }
    if depth < 1 || depth > 64 {
        error::set_range_error(1, 64);
        return Err(SE_RANGE_ERROR);
    }
    match resolve(tid, root, capptr, depth as u32) {
        Ok(r) => {
            if r.bits_remaining != 0 {
                error::set_failed_lookup(is_source, LookupFault::depth_mismatch(0, r.bits_remaining as u64));
                Err(SE_FAILED_LOOKUP)
            } else {
                Ok(r.slot)
            }
        }
        Err(lf) => {
            error::set_failed_lookup(is_source, lf);
            Err(SE_FAILED_LOOKUP)
        }
    }
}

pub fn lookup_target_slot(tid: usize, root: Cap, capptr: u64, depth: u64) -> Result<SlotRef, u64> {
    lookup_slot_for_cnode_op(tid, false, root, capptr, depth)
}

pub fn lookup_source_slot(tid: usize, root: Cap, capptr: u64, depth: u64) -> Result<SlotRef, u64> {
    lookup_slot_for_cnode_op(tid, true, root, capptr, depth)
}

/// Return the capability at a slot (EMPTY if not live).
pub fn slot_cap(tid: usize, slot: SlotRef) -> Cap { slot.cap(tid) }

/// Insert `cap` into `slot` (must be empty).
pub fn insert_cap(tid: usize, slot: SlotRef, cap: Cap) -> bool {
    if !slot.is_empty(tid) { return false; }
    slot.set(tid, cap)
}

/// Allocate a fresh derived capability identity for an existing cap.
pub fn derive_cap(cap: Cap, rights: Rights, new_badge: Option<u64>, parent_id: u64) -> Cap {
    let mut c = cap;
    c.rights = rights;
    if let Some(b) = new_badge { c.badge = b; }
    c.id = crate::cap::next_cap_id_pub();
    c.parent_id = parent_id;
    // seL4: CNode_Copy/Mint of a Frame cap yields an UNMAPPED capability (the
    // mapping state belongs to the capability instance, so the copy can be
    // mapped at another VA). PageTable/VSpace caps keep their mapped state
    // (they are only derivable once mapped; see derive_cap_checked).
    if let ObjKind::Frame(_) = cap.kind {
        c.mapped = false;
        c.mapped_asid = 0;
        c.mapped_vaddr = 0;
    }
    c
}

/// seL4 `deriveCap`: returns None when the derived cap must be null
/// (`RevokeFirst`/`IllegalOperation` for the caller to report).
///   * untyped_cap: cannot be derived while it has child objects (RevokeFirst)
///   * irq_control_cap: copy/mint yields a null cap (IllegalOperation)
///   * arch caps (Frame/PageTable/VSpace) are copied as-is (rights masked by
///     `maskCapRights` separately)
pub fn derive_cap_checked(cap: Cap, rights: Rights, new_badge: Option<u64>, parent_id: u64) -> Option<Cap> {
    match cap.kind {
        ObjKind::Untyped(id) => {
            if crate::object::untyped_has_children(id) { return None; }
        }
        ObjKind::IrqControl => return None,
        // seL4 Arch_deriveCap: an unmapped PageTable or VSpace/root cap cannot
        // be derived (IllegalOperation); a mapped one (= ASID assigned via
        // ASIDPoolAssign) is copied as-is. Frame caps derive as unmapped.
        ObjKind::PageTable(_) | ObjKind::VSpace(_) => {
            if !cap.mapped { return None; }
        }
        // seL4 deriveCap(zombie_cap) returns null_cap -> IllegalOperation.
        ObjKind::Zombie(_) => return None,
        _ => {}
    }
    Some(derive_cap(cap, rights, new_badge, parent_id))
}

/// seL4 `maskCapRights`: restrict a capability's rights.
pub fn mask_cap_rights(rights: Rights, cap: Cap) -> Cap {
    let mut c = cap;
    match cap.kind {
        ObjKind::Endpoint(_) | ObjKind::Notification(_) => {
            c.rights = Rights(cap.rights.0 & rights.0);
        }
        // seL4 Arch_maskCapRights (x86): a Frame cap's VM rights are masked by
        // the requested rights: read is required for any access, write only
        // with read+write; write-only or no-read yields VMKernelOnly (no access).
        ObjKind::Frame(_) => {
            let mut r = cap.rights;
            if rights.contains(Rights::READ) {
                if !cap.rights.contains(Rights::READ) { r = Rights::NONE; }
                else if !rights.contains(Rights::WRITE) { r = Rights(r.0 & !Rights::WRITE.0); }
            } else {
                r = Rights::NONE;
            }
            c.rights = r;
        }
        _ => {}
    }
    c
}

/// seL4 `updateCapData(preserve, newData, cap)`.
pub fn update_cap_data(preserve: bool, new_data: u64, cap: Cap) -> Cap {
    let mut c = cap;
    match cap.kind {
        ObjKind::Endpoint(_) | ObjKind::Notification(_) => {
            if !preserve && cap.badge == 0 {
                c.badge = new_data;
                c
            } else {
                crate::cap::EMPTY_CAP
            }
        }
        ObjKind::CNode(_) => {
            let guard_size = (new_data & 0x3f) as u8;
            if guard_size as u32 + cap.radix as u32 > 64 {
                return crate::cap::EMPTY_CAP;
            }
            let guard = (new_data >> 6) & if guard_size >= 64 { u64::MAX } else { (1u64 << guard_size) - 1 };
            c.guard = guard;
            c.guard_size = guard_size;
            c
        }
        #[cfg(target_arch = "x86_64")]
        ObjKind::IOSpace(_) => {
            // seL4 Arch_updateCapData (cap_io_space_cap): CapData layout for
            // x86_64 has 32 bits padding, then domainID(16), pciBus(8),
            // pciDev(5), pciFun(3). Only the master cap (PCIDevice == 0) can
            // be specialised, and only with a valid non-zero domain ID.
            let domain_id = ((new_data >> 32) & 0xffff) as u16;
            let bus = ((new_data >> 48) & 0xff) as u16;
            let dev = ((new_data >> 56) & 0x1f) as u16;
            let fun = ((new_data >> 61) & 0x7) as u16;
            let rid = (bus << 8) | (dev << 3) | fun;
            if !preserve && cap.mapped_asid == 0 && domain_id != 0 {
                c.mapped_asid = rid as u64;
                c.guard = domain_id as u64;
                c
            } else {
                crate::cap::EMPTY_CAP
            }
        }
        _ => c,
    }
}

/// True if `cap` is a valid CNode root (CNode cap).
pub fn is_valid_cnode(cap: &Cap) -> bool { matches!(cap.kind, ObjKind::CNode(_)) }

/// True if `cap` is a VSpace root cap that has an ASID assigned (seL4
/// `isValidVTableRoot`: cap must be mapped via ASIDPoolAssign).
pub fn is_valid_vspace(cap: &Cap) -> bool {
    matches!(cap.kind, ObjKind::VSpace(_)) && cap.mapped
}
