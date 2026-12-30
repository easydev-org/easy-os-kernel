//! seL4 CSpace lookup: guarded page-table (CNode) resolution.
//!
//! Mirrors `src/kernel/cspace.c` (`resolveAddressBits`, `lookupSlot`,
//! `lookupSlotForCNodeOp`, `lookupCap`).
#![allow(dead_code)]

use crate::cap::{Cap, CapTable, Rights, captype, VM_RIGHTS_NONE, VM_RIGHTS_READ, VM_RIGHTS_RW};
use crate::error::{self, LookupFault};
use crate::abi::*;
use crate::sched;

/// Return the capability table of CNode `cnode_id`. CNode id 0 denotes the
/// calling task's root (inline) CNode table.
pub fn cnode_table(tid: usize, cnode_id: u64) -> Option<&'static mut CapTable> {
    if cnode_id == 0 {
        Some(sched::task_caps_mut(tid))
    } else {
        // Fast path: the calling task's own CSpace root. seL4 resolves the
        // root CNode through the capability/CTE pointer directly; easyos
        // caches the CapTable pointer in the Task (validated against the
        // CNode base so a destroyed/reused CNode can never alias).
        let t = sched::task_ref(tid);
        if cnode_id == t.cspace && !t.cnode_tbl.is_null() {
            let tbl = unsafe { &mut *t.cnode_tbl };
            if tbl.base() == cnode_id { return Some(tbl); }
        }
        if let Some(t) = crate::object::cnode_table(cnode_id) {
            Some(t)
        } else {
            // A TCB object base addresses its embedded `cte_t[16]` array
            // (seL4 `TCB_PTR_CTE_PTR`): the TCB slots are first-class MDB CTEs.
            crate::object::tcb_cte_lookup(cnode_id)
        }
    }
}

pub fn cnode_table_ref(tid: usize, cnode_id: u64) -> Option<&'static CapTable> {
    if cnode_id == 0 {
        Some(sched::task_caps(tid))
    } else {
        let t = sched::task_ref(tid);
        if cnode_id == t.cspace && !t.cnode_tbl.is_null() {
            let tbl = unsafe { &*t.cnode_tbl };
            if tbl.base() == cnode_id { return Some(tbl); }
        }
        if let Some(t) = crate::object::cnode_table(cnode_id) {
            Some(&*t)
        } else {
            crate::object::tcb_cte_lookup(cnode_id).map(|t| &*t)
        }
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
            .map(|t| t.get_raw(self.index))
            .unwrap_or(crate::cap::EMPTY_CAP)
    }
    pub fn set(&self, tid: usize, cap: Cap) -> bool {
        match cnode_table(tid, self.cnode_id) {
            Some(t) => t.set_slot(self.index, cap),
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
        if !node_cap.is_cnode() { return Err(LookupFault::invalid_root()); }
        let radix = node_cap.cnode_radix() as u32;
        let guard_bits = node_cap.cnode_guard_size() as u32;
        let cap_guard = node_cap.cnode_guard();
        let cnode_id = node_cap.cnode_ptr();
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
        if !next.is_cnode() {
            return Ok(Resolved { slot, bits_remaining: n_bits });
        }
        node_cap = next;
    }
}

/// seL4 `lookupSlot(thread, cptr)`: resolve against the thread's CSpace root.
pub fn lookup_slot(tid: usize, cptr: u64) -> Result<SlotRef, LookupFault> {
    let root = sched::task_root_cap(tid);
    let r = resolve(tid, root, cptr, 64)?;
    // seL4's lookupSlot ignores bitsRemaining and returns the slot it reached.
    Ok(r.slot)
}

/// seL4 `lookupCap(thread, cptr)`.
pub fn lookup_cap(tid: usize, cptr: u64) -> Result<(Cap, SlotRef), LookupFault> {
    // seL4 lookupCap fast path (`lookup_fp`): for the standard guard-0 root
    // CNode (guard_size = 64 - radix) the whole CPtr resolves directly to a
    // slot index with no guard/radix walking. Only fall back to `resolve`
    // for non-standard CSpaces (nested CNodes / non-zero guards).
    let t = sched::task_ref(tid);
    let root = t.root_cap;
    if root.is_cnode() {
        let radix = root.cnode_radix();
        if radix >= crate::abi::ROOT_CNODE_SIZE_BITS as u8 && radix <= 20
            && root.cnode_guard_size() == (64 - radix) && root.cnode_guard() == 0
            && cptr < (1u64 << radix)
            && t.cspace != 0 && t.cspace == root.cnode_ptr()
            && !t.cnode_tbl.is_null()
        {
            let tbl = unsafe { &*t.cnode_tbl };
            if tbl.base() == t.cspace {
                return Ok((tbl.get_raw(cptr as usize),
                           SlotRef { cnode_id: t.cspace, index: cptr as usize }));
            }
        }
    }
    let slot = lookup_slot(tid, cptr)?;
    Ok((slot.cap(tid), slot))
}

/// seL4 `lookup_fp`: fast capability lookup for the common case of a thread
/// whose CSpace root is a guarded CNode with guard_size = 64 - radix and
/// guard 0 (full 64-bit CPtrs resolve directly to slots). Supports any root
/// radix from 12 (4096 slots) up to 20 (1M slots); falls back to None
/// (caller takes the slow path) for any other CSpace shape.
#[inline(always)]
pub fn fast_lookup_cap_t(t: &sched::Task, cptr: u64) -> Option<Cap> {
    // Task.root_cap mirrors the TCB embedded CSpace-root slot (tcb_set_slot)
    // and is updated whenever the task's CSpace root changes; read it directly
    // instead of walking tcb_slot -> object table on every fastpath lookup.
    let root = t.root_cap;
    if !root.is_cnode() { return None; }
    let radix = root.cnode_radix();
    if radix < crate::abi::ROOT_CNODE_SIZE_BITS as u8 || radix > 20 { return None; }
    if root.cnode_guard_size() != (64 - radix) || root.cnode_guard() != 0 { return None; }
    if cptr >= (1u64 << radix) { return None; }
    if t.cspace == 0 || t.cspace != root.cnode_ptr() { return None; }
    if t.cnode_tbl.is_null() { return None; }
    let tbl = unsafe { &*t.cnode_tbl };
    // Guard against a stale cached pointer (CNode destroyed/reused).
    if tbl.base() != t.cspace { return None; }
    Some(tbl.get_raw(cptr as usize))
}
#[inline]
pub fn fast_lookup_cap(tid: usize, cptr: u64) -> Option<Cap> {
    fast_lookup_cap_t(sched::task_ref(tid), cptr)
}

/// Resolve two CPtrs in the same task's root CNode with the root capability
/// validation and table pointer decoded once (seL4 fastpath reads both CTEs
/// via `TCB_PTR_CTE_PTR(cur, tcbCTable)->cap` + `lookup_fp` from one root).
#[inline(always)]
pub fn fast_lookup_cap_pair_t(t: &sched::Task, cptr: u64, cptr2: u64) -> Option<(Cap, Cap)> {
    let root = t.root_cap;
    if !root.is_cnode() { return None; }
    let radix = root.cnode_radix();
    if radix < crate::abi::ROOT_CNODE_SIZE_BITS as u8 || radix > 20 { return None; }
    if root.cnode_guard_size() != (64 - radix) || root.cnode_guard() != 0 { return None; }
    let limit = 1u64 << radix;
    if cptr >= limit || cptr2 >= limit { return None; }
    if t.cspace == 0 || t.cspace != root.cnode_ptr() { return None; }
    if t.cnode_tbl.is_null() { return None; }
    let tbl = unsafe { &*t.cnode_tbl };
    if tbl.base() != t.cspace { return None; }
    Some((tbl.get_raw(cptr as usize), tbl.get_raw(cptr2 as usize)))
}

/// seL4 `lookupSlotForCNodeOp(isSource, root, capptr, depth)`.
pub fn lookup_slot_for_cnode_op(
    tid: usize, is_source: bool, root: Cap, capptr: u64, depth: u64,
) -> Result<SlotRef, u64> {
    if !root.is_cnode() {
        error::set_failed_lookup(is_source, LookupFault::invalid_root());
        return Err(SE_FAILED_LOOKUP);
    }
    if depth < 1 || depth > 64 {
        error::set_range_error(1, 64);
        return Err(SE_RANGE_ERROR);
    }
    // seL4 lookupSlotForCNodeOp fast path: the standard guard-0 root CNode
    // resolved at full depth is a direct slot index (no guard/radix walk).
    if false && depth == 64 {
        let radix = root.cnode_radix();
        if radix >= crate::abi::ROOT_CNODE_SIZE_BITS as u8 && radix <= 20
            && root.cnode_guard_size() == (64 - radix) && root.cnode_guard() == 0
            && capptr < (1u64 << radix)
        {
            let ptr = root.cnode_ptr();
            let t = sched::task_ref(tid);
            let id_ok = if ptr == 0 { t.cspace == 0 }
                else if ptr == t.cspace && !t.cnode_tbl.is_null() {
                    unsafe { (*t.cnode_tbl).base() == ptr }
                } else { crate::object::cnode_table(ptr).is_some() };
            if id_ok {
                return Ok(SlotRef { cnode_id: ptr, index: capptr as usize });
            }
        }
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

/// seL4 `isMDBParentOf(cte_a, cte_b)`.
pub fn is_mdb_parent_of(a: &Cap, a_revocable: bool, b: &Cap, b_first_badged: bool) -> bool {
    if !a_revocable { return false; }
    if !same_region_as(a, b) { return false; }
    match a.cap_type() {
        captype::ENDPOINT => {
            let badge = a.endpoint_badge();
            if badge == 0 { return true; }
            a.endpoint_badge() == b.endpoint_badge() && !b_first_badged
        }
        captype::NOTIFICATION => {
            let badge = a.notification_badge();
            if badge == 0 { return true; }
            a.notification_badge() == b.notification_badge() && !b_first_badged
        }
        _ => true,
    }
}

/// seL4 `sameRegionAs(cap_a, cap_b)`.
pub fn same_region_as(a: &Cap, b: &Cap) -> bool {
    match a.cap_type() {
        captype::UNTYPED => {
            if !crate::cap::cap_is_physical(b) { return false; }
            // seL4 sameRegionAs(untyped, cap): the untyped's extent comes from
            // its own capability (capPtr + capBlockSize), never from a global
            // base-keyed table: a child untyped carved at offset 0 shares its
            // base with the parent but has a smaller blockSize.
            // seL4 sameRegionAs(untyped, cap) uses the cap's own pointer and
            // size bits (cap_get_capPtr / cap_get_capSizeBits), never a global
            // base-keyed table: a frame carved at the untyped's base address
            // must be compared with its frame size (4 KiB), not the untyped's
            // extent.
            let (a_base, a_size) = (a.untyped_ptr(), 1u64 << a.untyped_block_size());
            let (b_base, b_size) = match b.cap_type() {
                captype::UNTYPED => (b.untyped_ptr(), 1u64 << b.untyped_block_size()),
                captype::FRAME => (b.frame_base(), 1u64 << b.cap_size_bits()),
                captype::PAGE_TABLE | captype::PAGE_DIRECTORY | captype::PDPT => {
                    (b.page_table_base(), 1u64 << crate::abi::PAGE_TABLE_BITS)
                }
                captype::VSPACE => (b.vspace_base(), 1u64 << crate::abi::PAGE_TABLE_BITS),
                captype::CNODE => (b.cnode_ptr(), 1u64 << b.cap_size_bits()),
                captype::IO_PAGE_TABLE => (b.io_page_table_base(), 1u64 << crate::abi::PAGE_TABLE_BITS),
                captype::EPT_PT | captype::EPT_PD | captype::EPT_PDPT | captype::EPT_PML4 => {
                    (b.ept_base(), 1u64 << crate::abi::PAGE_TABLE_BITS)
                }
                captype::ASID_POOL => (b.asid_pool_ptr(), 1u64 << crate::abi::ASID_POOL_BITS),
                _ => match crate::object::object_extent(crate::cap::cap_obj_id(b)) {
                    Some(v) => v,
                    None => (crate::cap::cap_obj_ptr(b), 1u64 << b.cap_size_bits()),
                },
            };
            if a_base == 0 || a_size == 0 || b_base == 0 || b_size == 0 { return false; }
            let a_top = a_base + a_size - 1;
            let b_top = b_base + b_size - 1;
            a_base <= b_base && b_top <= a_top && b_base <= b_top
        }
        captype::ENDPOINT => b.cap_type() == captype::ENDPOINT
            && a.endpoint_ptr() == b.endpoint_ptr(),
        captype::NOTIFICATION => b.cap_type() == captype::NOTIFICATION
            && a.notification_ptr() == b.notification_ptr(),
        captype::CNODE => b.cap_type() == captype::CNODE
            && a.cnode_ptr() == b.cnode_ptr()
            && a.cnode_radix() == b.cnode_radix(),
        captype::THREAD => b.cap_type() == captype::THREAD
            && a.thread_ptr() == b.thread_ptr(),
        captype::REPLY => b.cap_type() == captype::REPLY
            && a.reply_ptr() == b.reply_ptr(),
        captype::DOMAIN => b.cap_type() == captype::DOMAIN,
        captype::SCHED_CONTEXT => b.cap_type() == captype::SCHED_CONTEXT
            && a.sched_context_ptr() == b.sched_context_ptr(),
        captype::FRAME => {
            if b.cap_type() != captype::FRAME { return false; }
            a.frame_base() == b.frame_base() && a.frame_size() == b.frame_size()
        }
        captype::PAGE_TABLE | captype::PAGE_DIRECTORY | captype::PDPT => {
            if a.cap_type() != b.cap_type() { return false; }
            a.page_table_base() == b.page_table_base()
        }
        captype::VSPACE => b.cap_type() == captype::VSPACE && a.vspace_base() == b.vspace_base(),
        captype::ASID_POOL => b.cap_type() == captype::ASID_POOL
            && a.asid_pool_ptr() == b.asid_pool_ptr() && a.asid_pool_base() == b.asid_pool_base(),
        captype::EPT_PT | captype::EPT_PD | captype::EPT_PDPT | captype::EPT_PML4 => {
            a.cap_type() == b.cap_type() && a.ept_base() == b.ept_base()
        }
        captype::IO_PAGE_TABLE => b.cap_type() == captype::IO_PAGE_TABLE
            && a.io_page_table_base() == b.io_page_table_base(),
        captype::IO_SPACE => b.cap_type() == captype::IO_SPACE
            && a.io_space_domain_id() == b.io_space_domain_id()
            && a.io_space_pci_device() == b.io_space_pci_device(),
        captype::VCPU => b.cap_type() == captype::VCPU && a.vcpu_ptr() == b.vcpu_ptr(),
        captype::IRQ_HANDLER => b.cap_type() == captype::IRQ_HANDLER
            && a.irq_handler_irq() == b.irq_handler_irq(),
        captype::IO_PORT => b.cap_type() == captype::IO_PORT
            && a.io_port_first() == b.io_port_first()
            && a.io_port_last() == b.io_port_last(),
        _ => false,
    }
}

/// seL4 `sameObjectAs(cap_a, cap_b)`.
pub fn same_object_as(a: &Cap, b: &Cap) -> bool {
    if a.cap_type() == captype::UNTYPED || a.cap_type() == captype::IRQ_CONTROL { return false; }
    if a.is_arch() && b.is_arch() { return same_region_as(a, b); }
    same_region_as(a, b)
}

/// MDB link token for a slot: `CTE_REF(cte)` equivalent.  The CNode object id
/// lives in the high bits, the slot index in the low 24 bits; 0 is null.
#[inline]
pub fn slot_token(slot: SlotRef) -> u64 {
    // seL4 `mdbNext` is a 2-bit-aligned pointer: keep the low two bits zero
    // by shifting the slot index left by 2 (MdbNode masks `next & !0x3`).
    // easyos encodes the CTE location as (CNode object id, slot index):
    //   bits 2..21  : slot index (20 bits, matching the maximum CNode radix)
    //   bits 22..61 : CNode object id (40 bits of physical address)
    // This makes the MDB list global across CNodes and tasks like seL4's
    // CTE_REF pointers, without per-table ambiguity.
    ((slot.cnode_id & 0xff_ffff_ffff) << 22) | ((slot.index as u64 & 0xf_ffff) << 2)
}
#[inline]
pub fn cte_to_slot(token: u64) -> SlotRef {
    SlotRef { cnode_id: token >> 22, index: ((token >> 2) & 0xf_ffff) as usize }
}

#[inline]
fn cte_mdb(tid: usize, slot: SlotRef) -> Option<crate::cap::MdbNode> {
    cnode_table_ref(tid, slot.cnode_id).map(|t| t.mdb(slot.index))
}
#[inline]
fn cte_set_mdb(tid: usize, slot: SlotRef, mdb: crate::cap::MdbNode) {
    if let Some(t) = cnode_table(tid, slot.cnode_id) { t.set_mdb(slot.index, mdb); }
}
#[inline]
pub fn cte_set_cap(tid: usize, slot: SlotRef, cap: Cap) {
    if let Some(t) = cnode_table(tid, slot.cnode_id) { t.set_slot(slot.index, cap); }
}

/// seL4 `setUntypedCapAsFull`: creating a child untyped cap over the same
/// region as its parent (same ptr + blockSize) marks the parent full so it
/// cannot be retyped again.
fn set_untyped_cap_as_full(src_cap: &Cap, new_cap: &Cap, src_tid: usize, src_slot: SlotRef) {
    if src_cap.cap_type() == captype::UNTYPED && new_cap.cap_type() == captype::UNTYPED {
        if src_cap.untyped_ptr() == new_cap.untyped_ptr()
            && src_cap.untyped_block_size() == new_cap.untyped_block_size()
        {
            // easyos stores freeIndex in bytes (not seL4's 16-byte units), so
            // "full" is the whole region length.
            let max = 1u64 << src_cap.untyped_block_size();
            let updated = src_cap.untyped_set_free_index(max);
            cte_set_cap(src_tid, src_slot, updated);
        }
    }
}

/// seL4 `cteInsert(newCap, srcSlot, destSlot)`: insert `new_cap` at
/// `dest_slot` (must be empty) as an MDB child of `src_slot`.
pub fn cte_insert(tid: usize, new_cap: Cap, src_slot: SlotRef, dest_slot: SlotRef) {
    cte_insert_cross(tid, new_cap, src_slot, tid, dest_slot);
}

/// seL4 `cteInsert(newCap, srcSlot, destSlot)` where the source slot belongs
/// to `src_tid` and the destination slot to `dest_tid` (IPC capability
/// transfer: the sender's cap is the MDB parent of the receiver's copy).
/// The MDB list is global (tokens name the CNode object id + slot index), so
/// the links cross CNode and task boundaries exactly like seL4's CTE_REFs.
pub fn cte_insert_cross(src_tid: usize, new_cap: Cap, src_slot: SlotRef,
                        dest_tid: usize, dest_slot: SlotRef) {
    let src_cap = src_slot.cap(src_tid);
    let src_mdb = cte_mdb(src_tid, src_slot).unwrap_or(crate::cap::MdbNode::NULL);
    let revocable = crate::cap::is_cap_revocable(&new_cap, &src_cap);
    let next = src_mdb.next();
    let new_mdb = crate::cap::MdbNode::new(next, revocable, revocable, slot_token(src_slot));
    // seL4 cteInsert: prevent the parent untyped cap from being used again if
    // creating a child untyped from it.
    set_untyped_cap_as_full(&src_cap, &new_cap, src_tid, src_slot);
    cte_set_cap(dest_tid, dest_slot, new_cap);
    cte_set_mdb(dest_tid, dest_slot, new_mdb);
    cte_set_mdb(src_tid, src_slot, src_mdb.set_next(slot_token(dest_slot)));
    if next != 0 {
        let ns = cte_to_slot(next);
        // The next sibling may live in any CNode/task; cte_to_slot resolves by
        // the encoded CNode object id (non-zero for every real CNode).
        let ntid = if ns.cnode_id == 0 { src_tid } else { 0 };
        if let Some(nm) = cte_mdb(ntid, ns) {
            cte_set_mdb(ntid, ns, nm.set_prev(slot_token(dest_slot)));
        }
    }
}

/// seL4 `insertNewCap(parent, slot, cap)`: insert a freshly created object
/// capability as the first MDB child of `parent` (the parent untyped cap).
/// The new cap is revocable and first-badged; the parent's old first child
/// becomes the new cap's next sibling.
pub fn cte_insert_new(tid: usize, parent: SlotRef, dest: SlotRef, new_cap: Cap) {
    // Resolve the parent and destination CTE tables once (seL4 cteInsert works
    // on CTE pointers directly; repeated table resolution dominated the
    // per-object retype cost).
    let p_tid = if parent.cnode_id == 0 { tid } else { 0 };
    let d_tid = if dest.cnode_id == 0 { tid } else { 0 };
    let ptbl = match cnode_table(p_tid, parent.cnode_id) { Some(t) => t, None => return };
    let dtbl = match cnode_table(d_tid, dest.cnode_id) { Some(t) => t, None => return };
    let pm = ptbl.mdb(parent.index);
    let next = pm.next();
    let tok_parent = slot_token(parent);
    let tok_dest = slot_token(dest);
    let mdb = crate::cap::MdbNode::new(next, true, true, tok_parent);
    let src_cap = ptbl.get_raw(parent.index);
    if src_cap.cap_type() == captype::UNTYPED && new_cap.cap_type() == captype::UNTYPED
        && src_cap.untyped_ptr() == new_cap.untyped_ptr()
        && src_cap.untyped_block_size() == new_cap.untyped_block_size()
    {
        let max = 1u64 << src_cap.untyped_block_size();
        ptbl.set_slot(parent.index, src_cap.untyped_set_free_index(max));
    }
    dtbl.set_slot(dest.index, new_cap);
    dtbl.set_mdb(dest.index, mdb);
    ptbl.set_mdb(parent.index, pm.set_next(tok_dest));
    if next != 0 {
        let ns = cte_to_slot(next);
        let ntid = if ns.cnode_id == 0 { tid } else { 0 };
        if let Some(ntbl) = cnode_table(ntid, ns.cnode_id) {
            let nm = ntbl.mdb(ns.index);
            ntbl.set_mdb(ns.index, nm.set_prev(tok_dest));
        }
    }
}

/// seL4 `cteMove(newCap, srcSlot, destSlot)`: move the CTE (cap + MDB links)
/// from `src_slot` to the empty `dest_slot`.
pub fn cte_move(tid: usize, new_cap: Cap, src_slot: SlotRef, dest_slot: SlotRef) {
    let mdb = cte_mdb(tid, src_slot).unwrap_or(crate::cap::MdbNode::NULL);
    let tok_dst = slot_token(dest_slot);
    cte_set_cap(tid, dest_slot, new_cap);
    cte_set_mdb(tid, dest_slot, mdb);
    cte_set_cap(tid, src_slot, Cap::null());
    cte_set_mdb(tid, src_slot, crate::cap::MdbNode::NULL);
    let prev = mdb.prev();
    if prev != 0 {
        let ps = cte_to_slot(prev);
        let ptid = if ps.cnode_id == 0 { tid } else { 0 };
        if let Some(pm) = cte_mdb(ptid, ps) { cte_set_mdb(ptid, ps, pm.set_next(tok_dst)); }
    }
    let next = mdb.next();
    if next != 0 {
        let ns = cte_to_slot(next);
        let ntid = if ns.cnode_id == 0 { tid } else { 0 };
        if let Some(nm) = cte_mdb(ntid, ns) { cte_set_mdb(ntid, ns, nm.set_prev(tok_dst)); }
    }
}

/// seL4 `cteSwap(cap1, slot1, cap2, slot2)`: swap two CTEs (cap + MDB).
pub fn cte_swap(tid: usize, slot1: SlotRef, slot2: SlotRef) {
    if slot1.cnode_id == slot2.cnode_id && slot1.index == slot2.index { return; }
    let cap1 = slot1.cap(tid);
    let cap2 = slot2.cap(tid);
    let mdb1 = cte_mdb(tid, slot1).unwrap_or(crate::cap::MdbNode::NULL);
    let mdb2 = cte_mdb(tid, slot2).unwrap_or(crate::cap::MdbNode::NULL);
    let tok1 = slot_token(slot1);
    let tok2 = slot_token(slot2);
    cte_set_cap(tid, slot1, cap2);
    cte_set_cap(tid, slot2, cap1);
    cte_set_mdb(tid, slot1, mdb2);
    cte_set_mdb(tid, slot2, mdb1);
    let p1 = mdb1.prev();
    if p1 != 0 { let ps = cte_to_slot(p1); let pt = if ps.cnode_id == 0 { tid } else { 0 }; if let Some(pm) = cte_mdb(pt, ps) { cte_set_mdb(pt, ps, pm.set_next(tok2)); } }
    let n1 = mdb1.next();
    if n1 != 0 { let ns = cte_to_slot(n1); let nt = if ns.cnode_id == 0 { tid } else { 0 }; if let Some(nm) = cte_mdb(nt, ns) { cte_set_mdb(nt, ns, nm.set_prev(tok2)); } }
    let p2 = mdb2.prev();
    if p2 != 0 { let ps = cte_to_slot(p2); let pt = if ps.cnode_id == 0 { tid } else { 0 }; if let Some(pm) = cte_mdb(pt, ps) { cte_set_mdb(pt, ps, pm.set_next(tok1)); } }
    let n2 = mdb2.next();
    if n2 != 0 { let ns = cte_to_slot(n2); let nt = if ns.cnode_id == 0 { tid } else { 0 }; if let Some(nm) = cte_mdb(nt, ns) { cte_set_mdb(nt, ns, nm.set_prev(tok1)); } }
}

/// seL4 `emptySlot(slot)`: unlink the CTE from the MDB list and make it null.
/// Returns the capability that was in the slot.
pub fn empty_slot(tid: usize, slot: SlotRef) -> Cap {
    // Resolve the slot's CTE table once; all MDB neighbour updates go through
    // that table (or the neighbour's table) directly instead of re-resolving
    // `slot` on every get/set (seL4 works on `cte_t *`).
    let st = if slot.cnode_id == 0 { tid } else { 0 };
    let tbl = match cnode_table(st, slot.cnode_id) { Some(t) => t, None => return Cap::null() };
    let cap = tbl.get_raw(slot.index);
    if cap.is_null() { return cap; }
    let mdb = tbl.mdb(slot.index);
    let prev = mdb.prev();
    let next = mdb.next();
    if prev != 0 {
        let ps = cte_to_slot(prev);
        let ptid = if ps.cnode_id == 0 { tid } else { 0 };
        if let Some(ptbl) = cnode_table(ptid, ps.cnode_id) {
            let pm = ptbl.mdb(ps.index);
            ptbl.set_mdb(ps.index, pm.set_next(next));
        }
    }
    if next != 0 {
        let ns = cte_to_slot(next);
        let ntid = if ns.cnode_id == 0 { tid } else { 0 };
        if let Some(ntbl) = cnode_table(ntid, ns.cnode_id) {
            let nm = ntbl.mdb(ns.index);
            ntbl.set_mdb(ns.index, nm.set_prev(prev).set_first_badged(nm.first_badged() || mdb.first_badged()));
        }
    }
    tbl.set_slot(slot.index, Cap::null());
    tbl.set_mdb(slot.index, crate::cap::MdbNode::NULL);
    cap
}

/// seL4 `cteDelete(slot, true)`: compute isFinalCapability and empty the slot
/// with one table resolution (the CNode_Delete hot path). Returns
/// `(removed_cap, is_final)`; the caller finalises `removed_cap`.
pub fn cte_empty_with_final(tid: usize, slot: SlotRef) -> (Cap, bool) {
    let st = if slot.cnode_id == 0 { tid } else { 0 };
    let tbl = match cnode_table(st, slot.cnode_id) {
        Some(t) => t,
        None => return (Cap::null(), true),
    };
    let cap = tbl.get_raw(slot.index);
    if cap.is_null() { return (cap, true); }
    let mdb = tbl.mdb(slot.index);
    let prev = mdb.prev();
    let next = mdb.next();
    let mut is_final = true;
    if prev != 0 {
        let ps = cte_to_slot(prev);
        let pt = if ps.cnode_id == 0 { tid } else { 0 };
        if let Some(ptbl) = cnode_table_ref(pt, ps.cnode_id) {
            if same_object_as(&ptbl.get_raw(ps.index), &cap) { is_final = false; }
        }
    }
    if is_final && next != 0 {
        let ns = cte_to_slot(next);
        let nt = if ns.cnode_id == 0 { tid } else { 0 };
        if let Some(ntbl) = cnode_table_ref(nt, ns.cnode_id) {
            is_final = !same_object_as(&cap, &ntbl.get_raw(ns.index));
        }
    }
    if next != 0 {
        let ns = cte_to_slot(next);
        let nt = if ns.cnode_id == 0 { tid } else { 0 };
        if let Some(ntbl) = cnode_table(nt, ns.cnode_id) {
            let nm = ntbl.mdb(ns.index);
            ntbl.set_mdb(ns.index, nm.set_prev(prev).set_first_badged(nm.first_badged() || mdb.first_badged()));
        }
    }
    if prev != 0 {
        let ps = cte_to_slot(prev);
        let pt = if ps.cnode_id == 0 { tid } else { 0 };
        if let Some(ptbl) = cnode_table(pt, ps.cnode_id) {
            let pm = ptbl.mdb(ps.index);
            ptbl.set_mdb(ps.index, pm.set_next(next));
        }
    }
    tbl.set_slot(slot.index, Cap::null());
    tbl.set_mdb(slot.index, crate::cap::MdbNode::NULL);
    (cap, is_final)
}

/// seL4 `isMDBParentOf(cte_a, cte_b)` on two slots.
pub fn slot_is_mdb_parent_of(tid: usize, a: SlotRef, b: SlotRef) -> bool {
    let at = if a.cnode_id == 0 { tid } else { 0 };
    let bt = if b.cnode_id == 0 { tid } else { 0 };
    let ma = cte_mdb(at, a).unwrap_or(crate::cap::MdbNode::NULL);
    let mb = cte_mdb(bt, b).unwrap_or(crate::cap::MdbNode::NULL);
    is_mdb_parent_of(&a.cap(at), ma.revocable(), &b.cap(bt), mb.first_badged())
}

/// seL4 `ensureNoChildren(slot)`: true if the slot has an MDB child.
pub fn cte_has_children(tid: usize, slot: SlotRef) -> bool {
    let st = if slot.cnode_id == 0 { tid } else { 0 };
    let tbl = match cnode_table_ref(st, slot.cnode_id) { Some(t) => t, None => return false };
    let mdb = tbl.mdb(slot.index);
    let next = mdb.next();
    if next == 0 { return false; }
    let ns = cte_to_slot(next);
    let nt = if ns.cnode_id == 0 { tid } else { 0 };
    let ntbl = match cnode_table_ref(nt, ns.cnode_id) { Some(t) => t, None => return false };
    let ncap = ntbl.get_raw(ns.index);
    if ncap.is_null() { return false; }
    is_mdb_parent_of(&tbl.get_raw(slot.index), mdb.revocable(), &ncap, ntbl.mdb(ns.index).first_badged())
}

/// seL4 `isFinalCapability(cte)`: true when no neighbour in the MDB list
/// refers to the same object.
pub fn is_final_capability(tid: usize, slot: SlotRef) -> bool {
    let st = if slot.cnode_id == 0 { tid } else { 0 };
    let tbl = match cnode_table_ref(st, slot.cnode_id) { Some(t) => t, None => return true };
    let cap = tbl.get_raw(slot.index);
    let mdb = tbl.mdb(slot.index);
    let prev = mdb.prev();
    if prev != 0 {
        let ps = cte_to_slot(prev);
        let pt = if ps.cnode_id == 0 { tid } else { 0 };
        if let Some(ptbl) = cnode_table_ref(pt, ps.cnode_id) {
            if same_object_as(&ptbl.get_raw(ps.index), &cap) { return false; }
        }
    }
    let next = mdb.next();
    if next != 0 {
        let ns = cte_to_slot(next);
        let nt = if ns.cnode_id == 0 { tid } else { 0 };
        if let Some(ntbl) = cnode_table_ref(nt, ns.cnode_id) {
            return !same_object_as(&cap, &ntbl.get_raw(ns.index));
        }
    }
    true
}

/// Collect every MDB child slot of `slot` (seL4 `cteRevoke` loop condition).
pub fn mdb_children_of(tid: usize, slot: SlotRef) -> alloc::vec::Vec<SlotRef> {
    let st = if slot.cnode_id == 0 { tid } else { 0 };
    let mut out = alloc::vec::Vec::new();
    let mut next = cte_mdb(st, slot).map(|m| m.next()).unwrap_or(0);
    while next != 0 {
        let ns = cte_to_slot(next);
        let nt = if ns.cnode_id == 0 { tid } else { 0 };
        let ncap = ns.cap(nt);
        if ncap.is_null() { break; }
        if !slot_is_mdb_parent_of(tid, slot, ns) { break; }
        out.push(ns);
        next = cte_mdb(nt, ns).map(|m| m.next()).unwrap_or(0);
    }
    out
}

/// seL4 `deriveCap(slot, cap)`: returns `Err(lookup, RevokeFirst?)` or `None`
/// when the derived cap is a null cap (IllegalOperation).
pub fn derive_cap_checked(cap: Cap, owner_tid: usize, owner: SlotRef) -> Option<Cap> {
    match cap.cap_type() {
        captype::ZOMBIE => None,
        captype::IRQ_CONTROL => None,
        captype::UNTYPED => {
            if cte_has_children(owner_tid, owner) { return None; }
            return Some(cap);
        }
        // seL4 Arch_deriveCap: an unmapped PageTable/VSpace root cannot be
        // derived; frame caps derive as unmapped copies.
        captype::PAGE_TABLE | captype::PAGE_DIRECTORY | captype::PDPT | captype::VSPACE => {
            if !cap.page_table_is_mapped() && !cap.vspace_is_mapped() { None } else { Some(cap) }
        }
        captype::FRAME => Some(cap.frame_clear_mapping()),
        _ => Some(cap),
    }
}

/// seL4 `maskCapRights(mask, cap)`.
pub fn mask_cap_rights(mask: Rights, cap: Cap) -> Cap {
    match cap.cap_type() {
        captype::ENDPOINT => {
            let send = cap.ep_can_send() && mask.contains(Rights::WRITE);
            let recv = cap.ep_can_receive() && mask.contains(Rights::READ);
            let grant = cap.ep_can_grant() && mask.contains(Rights::GRANT);
            let gr = cap.ep_can_grant_reply() && mask.contains(Rights::GRANT_REPLY);
            let w0 = (cap.words[0] & !(0xf << 55))
                | ((send as u64) << 55) | ((recv as u64) << 56)
                | ((grant as u64) << 57) | ((gr as u64) << 58);
            Cap { words: [w0, cap.words[1]] }
        }
        captype::NOTIFICATION => {
            let send = cap.ep_can_send() & mask.contains(Rights::WRITE);
            let recv = cap.ep_can_receive() & mask.contains(Rights::READ);
            let w0 = (cap.words[0] & !((1u64 << 57) | (1u64 << 58)))
                | ((send as u64) << 57) | ((recv as u64) << 58);
            Cap { words: [w0, cap.words[1]] }
        }
        captype::FRAME => {
            // seL4 maskVMRights: kernel-only stays kernel-only; read requires
            // both the request and the cap to allow read; write requires
            // read+write on both.
            let req = mask;
            let vm = match cap.frame_vm_rights() {
                VM_RIGHTS_RW => if req.contains(Rights::READ) && req.contains(Rights::WRITE) { VM_RIGHTS_RW }
                    else if req.contains(Rights::READ) { VM_RIGHTS_READ } else { VM_RIGHTS_NONE },
                VM_RIGHTS_READ => if req.contains(Rights::READ) { VM_RIGHTS_READ } else { VM_RIGHTS_NONE },
                _ => VM_RIGHTS_NONE,
            };
            cap.frame_set_vm_rights(vm)
        }
        _ => cap,
    }
}

/// seL4 `updateCapData(preserve, newData, cap)`.
pub fn update_cap_data(preserve: bool, new_data: u64, cap: Cap) -> Cap {
    match cap.cap_type() {
        captype::ENDPOINT | captype::NOTIFICATION => {
            if !preserve && cap.badge_value() == 0 {
                cap.set_badge_value(new_data)
            } else {
                Cap::null()
            }
        }
        captype::CNODE => {
            let guard_size = (new_data & 0x3f) as u8;
            if guard_size as u32 + cap.cnode_radix() as u32 > 64 { return Cap::null(); }
            let guard = (new_data >> 6) & if guard_size >= 64 { u64::MAX } else { (1u64 << guard_size) - 1 };
            cap.cnode_set_guard(guard, guard_size)
        }
        captype::IO_SPACE => {
            // seL4 Arch_updateCapData (cap_io_space_cap): CapData layout for
            // x86_64 has 32 bits padding, then domainID(16), pciBus(8),
            // pciDev(5), pciFun(3). Only the master cap (PCIDevice == 0) can
            // be specialised, and only with a valid non-zero domain ID.
            let domain_id = ((new_data >> 32) & 0xffff) as u16;
            let bus = ((new_data >> 48) & 0xff) as u16;
            let dev = ((new_data >> 56) & 0x1f) as u16;
            let fun = ((new_data >> 61) & 0x7) as u16;
            let rid = ((bus << 8) | (dev << 3) | fun) as u16;
            if !preserve && cap.io_space_pci_device() == 0 && domain_id != 0 {
                cap.io_space_set_data(domain_id as u64, rid as u64)
            } else {
                Cap::null()
            }
        }
        _ => cap,
    }
}

/// True if `cap` is a valid CNode root cap.
pub fn is_valid_cnode(cap: &Cap) -> bool { cap.is_cnode() }

/// seL4 `isValidVTableRoot`: VSpace root cap with an ASID assigned.
pub fn is_valid_vspace(cap: &Cap) -> bool {
    match cap.cap_type() {
        captype::VSPACE => cap.vspace_is_mapped(),
        captype::PAGE_TABLE => cap.page_table_is_mapped(),
        _ => false,
    }
}
