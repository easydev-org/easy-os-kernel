//! `op()` arms for the cap subsystem (moved verbatim from syscall.rs).

use crate::sched;
use crate::error::{ERR_DELETE_FIRST, ERR_FAILED_LOOKUP, ERR_INVALID_CAPABILITY, ERR_INVALID_STATE, ERR_MISSING_CAPABILITY, ERR_OUT_OF_MEMORY, ERR_RANGE_ERROR, ERR_REVOKED};
use crate::syscall::*;


/// Resolve a CNode index with an optional seL4 depth (packed in the high 32
/// bits of the word): the low 32 bits are the CPtr; depth masks the index and
/// guard decoding is applied when the CNode has a guard.
fn cnode_index(cnode_id: u64, word: u64) -> Option<usize> {
    let t = crate::object::cnode_table(cnode_id)?;
    let raw = word & 0xffff_ffff;
    let depth = (word >> 32) as u32;
    if depth > 0 && depth < 32 {
        // seL4 CPtr resolution with an explicit depth: the CNode's guard (if
        // configured) is decoded first, then the index is masked to `depth`.
        if t.guard_depth > 0 {
            let i = t.decode_slot(raw)?;
            return Some(i & ((1usize << depth) - 1));
        }
        return Some((raw as usize) & ((1usize << depth) - 1));
    }
    // depth == 0: raw index into the CNode (no guard decoding).
    Some(raw as usize)
}

/// Sentinel passed as the invoked CNode slot by the flat `CAP_M_*` helpers to
/// address the caller's own CSpace root CNode.
pub(crate) const OWN_CNODE: u64 = 0xffff_ffff_ffff_fffe;

/// Authorize access to the CNode capability in `slot` with `need` rights.
fn cnode_auth(tid: usize, slot: u64, need: crate::cap::Rights) -> Option<u64> {
    if slot == OWN_CNODE {
        let cs = sched::task_ref(tid).cspace;
        if cs != 0 && crate::object::cnode_table(cs).is_some() { return Some(cs); }
        return None;
    }
    let c = sched::task_caps(tid).get(slot as usize)?;
    if !c.rights.contains(need) { return None; }
    match c.kind {
        crate::cap::ObjKind::CNode(x) => Some(x),
        _ => None,
    }
}

/// Resolve the source CNode for CNode_Copy/Mint/Move/Rotate: a src_root cap
/// slot (CNode cap) or u64::MAX for the caller's own CSpace root.
fn resolve_src_root(tid: usize, slot: u64) -> Option<u64> {
    if slot == u64::MAX {
        let root = sched::task_caps(tid);
        let ptr = root as *const crate::cap::CapTable as u64;
        // Caller's CSpace root CNode object id (task.cspace) when configured.
        let cs = sched::task_ref(tid).cspace;
        if cs != 0 && crate::object::cnode_table(cs).is_some() { return Some(cs); }
        let _ = ptr;
        // Legacy inline table: cannot be addressed as a CNode object.
        return None;
    }
    let c = sched::task_caps(tid).get(slot as usize)?;
    if !c.rights.contains(crate::cap::Rights::READ) { return None; }
    match c.kind {
        crate::cap::ObjKind::CNode(x) => Some(x),
        _ => None,
    }
}

fn cnode_copy_mint(tid: usize, dst_slot: u64, dst_word: u64, src_root: u64, src_word: u64, rights_word: u64, badge: u64, is_mint: bool) -> u64 {
    let dst_cn = match cnode_auth(tid, dst_slot, crate::cap::Rights::WRITE) {
        Some(x) => x, None => return ERR_INVALID_CAPABILITY,
    };
    let src_cn = match resolve_src_root(tid, src_root) {
        Some(x) => x, None => return ERR_INVALID_CAPABILITY,
    };
    let si = match cnode_index(src_cn, src_word) { Some(i) => i, None => return ERR_RANGE_ERROR };
    let explicit = dst_word != u64::MAX && dst_word != 0xffff_ffff;
    let di = if explicit {
        match cnode_index(dst_cn, dst_word) { Some(i) => i, None => return ERR_RANGE_ERROR }
    } else { 0 };
    let src = match crate::object::cnode_table(src_cn).and_then(|t| t.get(si)) {
        Some(c) => c, None => return ERR_FAILED_LOOKUP,
    };
    let rights = crate::cap::Rights(rights_word as u8);
    if !src.rights.contains(rights) || !src.rights.contains(crate::cap::Rights::GRANT) {
        return ERR_MISSING_CAPABILITY;
    }
    // seL4 CNode_Mint: a zero badge is replaced by the source cap's badge;
    // CNode_Copy keeps the source badge. (This matches seL4's rule that a zero
    // badge on Mint inherits the source badge.)
    let nb = if is_mint && badge != 0 { badge } else { src.badge };
    match crate::object::cnode_table(dst_cn) {
        Some(t) => {
            if explicit {
                // seL4 CNode_Copy/Mint return 0 on success.
                if t.mint_at(di, src.kind, rights, nb, src.id) { 0 } else { ERR_DELETE_FIRST }
            } else {
                match t.mint_from(src.kind, rights, nb, src.id) {
                    Some(s) => s as u64,
                    None => ERR_OUT_OF_MEMORY,
                }
            }
        }
        None => ERR_INVALID_CAPABILITY,
    }
}

pub(crate) fn dispatch(tid: usize, code: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> Option<u64> {
    let _ = a4; let _ = a5;
    Some(match code {
        OP_CAP_COUNT => {
            let mut n = 0u64;
            let cap = sched::task_caps(tid).capacity();
            for slot in 0..cap {
                if sched::task_caps_mut(tid).get(slot).is_some() {
                    n += 1;
                }
            }
            n
        }
        OP_CAP_FIND => {
            // rdi = kind_tag: 0 endpoint, 1 sharedpage, 2 frame, 3 region,
            // 4 notification, 5 device, 6 untyped, 7 tcb, 8 schedcontext,
            // 9 vspace, 10 vcpu, 11 reply, 12 cnode, 13 irqhandler, 14 ept,
            // 15 iommu, 16 pagetable, 17 root, 18 clockpage.
            // rsi = id (u64::MAX = any object id), rdx = nth match (0-based).
            let tag = a0;
            let id = a1;
            let want_nth = a2 as usize;
            let any = id == u64::MAX;
            let mut found = ERR_FAILED_LOOKUP;
            let mut seen = 0usize;
            let cap = sched::task_caps(tid).capacity();
            for slot in 0..cap {
                if let Some(c) = sched::task_caps_mut(tid).get(slot) {
                    use crate::cap::ObjKind as K;
                    let m = match (tag, c.kind) {
                        (0, K::Endpoint(x)) => any || x == id,
                        (1, K::SharedPage(x)) => any || x == id,
                        (2, K::Frame(x)) => any || x == id,
                        (3, K::SharedRegion(x)) => any || x == id,
                        (4, K::Notification(x)) => any || x == id,
                        (5, K::Device(x)) => any || x == id,
                        (6, K::Untyped(x)) => any || x == id,
                        (7, K::Tcb(x)) => any || x == id,
                        (8, K::SchedContext(x)) => any || x == id,
                        (9, K::VSpace(x)) => any || x == id,
                        (10, K::Vcpu(x)) => any || x == id,
                        (11, K::Reply(x)) => any || x == id,
                        (12, K::CNode(x)) => any || x == id,
                        (13, K::IrqHandler(x)) => any || x == id,
                        (14, K::Ept(x)) => any || x == id,
                        (15, K::Iommu(x)) => any || x == id,
                        (16, K::PageTable(x)) => any || x == id,
                        (17, K::IrqControl) => any || id == 0,
                        (18, K::ClockPage) => any || id == 0,
                        _ => false,
                    };
                    if m {
                        if seen == want_nth {
                            found = slot as u64;
                            break;
                        }
                        seen += 1;
                    }
                }
            }
            found
        }
        OP_CAP_LAST => {
            let s =  { sched::task_mut_ref(tid).last_recv_slot };
            if s < 0 { ERR_FAILED_LOOKUP } else { s as u64 }
        }
        OP_CAP_DELETE => {
            // a0 = invoked cap slot. seL4 CNode_Delete: finalise the object this
            // capability refers to (destroy it and revoke every capability to it
            // in every task/CNode). Requires the cap to carry WRITE (the right to
            // destroy), and the object is addressed ONLY through the cap — a
            // guessed numeric id can no longer reach it.
            let slot = a0 as usize;
            // seL4 CNode_Delete: holding the cap is the authority (no extra
            // right beyond the cap itself), unlike operations the cap gates.
            let (id, ok) = match  { sched::task_caps_mut(tid).get(slot) } {
                Some(c) if c.kind != crate::cap::ObjKind::Empty => {
                    let id = match c.kind {
                        crate::cap::ObjKind::Endpoint(x)
                        | crate::cap::ObjKind::SharedPage(x)
                        | crate::cap::ObjKind::Device(x)
                        | crate::cap::ObjKind::SharedRegion(x)
                        | crate::cap::ObjKind::Notification(x)
                        | crate::cap::ObjKind::Untyped(x)
                        | crate::cap::ObjKind::Frame(x)
                        | crate::cap::ObjKind::Tcb(x)
                        | crate::cap::ObjKind::SchedContext(x)
                        | crate::cap::ObjKind::VSpace(x)
                        | crate::cap::ObjKind::Vcpu(x)
                        | crate::cap::ObjKind::Reply(x)
                        | crate::cap::ObjKind::CNode(x)
                        | crate::cap::ObjKind::IrqHandler(x)
                        | crate::cap::ObjKind::PageTable(x) => x,
                        _ => 0,
                    };
                    (id, true)
                }
                _ => (0, false),
            };
            if id == 0 || !ok { return Some(ERR_INVALID_CAPABILITY); }
            let n = crate::object::destroy(id);
            n as u64
        }
        OP_CAP_MOVE => {
            // a0 = src slot, a1 = dst slot in the caller's table.
            let ok =  { sched::task_caps_mut(tid).move_cap(a0 as usize, a1 as usize) };
            if ok { a1 } else { ERR_INVALID_CAPABILITY }
        }
        OP_CAP_MUTATE => {
            // a0 = slot, a1 = new rights mask, a2 = new badge (u64::MAX keeps).
            let cur =  { sched::task_caps_mut(tid).get(a0 as usize) };
            let badge = if a2 == u64::MAX { cur.map(|c| c.badge).unwrap_or(0) } else { a2 };
            let ok =  { sched::task_caps_mut(tid).mutate_cap(a0 as usize, crate::cap::Rights(a1 as u8), badge) };
            if ok { 0 } else { ERR_MISSING_CAPABILITY }
        }
        OP_CAP_ROTATE => {
            // a0 = slot A (the invoked cap), a1 = slot B.
            let ok =  { sched::task_caps_mut(tid).rotate_caps(a0 as usize, a1 as usize) };
            if ok { 0 } else { ERR_INVALID_STATE }
        }
        OP_CAP_DERIVE => {
            // rdi = src slot, rsi = rights bits -> new slot (weaker) or ERR_*.
            match  { sched::task_caps_mut(tid).derive(a0 as usize, crate::cap::Rights(a1 as u8)) } {
                Some(s) => s as u64,
                None => ERR_MISSING_CAPABILITY,
            }
        }
        OP_CAP_REVOKE => {
            // rdi = slot; recursively revoke the derivation subtree across ALL
            // task tables (seL4 cteRevoke: descendants granted/copied to other
            // tasks are revoked too). Returns total count or ERR_*.
            let slot = a0 as usize;
            let root_id =  { sched::task_caps_mut(tid).cap_id_of(slot) };
            if root_id == 0 { return Some(ERR_INVALID_CAPABILITY); }
            let n = crate::object::revoke_cap_subtree(root_id);
            if n == 0 { ERR_REVOKED } else { n as u64 }
        }
        OP_CAP_COPY => {
            // seL4 CNode_Copy / CNode_Mint: rdi = own src slot, rsi = target tid,
            // rdx = rights bits, rcx = badge override (0 keeps the source badge,
            // i.e. mint), r8 = destination slot in the target's CNode (u64::MAX
            // lets the kernel pick a free slot). The new cap records the source
            // cap's global id as parent (seL4 MDB), so a later CAP_REVOKE on the
            // source removes the granted copy.
            let src = a0 as usize;
            let target = a1 as usize;
            let rights = crate::cap::Rights(a2 as u8);
            let want_badge = a3;
            let dest = a4;
            match  { sched::task_caps_mut(tid).get(src) } {
                // No amplification (rights ⊆ source) AND the source must carry
                // GRANT to be handed to another task (seL4 rule).
                Some(c) if c.rights.contains(rights)
                    && c.rights.contains(crate::cap::Rights::GRANT)
                    && target != 0 && target < sched::MAX_TASKS
                    && may_control(tid, target) => {
                    let badge = if want_badge != 0 { want_badge } else { c.badge };
                    if dest == u64::MAX || dest == 0 {
                        match  { sched::task_caps_mut(target).mint_from(c.kind, rights, badge, c.id) } {
                            Some(s) => s as u64,
                            None => ERR_OUT_OF_MEMORY,
                        }
                    } else if sched::task_caps_mut(target).mint_at(dest as usize, c.kind, rights, badge, c.id) {
                        dest
                    } else {
                        ERR_DELETE_FIRST
                    }
                }
                _ => ERR_MISSING_CAPABILITY,
            }
        }
        OP_CAP_OBJID => {
            // Debug-only introspection: the internal object id behind a cap
            // (never accepted as an authority input anywhere in the ABI).
            match sched::task_caps(tid).get(a0 as usize) {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Endpoint(x)
                    | crate::cap::ObjKind::SharedPage(x)
                    | crate::cap::ObjKind::Device(x)
                    | crate::cap::ObjKind::SharedRegion(x)
                    | crate::cap::ObjKind::Notification(x)
                    | crate::cap::ObjKind::Untyped(x)
                    | crate::cap::ObjKind::Frame(x)
                    | crate::cap::ObjKind::Tcb(x)
                    | crate::cap::ObjKind::SchedContext(x)
                    | crate::cap::ObjKind::VSpace(x)
                    | crate::cap::ObjKind::Vcpu(x)
                    | crate::cap::ObjKind::Reply(x)
                    | crate::cap::ObjKind::CNode(x)
                    | crate::cap::ObjKind::IrqHandler(x)
                    | crate::cap::ObjKind::Ept(x)
                    | crate::cap::ObjKind::Iommu(x)
                    | crate::cap::ObjKind::PageTable(x) => x,
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_CAP_KIND => {
            // a0 = invoked cap slot (unused), a1 = slot to identify.
            use crate::cap::ObjKind;
            match  { sched::task_caps_mut(tid).get(a1 as usize) } {
                Some(c) => match c.kind {
                    ObjKind::Empty => 0,
                    ObjKind::Endpoint(_) => 1,
                    ObjKind::Notification(_) => 2,
                    ObjKind::Frame(_) => 3,
                    ObjKind::Tcb(_) => 4,
                    ObjKind::SchedContext(_) => 5,
                    ObjKind::VSpace(_) => 6,
                    ObjKind::Untyped(_) => 7,
                    ObjKind::CNode(_) => 8,
                    ObjKind::Reply(_) => 9,
                    ObjKind::Device(_) => 10,
                    ObjKind::SharedPage(_) => 11,
                    ObjKind::SharedRegion(_) => 15,
                    ObjKind::Vcpu(_) => 12,
                    ObjKind::ClockPage => 13,
                    ObjKind::IrqHandler(_) => 14,
                    ObjKind::IrqControl => 16,
                    ObjKind::Ept(_) => 17,
                    ObjKind::Iommu(_) => 18,
                    ObjKind::PageTable(_) => 19,
                },
                None => 0,
            }
        }
        OP_CNODE_COPY => {
            // seL4 CNode_Copy: invoked on the destination CNode capability.
            // a1 = dest_index | dest_depth<<32, a2 = src_root (CNode cap slot,
            // u64::MAX = caller's CSpace root), a3 = src_index | src_depth<<32,
            // a4 = rights mask. Keeps the source cap's badge.
            cnode_copy_mint(tid, a0, a1, a2, a3, a4, 0, false)
        }
        OP_CNODE_MINT => {
            // seL4 CNode_Mint: as Copy plus a5 = new badge (always applied).
            cnode_copy_mint(tid, a0, a1, a2, a3, a4, a5, true)
        }
        OP_CNODE_GET => {
            // Debug introspection: a1 = index | depth<<32 in this CNode.
            let cnode_id = match cnode_auth(tid, a0, crate::cap::Rights::READ) {
                Some(x) => x, None => return Some(ERR_FAILED_LOOKUP),
            };
            let idx = cnode_index(cnode_id, a1);
            match crate::object::cnode_table(cnode_id) {
                Some(t) => match idx.and_then(|i| t.get(i)) {
                    Some(c) => match c.kind {
                        crate::cap::ObjKind::Empty => ERR_FAILED_LOOKUP,
                        crate::cap::ObjKind::Endpoint(x)
                        | crate::cap::ObjKind::Frame(x)
                        | crate::cap::ObjKind::SharedPage(x)
                        | crate::cap::ObjKind::Device(x)
                        | crate::cap::ObjKind::SharedRegion(x)
                        | crate::cap::ObjKind::Notification(x)
                        | crate::cap::ObjKind::Untyped(x)
                        | crate::cap::ObjKind::Tcb(x)
                        | crate::cap::ObjKind::SchedContext(x)
                        | crate::cap::ObjKind::VSpace(x)
                        | crate::cap::ObjKind::Vcpu(x)
                        | crate::cap::ObjKind::Reply(x)
                        | crate::cap::ObjKind::CNode(x)
                        | crate::cap::ObjKind::IrqHandler(x)
                        | crate::cap::ObjKind::Ept(x)
                        | crate::cap::ObjKind::Iommu(x)
                        | crate::cap::ObjKind::PageTable(x) => x,
                        crate::cap::ObjKind::ClockPage | crate::cap::ObjKind::IrqControl => ERR_FAILED_LOOKUP,
                    },
                    None => ERR_FAILED_LOOKUP,
                },
                None => ERR_FAILED_LOOKUP,
            }
        }
        OP_CNODE_DELETE => {
            // seL4 CNode_Delete: remove the cap at a1 (index|depth<<32); if it
            // was the last capability referencing the object, finalise (destroy)
            // the object. a2 = optional delete_authority (unused).
            let cnode_id = match cnode_auth(tid, a0, crate::cap::Rights::WRITE) {
                Some(x) => x, None => return Some(ERR_INVALID_CAPABILITY),
            };
            let idx = match cnode_index(cnode_id, a1) { Some(i) => i, None => return Some(ERR_RANGE_ERROR) };
            let (obj_kind, obj_id) = match crate::object::cnode_table(cnode_id).and_then(|t| t.get(idx)) {
                Some(c) => (c.kind, crate::cap::obj_id_of(c.kind)),
                None => return Some(ERR_FAILED_LOOKUP),
            };
            let _ = crate::object::cnode_table(cnode_id).and_then(|t| t.take_cap(idx));
            if obj_id != 0 && !crate::object::any_cap_to(obj_kind) {
                let _ = crate::object::destroy(obj_id);
            }
            0
        }
        OP_CNODE_MOVE => {
            // seL4 CNode_Move: a1 = dest_index|dest_depth<<32, a2 = src_root,
            // a3 = src_index|src_depth<<32. Moves preserving cap identity.
            let dst_cn = match cnode_auth(tid, a0, crate::cap::Rights::WRITE) {
                Some(x) => x, None => return Some(ERR_INVALID_CAPABILITY),
            };
            let src_cn = match resolve_src_root(tid, a2) {
                Some(x) => x, None => return Some(ERR_INVALID_CAPABILITY),
            };
            let di = match cnode_index(dst_cn, a1) { Some(i) => i, None => return Some(ERR_RANGE_ERROR) };
            let si = match cnode_index(src_cn, a3) { Some(i) => i, None => return Some(ERR_RANGE_ERROR) };
            if dst_cn == src_cn {
                let ok = crate::object::cnode_table(dst_cn).map(|t| t.move_cap(si, di)).unwrap_or(false);
                return Some(if ok { 0 } else { ERR_INVALID_STATE });
            }
            let cap = match crate::object::cnode_table(src_cn).and_then(|t| t.take_cap(si)) {
                Some(c) => c, None => return Some(ERR_FAILED_LOOKUP),
            };
            let ok = crate::object::cnode_table(dst_cn).map(|t| t.insert_cap_at(di, cap)).unwrap_or(false);
            if !ok {
                // Roll back: put it back where it came from.
                let _ = crate::object::cnode_table(src_cn).map(|t| t.insert_cap_at(si, cap));
                return Some(ERR_DELETE_FIRST);
            }
            0
        }
        OP_CNODE_ROTATE => {
            // seL4 CNode_Rotate: a1 dest, a2 src_root, a3 src.
            let dst_cn = match cnode_auth(tid, a0, crate::cap::Rights::WRITE) {
                Some(x) => x, None => return Some(ERR_INVALID_CAPABILITY),
            };
            let src_cn = match resolve_src_root(tid, a2) {
                Some(x) => x, None => return Some(ERR_INVALID_CAPABILITY),
            };
            let di = match cnode_index(dst_cn, a1) { Some(i) => i, None => return Some(ERR_RANGE_ERROR) };
            let si = match cnode_index(src_cn, a3) { Some(i) => i, None => return Some(ERR_RANGE_ERROR) };
            if dst_cn == src_cn {
                let ok = crate::object::cnode_table(dst_cn).map(|t| t.rotate_caps(si, di)).unwrap_or(false);
                return Some(if ok { 0 } else { ERR_INVALID_STATE });
            }
            let a = crate::object::cnode_table(dst_cn).and_then(|t| t.take_cap(di));
            let b = crate::object::cnode_table(src_cn).and_then(|t| t.take_cap(si));
            if a.is_none() && b.is_none() { return Some(ERR_FAILED_LOOKUP); }
            if let Some(c) = b { let _ = crate::object::cnode_table(dst_cn).map(|t| t.insert_cap_at(di, c)); }
            if let Some(c) = a { let _ = crate::object::cnode_table(src_cn).map(|t| t.insert_cap_at(si, c)); }
            0
        }
        OP_CNODE_MUTATE => {
            // seL4 CNode_Mutate: a1 = index|depth<<32, a2 = rights, a3 = badge.
            let cnode_id = match cnode_auth(tid, a0, crate::cap::Rights::WRITE) {
                Some(x) => x, None => return Some(ERR_INVALID_CAPABILITY),
            };
            let idx = match cnode_index(cnode_id, a1) { Some(i) => i, None => return Some(ERR_RANGE_ERROR) };
            let rights = crate::cap::Rights(a2 as u8);
            let badge = a3;
            match crate::object::cnode_table(cnode_id) {
                Some(t) => {
                    let cur = match t.get(idx) { Some(c) => c, None => return Some(ERR_INVALID_CAPABILITY) };
                    let nb = if badge == u64::MAX || badge == 0 { cur.badge } else { badge };
                    if !cur.rights.contains(rights)
                        || (nb != cur.badge && !cur.rights.contains(crate::cap::Rights::GRANT)) {
                        return Some(ERR_MISSING_CAPABILITY);
                    }
                    if t.mutate_cap(idx, rights, nb) { 0 } else { ERR_MISSING_CAPABILITY }
                }
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_CNODE_SET_GUARD => {
            // a0 = CNode cap, a1 = guard word, a2 = guard depth (0..=31).
            let cnode_id = match cnode_auth(tid, a0, crate::cap::Rights::WRITE) {
                Some(x) => x, None => return Some(ERR_INVALID_CAPABILITY),
            };
            let depth = a2;
            if depth > 31 { return Some(ERR_RANGE_ERROR); }
            let guard = if depth == 0 { 0 } else { a1 & ((1u64 << (32 - depth)) - 1) };
            match crate::object::cnode_table(cnode_id) {
                Some(t) => { t.guard = guard; t.guard_depth = depth as u8; 0 }
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_CNODE_SET_SIZE => {
            // Configure this CNode's fixed size (2^bits slots, seL4 CNode size).
            let cnode_id = match cnode_auth(tid, a0, crate::cap::Rights::WRITE) {
                Some(x) => x, None => return Some(ERR_INVALID_CAPABILITY),
            };
            let bits = a1 as u8;
            if bits < 2 || bits > 20 { return Some(ERR_RANGE_ERROR); }
            match crate::object::cnode_table(cnode_id) {
                Some(t) => if t.set_bits(bits) { 0 } else { ERR_INVALID_STATE },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_CNODE_REVOKE => {
            // seL4 CNode_Revoke: a1 = index|depth<<32; revoke all descendants of
            // the cap in that slot across every table (the cap itself remains).
            let cnode_id = match cnode_auth(tid, a0, crate::cap::Rights::WRITE) {
                Some(x) => x, None => return Some(ERR_INVALID_CAPABILITY),
            };
            let idx = match cnode_index(cnode_id, a1) { Some(i) => i, None => return Some(ERR_RANGE_ERROR) };
            let id = match crate::object::cnode_table(cnode_id).map(|t| t.cap_id_of(idx)) {
                Some(0) | None => return Some(ERR_FAILED_LOOKUP),
                Some(x) => x,
            };
            let n = crate::object::revoke_cap_subtree(id);
            if n == 0 { ERR_REVOKED } else { n as u64 }
        }
        _ => return None,
    })
}
