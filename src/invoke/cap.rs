//! `op()` arms for the cap subsystem (moved verbatim from syscall.rs).

use crate::sched;
use crate::error::{ERR_DELETE_FIRST, ERR_FAILED_LOOKUP, ERR_INVALID_CAPABILITY, ERR_INVALID_STATE, ERR_MISSING_CAPABILITY, ERR_OUT_OF_MEMORY, ERR_RANGE_ERROR, ERR_REVOKED};
use crate::syscall::*;

pub(crate) fn dispatch(tid: usize, code: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> Option<u64> {
    let _ = a4;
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
                        (17, K::Root) => any || id == 0,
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
            // rdi = cap slot -> the object id behind it (Endpoint/SharedPage/etc).
            match  { sched::task_caps_mut(tid).get(a0 as usize) } {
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
                    | crate::cap::ObjKind::IrqHandler(x) => x,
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
                    ObjKind::Root => 16,
                    ObjKind::Ept(_) => 17,
                    ObjKind::Iommu(_) => 18,
                    ObjKind::PageTable(_) => 19,
                },
                None => 0,
            }
        }
        OP_CNODE_COPY => {
            // a0 = CNode cap slot, a1 = caller's source cap slot, a2 = dst slot
            // in the CNode, a3 = rights mask. Copies a (weakened) cap into the
            // CNode; the new cap is a child in the global derivation tree.
            let cnode_id = match  { sched::task_caps_mut(tid).get(a0 as usize) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::CNode(x) if c.rights.contains(crate::cap::Rights::WRITE) => x,
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                None => return Some(ERR_INVALID_CAPABILITY),
            };
            let src = match  { sched::task_caps_mut(tid).get(a1 as usize) } {
                Some(c) => c,
                None => return Some(ERR_INVALID_CAPABILITY),
            };
            let rights = crate::cap::Rights(a3 as u8);
            if !src.rights.contains(rights) || !src.rights.contains(crate::cap::Rights::GRANT) {
                return Some(ERR_MISSING_CAPABILITY);
            }
            match crate::object::cnode_table(cnode_id) {
                Some(t) => {
                    if t.mint_at(a2 as usize, src.kind, rights, src.badge, src.id) { 0 } else { ERR_DELETE_FIRST }
                }
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_CNODE_MINT => {
            // a0 = CNode cap slot, a1 = caller src cap slot, a2 = dst slot,
            // a3 = rights, a4 = badge override (0 keeps source badge).
            let cnode_id = match  { sched::task_caps_mut(tid).get(a0 as usize) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::CNode(x) if c.rights.contains(crate::cap::Rights::WRITE) => x,
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                None => return Some(ERR_INVALID_CAPABILITY),
            };
            let src = match  { sched::task_caps_mut(tid).get(a1 as usize) } {
                Some(c) => c,
                None => return Some(ERR_INVALID_CAPABILITY),
            };
            let rights = crate::cap::Rights(a3 as u8);
            let want_badge = a4;
            if !src.rights.contains(rights) || !src.rights.contains(crate::cap::Rights::GRANT) {
                return Some(ERR_MISSING_CAPABILITY);
            }
            let badge = if want_badge != 0 { want_badge } else { src.badge };
            match crate::object::cnode_table(cnode_id) {
                Some(t) => {
                    if t.mint_at(a2 as usize, src.kind, rights, badge, src.id) { 0 } else { ERR_DELETE_FIRST }
                }
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_CNODE_GET => {
            // a0 = CNode cap slot, a1 = slot in the CNode -> object id (or ERR_*).
            let cnode_id = match  { sched::task_caps_mut(tid).get(a0 as usize) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::CNode(x) if c.rights.contains(crate::cap::Rights::READ) => x,
                    _ => return Some(ERR_FAILED_LOOKUP),
                },
                None => return Some(ERR_FAILED_LOOKUP),
            };
            match crate::object::cnode_table(cnode_id) {
                Some(t) => match t.get(a1 as usize) {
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
                        | crate::cap::ObjKind::IrqHandler(x) => x,
                        crate::cap::ObjKind::Ept(x) => x,
                        crate::cap::ObjKind::Iommu(x) => x,
                        crate::cap::ObjKind::PageTable(x) => x,
                        crate::cap::ObjKind::ClockPage | crate::cap::ObjKind::Root => ERR_FAILED_LOOKUP,
                    },
                    None => ERR_FAILED_LOOKUP,
                },
                None => ERR_FAILED_LOOKUP,
            }
        }
        OP_CNODE_DELETE => {
            // a0 = CNode cap slot, a1 = slot in the CNode -> 0 if deleted.
            let cnode_id = match  { sched::task_caps_mut(tid).get(a0 as usize) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::CNode(x) if c.rights.contains(crate::cap::Rights::WRITE) => x,
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                None => return Some(ERR_INVALID_CAPABILITY),
            };
            match crate::object::cnode_table(cnode_id) {
                Some(t) => {
                    let id = t.cap_id_of(a1 as usize);
                    if id == 0 { return Some(ERR_FAILED_LOOKUP); }
                    if t.revoke_local(id) > 0 { 0 } else { ERR_FAILED_LOOKUP }
                }
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_CNODE_MOVE => {
            // a0 = CNode cap slot, a1 = src slot in the CNode, a2 = dst slot.
            let cnode_id = match  { sched::task_caps_mut(tid).get(a0 as usize) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::CNode(x) if c.rights.contains(crate::cap::Rights::WRITE) => x,
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                None => return Some(ERR_INVALID_CAPABILITY),
            };
            let ok = match crate::object::cnode_table(cnode_id) {
                Some(t) => t.move_cap(a1 as usize, a2 as usize),
                None => return Some(ERR_INVALID_CAPABILITY),
            };
            if ok { 0 } else { ERR_INVALID_STATE }
        }
        OP_CNODE_ROTATE => {
            // a0 = CNode cap slot, a1 = slot A in the CNode, a2 = slot B.
            let cnode_id = match  { sched::task_caps_mut(tid).get(a0 as usize) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::CNode(x) if c.rights.contains(crate::cap::Rights::WRITE) => x,
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                None => return Some(ERR_INVALID_CAPABILITY),
            };
            let ok = match crate::object::cnode_table(cnode_id) {
                Some(t) => t.rotate_caps(a1 as usize, a2 as usize),
                None => return Some(ERR_INVALID_CAPABILITY),
            };
            if ok { 0 } else { ERR_INVALID_STATE }
        }
        OP_CNODE_MUTATE => {
            // a0 = CNode cap slot, a1 = slot in the CNode, a2 = new rights,
            // a3 = new badge (0 keeps the current badge).
            let cnode_id = match  { sched::task_caps_mut(tid).get(a0 as usize) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::CNode(x) if c.rights.contains(crate::cap::Rights::WRITE) => x,
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                None => return Some(ERR_INVALID_CAPABILITY),
            };
            let rights = crate::cap::Rights(a2 as u8);
            let badge = a3;
            match crate::object::cnode_table(cnode_id) {
                Some(t) => {
                    let cur = match t.get(a1 as usize) {
                        Some(c) => c,
                        None => return Some(ERR_INVALID_CAPABILITY),
                    };
                    let nb = if badge == 0 { cur.badge } else { badge };
                    if t.mutate_cap(a1 as usize, rights, nb) { 0 } else { ERR_INVALID_STATE }
                }
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_CNODE_SET_GUARD => {
            // a0 = CNode cap slot, a1 = guard word, a2 = guard depth (0..=63,
            // 0 disables the guard). Requires WRITE on the CNode cap.
            let cnode_id = match sched::task_caps(tid).get(a0 as usize) {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::CNode(x) if c.rights.contains(crate::cap::Rights::WRITE) => x,
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                None => return Some(ERR_INVALID_CAPABILITY),
            };
            let depth = a2;
            if depth > 31 { return Some(ERR_RANGE_ERROR); }
            let guard = if depth == 0 { 0 } else { a1 & ((1u64 << (32 - depth)) - 1) };
            match crate::object::cnode_table(cnode_id) {
                Some(t) => { t.guard = guard; t.guard_depth = depth as u8; 0 }
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_CNODE_REVOKE => {
            // a0 = CNode cap slot, a1 = slot in the CNode: revoke that cap and its
            // derivation subtree across all tables (seL4 CNode_Revoke).
            let cnode_id = match  { sched::task_caps_mut(tid).get(a0 as usize) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::CNode(x) if c.rights.contains(crate::cap::Rights::WRITE) => x,
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                None => return Some(ERR_INVALID_CAPABILITY),
            };
            let id = match crate::object::cnode_table(cnode_id) {
                Some(t) => t.cap_id_of(a1 as usize),
                None => return Some(ERR_INVALID_CAPABILITY),
            };
            if id == 0 { return Some(ERR_FAILED_LOOKUP); }
            let n = crate::object::revoke_cap_subtree(id);
            if n == 0 { ERR_REVOKED } else { n as u64 }
        }
        _ => return None,
    })
}
