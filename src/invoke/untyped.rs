//! `op()` arms for the untyped subsystem (moved verbatim from syscall.rs).

use crate::sched;
use crate::syscall::*;
use crate::error::{is_err, ERR_DELETE_FIRST, ERR_FAILED_LOOKUP, ERR_INVALID_CAPABILITY, ERR_MISSING_CAPABILITY, ERR_OUT_OF_MEMORY, ERR_RANGE_ERROR};

pub(crate) fn dispatch(tid: usize, code: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> Option<u64> {
    let _ = a4;
    Some(match code {
        OP_UNTYPED_RETYPE => {
            // rdi = untyped cap slot, rsi = byte offset, rdx = type
            // (0 = Frame, 1 = TCB, 2 = SchedContext, 3 = VSpace, 4 = Endpoint,
            // 5 = Notification, 6 = Reply, 7 = CNode, 8 = SharedPage,
            // 9 = IrqHandler, 10 = Ept, 11 = Iommu, 12 = PageTable).
            // a3 = frame size in bytes (0 => 4 KiB), a4 = object count
            // (0 or 1 = one object). All-or-nothing batch.
            let slot = a0 as usize;
            let off = a1;
            let ty = a2;
            let fsize = match a3 {
                0 => crate::object::FRAME_SIZE_SMALL,
                v => v,
            };
            let count = if a4 == 0 { 1 } else { a4 };
            if count == 0 || count as usize > crate::cap::MAX_CAP_SLOTS { return Some(ERR_RANGE_ERROR); }
            let stride: u64 = match ty {
                1 => crate::object::FRAME_SIZE_SMALL + crate::sched::KSTACK as u64,
                _ => fsize.max(crate::object::FRAME_SIZE_SMALL),
            };
            let uid = match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Untyped(uid) => uid,
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_MISSING_CAPABILITY),
            };
            if count > 1 {
                let (base, len) = match crate::object::untyped_info(uid) {
                    Some(v) => v,
                    None => return Some(ERR_FAILED_LOOKUP),
                };
                let _ = base;
                let total = match stride.checked_mul(count) {
                    Some(t) => t,
                    None => return Some(ERR_RANGE_ERROR),
                };
                let end = match off.checked_add(total) {
                    Some(e) => e,
                    None => return Some(ERR_RANGE_ERROR),
                };
                if end > len { return Some(ERR_RANGE_ERROR); }
            }
            use crate::cap::Rights;
            // seL4 Untyped_Retype installs the new caps into a contiguous
            // destination range; reserve N contiguous free slots up front.
            let reserved = if count > 1 {
                match  { sched::task_mut_ref(tid).caps.find_contiguous(count as usize) } {
                    Some(s0) => Some(s0),
                    None => return Some(ERR_OUT_OF_MEMORY),
                }
            } else { None };
            let mut first = reserved.map(|s0| s0 as u64).unwrap_or(ERR_OUT_OF_MEMORY);
            for k in 0..count {
                let cur_off = match stride.checked_mul(k).and_then(|v| off.checked_add(v)) {
                    Some(v) => v,
                    None => return Some(if is_err(first) { first } else { first }),
                };
                let carved = match ty {
                    1 => crate::object::untyped_retype_tcb(uid, cur_off)
                        .map(|id| (id, crate::cap::ObjKind::Tcb(id))),
                    2 => crate::object::untyped_retype_sched_context(uid, cur_off)
                        .map(|id| (id, crate::cap::ObjKind::SchedContext(id))),
                    3 => crate::object::untyped_retype_vspace(uid, cur_off)
                        .map(|id| (id, crate::cap::ObjKind::VSpace(id))),
                    4 => crate::object::untyped_retype_ep_notif(uid, cur_off, crate::object::ObjType::Endpoint)
                        .map(|id| (id, crate::cap::ObjKind::Endpoint(id))),
                    5 => crate::object::untyped_retype_ep_notif(uid, cur_off, crate::object::ObjType::Notification)
                        .map(|id| (id, crate::cap::ObjKind::Notification(id))),
                    6 => crate::object::untyped_retype_ep_notif(uid, cur_off, crate::object::ObjType::Reply)
                        .map(|id| (id, crate::cap::ObjKind::Reply(id))),
                    7 => crate::object::untyped_retype_ep_notif(uid, cur_off, crate::object::ObjType::CNode)
                        .map(|id| (id, crate::cap::ObjKind::CNode(id))),
                    8 => crate::object::untyped_retype_ep_notif(uid, cur_off, crate::object::ObjType::SharedPage)
                        .map(|id| (id, crate::cap::ObjKind::SharedPage(id))),
                    9 => crate::object::untyped_retype_ep_notif(uid, cur_off, crate::object::ObjType::IrqHandler)
                        .map(|id| (id, crate::cap::ObjKind::IrqHandler(id))),
                    10 => crate::object::untyped_retype_ept(uid, cur_off)
                        .map(|id| (id, crate::cap::ObjKind::Ept(id))),
                    11 => crate::object::untyped_retype_iommu(uid, cur_off)
                        .map(|id| (id, crate::cap::ObjKind::Iommu(id))),
                    12 => crate::object::untyped_retype_pagetable(uid, cur_off)
                        .map(|id| (id, crate::cap::ObjKind::PageTable(id))),
                    _ => crate::object::untyped_retype_frame_sized(uid, cur_off, fsize)
                        .map(|id| (id, crate::cap::ObjKind::Frame(id))),
                };
                match carved {
                    Some((_id, kind)) => {
                        let r = Rights::ALL;
                        if let Some(s0) = reserved {
                            let ok =  { sched::task_mut_ref(tid).caps.mint_at(s0 + k as usize, kind, r, 0, 0) };
                            if !ok {
                                for j in 0..k {
                                     { sched::task_mut_ref(tid).caps.revoke_local(
                                        sched::task_mut_ref(tid).caps.cap_id_of(s0 + j as usize)); }
                                }
                                return Some(ERR_DELETE_FIRST);
                            }
                            if is_err(first) { first = s0 as u64; }
                        } else {
                            match  { sched::task_mut_ref(tid).caps.mint(kind, r, 0) } {
                                Some(s) => { if is_err(first) { first = s as u64; } }
                                None => return Some(if is_err(first) { ERR_OUT_OF_MEMORY } else { first }),
                            }
                        }
                    }
                    None => {
                        if let Some(s0) = reserved {
                            for j in 0..k {
                                 { sched::task_mut_ref(tid).caps.revoke_local(
                                    sched::task_mut_ref(tid).caps.cap_id_of(s0 + j as usize)); }
                            }
                            return Some(ERR_RANGE_ERROR);
                        }
                        return Some(if is_err(first) { ERR_RANGE_ERROR } else { first });
                    }
                }
            }
            first
        }
        OP_UNTYPED_SPLIT => {
            // rdi = parent untyped cap, rsi = offset, rdx = pages. Carve a child
            // Untyped node (hierarchical retype); install its cap in the caller.
            match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Untyped(uid) => {
                        match crate::object::untyped_split(uid, a1, a2 as usize) {
                            Some(child) => match  {
                                sched::task_mut_ref(tid).caps.mint(
                                    crate::cap::ObjKind::Untyped(child),
                                    crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT,
                                    0,
                                )
                            } {
                                Some(s) => s as u64,
                                None => ERR_RANGE_ERROR,
                            },
                            None => ERR_RANGE_ERROR,
                        }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_UNTYPED_REVOKE => {
            // a0 = untyped cap slot (needs WRITE). Destroy every object retyped
            // from this untyped and clear its bitmap pages; returns the count.
            let slot = a0 as usize;
            let uid = match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Untyped(uid) => uid,
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            crate::object::untyped_revoke(uid) as u64
        }
        _ => return None,
    })
}
