//! `op()` arms for the untyped subsystem (moved verbatim from syscall.rs).

use crate::sched;
use crate::syscall::*;
use crate::error::{is_err, ERR_DELETE_FIRST, ERR_FAILED_LOOKUP, ERR_INVALID_CAPABILITY, ERR_MISSING_CAPABILITY, ERR_OUT_OF_MEMORY, ERR_RANGE_ERROR, ERR_ALIGNMENT_ERROR};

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
            let uid = match  { sched::task_caps_mut(tid).get(slot) } {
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
                match  { sched::task_caps_mut(tid).find_contiguous(count as usize) } {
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
                            let ok =  { sched::task_caps_mut(tid).mint_at(s0 + k as usize, kind, r, 0, 0) };
                            if !ok {
                                for j in 0..k {
                                     { sched::task_caps_mut(tid).revoke_local(
                                        sched::task_caps_mut(tid).cap_id_of(s0 + j as usize)); }
                                }
                                return Some(ERR_DELETE_FIRST);
                            }
                            if is_err(first) { first = s0 as u64; }
                        } else {
                            match  { sched::task_caps_mut(tid).mint(kind, r, 0) } {
                                Some(s) => { if is_err(first) { first = s as u64; } }
                                None => return Some(if is_err(first) { ERR_OUT_OF_MEMORY } else { first }),
                            }
                        }
                    }
                    None => {
                        if let Some(s0) = reserved {
                            for j in 0..k {
                                 { sched::task_caps_mut(tid).revoke_local(
                                    sched::task_caps_mut(tid).cap_id_of(s0 + j as usize)); }
                            }
                            return Some(ERR_RANGE_ERROR);
                        }
                        return Some(if is_err(first) { ERR_RANGE_ERROR } else { first });
                    }
                }
            }
            first
        }
        OP_UNTYPED_RETYPE_INTO => {
            // a0 = untyped cap slot, a1 = user ptr to u64[6]:
            //   [0] off, [1] type, [2] fsize, [3] count,
            //   [4] dst CNode cap slot (u64::MAX = caller's CSpace root),
            //   [5] dst slot offset (u64::MAX = first contiguous free run).
            // seL4 Untyped_Retype destination: the new caps are installed in the
            // target CSpace at [dst_off, dst_off+count) (guard bits of the target
            // CNode still apply when it is later used as a CSpace root).
            let slot = a0 as usize;
            let mut d = [0u64; 6];
            if !read_user_words(tid, a1, 6, &mut d) { return Some(ERR_FAILED_LOOKUP); }
            let off = d[0]; let ty = d[1]; let fsize = if d[2] == 0 { crate::object::FRAME_SIZE_SMALL } else { d[2] };
            let count = if d[3] == 0 { 1 } else { d[3] };
            if count as usize > crate::cap::MAX_CAP_SLOTS { return Some(ERR_RANGE_ERROR); }
            let uid = match sched::task_caps(tid).get(slot) {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE)
                    && c.rights.contains(crate::cap::Rights::GRANT) => match c.kind {
                        crate::cap::ObjKind::Untyped(uid) => uid,
                        _ => return Some(ERR_INVALID_CAPABILITY),
                    },
                _ => return Some(ERR_MISSING_CAPABILITY),
            };
            // Resolve the destination table.
            let dst: &'static mut crate::cap::CapTable = if d[4] == u64::MAX {
                sched::task_caps_mut(tid)
            } else {
                let cn = match sched::task_caps(tid).get(d[4] as usize) {
                    Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                        crate::cap::ObjKind::CNode(x) => x,
                        _ => return Some(ERR_INVALID_CAPABILITY),
                    },
                    _ => return Some(ERR_INVALID_CAPABILITY),
                };
                match crate::object::cnode_table(cn) {
                    Some(t) => t,
                    None => return Some(ERR_INVALID_CAPABILITY),
                }
            };
            // Alignment rules: the untyped offset/frame size and the destination
            // slot run must be aligned to the object/retry granularity.
            let stride: u64 = match ty {
                1 => crate::object::FRAME_SIZE_SMALL + crate::sched::KSTACK as u64,
                _ => fsize.max(crate::object::FRAME_SIZE_SMALL),
            };
            let (base, len) = match crate::object::untyped_info(uid) {
                Some(v) => v,
                None => return Some(ERR_FAILED_LOOKUP),
            };
            let _ = base;
            if off % crate::object::FRAME_SIZE_SMALL != 0 { return Some(ERR_ALIGNMENT_ERROR); }
            let total = match stride.checked_mul(count).and_then(|t| off.checked_add(t)) {
                Some(v) => v,
                None => return Some(ERR_RANGE_ERROR),
            };
            if total > len { return Some(ERR_RANGE_ERROR); }
            // Reserve the destination slots up front (all-or-nothing).
            let dst_first = if d[5] == u64::MAX {
                match dst.find_contiguous(count as usize) {
                    Some(s0) => s0,
                    None => return Some(ERR_OUT_OF_MEMORY),
                }
            } else {
                let s0 = d[5] as usize;
                if s0.checked_add(count as usize).map(|e| e > crate::cap::MAX_CAP_SLOTS).unwrap_or(true) {
                    return Some(ERR_RANGE_ERROR);
                }
                // Every destination slot must be free.
                for k in 0..count as usize {
                    if dst.get(s0 + k).is_some() { return Some(ERR_DELETE_FIRST); }
                }
                if !dst.ensure_slot(s0 + count as usize - 1) { return Some(ERR_OUT_OF_MEMORY); }
                s0
            };
            for k in 0..count {
                let cur_off = off + stride * k;
                let carved = match ty {
                    1 => crate::object::untyped_retype_tcb(uid, cur_off).map(|id| (id, crate::cap::ObjKind::Tcb(id))),
                    2 => crate::object::untyped_retype_sched_context(uid, cur_off).map(|id| (id, crate::cap::ObjKind::SchedContext(id))),
                    3 => crate::object::untyped_retype_vspace(uid, cur_off).map(|id| (id, crate::cap::ObjKind::VSpace(id))),
                    4 => crate::object::untyped_retype_ep_notif(uid, cur_off, crate::object::ObjType::Endpoint).map(|id| (id, crate::cap::ObjKind::Endpoint(id))),
                    5 => crate::object::untyped_retype_ep_notif(uid, cur_off, crate::object::ObjType::Notification).map(|id| (id, crate::cap::ObjKind::Notification(id))),
                    6 => crate::object::untyped_retype_ep_notif(uid, cur_off, crate::object::ObjType::Reply).map(|id| (id, crate::cap::ObjKind::Reply(id))),
                    7 => crate::object::untyped_retype_ep_notif(uid, cur_off, crate::object::ObjType::CNode).map(|id| (id, crate::cap::ObjKind::CNode(id))),
                    8 => crate::object::untyped_retype_ep_notif(uid, cur_off, crate::object::ObjType::SharedPage).map(|id| (id, crate::cap::ObjKind::SharedPage(id))),
                    9 => crate::object::untyped_retype_ep_notif(uid, cur_off, crate::object::ObjType::IrqHandler).map(|id| (id, crate::cap::ObjKind::IrqHandler(id))),
                    10 => crate::object::untyped_retype_ept(uid, cur_off).map(|id| (id, crate::cap::ObjKind::Ept(id))),
                    11 => crate::object::untyped_retype_iommu(uid, cur_off).map(|id| (id, crate::cap::ObjKind::Iommu(id))),
                    12 => crate::object::untyped_retype_pagetable(uid, cur_off).map(|id| (id, crate::cap::ObjKind::PageTable(id))),
                    _ => crate::object::untyped_retype_frame_sized(uid, cur_off, fsize).map(|id| (id, crate::cap::ObjKind::Frame(id))),
                };
                match carved {
                    Some((_id, kind)) => {
                        if !dst.mint_at(dst_first + k as usize, kind, crate::cap::Rights::ALL, 0, 0) {
                            // Roll back the partially installed batch.
                            for j in 0..k {
                                let cid = dst.cap_id_of(dst_first + j as usize);
                                if cid != 0 { dst.revoke_local(cid); }
                            }
                            return Some(ERR_DELETE_FIRST);
                        }
                    }
                    None => {
                        for j in 0..k {
                            let cid = dst.cap_id_of(dst_first + j as usize);
                            if cid != 0 { dst.revoke_local(cid); }
                        }
                        return Some(ERR_RANGE_ERROR);
                    }
                }
            }
            dst_first as u64
        }
        OP_UNTYPED_SPLIT => {
            // rdi = parent untyped cap, rsi = offset, rdx = pages. Carve a child
            // Untyped node (hierarchical retype); install its cap in the caller.
            match  { sched::task_caps_mut(tid).get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Untyped(uid) => {
                        match crate::object::untyped_split(uid, a1, a2 as usize) {
                            Some(child) => match  {
                                sched::task_caps_mut(tid).mint(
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
            let uid = match  { sched::task_caps_mut(tid).get(slot) } {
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
