//! `op()` arms for the untyped subsystem (moved verbatim from syscall.rs).

use crate::sched;
use crate::syscall::*;
use crate::error::{ERR_DELETE_FIRST, ERR_FAILED_LOOKUP, ERR_INVALID_CAPABILITY, ERR_MISSING_CAPABILITY, ERR_OUT_OF_MEMORY, ERR_RANGE_ERROR, ERR_ALIGNMENT_ERROR};

pub(crate) fn dispatch(tid: usize, code: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> Option<u64> {
    let _ = a4; let _ = a5;
    Some(match code {
        OP_UNTYPED_RETYPE => {
            // seL4 Untyped_Retype, invoked on the untyped capability (a0).
            // a1 = type | size_bits<<32
            // a2 = root CNode cap slot (u64::MAX = caller's CSpace root)
            // a3 = node_index | node_depth<<32
            // a4 = node_offset (destination slot offset in the root CNode;
            //      u64::MAX = kernel picks the first contiguous free run)
            // a5 = num_objects | (untyped_offset << 32)   (easyos encoding:
            //      seL4 allocates the offset itself, easyos keeps the explicit
            //      untyped byte offset in the upper 32 bits)
            // Object types follow the easyos numbering: 0 Frame, 1 Tcb,
            // 2 SchedContext, 3 VSpace, 4 Endpoint, 5 Notification, 6 Reply,
            // 7 CNode, 8 SharedPage, 9 IrqHandler, 10 Ept, 11 Iommu,
            // 12 PageTable, 13 IrqControl. Returns 0 on success or ERR_*.
            let slot = a0 as usize;
            let ty = a1 & 0xffff_ffff;
            let size_bits = (a1 >> 32) as u32;
            let root_slot = a2;
            let node_index = a3 & 0xffff_ffff;
            let node_depth = (a3 >> 32) as u32;
            let node_offset = a4;
            let count = a5 & 0xffff_ffff;
            let count = if count == 0 { 1 } else { count };
            let off = a5 >> 32;
            if count as usize > crate::cap::MAX_CAP_SLOTS { return Some(ERR_RANGE_ERROR); }
            let uid = match sched::task_caps(tid).get(slot) {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Untyped(uid) => uid,
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_MISSING_CAPABILITY),
            };
            // Resolve destination CSpace root CNode.
            let dst_cn = if root_slot == u64::MAX || root_slot == 0 {
                match sched::task_cspace_of(tid) {
                    Some(cs) => cs,
                    None => return Some(ERR_INVALID_CAPABILITY),
                }
            } else {
                match sched::task_caps(tid).get(root_slot as usize) {
                    Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                        crate::cap::ObjKind::CNode(x) => x,
                        _ => return Some(ERR_INVALID_CAPABILITY),
                    },
                    _ => return Some(ERR_INVALID_CAPABILITY),
                }
            };
            let dst = match crate::object::cnode_table(dst_cn) {
                Some(t) => t,
                None => return Some(ERR_INVALID_CAPABILITY),
            };
            // Apply the CNode guard/depth to the destination slot.
            // node_index is the slot index inside the destination CNode (the
            // root's guard is applied when the destination is a guarded CSpace
            // root); node_offset is added to it (seL4 nodeOffset).
            let _ = node_depth;
            let base_idx = if dst.guard_depth > 0 && root_slot == u64::MAX {
                match dst.decode_slot(node_index & 0xffff_ffff) {
                    Some(i) => i,
                    None => return Some(ERR_INVALID_CAPABILITY),
                }
            } else {
                node_index as usize
            };
            // size_bits: log2 object/frame size for Frames (12 = 4 KiB,
            // 21 = 2 MiB, 30 = 1 GiB). For non-frame objects it encodes the
            // CNode size bits when type == CNode.
            let fsize = if size_bits == 0 { crate::object::FRAME_SIZE_SMALL } else {
                1u64.checked_shl(size_bits).unwrap_or(crate::object::FRAME_SIZE_SMALL)
            };
            let stride: u64 = match ty {
                1 => crate::object::FRAME_SIZE_SMALL + crate::sched::KSTACK as u64,
                0 => fsize.max(crate::object::FRAME_SIZE_SMALL),
                _ => crate::object::FRAME_SIZE_SMALL,
            };
            let (base, len) = match crate::object::untyped_info(uid) {
                Some(v) => v,
                None => return Some(ERR_FAILED_LOOKUP),
            };
            let _ = base;
            if off % crate::object::FRAME_SIZE_SMALL != 0 { return Some(ERR_ALIGNMENT_ERROR); }
            // Range validation: a batch must fit as a contiguous run; a single
            // object validates its own page range in the retype primitive.
            if count > 1 {
                let total = match stride.checked_mul(count).and_then(|t| off.checked_add(t)) {
                    Some(v) => v,
                    None => return Some(ERR_RANGE_ERROR),
                };
                if total > len { return Some(ERR_RANGE_ERROR); }
            }
            // Destination slots: seL4 node_index (decoded from the root CNode
            // with node_depth) selects the CNode; node_offset is the slot index
            // in it (u64::MAX = kernel-chosen contiguous free run).
            let dst_first = if node_offset == u64::MAX {
                match dst.find_contiguous(count as usize) {
                    Some(s0) => s0,
                    None => return Some(ERR_OUT_OF_MEMORY),
                }
            } else {
                let _ = base_idx;
                let s0 = match usize::try_from(node_offset) {
                    Ok(v) => v,
                    Err(_) => return Some(ERR_RANGE_ERROR),
                };
                let cap_lim = if dst.bits != 0 { dst.capacity() } else { crate::cap::MAX_CAP_SLOTS };
                if s0.checked_add(count as usize).map(|e| e > cap_lim).unwrap_or(true) {
                    return Some(ERR_RANGE_ERROR);
                }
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
                    13 => crate::object::untyped_retype_ep_notif(uid, cur_off, crate::object::ObjType::IrqControl).map(|id| (id, crate::cap::ObjKind::IrqControl)),
                    _ => crate::object::untyped_retype_frame_sized(uid, cur_off, fsize).map(|id| (id, crate::cap::ObjKind::Frame(id))),
                };
                match carved {
                    Some((_id, kind)) => {
                        let r = crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT;
                        if !dst.mint_at(dst_first + k as usize, kind, r, 0, 0) {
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
            // easyos encoding extension: return the first destination slot
            // (seL4 returns 0; easyos callers use the slot directly).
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
