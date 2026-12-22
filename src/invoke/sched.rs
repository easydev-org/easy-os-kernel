//! `op()` arms for the sched subsystem (moved verbatim from syscall.rs).

use crate::sched;
use crate::error::{ERR_INVALID_CAPABILITY, ERR_INVALID_STATE, ERR_MISSING_CAPABILITY};
use crate::syscall::*;

pub(crate) fn dispatch(tid: usize, code: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> Option<u64> {
    let _ = a4; let _ = a5;
    let _ = a3;
    Some(match code {
        OP_SC_CONFIGURE => {
            // rdi = SC cap slot, rsi = budget, rdx = period.
            match  { sched::task_caps_mut(tid).get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::SchedContext(id) => {
                        if crate::object::sc_configure(id, a1, a2) { 0 } else { ERR_INVALID_STATE }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_SC_BIND => {
            // a0 = SC cap slot, a1 = target tid. Binds this SC to the task (one
            // SC per thread; refuses if the SC is held by another task).
            match  { sched::task_caps_mut(tid).get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::SchedContext(id) => {
                        let target = a1 as usize;
                        if !may_control(tid, target) { return Some(ERR_MISSING_CAPABILITY); }
                        // Unbind the target's previous SC first if different.
                        let prev = crate::object::sc_unbind_task(target);
                        if prev != 0 && prev != id { sched::unbind_sc_from_task(target); }
                        let (b, p) = match crate::object::sc_config(id) {
                            Some(v) => v,
                            None => return Some(ERR_INVALID_CAPABILITY),
                        };
                        if crate::object::sc_bind(id, target) {
                            sched::bind_sc_refills_pub(target, id, b, p);
                            0
                        } else { ERR_INVALID_CAPABILITY }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_SC_UNBIND => {
            // a0 = SC cap slot: unbind the SC from whatever task holds it.
            match  { sched::task_caps_mut(tid).get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::SchedContext(id) => {
                        let bound = crate::object::sc_bound_task(id);
                        if bound <= 0 { return Some(ERR_INVALID_CAPABILITY); }
                        if !may_control(tid, bound as usize) { return Some(ERR_MISSING_CAPABILITY); }
                        crate::object::sc_unbind_task(bound as usize);
                        sched::unbind_sc_from_task(bound as usize);
                        0
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_SC_ADD_REFILL => {
            // a0 = SC cap slot, a1 = budget, a2 = period. Append a refill entry.
            match  { sched::task_caps_mut(tid).get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::SchedContext(id) => {
                        if crate::object::sc_add_refill(id, a1, a2) { 0 } else { ERR_INVALID_STATE }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        _ => return None,
    })
}
