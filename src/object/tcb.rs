//! Object subsystem: tcb.

use super::*;

/// Set a TCB object's entry/stack (seL4 TCB_Configure).
pub fn tcb_configure(tcb_id: u64, entry: u64, stack: u64) -> bool {
    match idx(tcb_id) {
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb {
                (*objs())[i].tcb_entry = entry;
                (*objs())[i].tcb_stack = stack;
                true
            } else { false }
        },
        None => false,
    }
}

/// Physical base of the kernel stack owned by a TCB object (0 if none).
pub fn tcb_kstack(tcb_id: u64) -> u64 {
    match idx(tcb_id) {
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb { (*objs())[i].tcb_kstack } else { 0 }
        },
        None => 0,
    }
}

/// (entry, stack) of a configured TCB object.
pub fn tcb_config(tcb_id: u64) -> Option<(u64, u64)> {
    match idx(tcb_id) {
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb {
                Some(((*objs())[i].tcb_entry, (*objs())[i].tcb_stack))
            } else { None }
        },
        None => None,
    }
}

/// Task tid bound to a Tcb object (-1 if unbound / not a Tcb).
pub fn tcb_bound_tid(tcb_id: u64) -> i16 {
    match idx(tcb_id) {
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb { (*objs())[i].tcb_tid } else { -1 }
        },
        None => -1,
    }
}

/// Record the scheduler task id associated with a TCB object.
pub fn tcb_set_tid(tcb_id: u64, tid: i16) {
    if let Some(i) = idx(tcb_id) {
         {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb {
                (*objs())[i].tcb_tid = tid;
            }
        }
    }
}

/// Set a SchedContext object's budget/period (seL4 SC_Configure).
pub fn sc_configure(sc_id: u64, budget: u64, period: u64) -> bool {
    match idx(sc_id) {
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext
                && (*objs())[i].sc_tcb < 0
            {
                (*objs())[i].sc_budget = budget;
                (*objs())[i].sc_period = period;
                (*objs())[i].sc_refill[0] = (budget, period);
                (*objs())[i].sc_refill_n = 1;
                true
            } else { false }
        },
        None => false,
    }
}

/// Append a (budget, period) refill to the SC object's refill list (seL4 MCS
/// refill list; SchedControl_Configure with multiple refills). Refused once the
/// SC is bound or when the list is full. The first refill comes from
/// sc_configure; a zero budget or period is refused.
pub fn sc_add_refill(sc_id: u64, budget: u64, period: u64) -> bool {
    if budget == 0 || period == 0 { return false; }
    match idx(sc_id) {
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext
                && (*objs())[i].sc_tcb < 0
            {
                let n = (*objs())[i].sc_refill_n as usize;
                if n == 0 || n >= MAX_SC_REFILL { return false; }
                (*objs())[i].sc_refill[n] = (budget, period);
                (*objs())[i].sc_refill_n = (n + 1) as u8;
                true
            } else { false }
        },
        None => false,
    }
}

/// Refill list of a SchedContext object: `(entries, count)`. Entries beyond
/// `count` are zero.
pub fn sc_refills(sc_id: u64) -> Option<([(u64, u64); MAX_SC_REFILL], usize)> {
    match idx(sc_id) {
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext {
                Some(((*objs())[i].sc_refill, (*objs())[i].sc_refill_n as usize))
            } else { None }
        },
        None => None,
    }
}

/// Is SC object `sc_id` still live? (Used by replenishment to detect a deleted
/// SC and fall back to the task's cached single budget/period.)
pub fn sc_live(sc_id: u64) -> bool {
    match idx(sc_id) {
        Some(i) =>  { (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext },
        None => false,
    }
}

/// Bind SC object `sc_id` to task `tid` (seL4 SchedContext_Bind). Refuses when
/// the SC is already bound to a different task.
pub fn sc_bind(sc_id: u64, tid: usize) -> bool {
    match idx(sc_id) {
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext {
                let cur = (*objs())[i].sc_tcb;
                if cur >= 0 && cur as usize != tid { return false; }
                (*objs())[i].sc_tcb = tid as i16;
                true
            } else { false }
        },
        None => false,
    }
}

/// Release object back-pointers owned by a task that is dying (seL4 finalise):
/// the Tcb object bound to `tid` clears its tcb_tid (so the object may be
/// re-created/re-bound without pointing at a dead slot), the SC object bound
/// to `tid` is unbound (sc_tcb = -1, so the SC can be configured/bound again),
/// and notification objects bound to `tid` are unbound (a bound-TCB
/// notification must not wake a recycled task slot).
pub fn release_task_objects(tid: usize) {
    if tid == 0 || tid >= crate::sched::MAX_TASKS { return; }
    let t = tid as i16;
     {
        for i in 0..objs().len() {
            if !(*objs())[i].live { continue; }
            match (*objs())[i].ty {
                ObjType::Tcb => {
                    if (*objs())[i].tcb_tid == t { (*objs())[i].tcb_tid = -1; }
                }
                ObjType::SchedContext => {
                    if (*objs())[i].sc_tcb == t { (*objs())[i].sc_tcb = -1; }
                }
                ObjType::Notification => {
                    if (*objs())[i].bound_tcb == t { (*objs())[i].bound_tcb = -1; }
                    // A stale registered waiter on a dying task must be cleared:
                    // if the slot is later recycled and blocked elsewhere, a
                    // notification signal would otherwise spuriously wake it.
                    let _nl = NOTIFY_LOCK.lock();
                    if (*objs())[i].waiter == t { (*objs())[i].waiter = -1; }
                }
                _ => {}
            }
        }
    }
}

/// Unbind the SC object currently bound to `tid` (clear sc_tcb on any SC that
/// names `tid`). Returns the SC object id that was unbound, or 0.
pub fn sc_unbind_task(tid: usize) -> u64 {
    if tid == 0 || tid >= crate::sched::MAX_TASKS { return 0; }
     {
        for i in 0..objs().len() {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext
                && (*objs())[i].sc_tcb == tid as i16
            {
                (*objs())[i].sc_tcb = -1;
                return OBJ_ID_BASE + (i as u64) + 1;
            }
        }
    }
    0
}

/// Task tid an SC object is bound to (-1 = unbound / not an SC).
pub fn sc_bound_task(sc_id: u64) -> i16 {
    match idx(sc_id) {
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext {
                (*objs())[i].sc_tcb
            } else { -1 }
        },
        None => -1,
    }
}

/// (budget, period) of a SchedContext object.
pub fn sc_config(sc_id: u64) -> Option<(u64, u64)> {
    match idx(sc_id) {
        Some(i) =>  {
            if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext {
                Some(((*objs())[i].sc_budget, (*objs())[i].sc_period))
            } else { None }
        },
        None => None,
    }
}
