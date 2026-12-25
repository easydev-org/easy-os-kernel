//! Object subsystem: TCB / SchedContext / Reply objects.
#![allow(dead_code)]

use super::*;

/// Embedded CNode slot indices in a seL4 MCS TCB (re-exported from cap.rs).
pub use crate::cap::{TCB_CTABLE, TCB_VTABLE, TCB_BUFFER, TCB_FAULT_HANDLER, TCB_TIMEOUT_HANDLER};

/// seL4 `tcb_t` kernel-side state stored inside the TCB untyped object at
/// `base + TCB_OFFSET` (`tcb_state_offset()`): user register context + TLS
/// base (seL4 `user_context_t` inside `arch_tcb_t`).
#[repr(C)]
pub struct TcbObjectState {
    pub regs: [u64; crate::arch::TRAP_WORDS],
    pub tls_base: u64,
}

#[inline]
fn tcb_base(id: u64) -> Option<u64> {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb => {
            let b = (*objs())[i].frame;
            if b != 0 { Some(b) } else { None }
        }
        _ => None,
    }
}

#[inline]
unsafe fn tcb_ctes(base: u64) -> &'static mut [crate::cap::Cte; crate::cap::TCB_CNODE_SLOTS] {
    &mut *(base as *mut [crate::cap::Cte; crate::cap::TCB_CNODE_SLOTS])
}

#[inline]
unsafe fn tcb_state_mut(base: u64) -> &'static mut TcbObjectState {
    &mut *((base + crate::cap::tcb_state_offset() as u64) as *mut TcbObjectState)
}

pub fn tcb_configure(tcb_id: u64, entry: u64, stack: u64) -> bool {
    match idx(tcb_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb => {
            (*objs())[i].tcb_entry = entry;
            (*objs())[i].tcb_stack = stack;
            true
        }
        _ => false,
    }
}

pub fn tcb_set_space(tcb_id: u64, vspace_root: u64, cspace_id: u64) -> bool {
    match idx(tcb_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb => {
            if vspace_root != 0 { (*objs())[i].tcb_vspace = vspace_root; }
            (*objs())[i].tcb_cspace = cspace_id;
            true
        }
        _ => false,
    }
}

pub fn tcb_space_of(tcb_id: u64) -> Option<(u64, u64)> {
    match idx(tcb_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb => {
            Some(((*objs())[i].tcb_vspace, (*objs())[i].tcb_cspace))
        }
        _ => None,
    }
}

pub fn tcb_kstack(tcb_id: u64) -> u64 {
    match idx(tcb_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb => (*objs())[i].tcb_kstack,
        _ => 0,
    }
}

pub fn tcb_config(tcb_id: u64) -> Option<(u64, u64)> {
    match idx(tcb_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb => {
            Some(((*objs())[i].tcb_entry, (*objs())[i].tcb_stack))
        }
        _ => None,
    }
}

pub fn tcb_bound_tid(tcb_id: u64) -> i32 {
    match idx(tcb_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb => (*objs())[i].tcb_tid,
        _ => -1,
    }
}

pub fn tcb_create_for_task(tid: usize) -> u64 {
    let id = match crate::object::create(ObjType::Tcb) { Some(id) => id, None => return 0 };
    tcb_set_tid(id, tid as i32);
    id
}

#[allow(dead_code)]
pub fn tcb_of_task(tid: usize) -> u64 {
    if tid == 0 || tid >= crate::sched::task_count() { return 0; }
    for i in 0..objs().len() {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb && (*objs())[i].tcb_tid == tid as i32 {
            return OBJ_ID_BASE + (i as u64) + 1;
        }
    }
    0
}

pub fn tcb_set_tid(tcb_id: u64, tid: i32) {
    if let Some(i) = idx(tcb_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb { (*objs())[i].tcb_tid = tid; }
    }
}

/// Get the capability in one of the TCB's embedded CNode slots.
/// Read the cap stored in TCB embedded slot `slot` of live TCB `tcb_id`.
pub fn tcb_slot_cap(tcb_id: u64, slot: usize) -> crate::cap::Cap {
    tcb_slot(tcb_id, slot)
}

pub fn tcb_slot(tcb_id: u64, slot: usize) -> crate::cap::Cap {
    if slot >= crate::cap::TCB_CNODE_SLOTS { return crate::cap::EMPTY_CAP; }
    match tcb_base(tcb_id) {
        Some(b) => unsafe { tcb_ctes(b)[slot].cap },
        None => crate::cap::EMPTY_CAP,
    }
}

pub fn tcb_set_slot(tcb_id: u64, slot: usize, cap: crate::cap::Cap) -> bool {
    if slot >= crate::cap::TCB_CNODE_SLOTS { return false; }
    match tcb_base(tcb_id) {
        Some(b) => { unsafe { tcb_ctes(b)[slot].cap = cap; } true }
        None => false,
    }
}

pub fn tcb_ipcbuf_va(tcb_id: u64) -> u64 {
    match idx(tcb_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb => (*objs())[i].tcb_ipcbuf_va,
        _ => 0,
    }
}

pub fn tcb_set_ipcbuf_va(tcb_id: u64, va: u64) -> bool {
    match idx(tcb_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb => {
            (*objs())[i].tcb_ipcbuf_va = va;
            true
        }
        _ => false,
    }
}

pub fn tcb_prio(tcb_id: u64) -> u8 {
    match idx(tcb_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb => (*objs())[i].tcb_prio,
        _ => 0,
    }
}

pub fn tcb_mcp(tcb_id: u64) -> u8 {
    match idx(tcb_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb => (*objs())[i].tcb_mcp,
        _ => 0,
    }
}

pub fn tcb_set_prio(tcb_id: u64, p: u8) { if let Some(i) = idx(tcb_id) { if (*objs())[i].live { (*objs())[i].tcb_prio = p; } } }
pub fn tcb_set_mcp(tcb_id: u64, p: u8) { if let Some(i) = idx(tcb_id) { if (*objs())[i].live { (*objs())[i].tcb_mcp = p; } } }

pub fn tcb_sc(tcb_id: u64) -> u64 {
    match idx(tcb_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb => (*objs())[i].tcb_sc,
        _ => 0,
    }
}

pub fn tcb_set_sc(tcb_id: u64, sc: u64) -> bool {
    match idx(tcb_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb => {
            (*objs())[i].tcb_sc = sc;
            true
        }
        _ => false,
    }
}

pub fn tcb_bound_ntfn(tcb_id: u64) -> u64 {
    match idx(tcb_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb => (*objs())[i].tcb_bound_ntfn,
        _ => 0,
    }
}

pub fn tcb_set_bound_ntfn(tcb_id: u64, ntfn: u64) -> bool {
    match idx(tcb_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb => {
            (*objs())[i].tcb_bound_ntfn = ntfn;
            true
        }
        _ => false,
    }
}

pub fn tcb_fault(tcb_id: u64) -> FaultInfo {
    match idx(tcb_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb => (*objs())[i].tcb_fault,
        _ => FaultInfo::null(),
    }
}

pub fn tcb_set_fault(tcb_id: u64, f: FaultInfo) {
    if let Some(i) = idx(tcb_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb { (*objs())[i].tcb_fault = f; }
    }
}

pub fn tcb_lookup_fault(tcb_id: u64) -> crate::error::LookupFault {
    match idx(tcb_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb => (*objs())[i].tcb_lookup_fault,
        _ => crate::error::LookupFault::none(),
    }
}

pub fn tcb_set_lookup_fault(tcb_id: u64, lf: crate::error::LookupFault) {
    if let Some(i) = idx(tcb_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb { (*objs())[i].tcb_lookup_fault = lf; }
    }
}

pub fn tcb_flags(tcb_id: u64) -> u64 {
    match idx(tcb_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb => (*objs())[i].tcb_flags,
        _ => 0,
    }
}

pub fn tcb_set_flags(tcb_id: u64, f: u64) {
    if let Some(i) = idx(tcb_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb { (*objs())[i].tcb_flags = f; }
    }
}

pub fn tcb_domain(tcb_id: u64) -> u8 {
    match idx(tcb_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb => (*objs())[i].tcb_domain,
        _ => 0,
    }
}

pub fn tcb_set_domain(tcb_id: u64, d: u8) {
    if let Some(i) = idx(tcb_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb { (*objs())[i].tcb_domain = d; }
    }
}

pub fn tcb_set_entry_stack(tcb_id: u64, entry: u64, stack: u64) {
    if let Some(i) = idx(tcb_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb {
            (*objs())[i].tcb_entry = entry;
            (*objs())[i].tcb_stack = stack;
        }
    }
}

/// Saved register context of an unbound TCB object.
pub fn tcb_regs(tcb_id: u64) -> [u64; crate::arch::TRAP_WORDS] {
    // A bound TCB's live user context is mirrored in its Task (scheduler
    // state); keep the TCB object memory as the authoritative store for
    // unbound/configured TCBs and mirror the bound task's context.
    let tid = tcb_bound_tid(tcb_id);
    if tid > 0 && (tid as usize) < crate::sched::task_count() {
        return crate::sched::task_ref(tid as usize).regs;
    }
    match tcb_base(tcb_id) {
        Some(b) => unsafe { tcb_state_mut(b).regs },
        None => [0u64; crate::arch::TRAP_WORDS],
    }
}

pub fn tcb_set_regs(tcb_id: u64, regs: &[u64]) {
    let n = regs.len().min(crate::arch::TRAP_WORDS);
    let tid = tcb_bound_tid(tcb_id);
    if tid > 0 && (tid as usize) < crate::sched::task_count() {
        let t = crate::sched::task_mut(tid as usize);
        for k in 0..n { t.regs[k] = regs[k]; }
        t.regs_valid = true;
    }
    if let Some(b) = tcb_base(tcb_id) {
        let st = unsafe { tcb_state_mut(b) };
        for k in 0..n { st.regs[k] = regs[k]; }
    }
}

pub fn tcb_tls_base(tcb_id: u64) -> u64 {
    let tid = tcb_bound_tid(tcb_id);
    if tid > 0 && (tid as usize) < crate::sched::task_count() {
        return crate::sched::task_ref(tid as usize).tls_base;
    }
    match tcb_base(tcb_id) {
        Some(b) => unsafe { tcb_state_mut(b).tls_base },
        None => 0,
    }
}

pub fn tcb_set_tls_base(tcb_id: u64, v: u64) {
    let tid = tcb_bound_tid(tcb_id);
    if tid > 0 && (tid as usize) < crate::sched::task_count() {
        crate::sched::task_mut(tid as usize).tls_base = v;
    }
    if let Some(b) = tcb_base(tcb_id) {
        unsafe { tcb_state_mut(b).tls_base = v; }
    }
}

// ---- SchedContext ----

/// seL4 `seL4_CoreSchedContextBytes` (10 words + 6*8) and `seL4_RefillSizeBytes`.
pub const SC_CORE_BYTES: u64 = 10 * 8 + 6 * 8;
pub const SC_REFILL_BYTES: u64 = 2 * 8;

/// seL4 `seL4_MaxExtraRefills(size)`: maximum extra refills for an SC of
/// `size_bits` bytes (`(2^size_bits - CoreSchedContextBytes) / RefillSizeBytes`).
pub fn sc_absolute_max_refills(size_bits: u32) -> u64 {
    if size_bits < 7 { return 0; }
    let bytes = 1u64 << size_bits;
    let extra = (bytes.saturating_sub(SC_CORE_BYTES)) / SC_REFILL_BYTES;
    // seL4 counts the two minimum refills separately; the cap-size formula
    // yields the extra slots, so total capacity is MIN_REFILLS + extra.
    2 + extra
}

/// seL4 `refill_new`/`refill_update`: install head refill (budget available
/// now, +period for the tail) with capacity `max_refills`; round-robin
/// (period == 0) uses exactly the minimum two refills (head + empty tail).
pub fn sc_configure_refills(sc_id: u64, budget: u64, period: u64, max_refills: u8) -> bool {
    if budget == 0 { return false; }
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => {
            let e = &mut (*objs())[i];
            // seL4 round-robin: budget == period is stored as period 0.
            let period = if period != 0 && budget == period { 0 } else { period };
            e.sc_budget = budget;
            e.sc_period = period;
            let cap = (max_refills.max(2) as usize).min(MAX_SC_REFILL);
            e.sc_max_refills = cap as u8;
            e.sc_refill_max = cap as u8;
            // seL4 refill_new: head = tail = 0; head = { now, budget };
            // round-robin (period == 0) appends an empty accounting tail.
            let now = crate::clock::now();
            for k in 0..MAX_SC_REFILL { e.sc_refill[k] = (0, 0); }
            e.sc_refill[0] = (now, budget);
            if period == 0 && cap >= 2 {
                e.sc_refill[1] = (now, 0);
                e.sc_refill_head = 0;
                e.sc_refill_tail = 1;
                e.sc_refill_n = 2;
            } else {
                e.sc_refill_head = 0;
                e.sc_refill_tail = 0;
                e.sc_refill_n = 1;
            }
            true
        }
        _ => false,
    }
}

pub fn sc_configure(sc_id: u64, budget: u64, period: u64) -> bool {
    sc_configure_refills(sc_id, budget, period, 2)
}

/// seL4 `refill_tail_time`/`refill_head`: next refill time for the head.
pub fn sc_refill_times(sc_id: u64) -> Option<([(u64, u64); MAX_SC_REFILL], usize)> {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext =>
            Some(((*objs())[i].sc_refill, (*objs())[i].sc_refill_n as usize)),
        _ => None,
    }
}

pub fn sc_add_refill(sc_id: u64, budget: u64, period: u64) -> bool {
    if budget == 0 || period == 0 { return false; }
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext
            && (*objs())[i].sc_tcb < 0 =>
        {
            let n = (*objs())[i].sc_refill_n as usize;
            if n == 0 || n >= MAX_SC_REFILL { return false; }
            (*objs())[i].sc_refill[n] = (budget, period);
            (*objs())[i].sc_refill_n = (n + 1) as u8;
            true
        }
        _ => false,
    }
}

pub fn sc_refills(sc_id: u64) -> Option<([(u64, u64); MAX_SC_REFILL], usize)> {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => {
            Some(((*objs())[i].sc_refill, (*objs())[i].sc_refill_n as usize))
        }
        _ => None,
    }
}

// ---- seL4 sporadic refill queue (src/kernel/sporadic.c) ----
// Each slot is (rTime, rAmount); the queue is a circular buffer indexed by
// scRefillHead/Tail with capacity scRefillMax.

#[inline]
fn refill_next(max: usize, idx: usize) -> usize { if idx + 1 >= max { 0 } else { idx + 1 } }

fn refill_index(e: &Entry, idx: usize) -> (u64, u64) {
    if idx < MAX_SC_REFILL { e.sc_refill[idx] } else { (0, 0) }
}

fn refill_size(e: &Entry) -> usize {
    let (h, t, m) = (e.sc_refill_head as usize, e.sc_refill_tail as usize, e.sc_refill_max as usize);
    if m == 0 { return 0; }
    if h <= t { t - h + 1 } else { t + 1 + (m - h) }
}

fn refill_head_val(e: &Entry) -> (u64, u64) { refill_index(e, e.sc_refill_head as usize) }
fn refill_tail_val(e: &Entry) -> (u64, u64) { refill_index(e, e.sc_refill_tail as usize) }

fn refill_set(e: &mut Entry, idx: usize, v: (u64, u64)) {
    if idx < MAX_SC_REFILL { e.sc_refill[idx] = v; }
}

fn refill_add_tail(e: &mut Entry, v: (u64, u64)) {
    let m = e.sc_refill_max as usize;
    if m == 0 { return; }
    let nt = refill_next(m, e.sc_refill_tail as usize);
    e.sc_refill_tail = nt as u8;
    refill_set(e, nt, v);
    let sz = refill_size(e);
    e.sc_refill_n = sz as u8;
}

fn refill_pop_head(e: &mut Entry) -> (u64, u64) {
    let m = e.sc_refill_max as usize;
    let v = refill_head_val(e);
    e.sc_refill_head = refill_next(m, e.sc_refill_head as usize) as u8;
    let sz = refill_size(e);
    e.sc_refill_n = sz as u8;
    v
}

/// Scheduler integration: read the head refill (rTime, rAmount) for an SC.
pub fn sc_refill_head(sc_id: u64) -> Option<(u64, u64)> {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => {
            let e = &(*objs())[i];
            if e.sc_refill_max == 0 { None } else { Some(refill_head_val(e)) }
        }
        _ => None,
    }
}

/// Scheduler integration: when the current refill period has elapsed, advance
/// the circular queue to the next refill and return its (rTime, rAmount).
pub fn sc_refill_advance(sc_id: u64, now: u64) -> Option<(u64, u64)> {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => {
            unsafe {
                let e = &mut (*objs())[i];
                if e.sc_refill_max == 0 { return None; }
                // Round-robin (period 0): the head refill is always available;
                // the empty tail only accounts for used time.
                if e.sc_period == 0 {
                    return Some(refill_head_val(e));
                }
                let mut guard = 0;
                while refill_size(e) > 1 && guard < MAX_SC_REFILL {
                    let h = refill_head_val(e);
                    if h.0 > now { break; }
                    // Advance to the next refill when the next one is due.
                    let next_idx = refill_next(e.sc_refill_max as usize, e.sc_refill_head as usize);
                    let next = refill_index(e, next_idx);
                    if next.0 <= now {
                        let _ = refill_pop_head(e);
                    } else { break; }
                    guard += 1;
                }
                let h = refill_head_val(e);
                if h.0 < now && e.sc_period != 0 {
                    // keep head activation in the past/now window
                }
                Some(h)
            }
        }
        _ => None,
    }
}

/// Period of the SC (0 = round-robin).
pub fn sc_sporadic_period(sc_id: u64) -> u64 {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => (*objs())[i].sc_period,
        _ => 0,
    }
}

/// seL4 `refill_ready` + `refill_sufficient`: whether a thread bound to this
/// SC is currently schedulable/pickable (head refill ready and has budget).
pub fn sc_thread_pickable(sc_id: u64, now: u64) -> bool {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => {
            let e = &(*objs())[i];
            if e.sc_refill_max == 0 { return false; }
            let h = refill_head_val(e);
            // Round-robin (period == 0) is always ready with its head budget.
            if e.sc_period == 0 { return h.1 > 0 || e.sc_budget > 0; }
            h.0 <= now && h.1 > 0
        }
        _ => true,
    }
}

/// seL4 `sc_refill_ready`: head refill is eligible (rTime <= now).
pub fn sc_refill_ready(sc_id: u64, now: u64) -> bool {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => {
            let e = &(*objs())[i];
            if e.sc_refill_max == 0 { return false; }
            let h = refill_head_val(e);
            h.0 <= now
        }
        _ => false,
    }
}

/// seL4 `refill_ready`/`refill_sufficient(usage=0)`: head has budget left.
pub fn sc_refill_sufficient(sc_id: u64) -> bool {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => {
            let e = &(*objs())[i];
            if e.sc_refill_max == 0 { return false; }
            let h = refill_head_val(e);
            h.1 >= 1
        }
        _ => false,
    }
}

/// seL4 `refill_unblock_check`: if the SC is released, advance the head's
/// activation time to now and merge overlapping replenishments.
pub fn sc_refill_unblock(sc_id: u64, now: u64) {
    if let Some(i) = idx(sc_id) {
        if !(*objs())[i].live || (*objs())[i].ty != ObjType::SchedContext { return; }
        unsafe {
            let e = &mut (*objs())[i];
            if e.sc_period == 0 || e.sc_refill_max == 0 { return; }
            let h = refill_head_val(e);
            if h.0 <= now {
                refill_set(e, e.sc_refill_head as usize, (now, h.1));
                while refill_size(e) > 1 {
                    let head = refill_head_val(e);
                    let next_idx = refill_next(e.sc_refill_max as usize, e.sc_refill_head as usize);
                    let next = refill_index(e, next_idx);
                    if next.0 <= head.0 + head.1 {
                        let old = refill_pop_head(e);
                        let nh = refill_head_val(e);
                        refill_set(e, e.sc_refill_head as usize, (old.0, old.1 + nh.1));
                    } else { break; }
                }
            }
        }
    }
}

/// seL4 `refill_update(new_period, new_budget, new_max_refills)` on an active
/// SC preserving the sliding-window constraint (head preserved, truncated to
/// one refill, then remainder scheduled one period in the future).
pub fn sc_refill_update(sc_id: u64, budget: u64, period: u64, max_refills: u8, now: u64) -> bool {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext && (*objs())[i].sc_refill_max > 0 => {
            unsafe {
                let e = &mut (*objs())[i];
                let cap = (max_refills.max(2) as usize).min(MAX_SC_REFILL);
                let mut head = refill_head_val(e);
                e.sc_budget = budget;
                e.sc_period = period;
                e.sc_max_refills = cap as u8;
                e.sc_refill_max = cap as u8;
                e.sc_refill_head = 0;
                e.sc_refill_tail = 0;
                e.sc_refill_n = 1;
                for k in 0..MAX_SC_REFILL { if k != 0 { e.sc_refill[k] = (0, 0); } }
                if head.0 <= now { head.0 = now; }
                if head.1 >= budget {
                    head.1 = budget;
                    e.sc_refill[0] = head;
                    if period == 0 && cap >= 2 {
                        e.sc_refill[1] = (head.0, 0);
                        e.sc_refill_tail = 1;
                        e.sc_refill_n = 2;
                    }
                } else {
                    e.sc_refill[0] = head;
                    let rest = (head.0.saturating_add(period), budget - head.1);
                    e.sc_refill_tail = 1;
                    e.sc_refill[1] = rest;
                    e.sc_refill_n = 2;
                }
                true
            }
        }
        _ => false,
    }
}

/// seL4 `refill_budget_check(usage)`: charge `usage` ticks to the SC's head
/// refill: split the head (advance rTime by usage, schedule the used part one
/// period later merging into the tail), handle overrun by rotating fully
/// consumed heads, and merge until the head holds the minimum budget.
pub fn sc_refill_charge(sc_id: u64, usage: u64, now: u64, min_budget: u64) -> bool {
    let Some(i) = idx(sc_id) else { return false };
    if !(*objs())[i].live || (*objs())[i].ty != ObjType::SchedContext { return false; }
    unsafe {
        let e = &mut (*objs())[i];
        if e.sc_refill_max == 0 { return false; }
        if e.sc_period == 0 {
            // Round-robin: consume from the head; the empty tail accounts for
            // used time in seL4; when the head reaches MIN_BUDGET the head and
            // tail swap (always-ready refill replenished).
            let h = refill_head_val(e);
            let amt = h.1.saturating_sub(usage);
            refill_set(e, e.sc_refill_head as usize, (h.0, amt));
            if amt < min_budget {
                refill_set(e, e.sc_refill_head as usize, (h.0, h.1.max(1)));
            }
            return true;
        }
        let m = e.sc_refill_max as usize;
        let mut left = usage;
        // handle_overrun: fully consume heads while usage covers the head.
        let mut guard = 0;
        while refill_size(e) > 0 && guard < MAX_SC_REFILL * 2 {
            guard += 1;
            let h = refill_head_val(e);
            if h.1 > left { break; }
            if h.1 == 0 {
                if refill_size(e) > 1 { let _ = refill_pop_head(e); continue; }
                break;
            }
            if refill_size(e) == 1 {
                refill_set(e, 0, (h.0.saturating_add(e.sc_period), h.1));
                left = left.saturating_sub(h.1);
                break;
            }
            let old = refill_pop_head(e);
            left = left.saturating_sub(old.1);
            // schedule_used(old with rTime + period)
            schedule_used(e, (old.0.saturating_add(e.sc_period), old.1));
        }
        let h = refill_head_val(e);
        if left > 0 && h.1 > left {
            let used = (h.0.saturating_add(e.sc_period), left);
            refill_set(e, e.sc_refill_head as usize, (h.0.saturating_add(left), h.1 - left));
            schedule_used(e, used);
        }
        // Ensure head has at least min_budget by merging non-overlapping next.
        while refill_size(e) > 1 {
            let h = refill_head_val(e);
            if h.1 >= min_budget { break; }
            let old = refill_pop_head(e);
            let nh = refill_head_val(e);
            refill_set(e, e.sc_refill_head as usize, (nh.0.saturating_sub(old.1), nh.1 + old.1));
        }
        let _ = (m, now);
        true
    }
}

fn schedule_used(e: &mut Entry, new: (u64, u64)) {
    let m = e.sc_refill_max as usize;
    if m == 0 { return; }
    let tail = refill_tail_val(e);
    if tail.0.saturating_add(tail.1) >= new.0 {
        // Merge overlapping/adjacent refill into tail.
        refill_set(e, e.sc_refill_tail as usize, (tail.0, tail.1 + new.1));
    } else if refill_size(e) < m {
        refill_add_tail(e, new);
    } else {
        // Delay existing tail to merge (keeps total budget).
        refill_set(e, e.sc_refill_tail as usize, (new.0.saturating_sub(tail.1), tail.1 + new.1));
    }
}

/// snip: keep sc_refills / refill times compatible with scheduler mirror.

pub fn sc_live(sc_id: u64) -> bool {
    match idx(sc_id) {
        Some(i) => (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext,
        None => false,
    }
}

pub fn sc_bind(sc_id: u64, tid: usize) -> bool {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => {
            let cur = (*objs())[i].sc_tcb;
            if cur >= 0 && cur as usize != tid { return false; }
            (*objs())[i].sc_tcb = tid as i32;
            true
        }
        _ => false,
    }
}

pub fn unbind_tcb_task(tid: usize) {
    if tid == 0 || tid >= crate::sched::task_count() { return; }
    let t = tid;
    for i in 0..objs().len() {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb && (*objs())[i].tcb_tid == t as i32 {
            (*objs())[i].tcb_tid = -1;
        }
    }
}

pub fn release_task_objects(tid: usize) {
    if tid == 0 || tid >= crate::sched::task_count() { return; }
    let t = tid;
    for i in 0..objs().len() {
        if !(*objs())[i].live { continue; }
        match (*objs())[i].ty {
            ObjType::SchedContext => {
                if (*objs())[i].sc_tcb == t as i32 { (*objs())[i].sc_tcb = -1; }
            }
            ObjType::Notification => {
                if (*objs())[i].bound_tcb == t as i32 { (*objs())[i].bound_tcb = -1; }
                let _nl = NOTIFY_LOCK.lock();
                (*objs())[i].ntfn_q.remove(tid);
                if (*objs())[i].ntfn_q.head() == 0 && (*objs())[i].ntfn_state == NTFN_WAITING {
                    (*objs())[i].ntfn_state = NTFN_IDLE;
                }
            }
            _ => {}
        }
    }
}

/// Unbind any TCB that has been bound to scheduling context `sc_id` (used by
/// seL4 finaliseCap(SchedContext) via schedContext_unbindAllTCBs).
pub fn sc_unbind_tcb_by_sc(sc_id: u64) {
    if let Some(i) = idx(sc_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext {
            let t = (*objs())[i].sc_tcb;
            (*objs())[i].sc_tcb = -1;
            if t >= 0 && (t as usize) < crate::sched::task_count() {
                crate::sched::unbind_sc_from_task(t as usize);
            }
        }
    }
}

pub fn sc_unbind_task(tid: usize) -> u64 {
    if tid == 0 || tid >= crate::sched::task_count() { return 0; }
    for i in 0..objs().len() {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext
            && (*objs())[i].sc_tcb == tid as i32
        {
            (*objs())[i].sc_tcb = -1;
            return OBJ_ID_BASE + (i as u64) + 1;
        }
    }
    0
}

pub fn sc_bound_task(sc_id: u64) -> i32 {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => (*objs())[i].sc_tcb,
        _ => -1,
    }
}

pub fn sc_config(sc_id: u64) -> Option<(u64, u64)> {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => {
            Some(((*objs())[i].sc_budget, (*objs())[i].sc_period))
        }
        _ => None,
    }
}

pub fn sc_badge(sc_id: u64) -> u64 {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => (*objs())[i].sc_badge,
        _ => 0,
    }
}

pub fn sc_set_badge(sc_id: u64, b: u64) {
    if let Some(i) = idx(sc_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext { (*objs())[i].sc_badge = b; }
    }
}

pub fn sc_sporadic(sc_id: u64) -> bool {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => (*objs())[i].sc_sporadic,
        _ => false,
    }
}

pub fn sc_set_sporadic(sc_id: u64, v: bool) {
    if let Some(i) = idx(sc_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext { (*objs())[i].sc_sporadic = v; }
    }
}

pub fn sc_max_refills(sc_id: u64) -> u8 {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => (*objs())[i].sc_max_refills,
        _ => 0,
    }
}

pub fn sc_set_max_refills(sc_id: u64, n: u8) {
    if let Some(i) = idx(sc_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext { (*objs())[i].sc_max_refills = n; }
    }
}

pub fn sc_consumed(sc_id: u64) -> u64 {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => (*objs())[i].sc_consumed,
        _ => 0,
    }
}

pub fn sc_take_consumed(sc_id: u64) -> u64 {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => {
            let c = (*objs())[i].sc_consumed;
            (*objs())[i].sc_consumed = 0;
            c
        }
        _ => 0,
    }
}

pub fn sc_charge_consumed(sc_id: u64, n: u64) {
    if let Some(i) = idx(sc_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext {
            (*objs())[i].sc_consumed += n;
        }
    }
}

/// Bind an SC object to a notification object (seL4 SchedContext_Bind notification).
pub fn sc_bind_ntfn(sc_id: u64, ntfn_id: u64) -> bool {
    let si = match idx(sc_id) { Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => i, _ => return false };
    let ni = match idx(ntfn_id) { Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Notification => i, _ => return false };
    if (*objs())[si].sc_tcb >= 0 || (*objs())[si].sc_ntfn != 0 { return false; }
    if (*objs())[ni].ntfn_sc != 0 { return false; }
    (*objs())[ni].ntfn_sc = sc_id;
    (*objs())[si].sc_ntfn = ntfn_id;
    true
}

pub fn sc_unbind_ntfn(sc_id: u64) {
    if let Some(i) = idx(sc_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext {
            let ntfn = (*objs())[i].sc_ntfn;
            (*objs())[i].sc_ntfn = 0;
            if let Some(k) = idx(ntfn) {
                if (*objs())[k].live && (*objs())[k].ty == ObjType::Notification && (*objs())[k].ntfn_sc == sc_id {
                    (*objs())[k].ntfn_sc = 0;
                }
            }
        }
    }
}

pub fn sc_ntfn(sc_id: u64) -> u64 {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => (*objs())[i].sc_ntfn,
        _ => 0,
    }
}

// ---- ASID pools / VSpace ASID binding / VCPU / IOPort ----

pub fn create_asid_pool(base_asid: u64, phys: u64) -> Option<u64> {
    let id = take_slot_obj(ObjType::AsidPool)?;
    if let Some(i) = idx(id) {
        (*objs())[i].asid_base = base_asid;
        (*objs())[i].asid_used = 0;
        (*objs())[i].frame = phys;
        (*objs())[i].mmio_len = 1 << crate::abi::ASID_POOL_BITS;
    }
    Some(id)
}

fn take_slot_obj(ty: ObjType) -> Option<u64> {
    let i = alloc_obj_slot()?;
    let mut e = DEAD;
    e.live = true; e.ty = ty;
    e.waiter = -1; e.bound_tcb = -1; e.irq = 255; e.tcb_tid = -1;
    e.sc_tcb = -1; e.reply_to = -1;
    (*objs())[i] = e;
    Some(OBJ_ID_BASE + (i as u64) + 1)
}

/// Find the first free ASID pool table slot (seL4 `x86KSASIDTable[i] == NULL`).
/// A pool occupies its base index `base` in the ASID table (NUM_ASID_POOLS_BITS
/// entries). The root task's initial pool is registered at base 0 by boot.
pub fn asid_pool_find_free_slot() -> Option<u64> {
    let n = 1u64 << crate::abi::NUM_ASID_POOLS_BITS;
    for b in 0..n {
        let used = unsafe { (*ASID_TABLE.get())[b as usize] != 0 };
        if !used { return Some(b); }
    }
    None
}

/// Record that an AsidPool is installed in the ASID table at its base index.
/// The pool object itself carries its base in `asid_base`; nothing else to do.
/// seL4 `x86KSASIDTable`: for each pool base index (0..1<<NUM_ASID_POOLS_BITS)
/// the object id of the registered ASID pool (0 = none).
static ASID_TABLE: crate::sync::SyncCell<[u64; 8]> = crate::sync::SyncCell::new([0; 8]);

/// seL4 `asid_map_t` type tag per ASID slot: 0 = none, 1 = VSpace, 2 = EPT.
/// There are 8 pools x 512 slots; stored per pool bit (flat 4096 bytes).
static ASID_MAP_TYPE: crate::sync::SyncCell<[u8; 8 * 512]> = crate::sync::SyncCell::new([0; 8 * 512]);

pub const ASID_MAP_VSPACE: u8 = 1;
pub const ASID_MAP_EPT: u8 = 2;
pub const ASID_MAP_INVALID: u8 = 0;

/// Record the type of mapping assigned to `asid` (seL4 setASIDMap).
pub fn asid_map_set(asid: u64, ty: u8) {
    let slot = (asid >> crate::abi::ASID_POOL_INDEX_BITS) as usize;
    let bit = (asid & ((1u64 << crate::abi::ASID_POOL_INDEX_BITS) - 1)) as usize;
    if slot < 8 && bit < 512 { unsafe { (*ASID_MAP_TYPE.get())[slot * 512 + bit] = ty; } }
}

/// seL4 findMapForASID / asid_map_get_type.
pub fn asid_map_type(asid: u64) -> u8 {
    let slot = (asid >> crate::abi::ASID_POOL_INDEX_BITS) as usize;
    let bit = (asid & ((1u64 << crate::abi::ASID_POOL_INDEX_BITS) - 1)) as usize;
    if slot < 8 && bit < 512 { unsafe { (*ASID_MAP_TYPE.get())[slot * 512 + bit] } } else { ASID_MAP_INVALID }
}

/// seL4 performASIDControlInvocation: register the pool object at its base
/// index in the ASID table.
pub fn asid_pool_register_slot(pool_id: u64, base: u64) {
    let n = 1u64 << crate::abi::NUM_ASID_POOLS_BITS;
    if base >= n { return; }
    unsafe { (*ASID_TABLE.get())[base as usize] = pool_id; }
}

/// seL4 `asidPool_get_cap` validity: the pool must be the live AsidPool object
/// registered at its base index in the ASID table.
/// Base ASID (`base << ASID_POOL_INDEX_BITS`) of a live AsidPool object.
pub fn asid_pool_base_of(pool_id: u64) -> Option<u64> {
    idx(pool_id).and_then(|i| {
        let e = &(*objs())[i];
        if e.live && e.ty == ObjType::AsidPool { Some(e.asid_base) } else { None }
    })
}

pub fn asid_pool_registered(pool_id: u64) -> bool {
    let live = match idx(pool_id) {
        Some(i) => (*objs())[i].live && (*objs())[i].ty == ObjType::AsidPool,
        None => false,
    };
    if !live { return false; }
    let base = match idx(pool_id) {
        Some(i) => (*objs())[i].asid_base >> crate::abi::ASID_POOL_INDEX_BITS,
        None => return false,
    };
    let n = 1u64 << crate::abi::NUM_ASID_POOLS_BITS;
    if base >= n { return false; }
    unsafe { (*ASID_TABLE.get())[base as usize] == pool_id }
}

/// ASID pool object registered at table index `base` (0 = empty).
pub fn asid_pool_at_base(base: u64) -> u64 {
    let n = 1u64 << crate::abi::NUM_ASID_POOLS_BITS;
    if base >= n { return 0; }
    unsafe { (*ASID_TABLE.get())[base as usize] }
}

pub fn asid_pool_alloc(pool_id: u64) -> Option<u64> {
    let i = idx(pool_id)?;
    if !(*objs())[i].live || (*objs())[i].ty != ObjType::AsidPool { return None; }
    let used = (*objs())[i].asid_used;
    let base = (*objs())[i].asid_base;
    // Bit 0 of the pool is skipped when base==0: ASID 0 is asidInvalid in seL4.
    for bit in 0..(1u64 << crate::abi::ASID_POOL_INDEX_BITS) {
        if base + bit == 0 { continue; }
        if used & (1u64 << bit) == 0 {
            (*objs())[i].asid_used |= 1u64 << bit;
            return Some(base + bit);
        }
    }
    None
}

pub fn vspace_set_asid(vs_id: u64, asid: u64) {
    if let Some(i) = idx(vs_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::VSpace { (*objs())[i].asid_used = asid; }
    }
}

pub fn vspace_get_asid(vs_id: u64) -> Option<u64> {
    match idx(vs_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::VSpace => Some((*objs())[i].asid_used),
        _ => None,
    }
}

/// seL4 `performASIDPoolInvocation`: the pool owns `asid` (its bit is set in
/// the pool bitmap). The VSpace root page-table has no per-ASID state beyond
/// the VSpace object's `asid_used` field, which is set by the caller.
pub fn vspace_assign_pool(_root: u64, _pool_id: u64, _asid: u64) {}

/// seL4 `deleteASID` / `finaliseCap(VSpace)`: free the ASID in its pool
/// (the pool is the one whose base index matches the ASID's pool slot).
pub fn asid_pool_free(asid: u64) {
    if asid == 0 { return; }
    // seL4 deleteASID: only clear a slot whose asid_map type matches the
    // object being destroyed (a VSpace must not free an EPT's ASID slot).
    let ty = asid_map_type(asid);
    if ty == ASID_MAP_INVALID { return; }
    let pool_slot = (asid >> crate::abi::ASID_POOL_INDEX_BITS) as u64;
    for i in 0..objs().len() {
        let e = &mut (*objs())[i];
        if !e.live || e.ty != ObjType::AsidPool { continue; }
        if (e.asid_base >> crate::abi::ASID_POOL_INDEX_BITS) != pool_slot { continue; }
        let bit = asid - e.asid_base;
        if bit < (1u64 << crate::abi::ASID_POOL_INDEX_BITS) {
            e.asid_used &= !(1u64 << bit);
        }
        asid_map_set(asid, ASID_MAP_INVALID);
    }
}

/// seL4 `deleteASID`: free the VSpace's ASID (if any) and clear the binding.
pub fn vspace_free_asid(vs_id: u64) {
    if let Some(asid) = vspace_get_asid(vs_id) {
        if asid != 0 {
            asid_pool_free(asid);
            vspace_set_asid(vs_id, 0);
        }
    }
}

/// seL4 `x86KSAllocatedIOPorts`: 65536 bits, 1024 u64 words, protected by the BKL.
static IOPORT_BITMAP: crate::sync::SyncCell<[u64; 1024]> =
    crate::sync::SyncCell::new([0u64; 1024]);

#[inline]
fn ioport_words() -> &'static mut [u64; 1024] { unsafe { &mut *IOPORT_BITMAP.get() } }

fn ioport_mask(lo: u64, hi: u64) -> u64 {
    // bits lo..=hi, both in 0..64
    let width = hi - lo + 1;
    if width >= 64 { u64::MAX } else { ((1u64 << width) - 1) << lo }
}

/// seL4 `isIOPortRangeFree`: true if no port in [first, last] is allocated.
pub fn ioport_range_free(first: u64, last: u64) -> bool {
    if first > last || last > 0xffff { return false; }
    let words = ioport_words();
    let low_word = (first >> 6) as usize;
    let high_word = (last >> 6) as usize;
    let low_index = first & 63;
    let high_index = last & 63;
    if low_word == high_word {
        return (words[low_word] & ioport_mask(low_index, high_index)) == 0;
    }
    if (words[low_word] & ioport_mask(low_index, 63)) != 0 { return false; }
    for w in (low_word + 1)..high_word {
        if words[w] != 0 { return false; }
    }
    (words[high_word] & ioport_mask(0, high_index)) == 0
}

/// seL4 `setIOPortMask`: mark/unmark [first, last] allocated.
pub fn ioport_set_range(first: u64, last: u64, set: bool) {
    if first > last || last > 0xffff { return; }
    let words = ioport_words();
    let low_word = (first >> 6) as usize;
    let high_word = (last >> 6) as usize;
    let low_index = first & 63;
    let high_index = last & 63;
    if low_word == high_word {
        let m = ioport_mask(low_index, high_index);
        if set { words[low_word] |= m; } else { words[low_word] &= !m; }
        return;
    }
    let m = ioport_mask(low_index, 63);
    if set { words[low_word] |= m; } else { words[low_word] &= !m; }
    for w in (low_word + 1)..high_word {
        words[w] = if set { u64::MAX } else { 0 };
    }
    let m = ioport_mask(0, high_index);
    if set { words[high_word] |= m; } else { words[high_word] &= !m; }
}

/// seL4 `ensurePortOperationAllowed`: [start, start+size) inside the cap range.
pub fn ioport_operation_allowed(id: u64, start: u64, size: u64) -> bool {
    match ioport_range(id) {
        Some((f, l)) => start >= f && start + size - 1 <= l,
        None => false,
    }
}

pub fn create_ioport(first: u64, last: u64) -> Option<u64> {
    let id = take_slot_obj(ObjType::IrqHandler)?;
    if let Some(i) = idx(id) {
        (*objs())[i].ty = ObjType::IoPort;
        (*objs())[i].asid_base = first;
        (*objs())[i].asid_used = last;
    }
    Some(id)
}

pub fn vcpu_set_tcb(vcpu_id: u64, tcb_id: u64) -> bool {
    if let Some(i) = idx(vcpu_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::Vcpu {
            (*objs())[i].tcb_tid = tcb_id as i32;
            if let Some(h) = vcpu_handle(vcpu_id) {
                return crate::vmm::set_tcb(h, tcb_id);
            }
            return true;
        }
    }
    false
}

pub fn vcpu_tcb(vcpu_id: u64) -> u64 {
    match idx(vcpu_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Vcpu => {
            let t = (*objs())[i].tcb_tid;
            if t > 0 { t as u64 } else { 0 }
        }
        _ => 0,
    }
}

/// Phys address of an EPT PML4 object page (seL4 cap_ept_pml4_cap base ptr).
pub fn ept_pml4_pa(id: u64) -> Option<u64> {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::EptPml4 && (*objs())[i].frame != 0 => {
            Some((*objs())[i].frame)
        }
        _ => None,
    }
}

/// Phys address of a VCPU object's bound TCB? helper for task lookup.
pub fn task_of_vcpu(vcpu_id: u64) -> Option<usize> {
    let t = vcpu_tcb(vcpu_id);
    if t == 0 { return None; }
    let tid = tcb_bound_tid(t);
    if tid > 0 && (tid as usize) < crate::sched::task_count() { Some(tid as usize) } else { None }
}

pub fn vcpu_vmread(vcpu_id: u64, field: u64) -> Option<u64> {
    let h = vcpu_handle(vcpu_id)?;
    crate::vmm::vmread_field(h, field as u32)
}

pub fn vcpu_vmwrite(vcpu_id: u64, field: u64, val: u64) -> bool {
    match vcpu_handle(vcpu_id) {
        Some(h) => crate::vmm::vmwrite_field(h, field as u32, val),
        None => false,
    }
}

/// TCB-bound VCPU object id (seL4 tcbArch.tcbVCPU).
pub fn tcb_vcpu(tcb_id: u64) -> Option<u64> {
    match idx(tcb_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb => {
            let v = (*objs())[i].tcb_vcpu;
            if v != 0 { Some(v) } else { None }
        }
        _ => None,
    }
}
pub fn tcb_set_vcpu(tcb_id: u64, vcpu_id: u64) {
    if let Some(i) = idx(tcb_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb { (*objs())[i].tcb_vcpu = vcpu_id; }
    }
}
/// EPT PML4 object id recorded on a TCB via TCB_SetEPTRoot.
pub fn tcb_set_vcpu_ept(tcb_id: u64, ept_id: u64) {
    if let Some(i) = idx(tcb_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb { (*objs())[i].tcb_ept = ept_id; }
    }
}
pub fn tcb_vcpu_ept(tcb_id: u64) -> u64 {
    match idx(tcb_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb => (*objs())[i].tcb_ept,
        _ => 0,
    }
}
/// I/O port capability range (first, last).
pub fn ioport_range(id: u64) -> Option<(u64, u64)> {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::IoPort => {
            Some(((*objs())[i].asid_base, (*objs())[i].asid_used))
        }
        _ => None,
    }
}

/// Record a debug name on a TCB (`seL4_DebugNameThread`, CONFIG_PRINTING).
pub fn tcb_set_name(tcb_id: u64, name: &[u8], len: usize) {
    if let Some(i) = idx(tcb_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb {
            let n = len.min(15);
            let mut buf = [0u8; 16];
            for k in 0..n { buf[k] = name[k]; }
            (*objs())[i].tcb_name = buf;
        }
    }
}
pub fn tcb_name(tcb_id: u64) -> [u8; 16] {
    match idx(tcb_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb => (*objs())[i].tcb_name,
        _ => [0; 16],
    }
}

/// Create an IOSpace object (seL4 master_iospace_cap / IOMMU DMA domain): the
/// backing I/O page-table root is allocated by the arch IOMMU module.
pub fn create_iospace() -> Option<u64> {
    let root = crate::vmm::iommu_create()?;
    let id = take_slot_obj(ObjType::IosSpace)?;
    if let Some(i) = idx(id) {
        (*objs())[i].frame = root;
        (*objs())[i].mmio_len = 4096;
    }
    Some(id)
}

pub fn iospace_root(id: u64) -> Option<u64> {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::IosSpace => {
            let r = (*objs())[i].frame;
            if r != 0 { Some(r) } else { None }
        }
        _ => None,
    }
}

/// seL4 `lookup_vtd_context_slot`: IOSpace caps carry the PCI request id in
/// their cap data (we store it in Cap.guard). Returns the IOMMU root PA and
/// attaches the rid to the domain context table.
pub fn iospace_bind_device(ios_id: u64, rid: u16) -> bool {
    let root = match iospace_root(ios_id) { Some(r) => r, None => return false };
    crate::vmm::iommu_attach(root, rid)
}

pub fn iospace_map(root: u64, iova: u64, hpa: u64, perms: u64) -> bool {
    crate::vmm::iommu_map(root, iova, hpa, 4096, perms)
}
pub fn iospace_unmap(root: u64, iova: u64) -> bool {
    crate::vmm::iommu_unmap(root, iova)
}

/// Physical address of an EPT table object page (PDPT/PD/PT are allocated by
/// the kernel when the PML4 object is created; each level's table page is
/// recorded in the object's `frame`).
/// Record that EPT table object `id` is attached under EPT PML4 `parent` at `gpa`.
pub fn ept_set_parent(id: u64, parent: u64, gpa: u64) {
    if let Some(i) = idx(id) {
        if (*objs())[i].live {
            (*objs())[i].ept_parent = parent;
            (*objs())[i].ept_gpa = gpa;
        }
    }
}
/// `(parent EPT PML4 id, gpa)` for a mapped EPT table object, None if unmapped.
pub fn ept_parent(id: u64) -> Option<(u64, u64)> {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ept_parent != 0 => {
            let e = &(*objs())[i];
            Some((e.ept_parent, e.ept_gpa))
        }
        _ => None,
    }
}

/// True when `pa` is the backing page of a live explicit EPT table object.
pub fn ept_table_is_object(pa: u64) -> bool {
    if pa == 0 { return false; }
    for i in 0..objs().len() {
        let e = &(*objs())[i];
        if e.live && (e.ty == ObjType::EptPdpt || e.ty == ObjType::EptPd || e.ty == ObjType::EptPt)
            && e.frame == pa {
            return true;
        }
    }
    false
}

pub fn ept_table_pa(id: u64) -> Option<u64> {
    match idx(id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::EptPml4
            || ((*objs())[i].live && ((*objs())[i].ty == ObjType::EptPdpt
                || (*objs())[i].ty == ObjType::EptPd || (*objs())[i].ty == ObjType::EptPt)) => {
            let f = (*objs())[i].frame;
            if f != 0 { Some(f) } else { None }
        }
        _ => None,
    }
}

/// Clear pending IPC state on an unbound TCB (seL4 suspend/cancelIPC).
pub fn tcb_clear_ipc_state(tcb_id: u64) {
    if let Some(i) = idx(tcb_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::Tcb {
            (*objs())[i].tcb_fault = FaultInfo::null();
        }
    }
}

/// seL4 `schedContext_unbindReply`: clear the reply object field of replies
/// owned by this SC (an SC is bound to a reply while donated).
pub fn sc_unbind_replies(sc_id: u64) {
    for i in 0..objs().len() {
        let e = &mut (*objs())[i];
        if e.live && e.ty == ObjType::Reply && e.tcb_sc == sc_id {
            e.tcb_sc = 0;
        }
    }
}

/// seL4 `schedContext_completeYieldTo`: nothing to clear in the side table;
/// the target's yield flag lives in the task. Drop any task's sc_yield_from
/// pointing at this SC.
pub fn sc_complete_yield_to(sc_id: u64) {
    for tid in 1..crate::sched::task_count() {
        let t = crate::sched::task_mut(tid);
        if t.sc_obj == sc_id { t.sc_yield_from = -1; }
    }
}

/// seL4 `sc_released`: the SC is active (has a refill ready) so it can be bound
/// to a blocked TCB. A configured SC with a budget is considered released.
pub fn sc_released(sc_id: u64) -> bool {
    sc_released_for_tcb(sc_id, 0)
}

/// seL4 `refill_update(period, budget, max_refills)`: update an active SC's
/// period/budget/max_refills while preserving its current refill list/phase.
pub fn sc_update_refill_params(sc_id: u64, budget: u64, period: u64, max_refills: u8) -> bool {
    let now = crate::clock::now();
    if sc_refill_update(sc_id, budget, period, max_refills, now) { return true; }
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => {
            sc_configure_refills(sc_id, budget, period, max_refills)
        }
        _ => false,
    }
}

/// seL4 `target->scCore = core`: record which core the SC is bound to.
pub fn sc_set_core(sc_id: u64, core: u64) {
    if let Some(i) = idx(sc_id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext {
            (*objs())[i].tcb_tid = core as i32;
        }
    }
}
pub fn sc_core(sc_id: u64) -> u64 {
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => (*objs())[i].tcb_tid.max(0) as u64,
        _ => 0,
    }
}

/// seL4 `sc_released(sc)` evaluated for the TCB currently attached to `sc_id`:
/// the SC is schedulable (has budget) and its head refill has remaining budget.
pub fn sc_released_for_tcb(sc_id: u64, tid: usize) -> bool {
    let _ = tid;
    match idx(sc_id) {
        Some(i) if (*objs())[i].live && (*objs())[i].ty == ObjType::SchedContext => {
            let e = &(*objs())[i];
            if e.sc_refill_max == 0 { return false; }
            let h = refill_head_val(e);
            // seL4 sc_released: refill_ready (head rTime <= now) and sufficient
            // (head has at least MIN_BUDGET); round-robin is always ready.
            if e.sc_period == 0 { h.1 > 0 || e.sc_budget > 0 } else { h.0 <= crate::clock::now() && h.1 > 0 }
        }
        _ => false,
    }
}

/// Object id of the VSpace whose ASID equals `asid` (0 if none). Used to
/// resolve the parent VSpace of a mapped PageTable/Frame cap: seL4 stores the
/// ASID in the cap and finds the root through the ASID table.
pub fn vspace_by_asid(asid: u64) -> u64 {
    if asid == 0 { return 0; }
    for i in 0..objs().len() {
        let e = &(*objs())[i];
        if e.live && e.ty == ObjType::VSpace && e.asid_used == asid {
            return OBJ_ID_BASE + (i as u64) + 1;
        }
    }
    0
}

/// Resolve the VSpace object id for a capability that stores a VSpace ASID
/// (seL4 findVSpaceForASID). easyos caps store the ASID in the cap payload.
pub fn mapped_vs_id(cap: &crate::cap::Cap) -> u64 {
    match cap.cap_type() {
        crate::cap::captype::FRAME => vspace_by_asid(cap.frame_mapped_asid()),
        crate::cap::captype::PAGE_TABLE | crate::cap::captype::PAGE_DIRECTORY
        | crate::cap::captype::PDPT => vspace_by_asid(cap.page_table_mapped_asid()),
        crate::cap::captype::IO_PAGE_TABLE => vspace_by_asid(cap.io_page_table_ioasid()),
        _ => 0,
    }
}

/// EPT PML4 object id whose assigned ASID equals `asid` (seL4
/// findEPTForASID: walk the ASID map asid_map_ept -> ept_root).
pub fn ept_pml4_by_asid(asid: u64) -> u64 {
    if asid == 0 { return 0; }
    // Prefer the ASID map (seL4 findEPTForASID).
    for i in 0..objs().len() {
        let e = &(*objs())[i];
        if e.live && e.ty == ObjType::EptPml4 && e.asid_used == asid {
            return OBJ_ID_BASE + (i as u64) + 1;
        }
    }
    // Compatibility: easyos permits an EPT cap that was never ASID-assigned
    // (its 16-bit payload carries the EPT PML4 object id low bits).
    0
}

/// Resolve an EPT cap payload value to the EPT PML4 object id: first as an
/// ASID (seL4 `asid_map_ept`), otherwise as the low 16 bits of the object id
/// (easyos compatibility for caps that were never ASID-assigned).
pub fn ept_pml4_by_ref(v: u64) -> u64 {
    let by_asid = ept_pml4_by_asid(v);
    if by_asid != 0 { return by_asid; }
    for i in 0..objs().len() {
        let e = &(*objs())[i];
        if e.live && e.ty == ObjType::EptPml4 && (OBJ_ID_BASE + (i as u64) + 1) & 0xffff == v & 0xffff {
            return OBJ_ID_BASE + (i as u64) + 1;
        }
    }
    0
}

/// Assign the ASID to an EPT PML4 object (performASIDPoolInvocation for EPT).
pub fn ept_set_asid(id: u64, asid: u64) {
    if let Some(i) = idx(id) {
        if (*objs())[i].live && (*objs())[i].ty == ObjType::EptPml4 {
            (*objs())[i].asid_used = asid;
        }
    }
}
