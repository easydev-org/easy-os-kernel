//! seL4 invocation decoder (split from syscall.rs; mirrors src/object/*.c).
#![allow(dead_code)]

use super::*;


// ---------------------------------------------------------------------------
// Domain
// ---------------------------------------------------------------------------

pub(super) fn decode_domain_invocation(a: &Args, length: u64) -> Result<(), u64> {
    let tid = a.tid;
    match a.label as u32 {
        INV_DOMAINSETSET => {
            // seL4 decodeDomainInvocation: truncated message, then domain range,
            // then the TCB extra cap (TruncatedMessage / InvalidArgument(1)).
            if length < 1 { return Err(SE_TRUNCATED_MESSAGE); }
            let domain = get_arg(tid, 0);
            if domain >= NUM_DOMAINS as u64 { error::set_invalid_argument(0); return Err(SE_INVALID_ARGUMENT); }
            // seL4 decodeDomainSetSet checks the domain range before looking
            // for the TCB extra cap (so a bad domain wins over a missing cap).
            if a.extra_caps_n() == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let tcap = a.extra_cap(tid, 0);
            let tcb_id = match tcap.kind() {
                ObjKind::Tcb(id) => id,
                _ => { error::set_invalid_argument(1); return Err(SE_INVALID_ARGUMENT); }
            };
            object::tcb_set_domain(tcb_id, domain as u8);
            let bound = object::tcb_bound_tid(tcb_id);
            if bound > 0 && (bound as usize) < sched::task_count() {
                sched::set_task_domain(bound as usize, domain as u8);
                if bound as usize == tid { sched::request_resched(); }
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        INV_DOMAINSCHEDULECONFIGURE => {
            if length < 3 { return Err(SE_TRUNCATED_MESSAGE); }
            // seL4 domain.c decodeDomainScheduleConfigure: error precedence is
            // index -> domain -> duration range -> end-marker consistency ->
            // starting schedule duration.
            let index = get_arg(tid, 0) as usize;
            let domain = get_arg(tid, 1);
            let duration = get_arg(tid, 2);
            if index >= sched::DOMAIN_SCHEDULE_LEN - 1 {
                error::set_range_error(0, (sched::DOMAIN_SCHEDULE_LEN - 2) as u64);
                return Err(SE_RANGE_ERROR);
            }
            if domain >= NUM_DOMAINS as u64 {
                error::set_range_error(0, (NUM_DOMAINS - 1) as u64);
                return Err(SE_RANGE_ERROR);
            }
            if duration > crate::abi::DSCHED_MAX_DURATION {
                error::set_invalid_argument(2);
                return Err(SE_INVALID_ARGUMENT);
            }
            if duration == 0 && domain != 0 {
                error::set_invalid_argument(1);
                return Err(SE_INVALID_ARGUMENT);
            }
            if index == sched::domain_schedule_start() && duration == 0 {
                error::set_invalid_argument(2);
                return Err(SE_INVALID_ARGUMENT);
            }
            sched::domain_schedule_configure(index, domain as u8, duration);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        INV_DOMAINSCHEDULESETSTART => {
            if length < 1 { return Err(SE_TRUNCATED_MESSAGE); }
            let index = get_arg(tid, 0) as usize;
            if index >= sched::DOMAIN_SCHEDULE_LEN {
                error::set_range_error(0, (sched::DOMAIN_SCHEDULE_LEN - 1) as u64);
                return Err(SE_RANGE_ERROR);
            }
            // seL4 invokeDomainScheduleSetStart ends the current schedule and
            // forces an immediate switch to the new start index.
            if sched::domain_schedule_entry(index).map_or(true, sched::dsched_is_end_marker) {
                error::set_invalid_argument(0);
                return Err(SE_INVALID_ARGUMENT);
            }
            sched::domain_schedule_set_start(index);
            sched::request_resched();
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        _ => Err(SE_ILLEGAL_OPERATION),
    }
}
