//! `op()` arms for the tcb subsystem (moved verbatim from syscall.rs).

use crate::sched;
use crate::error::{ERR_FAILED_LOOKUP, ERR_INVALID_CAPABILITY, ERR_INVALID_STATE, ERR_MISSING_CAPABILITY, ERR_OUT_OF_MEMORY, ERR_RANGE_ERROR};
use crate::syscall::*;


/// Install a Tcb capability bound to task `target` into caller `tid`'s CSpace.
/// Returns the capability slot, or ERR_* on failure.
fn install_tcb_cap(tid: usize, target: usize) -> u64 {
    if target == 0 || target >= sched::MAX_TASKS { return ERR_FAILED_LOOKUP; }
    let tcb_id = crate::object::tcb_create_for_task(target);
    if tcb_id == 0 { return ERR_OUT_OF_MEMORY; }
    // Ensure the target has a CSpace root CNode (all kernel-created tasks get
    // one at creation; this covers any legacy path).
    let cspace = match sched::task_cspace_of(target) {
        Some(cs) => cs,
        None => match sched::create_task_cspace(target) { Some(cs) => cs, None => 0 },
    };
    // Record the bound task's space roots on the TCB object.
    let cr3 = sched::task_ref(target).cr3;
    let _ = crate::object::tcb_set_space(tcb_id, cr3, cspace);
    {
        let _l = crate::sync::SCHED.lock();
        sched::task_mut_ref(target).tcb_obj = tcb_id;
    }
    // Give the task a capability to its own TCB (slot 60, SELF_TCB_SLOT) so it
    // can operate on itself through the seL4 TCB capability interface.
    let _ = sched::give_cap_at(target, 60, crate::cap::ObjKind::Tcb(tcb_id),
        crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT, 0);
    // Deterministic slot for the Tcb capability (TID_TCB_SLOT_BASE + tid) so a
    // caller can address the task it created through its Tcb capability; the
    // factory invocations return the scheduler tid for convenience only.
    const TID_TCB_SLOT_BASE: usize = 3800;
    let slot = TID_TCB_SLOT_BASE + target;
    // A recycled tid may still have the previous task's Tcb cap in the creator's
    // CSpace (the old task is dead): replace it with the new binding.
    let _ = sched::task_caps_mut(tid).take_cap(slot);
    if !sched::task_caps_mut(tid).mint_at(slot, crate::cap::ObjKind::Tcb(tcb_id),
        crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT, 0, 0) {
        let _ = crate::object::destroy(tcb_id);
        return ERR_OUT_OF_MEMORY;
    }
    target as u64
}

pub(crate) fn dispatch(tid: usize, code: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> Option<u64> {
    let _ = a4; let _ = a5;
    Some(match code {
        OP_SPAWN => {
            // TCB_M_SPAWN (on caller's Tcb cap): a1 = user ptr to an ELF image,
            // a2 = length. Returns a Tcb cap slot bound to the child task.
            let len = a2 as usize;
            if len == 0 || len > 8 * 1024 * 1024 {
                ERR_RANGE_ERROR
            } else {
                match copy_user_into(tid, a1, len) {
                    Some(buf) => match sched::spawn_child(tid, &buf) {
                        Some(c) => install_tcb_cap(tid, c),
                        None => ERR_OUT_OF_MEMORY,
                    },
                    None => ERR_FAILED_LOOKUP,
                }
            }
        }
        OP_SPAWN_SUSPEND => {
            // Like TCB_M_SPAWN but the child is left STOPPED (not runnable):
            // returns a Tcb cap slot bound to the suspended child.
            let len = a2 as usize;
            if len == 0 || len > 8 * 1024 * 1024 {
                ERR_RANGE_ERROR
            } else {
                match copy_user_into(tid, a1, len) {
                    Some(buf) => match sched::spawn_child_suspended(tid, &buf) {
                        Some(c) => install_tcb_cap(tid, c),
                        None => ERR_OUT_OF_MEMORY,
                    },
                    None => ERR_FAILED_LOOKUP,
                }
            }
        }
        OP_WAIT => {
            // seL4 model: waiting on a task's exit requires a Tcb capability
            // for it (there is no parentage bypass). The wait may name either
            // the Tcb cap slot (a1) or the task's tid (a0) when the caller holds
            // a Tcb capability bound to that task.
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            let _ = a1;
            if target >= sched::MAX_TASKS { ERR_FAILED_LOOKUP } else { sched::wait(target) }
        }
        OP_YIELD => {
            sched::yield_now();
            0
        }
        OP_SLEEP => {
            sched::sleep(a0);
            0
        }
        OP_TASK_CREATE => {
            // a0 = caller Tcb cap (dispatch), a1=entry, a2=user stack top,
            // a3=ptr to seg array, a4=count.
            let entry = a1;
            let stack = a2;
            let n = a4 as usize;
            if n == 0 || n > 16 {
                ERR_RANGE_ERROR
            } else {
                let mut segs: [crate::sched::Seg; 16] = [crate::sched::Seg { vaddr: 0, filesz: 0, memsz: 0, src: 0 }; 16];
                let mut ok = true;
                // Read the caller's seg array through its page tables (riscv M-mode
                // does not translate user VAs).
                let mut words = [0u64; 64];
                if !read_user_words(tid, a3, n * 4, &mut words) { words[0] = 0; ok = false; }
                for i in 0..n {
                    let vaddr = words[i * 4];
                    let filesz = words[i * 4 + 1];
                    let memsz = words[i * 4 + 2];
                    let src = words[i * 4 + 3];
                    if memsz < filesz {
                        ok = false;
                        break;
                    }
                    segs[i] = crate::sched::Seg { vaddr, filesz, memsz, src };
                }
                if !ok {
                    ERR_FAILED_LOOKUP
                } else {
                    // Copy each segment's file bytes into kernel memory first:
                    // `spawn_from_segments` dereferences `src` directly, which is
                    // wrong on riscv M-mode (no user-VA translation) and would
                    // also race a concurrent unmap on x86/aarch64.
                    let mut bufs: alloc::vec::Vec<alloc::vec::Vec<u8>> = alloc::vec::Vec::new();
                    let mut ok2 = true;
                    for i in 0..n {
                        let fsz = segs[i].filesz as usize;
                        if fsz == 0 {
                            bufs.push(alloc::vec::Vec::new());
                            continue;
                        }
                        if fsz > 8 * 1024 * 1024 {
                            ok2 = false;
                            break;
                        }
                        match copy_user_into(tid, segs[i].src, fsz) {
                            Some(v) => bufs.push(v),
                            None => { ok2 = false; break; }
                        }
                    }
                    if !ok2 {
                        ERR_FAILED_LOOKUP
                    } else {
                        for i in 0..n {
                            segs[i].src = bufs[i].as_ptr() as u64;
                        }
                        match sched::spawn_from_segments(tid, entry, stack, &segs[..n]) {
                            Some(c) => install_tcb_cap(tid, c),
                            None => ERR_OUT_OF_MEMORY,
                        }
                    }
                }
            }
        }
        OP_TASK_KILL => {
            // Issue #5: only kill a task in your own subtree (parent check).
            if !may_control(tid, a0 as usize) { ERR_MISSING_CAPABILITY }
            else if sched::kill_task(a0 as usize) { 0 } else { ERR_INVALID_STATE }
        }
        OP_TASK_SUSPEND => {
            // a0 = Tcb cap slot (Tcb object cap) or tid?  Use a1 = target tid.
            let target = a1 as usize;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) { return Some(ERR_MISSING_CAPABILITY); }
            if sched::suspend_task(target) { 0 } else { ERR_INVALID_STATE }
        }
        OP_TASK_RESUME => {
            // Issue #5: only resume a task you own.
            if !may_control(tid, a0 as usize) { ERR_MISSING_CAPABILITY }
            else if sched::resume_task(a0 as usize) { 0 } else { ERR_INVALID_STATE }
        }
        OP_TASK_START => {
            // Ownership gate (issue #5 pattern): only the spawner/parent (or the
            // task itself) may release a suspended task. Without this any task
            // could start any other zone's suspended task.
            if !may_control(tid, a0 as usize) { ERR_MISSING_CAPABILITY }
            else if sched::start_task(a0 as usize) { 1 } else { ERR_INVALID_STATE }
        }
        OP_TASK_ALIVE => {
            // Liveness probe for a session peer: alive iff the task exists and is
            // not dead/unused/faulted-parked. Lets a server reap a session whose
            // client died without sending CLOSE (no leaked session slots).
            let t = a0 as usize;
            let alive = t != 0
                && t < sched::MAX_TASKS
                && {
                    let st = sched::task_ref(t).state;
                    st != sched::ST_DEAD && st != sched::ST_UNUSED
                };
            if alive { 1 } else { 0 }
        }
        OP_TASK_STATE => {
            // Raw task state (for supervisors to tell FAULTED from DEAD).
            let t = a0 as usize;
            if t < sched::MAX_TASKS { sched::task_ref(t).state as u64 } else { 0 }
        }
        OP_THREAD_CREATE => {
            // a0 = caller Tcb cap (dispatch), a1 = entry, a2 = user stack top,
            // a3 = arg. Creates a task that SHARES the caller's address space
            // (seL4 VSpace sharing) and returns a Tcb cap slot bound to it.
            match sched::thread_create(tid, a1, a2, a3) {
                Some(c) => install_tcb_cap(tid, c),
                None => ERR_OUT_OF_MEMORY,
            }
        }
        OP_THREAD_PARK => {
            sched::park_self();
            0
        }
        OP_THREAD_UNPARK => {
            // Issue #5: only unpark a thread you own.
            if !may_control(tid, a0 as usize) { ERR_MISSING_CAPABILITY }
            else if sched::unpark_task(a0 as usize) { 0 } else { ERR_INVALID_STATE }
        }
        OP_SET_PRIORITY => {
            // rdi = target tid, rsi = priority (0 = highest). Affects scheduling
            // order on the target's run-queue; same-prio tasks stay round-robin.
            // seL4 MCP: the caller may not assign a priority higher (smaller)
            // than its own maximum controlled priority (caller's mcp, or its
            // own priority if mcp is looser — mcp >= own prio is clamped).
            let target = a0 as usize;
            let p = a1 as u8;
            let limit = {
                let c = sched::task_ref(tid);
                let own = c.prio;
                let mcp = c.mcp;
                // effective ceiling = the higher-priority of own prio and mcp
                // (numerically smaller).
                if mcp < own { mcp } else { own }
            };
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target)
                || p < limit {
                ERR_MISSING_CAPABILITY
            } else {
                sched::set_priority(target, p);
                0
            }
        }
        OP_SET_SCHED_CONTEXT => {
            // rdi = target tid, rsi = budget (ticks/period), rdx = period (ticks).
            let target = a0 as usize;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) {
                ERR_MISSING_CAPABILITY
            } else {
                sched::set_scheduling_context(target, a1, a2);
                0
            }
        }
        OP_TICKS_RUN => {
            // Read-only CPU-share accounting. Target 0 (the idle/boot context)
            // is readable by anyone; another task only by its controller.
            let target = a0 as usize;
            if target >= sched::MAX_TASKS || (target != 0 && !may_control(tid, target)) {
                ERR_MISSING_CAPABILITY
            } else {
                sched::ticks_run_of(target)
            }
        }
        OP_TCB_SC_REMAINING => {
            let target = a0 as usize;
            // Readable by the task controller, or by a server currently holding
            // the SC donated from `target` (seL4 MCS: the donated SC belongs to
            // the server for the duration of the Call).
            let donated_here = target != 0 && sched::task_ref(tid).sc_donated_from == target as i16;
            if target == 0 || target >= sched::MAX_TASKS
                || !(may_control(tid, target) || donated_here) {
                ERR_MISSING_CAPABILITY
            } else {
                sched::sc_remaining_of(target)
            }
        }
        OP_SET_MCP => {
            // a0 = target tid, a1 = new MCP. seL4 TCB_SetMCPriority: the new MCP
            // may not be higher (smaller) than the caller effective ceiling.
            let target = a0 as usize;
            let mcp = a1 as u8;
            let limit = {
                let c = sched::task_ref(tid);
                let own = c.prio;
                let cur = c.mcp;
                if cur < own { cur } else { own }
            };
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target)
                || mcp < limit {
                ERR_MISSING_CAPABILITY
            } else {
                if sched::set_mcp(target, mcp) { 0 } else { ERR_INVALID_STATE }
            }
        }
        OP_GET_MCP => {
            let target = a0 as usize;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) {
                return Some(ERR_INVALID_CAPABILITY);
            }
            sched::mcp_of(target) as u64
        }
        OP_SET_DOMAIN => {
            // a0 = target tid, a1 = domain (0 = unrestricted, 1..=MAX_DOMAINS-1).
            // seL4 TCB_SetDomain: caller controls domain of a task it controls.
            let target = a0 as usize;
            let domain = a1 as u8;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target)
                || (domain as usize >= sched::MAX_DOMAINS && domain != 0xFF) {
                ERR_MISSING_CAPABILITY
            } else if sched::set_task_domain(target, domain) { 0 } else { ERR_INVALID_STATE }
        }
        OP_GET_DOMAIN => {
            let target = a0 as usize;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) {
                return Some(ERR_INVALID_CAPABILITY);
            }
            sched::task_domain_of(target) as u64
        }
        OP_DOMAIN_SCHEDULE => {
            // a0 = user ptr to domain list (u64 words, 0..=MAX_DOMAINS entries),
            // a1 = count. Configures the BSP domain schedule (seL4 sched_domain)
            // or disables it when count == 0. Requires Root cap (dispatch).
            let count = a1 as usize;
            if count > sched::MAX_DOMAINS { return Some(ERR_RANGE_ERROR); }
            let mut words = [0u64; sched::MAX_DOMAINS];
            if count > 0 && !read_user_words(tid, a0, count, &mut words) { return Some(ERR_FAILED_LOOKUP); }
            let mut doms = [0u8; sched::MAX_DOMAINS];
            for i in 0..count {
                if words[i] as usize >= sched::MAX_DOMAINS { return Some(ERR_RANGE_ERROR); }
                doms[i] = words[i] as u8;
            }
            if sched::set_domain_schedule(&doms[..count]) { 0 } else { ERR_INVALID_STATE }
        }
        OP_SET_AFFINITY => {
            // a0 = target tid, a1 = core (0..online_cores or 0xff = pooled).
            let target = a0 as usize;
            let cpu = a1;
            let n = crate::smp::online_cores() as u64;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target)
                || !(cpu < n || cpu == 0xff) {
                ERR_MISSING_CAPABILITY
            } else {
                sched::set_pref_cpu(target, cpu as u8);
                0
            }
        }
        OP_CPU_COUNT => crate::smp::online_cores() as u64,
        OP_CORE_ID => crate::smp::this_cpu() as u64,
        OP_DISABLE_FPU => {
            // seL4_TCBFlag_fpuDisabled for the caller: subsequent switches skip its
            // FXSAVE/FXRSTOR (like sel4bench's default IPC threads). Returns 0.
             { sched::task_mut_ref(tid).fpu_disabled = true; }
            0
        }
        OP_FAULT_INFO => {
            // rdi = faulted tid, rsi = user ptr to [u64;3] (addr,rip,err).
            // The faulted task's parent OR the handler currently holding its
            // fault reply capability (fault endpoint receiver) may inspect it.
            let ftarget = a0 as usize;
            let is_handler = ftarget != 0 && ftarget < sched::MAX_TASKS
                && sched::task_ref(ftarget).call_server == tid as i16
                && sched::task_ref(ftarget).faulting;
            if !is_handler && !may_control(tid, ftarget) { return Some(ERR_MISSING_CAPABILITY); }
            match sched::fault_info(a0 as usize) {
                Some((addr, rip, err)) => {
                    let words = [addr, rip, err];
                    // Write through the caller's page tables; bad pointer => failure.
                    if !write_user_words(tid, a1, &words, 3) { return Some(ERR_FAILED_LOOKUP); }
                    1
                }
                None => ERR_FAILED_LOOKUP,
            }
        }
        OP_TCB_CREATE => {
            // a0 = caller Tcb cap (dispatch), a1 = VSpace cap slot, a2 = entry,
            // a3 = stack top, a4 = arg. Creates a suspended task in that VSpace
            // and returns a Tcb cap slot bound to it.
            let vs = match sched::task_caps(tid).get(a1 as usize) {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::VSpace(vid) => Some(vid),
                    _ => None,
                },
                _ => None,
            };
            match vs.and_then(|vid| crate::object::vspace_root(vid)) {
                Some(root) => match sched::create_task_in_space(tid, root, a2, a3, a4) {
                    Some(c) => install_tcb_cap(tid, c),
                    None => ERR_OUT_OF_MEMORY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_TCB_CONFIGURE => {
            // rdi = TCB cap slot, rsi = entry, rdx = stack top.
            match  { sched::task_caps_mut(tid).get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Tcb(id) => {
                        if crate::object::tcb_configure(id, a1, a2) { 0 } else { ERR_INVALID_STATE }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_TCB_BIND_RUN => {
            // rdi = TCB cap slot, rsi = SC cap slot, rdx = target tid. Binds the
            // retyped TCB+SC objects to an existing task (sets the task's MCS
            // scheduling context from the SC object and records the TCB) — proving
            // the retyped objects actually govern a running task.
            if !may_control(tid, a2 as usize) { return Some(ERR_MISSING_CAPABILITY); }
            let tcb_cap =  { sched::task_caps_mut(tid).get(a0 as usize) };
            let sc_cap =  { sched::task_caps_mut(tid).get(a1 as usize) };
            let tcb_ok = tcb_cap.map(|c| c.rights.contains(crate::cap::Rights::WRITE)).unwrap_or(false);
            let sc_ok = sc_cap.map(|c| c.rights.contains(crate::cap::Rights::WRITE)).unwrap_or(false);
            if !tcb_ok || !sc_ok { return Some(ERR_INVALID_CAPABILITY); }
            let tcb_kind = tcb_cap.map(|c| c.kind);
            let sc_kind = sc_cap.map(|c| c.kind);
            match (tcb_kind, sc_kind) {
                (Some(crate::cap::ObjKind::Tcb(tcb_id)), Some(crate::cap::ObjKind::SchedContext(sc_id))) => {
                    if sched::bind_tcb_sc(tcb_id, sc_id, a2 as usize) { 0 } else { ERR_INVALID_STATE }
                }
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_TCB_SET_TLS => {
            // a0 = tid, a1 = TLS base (x86 FS_BASE / aarch64 TPIDR_EL0 / riscv tp).
            let target = a0 as usize;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) { return Some(ERR_MISSING_CAPABILITY); }
            sched::set_tls_base(target, a1);
            0
        }
        OP_TCB_RESUME => {
            // a0 = tid: resume a task parked in a delegated syscall or fault.
            // Allowed for the owner (may_control) or the fault-endpoint handler
            // holding the task's reply capability.
            let target = a0 as usize;
            let is_handler = target != 0 && target < sched::MAX_TASKS
                && sched::task_ref(target).call_server == tid as i16
                && sched::task_ref(target).faulting;
            if !is_handler && !may_control(tid, target) { return Some(ERR_MISSING_CAPABILITY); }
            if sched::resume_task(target) { 1 } else { ERR_INVALID_STATE }
        }
        OP_TCB_SET_SPACE => {
            // a0 = tid, a1 = VSpace cap slot, a2 = optional CSpace root CNode
            // cap slot (u64::MAX keeps the current CSpace). seL4 TCB_SetSpace:
            // sets the task's VSpace and CSpace together.
            let target = a0 as usize;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) { return Some(ERR_MISSING_CAPABILITY); }
            let root = if a1 == u64::MAX {
                None // keep the current VSpace
            } else {
                match sched::task_caps(tid).get(a1 as usize) {
                    Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                        crate::cap::ObjKind::VSpace(vid) => match crate::object::vspace_root(vid) {
                            Some(r) => Some(r),
                            None => return Some(ERR_INVALID_CAPABILITY),
                        },
                        _ => return Some(ERR_INVALID_CAPABILITY),
                    },
                    _ => return Some(ERR_INVALID_CAPABILITY),
                }
            };
            if a2 != u64::MAX {
                if a2 == 0 {
                    if !sched::clear_task_cspace(target) { return Some(ERR_INVALID_STATE); }
                } else {
                    match sched::task_caps(tid).get(a2 as usize) {
                        Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                            crate::cap::ObjKind::CNode(cn) => {
                                if !sched::set_task_cspace(target, cn) { return Some(ERR_INVALID_CAPABILITY); }
                            }
                            _ => return Some(ERR_INVALID_CAPABILITY),
                        },
                        _ => return Some(ERR_INVALID_CAPABILITY),
                    }
                }
            }
            if let Some(r) = root { sched::set_task_space(target, r); }
            0
        }
        OP_TCB_READ_REGS => {
            // a0 = tid, a1 = caller out ptr, a2 = count (<= TRAP_WORDS).
            // Reads the task's TCB register context (seL4 TCB.ReadRegisters).
            let target = a0 as usize;
            if !may_control(tid, target) && !fault_handler_for(tid, target) { return Some(ERR_MISSING_CAPABILITY); }
            let n = core::cmp::min(a2 as usize, crate::arch::TRAP_WORDS);
            if n == 0 { return Some(0); }
            match sched::delegated_frame(target) {
                Some(w) => {
                    if !write_user_words(tid, a1, &w, n) { return Some(ERR_FAILED_LOOKUP); }
                    n as u64
                }
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_TCB_WRITE_REGS => {
            // a0 = tid, a1 = caller in ptr, a2 = count (<= TRAP_WORDS).
            let target = a0 as usize;
            if !may_control(tid, target) && !fault_handler_for(tid, target) { return Some(ERR_MISSING_CAPABILITY); }
            let n = core::cmp::min(a2 as usize, crate::arch::TRAP_WORDS);
            if n == 0 { return Some(0); }
            let mut w = [0u64; crate::arch::TRAP_WORDS];
            if !read_user_words(tid, a1, n, &mut w) { return Some(ERR_FAILED_LOOKUP); }
            if sched::write_delegated_frame(target, &w, n) { n as u64 } else { ERR_INVALID_STATE }
        }
        OP_TCB_GET_TLS => {
            let target = a0 as usize;
            if !may_control(tid, target) { return Some(ERR_MISSING_CAPABILITY); }
            sched::get_tls_base(target).unwrap_or(ERR_FAILED_LOOKUP)
        }
        OP_TCB_TASK_EXIT_CODE => {
            let target = a0 as usize;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) {
                return Some(ERR_INVALID_CAPABILITY);
            }
            // A full u64::MAX is also the "not available" sentinel: report a
            // recorded -1 exit code as u64::MAX (indistinguishable, same value).
            sched::task_exit_code_opt(target).unwrap_or(ERR_FAILED_LOOKUP)
        }
        OP_TCB_SET_DELEGATE => {
            // a0 = tid, a1 = 0/1: enable (or clear) syscall delegation. When on,
            // the task's syscalls are saved into its TCB register context and
            // delivered to its fault endpoint as kind-3 fault messages.
            let target = a0 as usize;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) { return Some(ERR_MISSING_CAPABILITY); }
            if sched::set_delegating(target, a1 != 0) { 0 } else { ERR_INVALID_STATE }
        }
        OP_TCB_CREATE_THREAD => {
            // a0 = Tcb cap slot, a1 = VSpace cap slot, a2 = arg -> tid or ERR_*.
            let tcb_id = match  { sched::task_caps_mut(tid).get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Tcb(x) => x,
                    _ => return Some(ERR_INVALID_CAPABILITY),
                },
                _ => return Some(ERR_INVALID_CAPABILITY),
            };
            let vs = match  { sched::task_caps_mut(tid).get(a1 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::VSpace(vid) => crate::object::vspace_root(vid),
                    _ => None,
                },
                _ => None,
            };
            match vs {
                Some(root) => match sched::create_task_with_tcb(tid, tcb_id, root, a2) {
                    Some(t) => {
                        let _ = crate::object::tcb_set_space(tcb_id, root, 0);
                        // Give the new task its own Tcb cap (slot 60) and install
                        // a Tcb cap for it in the creator's CSpace (slot 300+t).
                        let _ = sched::give_cap_at(t, 60, crate::cap::ObjKind::Tcb(tcb_id),
                            crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT, 0);
                        let slot = 3800 + t;
                        let _ = sched::task_caps_mut(tid).take_cap(slot);
                        let _ = sched::task_caps_mut(tid).mint_at(slot, crate::cap::ObjKind::Tcb(tcb_id),
                            crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT, 0, 0);
                        t as u64
                    }
                    None => ERR_OUT_OF_MEMORY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_TCB_CAP_SET_TLS => {
            let (_, target) = match tcb_cap_write(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            sched::set_tls_base(target, a1);
            0
        }
        OP_TCB_CAP_SET_PRIORITY => {
            let (_, target) = match tcb_cap_write(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            let p = a1 as u8;
            let limit = {
                let c = sched::task_ref(tid);
                let own = c.prio;
                let mcp = c.mcp;
                if mcp < own { mcp } else { own }
            };
            if p < limit { return Some(ERR_MISSING_CAPABILITY); }
            sched::set_priority(target, p);
            0
        }
        OP_TCB_CAP_KILL => {
            let (_, target) = match tcb_cap_write(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            if sched::kill_task(target) { 0 } else { ERR_INVALID_STATE }
        }
        OP_TCB_CAP_START => {
            let (_, target) = match tcb_cap_write(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            if sched::start_task(target) { 0 } else { ERR_INVALID_STATE }
        }
        OP_TCB_CAP_FAULT_EP => {
            let (_, target) = match tcb_cap_write(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            if a1 == u64::MAX {
                if sched::set_fault_endpoint(target, 0) { 0 } else { ERR_INVALID_STATE }
            } else {
                match  { sched::task_caps_mut(tid).get(a1 as usize) } {
                    Some(c) => match c.kind {
                        crate::cap::ObjKind::Endpoint(eid) => {
                            if !(c.rights.contains(crate::cap::Rights::WRITE)
                                || c.rights.contains(crate::cap::Rights::GRANT)) {
                                return Some(ERR_MISSING_CAPABILITY);
                            }
                            if sched::set_fault_endpoint(target, eid) { 0 } else { ERR_INVALID_STATE }
                        }
                        _ => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                }
            }
        }
        OP_TCB_CAP_TIMEOUT_EP => {
            let (_, target) = match tcb_cap_write(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            if a1 == u64::MAX {
                if sched::set_timeout_endpoint(target, 0) { 0 } else { ERR_INVALID_STATE }
            } else {
                match  { sched::task_caps_mut(tid).get(a1 as usize) } {
                    Some(c) => match c.kind {
                        crate::cap::ObjKind::Endpoint(eid) => {
                            if !(c.rights.contains(crate::cap::Rights::WRITE)
                                || c.rights.contains(crate::cap::Rights::GRANT)) {
                                return Some(ERR_MISSING_CAPABILITY);
                            }
                            if sched::set_timeout_endpoint(target, eid) { 0 } else { ERR_INVALID_STATE }
                        }
                        _ => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                }
            }
        }
        OP_TCB_CAP_SUSPEND => {
            let (_, target) = match tcb_cap_write(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            if sched::suspend_task(target) { 0 } else { ERR_INVALID_STATE }
        }
        OP_TCB_CAP_GET_TLS => {
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            sched::get_tls_base(target).unwrap_or(ERR_FAILED_LOOKUP)
        }
        OP_TCB_CAP_GET_PRIORITY => {
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            sched::priority_of(target) as u64
        }
        OP_TCB_CAP_GET_AFFINITY => {
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            sched::pref_cpu_of(target) as u64
        }
        OP_TCB_CAP_SET_AFFINITY => {
            let (_, target) = match tcb_cap_write(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            let n = crate::smp::online_cores() as u64;
            if !(a1 < n || a1 == 0xff) { return Some(ERR_RANGE_ERROR); }
            sched::set_pref_cpu(target, a1 as u8);
            0
        }
        OP_TCB_CAP_SET_SPACE => {
            // a0 = Tcb cap slot, a1 = VSpace cap slot (u64::MAX keeps), a2 =
            // CSpace root CNode cap slot (u64::MAX keeps, 0 clears).
            let (tcb_id, target) = match tcb_cap_write(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            let mut root = 0u64;
            if a1 != u64::MAX {
                match sched::task_caps(tid).get(a1 as usize) {
                    Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                        crate::cap::ObjKind::VSpace(vid) => match crate::object::vspace_root(vid) {
                            Some(r) => root = r,
                            None => return Some(ERR_INVALID_CAPABILITY),
                        },
                        _ => return Some(ERR_INVALID_CAPABILITY),
                    },
                    _ => return Some(ERR_INVALID_CAPABILITY),
                }
            }
            let mut cspace = u64::MAX;
            if a2 != u64::MAX && a2 != 0 {
                {
                    match sched::task_caps(tid).get(a2 as usize) {
                        Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                            crate::cap::ObjKind::CNode(cn) => cspace = cn,
                            _ => return Some(ERR_INVALID_CAPABILITY),
                        },
                        _ => return Some(ERR_INVALID_CAPABILITY),
                    }
                }
            }
            // Store on the TCB object (pending configuration) and, if the task
            // is already bound, apply immediately.
            let (_, cur_cs) = crate::object::tcb_space_of(tcb_id).unwrap_or((0, 0));
            if !crate::object::tcb_set_space(tcb_id, root, if cspace == u64::MAX { cur_cs } else { cspace }) {
                return Some(ERR_INVALID_CAPABILITY);
            }
            if target != 0 && target < sched::MAX_TASKS && sched::task_ref(target).state != sched::ST_UNUSED {
                if root != 0 { sched::set_task_space(target, root); }
                if cspace != u64::MAX {
                    if cspace == 0 { sched::clear_task_cspace(target); } else { sched::set_task_cspace(target, cspace); }
                }
            }
            0
        }
        OP_TCB_CAP_READ_REGS => {
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            let n = core::cmp::min(a2 as usize, crate::arch::TRAP_WORDS);
            if n == 0 { return Some(0); }
            match sched::delegated_frame(target) {
                Some(w) => {
                    if !write_user_words(tid, a1, &w, n) { return Some(ERR_FAILED_LOOKUP); }
                    n as u64
                }
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_TCB_CAP_WRITE_REGS => {
            let (_, target) = match tcb_cap_write(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            let n = core::cmp::min(a2 as usize, crate::arch::TRAP_WORDS);
            if n == 0 { return Some(0); }
            let mut w = [0u64; crate::arch::TRAP_WORDS];
            if !read_user_words(tid, a1, n, &mut w) { return Some(ERR_FAILED_LOOKUP); }
            if sched::write_delegated_frame(target, &w, n) { n as u64 } else { ERR_INVALID_STATE }
        }
        OP_TCB_CAP_SAVE_CALLER => {
            // Save the caller's reply binding for the task bound to this Tcb cap
            // into the invoking task's table (seL4 TCB_SaveCaller on a TCB cap).
            let (_, target) = match tcb_cap_write(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            let t = sched::task_mut_ref(target);
            if t.pending_reply_to < 0 { return Some(ERR_INVALID_STATE); }
            let caller = t.pending_reply_to;
            let seq = t.pending_reply_seq;
            t.pending_reply_to = -1;
            t.pending_reply_ep = 0;
            t.pending_reply_seq = 0;
            match crate::object::create(crate::object::ObjType::Reply) {
                Some(id) => {
                    if !crate::object::reply_obj_set(id, caller, seq) { let _ = crate::object::destroy(id); return Some(ERR_INVALID_STATE); }
                    match  { sched::task_caps_mut(tid).mint(
                        crate::cap::ObjKind::Reply(id),
                        crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT,
                        0,
                    ) } {
                        Some(slot) => slot as u64,
                        None => { let _ = crate::object::destroy(id); ERR_OUT_OF_MEMORY }
                    }
                }
                None => ERR_OUT_OF_MEMORY,
            }
        }
        OP_TCB_CAP_RESUME => {
            // seL4 TCB_Resume. A TCB object may not be bound to a task yet (the
            // caller retyped it, configured it, set its space and now resumes it):
            // bind a fresh scheduler task to it first, then make it runnable.
            let (tcb_id, target) = match tcb_cap_write(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            if sched::resume_task(target) { return Some(1); }
            if sched::task_ref(target).state == sched::ST_SUSPENDED {
                if sched::start_task(target) { return Some(1); }
            }
            // Not bound/running: materialize a task from the TCB object.
            if crate::object::tcb_bound_tid(tcb_id) <= 0
                || sched::task_ref(crate::object::tcb_bound_tid(tcb_id) as usize).state == sched::ST_UNUSED {
                let (entry, stack) = match crate::object::tcb_config(tcb_id) { Some(v) => v, None => return Some(ERR_INVALID_STATE) };
                if entry == 0 || stack == 0 { return Some(ERR_INVALID_STATE); }
                let (vroot, croot) = crate::object::tcb_space_of(tcb_id).unwrap_or((0, 0));
                if vroot == 0 { return Some(ERR_INVALID_STATE); }
                match sched::create_task_with_tcb(tid, tcb_id, vroot, 0) {
                    Some(nt) => {
                        if croot != 0 { sched::set_task_cspace(nt, croot); }
                        if sched::start_task(nt) { return Some(1); }
                        return Some(ERR_INVALID_STATE);
                    }
                    None => return Some(ERR_OUT_OF_MEMORY),
                }
            }
            ERR_INVALID_STATE
        }
        OP_SET_FAULT_ENDPOINT => {
            // a0 = target tid, a1 = caller's Endpoint cap slot (u64::MAX clears).
            let target = a0 as usize;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) { return Some(ERR_MISSING_CAPABILITY); }
            if a1 == u64::MAX {
                if sched::set_fault_endpoint(target, 0) { 0 } else { ERR_INVALID_STATE }
            } else {
                match  { sched::task_caps_mut(tid).get(a1 as usize) } {
                    Some(c) => match c.kind {
                        crate::cap::ObjKind::Endpoint(eid) => {
                            if !(c.rights.contains(crate::cap::Rights::WRITE)
                                || c.rights.contains(crate::cap::Rights::GRANT)) {
                                return Some(ERR_MISSING_CAPABILITY);
                            }
                            if sched::set_fault_endpoint(target, eid) { 0 } else { ERR_INVALID_STATE }
                        }
                        _ => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                }
            }
        }
        OP_SET_TIMEOUT_ENDPOINT => {
            // a0 = target tid, a1 = caller's Endpoint cap slot (u64::MAX clears).
            let target = a0 as usize;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) { return Some(ERR_MISSING_CAPABILITY); }
            if a1 == u64::MAX {
                if sched::set_timeout_endpoint(target, 0) { 0 } else { ERR_INVALID_STATE }
            } else {
                match  { sched::task_caps_mut(tid).get(a1 as usize) } {
                    Some(c) => match c.kind {
                        crate::cap::ObjKind::Endpoint(eid) => {
                            if !(c.rights.contains(crate::cap::Rights::WRITE)
                                || c.rights.contains(crate::cap::Rights::GRANT)) {
                                return Some(ERR_MISSING_CAPABILITY);
                            }
                            if sched::set_timeout_endpoint(target, eid) { 0 } else { ERR_INVALID_STATE }
                        }
                        _ => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                }
            }
        }
        OP_MAP_INTO => {
            // a0 = Tcb cap of the target task, a1 = SharedPage cap slot, a2 = VA.
            let target = match tcb_cap_write(tid, a0) { Some((_, t)) => t, None => return Some(ERR_INVALID_CAPABILITY) };
            let slot = a1 as usize;
            let va = a2;
            if target == 0 || target >= sched::MAX_TASKS {
                ERR_MISSING_CAPABILITY
            } else {
                match  { sched::task_caps_mut(tid).get(slot) } {
                    Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                        crate::cap::ObjKind::SharedPage(id) => match crate::object::shared_frame(id) {
                            Some(frame) => {
                                let cr3 =  { sched::task_mut_ref(target).cr3 };
                                if cr3 == 0 {
                                    ERR_INVALID_STATE
                                } else {
                                    // seL4 Page_Map: permissions bounded by the
                                    // SharedPage cap rights (a READ-only cap is
                                    // mapped read-only, not writable).
                                    let mut flags = crate::arch::map::READ | crate::arch::map::USER;
                                    if c.rights.contains(crate::cap::Rights::WRITE) {
                                        flags |= crate::arch::map::WRITE;
                                    }
                                    crate::arch::map_page(cr3, va & !0xfff, frame, flags);
                                    va
                                }
                            }
                            None => ERR_FAILED_LOOKUP,
                        },
                        _ => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                }
            }
        }
        OP_TCB_CAP_SET_SC => {
            let (_, target) = match tcb_cap_write(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            sched::set_scheduling_context(target, a1, a2);
            0
        }
        OP_TCB_CAP_TICKS_RUN => {
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            if target >= sched::MAX_TASKS { return Some(0); }
            sched::ticks_run_of(target)
        }
        OP_TCB_CAP_DISABLE_FPU => {
            let (_, target) = match tcb_cap_write(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            sched::task_mut_ref(target).fpu_disabled = true;
            0
        }
        OP_TCB_CAP_SET_MCP => {
            let (_, target) = match tcb_cap_write(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            let mcp = a1 as u8;
            let limit = { let c = sched::task_ref(tid); let own = c.prio; let cur = c.mcp; if cur < own { cur } else { own } };
            if mcp < limit { return Some(ERR_MISSING_CAPABILITY); }
            if sched::set_mcp(target, mcp) { 0 } else { ERR_INVALID_STATE }
        }
        OP_TCB_CAP_GET_MCP => {
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            sched::mcp_of(target) as u64
        }
        OP_TCB_CAP_SET_DOMAIN => {
            let (_, target) = match tcb_cap_write(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            let domain = a1 as u8;
            if domain as usize >= sched::MAX_DOMAINS && domain != 0xFF { return Some(ERR_MISSING_CAPABILITY); }
            if sched::set_task_domain(target, domain) { 0 } else { ERR_INVALID_STATE }
        }
        OP_TCB_CAP_GET_DOMAIN => {
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            sched::task_domain_of(target) as u64
        }
        OP_TCB_CAP_SET_DELEGATE => {
            let (_, target) = match tcb_cap_write(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            if sched::set_delegating(target, a1 != 0) { 0 } else { ERR_INVALID_STATE }
        }
        OP_TCB_CAP_EXIT_CODE => {
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            if target >= sched::MAX_TASKS { return Some(ERR_FAILED_LOOKUP); }
            sched::task_exit_code_opt(target).unwrap_or(ERR_FAILED_LOOKUP)
        }
        OP_TCB_CAP_ALIVE => {
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            if target >= sched::MAX_TASKS { return Some(0); }
            let st = sched::task_ref(target).state;
            if st != sched::ST_DEAD && st != sched::ST_UNUSED { 1 } else { 0 }
        }
        OP_TCB_CAP_STATE => {
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            if target >= sched::MAX_TASKS { return Some(0); }
            sched::task_ref(target).state as u64
        }
        OP_TCB_CAP_FAULT_INFO => {
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            if target >= sched::MAX_TASKS { return Some(ERR_FAILED_LOOKUP); }
            match sched::fault_info(target) {
                Some((addr, rip, err)) => {
                    let words = [addr, rip, err];
                    if !write_user_words(tid, a1, &words, 3) { return Some(ERR_FAILED_LOOKUP); }
                    1
                }
                None => ERR_FAILED_LOOKUP,
            }
        }
        OP_TCB_CAP_SC_REMAINING => {
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            if target >= sched::MAX_TASKS { return Some(0); }
            sched::sc_remaining_of(target)
        }
        OP_TCB_CAP_TID => {
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            if target >= sched::MAX_TASKS { 0 } else { target as u64 }
        }
        OP_TCB_CAP_UNPARK => {
            let (_, target) = match tcb_cap_write(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            if sched::unpark_task(target) { 0 } else { ERR_INVALID_STATE }
        }
        OP_TCB_CAP_GET_SPACE => {
            // seL4 TCB_GetCSpace: install a CNode capability to the bound task's
            // CSpace root into the caller's table and return its slot.
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            if target >= sched::MAX_TASKS { return Some(ERR_FAILED_LOOKUP); }
            let cn = match sched::task_cspace_of(target) { Some(c) => c, None => return Some(ERR_FAILED_LOOKUP) };
            match sched::task_caps_mut(tid).mint(
                crate::cap::ObjKind::CNode(cn),
                crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT, 0) {
                Some(s) => s as u64,
                None => ERR_OUT_OF_MEMORY,
            }
        }
        OP_TCB_CAP_IPC_BUF => {
            // The bound task's IPC buffer user VA (seL4 IPC buffer pointer).
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return Some(ERR_INVALID_CAPABILITY) };
            if target >= sched::MAX_TASKS { return Some(ERR_FAILED_LOOKUP); }
            let va = sched::task_ref(target).ipcbuf_va;
            if va == 0 { ERR_FAILED_LOOKUP } else { va }
        }
        _ => return None,
    })
}
