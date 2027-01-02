//! seL4 invocation decoder (split from syscall.rs; mirrors src/object/*.c).
#![allow(dead_code)]

use super::*;


// ---------------------------------------------------------------------------
// TCB
// ---------------------------------------------------------------------------

pub(super) fn decode_tcb_invocation(
    a: &Args, tcb_id: u64, _slot: cspace::SlotRef, length: u64, is_call: bool,
) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    let label = a.label as u32;
    let bound = object::tcb_bound_tid(tcb_id);
    let mut target_tid = if bound > 0 && (bound as usize) < sched::task_count() { bound as usize } else { 0 };
    match label {
        INV_TCBCONFIGURE | INV_TCBSETSPACE | INV_TCBSETIPCBUFFER | INV_TCBWRITEREGISTERS
        | INV_TCBSETSCHEDPARAMS | INV_TCBSETPRIORITY | INV_TCBSETMCPRIORITY
        | INV_TCBSETTLSBASE | INV_TCBSETFLAGS | INV_TCBBINDNOTIFICATION
        | INV_TCBRESUME | INV_TCBSUSPEND | INV_TCBCOPYREGISTERS | INV_TCBSETTIMEOUTENDPOINT => {
            if target_tid == 0 {
                if let Some(t) = sched::ensure_task_for_tcb(tcb_id) { target_tid = t; }
            }
        }
        _ => {}
    }
    match label {
        INV_TCBREADREGISTERS => {
            if length < 2 { return Err(SE_TRUNCATED_MESSAGE); }
            let flags = get_arg(tid, 0);
            let n = get_arg(tid, 1) as usize;
            // seL4 Arch_decodeTransfer ignores unknown arch flags.
            let max = regs::FRAME_REGS.len() + regs::GP_REGS.len();
            if n < 1 || n > max { error::set_range_error(1, max as u64); return Err(SE_RANGE_ERROR); }
            if target_tid == tid { return Err(SE_ILLEGAL_OPERATION); }
            if (flags & 1) != 0 && target_tid != 0 { sched::suspend_task(target_tid); }
            let (src_regs, src_tls, src_extra) = (object::tcb_regs(tcb_id), object::tcb_tls_base(tcb_id), object::tcb_extra_gp(tcb_id));
            if is_call {
                let ct = sched::task_mut(tid);
                for i in 0..n.min(4) {
                    let v = regs::ctx_get(&src_regs, src_tls, src_extra, i);
                    regs::set_mr(&mut ct.regs, i, v);
                }
                if ipc_buf::has(ct) {
                    for i in 4..n {
                        let v = regs::ctx_get(&src_regs, src_tls, src_extra, i);
                        ipc_buf::write(ct, IPC_W_MSG + i, v);
                    }
                }
                let mi = mi_new(0, 0, 0, n as u64);
                regs::set(&mut ct.regs, regs::MSGINFO_REG, mi);
                ct.state = sched::ST_RUNNABLE;
            }
            Ok(())
        }
        INV_TCBWRITEREGISTERS => {
            if length < 2 { return Err(SE_TRUNCATED_MESSAGE); }
            let flags = get_arg(tid, 0);
            let n = get_arg(tid, 1) as usize;
            if length - 2 < n as u64 { return Err(SE_TRUNCATED_MESSAGE); }
            if target_tid == tid { return Err(SE_ILLEGAL_OPERATION); }
            let max = regs::FRAME_REGS.len() + regs::GP_REGS.len();
            let n = n.min(max);
            let mut vals = [0u64; 64];
            for i in 0..n { vals[i] = get_arg(tid, 2 + i); }
            // The TCB object is authoritative for the register context;
            // tcb_set_regs / tcb_set_tls_base mirror into the bound Task.
            let mut r = object::tcb_regs(tcb_id);
            let mut tls = object::tcb_tls_base(tcb_id);
            let mut extra = object::tcb_extra_gp(tcb_id);
            // seL4 Arch_getSanitiseRegisterInfo(dest): aarch64 allows EL1 SPSR
            // modes only when the destination has a bound VCPU; x86/riscv false.
            let arch_info = {
                #[cfg(target_arch = "aarch64")]
                { object::tcb_vcpu(tcb_id).is_some() }
                #[cfg(not(target_arch = "aarch64"))]
                { false }
            };
            for i in 0..n {
                let sv = crate::arch::sanitise_register_info(regs::ctx_reg_id(i), vals[i], arch_info);
                regs::ctx_set(&mut r, &mut tls, &mut extra, i, sv);
            }
            // seL4 invokeTCB_WriteRegisters: pc = getRestartPC(dest);
            // setNextPC(dest, pc).
            let pc = r[regs::FAULT_IP];
            set_next_pc(&mut r, pc);
            object::tcb_set_regs(tcb_id, &r);
            object::tcb_set_tls_base(tcb_id, tls);
            object::tcb_set_extra_gp(tcb_id, extra);
            if target_tid != 0 {
                let t = sched::task_ref(target_tid);
                let _ = t;
            }
            if (flags & 1) != 0 && target_tid != 0 { sched::resume_task(target_tid); }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBCOPYREGISTERS => {
            if length < 1 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let flags = get_arg(tid, 0);
            let src_tcb = match extra.caps[0].kind() {
                ObjKind::Tcb(id) => id,
                _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
            };
            let src_tid = object::tcb_bound_tid(src_tcb);
            let src_tid = if src_tid > 0 && (src_tid as usize) < sched::task_count() { src_tid as usize } else { 0 };
            let suspend_src = flags & 1 != 0;
            let resume_target = flags & 2 != 0;
            let transfer_frame = flags & 4 != 0;
            let transfer_integer = flags & 8 != 0;
            if suspend_src && src_tid != 0 { sched::suspend_task(src_tid); }
            let (src_regs, src_tls, src_extra) = (object::tcb_regs(src_tcb), object::tcb_tls_base(src_tcb), object::tcb_extra_gp(src_tcb));
            // seL4 invokeTCB_CopyRegisters: transferFrame and transferInteger
            // are independent flags; both ranges are copied when both are set.
            let nf = regs::FRAME_REGS.len();
            let ntotal = nf + regs::GP_REGS.len();
            let ranges: [(usize, usize); 2] = [
                if transfer_frame { (0, nf) } else { (0, 0) },
                if transfer_integer { (nf, ntotal) } else { (nf, nf) },
            ];
            let arch_info = {
                #[cfg(target_arch = "aarch64")]
                { object::tcb_vcpu(tcb_id).is_some() }
                #[cfg(not(target_arch = "aarch64"))]
                { false }
            };
            {
                let mut r = object::tcb_regs(tcb_id);
                let mut tls = object::tcb_tls_base(tcb_id);
                let mut extra = object::tcb_extra_gp(tcb_id);
                for &(start, end) in ranges.iter() {
                    for i in start..end {
                        let v = regs::ctx_get(&src_regs, src_tls, src_extra, i);
                        let sv = crate::arch::sanitise_register_info(regs::ctx_reg_id(i), v, arch_info);
                        regs::ctx_set(&mut r, &mut tls, &mut extra, i, sv);
                    }
                }
                let pc = r[regs::FAULT_IP];
                set_next_pc(&mut r, pc);
                object::tcb_set_regs(tcb_id, &r);
                object::tcb_set_tls_base(tcb_id, tls);
                object::tcb_set_extra_gp(tcb_id, extra);
                if target_tid != 0 {
                    sched::task_mut(target_tid).regs_valid = true;
                }
            }
            if target_tid == tid { sched::request_resched(); }
            if resume_target && target_tid != 0 { sched::resume_task(target_tid); }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBCONFIGURE => {
            if length < 3 || extra.n < 3 { return Err(SE_TRUNCATED_MESSAGE); }
            let c_root_data = get_arg(tid, 0);
            let v_root_data = get_arg(tid, 1);
            let buffer_addr = get_arg(tid, 2);
            let c_root_cap = extra.caps[0];
            let v_root_cap = extra.caps[1];
            let buffer_cap = extra.caps[2];
            // seL4 decodeTCBConfigure: reject while an old cRoot/vRoot is
            // mid-deletion (zombie / final TCB or CNode reference), checked
            // with slotCapLongRunningDelete on the TCB's embedded CTE slots.
            let tb = object::tcb_base_addr(tcb_id).unwrap_or(0);
            for s in [object::TCB_CTABLE, object::TCB_VTABLE] {
                let sr = cspace::SlotRef { cnode_id: tb, index: s };
                if object::slot_cap_long_running_delete(0, sr) {
                    return Err(SE_ILLEGAL_OPERATION);
                }
            }
            let c_root_in = if c_root_data != 0 { cspace::update_cap_data(false, c_root_data, c_root_cap) } else { c_root_cap };
            let c_root = match cspace::derive_cap_checked(c_root_in, tid, extra.slots[0].unwrap_or(_slot)) {
                Some(c) => c,
                None => return Err(SE_ILLEGAL_OPERATION),
            };
            if !cspace::is_valid_cnode(&c_root) { return Err(SE_ILLEGAL_OPERATION); }
            let v_root_in = if v_root_data != 0 { cspace::update_cap_data(false, v_root_data, v_root_cap) } else { v_root_cap };
            let v_root = match cspace::derive_cap_checked(v_root_in, tid, extra.slots[1].unwrap_or(_slot)) {
                Some(c) => c,
                None => return Err(SE_ILLEGAL_OPERATION),
            };
            if !cspace::is_valid_vspace(&v_root) { return Err(SE_ILLEGAL_OPERATION); }
            let mut bcap = crate::cap::EMPTY_CAP;
            if buffer_addr != 0 {
                if !matches!(buffer_cap.kind(), ObjKind::Frame(_)) {
                    error::set_type(SE_ILLEGAL_OPERATION);
                    return Err(SE_ILLEGAL_OPERATION);
                }
                if let ObjKind::Frame(_) = buffer_cap.kind() {
                    if buffer_cap.frame_is_device() {
                        error::set_type(SE_ILLEGAL_OPERATION);
                        return Err(SE_ILLEGAL_OPERATION);
                    }
                }
                if (buffer_addr & ((1u64 << IPC_BUF_SIZE_BITS) - 1)) != 0 {
                    error::set_type(SE_ALIGNMENT_ERROR);
                    return Err(SE_ALIGNMENT_ERROR);
                }
                bcap = match cspace::derive_cap_checked(buffer_cap, tid, extra.slots[2].unwrap_or(_slot)) {
                    Some(c) => c,
                    None => return Err(SE_ILLEGAL_OPERATION),
                };
            }
            // seL4 invokeTCB_ThreadControlCaps / installTCBCap: the TCB
            // embedded slots are MDB CTEs; the caller's extra-cap slots become
            // their MDB parents via cteInsert (the old caps are cteDelete'd).
            let _ = object::tcb_install_cap(tcb_id, object::TCB_CTABLE, c_root, tid, extra.slots[0]);
            let _ = object::tcb_install_cap(tcb_id, object::TCB_VTABLE, v_root, tid, extra.slots[1]);
            let _ = object::tcb_install_cap(tcb_id, object::TCB_BUFFER, bcap, tid, extra.slots[2]);
            object::tcb_set_ipcbuf_va(tcb_id, buffer_addr);
            {
                let mut ipb_phys = 0u64;
                if let ObjKind::Frame(_) = bcap.kind() {
                    ipb_phys = crate::arch::va_to_pa(bcap.frame_base()) + (buffer_addr & 0xfff);
                }
                object::tcb_set_ipcbuf_phys(tcb_id, ipb_phys);
            }
            if target_tid != 0 {
                apply_tcb_space_to_task(target_tid, c_root, v_root, bcap, buffer_addr);
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBSETSPACE => {
            if length < 2 || extra.n < 3 { return Err(SE_TRUNCATED_MESSAGE); }
            let c_root_data = get_arg(tid, 0);
            let v_root_data = get_arg(tid, 1);
            let fh_cap = extra.caps[0];
            let c_root_cap = extra.caps[1];
            let v_root_cap = extra.caps[2];
            let tb = object::tcb_base_addr(tcb_id).unwrap_or(0);
            for s in [object::TCB_CTABLE, object::TCB_VTABLE] {
                let sr = cspace::SlotRef { cnode_id: tb, index: s };
                if object::slot_cap_long_running_delete(0, sr) {
                    return Err(SE_ILLEGAL_OPERATION);
                }
            }
            if !valid_fault_handler(&fh_cap) { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
            let c_root_in = if c_root_data != 0 { cspace::update_cap_data(false, c_root_data, c_root_cap) } else { c_root_cap };
            let c_root = match cspace::derive_cap_checked(c_root_in, tid, extra.slots[1].unwrap_or(_slot)) {
                Some(c) => c,
                None => return Err(SE_ILLEGAL_OPERATION),
            };
            if !cspace::is_valid_cnode(&c_root) { return Err(SE_ILLEGAL_OPERATION); }
            let v_root_in = if v_root_data != 0 { cspace::update_cap_data(false, v_root_data, v_root_cap) } else { v_root_cap };
            let v_root = match cspace::derive_cap_checked(v_root_in, tid, extra.slots[2].unwrap_or(_slot)) {
                Some(c) => c,
                None => return Err(SE_ILLEGAL_OPERATION),
            };
            if !cspace::is_valid_vspace(&v_root) { return Err(SE_ILLEGAL_OPERATION); }
            let _ = object::tcb_install_cap(tcb_id, object::TCB_FAULT_HANDLER, fh_cap, tid, extra.slots[0]);
            let _ = object::tcb_install_cap(tcb_id, object::TCB_CTABLE, c_root, tid, extra.slots[1]);
            let _ = object::tcb_install_cap(tcb_id, object::TCB_VTABLE, v_root, tid, extra.slots[2]);
            if target_tid != 0 {
                let t = sched::task_mut(target_tid);
                t.fault_cap = fh_cap;
                t.root_cap = c_root;
                if let ObjKind::CNode(id) = c_root.kind() { t.cspace = id; t.cnode_tbl = crate::object::cnode_table(id).map(|tbl| tbl as *mut crate::cap::CapTable).unwrap_or(core::ptr::null_mut()); }
                if let ObjKind::VSpace(vs) = v_root.kind() {
                    if let Some(root) = object::vspace_root(vs) {
                        t.cr3 = root;
                        t.pcid = object::vspace_pcid(root);
                    }
                }
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBSETIPCBUFFER => {
            if length < 1 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let buffer_addr = get_arg(tid, 0);
            // seL4 decodeSetIPCBuffer: bufferAddr == 0 clears the IPC buffer
            // (bufferSlot = NULL) and does not derive or check the cap.
            let bcap = if buffer_addr == 0 {
                crate::cap::EMPTY_CAP
            } else {
                let raw = extra.caps[0];
                // seL4 checkValidIPCBuffer: Frame cap, not a device frame,
                // aligned to seL4_IPCBufferSizeBits.
                if !matches!(raw.kind(), ObjKind::Frame(_)) { return Err(SE_ILLEGAL_OPERATION); }
                if raw.frame_is_device() { return Err(SE_ILLEGAL_OPERATION); }
                if (buffer_addr & ((1u64 << IPC_BUF_SIZE_BITS) - 1)) != 0 { return Err(SE_ALIGNMENT_ERROR); }
                match cspace::derive_cap_checked(raw, tid, extra.slots[0].unwrap_or(_slot)) {
                    Some(c) => c,
                    None => return Err(SE_ILLEGAL_OPERATION),
                }
            };
            let _ = object::tcb_install_cap(tcb_id, object::TCB_BUFFER, bcap, tid,
                if buffer_addr == 0 { None } else { extra.slots[0] });
            object::tcb_set_ipcbuf_va(tcb_id, buffer_addr);
            let mut ipb_phys = 0u64;
            if let ObjKind::Frame(_) = bcap.kind() {
                ipb_phys = crate::arch::va_to_pa(bcap.frame_base()) + (buffer_addr & 0xfff);
            }
            object::tcb_set_ipcbuf_phys(tcb_id, ipb_phys);
            if target_tid != 0 {
                let t = sched::task_mut(target_tid);
                t.ipcbuf_cap = bcap;
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBSETPRIORITY => {
            if length < 1 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let new_prio = get_arg(tid, 0);
            let auth = extra.caps[0];
            let auth_tcb = match auth.kind() { ObjKind::Tcb(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
            let mcp = object::tcb_mcp(auth_tcb) as u64;
            if new_prio > mcp { error::set_range_error(0, mcp); return Err(SE_RANGE_ERROR); }
            object::tcb_set_prio(tcb_id, new_prio as u8);
            if target_tid != 0 { sched::set_priority(target_tid, new_prio as u8); }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBSETMCPRIORITY => {
            if length < 1 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let new_mcp = get_arg(tid, 0);
            let auth = extra.caps[0];
            let auth_tcb = match auth.kind() { ObjKind::Tcb(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
            let mcp = object::tcb_mcp(auth_tcb) as u64;
            if new_mcp > mcp { error::set_range_error(0, mcp); return Err(SE_RANGE_ERROR); }
            object::tcb_set_mcp(tcb_id, new_mcp as u8);
            if target_tid != 0 { sched::set_mcp(target_tid, new_mcp as u8); }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBSETSCHEDPARAMS => {
            if length < 2 || extra.n < 3 { return Err(SE_TRUNCATED_MESSAGE); }
            let new_mcp = get_arg(tid, 0);
            let new_prio = get_arg(tid, 1);
            let auth = extra.caps[0];
            let sc_cap = extra.caps[1];
            let fh_cap = extra.caps[2];
            let auth_tcb = match auth.kind() { ObjKind::Tcb(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
            // seL4 decodeSetSchedParams order: checkPrio(mcp), checkPrio(prio),
            // then scCap type/bind checks (incl. null-SC self check), then
            // validFaultHandler.
            let mcp = object::tcb_mcp(auth_tcb) as u64;
            if new_mcp > mcp { error::set_range_error(0, mcp); return Err(SE_RANGE_ERROR); }
            if new_prio > mcp { error::set_range_error(0, mcp); return Err(SE_RANGE_ERROR); }
            if let ObjKind::SchedContext(sc_id, _) = sc_cap.kind() {
                if object::tcb_sc(tcb_id) != 0 && object::tcb_sc(tcb_id) != sc_id {
                    return Err(SE_ILLEGAL_OPERATION);
                }
                if object::sc_bound_task(sc_id) >= 0 && object::sc_bound_task(sc_id) as usize != target_tid {
                    return Err(SE_ILLEGAL_OPERATION);
                }
                if target_tid != 0 && sched::task_ref(target_tid).state == sched::ST_BLOCKED {
                    // seL4: isBlocked(tcb) && !sc_released(sc) -> IllegalOperation.
                    // sc_released = the SC has a ready refill (budget > 0 and the
                    // current refill is not exhausted).
                    let released = object::sc_released_for_tcb(sc_id, target_tid);
                    if !released { return Err(SE_ILLEGAL_OPERATION); }
                }
                object::tcb_set_sc(tcb_id, sc_id);
                if target_tid != 0 {
                    if let Some((b, p)) = object::sc_config(sc_id) {
                        sched::bind_sc_refills_pub(target_tid, sc_id, b, p);
                    } else {
                        sched::task_mut(target_tid).set_sc(sc_id);
                    }
                }
                let _ = object::sc_bind(sc_id, target_tid);
                // seL4 invokeTCB_ThreadControlSched -> schedContext_bindTCB:
                // unblock a sporadic SC and enqueue a runnable target.
                if target_tid != 0 {
                    sched::sc_unblock_check(target_tid);
                    if sched::is_runnable_state(sched::task_ref(target_tid).state) {
                        sched::possible_switch_to_pub(target_tid);
                    }
                }
            } else if sc_cap.is_null() {
                // seL4: changing the sched_context of the current thread to
                // null is IllegalOperation; for another thread, unbind the old
                // SC (thread becomes passive / unschedulable).
                if target_tid == tid { return Err(SE_ILLEGAL_OPERATION); }
                if object::tcb_sc(tcb_id) != 0 {
                    object::sc_unbind_tcb_by_sc(object::tcb_sc(tcb_id));
                    object::tcb_set_sc(tcb_id, 0);
                }
                let old_tid = object::tcb_bound_tid(tcb_id);
                let old_tid = if old_tid > 0 { old_tid as usize } else { target_tid };
                if old_tid != 0 && old_tid < sched::task_count() {
                    sched::unbind_sc_from_task(old_tid);
                    object::sc_unbind_task(old_tid);
                }
            } else {
                error::set_invalid_capability(2);
                return Err(SE_INVALID_CAPABILITY);
            }
            if !valid_fault_handler(&fh_cap) { error::set_invalid_capability(3); return Err(SE_INVALID_CAPABILITY); }
            let _ = object::tcb_install_cap(tcb_id, object::TCB_FAULT_HANDLER, fh_cap, tid, extra.slots[2]);
            object::tcb_set_prio(tcb_id, new_prio as u8);
            object::tcb_set_mcp(tcb_id, new_mcp as u8);
            if target_tid != 0 {
                sched::set_priority(target_tid, new_prio as u8);
                sched::set_mcp(target_tid, new_mcp as u8);
                sched::task_mut(target_tid).fault_cap = fh_cap;
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBSETTIMEOUTENDPOINT => {
            if extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let fh_cap = extra.caps[0];
            if !valid_fault_handler(&fh_cap) { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
            let _ = object::tcb_install_cap(tcb_id, object::TCB_TIMEOUT_HANDLER, fh_cap, tid, extra.slots[0]);
            if target_tid != 0 { sched::task_mut(target_tid).timeout_cap = fh_cap; }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBSUSPEND => {
            if target_tid != 0 {
                sched::suspend_task(target_tid);
            } else {
                // Unbound TCB: seL4 suspend() marks the thread Inactive and
                // cancels any pending IPC state on the object.
                object::tcb_set_entry_stack(tcb_id, 0, 0);
                object::tcb_clear_ipc_state(tcb_id);
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBRESUME => {
            if target_tid != 0 {
                let t = sched::task_ref(target_tid);
                if t.state == sched::ST_SUSPENDED {
                    sched::start_task(target_tid);
                } else {
                    sched::resume_task(target_tid);
                }
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBBINDNOTIFICATION => {
            if extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let ncap = extra.caps[0];
            // seL4 decodeBindNotification: every failure is IllegalOperation
            // (wrong cap type, already bound, no receive right, ntfn busy).
            let ntfn_id = match ncap.kind() {
                ObjKind::Notification(id) => id,
                _ => return Err(SE_ILLEGAL_OPERATION),
            };
            if object::tcb_bound_ntfn(tcb_id) != 0 { return Err(SE_ILLEGAL_OPERATION); }
            if !ncap.can_receive() { return Err(SE_ILLEGAL_OPERATION); }
            if object::notification_bound_tcb(ntfn_id) >= 0 { return Err(SE_ILLEGAL_OPERATION); }
            if object::notification_has_waiters(ntfn_id) { return Err(SE_ILLEGAL_OPERATION); }
            object::tcb_set_bound_ntfn(tcb_id, ntfn_id);
            if !object::notification_bind_tcb(ntfn_id, if target_tid != 0 { target_tid as i32 } else { -1 }) {
                object::tcb_set_bound_ntfn(tcb_id, 0);
                return Err(SE_ILLEGAL_OPERATION);
            }
            if target_tid != 0 { sched::task_mut(target_tid).bound_ntfn = ntfn_id; }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBUNBINDNOTIFICATION => {
            let old = object::tcb_bound_ntfn(tcb_id);
            if old == 0 { return Err(SE_ILLEGAL_OPERATION); }
            object::notification_unbind_tcb(old);
            object::tcb_set_bound_ntfn(tcb_id, 0);
            if target_tid != 0 { sched::task_mut(target_tid).bound_ntfn = 0; }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBSETTLSBASE => {
            if length < 1 { return Err(SE_TRUNCATED_MESSAGE); }
            let tls = get_arg(tid, 0);
            // seL4 invokeSetTLSBase: setRegister(thread, TLS_BASE,
            // sanitiseRegister(TLS_BASE, tls_base, archInfo)); if target is the
            // current thread force a reschedule so the new TLS base is loaded.
            let arch_info = {
                #[cfg(target_arch = "aarch64")]
                { object::tcb_vcpu(tcb_id).is_some() }
                #[cfg(not(target_arch = "aarch64"))]
                { false }
            };
            let tls = crate::arch::sanitise_register_info(regs::TLS_BASE, tls, arch_info);
            if target_tid != 0 {
                sched::set_tls_base(target_tid, tls);
                sched::task_mut(target_tid).regs_valid = true;
                if target_tid == tid {
                    sched::set_user_fs_base(tls);
                    sched::request_resched();
                }
            } else {
                object::tcb_set_tls_base(tcb_id, tls);
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBSETFLAGS => {
            if length < 2 { return Err(SE_TRUNCATED_MESSAGE); }
            let clear = get_arg(tid, 0);
            let set = get_arg(tid, 1);
            // seL4: flags = (flags & ~clear) | (set & TCB_FLAG_MASK).
            // easyos extension P0-1: TCB_FLAG_SYSCALL_DELEGATE is an extension
            // flag outside seL4's TCB_FLAG_MASK; it is settable/clearable
            // through the same TCB_SetFlags invocation when the extension is
            // enabled (strict builds ignore it like any other unknown bit).
            let mut flag_mask = TCB_FLAG_MASK;
            if crate::extension::ENABLED {
                flag_mask |= crate::extension::syscall_delegate::TCB_FLAG_SYSCALL_DELEGATE;
            }
            let flags = (object::tcb_flags(tcb_id) & !clear) | (set & flag_mask);
            object::tcb_set_flags(tcb_id, flags);
            if target_tid != 0 { sched::task_mut(target_tid).fpu_disabled = (flags & TCB_FLAG_FPU_DISABLED) != 0; }
            // seL4 invokeSetFlags: fpuDisabled set -> fpuRelease(thread):
            // discard the target thread's saved FPU state and, if it is the
            // current thread, reset the hardware to the default state.
            if (flags & TCB_FLAG_FPU_DISABLED) != 0 {
                // seL4 invokeSetFlags: fpuRelease(thread) saves the live state
                // (if owned) and switches the owner away; the TCB's saved FPU
                // area stays as saved (not reset).
                if target_tid != 0 {
                    sched::fpu_release(target_tid);
                    if target_tid == tid { crate::arch::fpu_disable_hw(); }
                }
            } else if target_tid == tid {
                // clearing fpuDisabled on the running thread: lazyFPURestore
                sched::lazy_fpu_restore(tid);
            }
            if is_call {
                let ct = sched::task_mut(tid);
                regs::set_mr(&mut ct.regs, 0, flags);
                regs::set(&mut ct.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
                regs::set(&mut ct.regs, regs::BADGE_REG, 0);
            }
            // seL4 invokeSetFlags sets the caller ThreadState_Running (not
            // Restart) in both call and non-call cases.
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            Ok(())
        }
        _ => {
            // seL4 x86 TCB_SetEPTRoot (CONFIG_VTX only): extra cap must be an
            // EPT PML4 cap; install its root as the thread's VCPU EPT root.
            // aarch64 has no TCB_SetEPTRoot in seL4: that is an easyos
            // extension (extension::arm_stage2), rejected in strict mode.
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            if label == crate::abi::arch_labels::INV_TCBSETEPTROOT {
                #[cfg(target_arch = "aarch64")]
                if !crate::extension::arm_stage2::tcb_set_eptroot_enabled() {
                    return Err(SE_ILLEGAL_OPERATION);
                }
                if extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
                let ecap = extra.caps[0];
                let ept_id = match ecap.kind() {
                    ObjKind::EptPml4(id) => id,
                    _ => return Err(SE_ILLEGAL_OPERATION),
                };
                // seL4 decodeSetEPTRoot: the EPT PML4 must be mapped (assigned
                // an ASID via ASIDPoolAssign -> findEPTForASID finds it);
                // an unmapped EPT cap is IllegalOperation.
                if !ecap.mapped() || object::asid_map_type(ecap.mapped_asid()) != object::ASID_MAP_EPT {
                    return Err(SE_ILLEGAL_OPERATION);
                }
                let pa = object::ept_pml4_pa(ept_id).ok_or(SE_INVALID_CAPABILITY)?;
                // seL4 performSetEPTRoot: store the EPT root on the TCB and apply
                // it to the bound VCPU if there is one (ordering-independent:
                // binding the VCPU later applies the stored root, A25).
                object::tcb_set_vcpu_ept(tcb_id, ept_id);
                if let Some(vc) = object::tcb_vcpu(tcb_id) {
                    if let Some(h) = object::vcpu_handle(vc) {
                        let _ = crate::vmm::set_ept_root(h, pa, ept_id);
                    }
                }
                sched::task_mut(tid).state = sched::ST_RUNNABLE;
                complete_invocation_success(tid, is_call);
                return Ok(());
            }
            let _ = tcb_id;
            return Err(SE_ILLEGAL_OPERATION);
        }
    }
}

/// seL4 `setNextPC(thread, v)` (arch/<arch>/machine/hardware.c): write the
/// next-PC slot. seL4 keeps NextIP as a separate virtual register that the
/// return path loads; easyos's TrapFrame has a single PC word (FaultIP slot),
/// which is also the return PC, so setting NextIP = getRestartPC(thread)
/// leaves that PC unchanged (seL4 uses it to make sure a resumed thread
/// re-executes the faulting/syscall instruction rather than skipping it).
fn set_next_pc(regs: &mut [u64; crate::arch::TRAP_WORDS], v: u64) {
    regs[regs::FAULT_IP] = v;
}

fn valid_fault_handler(cap: &Cap) -> bool {
    match cap.kind() {
        ObjKind::Empty => true,
        ObjKind::Endpoint(_) => cap.can_send() && (cap.can_grant() || cap.can_grant_reply()),
        _ => false,
    }
}

fn apply_tcb_space_to_task(tid: usize, c_root: Cap, v_root: Cap, bcap: Cap, _buffer_addr: u64) {
    let t = sched::task_mut(tid);
    t.root_cap = c_root;
    if let ObjKind::CNode(id) = c_root.kind() { t.cspace = id; t.cnode_tbl = crate::object::cnode_table(id).map(|tbl| tbl as *mut crate::cap::CapTable).unwrap_or(core::ptr::null_mut()); }
    if let ObjKind::VSpace(vs) = v_root.kind() {
        if let Some(root) = object::vspace_root(vs) {
            t.cr3 = root;
            t.pcid = object::vspace_pcid(root);
            // seL4 decodeTCBConfigure/decodeSetSpace: the kernel never maps the
            // IPC buffer into the new VSpace on the thread's behalf. The IPC
            // buffer frame is mapped by ring 3 (Page_Map) or by the boot-time
            // root-task setup; a null buffer cap simply clears the reference.
        }
    }
    t.ipcbuf_cap = bcap;
}
