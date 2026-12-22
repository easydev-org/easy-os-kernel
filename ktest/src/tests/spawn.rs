//! ktest sections: spawn.

use crate::*;
use crate::harness::arch;

pub(crate) unsafe fn run() {
    // 16) Task spawn from a raw ELF (SPAWN_SUSPEND + TASK_START + WAIT; SPAWN).
    // Build a minimal static ELF64 in a static buffer whose program exits with
    // code 3. Per-arch e_machine + machine code.
    let mut elf = [0u8; 0x100 + 16];
    elf[0] = 0x7f; elf[1] = b'E'; elf[2] = b'L'; elf[3] = b'F';
    elf[4] = 2; // 64-bit
    elf[5] = 1; // little-endian
    elf[6] = 1; // version
    elf[16] = 2; // e_type = ET_EXEC
    #[cfg(target_arch = "x86_64")]
    let e_machine: u16 = 62;
    #[cfg(target_arch = "aarch64")]
    let e_machine: u16 = 183;
    #[cfg(target_arch = "riscv64")]
    let e_machine: u16 = 243;
    elf[18] = (e_machine & 0xff) as u8;
    elf[19] = (e_machine >> 8) as u8;
    elf[20] = 1; // e_version
    let entry = arch::CODE_VA;
    for k in 0..8 { elf[24 + k] = (entry >> (k * 8)) as u8; }
    elf[32] = 64; // e_phoff
    elf[52] = 64; // e_ehsize
    elf[54] = 56; // e_phentsize
    elf[56] = 1;  // e_phnum
    // program header at 64: p_type=1, p_flags=5 (R|X), p_offset=0x100,
    // p_vaddr=entry, p_paddr=entry, p_filesz=code.len, p_memsz=code.len,
    // p_align=0x1000
    let code: &[u8] = {
        #[cfg(target_arch = "x86_64")]
        { &[0xb8, 2, 0, 0, 0, 0xbf, 3, 0, 0, 0, 0xcd, 0x80, 0xeb, 0xfe] }
        #[cfg(target_arch = "aarch64")]
        { // movz x0,#3 ; movz x8,#2 ; svc #0 ; b .
          &[0x60, 0x00, 0x80, 0xd2, 0x48, 0x00, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0x00, 0x00, 0x00, 0x14] }
        #[cfg(target_arch = "riscv64")]
        { // addi a0,x0,3 ; addi a7,x0,2 ; ecall ; jal x0,0
          &[0x13, 0x05, 0x30, 0x00, 0x93, 0x08, 0x20, 0x00, 0x73, 0x00, 0x00, 0x00, 0x6f, 0x00, 0x00, 0x00] }
    };
    let code_len = code.len() as u64;
    let ph = 64usize;
    elf[ph] = 1;
    elf[ph + 4] = 5;
    for k in 0..8 { elf[ph + 8 + k] = (0x100u64 >> (k * 8)) as u8; }
    for k in 0..8 { elf[ph + 16 + k] = (entry >> (k * 8)) as u8; }
    for k in 0..8 { elf[ph + 24 + k] = (entry >> (k * 8)) as u8; }
    for k in 0..8 { elf[ph + 32 + k] = (code_len >> (k * 8)) as u8; }
    for k in 0..8 { elf[ph + 40 + k] = (code_len >> (k * 8)) as u8; }
    for k in 0..8 { elf[ph + 48 + k] = (0x1000u64 >> (k * 8)) as u8; }
    for k in 0..code.len() { elf[0x100 + k] = code[k]; }
    let sp_tid = invoke2(inv(SELF_TCB, TCB_SPAWN_SUSPEND), elf.as_ptr() as u64, elf.len() as u64);
    check(!is_err(sp_tid) && sp_tid != 0, "spawn_suspend");
    check(thread_state(sp_tid) == TASK_SUSPENDED, "spawn_suspend_state");
    check(invoke0(inv(tcb_slot(sp_tid), TCB_TASK_START)) == 1, "spawn_task_start");
    let wcode = sys1(SYS_WAIT, tcb_slot(sp_tid));
    check(wcode == 3, "spawn_wait_exit_code");
    let s_tid = invoke2(inv(SELF_TCB, TCB_SPAWN), elf.as_ptr() as u64, elf.len() as u64);
    check(!is_err(s_tid) && s_tid != 0, "spawn_syscall");
    let wcode2 = sys1(SYS_WAIT, tcb_slot(s_tid));
    check(wcode2 == 3, "spawn_syscall_wait");


    // 17) Data-plane tests (all architectures): own VSpace tasks built from raw
    //     machine code, huge/COW fault paths, TCB_CREATE / SET_SPACE / MAP_INTO.
    {
        // 17a) TCB_TASK_CREATE + SYS_WAIT exit code.
        let mut segs = [arch::CODE_VA, mc::EXIT7.len() as u64, mc::EXIT7.len() as u64, mc::EXIT7.as_ptr() as u64];
        let t7 = invoke4(inv(SELF_TCB, TCB_TASK_CREATE), arch::CODE_VA, arch::STACK_TOP,
                         segs.as_mut_ptr() as u64, 1);
        check(!is_err(t7) && t7 != 0, "task_create_segments");
        let ec = sys1(SYS_WAIT, tcb_slot(t7));
        check(ec == 7, "task_create_wait_exit_code");

        // 17a2) issue #24: the TCB_CREATE `arg` must reach the guest entry in
        // the SysV %rdi / Linux psABI %rdx (rtld_fini) registers; static glibc
        // _start copies %rdx into rtld_fini and registers it with atexit, so a
        // stale stack_top in %rdx made it jump to the stack on exit.
        #[cfg(target_arch = "x86_64")]
        {
            let (vs_rdx, t_rdx) = make_vspace_task(mc::RDX_EXIT);
            check(!is_err(vs_rdx) && !is_err(t_rdx) && t_rdx != 0, "arg_x86_task_create");
            // Overwrite the TCB's start_arg via TCB_CREATE? make_vspace_task
            // passes arg 0; instead create a second task with an explicit arg.
            let _ = vs_rdx;
            let _ = t_rdx;
            // Build a VSpace task with explicit arg via TCB_CREATE.
            let vs_arg = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
            let cf_arg = make_code_frame(mc::RDX_EXIT);
            let sf_arg = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
            check(!is_err(vs_arg) && !is_err(cf_arg) && !is_err(sf_arg), "arg_x86_setup");
            check(invoke3(inv(vs_arg, VSPACE_MAP), cf_arg, arch::CODE_VA, R_READ | R_WRITE | R_EXEC) == 0, "arg_x86_map_code");
            check(invoke3(inv(vs_arg, VSPACE_MAP), sf_arg, arch::STACK_TOP - FRAME_SIZE_4K, R_READ | R_WRITE) == 0, "arg_x86_map_stack");
            let t_arg = invoke4(inv(SELF_TCB, TCB_CREATE), vs_arg, arch::CODE_VA, arch::STACK_TOP, 0x5a);
            check(!is_err(t_arg) && t_arg != 0, "arg_x86_tcb_create");
            check(invoke0(inv(tcb_slot(t_arg), TCB_TASK_START)) == 1, "arg_x86_start");
            check(sys1(SYS_WAIT, tcb_slot(t_arg)) == 0x5a, "x86_tcb_create_arg_in_rdx");
        }

        // x86_64 `syscall`/`sysret` fastpath (IA32_STAR/LSTAR/FMASK +
        // syscall_entry in asm/interrupts.S): a user task issuing `syscall`
        // reaches the same syscall dispatch and returns via `sysretq`.
        #[cfg(target_arch = "x86_64")]
        {
            let (vs_sc, t_sc) = make_vspace_task(mc::SYSCALL_SELF_EXIT);
            check(!is_err(vs_sc) && !is_err(t_sc) && t_sc != 0, "syscall_path_create");
            check(invoke0(inv(tcb_slot(t_sc), TCB_TASK_START)) == 1, "syscall_path_start");
            check(sys1(SYS_WAIT, tcb_slot(t_sc)) == t_sc, "syscall_path_self_exit");
        }

        // 17b) TCB_CREATE in a caller-built VSpace + TCB_SET_SPACE switch.
        let (vs_a, t_a) = make_vspace_task(mc::EXIT7);
        check(!is_err(vs_a) && !is_err(t_a) && t_a != 0, "tcb_create_in_vspace");
        check(thread_state(t_a) == TASK_SUSPENDED, "tcb_create_suspended");
        let vs_b = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
        let cf_b = make_code_frame(mc::EXIT9);
        let sf_b = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
        check(!is_err(vs_b) && !is_err(cf_b) && !is_err(sf_b), "set_space_vspace_setup");
        check(invoke3(inv(vs_b, VSPACE_MAP), cf_b, arch::CODE_VA, R_READ | R_WRITE | R_EXEC) == 0, "set_space_map_code");
        check(invoke3(inv(vs_b, VSPACE_MAP), sf_b, arch::STACK_TOP - FRAME_SIZE_4K, R_READ | R_WRITE) == 0, "set_space_map_stack");
        check(invoke1(inv(tcb_slot(t_a), TCB_SET_SPACE), vs_b) == 0, "tcb_set_space");
        check(invoke0(inv(tcb_slot(t_a), TCB_TASK_START)) == 1, "set_space_task_start");
        let ec9 = sys1(SYS_WAIT, tcb_slot(t_a));
        check(ec9 == 9, "set_space_runs_new_vspace");

        // 17b2) NX: a code page mapped without EXEC must fault on instruction
        //       fetch (cannot run), while the same code with EXEC runs to exit(7).
        let (vs_nx, t_nx) = {
            let vs = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
            let cf = make_code_frame(mc::EXIT7);
            let sf = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
            if is_err(vs) || is_err(cf) || is_err(sf) { (vs, ERR_FAILED_LOOKUP) } else if
                invoke3(inv(vs, VSPACE_MAP), cf, arch::CODE_VA, R_READ | R_WRITE) != 0 ||
                invoke3(inv(vs, VSPACE_MAP), sf, arch::STACK_TOP - FRAME_SIZE_4K, R_READ | R_WRITE) != 0 {
                (vs, ERR_FAILED_LOOKUP)
            } else {
                (vs, invoke4(inv(SELF_TCB, TCB_CREATE), vs, arch::CODE_VA, arch::STACK_TOP, 0))
            }
        };
        check(!is_err(vs_nx) && !is_err(t_nx) && t_nx != 0, "nx_task_create");
        check(invoke0(inv(tcb_slot(t_nx), TCB_TASK_START)) == 1, "nx_task_start");
        let nx_code = sys1(SYS_WAIT, tcb_slot(t_nx));
        check(nx_code != 7, "nx_code_page_cannot_execute");
        // Same code, explicit EXEC: runs normally and exits 7.
        let (vs_x, t_x) = make_vspace_task(mc::EXIT7);
        check(!is_err(vs_x) && !is_err(t_x) && t_x != 0, "exec_task_create");
        check(invoke0(inv(tcb_slot(t_x), TCB_TASK_START)) == 1, "exec_task_start");
        check(sys1(SYS_WAIT, tcb_slot(t_x)) == 7, "exec_code_page_runs");

        // 17b3) issue #22: repeated TCB_SET_SPACE(new VSpace) + CAP_DELETE(old
        // VSpace) on a paused TCB (the execve VSpace-swap pattern). Builds and
        // destroys 64 VSpaces with mapped frames, swapping the task each time;
        // the task then runs in the final VSpace. Must not leak page-table
        // frames or panic the kernel heap.
        {
            let (mut vs_cur, t) = make_vspace_task(mc::EXIT7);
            let mut ok = !is_err(vs_cur) && !is_err(t) && t != 0;
            for _ in 0..64u64 {
                let vs_new = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
                let cf_new = make_code_frame(mc::EXIT9);
                let sf_new = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
                if is_err(vs_new) || is_err(cf_new) || is_err(sf_new) { ok = false; break; }
                if invoke3(inv(vs_new, VSPACE_MAP), cf_new, arch::CODE_VA, R_READ | R_WRITE | R_EXEC) != 0 { ok = false; break; }
                if invoke3(inv(vs_new, VSPACE_MAP), sf_new, arch::STACK_TOP - FRAME_SIZE_4K, R_READ | R_WRITE) != 0 { ok = false; break; }
                if invoke1(inv(tcb_slot(t), TCB_SET_SPACE), vs_new) != 0 { ok = false; break; }
                let old = invoke0(inv(vs_cur, CAP_OBJID));
                if is_err(old) { ok = false; break; }
                let _ = invoke0(inv(vs_cur, CAP_DELETE));
                vs_cur = vs_new;
            }
            check(ok, "vspace_swap_repeated_set_destroy");
            check(invoke0(inv(tcb_slot(t), TCB_TASK_START)) == 1, "vspace_swap_final_start");
            check(sys1(SYS_WAIT, tcb_slot(t)) == 9, "vspace_swap_final_runs");
            let _ = invoke0(inv(vs_cur, CAP_DELETE));
        }

        // 17c) TCB_MAP_INTO: map a SharedPage into a child's VSpace; child reads
        //      it and exits with the value.
        let (vs_r, t_r) = make_vspace_task(mc::READEXIT);
        check(!is_err(t_r) && t_r != 0, "map_into_task_create");
        let sp_m = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
        let spm_va = invoke0(inv(sp_m, PAGE_MAP));
        check(!is_err(spm_va) && spm_va != 0, "map_into_sharedpage");
        *(spm_va as *mut u64) = 0x5a;
        check(invoke2(inv(tcb_slot(t_r), TCB_MAP_INTO), sp_m, arch::DATA_VA) == arch::DATA_VA, "map_into");
        check(invoke0(inv(tcb_slot(t_r), TCB_TASK_START)) == 1, "map_into_task_start");
        let ec_read = sys1(SYS_WAIT, tcb_slot(t_r));
        check(ec_read == 0x5a, "map_into_child_reads_shared_page");
        let _ = vs_r;

        // 17c2) TCB_MAP_INTO is capability-authorized and rights-bounded: a
        // READ-only SharedPage cap maps into the child (child reads the value),
        // a WRITE-only cap (no READ) is refused.
        {
            let sp_rw2 = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
            let sp_ro = invoke1(inv(sp_rw2, CAP_DERIVE), R_READ);
            let sp_wo = invoke1(inv(sp_rw2, CAP_DERIVE), R_WRITE);
            check(!is_err(sp_rw2) && !is_err(sp_ro) && !is_err(sp_wo), "map_into_rights_derive");
            let (vs_r2, t_r2) = make_vspace_task(mc::READEXIT);
            check(!is_err(vs_r2) && !is_err(t_r2) && t_r2 != 0, "map_into_rights_task");
            check(is_err(invoke2(inv(tcb_slot(t_r2), TCB_MAP_INTO), sp_wo, arch::DATA_VA)),
                  "map_into_rights_wo_refused");
            let va_ro2 = invoke2(inv(tcb_slot(t_r2), TCB_MAP_INTO), sp_ro, arch::DATA_VA);
            check(va_ro2 == arch::DATA_VA, "map_into_rights_ro_ok");
            check(invoke0(inv(tcb_slot(t_r2), TCB_TASK_START)) == 1, "map_into_rights_start");
            check(sys1(SYS_WAIT, tcb_slot(t_r2)) == 0, "map_into_rights_child_read");
            let _ = vs_r2;
        }

        // 17d) Huge-page data plane in a child VSpace: map a 2 MiB frame, child
        //      stores/loads, we PROTECT RO -> write #PF -> restore RW -> retry.
        let (vs_h, t_h) = make_vspace_task(mc::HUGEDP);
        check(!is_err(t_h) && t_h != 0, "huge_dp_task_create");
        let uth = alloc_untyped(512);
        let hf = retype(uth, 0, RT_FRAME, 21, 1);
        check(!is_err(hf), "huge_dp_frame");
        check(invoke3(inv(vs_h, VSPACE_MAP), hf, arch::TEST_VA, R_READ | R_WRITE) == 0, "huge_dp_map");
        let ep_h = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_h_id = invoke0(inv(ep_h, CAP_OBJID));
        check(invoke1(inv(tcb_slot(t_h), TCB_SET_FAULT_ENDPOINT), ep_h) == 0, "huge_dp_bind_faultep");
        check(invoke1(inv(tcb_slot(t_h), TCB_SET_DELEGATE), 1) == 0, "huge_dp_bind_delegate");
        check(invoke0(inv(tcb_slot(t_h), TCB_TASK_START)) == 1, "huge_dp_start");
        let twh = if cfg!(target_arch = "x86_64") { 22 } else if cfg!(target_arch = "riscv64") { 35 } else { 36 };
        // Event 1: syscall 0xE0 with arg 0x1111 (child wrote+read the huge page).
        let mut hw = [0u64; 8];
        let mut hb = 0u64;
        let hn1 = sys4(SYS_RECVV, ep_h_id, (&raw mut hw) as u64, 8, (&raw mut hb) as u64) as usize;
        check(hn1 == 4 && hw[0] == TF_EVENT_SYSCALL && hb == t_h, "huge_dp_event1");
        for i in 0..64 { REG_BUF[i] = 0; }
        let _ = invoke2(inv(tcb_slot(t_h), TCB_READ_REGS), (&raw mut REG_BUF) as u64, twh);
        let a1 = REG_BUF[arch::TF_ARG0];
        check(hw[0] == TF_EVENT_SYSCALL && a1 == 0x1111, "huge_dp_write_read");
        // Protect the huge leaf RO in one call; child's next store #PFs.
        check(invoke2(inv(vs_h, VSPACE_PROTECT), arch::TEST_VA, R_READ) == 1, "huge_dp_protect_ro");
        check(sys1(SYS_REPLY, 0) == 0, "huge_dp_resume1");
        let hn2 = sys4(SYS_RECVV, ep_h_id, (&raw mut hw) as u64, 8, (&raw mut hb) as u64) as usize;
        check(hn2 == 4 && hw[0] == TF_EVENT_FAULT && hw[1] == arch::TEST_VA, "huge_dp_cow_fault");
        // Restore RW on the huge leaf; the child's store retries and succeeds.
        check(invoke2(inv(vs_h, VSPACE_PROTECT), arch::TEST_VA, R_READ | R_WRITE) == 1, "huge_dp_protect_rw");
        check(sys1(SYS_REPLY, 0) == 0, "huge_dp_resume2");
        let hn3 = sys4(SYS_RECVV, ep_h_id, (&raw mut hw) as u64, 8, (&raw mut hb) as u64) as usize;
        check(hn3 == 4 && hw[0] == TF_EVENT_SYSCALL, "huge_dp_event3");
        for i in 0..64 { REG_BUF[i] = 0; }
        let _ = invoke2(inv(tcb_slot(t_h), TCB_READ_REGS), (&raw mut REG_BUF) as u64, twh);
        let a3 = REG_BUF[arch::TF_ARG0];
        check(hw[0] == TF_EVENT_SYSCALL && a3 == 0x2222, "huge_dp_retry_after_pf");
        check(sys1(SYS_REPLY, 0) == 0, "huge_dp_final_reply");
        check(invoke0(inv(tcb_slot(t_h), TCB_TASK_KILL)) == 0, "huge_dp_kill");
        let _ = invoke0(inv(ep_h, CAP_DELETE));

        // 17d2) x86_64 issue #20: a 2 MiB Frame mapped into a VSpace whose PML4
        // slot is empty must create the whole PML4/PDPT/PD chain with U=1, or
        // the child store takes a U/S #PF (error 0x7) even though VSPACE_MAP
        // returned success. Child writes+reads and exits with the value.
        #[cfg(target_arch = "x86_64")]
        {
            let (vs_f, t_f) = make_vspace_task(mc::HUGEWRITE);
            check(!is_err(t_f) && t_f != 0, "huge_fresh_task_create");
            let utf = alloc_untyped(512);
            let hff = retype(utf, 0, RT_FRAME, 21, 1);
            check(!is_err(hff), "huge_fresh_frame");
            check(invoke3(inv(vs_f, VSPACE_MAP), hff, arch::FRESH_HUGE_VA, R_READ | R_WRITE) == 0,
                  "huge_fresh_map");
            check(invoke0(inv(tcb_slot(t_f), TCB_TASK_START)) == 1, "huge_fresh_start");
            let ec_f = sys1(SYS_WAIT, tcb_slot(t_f));
            check(ec_f == 0x1111, "huge_fresh_user_write_read");
        }

        // 17d3) seL4 fault endpoint: a task's fault is delivered as a one-shot
        // IPC Call to a receiver waiting on the fault endpoint (message =
        // [type, addr, rip, err]); the handler replies via the reply
        // capability and the task resumes (and refaults on the same instruction
        // until killed).
        {
            let ep_f = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
            check(!is_err(ep_f), "faultep_endpoint_create");
            let ep_fid = invoke0(inv(ep_f, CAP_OBJID));
            let (vs_fe, t_fe) = make_vspace_task(mc::FAULT);
            check(!is_err(vs_fe) && !is_err(t_fe) && t_fe != 0, "faultep_task_create");
            check(invoke1(inv(tcb_slot(t_fe), TCB_SET_FAULT_ENDPOINT), ep_f) == 0, "faultep_set");
            check(invoke0(inv(tcb_slot(t_fe), TCB_TASK_START)) == 1, "faultep_task_start");
            let mut out = [0u64; 8];
            let n = sys3(SYS_RECVV, ep_fid, (&raw mut out) as u64, 8) as usize;
            check(n == 4, "faultep_msg_len");
            check(out[0] == 1 || out[0] == 2, "faultep_msg_type");
            check(out[1] == arch::UNMAPPED_VA, "faultep_msg_addr");
            // rip is the faulting store instruction inside the FAULT stub (its
            // offset within the stub is arch-specific).
            check(out[2] >= arch::CODE_VA && out[2] < arch::CODE_VA + 32, "faultep_msg_rip");
            check(out[3] != 0, "faultep_msg_err");
            // Reply to the faulting task: it resumes and re-executes the fault.
            check(sys1(SYS_REPLY, 0) == 0, "faultep_reply_ok");
            let n2 = sys3(SYS_RECVV, ep_fid, (&raw mut out) as u64, 8) as usize;
            check(n2 == 4 && out[1] == arch::UNMAPPED_VA, "faultep_refault_delivered");
            check(invoke0(inv(tcb_slot(t_fe), TCB_TASK_KILL)) == 0, "faultep_task_kill");
        }

        // 17e) 4 KiB COW data plane: map a shared 4K Frame RW in the child,
        //      PROTECT RO -> write #PF -> map a fresh frame RW over the same VA
        //      (same-size replacement) -> store succeeds.
        let (vs_c, t_c) = make_vspace_task(mc::COW4K);
        check(!is_err(t_c) && t_c != 0, "cow_dp_task_create");
        let df = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
        check(invoke3(inv(vs_c, VSPACE_MAP), df, arch::DATA_VA, R_READ | R_WRITE) == 0, "cow_dp_map");
        let ep_c = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_c_id = invoke0(inv(ep_c, CAP_OBJID));
        check(invoke1(inv(tcb_slot(t_c), TCB_SET_FAULT_ENDPOINT), ep_c) == 0, "cow_dp_bind_faultep");
        check(invoke1(inv(tcb_slot(t_c), TCB_SET_DELEGATE), 1) == 0, "cow_dp_bind_delegate");
        check(invoke0(inv(tcb_slot(t_c), TCB_TASK_START)) == 1, "cow_dp_start");
        let twc = if cfg!(target_arch = "x86_64") { 22 } else if cfg!(target_arch = "riscv64") { 35 } else { 36 };
        let mut cw = [0u64; 8];
        let mut cb = 0u64;
        let cn1 = sys4(SYS_RECVV, ep_c_id, (&raw mut cw) as u64, 8, (&raw mut cb) as u64) as usize;
        check(cn1 == 4 && cw[0] == TF_EVENT_SYSCALL && cb == t_c, "cow_dp_event1");
        for i in 0..64 { REG_BUF[i] = 0; }
        let _ = invoke2(inv(tcb_slot(t_c), TCB_READ_REGS), (&raw mut REG_BUF) as u64, twc);
        let v1 = REG_BUF[arch::TF_ARG0];
        check(cw[0] == TF_EVENT_SYSCALL && v1 == 0x1111, "cow_dp_first_write");
        check(invoke2(inv(vs_c, VSPACE_PROTECT), arch::DATA_VA, R_READ) == 1, "cow_dp_protect_ro");
        check(sys1(SYS_REPLY, 0) == 0, "cow_dp_resume1");
        let cn2 = sys4(SYS_RECVV, ep_c_id, (&raw mut cw) as u64, 8, (&raw mut cb) as u64) as usize;
        check(cn2 == 4 && cw[0] == TF_EVENT_FAULT && cw[1] == arch::DATA_VA, "cow_dp_write_fault");
        // COW break: fresh frame mapped RW over the same VA (same size).
        let nf = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
        check(invoke3(inv(vs_c, VSPACE_MAP), nf, arch::DATA_VA, R_READ | R_WRITE) == 0, "cow_dp_remap_rw");
        // Old frame still holds 0x1111 (mapping changed, contents preserved).
        check(sys1(SYS_REPLY, 0) == 0, "cow_dp_resume2");
        let cn3 = sys4(SYS_RECVV, ep_c_id, (&raw mut cw) as u64, 8, (&raw mut cb) as u64) as usize;
        check(cn3 == 4 && cw[0] == TF_EVENT_SYSCALL, "cow_dp_event3");
        for i in 0..64 { REG_BUF[i] = 0; }
        let _ = invoke2(inv(tcb_slot(t_c), TCB_READ_REGS), (&raw mut REG_BUF) as u64, twc);
        let v3 = REG_BUF[arch::TF_ARG0];
        check(cw[0] == TF_EVENT_SYSCALL && v3 == 0x2222, "cow_dp_retry_after_pf");
        check(sys1(SYS_REPLY, 0) == 0, "cow_dp_final_reply");
        check(invoke0(inv(tcb_slot(t_c), TCB_TASK_KILL)) == 0, "cow_dp_kill");
        let _ = invoke0(inv(ep_c, CAP_DELETE));

        // 17f) Fault supervision is exclusively the seL4 fault endpoint: a task
        //      with TCB_SET_FAULT_ENDPOINT and NO trap frame delivers its fault
        //      as an IPC Call carrying the faulting tid as the message badge; the
        //      handler replies (resume -> re-fault) and finally kills it. The
        //      former supervisor-notification binding no longer exists.
        let (vs_s, t_sup) = make_vspace_task(mc::FAULT);
        check(!is_err(t_sup) && t_sup != 0, "supervisor_task_create");
        let ep_sup = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_sup_id = invoke0(inv(ep_sup, CAP_OBJID));
        check(!is_err(ep_sup), "supervisor_fault_ep_create");
        check(invoke1(inv(tcb_slot(t_sup), TCB_SET_FAULT_ENDPOINT), ep_sup) == 0, "supervisor_fault_ep_set");
        check(invoke0(inv(tcb_slot(t_sup), TCB_TASK_START)) == 1, "supervisor_task_start");
        let mut sfw = [0u64; 8];
        let mut sbadge = 0u64;
        let sfn = sys4(SYS_RECVV, ep_sup_id, (&raw mut sfw) as u64, 8, (&raw mut sbadge) as u64) as usize;
        check(sfn == 4 && (sfw[0] == 1 || sfw[0] == 2), "supervisor_fault_msg");
        check(sfw[1] == arch::UNMAPPED_VA, "supervisor_fault_addr");
        check(sbadge == t_sup, "supervisor_fault_badge_tid");
        check(sys1(SYS_REPLY, 0) == 0, "supervisor_fault_reply_ok");
        // Re-fault after the reply: delivered again (same task, badge again).
        let mut sbadge2 = 0u64;
        let sfn2 = sys4(SYS_RECVV, ep_sup_id, (&raw mut sfw) as u64, 8, (&raw mut sbadge2) as u64) as usize;
        check(sfn2 == 4 && sfw[1] == arch::UNMAPPED_VA, "supervisor_refault_delivered");
        check(sbadge2 == t_sup, "supervisor_refault_badge_tid");
        check(invoke0(inv(tcb_slot(t_sup), TCB_TASK_KILL)) == 0, "supervisor_task_kill");
        let _ = vs_s;
    }

}
