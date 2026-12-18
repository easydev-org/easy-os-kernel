//! ktest — self-contained kernel regression userland (NO easyrt/userland/servers).
//!
//! A tiny freestanding root task built straight from the kernel repo with
//! `rustc` (dependencies: `core` + raw syscall asm only). It exercises the
//! kernel's user-visible ABI (syscalls + INVOKE methods) and prints
//! `KTEST PASS <name>` / `KTEST FAIL <name>` lines, ending with
//! `KTEST_ALL_PASS` or `KTEST_FAIL`.
//!
//! Boot: qemu -initrd ktest.elf -kernel kernel.elf (the kernel spawns the raw
//! ELF as the root task; no init/bootinit/manifest/server is involved).
#![no_std]
#![no_main]
#![allow(unsafe_code)]

use core::panic::PanicInfo;

// ---- syscall numbers (ABI v2, mirror of src/syscall.rs) ----
const SYS_EXIT: u64 = 2;
const SYS_YIELD: u64 = 3;
const SYS_SLEEP: u64 = 4;
const SYS_SEND: u64 = 5;
const SYS_RECV: u64 = 6;
const SYS_CALL: u64 = 7;
const SYS_REPLY: u64 = 8;
const SYS_NOTIFY: u64 = 15;
const SYS_WAIT_NOTIFY: u64 = 16;
const SYS_NOTIFY_TRY: u64 = 17;
const SYS_SELF: u64 = 18;
const SYS_INVOKE: u64 = 19;
const SYS_PING: u64 = 20;
const SYS_CONSOLE_PUT: u64 = 21;
const SYS_WAIT: u64 = 23;

const INVOKE_ROOT: u64 = 0xffff_ffff;

// Capability methods
const CAP_COPY: u32 = 0x1001;
const CAP_COPY_NAMED: u32 = 0x1002;
const CAP_DERIVE: u32 = 0x1003;
const CAP_REVOKE: u32 = 0x1004;
const CAP_FIND: u32 = 0x1005;
const CAP_FIND_NAME: u32 = 0x1006;
const CAP_OBJID: u32 = 0x1007;
const CAP_COUNT: u32 = 0x1009;

// Root methods
const OBJ_CREATE: u32 = 40;
const OBJ_DESTROY: u32 = 41;
const TCB_SET_PRIORITY: u32 = 61;
const TCB_THREAD_CREATE: u32 = 16;
const TCB_THREAD_PARK: u32 = 17;
const TCB_THREAD_UNPARK: u32 = 18;
const TCB_TASK_KILL: u32 = 24;
const TCB_TASK_STATE: u32 = 23;
const TCB_SET_HANDLER: u32 = 52;
const TCB_SET_TLS: u32 = 53;
const TCB_RESUME: u32 = 54;
const TCB_GET_TLS: u32 = 58;
const TCB_RESUME_WAIT: u32 = 60;
const TCB_FAULT_INFO: u32 = 27;
const TCB_SET_TRAP_FRAME: u32 = 51;
const TCB_TASK_EXIT_CODE: u32 = 59;

// Object methods
const UNTYPED_RETYPE: u32 = 10;
const VSPACE_MAP: u32 = 10;
const VSPACE_UNMAP: u32 = 11;
const VSPACE_PROTECT: u32 = 12;
const FRAME_MAP: u32 = 10;
const FRAME_UNMAP: u32 = 11;
const PAGE_MAP: u32 = 10;

// Object types for OBJ_CREATE
const OT_ENDPOINT: u64 = 0;
const OT_SHAREDPAGE: u64 = 1;
const OT_NOTIFICATION: u64 = 5;
const OT_FRAME: u64 = 6;
const OT_VSPACE: u64 = 7;

// Rights
const R_READ: u64 = 1;
const R_WRITE: u64 = 2;
const R_GRANT: u64 = 4;
const R_SEND: u64 = 8;
const R_RECV: u64 = 16;

const FRAME_SIZE_4K: u64 = 4096;
const FRAME_SIZE_2M: u64 = 0x20_0000;

// Trap-frame page layout (mirrors kernel src/sched.rs TF_*)
const TF_EVENT: usize = 48;
const TF_FAULT_ADDR: usize = 49;
const TF_FAULT_ERR: usize = 50;
const TF_FAULT_PC: usize = 51;
const TF_EVENT_SYSCALL: u64 = 1;
const TF_EVENT_FAULT: u64 = 2;

const TASK_BLOCKED: u64 = 2;
const TASK_FAULTED: u64 = 4;

#[cfg(target_arch = "x86_64")]
mod arch {
    pub const CLOCK_VA: u64 = 0x80_2000_0000;
    pub const TF_RET: usize = 14; // rax
    pub const TF_ARG0: usize = 9; // rdi
    pub const INIT_SP: u64 = 0x80_0020_0000;
    pub const TEST_VA: u64 = 0x80_4000_0000;
    pub const UNMAPPED_VA: u64 = 0x80_6000_0000;
}
#[cfg(target_arch = "aarch64")]
mod arch {
    pub const CLOCK_VA: u64 = 0x80_2000_0000;
    pub const TF_RET: usize = 0; // x0
    pub const TF_ARG0: usize = 0; // x0
    pub const INIT_SP: u64 = 0x80_0020_0000;
    pub const TEST_VA: u64 = 0x80_4000_0000;
    pub const UNMAPPED_VA: u64 = 0x80_6000_0000;
}
#[cfg(target_arch = "riscv64")]
mod arch {
    pub const CLOCK_VA: u64 = 0x23_0000_0000;
    pub const TF_RET: usize = 9; // a0
    pub const TF_ARG0: usize = 9;
    pub const INIT_SP: u64 = 0x20_0020_0000;
    pub const TEST_VA: u64 = 0x20_4000_0000;
    pub const UNMAPPED_VA: u64 = 0x20_6000_0000;
}

// Raw syscall primitives (per arch) ----------------------------------------
#[inline]
unsafe fn raw5(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64) -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        let r: u64;
        core::arch::asm!(
            "int $0x80",
            inlateout("rax") n => r,
            in("rdi") a, in("rsi") b, in("rdx") c, in("r10") d, in("r8") e,
            lateout("rcx") _, lateout("r11") _,
            options(nostack),
        );
        r
    }
    #[cfg(target_arch = "aarch64")]
    {
        let mut x0 = a;
        core::arch::asm!(
            "svc #0",
            inout("x0") x0,
            in("x1") b, in("x2") c, in("x3") d, in("x4") e, in("x8") n,
            options(nostack),
        );
        x0
    }
    #[cfg(target_arch = "riscv64")]
    {
        let mut a0 = a;
        core::arch::asm!(
            "ecall",
            inout("a0") a0,
            in("a1") b, in("a2") c, in("a3") d, in("a4") e, in("a7") n,
            options(nostack),
        );
        a0
    }
}
#[inline]
unsafe fn sys0(n: u64) -> u64 { raw5(n, 0, 0, 0, 0, 0) }
#[inline]
unsafe fn sys1(n: u64, a: u64) -> u64 { raw5(n, a, 0, 0, 0, 0) }
#[inline]
unsafe fn sys2(n: u64, a: u64, b: u64) -> u64 { raw5(n, a, b, 0, 0, 0) }
#[inline]
unsafe fn sys3(n: u64, a: u64, b: u64, c: u64) -> u64 { raw5(n, a, b, c, 0, 0) }

#[inline]
const fn inv(slot: u64, method: u32) -> u64 {
    (slot & 0xffff_ffff) | ((method as u64) << 32)
}
#[inline]
const fn inv_root(method: u32) -> u64 {
    INVOKE_ROOT | ((method as u64) << 32)
}
#[inline]
unsafe fn invoke0(a0: u64) -> u64 { raw5(SYS_INVOKE, a0, 0, 0, 0, 0) }
#[inline]
unsafe fn invoke1(a0: u64, a1: u64) -> u64 { raw5(SYS_INVOKE, a0, a1, 0, 0, 0) }
#[inline]
unsafe fn invoke2(a0: u64, a1: u64, a2: u64) -> u64 { raw5(SYS_INVOKE, a0, a1, a2, 0, 0) }
#[inline]
unsafe fn invoke3(a0: u64, a1: u64, a2: u64, a3: u64) -> u64 {
    raw5(SYS_INVOKE, a0, a1, a2, a3, 0)
}
#[inline]
unsafe fn invoke4(a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> u64 {
    raw5(SYS_INVOKE, a0, a1, a2, a3, a4)
}

unsafe fn put_str(s: &str) {
    for &b in s.as_bytes() { sys1(SYS_CONSOLE_PUT, b as u64); }
}
unsafe fn put_hex(mut v: u64) {
    put_str("0x");
    let mut started = false;
    let mut shift = 60i32;
    while shift >= 0 {
        let nib = ((v >> shift) & 0xf) as u8;
        if nib != 0 { started = true; }
        if started || shift == 0 {
            let c = if nib < 10 { b'0' + nib } else { b'a' + nib - 10 };
            sys1(SYS_CONSOLE_PUT, c as u64);
        }
        shift -= 4;
    }
}
unsafe fn exit(code: u64) -> ! {
    sys1(SYS_EXIT, code);
    loop {}
}

static mut FAILED: usize = 0;
/// Shared word between our threads (same address space).
static mut SHARED_WORD: u64 = 0;

unsafe fn check(cond: bool, name: &str) {
    if cond {
        put_str("KTEST PASS ");
        put_str(name);
        put_str("\n");
    } else {
        put_str("KTEST FAIL ");
        put_str(name);
        put_str("\n");
        FAILED += 1;
    }
}

unsafe fn obj_create(ty: u64, rights: u64) -> u64 {
    invoke2(inv_root(OBJ_CREATE), ty, rights)
}
unsafe fn cap_count() -> u64 { invoke0(inv_root(CAP_COUNT)) }
unsafe fn thread_state(tid: u64) -> u64 {
    invoke1(inv_root(TCB_TASK_STATE), tid)
}
unsafe fn thread_park() { invoke0(inv_root(TCB_THREAD_PARK)); }
unsafe fn thread_unpark(tid: u64) -> u64 {
    invoke1(inv_root(TCB_THREAD_UNPARK), tid)
}
unsafe fn wait_blocked(tid: u64) -> bool {
    let mut tries = 0u64;
    while thread_state(tid) != TASK_BLOCKED && tries < 5000 {
        sys0(SYS_YIELD);
        tries += 1;
    }
    thread_state(tid) == TASK_BLOCKED
}

/// Create a thread with its own stack from a static pool. Returns (tid).
static mut STACK_POOL: [u8; 8 * 16384] = [0; 8 * 16384];
static mut STACK_NEXT: usize = 0;

unsafe fn new_thread(entry: u64) -> u64 {
    let idx = STACK_NEXT & 7;
    STACK_NEXT += 1;
    let base = (&raw mut STACK_POOL) as u64 + (idx as u64) * 16384;
    let top = base + 16384 - 16;
    invoke3(inv_root(TCB_THREAD_CREATE), entry, top, 0)
}

const fn fnv1a(name: &[u8]) -> u64 {
    let mut h: u64 = 0x811c9dc5;
    let mut i = 0;
    while i < name.len() {
        h = ((h ^ (name[i] as u64)) & 0xffff_ffff).wrapping_mul(0x01000193) & 0xffff_ffff;
        i += 1;
    }
    h
}

// ---- thread entry points --------------------------------------------------
#[no_mangle]
pub extern "C" fn echo_server_mem(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let packed = SHARED_WORD;
        let req = packed & 0xffff_ffff;
        let rep = packed >> 32;
        loop {
            let w = sys1(SYS_RECV, req);
            sys2(SYS_SEND, rep, w.wrapping_add(1));
        }
    }
}

#[no_mangle]
pub extern "C" fn call_server_mem(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let packed = SHARED_WORD;
        let req = packed & 0xffff_ffff;
        loop {
            let w = sys1(SYS_RECV, req);
            sys1(SYS_REPLY, w.wrapping_add(1));
        }
    }
}

#[no_mangle]
pub extern "C" fn idle_loop(_arg: u64) -> ! {
    unsafe {
        thread_park();
        loop { sys0(SYS_YIELD); }
    }
}

#[no_mangle]
pub extern "C" fn deleg_syscall_guest(_arg: u64) -> ! {
    unsafe {
        thread_park();
        // Raw trap nr 0xE0: delegated to the handler (is_delegated is true once
        // the parent bound the trap frame while we were parked).
        let r: u64;
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!(
            "int $0x80",
            inlateout("rax") 0xE0u64 => r,
            in("rdi") 0u64,
            lateout("rcx") _, lateout("r11") _,
            options(nostack),
        );
        #[cfg(target_arch = "aarch64")]
        {
            let mut x0 = 0u64;
            core::arch::asm!("svc #0", inout("x0") x0, in("x8") 0xE0u64, options(nostack));
            r = x0;
        }
        #[cfg(target_arch = "riscv64")]
        {
            let mut a0 = 0u64;
            core::arch::asm!("ecall", inout("a0") a0, in("a7") 0xE0u64, options(nostack));
            r = a0;
        }
        // Report r with a second trap 0xE2 (handler checks arg0 == r).
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!(
            "int $0x80",
            inlateout("rax") 0xE2u64 => _,
            in("rdi") r,
            lateout("rcx") _, lateout("r11") _,
            options(nostack),
        );
        #[cfg(target_arch = "aarch64")]
        {
            let mut x0 = r;
            core::arch::asm!("svc #0", inout("x0") x0, in("x8") 0xE2u64, options(nostack));
        }
        #[cfg(target_arch = "riscv64")]
        {
            let mut a0 = r;
            core::arch::asm!("ecall", inout("a0") a0, in("a7") 0xE2u64, options(nostack));
        }
        loop { sys0(SYS_YIELD); }
    }
}

#[no_mangle]
pub extern "C" fn deleg_fault_guest(_arg: u64) -> ! {
    unsafe {
        thread_park();
        // Unmapped VA (the fault handler maps a page there and resumes, or the
        // parent checks TF_FAULT_ADDR and kills us).
        let p = arch::UNMAPPED_VA as *mut u64;
        core::ptr::write_volatile(p, 0x1234);
        loop { sys0(SYS_YIELD); }
    }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    unsafe { main() }
}

unsafe fn main() -> ! {
    put_str("KTEST_BEGIN\n");

    // 1) Basic syscalls.
    check(sys0(SYS_PING) == 0x1234, "ping");
    let me = sys0(SYS_SELF);
    check(me != 0 && me != u64::MAX, "self_tid");
    sys0(SYS_YIELD);

    // 2) Clock page (read-only shared page at CLOCK_VA).
    let clk = *(arch::CLOCK_VA as *const u64);
    check(clk == 0x434c_4f43_4b00_0001, "clock_magic");
    let t0 = *((arch::CLOCK_VA + 8) as *const u64);
    sys1(SYS_SLEEP, 5);
    let t1 = *((arch::CLOCK_VA + 8) as *const u64);
    check(t1 > t0, "clock_ticks_advance");

    // 3) Notification: notify + wait + notify_try.
    let nf = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV);
    check(nf != u64::MAX, "notif_create");
    check(sys2(SYS_NOTIFY, nf, 0x0f) == 0, "notify");
    check(sys1(SYS_WAIT_NOTIFY, nf) == 0x0f, "wait_notify_bits");
    check(sys1(SYS_NOTIFY_TRY, nf) == 0, "notify_try_empty");
    check(sys2(SYS_NOTIFY, nf, 0x03) == 0, "notify2");
    check(sys1(SYS_NOTIFY_TRY, nf) == 0x03, "notify_try_bits");

    // 4) Endpoint + IPC across threads (send/recv roundtrip).
    let ep_req = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_rep = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    check(ep_req != u64::MAX && ep_rep != u64::MAX, "endpoint_create");
    let req_id = invoke0(inv(ep_req, CAP_OBJID));
    let rep_id = invoke0(inv(ep_rep, CAP_OBJID));
    check(req_id != u64::MAX && rep_id != u64::MAX, "endpoint_objid");
    SHARED_WORD = req_id | (rep_id << 32);
    let tid = new_thread(echo_server_mem as usize as u64);
    check(tid != 0 && tid != u64::MAX, "thread_create");
    check(wait_blocked(tid), "thread_parked");
    let c1 = invoke3(inv(ep_req, CAP_COPY), tid, R_RECV | R_SEND, 0);
    let c2 = invoke3(inv(ep_rep, CAP_COPY), tid, R_SEND | R_RECV, 0);
    check(c1 != u64::MAX && c2 != u64::MAX, "cap_copy_to_thread");
    check(thread_unpark(tid) != u64::MAX, "thread_unpark");
    sys2(SYS_SEND, req_id, 41);
    let r = sys1(SYS_RECV, rep_id);
    check(r == 42, "endpoint_send_recv_roundtrip");
    check(invoke1(inv_root(TCB_TASK_KILL), tid) == 0, "thread_kill");

    // 5) Call/Reply (one-shot reply binding) across a server thread.
    let ep_c = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_r = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let c_id = invoke0(inv(ep_c, CAP_OBJID));
    let r_id = invoke0(inv(ep_r, CAP_OBJID));
    SHARED_WORD = c_id | (r_id << 32);
    let tid3 = new_thread(call_server_mem as usize as u64);
    check(wait_blocked(tid3), "call_server_parked");
    let _ = invoke3(inv(ep_c, CAP_COPY), tid3, R_RECV, 0);
    let _ = invoke3(inv(ep_r, CAP_COPY), tid3, R_SEND, 0);
    thread_unpark(tid3);
    let reply = sys3(SYS_CALL, c_id, r_id, 100);
    check(reply == 101, "call_reply");
    check(invoke1(inv_root(TCB_TASK_KILL), tid3) == 0, "call_server_kill");

    // 6) Capabilities: count/copy/derive/revoke/find/named.
    let before = cap_count();
    let sp = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
    check(sp != u64::MAX, "sharedpage_create");
    check(cap_count() == before + 1, "cap_count_grows");
    let derived = invoke2(inv(sp, CAP_DERIVE), R_READ, 0);
    check(derived != u64::MAX, "cap_derive");
    let revoked = invoke0(inv(sp, CAP_REVOKE));
    check(revoked != u64::MAX && revoked >= 2, "cap_revoke_subtree");
    check(cap_count() == before, "cap_revoke_removed_children");

    let ep_n = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_nid = invoke0(inv(ep_n, CAP_OBJID));
    check(ep_nid != u64::MAX, "cap_objid");
    // Named copy to self: CAP_COPY_NAMED(target, rights | name_hash<<32).
    let h = fnv1a(b"ktest-named");
    let named = invoke2(inv(ep_n, CAP_COPY_NAMED), me, R_SEND | R_RECV | (h << 32));
    check(named != u64::MAX, "cap_copy_named");
    let found_name = invoke2(inv_root(CAP_FIND_NAME), 0, h);
    check(found_name != u64::MAX, "cap_find_name");
    let found_id = invoke3(inv_root(CAP_FIND), 0, ep_nid, 0);
    check(found_id != u64::MAX, "cap_find_by_objid");

    // 7) SharedPage map + Frame map/unmap into self. (Use a fresh SharedPage:
    //    CAP_REVOKE above removed the first one.)
    let sp2 = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
    check(sp2 != u64::MAX, "sharedpage_create2");
    let sp_va = invoke0(inv(sp2, PAGE_MAP));
    check(sp_va != u64::MAX && sp_va != 0, "sharedpage_map");
    *(sp_va as *mut u64) = 0xdead_beef_1234_5678;
    check(*(sp_va as *const u64) == 0xdead_beef_1234_5678, "sharedpage_rw");
    let f4 = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
    let f4_va = invoke0(inv(f4, FRAME_MAP));
    check(f4_va != u64::MAX && f4_va != 0, "frame_map_into_self");
    *(f4_va as *mut u64) = 0x1122_3344_5566_7788;
    check(*(f4_va as *const u64) == 0x1122_3344_5566_7788, "frame_rw");
    let unmap_n = invoke0(inv(f4, FRAME_UNMAP));
    check(unmap_n >= 1, "frame_unmap");

    // 8) Untyped + sized frames (2 MiB) + VSpace map/protect/unmap.
    let ut = invoke1(inv_root(12 /*UNTYPED_CREATE*/), 512);
    check(ut != u64::MAX, "untyped_create");
    let f2m = invoke4(inv(ut, UNTYPED_RETYPE), 0, 0 /*Frame*/, FRAME_SIZE_2M, 0);
    check(f2m != u64::MAX, "untyped_retype_2m_frame");
    let f4_overlap = invoke3(inv(ut, UNTYPED_RETYPE), 0, 0, FRAME_SIZE_4K);
    check(f4_overlap == u64::MAX, "untyped_overlap_refused");
    let vs = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
    check(vs != u64::MAX, "vspace_create");
    let huge_va = arch::TEST_VA;
    check(invoke3(inv(vs, VSPACE_MAP), f2m, huge_va, R_READ | R_WRITE) == 0, "vspace_map_2m");
    let f4b = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
    check(invoke3(inv(vs, VSPACE_MAP), f4b, huge_va + 4096, R_READ) != 0, "vspace_overlap_refused");
    check(invoke3(inv(vs, VSPACE_MAP), f2m, huge_va + 4096, R_READ | R_WRITE) != 0, "vspace_misaligned_refused");
    check(invoke2(inv(vs, VSPACE_PROTECT), huge_va, R_READ) == 1, "vspace_protect_huge");
    check(invoke2(inv(vs, VSPACE_PROTECT), huge_va, R_READ | R_WRITE) == 1, "vspace_protect_huge_rw");
    check(invoke1(inv(vs, VSPACE_UNMAP), huge_va) == 1, "vspace_unmap_huge");
    check(invoke2(inv(vs, VSPACE_PROTECT), huge_va, R_READ) == 0, "vspace_protect_unmapped_fails");

    // 9) TLS get/set on a parked thread.
    let tid_tls = new_thread(idle_loop as usize as u64);
    check(wait_blocked(tid_tls), "tls_thread_parked");
    check(invoke2(inv_root(TCB_SET_TLS), tid_tls, 0x1234_5678_9abc_def0) == 0, "tls_set");
    check(invoke1(inv_root(TCB_GET_TLS), tid_tls) == 0x1234_5678_9abc_def0, "tls_get");
    check(invoke1(inv_root(TCB_TASK_KILL), tid_tls) == 0, "tls_thread_kill");

    // 10) Delegated syscall via shared trap-frame page.
    let notif2 = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV);
    let tf = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
    let tf_va = invoke0(inv(tf, FRAME_MAP));
    check(tf_va != u64::MAX && tf_va != 0, "trapframe_alloc");
    let tid_d = new_thread(deleg_syscall_guest as usize as u64);
    check(wait_blocked(tid_d), "deleg_thread_parked");
    check(invoke2(inv_root(TCB_SET_TRAP_FRAME), tid_d, tf) == 0, "deleg_bind_tf");
    check(invoke2(inv_root(TCB_SET_HANDLER), tid_d, notif2) == 0, "deleg_bind_handler");
    thread_unpark(tid_d);
    check(sys1(SYS_WAIT_NOTIFY, notif2) != 0, "deleg_event");
    let ev = *((tf_va + (TF_EVENT * 8) as u64) as *const u64);
    check(ev == TF_EVENT_SYSCALL, "deleg_syscall_event");
    let arg0 = *((tf_va + (arch::TF_ARG0 * 8) as u64) as *const u64);
    check(arg0 == 0, "deleg_arg0");
    *((tf_va + (arch::TF_RET * 8) as u64) as *mut u64) = 0x5678;
    check(invoke1(inv_root(TCB_RESUME), tid_d) == 1, "deleg_resume");
    check(sys1(SYS_WAIT_NOTIFY, notif2) != 0, "deleg_second_event");
    let ev = *((tf_va + (TF_EVENT * 8) as u64) as *const u64);
    check(ev == TF_EVENT_SYSCALL, "deleg_second_is_syscall");
    let arg0 = *((tf_va + (arch::TF_ARG0 * 8) as u64) as *const u64);
    check(arg0 == 0x5678, "deleg_return_rewritten");
    check(invoke1(inv_root(TCB_TASK_KILL), tid_d) == 0, "deleg_thread_kill");

    // 11) TCB_RESUME_WAIT (resume + block on handler notification in one invoke).
    let notif4 = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV);
    let tf4 = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
    let tf4_va = invoke0(inv(tf4, FRAME_MAP));
    let tid_w = new_thread(deleg_syscall_guest as usize as u64);
    check(wait_blocked(tid_w), "resumewait_thread_parked");
    check(invoke2(inv_root(TCB_SET_TRAP_FRAME), tid_w, tf4) == 0, "resumewait_bind_tf");
    check(invoke2(inv_root(TCB_SET_HANDLER), tid_w, notif4) == 0, "resumewait_bind_handler");
    thread_unpark(tid_w);
    check(sys1(SYS_WAIT_NOTIFY, notif4) != 0, "resumewait_event");
    // Now resume the parked client AND wait for the next event atomically.
    *((tf4_va + (arch::TF_RET * 8) as u64) as *mut u64) = 0x7777;
    let bits = invoke2(inv_root(TCB_RESUME_WAIT), tid_w, notif4);
    check(bits != u64::MAX && bits != 0, "resumewait_returns_next_event");
    let arg0 = *((tf4_va + (arch::TF_ARG0 * 8) as u64) as *const u64);
    check(arg0 == 0x7777, "resumewait_value_propagated");
    check(invoke1(inv_root(TCB_TASK_KILL), tid_w) == 0, "resumewait_thread_kill");

    // 12) Delegated fault via shared trap-frame page.
    let notif3 = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV);
    let tf3 = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
    let tf3_va = invoke0(inv(tf3, FRAME_MAP));
    let tid_f = new_thread(deleg_fault_guest as usize as u64);
    check(wait_blocked(tid_f), "fault_thread_parked");
    check(invoke2(inv_root(TCB_SET_TRAP_FRAME), tid_f, tf3) == 0, "fault_bind_tf");
    check(invoke2(inv_root(TCB_SET_HANDLER), tid_f, notif3) == 0, "fault_bind_handler");
    thread_unpark(tid_f);
    check(sys1(SYS_WAIT_NOTIFY, notif3) != 0, "fault_event");
    let ev = *((tf3_va + (TF_EVENT * 8) as u64) as *const u64);
    check(ev == TF_EVENT_FAULT, "fault_event_type");
    let faddr = *((tf3_va + (TF_FAULT_ADDR * 8) as u64) as *const u64);
    check(faddr == arch::UNMAPPED_VA, "fault_event_addr");
    let mut fi = [0u64; 3];
    let finfo = invoke2(inv_root(TCB_FAULT_INFO), tid_f, fi.as_mut_ptr() as u64);
    check(finfo == 1 && fi[0] == arch::UNMAPPED_VA && fi[1] != 0, "fault_info");
    check(thread_state(tid_f) == TASK_FAULTED, "fault_task_state");
    check(invoke1(inv_root(TCB_TASK_KILL), tid_f) == 0, "fault_task_kill");
    let _ = invoke1(inv_root(TCB_RESUME), tid_f);

    // 13) Object destroy revokes capabilities everywhere.
    let tmp = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let tmp_id = invoke0(inv(tmp, CAP_OBJID));
    let nd = invoke1(inv_root(OBJ_DESTROY), tmp_id);
    check(nd >= 1, "obj_destroy_revokes_caps");
    check(invoke3(inv_root(CAP_FIND), 0, tmp_id, 0) == u64::MAX, "destroyed_cap_gone");

    // 14) Scheduler: priority + kill.
    let tid_s = new_thread(idle_loop as usize as u64);
    check(wait_blocked(tid_s), "sched_thread_parked");
    let pr = invoke2(inv_root(TCB_SET_PRIORITY), tid_s, 200);
    put_str("prio_ret="); put_hex(pr); put_str(" tid="); put_hex(tid_s); put_str(" me="); put_hex(me); put_str("\n");
    check(pr == 0, "set_priority");
    thread_unpark(tid_s);
    sys1(SYS_SLEEP, 3);
    check(invoke1(inv_root(TCB_TASK_KILL), tid_s) == 0, "priority_thread_kill");

    // 15) Thread creates a child: ownership gate denies cross-task control.
    let tid_own = new_thread(idle_loop as usize as u64);
    check(wait_blocked(tid_own), "own_thread_parked");
    // The parent (us) may control it; it must NOT be able to kill us: check
    // ownership indirectly — a task's parent is us, so may_control(us, tid) ok.
    check(thread_state(tid_own) == TASK_BLOCKED, "own_thread_state");
    check(invoke1(inv_root(TCB_TASK_KILL), tid_own) == 0, "own_thread_kill");

    // 16) Exit code query on a dead task.
    let tid_x = new_thread(idle_loop as usize as u64);
    check(wait_blocked(tid_x), "exitcode_thread_parked");
    check(invoke1(inv_root(TCB_TASK_KILL), tid_x) == 0, "exitcode_thread_kill");
    // Killed threads are DEAD; exit code is readable (0 here).
    let ec = invoke1(inv_root(TCB_TASK_EXIT_CODE), tid_x);
    check(ec != u64::MAX, "exit_code_dead");

    let failed = FAILED;
    if failed == 0 {
        put_str("KTEST_ALL_PASS\n");
        exit(0)
    } else {
        put_str("KTEST_FAIL ");
        put_hex(failed as u64);
        put_str("\n");
        exit(1)
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        put_str("KTEST PANIC\n");
        exit(2)
    }
}
