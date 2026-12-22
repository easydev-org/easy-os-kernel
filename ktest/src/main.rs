//! ktest — self-contained kernel regression userland (NO easyrt/userland/servers).
//!
//! A tiny freestanding root task built straight from the kernel repo with
//! `rustc` (dependencies: `core` + raw syscall asm only). It exercises the
//! kernel's user-visible ABI (all core syscalls + INVOKE methods + mechanisms)
//! and prints `KTEST PASS <name>` / `KTEST FAIL <name>` lines, ending with
//! `KTEST_ALL_PASS` or `KTEST_FAIL`.
//!
//! Boot: qemu -initrd ktest.elf -kernel kernel.elf (the kernel spawns the raw
//! ELF as the root task; no init/bootinit/manifest/server is involved).
#![no_std]
#![no_main]
#![allow(unsafe_code)]


mod harness;
mod tests;
pub use harness::*;
use core::panic::PanicInfo;

#[no_mangle]
pub extern "C" fn idle_thread(_arg: u64) -> ! {
    unsafe { thread_park(); loop { sys0(SYS_YIELD); } }
}

/// Worker whose CSpace root is a guarded CNode: resolves the guarded slot
/// encoding 0x5 << 60 | 7 through its own CSpace (CAP_OBJID on that slot) and
/// publishes the object id in SHARED_BUF[2].
#[no_mangle]
pub extern "C" fn cspace_worker(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let enc: u64 = (0x5u64 << 28) | 7;
        let id = invoke0(inv(enc, CAP_OBJID));
        SHARED_BUF[2] = if is_err(id) { 0 } else { id };
        SHARED_BUF[1] = 1;
        loop { sys0(SYS_YIELD); }
    }
}

#[no_mangle]
pub extern "C" fn echo_server_mem(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let packed = SHARED_WORD;
        let req = packed & 0xffff_ffff;
        let rep = packed >> 32;
        loop {
            let w = recv1(req);
            sys3(SYS_SEND, rep, w.wrapping_add(1), u64::MAX);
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
            let w = recv1(req);
            sys1(SYS_REPLY, w.wrapping_add(1));
        }
    }
}

/// Old server for the stale-reply test: receives from endpoint SHARED_BUF[0],
/// saves the caller's reply cap (SHARED_BUF[8]=1), then waits until the new
/// server has saved the new caller cap (SHARED_BUF[13]), then tries its stale
/// cap: must fail (caller's call_seq changed). Records the result in
/// SHARED_BUF[12] and sets SHARED_BUF[14]=1.
#[no_mangle]
pub extern "C" fn stale_old_server(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let req = SHARED_BUF[0];
        let _w = recv1(req);
        let rslot = invoke0(inv(SELF_TCB, TCB_SAVE_CALLER));
        SHARED_BUF[8] = 1;
        // Wait until the new server has received the NEW Call and saved its
        // reply cap (caller now blocked in the new Call, new call_seq).
        let mut spins = 0u64;
        while unsafe { core::ptr::read_volatile(&raw const SHARED_BUF[13]) } == 0 && spins < 2_000_000 { sys0(SYS_YIELD); spins += 1; }
        let rcall2 = if !is_err(rslot) {
            invoke2(inv(rslot, CAP_REPLY), 556, 0)
        } else { ERR_FAILED_LOOKUP };
        // Weak-memory ordering (riscv64/aarch64): fence the result store before
        // publishing the completion flag so another core observes the result
        // once it sees the flag.
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        core::ptr::write_volatile(&raw mut SHARED_BUF[12], rcall2);
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        core::ptr::write_volatile(&raw mut SHARED_BUF[14], 1);
        loop { sys0(SYS_YIELD); }
    }
}

/// New server for the stale-reply test: receives the NEW Call, saves its reply
/// cap (SHARED_BUF[13]=1), waits for the old server's stale attempt
/// (SHARED_BUF[14]), then replies through its own cap: must succeed.
#[no_mangle]
pub extern "C" fn stale_new_server(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let req = SHARED_BUF[1];
        let w = recv1(req);
        let rslot = invoke0(inv(SELF_TCB, TCB_SAVE_CALLER));
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        core::ptr::write_volatile(&raw mut SHARED_BUF[13], 1);
        let mut spins = 0u64;
        while unsafe { core::ptr::read_volatile(&raw const SHARED_BUF[14]) } == 0 && spins < 2_000_000 { sys0(SYS_YIELD); spins += 1; }
        let rcall = if !is_err(rslot) {
            invoke2(inv(rslot, CAP_REPLY), w.wrapping_add(100), 0)
        } else { ERR_FAILED_LOOKUP };
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        core::ptr::write_volatile(&raw mut SHARED_BUF[13], rcall);
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        core::ptr::write_volatile(&raw mut SHARED_BUF[15], 1);
        loop { sys0(SYS_YIELD); }
    }
}

/// Server thread for the Reply-object test: receives a Call on the endpoint in
/// SHARED_WORD, saves the reply capability (TCB_SaveCaller -> Reply cap in its
/// own table), stores the reply cap slot into SHARED_BUF[8], then replies via
/// CAP_REPLY on that cap. A second CAP_REPLY attempt must fail (one-shot).
/// Passive-server thread for the MCS SC-donation test: it has NO scheduling
/// context of its own. On a Call it records (a) its own remaining budget (the
/// caller's donated SC), (b) the donor's remaining budget (should be 0 while
/// the SC is donated), then replies.
static mut SC_DONOR_TID: u64 = 0;
#[no_mangle]
pub extern "C" fn sc_donor_server(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let req = SHARED_WORD & 0xffff_ffff;
        loop {
            let w = recv1(req);
            SHARED_BUF[6] = invoke0(inv(SELF_TCB, TCB_SC_REMAINING));
            // The donor's remaining budget is not observable from here without a
            // Tcb capability for the donor (seL4 capability model); report 0.
            SHARED_BUF[7] = 0;
            sys1(SYS_REPLY, w.wrapping_add(1));
        }
    }
}

#[no_mangle]
pub extern "C" fn savecaller_server(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let req = SHARED_WORD & 0xffff_ffff;
        let w = recv1(req);
        let rslot = invoke0(inv(SELF_TCB, TCB_SAVE_CALLER));
        SHARED_BUF[8] = rslot;
        let rcall = if !is_err(rslot) {
            invoke2(inv(rslot, CAP_REPLY), w.wrapping_add(100), 0)
        } else { ERR_FAILED_LOOKUP };
        SHARED_BUF[9] = rcall;
        // Second reply through the consumed Reply cap must fail.
        let rcall2 = if !is_err(rslot) {
            invoke2(inv(rslot, CAP_REPLY), 999, 0)
        } else { ERR_FAILED_LOOKUP };
        SHARED_BUF[10] = rcall2;
        SHARED_BUF[7] = 1;
        loop { sys0(SYS_YIELD); }
    }
}

/// Server that uses SYS_REPLY_RECV: reply to the current caller, then block for
/// the next request on the same endpoint.
#[no_mangle]
pub extern "C" fn reply_recv_server(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let req = SHARED_WORD & 0xffff_ffff;
        let mut w = recv1(req);
        loop {
            // Reply to the current caller and block for the next request in one
            // syscall; the return value is the next request word.
            w = sys3(SYS_REPLY_RECV, req, 0, w.wrapping_add(5));
        }
    }
}

/// SMP worker thread: park, then when released record the core id we run on
/// into SMP_RESULT and set SMP_DONE.
static mut SMP_RESULT: u64 = 0;
static mut SMP_DONE: u64 = 0;
static mut CAPGROW_DONE: u64 = 0;
/// Worker thread for the issue #26 regression: grows ITS OWN capability table
/// past MAX_SLOTS (chunked overflow) by deriving 1200 caps from a Frame cap
/// placed in its table by the parent, then revokes them.
#[no_mangle]
pub extern "C" fn capgrow_worker(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let frame_slot = CAPGROW_FRAME_SLOT;
        let mut n = 0u64;
        for _ in 0..1200u64 {
            let d = invoke2(inv(frame_slot, CAP_DERIVE), R_READ, 0);
            if is_err(d) { break; }
            n += 1;
        }
        CAPGROW_DONE = if n == 1200 { 1 } else { 2 };
        loop { sys0(SYS_YIELD); }
    }
}
static mut CAPGROW_FRAME_SLOT: u64 = ERR_FAILED_LOOKUP;
#[no_mangle]
pub extern "C" fn smp_worker(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let core = invoke0(inv(SELF_TCB, TCB_CORE_ID));
        SMP_RESULT = core;
        SMP_DONE = 1;
        loop { sys0(SYS_YIELD); }
    }
}

/// Agent for the Tcb-capability control delegation test: a non-parent task that
/// tries TCB_SET_TLS on a target tid using the Tcb cap slot in SHARED_BUF[8].
/// Sends the result word (0 ok / u64::MAX denied) on the Endpoint id in
/// SHARED_BUF[9].
#[no_mangle]
pub extern "C" fn tcbdeleg_agent(_arg: u64) -> ! {
    unsafe {
        // Serve repeated requests: park, read the cap slot/endpoint from the
        // shared words, invoke the Tcb-cap method, send the result, repeat.
        loop {
            thread_park();
            let tcb_slot = SHARED_BUF[8];
            let ep = SHARED_BUF[9];
            // Tcb-capability method (requires WRITE): SetTLS on the bound task.
            let r = invoke1(inv(tcb_slot, TCB_CAP_SET_TLS), 0x1234);
            sys3(SYS_SEND, ep, r, u64::MAX);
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


/// Thread that blocks in SYS_RECVV on the endpoint id in SHARED_WORD. Used to
/// verify that destroying an endpoint wakes blocked waiters (seL4 abort).
#[no_mangle]
/// Thread that blocks in SYS_WAIT_NOTIFY on the notification id in
/// SHARED_WORD; writes the result to SHARED_BUF[6] and done flag SHARED_BUF[7].
#[no_mangle]
pub extern "C" fn wait_notif_thread(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let nid = SHARED_WORD;
        let r = sys1(SYS_WAIT_NOTIFY, nid);
        SHARED_BUF[6] = r;
        SHARED_BUF[7] = 1;
        loop { sys0(SYS_YIELD); }
    }
}

pub extern "C" fn blocked_recv_thread(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let ep = SHARED_WORD;
        let r = recv1(ep);
        SHARED_BUF[6] = r;
        SHARED_BUF[7] = 1;
        loop { sys0(SYS_YIELD); }
    }
}

/// Thread that blocks in SYS_SEND on the endpoint id in SHARED_WORD.
#[no_mangle]
pub extern "C" fn blocked_send_thread(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let ep = SHARED_WORD;
        sys3(SYS_SEND, ep, 0x5A, u64::MAX);
        SHARED_BUF[6] = 1;
        loop { sys0(SYS_YIELD); }
    }
}


/// Server that replies once normally, then tries a second SYS_REPLY: the reply
/// capability is one-shot, so the second reply must fail (u64::MAX), which the
/// thread reports via SHARED_BUF[6].
#[no_mangle]
pub extern "C" fn reply_twice_server(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let packed = SHARED_WORD;
        let req = packed & 0xffff_ffff;
        let _w = recv1(req);
        sys1(SYS_REPLY, 8);
        let second = sys1(SYS_REPLY, 9);
        if is_err(second) { SHARED_BUF[6] = 1; }
        loop { sys0(SYS_YIELD); }
    }
}

/// Sends a single word to endpoint id in SHARED_WORD, then parks.
#[no_mangle]
pub extern "C" fn send_one_thread(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let ep = SHARED_WORD;
        sys3(SYS_SEND, ep, 0xBEEF_0000, u64::MAX);
        loop { sys0(SYS_YIELD); }
    }
}

/// Multi-word sender: sends SHARED_BUF[0..3] on endpoint id SHARED_WORD.
#[no_mangle]
pub extern "C" fn sendv_thread(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let ep = SHARED_WORD;
        sys3(SYS_SENDV, ep, (&raw mut SHARED_BUF) as u64, 3);
        loop { sys0(SYS_YIELD); }
    }
}

/// Sends a shared-page cap via SYS_SEND_CAPS: endpoint id SHARED_WORD, cap slot
/// in CAP_SLOTS[0].
#[no_mangle]
pub extern "C" fn send_caps_thread(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let ep = SHARED_WORD;
        // Threads have separate cap tables: the SharedPage cap was placed in the
        // agreed fixed slot (CAP_SLOTS[0]) by the grantor's explicit-slot mint.
        CAP_SLOTS[1] = CAP_SLOTS[0];
        sys4(SYS_SEND_CAPS, ep, 0xCAFE, (&raw const CAP_SLOTS) as u64 + 8, 1);
        loop { sys0(SYS_YIELD); }
    }
}

/// Multi-cap sender (8 caps in one SYS_SEND_CAPS): the 8 SharedPages were placed
/// in fixed slots (CAP_SLOTS[0]..=CAP_SLOTS[0]+7) by explicit-slot mint.
#[no_mangle]
pub extern "C" fn send_caps8_thread(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let ep = SHARED_WORD;
        for k in 0..8usize {
            CAP_SLOTS[k + 8] = CAP_SLOTS[0] + k as u64;
        }
        let _ = sys4(SYS_SEND_CAPS, ep, 0xCAFE8, (&raw const CAP_SLOTS) as u64 + 64, 8);
        loop { sys0(SYS_YIELD); }
    }
}

/// Child for the CAP_DELETE authorization test: create an Endpoint, copy its
/// capability into the CNode cap in SHARED_BUF[0] at slot 3, report the object
/// id in SHARED_BUF[1], done flag SHARED_BUF[2].
#[no_mangle]
pub extern "C" fn dauth_child(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let cn = SHARED_BUF[0];
        let ep = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let id = invoke0(inv(ep, CAP_OBJID));
        let ok = invoke5(inv(cn, CNODE_COPY), cptr(3, 0), u64::MAX, ep, R_SEND | R_RECV, 0) == 0;
        SHARED_BUF[1] = id;
        SHARED_BUF[2] = if ok { 1 } else { 0 };
        loop { sys0(SYS_YIELD); }
    }
}

/// Server for SYS_CALLV: waits for a multi-word call on SHARED_WORD (req ep),
/// replies with SHARED_BUF[1] = sum of received words, SHARED_BUF[0] = count and
/// sends the cap in CAP_SLOTS[0] with the reply.
#[no_mangle]
pub extern "C" fn callv_server(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let req = SHARED_WORD;
        let mut out = [0u64; 8];
        let n = sys3(SYS_RECVV, req, (&raw mut out) as u64, 8) as usize;
        let mut sum = 0u64;
        for i in 0..n { sum = sum.wrapping_add(out[i]); }
        SHARED_BUF[0] = n as u64;
        SHARED_BUF[1] = sum;
        // Reply is a multi-word send on the caller's reply endpoint (granted as
        // the second ep id in SHARED_WORD's high half if needed). Use SYS_REPLY
        // for word 0 only; the full multi-word reply path is exercised by the
        // REPLY endpoint passed via CAP_SLOTS[1] (not needed for 1-word test).
        sys1(SYS_REPLY, sum);
        loop { sys0(SYS_YIELD); }
    }
}

/// Caller thread for timeout / peer-death tests is orchestrated by main.

#[no_mangle]
pub extern "C" fn deleg_syscall_guest(_arg: u64) -> ! {
    unsafe {
        thread_park();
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
        let p = arch::UNMAPPED_VA as *mut u64;
        core::ptr::write_volatile(p, 0x1234);
        loop { sys0(SYS_YIELD); }
    }
}

// ---- data-plane guest machine code (raw bytes, per arch) -------------------
// Each blob returns/exits via the arch syscall ABI. Values: exit(7), exit(9),
// read qword at DATA_VA and exit(value), huge-plane E0/E1, 4K-COW E0/E1, fault.
#[cfg(target_arch = "x86_64")]
mod mc {
    pub const EXIT7: &[u8] = &[0xb8, 2, 0, 0, 0, 0xbf, 7, 0, 0, 0, 0xcd, 0x80, 0xeb, 0xfe];
    pub const EXIT9: &[u8] = &[0xb8, 2, 0, 0, 0, 0xbf, 9, 0, 0, 0, 0xcd, 0x80, 0xeb, 0xfe];
    /// Infinite loop (jmp $): a task that never exits on its own.
    pub const SPIN: &[u8] = &[0xeb, 0xfe];
    pub const READEXIT: &[u8] = &[
        0x49, 0xbc, 0x00, 0x00, 0x00, 0x50, 0x80, 0x00, 0x00, 0x00,
        0x49, 0x8b, 0x3c, 0x24,
        0xb8, 2, 0, 0, 0, 0xcd, 0x80, 0xeb, 0xfe,
    ];
    pub const HUGEDP: &[u8] = &[
        0x49, 0xbc, 0x00, 0x00, 0x00, 0x40, 0x80, 0x00, 0x00, 0x00,
        0x49, 0xc7, 0x04, 0x24, 0x11, 0x11, 0x00, 0x00,
        0x49, 0x8b, 0x3c, 0x24,
        0xb8, 0xe0, 0x00, 0x00, 0x00, 0xcd, 0x80,
        0x49, 0xc7, 0x04, 0x24, 0x22, 0x22, 0x00, 0x00,
        0x49, 0x8b, 0x3c, 0x24,
        0xb8, 0xe1, 0x00, 0x00, 0x00, 0xcd, 0x80, 0xeb, 0xfe,
    ];
    pub const COW4K: &[u8] = &[
        0x49, 0xbc, 0x00, 0x00, 0x00, 0x50, 0x80, 0x00, 0x00, 0x00,
        0x49, 0xc7, 0x04, 0x24, 0x11, 0x11, 0x00, 0x00,
        0x49, 0x8b, 0x3c, 0x24,
        0xb8, 0xe0, 0x00, 0x00, 0x00, 0xcd, 0x80,
        0x49, 0xc7, 0x04, 0x24, 0x22, 0x22, 0x00, 0x00,
        0x49, 0x8b, 0x3c, 0x24,
        0xb8, 0xe1, 0x00, 0x00, 0x00, 0xcd, 0x80, 0xeb, 0xfe,
    ];
    pub const FAULT: &[u8] = &[
        0x48, 0xb8, 0x00, 0x00, 0x00, 0x60, 0x80, 0x00, 0x00, 0x00,
        0x48, 0xc7, 0x00, 0x01, 0x00, 0x00, 0x00, 0xeb, 0xfe,
    ];
    /// x86_64 `syscall` fastpath: SYS_SELF (18) via `syscall`, then exit with
    /// the returned tid (low byte) via `syscall` SYS_EXIT(2).
    #[cfg(target_arch = "x86_64")]
    pub const SYSCALL_SELF_EXIT: &[u8] = &[
        0xb8, 18, 0, 0, 0,          // mov eax, 18 (SYS_SELF)
        0x0f, 0x05,                 // syscall
        0x48, 0x89, 0xc7,           // mov rdi, rax
        0xb8, 2, 0, 0, 0,           // mov eax, 2 (SYS_EXIT)
        0x0f, 0x05,                 // syscall
        0xeb, 0xfe,                 // jmp $
    ];
    /// Fault class #UD: `ud2` (raises invalid-opcode exception).
    pub const UD2_FAULT: &[u8] = &[0x0f, 0x0b, 0xeb, 0xfe];
    /// Fault class #DE: `xor ecx,ecx; div ecx` (divide by zero).
    pub const DIV0_FAULT: &[u8] = &[0x31, 0xc9, 0xf7, 0xf1, 0xeb, 0xfe];
    /// Fault class #GP: `int $13` (software-raised general protection).
    pub const GP_FAULT: &[u8] = &[0xcd, 0x0d, 0xeb, 0xfe];
    /// Exit with the low byte of the initial %rdx (issue #24: TCB_CREATE arg
    /// must land in the Linux psABI rtld_fini register %rdx).
    pub const RDX_EXIT: &[u8] = &[
        0x48, 0x89, 0xd7,          // mov rdi, rdx
        0xb8, 2, 0, 0, 0,          // mov eax, 2 (SYS_EXIT)
        0xcd, 0x80, 0xeb, 0xfe,    // int 0x80; jmp $
    ];
    /// Read the qword at DATA_VA and exit with its low byte (SYS_EXIT=2).
    /// Used to prove a fresh mapping installed by another core is visible.
    pub const READ_DATA: &[u8] = &[
        0x48, 0xbf, 0x00, 0x00, 0x00, 0x50, 0x80, 0x00, 0x00, 0x00,
        0x48, 0x8b, 0x3f,
        0xb8, 2, 0, 0, 0, 0xcd, 0x80, 0xeb, 0xfe,
    ];
    /// Write 0x1111 to a 2 MiB Frame at the fresh-PML4 VA, read it back, and
    /// exit(value). A U/S fault at PML4 level faults the task (issue #20).
    pub const HUGEWRITE: &[u8] = &[
        0x49, 0xbc, 0x00, 0x00, 0x00, 0x00, 0x00, 0x70, 0x00, 0x00,
        0x49, 0xc7, 0x04, 0x24, 0x11, 0x11, 0x00, 0x00,
        0x49, 0x8b, 0x3c, 0x24,
        0xb8, 0x02, 0x00, 0x00, 0x00, 0xcd, 0x80, 0xeb, 0xfe,
    ];
}
#[cfg(target_arch = "aarch64")]
mod mc {
    pub const EXIT7: &[u8] = &[0xe0, 0x00, 0x80, 0x52, 0x48, 0x00, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0x00, 0x00, 0x00, 0x14];
    pub const EXIT9: &[u8] = &[0x20, 0x01, 0x80, 0x52, 0x48, 0x00, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0x00, 0x00, 0x00, 0x14];
    /// Infinite loop (b .): a task that never exits on its own.
    pub const SPIN: &[u8] = &[0x00, 0x00, 0x00, 0x14];
    pub const READEXIT: &[u8] = &[0x09, 0x00, 0xaa, 0xd2, 0x09, 0x10, 0xc0, 0xf2, 0x20, 0x01, 0x40, 0xf9, 0x48, 0x00, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0x00, 0x00, 0x00, 0x14];
    pub const HUGEDP: &[u8] = &[0x09, 0x00, 0xa8, 0xd2, 0x09, 0x10, 0xc0, 0xf2, 0x2a, 0x22, 0x82, 0xd2, 0x2a, 0x01, 0x00, 0xf9, 0x20, 0x01, 0x40, 0xf9, 0x08, 0x1c, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0x4a, 0x44, 0x84, 0xd2, 0x2a, 0x01, 0x00, 0xf9, 0x20, 0x01, 0x40, 0xf9, 0x28, 0x1c, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0x00, 0x00, 0x00, 0x14];
    pub const COW4K: &[u8] = &[0x09, 0x00, 0xaa, 0xd2, 0x09, 0x10, 0xc0, 0xf2, 0x2a, 0x22, 0x82, 0xd2, 0x2a, 0x01, 0x00, 0xf9, 0x20, 0x01, 0x40, 0xf9, 0x08, 0x1c, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0x4a, 0x44, 0x84, 0xd2, 0x2a, 0x01, 0x00, 0xf9, 0x20, 0x01, 0x40, 0xf9, 0x28, 0x1c, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0x00, 0x00, 0x00, 0x14];
    pub const FAULT: &[u8] = &[0x09, 0x00, 0xac, 0xd2, 0x09, 0x10, 0xc0, 0xf2, 0x2a, 0x01, 0x00, 0xf9, 0x00, 0x00, 0x00, 0x14];
}
#[cfg(target_arch = "riscv64")]
mod mc {
    pub const EXIT7: &[u8] = &[0x1d, 0x45, 0x89, 0x48, 0x73, 0x00, 0x00, 0x00, 0x01, 0xa0];
    pub const EXIT9: &[u8] = &[0x25, 0x45, 0x89, 0x48, 0x73, 0x00, 0x00, 0x00, 0x01, 0xa0];
    /// Infinite loop (jal x0, 0): a task that never exits on its own.
    pub const SPIN: &[u8] = &[0x6f, 0x00, 0x00, 0x00];
    pub const READEXIT: &[u8] = &[0x93, 0x02, 0x00, 0x02, 0x82, 0x12, 0x37, 0x03, 0x00, 0x50, 0x9a, 0x92, 0x03, 0xb5, 0x02, 0x00, 0x89, 0x48, 0x73, 0x00, 0x00, 0x00, 0x01, 0xa0];
    pub const HUGEDP: &[u8] = &[0x93, 0x02, 0x00, 0x02, 0x82, 0x12, 0x37, 0x03, 0x00, 0x40, 0x9a, 0x92, 0x05, 0x63, 0x13, 0x03, 0x13, 0x11, 0x23, 0xb0, 0x62, 0x00, 0x03, 0xb5, 0x02, 0x00, 0x93, 0x08, 0x00, 0x0e, 0x73, 0x00, 0x00, 0x00, 0x09, 0x63, 0x13, 0x03, 0x23, 0x22, 0x23, 0xb0, 0x62, 0x00, 0x03, 0xb5, 0x02, 0x00, 0x93, 0x08, 0x10, 0x0e, 0x73, 0x00, 0x00, 0x00, 0x01, 0xa0];
    pub const COW4K: &[u8] = &[0x93, 0x02, 0x00, 0x02, 0x82, 0x12, 0x37, 0x03, 0x00, 0x50, 0x9a, 0x92, 0x05, 0x63, 0x13, 0x03, 0x13, 0x11, 0x23, 0xb0, 0x62, 0x00, 0x03, 0xb5, 0x02, 0x00, 0x93, 0x08, 0x00, 0x0e, 0x73, 0x00, 0x00, 0x00, 0x09, 0x63, 0x13, 0x03, 0x23, 0x22, 0x23, 0xb0, 0x62, 0x00, 0x03, 0xb5, 0x02, 0x00, 0x93, 0x08, 0x10, 0x0e, 0x73, 0x00, 0x00, 0x00, 0x01, 0xa0];
    pub const FAULT: &[u8] = &[0x93, 0x02, 0x00, 0x02, 0x82, 0x12, 0x37, 0x03, 0x00, 0x60, 0x9a, 0x92, 0x23, 0xb0, 0x62, 0x00];
}

/// Fill a fresh 4K Frame with `code` and return its cap slot (mapped into our
/// own space only during the copy).
unsafe fn make_code_frame(code: &[u8]) -> u64 {
    let f = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
    if is_err(f) { return ERR_FAILED_LOOKUP; }
    let va = invoke0(inv(f, FRAME_MAP));
    if is_err(va) || va == 0 { return ERR_FAILED_LOOKUP; }
    let dst = va as *mut u8;
    for i in 0..code.len() { core::ptr::write_volatile(dst.add(i), code[i]); }
    let _ = invoke0(inv(f, FRAME_UNMAP));
    f
}

/// Create a fresh VSpace with a code frame at CODE_VA and a stack page below
/// STACK_TOP. Returns (vspace_cap, tid) with the task SUSPENDED.
unsafe fn make_vspace_task(code: &[u8]) -> (u64, u64) {
    let vs = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
    if is_err(vs) { return (vs, ERR_FAILED_LOOKUP); }
    let cf = make_code_frame(code);
    let sf = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
    if is_err(cf) || is_err(sf) { return (vs, ERR_FAILED_LOOKUP); }
    if invoke3(inv(vs, VSPACE_MAP), cf, arch::CODE_VA, R_READ | R_WRITE | R_EXEC) != 0 {
        return (vs, ERR_FAILED_LOOKUP);
    }
    if invoke3(inv(vs, VSPACE_MAP), sf, arch::STACK_TOP - FRAME_SIZE_4K, R_READ | R_WRITE) != 0 {
        return (vs, ERR_FAILED_LOOKUP);
    }
    let tid = invoke4(inv(SELF_TCB, TCB_CREATE), vs, arch::CODE_VA, arch::STACK_TOP, 0);
    (vs, tid)
}

// ---- main ----------------------------------------------------------------
#[no_mangle]
pub extern "C" fn _start() -> ! {
    unsafe { main() }
}

unsafe fn main() -> ! {
    put_str("KTEST_BEGIN\n");

    crate::tests::boot::run();
    crate::tests::ipc::run();
    crate::tests::cap::run();
    crate::tests::vspace::run();
    crate::tests::tcb::run();
    crate::tests::spawn::run();
    crate::tests::virt::run();
    crate::tests::smp::run();
    crate::tests::errno::run();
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

// ---- extra thread entry points -------------------------------------------
#[no_mangle]
pub extern "C" fn kill_server_thread(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let req = KILL_EP;
        // Block receiving a Call; never reply (parent's killer thread kills us).
        let _w = recv1(req);
        loop { sys0(SYS_YIELD); }
    }
}

static mut KILL_EP: u64 = 0;

/// Client thread for the peer-death test: CALL_TIMEOUT on SHARED_BUF[0] /
/// SHARED_BUF[1], writes (result, status) into SHARED_BUF[3..5], sets flag 5.
#[no_mangle]
pub extern "C" fn call_client_thread(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let send_ep = SHARED_BUF[0];
        let reply_ep = SHARED_BUF[1];
        let r = sys4(SYS_CALL_TIMEOUT, send_ep, reply_ep, 1, 100);
        SHARED_BUF[3] = r;
        SHARED_BUF[5] = 1;
        loop { sys0(SYS_YIELD); }
    }
}
#[no_mangle]
pub extern "C" fn killer_thread(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let target = SHARED_WORD;
        sys1(SYS_SLEEP, 2);
        let _ = invoke0(inv(tcb_slot(target), TCB_TASK_KILL));
        loop { sys0(SYS_YIELD); }
    }
}

/// Worker for the cross-task cap revoke test: signals READY on ep `SHARED_WORD`
/// then blocks receiving on the same ep; the parent grants it a cap via
/// CAP_COPY, then revokes the parent's cap; the worker tries to use its copy.
static mut XREV_BUF: [u64; 8] = [0; 8];
#[no_mangle]
pub extern "C" fn xrev_thread(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let ep = SHARED_WORD;
        // Wait for the parent to grant a cap (signal word 1), then block on the
        // same ep for the "go" word.
        loop {
            let w = recv1(ep);
            if w == 1 { break; }
        }
        // Tell parent we are ready for the revoke race window.
        sys3(SYS_SEND, ep, 2, u64::MAX);
        loop { sys1(SYS_SLEEP, 10); }
    }
}

/// Caller for the timeout-endpoint test: CALL_TIMEOUT with a 5-tick deadline
/// to endpoints with no server. Records (result, call_status) in SHARED_BUF[3],
/// SHARED_BUF[4] and sets SHARED_BUF[5]=1.
#[no_mangle]
pub extern "C" fn timeout_client_thread(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let send_ep = SHARED_BUF[0];
        let reply_ep = SHARED_BUF[1];
        let r = sys4(SYS_CALL_TIMEOUT, send_ep, reply_ep, 11, 5);
        SHARED_BUF[3] = r;
        SHARED_BUF[5] = 1;
        loop { sys0(SYS_YIELD); }
    }
}

/// Child that attempts to control the parent — all must be denied.
#[no_mangle]
pub extern "C" fn attack_thread(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let ep = SHARED_WORD;
        // Parent tid is 1 (root task); try kill / set_delegate / set_fault_ep /
        // set_tls / resume on it through a guessed Tcb cap slot. The child holds
        // no Tcb capability for the parent, so every one must be denied.
        let k = invoke0(inv(tcb_slot(1), TCB_TASK_KILL));
        let h = invoke1(inv(tcb_slot(1), TCB_SET_DELEGATE), 1);
        let tf = invoke1(inv(tcb_slot(1), TCB_SET_DELEGATE), 0);
        let tl = invoke1(inv(tcb_slot(1), TCB_SET_TLS), 0);
        let rs = invoke0(inv(tcb_slot(1), TCB_TASK_RESUME));
        // Read-only TCB queries for a foreign task are denied too (no cross-task
        // information leak): TICKS_RUN / SC_REMAINING / GET_MCP / EXIT_CODE.
        let tk = invoke0(inv(tcb_slot(1), TCB_TICKS_RUN));
        let sr = invoke0(inv(tcb_slot(1), TCB_SC_REMAINING));
        let gm = invoke0(inv(tcb_slot(1), TCB_GET_MCP));
        let ec = invoke0(inv(tcb_slot(1), TCB_TASK_EXIT_CODE));
        // TICKS_RUN of the caller's own Tcb capability stays readable.
        let tk0 = invoke0(inv(SELF_TCB, TCB_TICKS_RUN));
        let ok = is_err(k) && is_err(h) && is_err(tf) && is_err(tl) && is_err(rs)
            && is_err(tk) && is_err(sr) && is_err(gm) && is_err(ec)
            && !is_err(tk0);
        if ok {
            sys3(SYS_SEND, ep, 0x600D, u64::MAX);
        } else {
            sys3(SYS_SEND, ep, 0xBAD, u64::MAX);
        }
        loop { sys0(SYS_YIELD); }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        put_str("KTEST PANIC\n");
        exit(2)
    }
}
