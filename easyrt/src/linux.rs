//! base-linux backend: emulates the seL4 kernel ABI with Linux primitives.
//!
//! This module is the base-linux twin of the bare-metal syscall entry. It
//! receives the same seL4 syscall number, capability pointer, MessageInfo and
//! message registers and implements the seL4 semantics needed to develop and
//! CI-test userland components natively on Linux:
//!
//!   Endpoint / Notification -> AF_UNIX SOCK_SEQPACKET / eventfd
//!   Frame / VSpace          -> memfd + mmap, per-VSpace mapping table
//!   Untyped / Retype        -> bump allocator over a 4 GiB untyped
//!   CNode                   -> capability tables (the root table + CNode objects)
//!   Call / ReplyRecv / Reply objects -> call blocks on the socket, the reply
//!                              object remembers the server-side fd to reply on
//!   spawn (separate ELF)    -> fork + execveat of a memfd image
//!   fork (thread/task)      -> fork; both sides share the fd table
//!
//! No easyos extension syscalls exist here: unknown numbers return
//! `seL4_IllegalOperation` through the reply label.

#![allow(dead_code)]

use crate::abi::*;
use crate::SysOut;
use core::arch::asm;
use crate::{page_map_label, page_unmap_label, page_getaddr_label, CAP_READ, CAP_WRITE};

// ---- Linux syscall numbers ------------------------------------------------

#[cfg(target_arch = "x86_64")]
mod sysnr {
    pub const SYS_READ: u64 = 0; pub const SYS_WRITE: u64 = 1; pub const SYS_OPENAT: u64 = 257;
    pub const SYS_PREAD64: u64 = 17; pub const SYS_PWRITE64: u64 = 18; pub const SYS_FSTAT: u64 = 5;
    pub const SYS_CLOSE: u64 = 3; pub const SYS_MMAP: u64 = 9; pub const SYS_MUNMAP: u64 = 11;
    pub const SYS_MPROTECT: u64 = 10; pub const SYS_LSEEK: u64 = 8;
    pub const SYS_SCHED_YIELD: u64 = 24; pub const SYS_NANOSLEEP: u64 = 35;
    pub const SYS_GETTID: u64 = 186; pub const SYS_GETPID: u64 = 39;
    pub const SYS_SOCKETPAIR: u64 = 53; pub const SYS_FORK: u64 = 57;
    pub const SYS_WAIT4: u64 = 61; pub const SYS_KILL: u64 = 62; pub const SYS_DUP2: u64 = 33;
    pub const SYS_EXECVEAT: u64 = 322; pub const SYS_EXECVE: u64 = 59;
    pub const SYS_SENDMSG: u64 = 46; pub const SYS_RECVMSG: u64 = 47;
    pub const SYS_POLL: u64 = 7; pub const SYS_FTRUNCATE: u64 = 77;
    pub const SYS_EVENTFD2: u64 = 290; pub const SYS_MEMFD_CREATE: u64 = 319;
    pub const SYS_CLOCK_GETTIME: u64 = 228; pub const SYS_GETPPID: u64 = 110;
    pub const SYS_RT_SIGACTION: u64 = 13; pub const SYS_SIGALTSTACK: u64 = 131;
    pub const SYS_PRCTL: u64 = 157; pub const SYS_ARCH_PRCTL: u64 = 158;
    pub const SYS_FUTEX: u64 = 202; pub const SYS_EXIT_GROUP: u64 = 231;
    pub const SYS_AT_EMPTY_PATH: u64 = 0x1000;
}
#[cfg(target_arch = "aarch64")]
mod sysnr {
    pub const SYS_READ: u64 = 63; pub const SYS_WRITE: u64 = 64; pub const SYS_OPENAT: u64 = 56;
    pub const SYS_PREAD64: u64 = 67; pub const SYS_PWRITE64: u64 = 68; pub const SYS_FSTAT: u64 = 80;
    pub const SYS_CLOSE: u64 = 57; pub const SYS_MMAP: u64 = 222; pub const SYS_MUNMAP: u64 = 215;
    pub const SYS_MPROTECT: u64 = 226; pub const SYS_LSEEK: u64 = 62;
    pub const SYS_SCHED_YIELD: u64 = 124; pub const SYS_NANOSLEEP: u64 = 101;
    pub const SYS_GETTID: u64 = 178; pub const SYS_GETPID: u64 = 172;
    pub const SYS_SOCKETPAIR: u64 = 199; pub const SYS_FORK: u64 = 220;
    pub const SYS_WAIT4: u64 = 260; pub const SYS_KILL: u64 = 129; pub const SYS_DUP2: u64 = 24;
    pub const SYS_EXECVEAT: u64 = 281; pub const SYS_EXECVE: u64 = 221;
    pub const SYS_SENDMSG: u64 = 211; pub const SYS_RECVMSG: u64 = 212;
    pub const SYS_POLL: u64 = 73; pub const SYS_FTRUNCATE: u64 = 46;
    pub const SYS_EVENTFD2: u64 = 19; pub const SYS_MEMFD_CREATE: u64 = 279;
    pub const SYS_CLOCK_GETTIME: u64 = 113; pub const SYS_GETPPID: u64 = 173;
    pub const SYS_RT_SIGACTION: u64 = 134; pub const SYS_SIGALTSTACK: u64 = 132;
    pub const SYS_PRCTL: u64 = 167; pub const SYS_FUTEX: u64 = 98;
    pub const SYS_EXIT_GROUP: u64 = 94; pub const SYS_AT_EMPTY_PATH: u64 = 0x1000;
}
#[cfg(target_arch = "riscv64")]
mod sysnr {
    pub const SYS_READ: u64 = 63; pub const SYS_WRITE: u64 = 64; pub const SYS_OPENAT: u64 = 56;
    pub const SYS_PREAD64: u64 = 67; pub const SYS_PWRITE64: u64 = 68; pub const SYS_FSTAT: u64 = 80;
    pub const SYS_CLOSE: u64 = 57; pub const SYS_MMAP: u64 = 222; pub const SYS_MUNMAP: u64 = 215;
    pub const SYS_MPROTECT: u64 = 226; pub const SYS_LSEEK: u64 = 62;
    pub const SYS_SCHED_YIELD: u64 = 124; pub const SYS_NANOSLEEP: u64 = 101;
    pub const SYS_GETTID: u64 = 178; pub const SYS_GETPID: u64 = 172;
    pub const SYS_SOCKETPAIR: u64 = 199; pub const SYS_FORK: u64 = 220;
    pub const SYS_WAIT4: u64 = 260; pub const SYS_KILL: u64 = 129; pub const SYS_DUP2: u64 = 24;
    pub const SYS_EXECVEAT: u64 = 281; pub const SYS_EXECVE: u64 = 221;
    pub const SYS_SENDMSG: u64 = 211; pub const SYS_RECVMSG: u64 = 212;
    pub const SYS_POLL: u64 = 73; pub const SYS_FTRUNCATE: u64 = 46;
    pub const SYS_EVENTFD2: u64 = 19; pub const SYS_MEMFD_CREATE: u64 = 279;
    pub const SYS_CLOCK_GETTIME: u64 = 113; pub const SYS_GETPPID: u64 = 173;
    pub const SYS_RT_SIGACTION: u64 = 134; pub const SYS_SIGALTSTACK: u64 = 132;
    pub const SYS_PRCTL: u64 = 167; pub const SYS_FUTEX: u64 = 98;
    pub const SYS_EXIT_GROUP: u64 = 94; pub const SYS_AT_EMPTY_PATH: u64 = 0x1000;
}
use sysnr::*;

const AF_UNIX: u64 = 1;
const SOCK_SEQPACKET: u64 = 5;
const PROT_RW: u64 = 3;
const MAP_PRIVATE_ANON: u64 = 0x22;
const MAP_SHARED: u64 = 0x01;
const CLOCK_MONOTONIC: u64 = 1;

#[inline]
unsafe fn sc6(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) -> i64 {
    #[cfg(target_arch = "x86_64")]
    {
        let r: i64;
        asm!("syscall", inlateout("rax") n => r,
             in("rdi") a, in("rsi") b, in("rdx") c, in("r10") d, in("r8") e, in("r9") f,
             lateout("rcx") _, lateout("r11") _, options(nostack));
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        r
    }
    #[cfg(target_arch = "aarch64")]
    {
        let mut x0 = a;
        asm!("svc #0", inout("x0") x0,
             in("x1") b, in("x2") c, in("x3") d, in("x4") e, in("x5") f, in("x8") n,
             options(nostack));
        x0 as i64
    }
    #[cfg(target_arch = "riscv64")]
    {
        let mut a0 = a;
        asm!("ecall", inout("a0") a0,
             in("a1") b, in("a2") c, in("a3") d, in("a4") e, in("a5") f, in("a7") n,
             options(nostack));
        a0 as i64
    }
}
#[inline] unsafe fn sc3(n: u64, a: u64, b: u64, c: u64) -> i64 { sc6(n, a, b, c, 0, 0, 0) }
#[inline] unsafe fn sc1(n: u64, a: u64) -> i64 { sc6(n, a, 0, 0, 0, 0, 0) }
unsafe fn sc2(n: u64, a1: u64, a2: u64) -> i64 { sc6(n, a1, a2, 0, 0, 0, 0) }
unsafe fn write_fd(fd: u64, buf: *const u8, len: u64) -> i64 { sc3(SYS_WRITE, fd, buf as u64, len) }
unsafe fn read_fd(fd: u64, buf: *mut u8, len: u64) -> i64 { sc3(SYS_READ, fd, buf as u64, len) }

unsafe fn arch_fork() -> i64 {
    #[cfg(target_arch = "x86_64")]
    { sc1(SYS_FORK, 0) }
    #[cfg(not(target_arch = "x86_64"))]
    { sc6(SYS_FORK, 0, 0, 0, 0, 0, 0) }
}

/// Raw bytes written to fd 1.
pub fn write_stdout(buf: &[u8]) -> i64 { unsafe { write_fd(1, buf.as_ptr(), buf.len() as u64) } }

/// Write a byte slice in one write(2).
pub fn console_write(s: &[u8]) { let _ = write_stdout(s); }

pub fn log_tag(tag: u64) {
    // Emit the historical kernel log line so test parsers (`rdi=(\d+)`)
    // and userland scripts keep working on base-linux.
    let mut buf = [0u8; 96];
    let mut n = 0usize;
    let pre = b"[mk]   log (rdi=";
    for &b in pre { buf[n] = b; n += 1; }
    let mut v = tag;
    let mut digs = [0u8; 20];
    let mut dn = 0usize;
    if v == 0 { digs[0] = b'0'; dn = 1; }
    while v > 0 { digs[dn] = b'0' + (v % 10) as u8; dn += 1; v /= 10; }
    while dn > 0 { dn -= 1; buf[n] = digs[dn]; n += 1; }
    buf[n] = b')'; n += 1;
    buf[n] = b'\n'; n += 1;
    unsafe { write_fd(1, buf.as_ptr(), n as u64); }
}

pub fn exit_host(code: i64) -> ! {
    unsafe { sc1(SYS_EXIT_GROUP, code as u64); }
    loop {}
}

pub fn mono_ns() -> u64 {
    let mut ts = [0u64; 2];
    unsafe {
        sc3(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, ts.as_mut_ptr() as u64, 0);
    }
    ts[0] * 1_000_000_000 + ts[1]
}

// ---------------------------------------------------------------------------
// IPC buffer + BootInfo
// ---------------------------------------------------------------------------

static mut IPC_BUF: [u64; 128] = [0; 128];
static mut BOOTINFO: [u64; BI_WORDS + 16] = [0; BI_WORDS + 16];
static mut INIT_DONE: bool = false;

pub fn ipc_buf_addr() -> u64 { (&raw mut IPC_BUF) as u64 }
pub fn bootinfo_addr() -> u64 {
    unsafe {
        init();
        (&raw mut BOOTINFO) as u64
    }
}

// ---- capability / object model -------------------------------------------

const K_FREE: u64 = 0;
const K_UNTYPED: u64 = 1;
const K_ENDPOINT: u64 = 2;
const K_NOTIF: u64 = 3;
const K_TCB: u64 = 4;
const K_CNODE: u64 = 5;
const K_FRAME: u64 = 6;
const K_VSPACE: u64 = 7;
const K_SC: u64 = 8;
const K_REPLY: u64 = 9;
const K_IRQCTL: u64 = 10;
const K_IRQHANDLER: u64 = 11;
const K_ASIDCTL: u64 = 12;
const K_ASIDPOOL: u64 = 13;
const K_DOMAIN: u64 = 14;
const K_SCHEDCTL: u64 = 15;
const K_ZOMBIE: u64 = 16;
const K_EPT_PML4: u64 = 17;
const K_VCPU: u64 = 18;
const K_IO_PORT: u64 = 19;
const K_IO_PAGE_TABLE: u64 = 20;
const K_IO_SPACE: u64 = 21;
const K_IO_PORT_CONTROL: u64 = 22;
const K_PAGE_TABLE: u64 = 23;
const K_EPT_TABLE: u64 = 24;

#[derive(Clone, Copy)]
struct Obj {
    kind: u64,
    /// primary payload: fd / object index / frame index / tid
    a: u64,
    /// secondary payload: peer fd / size / cnode bits
    b: u64,
    rights: u8,
    badge: u64,
    /// endpoint end selector (0 or 1); notification pending-badge flag
    aux: u64,
}
const EMPTY: Obj = Obj { kind: K_FREE, a: 0, b: 0, rights: 0, badge: 0, aux: 0 };

const MAX_OBJ: usize = 1024;
static mut OBJ: [Obj; MAX_OBJ] = [EMPTY; MAX_OBJ];
static mut OBJ_USED: [u64; MAX_OBJ / 64] = [0; MAX_OBJ / 64];
static mut OBJ_N: u32 = 0;

#[inline]
unsafe fn used(s: usize) -> bool { s < MAX_OBJ && (OBJ_USED[s >> 6] >> (s & 63)) & 1 != 0 }
#[inline]
unsafe fn mark_used(s: usize) { if (OBJ_USED[s >> 6] >> (s & 63)) & 1 == 0 { OBJ_USED[s >> 6] |= 1 << (s & 63); OBJ_N += 1; } }
#[inline]
unsafe fn mark_free(s: usize) { if (OBJ_USED[s >> 6] >> (s & 63)) & 1 != 0 { OBJ_USED[s >> 6] &= !(1 << (s & 63)); OBJ_N -= 1; } }

// Extra CNode objects: each has up to 256 slots.
const MAX_CNODES: usize = 8;
const CNODE_SLOTS: usize = 256;
static mut CNODES: [[Obj; CNODE_SLOTS]; MAX_CNODES] = [[EMPTY; CNODE_SLOTS]; MAX_CNODES];
static mut CNODE_NEXT: usize = 1; // 0 = root CNode

unsafe fn root_table_slot(slot: usize, root_cap: u64) -> Option<usize> {
    // Root table when the root cap is the initial root CNode cap (a == 0) or
    // the root cap slot itself names the initial CNode.
    if root_cap == CAP_INIT_THREAD_CNODE as u64 || root_cap == 0 {
        return if slot < MAX_OBJ { Some(slot) } else { None };
    }
    let o = obj_at(root_cap as usize)?;
    if o.kind == K_CNODE && o.a == 0 {
        if slot < MAX_OBJ { Some(slot) } else { None }
    } else {
        None
    }
}

unsafe fn obj_at(s: usize) -> Option<Obj> {
    if used(s) && OBJ[s].kind != K_FREE { Some(OBJ[s]) } else { None }
}
unsafe fn get_cap(slot: u64) -> Option<Obj> { obj_at(slot as usize) }

unsafe fn alloc_obj(o: Obj) -> Option<usize> {
    for s in 9..MAX_OBJ {
        if !used(s) {
            OBJ[s] = o;
            mark_used(s);
            return Some(s);
        }
    }
    None
}
unsafe fn alloc_cnode() -> Option<usize> {
    if CNODE_NEXT >= MAX_CNODES { return None; }
    let id = CNODE_NEXT;
    CNODE_NEXT += 1;
    CNODES[id] = [EMPTY; CNODE_SLOTS];
    Some(id)
}

/// Slot table access for a CNode cap referenced by the root-CNode-cap CPtr
/// `root` (which is a slot holding a K_CNODE capability).
unsafe fn cnode_lookup(root_cap: u64, slot: u64) -> Option<(Obj, bool, usize)> {
    let root = obj_at(root_cap as usize)?;
    if root.kind != K_CNODE { return None; }
    let idx = slot as usize;
    if root.a == 0 {
        if idx < MAX_OBJ && used(idx) && OBJ[idx].kind != K_FREE { Some((OBJ[idx], true, idx)) } else { None }
    } else if idx < CNODE_SLOTS {
        let o = CNODES[root.a as usize][idx];
        if o.kind != K_FREE { Some((o, false, idx)) } else { None }
    } else { None }
}
unsafe fn cnode_put(root_cap: u64, slot: u64, o: Obj) -> bool {
    let root = match obj_at(root_cap as usize) { Some(r) if r.kind == K_CNODE => r, _ => return false };
    let idx = slot as usize;
    if root.a == 0 {
        if idx >= MAX_OBJ { return false; }
        if used(idx) && OBJ[idx].kind != K_FREE { return false; }
        OBJ[idx] = o; mark_used(idx); true
    } else if idx < CNODE_SLOTS {
        if CNODES[root.a as usize][idx].kind != K_FREE { return false; }
        CNODES[root.a as usize][idx] = o; true
    } else { false }
}
unsafe fn cnode_remove(root_cap: u64, slot: u64) -> bool {
    let root = match obj_at(root_cap as usize) { Some(r) if r.kind == K_CNODE => r, _ => return false };
    let idx = slot as usize;
    if root.a == 0 {
        if idx < MAX_OBJ && used(idx) && OBJ[idx].kind != K_FREE { OBJ[idx] = EMPTY; mark_free(idx); return true; }
        false
    } else if idx < CNODE_SLOTS {
        if CNODES[root.a as usize][idx].kind != K_FREE { CNODES[root.a as usize][idx] = EMPTY; true } else { false }
    } else { false }
}

// ---- per-object state ------------------------------------------------------

#[derive(Clone, Copy)]
struct TcbState {
    exists: bool,
    regs: [u64; 36],
    tls: u64,
    flags: u64,
    prio: u64,
    mcp: u64,
    tls_set: bool,
    fault_ep: u64,
    spaces_set: bool,
}
const EMPTY_TCB: TcbState = TcbState { exists: false, regs: [0; 36], tls: 0, flags: 0, prio: 0, mcp: 0, tls_set: false, fault_ep: 0, spaces_set: false };
static mut TCBS: [TcbState; 16] = [EMPTY_TCB; 16];
static mut TCB_NEXT: usize = 1;
/// SchedContext binding state (0 = unbound, 1 = TCB, 2 = notification).
static mut SC_BOUND: [u8; 64] = [0; 64];
/// Bound TCB index for a SchedContext.
static mut SC_OBJ: [u64; 64] = [0; 64];

static mut FRAME_FD: i64 = -1;
static mut FRAME_NEXT: u64 = 1;   // in 4K units
static mut FRAME_SIZE_HINT: u64 = 256 * 1024 * 1024;

unsafe fn frame_fd() -> i64 {
    if FRAME_FD >= 0 { return FRAME_FD; }
    let fd = sc3(SYS_MEMFD_CREATE, b"easy-frames\0".as_ptr() as u64, 0x1, 0);
    if fd < 0 { return -1; }
    sc3(SYS_FTRUNCATE, fd as u64, FRAME_SIZE_HINT, 0);
    FRAME_FD = fd;
    fd
}

const MAX_MAPS: usize = 4096;
#[derive(Clone, Copy)]
struct MapEnt { va: u64, len: u64, frame: u64, vspace: u64 }
static mut MAPS: [MapEnt; MAX_MAPS] = [MapEnt { va: 0, len: 0, frame: 0, vspace: 0 }; MAX_MAPS];

unsafe fn maps_find(va: u64) -> Option<usize> {
    for i in 0..MAX_MAPS { if MAPS[i].len != 0 && MAPS[i].va == va { return Some(i); } }
    None
}
unsafe fn maps_insert(va: u64, len: u64, frame: u64, vspace: u64) -> bool {
    for i in 0..MAX_MAPS {
        if MAPS[i].len == 0 { MAPS[i] = MapEnt { va, len, frame, vspace }; return true; }
    }
    false
}

static mut REPLY_FD: [u64; 16] = [0; 16];
static mut REPLY_NEXT: usize = 1;

static mut NOTIF_BITS: [u64; 8] = [0; 8];
/// easyos extension SYS_EXT_NTFN_TIMEOUT on base-linux: pending timer (us) and
/// the badge the timer signal delivers (the arming cap's badge).
static mut NOTIF_TIMEOUT_US: [u64; 8] = [0; 8];
static mut NOTIF_TIMEOUT_BADGE: [u64; 8] = [0; 8];
static mut NOTIF_NEXT: usize = 1;

// Spawned/forked tasks: helper state for release/fork.
static mut LAST_CHILD_PID: i64 = 0;

pub unsafe fn init() {
    if INIT_DONE { return; }
    INIT_DONE = true;
    // Initial CSpace slots (seL4_RootCNodeCapSlots).
    OBJ[CAP_INIT_THREAD_TCB] = Obj { kind: K_TCB, a: 0, b: 0, rights: 0x0f, badge: 0, aux: 0 }; mark_used(CAP_INIT_THREAD_TCB);
    OBJ[CAP_INIT_THREAD_CNODE] = Obj { kind: K_CNODE, a: 0, b: 12, rights: 0x0f, badge: 0, aux: 0 }; mark_used(CAP_INIT_THREAD_CNODE);
    OBJ[CAP_INIT_THREAD_VSPACE] = Obj { kind: K_VSPACE, a: 0, b: 0, rights: 0x0f, badge: 0, aux: 0 }; mark_used(CAP_INIT_THREAD_VSPACE);
    OBJ[CAP_IRQ_CONTROL] = Obj { kind: K_IRQCTL, a: 0, b: 0, rights: 0x0f, badge: 0, aux: 0 }; mark_used(CAP_IRQ_CONTROL);
    OBJ[CAP_ASID_CONTROL] = Obj { kind: K_ASIDCTL, a: 0, b: 0, rights: 0x0f, badge: 0, aux: 0 }; mark_used(CAP_ASID_CONTROL);
    OBJ[CAP_INIT_THREAD_ASID_POOL] = Obj { kind: K_ASIDPOOL, a: 0, b: 0, rights: 0x0f, badge: 0, aux: 0 }; mark_used(CAP_INIT_THREAD_ASID_POOL);
    #[cfg(target_arch = "x86_64")]
    { OBJ[CAP_IO_PORT_CONTROL] = Obj { kind: K_IO_PORT_CONTROL, a: 0, b: 0, rights: 0x0f, badge: 0, aux: 0 }; mark_used(CAP_IO_PORT_CONTROL); }
    OBJ[CAP_BOOTINFO_FRAME] = Obj { kind: K_FRAME, a: 0, b: 4096, rights: 0x0f, badge: 0, aux: 0 }; mark_used(CAP_BOOTINFO_FRAME);
    OBJ[CAP_INIT_THREAD_IPCBUFFER] = Obj { kind: K_FRAME, a: 0, b: 4096, rights: 0x0f, badge: 0, aux: 0 }; mark_used(CAP_INIT_THREAD_IPCBUFFER);
    OBJ[CAP_DOMAIN] = Obj { kind: K_DOMAIN, a: 0, b: 0, rights: 0x0f, badge: 0, aux: 0 }; mark_used(CAP_DOMAIN);
    OBJ[CAP_INIT_THREAD_SC] = Obj { kind: K_SC, a: 0, b: 0, rights: 0x0f, badge: 0, aux: 0 }; mark_used(CAP_INIT_THREAD_SC);
    // Boot untyped at slot 16 (4 GiB) + schedcontrol per node at 17.
    OBJ[16] = Obj { kind: K_UNTYPED, a: 0, b: 4u64 << 30, rights: 0x0f, badge: 0, aux: 0 }; mark_used(16);
    OBJ[17] = Obj { kind: K_SCHEDCTL, a: 0, b: 0, rights: 0x0f, badge: 0, aux: 0 }; mark_used(17);

    let bi = (&raw mut BOOTINFO) as *mut u64;
    *bi.add(BI_EXTRA_LEN) = 0;
    *bi.add(BI_NODE_ID) = 0;
    *bi.add(BI_NUM_NODES) = 1;
    *bi.add(BI_NUM_IOPT_LEVELS) = 0;
    *bi.add(BI_IPC_BUFFER) = ipc_buf_addr();
    *bi.add(BI_EMPTY) = 18;
    *bi.add(BI_EMPTY + 1) = 1 << ROOT_CNODE_SIZE_BITS;
    *bi.add(BI_SHARED_FRAMES) = 0; *bi.add(BI_SHARED_FRAMES + 1) = 0;
    *bi.add(BI_USER_IMAGE_FRAMES) = 0; *bi.add(BI_USER_IMAGE_FRAMES + 1) = 0;
    *bi.add(BI_USER_IMAGE_PAGING) = 0; *bi.add(BI_USER_IMAGE_PAGING + 1) = 0;
    *bi.add(BI_IO_SPACE_CAPS) = 0; *bi.add(BI_IO_SPACE_CAPS + 1) = 0;
    *bi.add(BI_EXTRA_BI_PAGES) = 0; *bi.add(BI_EXTRA_BI_PAGES + 1) = 0;
    *bi.add(BI_INIT_THREAD_CNODE_SIZE_BITS) = ROOT_CNODE_SIZE_BITS as u64;
    *bi.add(BI_INIT_THREAD_DOMAIN) = 0;
    *bi.add(BI_SCHEDCONTROL) = 17;
    *bi.add(BI_SCHEDCONTROL + 1) = 18;
    *bi.add(BI_UNTYPED) = 16;
    *bi.add(BI_UNTYPED + 1) = 17;
    *bi.add(BI_UNTYPED_LIST) = 0x1000_0000;
    *bi.add(BI_UNTYPED_LIST + 1) = 30; // 1 GiB
}

// ---- message helpers ------------------------------------------------------

#[inline]
unsafe fn ipc_w(idx: usize, v: u64) { IPC_BUF[idx] = v; }
#[inline]
unsafe fn ipc_r(idx: usize) -> u64 { IPC_BUF[idx] }

/// Scratch buffers for decoding the current message. base-linux is
/// single-threaded per process (a thread is a process), so one static buffer
/// per message direction avoids zeroing/copying a 120-word array on every
/// syscall; only the delivered words are written.
static mut MSG_WORDS: [u64; MSG_MAX_LENGTH] = [0; MSG_MAX_LENGTH];
static mut MSG_CAPS: [u64; MSG_MAX_EXTRA_CAPS] = [0; MSG_MAX_EXTRA_CAPS];

/// Take the message from the IPC buffer + MR registers.
unsafe fn take_msg(info: u64, mr: [u64; 4]) -> (u64, usize, &'static [u64], [u64; MSG_MAX_EXTRA_CAPS]) {
    let wp = (&raw mut MSG_WORDS) as *mut u64;
    let len = (mi_length(info) as usize).min(MSG_MAX_LENGTH);
    for i in 0..len {
        *wp.add(i) = if i < 4 { mr[i] } else { ipc_r(IPC_W_MSG + i) };
    }
    let mut caps = [0u64; MSG_MAX_EXTRA_CAPS];
    let nc = (mi_extra_caps(info) as usize).min(MSG_MAX_EXTRA_CAPS);
    for i in 0..nc { caps[i] = ipc_r(IPC_W_CAPS + i); }
    (mi_label(info), len, core::slice::from_raw_parts(wp, len), caps)
}

/// Deliver a message into the IPC buffer + output registers.
unsafe fn put_msg(label: u64, words: &[u64], ncaps: u64, badge: u64) -> SysOut {
    put_msg_slice(label, words, ncaps, badge)
}

#[inline]
unsafe fn put_msg_slice(label: u64, words: &[u64], ncaps: u64, badge: u64) -> SysOut {
    let n = words.len().min(MSG_MAX_LENGTH);
    let mut mr = [0u64; 4];
    let k = n.min(4);
    for i in 0..k { mr[i] = words[i]; }
    for i in 0..n { ipc_w(IPC_W_MSG + i, words[i]); }
    let info = mi_new(label, 0, ncaps, n as u64);
    ipc_w(IPC_W_TAG, info);
    SysOut { cap: badge, info, mr }
}

unsafe fn err_out(err: u64) -> SysOut {
    let info = mi_new(err, 0, 0, 0);
    ipc_w(IPC_W_TAG, info);
    SysOut { cap: 0, info, mr: [0; 4] }
}

// ---- endpoint IPC over SOCK_SEQPACKET -------------------------------------

unsafe fn ep_fd(o: &Obj) -> u64 { if o.aux == 0 { o.a } else { o.b } }

unsafe fn send_to_fd(fd: u64, info: u64, words: &[u64], ncaps: usize) -> bool {
    // Build the on-wire message (tag + words) without zeroing a full 121-word
    // stack buffer: only the words actually sent are written.
    let n = words.len().min(MSG_MAX_LENGTH);
    let mut buf = core::mem::MaybeUninit::<[u64; 1 + MSG_MAX_LENGTH]>::uninit();
    let bp = buf.as_mut_ptr() as *mut u64;
    *bp = info;
    for i in 0..n { *bp.add(1 + i) = words[i]; }
    // cap transfer: send first extra cap's fd via SCM_RIGHTS is omitted in
    // base-linux (capability transfer is not required for the emulated tests).
    let _ = ncaps;
    let nb = (1 + n) * 8;
    write_fd(fd, bp as *const u8, nb as u64) == nb as i64
}

unsafe fn recv_from_fd(fd: u64, dontwait: bool) -> Option<SysOut> {
    if dontwait {
        // poll for POLLIN
        #[repr(C)] struct PollFd { fd: i32, events: i16, revents: i16 }
        let mut p = PollFd { fd: fd as i32, events: 1, revents: 0 };
        if sc3(SYS_POLL, (&mut p) as *mut PollFd as u64, 1, 0) <= 0 { return None; }
    }
    let mut buf = core::mem::MaybeUninit::<[u64; 1 + MSG_MAX_LENGTH]>::uninit();
    let bp = buf.as_mut_ptr() as *mut u64;
    let r = read_fd(fd, bp as *mut u8, ((1 + MSG_MAX_LENGTH) * 8) as u64);
    if r < 8 { return None; }
    let info = *bp;
    let n = (mi_length(info) as usize).min((r as usize / 8) - 1).min(MSG_MAX_LENGTH);
    Some(put_msg_slice(mi_label(info), core::slice::from_raw_parts(bp.add(1), n),
                       mi_extra_caps(info), mi_caps_unwrapped(info)))
}

// ---- dispatch -------------------------------------------------------------

pub unsafe fn dispatch(
    scno: i64, cap: u64, info: u64, mr: [u64; 4], reply: u64, nbsend_dest: u64,
) -> SysOut {
    init();
    match scno {
        SYS_DEBUG_PUT_CHAR => {
            let b = [cap as u8];
            write_fd(1, b.as_ptr(), 1);
            SysOut { cap: 0, info: 0, mr: [0; 4] }
        }
        SYS_DEBUG_HALT => { sc1(SYS_EXIT_GROUP, 0); loop {} }
        SYS_DEBUG_CAP_IDENTIFY => {
            let t = match get_cap(cap) { Some(o) => cap_type_word(o.kind), None => 0 };
            SysOut { cap: t, info: 0, mr: [0; 4] }
        }
        SYS_DEBUG_GET_THREAD_AFFINITY => SysOut { cap: 0, info: 0, mr: [0; 4] },
        SYS_DEBUG_NAME_THREAD | SYS_DEBUG_DUMP_SCHEDULER | SYS_DEBUG_SNAPSHOT => {
            SysOut { cap: 0, info: 0, mr: [0; 4] }
        }
        SYS_SET_TLS_BASE => { SysOut { cap: 0, info: 0, mr: [0; 4] } }
        #[cfg(target_arch = "x86_64")]
        SYS_VM_ENTER => {
            // base-linux has no VT-x: model a VM-entry failure per vmenter.h
            // (result FAULT=1, MR3/MR4 = -1, MR0..MR2 echo the call MRs).
            let (_, len, words, _) = take_msg(info, mr);
            let eip = if len > 0 { words[0] } else { mr[0] };
            let ppc = if len > 1 { words[1] } else { mr[1] };
            let inti = if len > 2 { words[2] } else { mr[2] };
            put_msg(1, &[eip, ppc, inti, u64::MAX, u64::MAX], 0, 0)
        }
        crate::SYS_EXT_NTFN_TIMEOUT => {
            // easyos extension: arm a one-shot timer on a Notification cap.
            // base-linux models it by sleeping in do_recv when the waiter
            // blocks on that notification (host tests only).
            match get_cap(cap) {
                Some(o) if o.kind == K_NOTIF => {
                    if o.rights & 1 == 0 { return err_out(SE_INVALID_CAPABILITY); }
                    let idx = o.a as usize;
                    if idx < 8 {
                        NOTIF_TIMEOUT_US[idx] = mr[0];
                        NOTIF_TIMEOUT_BADGE[idx] = if o.badge != 0 { o.badge } else { 1 };
                    }
                    ok_out()
                }
                Some(_) => err_out(SE_INVALID_CAPABILITY),
                None => err_out(SE_INVALID_CAPABILITY),
            }
        }
        SYS_YIELD => {
            sc1(SYS_SCHED_YIELD, 0);
            SysOut { cap: 0, info: 0, mr: [0; 4] }
        }
        SYS_SEND => {
            let (_, _len, words, _) = take_msg(info, mr);
            let nc = mi_extra_caps(info) as usize;
            match get_cap(cap) {
                Some(o) if o.kind == K_ENDPOINT => {
                    if o.rights & 1 == 0 { return err_out(SE_INVALID_CAPABILITY); }
                    send_to_fd(ep_fd(&o), info, words, nc);
                    SysOut { cap: 0, info: 0, mr: [0; 4] }
                }
                Some(o) if o.kind == K_REPLY => {
                    // reply transfer: write to the stored reply fd
                    let fd = REPLY_FD[o.a as usize];
                    if fd == 0 { return SysOut { cap: 0, info: 0, mr: [0; 4] }; }
                    let _ = send_to_fd(fd, info, words, nc);
                    SysOut { cap: 0, info: 0, mr: [0; 4] }
                }
                Some(o) if o.kind == K_NOTIF => {
                    if o.rights & 1 == 0 { return err_out(SE_INVALID_CAPABILITY); }
                    signal_notif(&o);
                    SysOut { cap: 0, info: 0, mr: [0; 4] }
                }
                Some(_) => err_out(SE_ILLEGAL_OPERATION),
                None => err_out(SE_INVALID_CAPABILITY),
            }
        }
        SYS_NBSEND => {
            let (_, _len, words, _) = take_msg(info, mr);
            let nc = mi_extra_caps(info) as usize;
            match get_cap(cap) {
                Some(o) if o.kind == K_ENDPOINT => {
                    if o.rights & 1 == 0 { return err_out(SE_INVALID_CAPABILITY); }
                    // non-blocking: only send if a reader is waiting, else drop
                    let fd = ep_fd(&o);
                    #[repr(C)] struct PollFd { fd: i32, events: i16, revents: i16 }
                    let mut p = PollFd { fd: fd as i32, events: 0x0004 /*POLLOUT*/, revents: 0 };
                    if sc3(SYS_POLL, (&mut p) as *mut PollFd as u64, 1, 0) > 0 {
                        let _ = send_to_fd(fd, info, words, nc);
                    }
                    SysOut { cap: 0, info: 0, mr: [0; 4] }
                }
                Some(o) if o.kind == K_NOTIF => { signal_notif(&o); SysOut { cap: 0, info: 0, mr: [0; 4] } }
                Some(_) => err_out(SE_ILLEGAL_OPERATION),
                None => err_out(SE_INVALID_CAPABILITY),
            }
        }
        SYS_CALL => {
            let (_, _len, words, _) = take_msg(info, mr);
            let nc = mi_extra_caps(info) as usize;
            match get_cap(cap) {
                Some(o) if o.kind == K_ENDPOINT => {
                    if o.rights & 1 == 0 { return err_out(SE_INVALID_CAPABILITY); }
                    let fd = ep_fd(&o);
                    if !send_to_fd(fd, info, words, nc) { return err_out(SE_ILLEGAL_OPERATION); }
                    match recv_from_fd(fd, false) {
                        Some(o) => o,
                        None => err_out(SE_ILLEGAL_OPERATION),
                    }
                }
                Some(o) if o.kind == K_REPLY => {
                    let fd = REPLY_FD[o.a as usize];
                    if fd != 0 { let _ = send_to_fd(fd, info, words, nc); }
                    SysOut { cap: 0, info: 0, mr: [0; 4] }
                }
                Some(o) if o.kind == K_NOTIF => { signal_notif(&o); SysOut { cap: 0, info: 0, mr: [0; 4] } }
                Some(_) => invoke_cap(cap, info, mr),
                None => err_out(SE_INVALID_CAPABILITY),
            }
        }
        SYS_RECV => {
            let rcap = get_cap(reply);
            do_recv(cap, reply, rcap, true)
        }
        SYS_NB_RECV => {
            let rcap = get_cap(reply);
            do_recv(cap, reply, rcap, false)
        }
        SYS_WAIT => do_recv(cap, 0, None, true),
        SYS_NB_WAIT => do_recv(cap, 0, None, false),
        SYS_REPLY_RECV => {
            // Reply phase: invoke reply_cap (send message to its stored fd).
            let (_, _len, words, _) = take_msg(info, mr);
            let nc = mi_extra_caps(info) as usize;
            if let Some(ro) = get_cap(reply) {
                if ro.kind == K_REPLY {
                    let fd = REPLY_FD[ro.a as usize];
                    if fd != 0 { let _ = send_to_fd(fd, info, words, nc); }
                }
            }
            // Receive phase on `cap` with the same reply object.
            do_recv(cap, reply, get_cap(reply), true)
        }
        SYS_NBSEND_RECV => {
            let (_, _len, words, _) = take_msg(info, mr);
            let nc = mi_extra_caps(info) as usize;
            if let Some(o) = get_cap(nbsend_dest) {
                if o.kind == K_ENDPOINT {
                    let fd = ep_fd(&o);
                    #[repr(C)] struct PollFd { fd: i32, events: i16, revents: i16 }
                    let mut p = PollFd { fd: fd as i32, events: 0x0004, revents: 0 };
                    if sc3(SYS_POLL, (&mut p) as *mut PollFd as u64, 1, 0) > 0 {
                        let _ = send_to_fd(fd, info, words, nc);
                    }
                } else if o.kind == K_NOTIF { signal_notif(&o); }
            }
            do_recv(cap, reply, get_cap(reply), true)
        }
        SYS_NBSEND_WAIT => {
            let (_, _len, words, _) = take_msg(info, mr);
            let nc = mi_extra_caps(info) as usize;
            if let Some(o) = get_cap(nbsend_dest) {
                if o.kind == K_ENDPOINT {
                    let fd = ep_fd(&o);
                    #[repr(C)] struct PollFd { fd: i32, events: i16, revents: i16 }
                    let mut p = PollFd { fd: fd as i32, events: 0x0004, revents: 0 };
                    if sc3(SYS_POLL, (&mut p) as *mut PollFd as u64, 1, 0) > 0 {
                        let _ = send_to_fd(fd, info, words, nc);
                    }
                } else if o.kind == K_NOTIF { signal_notif(&o); }
            }
            do_recv(cap, 0, None, true)
        }
        _ => err_out(SE_ILLEGAL_OPERATION),
    }
}

unsafe fn signal_notif(o: &Obj) -> bool {
    // badge is stored on the notification object's cap (mint); OR-accumulate.
    let idx = o.a as usize;
    if idx < 8 {
        NOTIF_BITS[idx] |= o.badge;
        if NOTIF_BITS[idx] == 0 { NOTIF_BITS[idx] = 1; }
    }
    let v = [1u64];
    write_fd(o.b as u64, v.as_ptr() as *const u8, 8);
    true
}

unsafe fn do_recv(cap: u64, reply_cap: u64, reply_obj: Option<Obj>, blocking: bool) -> SysOut {
    let o = match get_cap(cap) {
        Some(o) => o,
        None => return err_out(SE_INVALID_CAPABILITY),
    };
    if o.kind == K_NOTIF {
        if o.rights & 2 == 0 { return err_out(SE_INVALID_CAPABILITY); }
        let idx = o.a as usize;
        if idx < 8 && NOTIF_TIMEOUT_US[idx] != 0 {
            // easyos extension timer: sleep the timeout, deliver the arming
            // cap's badge (the kernel would signal the notification).
            let us = NOTIF_TIMEOUT_US[idx];
            NOTIF_TIMEOUT_US[idx] = 0;
            let badge = NOTIF_TIMEOUT_BADGE[idx];
            let ts = [ (us / 1_000_000) as i64, ((us % 1_000_000) * 1000) as i64 ];
            let _ = sc2(SYS_NANOSLEEP, ts.as_ptr() as u64, 0);
            let mut out = put_msg(0, &[], 0, badge);
            out.cap = badge;
            return out;
        }
        if blocking {
            let mut v = [0u64; 1];
            let r = read_fd(o.b, v.as_mut_ptr() as *mut u8, 8);
            if r <= 0 { return err_out(SE_ILLEGAL_OPERATION); }
        } else {
            #[repr(C)] struct PollFd { fd: i32, events: i16, revents: i16 }
            let mut p = PollFd { fd: o.b as i32, events: 1, revents: 0 };
            if sc3(SYS_POLL, (&mut p) as *mut PollFd as u64, 1, 0) <= 0 {
                return put_msg(0, &[], 0, 0);
            }
            let mut v = [0u64; 1];
            let r = read_fd(o.b, v.as_mut_ptr() as *mut u8, 8);
            if r <= 0 { return put_msg(0, &[], 0, 0); }
        }
        let mut b = 0u64;
        if idx < 8 { b = NOTIF_BITS[idx]; NOTIF_BITS[idx] = 0; }
        return put_msg(0, &[], 0, b);
    }
    if o.kind != K_ENDPOINT { return err_out(SE_ILLEGAL_OPERATION); }
    if o.rights & 2 == 0 { return err_out(SE_INVALID_CAPABILITY); }
    let fd = ep_fd(&o);
    // Record the reply fd on the reply object (server side).
    if let Some(ro) = reply_obj {
        if ro.kind == K_REPLY && (ro.a as usize) < 16 {
            REPLY_FD[ro.a as usize] = fd;
        }
    }
    let _ = reply_cap;
    match recv_from_fd(fd, !blocking) {
        Some(out) => out,
        None => put_msg(0, &[], 0, 0),
    }
}

/// seL4 cap_tag_t numbering (see kernel `cap_type_word`).
unsafe fn cap_type_word(k: u64) -> u64 {
    match k {
        K_UNTYPED => 2, K_ENDPOINT => 4, K_NOTIF => 6, K_REPLY => 8, K_CNODE => 10,
        K_TCB => 12, K_IRQCTL => 14, K_IRQHANDLER => 16, K_DOMAIN => 20,
        K_SC => 22, K_SCHEDCTL => 24, K_ASIDCTL => 11, K_ASIDPOOL => 13,
        K_FRAME => 1, K_VSPACE => 9, K_ZOMBIE => 18, K_EPT_PML4 => 29,
        K_VCPU => 21, K_IO_PORT => 19, K_IO_PAGE_TABLE => 17, K_IO_SPACE => 15,
        K_PAGE_TABLE => 3, K_IO_PORT_CONTROL => 31,
        _ => 0,
    }
}

// ---- invocation handling --------------------------------------------------

unsafe fn invoke_cap(cap: u64, info: u64, mr: [u64; 4]) -> SysOut {
    let (label, len, args, caps) = take_msg(info, mr);
    let o = match obj_at(cap as usize) {
        Some(o) => o,
        None => return err_out(SE_INVALID_CAPABILITY),
    };
    let a = |i: usize| -> u64 { if i < len { args[i] } else { 0 } };
    let xc = |i: usize| -> Option<Obj> {
        if i < caps.len() && caps[i] != 0 { obj_at(caps[i] as usize) }
        else if i < caps.len() && caps[i] == 0 { None }
        else { None }
    };
    let _ = xc;
    match o.kind {
        K_UNTYPED => match label as u32 {
            INV_UNTYPEDRETYPE => {
                let ty = a(0); let size_bits = a(1);
                let node_index = a(2); let node_depth = a(3);
                let node_offset = a(4); let num = a(5);
                let _ = (node_index, node_depth);
                if len < 6 { return err_out(SE_TRUNCATED_MESSAGE); }
                if num == 0 || num > 256 { return err_out(SE_RANGE_ERROR); }
                let root_cap = if len > 0 && caps[0] != 0 { caps[0] } else { 0 };
                // The destination CNode is the first extra capability, falling
                // back to the caller's root CNode.
                let dst_root = if caps[0] != 0 && obj_at(caps[0] as usize).map(|c| c.kind == K_CNODE).unwrap_or(false) {
                    caps[0]
                } else {
                    CAP_INIT_THREAD_CNODE as u64
                };
                let _ = root_cap;
                retype_into(o, ty, size_bits, dst_root, node_offset, num)
            }
            _ => err_out(SE_ILLEGAL_OPERATION),
        },
        K_CNODE => match label as u32 {
            INV_CNODEDELETE => {
                if len < 2 { return err_out(SE_TRUNCATED_MESSAGE); }
                let idx = a(0) & 0xffff_ffff;
                cnode_remove(cap, idx);
                ok_out()
            }
            INV_CNODEREVOKE => {
                if len < 2 { return err_out(SE_TRUNCATED_MESSAGE); }
                let idx = a(0) & 0xffff_ffff;
                cnode_remove(cap, idx);
                ok_out()
            }
            INV_CNODECOPY | INV_CNODEMINT | INV_CNODEMOVE | INV_CNODEMUTATE => {
                let lbl = label as u32;
                if len < 2 { return err_out(SE_TRUNCATED_MESSAGE); }
                if lbl == INV_CNODECOPY && len < 5 { return err_out(SE_TRUNCATED_MESSAGE); }
                if lbl == INV_CNODEMINT && len < 6 { return err_out(SE_TRUNCATED_MESSAGE); }
                if lbl == INV_CNODEMOVE && len < 4 { return err_out(SE_TRUNCATED_MESSAGE); }
                if lbl == INV_CNODEMUTATE && len < 5 { return err_out(SE_TRUNCATED_MESSAGE); }
                let dest = a(0) & 0xffff_ffff;
                let dest_depth = a(1);
                let _ = dest_depth;
                let src_root = if caps[0] != 0 { caps[0] } else { CAP_INIT_THREAD_CNODE as u64 };
                let src_idx = a(2) & 0xffff_ffff;
                let src_depth = a(3);
                let _ = src_depth;
                if obj_at(src_root as usize).map(|o| o.kind != K_CNODE).unwrap_or(true) {
                    return err_out(SE_FAILED_LOOKUP);
                }
                let src = match cnode_lookup(src_root, src_idx) {
                    Some((c, _, _)) => c,
                    None => return err_out(SE_FAILED_LOOKUP),
                };
                let mut nc = src;
                match lbl {
                    INV_CNODEMOVE => {}
                    INV_CNODEMUTATE => {
                        nc.badge = a(4);
                    }
        INV_CNODEMINT => {
                        nc.rights = src.rights & (a(4) as u8);
                        nc.badge = a(5);
                        // CNode guard update (capData = (guard << 6) | guard_size):
                        // base-linux stores the guard bits on the minted CNode cap
                        // so safe CNode::mint_view / ProcessBuilder work on host.
                        if nc.kind == K_CNODE && nc.a == 0 {
                            nc.aux = a(5);
                        }
                    }
                    _ => { // COPY
                        nc.rights = src.rights & (a(4) as u8);
                    }
                }
                if cnode_lookup(cap, dest).is_some() { return err_out(SE_DELETE_FIRST); }
                if !cnode_put(cap, dest, nc) { return err_out(SE_DELETE_FIRST); }
                if lbl == INV_CNODEMOVE || lbl == INV_CNODEMUTATE {
                    cnode_remove(src_root, src_idx);
                }
                ok_out()
            }
            INV_CNODEROTATE => err_out(SE_ILLEGAL_OPERATION),
            INV_CNODECANCELBADGEDSENDS => {
                if len < 2 { return err_out(SE_TRUNCATED_MESSAGE); }
                let idx = a(0) & 0xffff_ffff;
                if !matches!(cnode_lookup(cap, idx), Some((c, _, _)) if c.kind == K_ENDPOINT) {
                    return err_out(SE_ILLEGAL_OPERATION);
                }
                ok_out()
            }
            _ => err_out(SE_ILLEGAL_OPERATION),
        },
        K_TCB => tcb_invoke(cap, o, label as u32, len, args, &caps, true),
        K_REPLY => {
            // invoke a reply object with Call/Send: reply transfer
            let (_, _wl, words, _) = take_msg(info, mr);
            let fd = REPLY_FD[o.a as usize];
            if fd != 0 { let _ = send_to_fd(fd, info, words, 0); }
            ok_out()
        }
        K_IRQCTL => match label as u32 {
            INV_IRQISSUEIRQHANDLER => {
                if len < 3 { return err_out(SE_TRUNCATED_MESSAGE); }
                let irq = a(0);
                let root = if caps[0] != 0 { caps[0] } else { CAP_INIT_THREAD_CNODE as u64 };
                let idx = a(1) & 0xffff_ffff;
                if cnode_lookup(root, idx).is_some() { return err_out(SE_DELETE_FIRST); }
                let no = Obj { kind: K_IRQHANDLER, a: irq, b: 0, rights: 0x0f, badge: 0, aux: 0 };
                if cnode_put(root, idx, no) { ok_out() } else { err_out(SE_DELETE_FIRST) }
            }
            // x86 IOAPIC/MSI variants: args [index, depth, ..., irq], dest CNode
            // is the first extra cap (same as libsel4).
            63 | 64 => {
                if len < 7 { return err_out(SE_TRUNCATED_MESSAGE); }
                let root = if caps[0] != 0 { caps[0] } else { CAP_INIT_THREAD_CNODE as u64 };
                let idx = a(0) & 0xffff_ffff;
                if cnode_lookup(root, idx).is_some() { return err_out(SE_DELETE_FIRST); }
                let no = Obj { kind: K_IRQHANDLER, a: a(6), b: 0, rights: 0x0f, badge: 0, aux: 0 };
                if cnode_put(root, idx, no) { ok_out() } else { err_out(SE_DELETE_FIRST) }
            }
            _ => err_out(SE_ILLEGAL_OPERATION),
        },
        K_IRQHANDLER => match label as u32 {
            INV_IRQSETIRQHANDLER | INV_IRQCLEARIRQHANDLER | INV_IRQACKIRQ => ok_out(),
            _ => err_out(SE_ILLEGAL_OPERATION),
        },
        K_SCHEDCTL => match label as u32 {
            INV_SCHEDCONTROLCONFIGUREFLAGS => ok_out(),
            _ => err_out(SE_ILLEGAL_OPERATION),
        },
        K_SC => match label as u32 {
            INV_SCHEDCONTEXTCONSUMED => put_msg(0, &[0], 0, 0),
            INV_SCHEDCONTEXTBIND => {
                if caps.is_empty() { return err_out(SE_TRUNCATED_MESSAGE); }
                let kind = obj_at(caps[0] as usize).map(|c| c.kind).unwrap_or(0);
                if kind != K_TCB && kind != K_NOTIF { return err_out(SE_INVALID_CAPABILITY); }
                // Track binding on the SC so YieldTo / unbind behave like the
                // kernel: an unbound SC rejects YieldTo.
                SC_BOUND[o.a as usize] = if kind == K_TCB { 1 } else { 2 };
                if kind == K_TCB { SC_OBJ[o.a as usize] = obj_at(caps[0] as usize).map(|c| c.a).unwrap_or(0); }
                ok_out()
            }
            INV_SCHEDCONTEXTUNBINDOBJECT => {
                if caps.is_empty() { return err_out(SE_TRUNCATED_MESSAGE); }
                if SC_BOUND[o.a as usize] == 0 { return err_out(SE_ILLEGAL_OPERATION); }
                SC_BOUND[o.a as usize] = 0;
                ok_out()
            }
            INV_SCHEDCONTEXTUNBIND => {
                SC_BOUND[o.a as usize] = 0;
                ok_out()
            }
            INV_SCHEDCONTEXTYIELDTO => {
                if SC_BOUND[o.a as usize] != 1 || SC_OBJ[o.a as usize] == 0 {
                    return err_out(SE_ILLEGAL_OPERATION);
                }
                put_msg(0, &[0], 0, 0)
            }
            _ => err_out(SE_ILLEGAL_OPERATION),
        },
        K_DOMAIN => match label as u32 {
            INV_DOMAINSETSET => ok_out(),
            INV_DOMAINSCHEDULECONFIGURE | INV_DOMAINSCHEDULESETSTART => ok_out(),
            _ => err_out(SE_ILLEGAL_OPERATION),
        },
        K_ASIDCTL => {
            // MakePool: x86 54, arm 53, riscv 44; creates a pool cap at
            // index in the extra root CNode. Any other label is Assign/other.
            let make_pool = {
                #[cfg(target_arch = "x86_64")] { label as u32 == 54 }
                #[cfg(target_arch = "aarch64")] { label as u32 == 53 }
                #[cfg(target_arch = "riscv64")] { label as u32 == 44 }
            };
            if make_pool {
                if len < 2 || caps.is_empty() { return err_out(SE_TRUNCATED_MESSAGE); }
                let idx = a(0) & 0xffff_ffff;
                let root = if caps.len() > 1 && caps[1] != 0 { caps[1] } else { CAP_INIT_THREAD_CNODE as u64 };
                if cnode_lookup(root, idx).is_some() { return err_out(SE_DELETE_FIRST); }
                let no = Obj { kind: K_ASIDPOOL, a: idx, b: 0, rights: 0x0f, badge: 0, aux: 0 };
                if cnode_put(root, idx, no) { ok_out() } else { err_out(SE_DELETE_FIRST) }
            } else {
                ok_out()
            }
        }
        K_ASIDPOOL => {
            let assign = {
                #[cfg(target_arch = "x86_64")] { label as u32 == 55 }
                #[cfg(target_arch = "aarch64")] { label as u32 == 54 }
                #[cfg(target_arch = "riscv64")] { label as u32 == 45 }
            };
            if assign { ok_out() } else { err_out(SE_ILLEGAL_OPERATION) }
        }
        K_IO_PORT_CONTROL => {
            if len < 4 || caps.is_empty() { return err_out(SE_TRUNCATED_MESSAGE); }
            let first = a(0) & 0xffff;
            let last = a(1) & 0xffff;
            if last < first { return err_out(SE_INVALID_ARGUMENT); }
            let root = if caps[0] != 0 { caps[0] } else { CAP_INIT_THREAD_CNODE as u64 };
            let idx = a(2) & 0xffff_ffff;
            if cnode_lookup(root, idx).is_some() { return err_out(SE_DELETE_FIRST); }
            let no = Obj { kind: K_IO_PORT, a: first | (last << 16), b: 0, rights: 0x0f, badge: 0, aux: 0 };
            if cnode_put(root, idx, no) { ok_out() } else { err_out(SE_DELETE_FIRST) }
        }
        K_FRAME => frame_invoke(o, label as u32, len, args, &caps),
        K_PAGE_TABLE => {
            let ok = {
                #[cfg(target_arch = "x86_64")] { matches!(label as u32, 39 | 40 | 43 | 44 | 45 | 46) }
                #[cfg(target_arch = "aarch64")] { matches!(label as u32, 44 | 45) }
                #[cfg(target_arch = "riscv64")] { matches!(label as u32, 39 | 40) }
            };
            if ok { ok_out() } else { err_out(SE_ILLEGAL_OPERATION) }
        }
        K_VSPACE => {
            // VSpace_* invocations: only ARM VSpace clean/invalidate exist.
            match label as u32 {
                39 | 40 | 41 | 42 => ok_out(),
                _ => err_out(SE_ILLEGAL_OPERATION),
            }
        }
        K_EPT_PML4 => match label as u32 {
            53 | 72..=77 => ok_out(),
            _ => err_out(SE_ILLEGAL_OPERATION),
        },
        K_EPT_TABLE => match label as u32 {
            72..=77 => {
                if matches!(label as u32, 72 | 74 | 76) {
                    if len < 2 || caps.is_empty() { return err_out(SE_TRUNCATED_MESSAGE); }
                    if !matches!(obj_at(caps[0] as usize), Some(c) if c.kind == K_EPT_PML4) {
                        return err_out(SE_INVALID_CAPABILITY);
                    }
                }
                ok_out()
            }
            _ => err_out(SE_ILLEGAL_OPERATION),
        },
        K_VCPU => {
            // X86VCPUSetTCB/ReadVMCS/WriteVMCS/Enable-DisableIOPort/
            // WriteRegisters/ReadMSR/WriteMSRs; ARM VCPUSetTCB/InjectIRQ/
            // ReadReg/WriteReg/AckVPPI.
            let ok = {
                #[cfg(target_arch = "x86_64")]
                { matches!(label as u32, 41 | 42 | 65..=77) }
                #[cfg(target_arch = "aarch64")]
                { matches!(label as u32, 55..=59) }
                #[cfg(target_arch = "riscv64")]
                { false }
            };
            if ok { ok_out() } else { err_out(SE_ILLEGAL_OPERATION) }
        }
        K_IO_PORT => {
            let ok = {
                #[cfg(target_arch = "x86_64")]
                { matches!(label as u32, 57..=62) }
                #[cfg(not(target_arch = "x86_64"))]
                { false }
            };
            if !ok { return err_out(SE_ILLEGAL_OPERATION); }
            // Check [port, port+size) lies inside the cap's [first, last] range.
            let (first, last) = (o.a & 0xffff, (o.a >> 16) & 0xffff);
            let size = match label as u32 { 57 | 60 => 1, 58 | 61 => 2, _ => 4 };
            let port = a(0) & 0xffff;
            if port < first || port + size - 1 > last { return err_out(SE_ILLEGAL_OPERATION); }
            let out = matches!(label as u32, 60..=62);
            if out && len < 2 { return err_out(SE_TRUNCATED_MESSAGE); }
            if out { ok_out() } else { put_msg(0, &[0], 0, 0) }
        }
        K_IO_PAGE_TABLE => {
            let (map_lbl, unmap_lbl) = {
                #[cfg(target_arch = "x86_64")] { (47u32, 48u32) }
                #[cfg(target_arch = "aarch64")] { (86u32, 113u32) }
                #[cfg(target_arch = "riscv64")] { (u32::MAX, u32::MAX) }
            };
            let l = label as u32;
            if l == map_lbl {
                if len < 1 || caps.is_empty() { return err_out(SE_TRUNCATED_MESSAGE); }
                if !matches!(obj_at(caps[0] as usize), Some(c) if c.kind == K_IO_SPACE) {
                    return err_out(SE_INVALID_CAPABILITY);
                }
                ok_out()
            } else if l == unmap_lbl { ok_out() }
            else { err_out(SE_ILLEGAL_OPERATION) }
        }
        K_IO_SPACE => ok_out(),
        K_ZOMBIE => err_out(SE_ILLEGAL_OPERATION),
        // Endpoints/notifications invoked with Call: do a send.
        K_ENDPOINT | K_NOTIF => {
            if o.kind == K_NOTIF { signal_notif(&o); return ok_out(); }
            let nc = mi_extra_caps(info) as usize;
            let fd = ep_fd(&o);
            if !send_to_fd(fd, info, args, nc) { return err_out(SE_ILLEGAL_OPERATION); }
            match recv_from_fd(fd, false) { Some(x) => x, None => err_out(SE_ILLEGAL_OPERATION) }
        }
        _ => err_out(SE_ILLEGAL_OPERATION),
    }
}

unsafe fn ok_out() -> SysOut { put_msg(0, &[], 0, 0) }

unsafe fn retype_into(
    _ut: Obj, ty: u64, size_bits: u64, dst_root: u64, node_offset: u64, num: u64,
) -> SysOut {
    if num == 0 || num > 256 { return err_out(SE_RANGE_ERROR); }
    if node_offset >= 4096 || node_offset + num > 4096 { return err_out(SE_RANGE_ERROR); }
    if ty > OT_OBJECT_TYPE_COUNT { return err_out(SE_INVALID_ARGUMENT); }
    // Frame / VSpace / PageTable object type codes per arch.
    let is_frame = {
        #[cfg(target_arch = "x86_64")]
        { ty == OT_X86_4K || ty == OT_X86_LARGE_PAGE || ty == OT_X64_HUGE_PAGE }
        #[cfg(target_arch = "aarch64")]
        { ty == OT_ARM_SMALL_PAGE || ty == OT_ARM_LARGE_PAGE || ty == OT_ARM_HUGE_PAGE }
        #[cfg(target_arch = "riscv64")]
        { ty == OT_RISCV_4K_PAGE || ty == OT_RISCV_MEGA_PAGE || ty == OT_RISCV_GIGA_PAGE }
    };
    let is_vspace = {
        #[cfg(target_arch = "x86_64")] { ty == OT_X64_PML4 }
        #[cfg(target_arch = "aarch64")] { ty == OT_ARM_VSPACE }
        #[cfg(target_arch = "riscv64")] { ty == OT_RISCV_PAGE_TABLE && size_bits == 0 }
    };
    for i in 0..num {
        let slot = node_offset + i;
        if cnode_lookup(dst_root, slot).is_some() { return err_out(SE_DELETE_FIRST); }
        let o: Obj = if ty == OT_UNTYPED {
            Obj { kind: K_UNTYPED, a: 0, b: 4u64 << 30, rights: 0x0f, badge: 0, aux: 0 }
        } else if ty == OT_TCB {
            if TCB_NEXT >= 16 { return err_out(SE_NOT_ENOUGH_MEMORY); }
            let t = TCB_NEXT; TCB_NEXT += 1;
            TCBS[t] = EMPTY_TCB;
            TCBS[t].exists = true;
            Obj { kind: K_TCB, a: t as u64, b: 0, rights: 0x0f, badge: 0, aux: 0 }
        } else if ty == OT_ENDPOINT {
            let mut sv = [0i32; 2];
            if sc6(SYS_SOCKETPAIR, AF_UNIX, SOCK_SEQPACKET, 0, sv.as_mut_ptr() as u64, 0, 0) != 0 {
                return err_out(SE_NOT_ENOUGH_MEMORY);
            }
            Obj { kind: K_ENDPOINT, a: sv[0] as u64, b: sv[1] as u64, rights: 0x0f, badge: 0, aux: 0 }
        } else if ty == OT_NOTIFICATION {
            let fd = sc3(SYS_EVENTFD2, 0, 0, 0);
            if fd < 0 { return err_out(SE_NOT_ENOUGH_MEMORY); }
            if NOTIF_NEXT >= 8 { return err_out(SE_NOT_ENOUGH_MEMORY); }
            let idx = NOTIF_NEXT; NOTIF_NEXT += 1;
            NOTIF_BITS[idx] = 0;
            Obj { kind: K_NOTIF, a: idx as u64, b: fd as u64, rights: 0x0f, badge: 0, aux: 0 }
        } else if ty == OT_CAP_TABLE {
            let id = match alloc_cnode() { Some(id) => id, None => return err_out(SE_NOT_ENOUGH_MEMORY) };
            Obj { kind: K_CNODE, a: id as u64, b: size_bits, rights: 0x0f, badge: 0, aux: 0 }
        } else if ty == OT_SCHED_CONTEXT {
            Obj { kind: K_SC, a: 0, b: size_bits, rights: 0x0f, badge: 0, aux: 0 }
        } else if ty == OT_REPLY {
            if REPLY_NEXT >= 16 { return err_out(SE_NOT_ENOUGH_MEMORY); }
            let id = REPLY_NEXT; REPLY_NEXT += 1;
            REPLY_FD[id] = 0;
            Obj { kind: K_REPLY, a: id as u64, b: 0, rights: 0x0f, badge: 0, aux: 0 }
        } else if is_vspace {
            let id = 1 + (FRAME_NEXT & 0xffff);
            Obj { kind: K_VSPACE, a: id, b: size_bits, rights: 0x0f, badge: 0, aux: 0 }
        } else if {
            #[cfg(target_arch = "x86_64")]
            { ty == OT_X86_EPT_PML4 }
            #[cfg(not(target_arch = "x86_64"))]
            { false }
        } {
            Obj { kind: K_EPT_PML4, a: node_offset + i, b: size_bits, rights: 0x0f, badge: 0, aux: 0 }
        } else if {
            #[cfg(target_arch = "x86_64")]
            { ty == OT_X86_EPT_PDPT || ty == OT_X86_EPT_PD || ty == OT_X86_EPT_PT }
            #[cfg(not(target_arch = "x86_64"))]
            { false }
        } {
            Obj { kind: K_EPT_TABLE, a: node_offset + i, b: size_bits, rights: 0x0f, badge: 0, aux: 0 }
        } else if {
            #[cfg(target_arch = "x86_64")]
            { ty == OT_X86_VCPU }
            #[cfg(target_arch = "aarch64")]
            { ty == OT_ARM_VCPU }
            #[cfg(target_arch = "riscv64")]
            { false }
        } {
            Obj { kind: K_VCPU, a: node_offset + i, b: size_bits, rights: 0x0f, badge: 0, aux: 0 }
        } else if {
            #[cfg(target_arch = "x86_64")]
            { ty == OT_X86_IO_PAGE_TABLE }
            #[cfg(not(target_arch = "x86_64"))]
            { false }
        } {
            Obj { kind: K_IO_PAGE_TABLE, a: node_offset + i, b: size_bits, rights: 0x0f, badge: 0, aux: 0 }
        } else if {
            #[cfg(target_arch = "x86_64")]
            { ty == OT_X86_PAGE_TABLE || ty == OT_X86_PAGE_DIRECTORY || ty == OT_X86_PDPT }
            #[cfg(target_arch = "aarch64")]
            { ty == OT_ARM_PAGE_TABLE }
            #[cfg(target_arch = "riscv64")]
            { ty == OT_RISCV_PAGE_TABLE && size_bits != 0 }
        } {
            Obj { kind: K_PAGE_TABLE, a: node_offset + i, b: size_bits, rights: 0x0f, badge: 0, aux: 0 }
        } else if is_frame {
            let fsize = 1u64 << size_bits.min(30);
            let pages = (fsize / 4096).max(1);
            let fid = FRAME_NEXT;
            FRAME_NEXT += pages;
            let _ = frame_fd();
            Obj { kind: K_FRAME, a: fid, b: fsize, rights: 0x0f, badge: 0, aux: 0 }
        } else {
            return err_out(SE_INVALID_ARGUMENT);
        };
        if !cnode_put(dst_root, slot, o) { return err_out(SE_DELETE_FIRST); }
    }
    ok_out()
}

unsafe fn frame_invoke(o: Obj, label: u32, len: usize, args: &[u64], caps: &[u64]) -> SysOut {
    let size = if o.b == 0 { 4096 } else { o.b };
    if label == page_map_label() {
        if len < 3 || caps.is_empty() || caps[0] == 0 { return err_out(SE_TRUNCATED_MESSAGE); }
        let vaddr = args[0];
        if vaddr & (size - 1) != 0 { return err_out(SE_ALIGNMENT_ERROR); }
        let vs_cap = match obj_at(caps[0] as usize) { Some(c) if c.kind == K_VSPACE => c, _ => return err_out(SE_INVALID_CAPABILITY) };
        if maps_find(vaddr).is_some() { return err_out(SE_DELETE_FIRST); }
        // Map into our address space only for the initial VSpace; other VSpace
        // objects record the mapping without touching our address space.
        if vs_cap.a == 0 {
            let fd = frame_fd();
            if fd < 0 { return err_out(SE_NOT_ENOUGH_MEMORY); }
            let prot = {
                let rights = args[1];
                let mut p: u64 = 0;
                if rights & CAP_READ != 0 { p |= 1; }
                if rights & CAP_WRITE != 0 { p |= 2; }
                p
            };
            let r = sc6(SYS_MMAP, vaddr, size, prot, MAP_SHARED,
                        fd as u64, o.a * 4096);
            if r < 0 { return err_out(SE_NOT_ENOUGH_MEMORY); }
        }
        if !maps_insert(vaddr, size, o.a, vs_cap.a) { return err_out(SE_NOT_ENOUGH_MEMORY); }
        ok_out()
    } else if label == page_unmap_label() {
        if let Some(i) = maps_find_by_frame(o.a) {
            if MAPS[i].vspace == 0 {
                sc3(SYS_MUNMAP, MAPS[i].va, MAPS[i].len, 0);
            }
            MAPS[i].len = 0;
        }
        ok_out()
    } else if label == page_getaddr_label() {
        put_msg(0, &[0x1000_0000 + o.a * 4096], 0, 0)
    } else if {
        #[cfg(target_arch = "x86_64")]
        { label == 53 }
        #[cfg(not(target_arch = "x86_64"))]
        { false }
    } {
        // X86Page_MapEPT(gpa, rights, attrs) + EPT PML4 extra cap.
        if len < 3 || caps.is_empty() || caps[0] == 0 { return err_out(SE_TRUNCATED_MESSAGE); }
        let ok = matches!(obj_at(caps[0] as usize), Some(c) if c.kind == K_EPT_PML4);
        if !ok { return err_out(SE_INVALID_CAPABILITY); }
        // seL4: rights must grant at least READ or WRITE.
        if args[1] & (CAP_READ | CAP_WRITE) == 0 { return err_out(SE_INVALID_CAPABILITY); }
        if args[0] & (size - 1) != 0 { return err_out(SE_ALIGNMENT_ERROR); }
        ok_out()
    } else if {
        #[cfg(target_arch = "x86_64")]
        { label == 51 }
        #[cfg(not(target_arch = "x86_64"))]
        { false }
    } {
        // X86Page_MapIO(rights, ioaddr) + IOSpace extra cap; 4 KiB frames only.
        if len < 2 || caps.is_empty() || caps[0] == 0 { return err_out(SE_TRUNCATED_MESSAGE); }
        let ok = matches!(obj_at(caps[0] as usize), Some(c) if c.kind == K_IO_SPACE);
        if !ok { return err_out(SE_INVALID_CAPABILITY); }
        if size != 4096 { return err_out(SE_INVALID_CAPABILITY); }
        if args[0] & (CAP_READ | CAP_WRITE) == 0 { return err_out(SE_INVALID_ARGUMENT); }
        ok_out()
    } else {
        err_out(SE_ILLEGAL_OPERATION)
    }
}

unsafe fn maps_find_by_frame(frame: u64) -> Option<usize> {
    for i in 0..MAX_MAPS { if MAPS[i].len != 0 && MAPS[i].frame == frame { return Some(i); } }
    None
}

unsafe fn tcb_invoke(_cap: u64, o: Obj, label: u32, len: usize, args: &[u64], caps: &[u64], _is_call: bool) -> SysOut {
    let a = |i: usize| -> u64 { if i < len { args[i] } else { 0 } };
    let t = o.a as usize;
    if t != 0 && t < 16 && !TCBS[t].exists { /* lazy init */ }
    match label {
        INV_TCBCONFIGURE => {
            if len < 3 || caps.len() < 3 { return err_out(SE_TRUNCATED_MESSAGE); }
            if !matches!(obj_at(caps[1] as usize), Some(c) if c.kind == K_VSPACE) {
                return err_out(SE_ILLEGAL_OPERATION);
            }
            if a(2) != 0 && !matches!(obj_at(caps[2] as usize), Some(c) if c.kind == K_FRAME) {
                return err_out(SE_ILLEGAL_OPERATION);
            }
            if t < 16 { TCBS[t].exists = true; }
            ok_out()
        }
        INV_TCBSETIPCBUFFER => {
            if len < 1 || caps.is_empty() { return err_out(SE_TRUNCATED_MESSAGE); }
            if a(0) & ((1u64 << IPC_BUF_SIZE_BITS) - 1) != 0 { return err_out(SE_ALIGNMENT_ERROR); }
            ok_out()
        }
        INV_TCBSETSPACE => {
            if len < 2 || caps.len() < 3 { return err_out(SE_TRUNCATED_MESSAGE); }
            // MCS extra caps: [fault_handler (null or endpoint), cspace, vspace].
            if caps[0] != 0 && !matches!(obj_at(caps[0] as usize), Some(c) if c.kind == K_ENDPOINT) {
                return err_out(SE_INVALID_CAPABILITY);
            }
            if !matches!(obj_at(caps[1] as usize), Some(c) if c.kind == K_CNODE) {
                return err_out(SE_ILLEGAL_OPERATION);
            }
            if !matches!(obj_at(caps[2] as usize), Some(c) if c.kind == K_VSPACE) {
                return err_out(SE_ILLEGAL_OPERATION);
            }
            if t < 16 {
                TCBS[t].exists = true;
                TCBS[t].fault_ep = caps[0];
                TCBS[t].spaces_set = true;
            }
            ok_out()
        }
        INV_TCBSETSCHEDPARAMS => {
            if len < 2 || caps.len() < 3 { return err_out(SE_TRUNCATED_MESSAGE); }
            if t < 16 {
                TCBS[t].mcp = a(0); TCBS[t].prio = a(1);
                TCBS[t].fault_ep = caps[2];
            }
            ok_out()
        }
        INV_TCBSETPRIORITY => {
            if len < 1 || caps.is_empty() { return err_out(SE_TRUNCATED_MESSAGE); }
            if t < 16 { TCBS[t].prio = a(0); }
            ok_out()
        }
        INV_TCBSETMCPRIORITY => {
            if len < 1 || caps.is_empty() { return err_out(SE_TRUNCATED_MESSAGE); }
            if t < 16 { TCBS[t].mcp = a(0); }
            ok_out()
        }
        INV_TCBSETTLSBASE => {
            if len < 1 { return err_out(SE_TRUNCATED_MESSAGE); }
            if t < 16 { TCBS[t].tls = a(0); TCBS[t].tls_set = true; }
            ok_out()
        }
        INV_TCBSETFLAGS => {
            if len < 2 { return err_out(SE_TRUNCATED_MESSAGE); }
            let flags = (if t < 16 { TCBS[t].flags } else { 0 } & !a(0)) | (a(1) & TCB_FLAG_MASK);
            if t < 16 { TCBS[t].flags = flags; }
            put_msg(0, &[flags], 0, 0)
        }
        INV_TCBRESUME | INV_TCBSUSPEND => ok_out(),
        INV_TCBBINDNOTIFICATION | INV_TCBUNBINDNOTIFICATION => ok_out(),
        INV_TCBSETTIMEOUTENDPOINT => ok_out(),
        INV_TCBREADREGISTERS => {
            if len < 2 { return err_out(SE_TRUNCATED_MESSAGE); }
            let n = a(1) as usize;
            if n < 1 || n > 36 { return err_out(SE_RANGE_ERROR); }
            if t == 0 { return err_out(SE_ILLEGAL_OPERATION); }
            let st = if t < 16 { TCBS[t] } else { EMPTY_TCB };
            let mut words = [0u64; 36];
            for i in 0..n.min(36) { words[i] = st.regs[i]; }
            put_msg(0, &words[..n.min(36)], 0, 0)
        }
        INV_TCBWRITEREGISTERS => {
            if len < 2 { return err_out(SE_TRUNCATED_MESSAGE); }
            let n = a(1) as usize;
            if n > 36 { return err_out(SE_RANGE_ERROR); }
            if len < 2 + n { return err_out(SE_TRUNCATED_MESSAGE); }
            if t == 0 { return err_out(SE_ILLEGAL_OPERATION); }
            if t < 16 {
                TCBS[t].exists = true;
                for i in 0..n.min(36) { TCBS[t].regs[i] = a(2 + i); }
            }
            ok_out()
        }
        65 => {
            // x86 TCB_SetEPTRoot: extra cap must be an EPT PML4 cap.
            #[cfg(target_arch = "x86_64")]
            {
                if caps.is_empty() { return err_out(SE_TRUNCATED_MESSAGE); }
                if !matches!(obj_at(caps[0] as usize), Some(c) if c.kind == K_EPT_PML4) {
                    return err_out(SE_ILLEGAL_OPERATION);
                }
                ok_out()
            }
            #[cfg(not(target_arch = "x86_64"))]
            { err_out(SE_ILLEGAL_OPERATION) }
        }
        INV_TCBCOPYREGISTERS => {
            if len < 1 || caps.is_empty() { return err_out(SE_TRUNCATED_MESSAGE); }
            let flags = a(0);
            let src = match obj_at(caps[0] as usize) {
                Some(c) if c.kind == K_TCB => c.a as usize,
                _ => return err_out(SE_INVALID_CAPABILITY),
            };
            if src == 0 || src >= 16 || !TCBS[src].exists { return err_out(SE_ILLEGAL_OPERATION); }
            if t == 0 || t >= 16 { return err_out(SE_ILLEGAL_OPERATION); }
            let transfer_frame = flags & 4 != 0;
            let transfer_integer = flags & 8 != 0;
            // seL4 UserContext order: frame regs [0..nf], integer regs
            // [nf..total]. base-linux keeps the same indices in TcbState.regs.
            let nf = {
                #[cfg(target_arch = "x86_64")] { 18usize }
                #[cfg(target_arch = "aarch64")] { 17usize }
                #[cfg(target_arch = "riscv64")] { 16usize }
            };
            let total = {
                #[cfg(target_arch = "x86_64")] { 20usize }
                #[cfg(target_arch = "aarch64")] { 36usize }
                #[cfg(target_arch = "riscv64")] { 32usize }
            };
            let (lo, hi) = match (transfer_frame, transfer_integer) {
                (true, true) => (0usize, total),
                (true, false) => (0usize, nf),
                (false, true) => (nf, total),
                (false, false) => (0usize, 0usize),
            };
            let src_regs = TCBS[src].regs;
            for i in lo..hi { TCBS[t].regs[i] = src_regs[i]; }
            if transfer_integer && TCBS[src].tls_set { TCBS[t].tls = TCBS[src].tls; }
            TCBS[t].exists = true;
            ok_out()
        }
        _ => err_out(SE_ILLEGAL_OPERATION),
    }
}

// ---- base-linux test helpers (not part of the kernel ABI) -----------------

/// Linker/label bridge: these stay in `lib.rs`; re-exported there.

pub unsafe fn fork() -> Option<isize> {
    let r = arch_fork();
    if r < 0 { None } else { Some(r as isize) }
}

pub fn wait_child(pid: isize) -> i64 {
    let mut status: i32 = 0;
    let r = unsafe { sc6(SYS_WAIT4, pid as u64, (&mut status) as *mut i32 as u64, 0, 0, 0, 0) };
    if r < 0 { return -1; }
    ((status >> 8) & 0xff) as i64
}

/// The peer fd of an endpoint cap (the other side of its socketpair), for
/// tests that wire a child process to the peer end.
pub fn endpoint_peer_fd(slot: u64) -> Option<u64> {
    unsafe {
        let o = obj_at(slot as usize)?;
        if o.kind != K_ENDPOINT { return None; }
        Some(if o.aux == 0 { o.b } else { o.a })
    }
}
pub fn endpoint_fd(slot: u64) -> Option<u64> {
    unsafe {
        let o = obj_at(slot as usize)?;
        if o.kind != K_ENDPOINT { return None; }
        Some(if o.aux == 0 { o.a } else { o.b })
    }
}
/// Put an endpoint cap into a retyped slot with the given rights and badge.
pub fn mint_endpoint(slot: u64, dest: u64, rights: u8, badge: u64) -> bool {
    unsafe {
        let src = match obj_at(slot as usize) { Some(o) if o.kind == K_ENDPOINT => o, _ => return false };
        let mut o = src; o.rights = rights; o.badge = badge;
        if cnode_lookup(CAP_INIT_THREAD_CNODE as u64, dest).is_some() { return false; }
        cnode_put(CAP_INIT_THREAD_CNODE as u64, dest, o)
    }
}
/// Mint a notification with a badge (used by tests to check badge delivery).
pub fn mint_notification(slot: u64, dest: u64, rights: u8, badge: u64) -> bool {
    unsafe {
        let src = match obj_at(slot as usize) { Some(o) if o.kind == K_NOTIF => o, _ => return false };
        let mut o = src; o.rights = rights; o.badge = badge;
        if cnode_lookup(CAP_INIT_THREAD_CNODE as u64, dest).is_some() { return false; }
        cnode_put(CAP_INIT_THREAD_CNODE as u64, dest, o)
    }
}
/// Make an alias capability for the peer side of an endpoint.
pub fn endpoint_alias(slot: u64, dest: u64) -> bool {
    unsafe {
        let src = match obj_at(slot as usize) { Some(o) if o.kind == K_ENDPOINT => o, _ => return false };
        let mut o = src; o.aux = if src.aux == 0 { 1 } else { 0 };
        if cnode_lookup(CAP_INIT_THREAD_CNODE as u64, dest).is_some() { return false; }
        cnode_put(CAP_INIT_THREAD_CNODE as u64, dest, o)
    }
}
/// Create a fresh CNode for tests? Not needed; tests use Untyped_Retype.
pub unsafe fn frame_create_for_tests() -> Option<u64> {
    let f = frame_fd();
    if f < 0 { return None; }
    let fid = FRAME_NEXT; FRAME_NEXT += 1;
    Some(fid)
}
pub unsafe fn map_direct(va: u64, fid: u64, size: u64, writable: bool) -> bool {
    let fd = frame_fd();
    if fd < 0 { return false; }
    let prot = if writable { 3 } else { 1 };
    sc6(SYS_MMAP, va, size, prot, MAP_SHARED, fd as u64, fid * 4096) >= 0
}
pub fn mono_millis() -> u64 { mono_ns() / 1_000_000 }

// ---- spawn a separate ELF (fork + execveat of a memfd) ---------------------

pub fn spawn_image(image: &[u8]) -> Option<isize> {
    unsafe {
        let fd = sc3(SYS_MEMFD_CREATE, b"easy-image\0".as_ptr() as u64, 0x11, 0);
        if fd < 0 { return None; }
        let fd = fd as u64;
        if sc3(SYS_FTRUNCATE, fd, image.len() as u64, 0) < 0 { return None; }
        let mut off = 0usize;
        while off < image.len() {
            let n = write_fd(fd, image[off..].as_ptr(), (image.len() - off) as u64);
            if n <= 0 { return None; }
            off += n as usize;
        }
        let pid = arch_fork();
        if pid < 0 { return None; }
        if pid == 0 {
            let argv: [u64; 1] = [0];
            let envp: [u64; 1] = [0];
            let empty: [u8; 1] = [0];
            sc6(SYS_EXECVEAT, fd, empty.as_ptr() as u64, argv.as_ptr() as u64,
                envp.as_ptr() as u64, SYS_AT_EMPTY_PATH, 0);
            sc1(SYS_EXIT_GROUP, 127);
            loop {}
        }
        LAST_CHILD_PID = pid;
        Some(pid as isize)
    }
}

// ---- font-end helper re-exports used by lib.rs ----------------------------

pub fn bootinfo_addr_pub() -> u64 { bootinfo_addr() }

// ---- Freestanding memory / unwind symbols (no libc, no compiler_builtins mem) --

// Freestanding Linux user binaries link with `-nostdlib`, so they need these
// C symbols. When linked into a normal `std` test binary the real libstd
// provides them; gate them behind the `no-std-linux` feature to avoid
// duplicate-symbol errors during host tests.
#[cfg(feature = "no-std-linux")]
#[no_mangle]
pub extern "C" fn rust_eh_personality() {}

#[cfg(feature = "no-std-linux")]
#[no_mangle]
pub unsafe extern "C" fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    let mut i = 0usize;
    while i < n { *dst.add(i) = *src.add(i); i += 1; }
    dst
}
#[cfg(feature = "no-std-linux")]
#[no_mangle]
pub unsafe extern "C" fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    if (dst as usize) < (src as usize) {
        let mut i = 0usize;
        while i < n { *dst.add(i) = *src.add(i); i += 1; }
    } else {
        let mut i = n;
        while i > 0 { i -= 1; *dst.add(i) = *src.add(i); }
    }
    dst
}
#[cfg(feature = "no-std-linux")]
#[no_mangle]
pub unsafe extern "C" fn memset(dst: *mut u8, c: i32, n: usize) -> *mut u8 {
    let mut i = 0usize;
    while i < n { *dst.add(i) = c as u8; i += 1; }
    dst
}
#[cfg(feature = "no-std-linux")]
#[no_mangle]
pub unsafe extern "C" fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    let mut i = 0usize;
    while i < n {
        let (x, y) = (*a.add(i), *b.add(i));
        if x != y { return x as i32 - y as i32; }
        i += 1;
    }
    0
}
#[cfg(feature = "no-std-linux")]
#[no_mangle]
pub unsafe extern "C" fn bcmp(a: *const u8, b: *const u8, n: usize) -> i32 { memcmp(a, b, n) }
