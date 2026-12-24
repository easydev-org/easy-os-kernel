//! easyrt — seL4 user-space runtime and ABI bindings for the easyos kernel.
//!
//! This crate plays the role of `libsel4` + the `sel4` Rust crate +
//! `sel4-root-task` in the seL4 ecosystem:
//!
//!   * raw seL4 system calls with the seL4 register conventions
//!     (`src/baremetal/*` on bare metal, `src/linux.rs` emulation on Linux);
//!   * `MessageInfo` / `IPCBuffer` layout, `seL4_Error` → `Result<_, Error>`;
//!   * typed-ish capability invocation helpers (`invoke`, `CNode_*`,
//!     `Untyped_Retype`, `TCB_*`, `Page_Map`, endpoints/notifications);
//!   * `BootInfo` / initial CSpace slot helpers and the `easy_entry!` runtime.
//!
//! It deliberately exposes NO easyos-specific syscall, object or protocol:
//! all data in the ABI is seL4's. Service protocols (Session/RPC/IDL, VFS,
//! network) live in user-space service repositories, not here.

#![no_std]
#![allow(dead_code)]
#![allow(unsafe_code)]

pub use easy_abi as abi;
pub mod error;

pub use easy_abi::*;
pub use error::{Error, Result, is_err};

/// seL4 CPtr (capability address). Depth is carried separately where the
/// kernel needs it (CNode operations, IPC receive path).
pub type CPtr = u64;

/// Build a capability pointer with an explicit resolution depth, as used by
/// CNode_* and Untyped_Retype (`index | depth << 32`).
#[inline]
pub const fn cptr(index: u64, depth: u32) -> u64 { index | ((depth as u64) << 32) }

/// Depth used for root-CNode CPtrs in the default 64-bit CSpace.
pub const ROOT_DEPTH: u32 = 64;

/// seL4_MessageInfo helpers. Layout: label[63:12], capsUnwrapped[11:9],
/// extraCaps[10:7]? — the authoritative layout is in `abi.rs`.
#[inline]
pub const fn message_info(label: u64, extra_caps: u64, length: u64) -> u64 {
    mi_new(label, 0, extra_caps, length)
}
#[inline]
pub const fn mi_get_label(mi: u64) -> u64 { mi_label(mi) }
#[inline]
pub const fn mi_get_length(mi: u64) -> u64 { mi_length(mi) }
#[inline]
pub const fn mi_get_extra_caps(mi: u64) -> u64 { mi_extra_caps(mi) }

// ---------------------------------------------------------------------------
// IPC buffer
// ---------------------------------------------------------------------------

/// Base address of this thread's IPC buffer. On bare metal the root task gets
/// it from `BootInfo.ipcBuffer` (set by `init` in `easy_entry!`); child tasks
/// configure it via `TCB_Configure`/`TCB_SetIPCBuffer`.
static mut IPC_BUF_ADDR: u64 = 0;
static mut LAST_BADGE: u64 = 0;

#[inline]
pub unsafe fn set_ipc_buffer(addr: u64) { IPC_BUF_ADDR = addr; }
#[inline]
pub fn ipc_buffer() -> u64 {
    #[cfg(target_os = "linux")]
    { crate::linux::ipc_buf_addr() }
    #[cfg(not(target_os = "linux"))]
    { unsafe { IPC_BUF_ADDR } }
}

#[inline]
unsafe fn ipc_w(idx: usize, v: u64) {
    let p = ipc_buffer() as *mut u64;
    if !p.is_null() { *p.add(idx) = v; }
}
#[inline]
unsafe fn ipc_r(idx: usize) -> u64 {
    let p = ipc_buffer() as *const u64;
    if p.is_null() { 0 } else { *p.add(idx) }
}

/// Write a message into this thread's IPC buffer: MessageInfo + MRs +
/// extra capability CPtrs (up to 3, per seL4_MsgMaxExtraCaps).
pub unsafe fn ipc_set_msg(info: u64, words: &[u64], caps: &[u64]) {
    ipc_w(IPC_W_TAG, info);
    let n = words.len().min(MSG_MAX_LENGTH);
    for i in 0..n { ipc_w(IPC_W_MSG + i, words[i]); }
    let nc = caps.len().min(MSG_MAX_EXTRA_CAPS);
    for i in 0..nc { ipc_w(IPC_W_CAPS + i, caps[i]); }
}

/// Read the message delivered into this thread's IPC buffer.
/// Returns `(MessageInfo, count)`.
pub unsafe fn ipc_get_msg(out: &mut [u64]) -> (u64, usize) {
    let info = ipc_r(IPC_W_TAG);
    let n = (mi_length(info) as usize).min(out.len()).min(MSG_MAX_LENGTH);
    for i in 0..n { out[i] = ipc_r(IPC_W_MSG + i); }
    (info, n)
}

/// Read word `idx` of this thread's IPC buffer.
#[inline]
pub unsafe fn ipc_buf_get(idx: usize) -> u64 { ipc_r(idx) }
/// Write word `idx` of this thread's IPC buffer.
#[inline]
pub unsafe fn ipc_buf_set(idx: usize, v: u64) { ipc_w(idx, v); }

#[inline]
pub fn last_badge() -> u64 { unsafe { LAST_BADGE } }

#[inline]
pub unsafe fn ipc_set_receive_slot(cnode: u64, index: u64, depth: u64) {
    ipc_w(IPC_W_RECEIVE_CNODE, cnode);
    ipc_w(IPC_W_RECEIVE_INDEX, index);
    ipc_w(IPC_W_RECEIVE_DEPTH, depth);
}

// ---------------------------------------------------------------------------
// Raw syscall layer
// ---------------------------------------------------------------------------

/// Output registers of a seL4 system call.
#[derive(Clone, Copy)]
pub struct SysOut {
    pub cap: u64,      // badge register
    pub info: u64,     // MessageInfo register
    pub mr: [u64; 4],  // MR0..MR3 in registers
}

#[cfg(not(target_os = "linux"))]
#[inline]
pub unsafe fn syscall_raw(scno: i64, cap: u64, info: u64, mr: [u64; 4], reply: u64, nbsend_dest: u64) -> SysOut {
    crate::baremetal::syscall_raw(scno, cap, info, mr, reply, nbsend_dest)
}

#[cfg(target_os = "linux")]
#[inline]
pub unsafe fn syscall_raw(scno: i64, cap: u64, info: u64, mr: [u64; 4], reply: u64, nbsend_dest: u64) -> SysOut {
    crate::linux::dispatch(scno, cap, info, mr, reply, nbsend_dest)
}

/// Fill MR0..MR3 from `words` and run a syscall; write MR0..MR3 back into the
/// IPC buffer so callers can treat the IPC buffer as the whole message area.
#[inline]
unsafe fn sys_with_words(scno: i64, cap: u64, info: u64, words: &[u64],
                         caps: &[u64], reply: u64, nbsend_dest: u64) -> SysOut {
    ipc_set_msg(info, words, caps);
    let mut mr = [0u64; 4];
    let n = words.len().min(4);
    for i in 0..n { mr[i] = words[i]; }
    let o = syscall_raw(scno, cap, info, mr, reply, nbsend_dest);
    LAST_BADGE = o.cap;
    // Deliver returned MRs / tag into the IPC buffer.
    for i in 0..4 { ipc_w(IPC_W_MSG + i, o.mr[i]); }
    ipc_w(IPC_W_TAG, o.info);
    o
}

// ---- endpoints / notifications / scheduler syscalls -----------------------

#[inline]
pub unsafe fn send(ep: CPtr, info: u64, words: &[u64], caps: &[u64]) -> u64 {
    sys_with_words(SYS_SEND, ep, info, words, caps, 0, 0).info
}
#[inline]
pub unsafe fn nbsend(ep: CPtr, info: u64, words: &[u64], caps: &[u64]) {
    let _ = sys_with_words(SYS_NBSEND, ep, info, words, caps, 0, 0);
}
#[inline]
pub unsafe fn call(ep: CPtr, info: u64, words: &[u64], caps: &[u64]) -> u64 {
    sys_with_words(SYS_CALL, ep, info, words, caps, 0, 0).info
}
#[inline]
pub unsafe fn recv(ep: CPtr, reply_cap: u64) -> u64 {
    sys_with_words(SYS_RECV, ep, 0, &[], &[], reply_cap, 0).info
}
#[inline]
pub unsafe fn recv_with_badge(ep: CPtr, reply_cap: u64) -> (u64, u64) {
    let o = sys_with_words(SYS_RECV, ep, 0, &[], &[], reply_cap, 0);
    (o.info, o.cap)
}
#[inline]
pub unsafe fn nb_recv(ep: CPtr, reply_cap: u64) -> u64 {
    sys_with_words(SYS_NB_RECV, ep, 0, &[], &[], reply_cap, 0).info
}
#[inline]
pub unsafe fn wait(ep: CPtr) -> u64 {
    sys_with_words(SYS_WAIT, ep, 0, &[], &[], 0, 0).info
}
#[inline]
pub unsafe fn nb_wait(ep: CPtr) -> u64 {
    sys_with_words(SYS_NB_WAIT, ep, 0, &[], &[], 0, 0).info
}
#[inline]
pub unsafe fn reply_recv(ep: CPtr, reply_cap: u64, info: u64, words: &[u64], caps: &[u64]) -> u64 {
    sys_with_words(SYS_REPLY_RECV, ep, info, words, caps, reply_cap, 0).info
}
#[inline]
pub unsafe fn reply_send(reply_cap: u64, info: u64, words: &[u64], caps: &[u64]) {
    let _ = sys_with_words(SYS_SEND, reply_cap, info, words, caps, 0, 0);
}
#[inline]
pub unsafe fn nbsend_recv(dest: CPtr, ep: CPtr, reply_cap: u64, info: u64, words: &[u64], caps: &[u64]) -> u64 {
    sys_with_words(SYS_NBSEND_RECV, ep, info, words, caps, reply_cap, dest).info
}
#[inline]
pub unsafe fn nbsend_wait(dest: CPtr, ep: CPtr, info: u64, words: &[u64], caps: &[u64]) -> u64 {
    sys_with_words(SYS_NBSEND_WAIT, ep, info, words, caps, dest, 0).info
}
#[inline]
pub unsafe fn yield_now() {
    let _ = syscall_raw(SYS_YIELD, 0, 0, [0; 4], 0, 0);
}

// ---- debug / config syscalls ---------------------------------------------

#[inline]
pub unsafe fn debug_put_char(c: u8) {
    let _ = syscall_raw(SYS_DEBUG_PUT_CHAR, c as u64, 0, [0; 4], 0, 0);
}
#[inline]
pub unsafe fn debug_halt() -> ! {
    let _ = syscall_raw(SYS_DEBUG_HALT, 0, 0, [0; 4], 0, 0);
    loop {}
}
#[inline]
pub unsafe fn debug_cap_identify(cap: CPtr) -> u64 {
    syscall_raw(SYS_DEBUG_CAP_IDENTIFY, cap, 0, [0; 4], 0, 0).cap
}
#[inline]
pub unsafe fn debug_get_thread_affinity(cap: CPtr) -> u64 {
    syscall_raw(SYS_DEBUG_GET_THREAD_AFFINITY, cap, 0, [0; 4], 0, 0).cap
}
#[inline]
pub unsafe fn set_tls_base_self(addr: u64) {
    let _ = syscall_raw(SYS_SET_TLS_BASE, addr, 0, [0; 4], 0, 0);
}

// ---------------------------------------------------------------------------
// Messages and endpoints (typed convenience over the raw syscalls)
// ---------------------------------------------------------------------------

/// A message: label + up to 120 words. Passed over endpoints or used as the
/// argument/return of an invocation.
#[derive(Clone, Copy)]
pub struct Message {
    pub info: u64,
    pub len: usize,
    pub words: [u64; MSG_MAX_LENGTH],
}
impl Message {
    pub fn new(label: u64) -> Message  { Message { info: mi_new(label, 0, 0, 0), len: 0, words: [0; MSG_MAX_LENGTH] } }
    pub fn label(&self) -> u64 { mi_label(self.info) }
    pub fn len(&self) -> usize { self.len }
    pub fn get(&self, i: usize) -> u64 { if i < self.len { self.words[i] } else { 0 } }
    pub fn push(&mut self, w: u64) -> &mut Self {
        if self.len < MSG_MAX_LENGTH { self.words[self.len] = w; self.len += 1; }
        self.info = mi_new(mi_label(self.info), 0, 0, self.len as u64);
        self
    }
    pub fn from_ipc(info: u64) -> Message {
        let mut m = Message::new(mi_label(info));
        let n = (mi_length(info) as usize).min(MSG_MAX_LENGTH);
        let mut tmp = [0u64; MSG_MAX_LENGTH];
        let (_, got) = unsafe { ipc_get_msg(&mut tmp) };
        for i in 0..n.min(got) { m.words[i] = tmp[i]; }
        m.len = n.min(got);
        m.info = mi_new(mi_label(info), mi_caps_unwrapped(info), mi_extra_caps(info), m.len as u64);
        m
    }
}

#[derive(Clone, Copy)]
pub struct Endpoint(pub CPtr);
impl Endpoint {
    pub fn send(&self, msg: &Message) -> u64 {
        unsafe { send(self.0, msg.info, &msg.words[..msg.len], &[]) }
    }
    pub fn call(&self, msg: &Message) -> Message {
        let info = unsafe { call(self.0, msg.info, &msg.words[..msg.len], &[]) };
        Message::from_ipc(info)
    }
    pub fn recv(&self, reply: CPtr) -> Message {
        let info = unsafe { recv(self.0, reply) };
        Message::from_ipc(info)
    }
    pub fn reply_recv(&self, reply: CPtr, msg: &Message) -> Message {
        let info = unsafe { reply_recv(self.0, reply, msg.info, &msg.words[..msg.len], &[]) };
        Message::from_ipc(info)
    }
}

#[derive(Clone, Copy)]
pub struct Notification(pub CPtr);
impl Notification {
    pub fn signal(&self, badge: u64) {
        unsafe { send(self.0, mi_new(badge, 0, 0, 0), &[], &[]) };
    }
    pub fn wait(&self) -> u64 {
        unsafe {
            let _ = sys_with_words(SYS_WAIT, self.0, 0, &[], &[], 0, 0);
            last_badge()
        }
    }
    pub fn poll(&self) -> u64 {
        unsafe {
            let _ = sys_with_words(SYS_NB_WAIT, self.0, 0, &[], &[], 0, 0);
            last_badge()
        }
    }
}

// ---------------------------------------------------------------------------
// Invocation helper (Call on a capability, error in reply label)
// ---------------------------------------------------------------------------

/// Issue an invocation (`Call`) on `cap` with the given label, argument words
/// and extra capability CPtrs. Returns the reply `MessageInfo` label (the
/// seL4 error code) or the raw reply MessageInfo for calls that return data.
pub unsafe fn invoke_raw(cap: CPtr, label: u32, args: &[u64], caps: &[u64]) -> SysOut {
    let info = mi_new(label as u64, 0, caps.len() as u64, args.len() as u64);
    sys_with_words(SYS_CALL, cap, info, args, caps, 0, 0)
}

/// Invocation returning `Result<(), Error>`.
pub unsafe fn invoke(cap: CPtr, label: u32, args: &[u64], caps: &[u64]) -> Result<()> {
    let o = invoke_raw(cap, label, args, caps);
    // Reply MRs are already in the IPC buffer by sys_with_words.
    Error::wrap(mi_label(o.info))
}

/// Invocation that reads up to 4 result words from the reply MR registers.
pub unsafe fn invoke_ret4(cap: CPtr, label: u32, args: &[u64], caps: &[u64]) -> Result<[u64; 4]> {
    let o = invoke_raw(cap, label, args, caps);
    let err = mi_label(o.info);
    match Error::from_sys(err) {
        None => Ok(o.mr),
        Some(e) => Err(e),
    }
}

/// Invocation returning the first reply word (after checking the error).
pub unsafe fn invoke_ret1(cap: CPtr, label: u32, args: &[u64], caps: &[u64]) -> Result<u64> {
    invoke_ret4(cap, label, args, caps).map(|r| r[0])
}

// ---------------------------------------------------------------------------
// BootInfo
// ---------------------------------------------------------------------------

static mut BOOTINFO_ADDR: u64 = 0;

/// Initialize the runtime from the root task's BootInfo pointer. Called by
/// `easy_entry!` before user `main`.
#[inline]
pub unsafe fn init_bootinfo(ptr: u64) {
    BOOTINFO_ADDR = ptr;
    #[cfg(not(target_os = "linux"))]
    {
        let ipc = bi(BI_IPC_BUFFER);
        if ipc != 0 { set_ipc_buffer(ipc); }
    }
}

#[inline]
pub unsafe fn bootinfo_ptr() -> u64 {
    #[cfg(target_os = "linux")]
    { crate::linux::bootinfo_addr() }
    #[cfg(not(target_os = "linux"))]
    { BOOTINFO_ADDR }
}

/// Read word `i` of the BootInfo structure.
#[inline]
pub unsafe fn bi(i: usize) -> u64 {
    let p = bootinfo_ptr() as *const u64;
    if p.is_null() { 0 } else { *p.add(i) }
}

/// `BootInfo.ipcBuffer`
#[inline]
pub unsafe fn bootinfo_ipc_buffer() -> u64 { bi(BI_IPC_BUFFER) }
/// Number of nodes (CPUs).
#[inline]
pub unsafe fn bootinfo_num_nodes() -> u64 { bi(BI_NUM_NODES) }
/// `(start, end)` slot region helper.
#[inline]
pub unsafe fn bootinfo_region(idx: usize) -> (u64, u64) { (bi(idx), bi(idx + 1)) }
/// Boot payload (manifest/archive/rootfs) granted as one Frame cap per page:
/// returns `(first_cap_slot, page_count, byte_size)` or `None` when absent.
#[inline]
pub unsafe fn boot_payload() -> Option<(u64, u64, u64)> {
    let extra_len = bi(BI_EXTRA_LEN) as usize;
    if extra_len < BOOTINFO_HEADER_BYTES { return None; }
    let base = (bootinfo_ptr() + BI_EXTRA_OFFSET as u64) as *const u64;
    let mut off = 0usize;
    while off + BOOTINFO_HEADER_BYTES <= extra_len {
        let id = core::ptr::read_volatile(base.add(off / 8));
        let len = core::ptr::read_volatile(base.add(off / 8 + 1)) as usize;
        if len < BOOTINFO_HEADER_BYTES || off + len > extra_len { break; }
        if id == EASY_BOOTINFO_PAYLOAD && len >= BOOTINFO_HEADER_BYTES + 24 {
            let slot = core::ptr::read_volatile(base.add(off / 8 + 2));
            let pages = core::ptr::read_volatile(base.add(off / 8 + 3));
            let size = core::ptr::read_volatile(base.add(off / 8 + 4));
            if slot != 0 && pages != 0 { return Some((slot, pages, size)); }
        }
        off += len;
    }
    None
}

/// `(paddr, size_bits, is_device)` of the n-th untyped descriptor.
#[inline]
pub unsafe fn bootinfo_untyped_desc(n: usize) -> (u64, u64, bool) {
    let base = BI_UNTYPED_LIST + n * 2;
    let paddr = bi(base);
    let desc = bi(base + 1);
    (paddr, desc & 0xff, (desc >> 8) & 1 != 0)
}

// ---------------------------------------------------------------------------
// Initial CSpace slots (seL4_RootCNodeCapSlots)
// ---------------------------------------------------------------------------

pub const SELF_TCB: CPtr = CAP_INIT_THREAD_TCB as CPtr;
pub const SELF_CNODE: CPtr = CAP_INIT_THREAD_CNODE as CPtr;
pub const SELF_VSPACE: CPtr = CAP_INIT_THREAD_VSPACE as CPtr;
pub const IRQCONTROL_SLOT: CPtr = CAP_IRQ_CONTROL as CPtr;
pub const ASIDCONTROL_SLOT: CPtr = CAP_ASID_CONTROL as CPtr;
pub const ASIDPOOL_SLOT: CPtr = CAP_INIT_THREAD_ASID_POOL as CPtr;
pub const BOOTINFO_FRAME_SLOT: CPtr = CAP_BOOTINFO_FRAME as CPtr;
pub const IPCBUFFER_SLOT: CPtr = CAP_INIT_THREAD_IPCBUFFER as CPtr;
pub const DOMAIN_SLOT: CPtr = CAP_DOMAIN as CPtr;
pub const SELF_SC: CPtr = CAP_INIT_THREAD_SC as CPtr;

/// Root-CNode slot for a CPtr with depth 0 (`CPtr` bits are the slot index).
#[inline]
pub const fn slot_cptr(slot: usize) -> CPtr { slot as CPtr }

// ---------------------------------------------------------------------------
// Capability rights
// ---------------------------------------------------------------------------

pub const CAP_NO_RIGHTS: u64 = 0;
pub const CAP_WRITE: u64 = 1 << 0;
pub const CAP_READ: u64 = 1 << 1;
pub const CAP_GRANT: u64 = 1 << 2;
pub const CAP_GRANT_REPLY: u64 = 1 << 3;
pub const CAP_READ_WRITE: u64 = CAP_READ | CAP_WRITE;
pub const CAP_ALL_RIGHTS: u64 = 0b1111;

/// Legacy-friendly aliases used by service code (`CAP_SEND` == Write,
/// `CAP_RECV` == Read).
pub const CAP_SEND: u64 = CAP_WRITE;
pub const CAP_RECV: u64 = CAP_READ;

// ---------------------------------------------------------------------------
// Invocation helpers: Untyped / CNode / TCB / VSpace / Frame / IRQ
// ---------------------------------------------------------------------------

/// `Untyped_Retype`: create `num` objects of `ty` (seL4 object type code) with
/// `size_bits` from `untyped`, placing the capabilities in the CNode
/// `root` at `node_index|node_depth`, starting at slot `node_offset`.
pub unsafe fn untyped_retype(
    untyped: CPtr, ty: u64, size_bits: u64,
    root: CPtr, node_index: u64, node_depth: u64,
    node_offset: u64, num: u64,
) -> Result<()> {
    invoke(untyped, INV_UNTYPEDRETYPE,
        &[ty, size_bits, node_index, node_depth, node_offset, num], &[root])
}

/// `CNode_Copy` (into the caller's root CNode unless `dest_root` is given).
pub unsafe fn cnode_copy(dest_slot: u64, dest_depth: u64,
                         src_root: CPtr, src_slot: u64, src_depth: u64,
                         rights: u64, dest_root: CPtr) -> Result<()> {
    invoke(dest_root, INV_CNODECOPY,
        &[dest_slot, dest_depth, src_slot, src_depth, rights], &[src_root])
}

/// `CNode_Mint` with an explicit badge.
pub unsafe fn cnode_mint(dest_slot: u64, dest_depth: u64,
                         src_root: CPtr, src_slot: u64, src_depth: u64,
                         rights: u64, badge: u64, dest_root: CPtr) -> Result<()> {
    invoke(dest_root, INV_CNODEMINT,
        &[dest_slot, dest_depth, src_slot, src_depth, rights, badge], &[src_root])
}

/// `CNode_Move`
pub unsafe fn cnode_move(dest_slot: u64, dest_depth: u64,
                         src_root: CPtr, src_slot: u64, src_depth: u64,
                         dest_root: CPtr) -> Result<()> {
    invoke(dest_root, INV_CNODEMOVE,
        &[dest_slot, dest_depth, src_slot, src_depth], &[src_root])
}

/// `CNode_Mutate(dest, dest_depth, src, src_depth, badge)`
pub unsafe fn cnode_mutate(dest_slot: u64, dest_depth: u64,
                           src_root: CPtr, src_slot: u64, src_depth: u64,
                           badge: u64, dest_root: CPtr) -> Result<()> {
    invoke(dest_root, INV_CNODEMUTATE,
        &[dest_slot, dest_depth, src_slot, src_depth, badge], &[src_root])
}

/// `CNode_Delete`
pub unsafe fn cnode_delete(slot: u64, depth: u64) -> Result<()> {
    invoke(SELF_CNODE, INV_CNODEDELETE, &[slot, depth], &[])
}

/// `CNode_Revoke`
pub unsafe fn cnode_revoke(slot: u64, depth: u64) -> Result<()> {
    invoke(SELF_CNODE, INV_CNODEREVOKE, &[slot, depth], &[])
}

/// `CNode_Rotate`
pub unsafe fn cnode_rotate(dest_slot: u64, dest_depth: u64,
                           pivot_root: CPtr, pivot_badge: u64, pivot_slot: u64, pivot_depth: u64,
                           src_root: CPtr, src_badge: u64, src_slot: u64, src_depth: u64,
                           dest_root: CPtr) -> Result<()> {
    invoke(dest_root, INV_CNODEROTATE,
        &[dest_slot, dest_depth, pivot_badge, pivot_slot, pivot_depth,
          src_badge, src_slot, src_depth], &[pivot_root, src_root])
}

/// `TCB_Configure`: CSpace, VSpace and IPC buffer for a thread.
pub unsafe fn tcb_configure(tcb: CPtr, cspace_root: CPtr, cspace_data: u64,
                            vspace_root: CPtr, vspace_data: u64,
                            ipc_buffer: u64, ipc_frame: CPtr) -> Result<()> {
    invoke(tcb, INV_TCBCONFIGURE,
        &[cspace_data, vspace_data, ipc_buffer],
        &[cspace_root, vspace_root, ipc_frame])
}

/// `TCB_SetIPCBuffer`
pub unsafe fn tcb_set_ipc_buffer(tcb: CPtr, ipc_buffer: u64, ipc_frame: CPtr) -> Result<()> {
    invoke(tcb, INV_TCBSETIPCBUFFER, &[ipc_buffer], &[ipc_frame])
}

/// `TCB_SetSpace`: fault endpoint, CSpace root and VSpace root.
pub unsafe fn tcb_set_space(tcb: CPtr, fault_ep: CPtr,
                            cspace_root: CPtr, cspace_data: u64,
                            vspace_root: CPtr, vspace_data: u64) -> Result<()> {
    invoke(tcb, INV_TCBSETSPACE,
        &[fault_ep, cspace_data, vspace_data, 0, 0],
        &[cspace_root, vspace_root, 0])
}

/// `TCB_SetSchedParams(authority, mcp, priority, sched_context, fault_ep)`
pub unsafe fn tcb_set_sched_params(tcb: CPtr, authority: CPtr,
                                   mcp: u64, priority: u64,
                                   sched_context: CPtr, fault_ep: CPtr) -> Result<()> {
    invoke(tcb, INV_TCBSETSCHEDPARAMS, &[mcp, priority], &[authority, sched_context, fault_ep])
}
/// `TCB_SetPriority(authority, priority)`
pub unsafe fn tcb_set_priority(tcb: CPtr, authority: CPtr, priority: u64) -> Result<()> {
    invoke(tcb, INV_TCBSETPRIORITY, &[priority], &[authority])
}
/// `TCB_SetMCPriority(authority, mcp)`
pub unsafe fn tcb_set_mc_priority(tcb: CPtr, authority: CPtr, mcp: u64) -> Result<()> {
    invoke(tcb, INV_TCBSETMCPRIORITY, &[mcp], &[authority])
}
/// `TCB_Suspend`
pub unsafe fn tcb_suspend(tcb: CPtr) -> Result<()> {
    invoke(tcb, INV_TCBSUSPEND, &[], &[])
}
/// `TCB_Resume`
pub unsafe fn tcb_resume(tcb: CPtr) -> Result<()> {
    invoke(tcb, INV_TCBRESUME, &[], &[])
}
/// `TCB_BindNotification`
pub unsafe fn tcb_bind_notification(tcb: CPtr, notification: CPtr) -> Result<()> {
    invoke(tcb, INV_TCBBINDNOTIFICATION, &[], &[notification])
}
/// `TCB_UnbindNotification`
pub unsafe fn tcb_unbind_notification(tcb: CPtr) -> Result<()> {
    invoke(tcb, INV_TCBUNBINDNOTIFICATION, &[], &[])
}
/// `TCB_SetTLSBase`
pub unsafe fn tcb_set_tls_base(tcb: CPtr, base: u64) -> Result<()> {
    invoke(tcb, INV_TCBSETTLSBASE, &[base], &[])
}
/// `TCB_ReadRegisters(suspend, count)` — returns the register words (up to 4
/// via MR registers; use read_registers_buf for the full context).
pub unsafe fn tcb_read_registers(tcb: CPtr, suspend: bool, count: u64) -> Result<[u64; 4]> {
    invoke_ret4(tcb, INV_TCBREADREGISTERS, &[if suspend { 1 } else { 0 }, count], &[])
}
/// `TCB_WriteRegisters(resume, count, regs...)`
pub unsafe fn tcb_write_registers(tcb: CPtr, resume: bool, count: u64, regs: &[u64]) -> Result<()> {
    let mut args = [0u64; 24];
    args[0] = if resume { 1 } else { 0 };
    args[1] = count;
    let n = regs.len().min(22).min(count as usize);
    for i in 0..n { args[2 + i] = regs[i]; }
    invoke(tcb, INV_TCBWRITEREGISTERS, &args[..2 + n], &[])
}
/// `TCB_SetFlags(clear, set)` — returns the new flags.
pub unsafe fn tcb_set_flags(tcb: CPtr, clear: u64, set: u64) -> Result<u64> {
    invoke_ret1(tcb, INV_TCBSETFLAGS, &[clear, set], &[])
}
/// `TCB_SetTimeoutEndpoint`
pub unsafe fn tcb_set_timeout_endpoint(tcb: CPtr, timeout_ep: CPtr) -> Result<()> {
    invoke(tcb, INV_TCBSETTIMEOUTENDPOINT, &[], &[timeout_ep])
}
/// `Page_Map` (`Frame` capability): map a frame into `vspace` at `vaddr`.
pub unsafe fn frame_map(frame: CPtr, vspace: CPtr, vaddr: u64, rights: u64, attrs: u64) -> Result<()> {
    // seL4 libsel4 defaults VMAttributes to the arch default when callers pass
    // 0 (`seL4_ARM_Default_VMAttributes = 3` on aarch64: Cacheable|Parity).
    #[cfg(target_arch = "aarch64")]
    let attrs = if attrs == 0 { 3 } else { attrs };
    invoke(frame, page_map_label(), &[vaddr, rights, attrs], &[vspace])
}
/// `Page_Unmap` on a frame capability.
pub unsafe fn frame_unmap(frame: CPtr) -> Result<()> {
    invoke(frame, page_unmap_label(), &[], &[])
}
/// `Page_GetAddress`: physical address of a frame.
pub unsafe fn frame_get_address(frame: CPtr) -> Result<u64> {
    invoke_ret1(frame, page_getaddr_label(), &[], &[])
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn page_map_label() -> u32 { arch_labels::INV_X86PAGEMAP }
#[cfg(target_arch = "aarch64")]
pub(crate) fn page_map_label() -> u32 { arch_labels::INV_ARMPAGEMAP }
#[cfg(target_arch = "riscv64")]
pub(crate) fn page_map_label() -> u32 { arch_labels::INV_RISCVPAGEMAP }
#[cfg(target_arch = "x86_64")]
pub(crate) fn page_unmap_label() -> u32 { arch_labels::INV_X86PAGEUNMAP }
#[cfg(target_arch = "aarch64")]
pub(crate) fn page_unmap_label() -> u32 { arch_labels::INV_ARMPAGEUNMAP }
#[cfg(target_arch = "riscv64")]
pub(crate) fn page_unmap_label() -> u32 { arch_labels::INV_RISCVPAGEUNMAP }
#[cfg(target_arch = "x86_64")]
pub(crate) fn page_getaddr_label() -> u32 { arch_labels::INV_X86PAGEGETADDRESS }
#[cfg(target_arch = "aarch64")]
pub(crate) fn page_getaddr_label() -> u32 { arch_labels::INV_ARMPAGEGETADDRESS }
#[cfg(target_arch = "riscv64")]
pub(crate) fn page_getaddr_label() -> u32 { arch_labels::INV_RISCVPAGEGETADDRESS }

/// `ASIDPool_Assign(vspace)`: assign an ASID from the pool (`pool` cap) to the
/// VSpace root cap in the supplied slot; the kernel writes the updated
/// (mapped) cap back into that slot (seL4 `performASIDPoolInvocation`).
pub unsafe fn asid_pool_assign(pool: CPtr, vspace: CPtr) -> Result<()> {
    #[cfg(target_arch = "x86_64")]
    let label = arch_labels::INV_X86ASIDPOOLASSIGN;
    #[cfg(target_arch = "aarch64")]
    let label = arch_labels::INV_ARMASIDPOOLASSIGN;
    #[cfg(target_arch = "riscv64")]
    let label = arch_labels::INV_RISCVASIDPOOLASSIGN;
    invoke(pool, label, &[], &[vspace])
}

/// `seL4_VMEnter(eip, ppc, int_info)`: enter the guest bound to the current
/// thread's VCPU; returns the raw reply MessageInfo (label 0 = notification,
/// 1 = VM exit/fault) and message registers per libsel4 vmenter.h.
#[cfg(target_arch = "x86_64")]
pub unsafe fn vm_enter(eip: u64, ppc: u64, int_info: u64) -> SysOut {
    sys_with_words(SYS_VM_ENTER, 0, mi_new(0, 0, 0, 3), &[eip, ppc, int_info], &[], 0, 0)
}

/// The seL4 `seL4_VMEnter` result word (msgInfo label): 0 = notification,
/// 1 = VM exit/fault.
pub const SEL4_VMENTER_RESULT_NOTIF: u64 = 0;
pub const SEL4_VMENTER_RESULT_FAULT: u64 = 1;

/// `IRQControl_Get(irq, root, index, depth)`
pub unsafe fn irq_control_get(irq: u64, root: CPtr, index: u64, depth: u64) -> Result<()> {
    invoke(IRQCONTROL_SLOT, INV_IRQISSUEIRQHANDLER, &[irq, index, depth], &[root])
}

/// x86 `X86IRQIssueIRQHandlerIOAPIC`: `[index, depth, ioapic, pin, level,
/// polarity, irq]` with the destination CNode as the extra cap.
#[cfg(target_arch = "x86_64")]
pub unsafe fn irq_control_get_ioapic(
    index: u64, depth: u64, ioapic: u64, pin: u64, level: u64, polarity: u64,
    irq: u64, root: CPtr,
) -> Result<()> {
    invoke(IRQCONTROL_SLOT, arch_labels::INV_X86IRQISSUEIRQHANDLERIOAPIC,
        &[index, depth, ioapic, pin, level, polarity, irq], &[root])
}

/// x86 `X86IRQIssueIRQHandlerMSI`: `[index, depth, pci_bus, pci_dev,
/// pci_func, handle, irq]` with the destination CNode as the extra cap.
#[cfg(target_arch = "x86_64")]
pub unsafe fn irq_control_get_msi(
    index: u64, depth: u64, pci_bus: u64, pci_dev: u64, pci_func: u64,
    handle: u64, irq: u64, root: CPtr,
) -> Result<()> {
    invoke(IRQCONTROL_SLOT, arch_labels::INV_X86IRQISSUEIRQHANDLERMSI,
        &[index, depth, pci_bus, pci_dev, pci_func, handle, irq], &[root])
}

// ---- x86 VTX / EPT / IOMMU wrappers (CONFIG_VTX / CONFIG_IOMMU) ----------

/// `X86_VCPU_SetTCB(tcb)` (extra cap: TCB).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub unsafe fn vcpu_set_tcb(vcpu: CPtr, tcb: CPtr) -> Result<()> {
    #[cfg(target_arch = "x86_64")]
    let label = arch_labels::INV_X86VCPUSETTCB;
    #[cfg(target_arch = "aarch64")]
    let label = arch_labels::INV_ARMVCPUSETTCB;
    invoke(vcpu, label, &[], &[tcb])
}

/// `X86_VCPU_ReadVMCS(field)` -> value.
#[cfg(target_arch = "x86_64")]
pub unsafe fn vcpu_read_vmcs(vcpu: CPtr, field: u64) -> Result<u64> {
    invoke_ret1(vcpu, arch_labels::INV_X86VCPUREADVMCS, &[field], &[])
}

/// `X86_VCPU_WriteVMCS(field, value)`.
#[cfg(target_arch = "x86_64")]
pub unsafe fn vcpu_write_vmcs(vcpu: CPtr, field: u64, value: u64) -> Result<()> {
    invoke(vcpu, arch_labels::INV_X86VCPUWRITEVMCS, &[field, value], &[])
}

/// `X86_VCPU_WriteRegisters(rax..r15)` (15 GPRs in seL4 VCPUContext order).
#[cfg(target_arch = "x86_64")]
pub unsafe fn vcpu_write_registers(vcpu: CPtr, regs: &[u64; 15]) -> Result<()> {
    invoke(vcpu, arch_labels::INV_X86VCPUWRITEREGISTERS, regs, &[])
}

/// `X86_VCPU_EnableIOPort(low, high)` (extra cap: IOPort).
#[cfg(target_arch = "x86_64")]
pub unsafe fn vcpu_enable_ioport(vcpu: CPtr, low: u64, high: u64, port: CPtr) -> Result<()> {
    invoke(vcpu, arch_labels::INV_X86VCPUENABLEIOPORT, &[low, high], &[port])
}

/// `X86_VCPU_DisableIOPort(low, high)`.
#[cfg(target_arch = "x86_64")]
pub unsafe fn vcpu_disable_ioport(vcpu: CPtr, low: u64, high: u64) -> Result<()> {
    invoke(vcpu, arch_labels::INV_X86VCPUDISABLEIOPORT, &[low, high], &[])
}

/// `X86_VCPU_WriteMSRs(msr, value)`.
#[cfg(target_arch = "x86_64")]
pub unsafe fn vcpu_write_msrs(vcpu: CPtr, msr: u64, value: u64) -> Result<()> {
    invoke(vcpu, arch_labels::INV_X86VCPUWRITEMSRS, &[msr, value], &[])
}

/// `X86_VCPU_ReadMSR(msr)` -> value.
#[cfg(target_arch = "x86_64")]
pub unsafe fn vcpu_read_msr(vcpu: CPtr, msr: u64) -> Result<u64> {
    invoke_ret1(vcpu, arch_labels::INV_X86VCPUREADMSR, &[msr], &[])
}

/// `X86_Page_MapEPT(gpa, rights, attrs)` (extra cap: EPT PML4).
#[cfg(target_arch = "x86_64")]
pub unsafe fn frame_map_ept(frame: CPtr, ept_pml4: CPtr, gpa: u64, rights: u64, attrs: u64) -> Result<()> {
    invoke(frame, arch_labels::INV_X86PAGEMAPEPT, &[gpa, rights, attrs], &[ept_pml4])
}

/// `X86_Page_MapIO(rights, ioaddr)` (extra cap: IOSpace) for a 4 KiB Frame.
#[cfg(target_arch = "x86_64")]
pub unsafe fn frame_map_io(frame: CPtr, iospace: CPtr, rights: u64, ioaddr: u64) -> Result<()> {
    invoke(frame, arch_labels::INV_X86PAGEMAPIO, &[rights, ioaddr], &[iospace])
}

/// `X86_EPTPDPT_Map(gpa, attr)` / `X86_EPTPD_Map` / `X86_EPTPT_Map` (extra cap:
/// EPT PML4).
#[cfg(target_arch = "x86_64")]
pub unsafe fn ept_table_map(table: CPtr, ept_pml4: CPtr, level: u8, gpa: u64, attr: u64) -> Result<()> {
    let label = match level {
        1 => arch_labels::INV_X86EPTPDPTMAP,
        2 => arch_labels::INV_X86EPTPDMAP,
        _ => arch_labels::INV_X86EPTPTMAP,
    };
    invoke(table, label, &[gpa, attr], &[ept_pml4])
}

/// `X86_EPTPDPT_Unmap` / `X86_EPTPD_Unmap` / `X86_EPTPT_Unmap`.
#[cfg(target_arch = "x86_64")]
pub unsafe fn ept_table_unmap(table: CPtr, level: u8) -> Result<()> {
    let label = match level {
        1 => arch_labels::INV_X86EPTPDPTUNMAP,
        2 => arch_labels::INV_X86EPTPDUNMAP,
        _ => arch_labels::INV_X86EPTPTUNMAP,
    };
    invoke(table, label, &[], &[])
}

/// `TCB_SetEPTRoot(ept_pml4)`.
#[cfg(target_arch = "x86_64")]
pub unsafe fn tcb_set_ept_root(tcb: CPtr, ept_pml4: CPtr) -> Result<()> {
    invoke(tcb, arch_labels::INV_TCBSETEPTROOT, &[], &[ept_pml4])
}
/// `IRQHandler_SetNotification`
pub unsafe fn irq_handler_set_notification(irq_handler: CPtr, notification: CPtr) -> Result<()> {
    invoke(irq_handler, INV_IRQSETIRQHANDLER, &[], &[notification])
}
/// `IRQHandler_Clear`
pub unsafe fn irq_handler_clear(irq_handler: CPtr) -> Result<()> {
    invoke(irq_handler, INV_IRQCLEARIRQHANDLER, &[], &[])
}
/// `IRQHandler_Ack`
pub unsafe fn irq_handler_ack(irq_handler: CPtr) -> Result<()> {
    invoke(irq_handler, INV_IRQACKIRQ, &[], &[])
}

/// `SchedControl_ConfigureFlags` (MCS)
pub unsafe fn sched_control_configure_flags(
    sched_control: CPtr, sc: CPtr, budget: u64, period: u64,
    extra_refills: u64, badge: u64, flags: u64,
) -> Result<()> {
    invoke(sched_control, INV_SCHEDCONTROLCONFIGUREFLAGS,
        &[budget, period, extra_refills, badge, flags], &[sc])
}

// ---------------------------------------------------------------------------
// Convenience helpers on top of the seL4 primitives
// ---------------------------------------------------------------------------

/// Create a fresh object at `dest_slot` in the root CNode from the root
/// task's untyped region. This is a userspace convenience used by tests and
/// simple services; it always uses the first non-device untyped from BootInfo.
pub unsafe fn retype_at(dest_slot: u64, ty: u64, size_bits: u64) -> Result<()> {
    let (start, end) = bootinfo_region(BI_UNTYPED);
    let _ = end;
    let mut ut = start;
    // pick the largest non-device untyped
    let n = (end.saturating_sub(start)).min(MAX_NUM_BOOTINFO_UNTYPED_CAPS as u64) as usize;
    let mut best_bits = 0u64;
    for i in 0..n {
        let (_, bits, dev) = bootinfo_untyped_desc(i);
        if !dev && bits > best_bits { best_bits = bits; ut = start + i as u64; }
    }
    untyped_retype(ut, ty, size_bits, SELF_CNODE, 0, 0, dest_slot, 1)
}

/// Last error-free message badge (registered by an arrived message).
pub fn badge_of(info: u64) -> u64 { info }

// ---------------------------------------------------------------------------
// Runtime: console / logging / entry
// ---------------------------------------------------------------------------

/// Write a byte slice via `DebugPutChar` (base-linux uses one write(2)).
pub fn console_put(c: u8) { unsafe { debug_put_char(c) }; }
pub fn console_write(s: &[u8]) {
    #[cfg(target_os = "linux")]
    { crate::linux::console_write(s); }
    #[cfg(not(target_os = "linux"))]
    for &b in s { unsafe { debug_put_char(b) }; }
}

/// Emit a diagnostic tag. This is a runtime helper, not a kernel syscall:
/// base-linux prints the historical `[mk] ... (rdi=N)` line so test parsers
/// keep working; bare metal prints `[tag]` + hex digits via DebugPutChar.
pub fn log(tag: u64) {
    #[cfg(target_os = "linux")]
    { crate::linux::log_tag(tag); }
    #[cfg(not(target_os = "linux"))]
    {
        console_write(b"[tag] ");
        let mut started = false;
        let mut shift = 60i32;
        while shift >= 0 {
            let n = ((tag >> shift) & 0xf) as u8;
            if n != 0 { started = true; }
            if started || shift == 0 {
                let c = if n < 10 { b'0' + n } else { b'a' + n - 10 };
                unsafe { debug_put_char(c) };
            }
            shift -= 4;
        }
        unsafe { debug_put_char(b'\n') };
    }
}

/// Stop this thread. seL4 has no exit syscall: bare metal halts the debug
/// console (`DebugHalt`); base-linux terminates the host process.
pub fn exit(code: i64) -> ! {
    #[cfg(target_os = "linux")]
    {
        crate::linux::exit_host(code);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = code;
        unsafe { debug_halt() }
    }
}

/// Panic hook implementation. Not installed as `#[panic_handler]` here so
/// libraries that bring their own `#[panic_handler]` (e.g. virtio-core with
/// `freestanding`) can be linked; use `#[panic_handler]` in the binary or
/// enable the `panic-handler` feature for the default one.
pub fn panic_default(_info: &core::panic::PanicInfo) -> ! {
    console_write(b"easyrt: panic\n");
    exit(127)
}

#[cfg(feature = "panic-handler")]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! { panic_default(info) }

/// Root-task / program entry macro.
///
/// * bare metal: emits `_start` with the seL4 C prototype `(bootinfo_va)`,
///   which matches the kernel's initial register convention on all three
///   architectures (x86_64 rdi, aarch64 x0, riscv64 a0), initializes the
///   BootInfo/IPC buffer from it and calls `main`.
/// * base-linux: emits an aligned `_start` shim that initializes base-linux
///   state and calls `main`.
#[macro_export]
macro_rules! easy_entry {
    ($real:ident) => {
        #[cfg(target_os = "linux")]
        core::arch::global_asm!(
            ".global _start",
            "_start:",
            #[cfg(target_arch = "x86_64")]
            "xor rbp, rbp",
            #[cfg(target_arch = "x86_64")]
            "and rsp, -16",
            #[cfg(target_arch = "x86_64")]
            "call __easy_program_main",
            #[cfg(target_arch = "x86_64")]
            "ud2",
            #[cfg(target_arch = "aarch64")]
            "mov x29, xzr",
            #[cfg(target_arch = "aarch64")]
            "mov x9, sp",
            #[cfg(target_arch = "aarch64")]
            "and x9, x9, #-16",
            #[cfg(target_arch = "aarch64")]
            "mov sp, x9",
            #[cfg(target_arch = "aarch64")]
            "bl __easy_program_main",
            #[cfg(target_arch = "aarch64")]
            "brk #0",
            #[cfg(target_arch = "riscv64")]
            "andi sp, sp, -16",
            #[cfg(target_arch = "riscv64")]
            "call __easy_program_main",
            #[cfg(target_arch = "riscv64")]
            "ebreak",
        );
        #[cfg(target_os = "linux")]
        #[export_name = "__easy_program_main"]
        pub extern "C" fn __easy_program_main_shim() -> ! {
            unsafe {
                $crate::init_bootinfo($crate::linux::bootinfo_addr());
            }
            $real()
        }
        #[cfg(not(target_os = "linux"))]
        #[export_name = "_start"]
        pub extern "C" fn __easy_program_start_shim(bootinfo: u64) -> ! {
            unsafe { $crate::init_bootinfo(bootinfo); }
            $real()
        }
    };
}

#[cfg(not(target_os = "linux"))]
pub mod baremetal;
#[cfg(target_os = "linux")]
pub mod linux;
