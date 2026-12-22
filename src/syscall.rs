//! Architecture-independent syscall dispatch — ABI v2 (seL4/Genode-shaped).
//!
//! The top level has a small, fixed set of *core* syscalls (IPC, scheduling,
//! task lifecycle, and a single generic `INVOKE`). Every object operation
//! (TCB, VSpace, Frame, Untyped, SharedRegion, SharedPage, Device, Vcpu,
//! Cap, Notification, SchedContext) is a **capability invocation** through
//! `INVOKE`: `a0 = cap_slot | (method << 32)`, `a1..a4` = method arguments.
//! The kernel checks the capability (object kind + rights) and dispatches to
//! the method for that object — authorization is holding the cap, not a raw
//! numeric id. Adding a new object method never consumes a syscall number.
//!
//! Calling convention (5 argument registers):
//!   x86_64 : rax=num, rdi/rsi/rdx/r10/r8 = a0..a4, result in rax
//!   aarch64: x8=num,  x0..x4              = a0..a4, result in x0
//!   riscv64: a7=num,  a0..a4              = a0..a4, result in a0
//!

use crate::sched;
use crate::serial;
use crate::error::{is_err, ERR_ALIGNMENT_ERROR, ERR_DELETE_FIRST, ERR_FAILED_LOOKUP, ERR_INVALID_ARGUMENT, ERR_INVALID_CAPABILITY, ERR_INVALID_STATE, ERR_MISSING_CAPABILITY, ERR_NOT_SUPPORTED, ERR_OUT_OF_MEMORY, ERR_RANGE_ERROR, ERR_REVOKED};

// ---- ABI v2: core syscalls (1..25) -----------------------------------------
pub const SYS_LOG: u64 = 1;
pub const SYS_EXIT: u64 = 2;
pub const SYS_YIELD: u64 = 3;
pub const SYS_SLEEP: u64 = 4;
pub const SYS_SEND: u64 = 5;
pub const SYS_CALL: u64 = 7;
pub const SYS_REPLY: u64 = 8;
pub const SYS_REPLY_RECV: u64 = 9;
pub const SYS_SENDV: u64 = 10;
pub const SYS_RECVV: u64 = 11;
pub const SYS_RECVV_NB: u64 = 12;
pub const SYS_CALL_TIMEOUT: u64 = 13;
pub const SYS_NOTIFY: u64 = 15;
pub const SYS_WAIT_NOTIFY: u64 = 16;
pub const SYS_NOTIFY_TRY: u64 = 17;
pub const SYS_SELF: u64 = 18;
pub const SYS_INVOKE: u64 = 19;
pub const SYS_CONSOLE_PUT: u64 = 21;
pub const SYS_WAIT: u64 = 23;
pub const SYS_SEND_CAPS: u64 = 24;
pub const SYS_CALLV: u64 = 25;
/// ReplyRecv with TCB register write-back (L4 `reply_and_wait` + seL4
/// ReplyRecv): a0=recv_ep, a1=reply word, a2=out ptr (u64 words), a3 packs
/// want_nwords (low 16 bits) and regs_nwords (high 16 bits), a4=regs ptr
/// (0 = no register write-back). Writes the register context of the task
/// being replied to, replies to it, then blocks receiving the next message on
/// recv_ep; writes up to want_nwords into out[0..n] and the message badge
/// into out[want_nwords]. Returns the number of words received, or ERR_*.
pub const SYS_REPLY_RECV_REGS: u64 = 26;

// ---- INVOKE method numbers (per object kind; 32-bit) -----------------------
pub const CAP_M_COPY: u32 = 0x1001;
pub const CAP_M_DERIVE: u32 = 0x1003;
pub const CAP_M_REVOKE: u32 = 0x1004;
pub const CAP_M_FIND: u32 = 0x1005;
pub const CAP_M_OBJID: u32 = 0x1007;
pub const CAP_M_LAST: u32 = 0x1008;
pub const CAP_M_COUNT: u32 = 0x1009;
/// Reply through a saved one-shot Reply capability (invoked on a Reply cap).
pub const CAP_M_REPLY: u32 = 0x100a;
/// Move a capability to another slot of the caller's table (seL4 CNode_Move).
pub const CAP_M_MOVE: u32 = 0x100b;
/// Mutate a capability in place: new rights/badge (seL4 CNode_Mutate).
pub const CAP_M_MUTATE: u32 = 0x100c;
/// Atomically swap two capability slots (seL4 CNode_Rotate).
pub const CAP_M_ROTATE: u32 = 0x100d;
/// seL4 CNode_Delete: finalise the object the invoked capability refers to and
/// revoke every capability to it. Replaces the old id-addressed OBJ_DESTROY.
pub const CAP_M_DELETE: u32 = 0x100e;
/// Debug capability kind identification (seL4 DebugCapIdentify style): returns
/// a small kind tag for the capability in slot a1 (0 = empty, 1 = endpoint,
/// 2 = notification, 3 = frame, 4 = tcb, 5 = schedcontext, 6 = vspace,
/// 7 = untyped, 8 = cnode, 9 = reply, 10 = device, 11 = sharedpage/region,
/// 12 = vcpu, 13 = clock page).
pub const CAP_M_KIND: u32 = 0x1010;
/// CNode object methods (invoked on a CNode capability).
pub const CNODE_M_COPY: u32 = 10;    // (caller_src_slot, dst_slot, rights) -> 0 / ERR_*
pub const CNODE_M_MINT: u32 = 11;    // (caller_src_slot, dst_slot, rights, badge) -> 0 / ERR_*
pub const CNODE_M_GET: u32 = 12;     // (slot) -> object id / ERR_*
pub const CNODE_M_DELETE: u32 = 13;  // (slot) -> 0 / ERR_*
pub const CNODE_M_REVOKE: u32 = 14;  // (slot) -> revoked count / ERR_*
pub const CNODE_M_MOVE: u32 = 15;    // (src_slot, dst_slot) -> 0 / ERR_* (in this CNode)
pub const CNODE_M_ROTATE: u32 = 16;  // (slot_a, slot_b) -> 0 / ERR_* (in this CNode)
pub const CNODE_M_MUTATE: u32 = 17;  // (slot, rights, badge) -> 0 / ERR_* (in this CNode)

pub const TCB_M_CONFIGURE: u32 = 10;
pub const TCB_M_BIND_RUN: u32 = 11;
/// Create a thread from a configured Tcb object: (vspace cap slot, arg) -> tid.
pub const TCB_M_CREATE_THREAD: u32 = 12;
/// Suspend a task (seL4 TCB_Suspend): it stays alive, removed from queues; a
/// later TCB_TASK_START (resume) restarts it where it was.
pub const TCB_M_SUSPEND: u32 = 13;
// Capability-authority variants (invoked on a Tcb object cap): the target is
// the task bound to that Tcb object (tcb_tid), authorized by the cap itself
// (WRITE right) rather than by parentage (seL4 model).
pub const TCB_M_CAP_SET_TLS: u32 = 14;        // (tls base)
pub const TCB_M_CAP_SET_PRIORITY: u32 = 15;   // (prio)
pub const TCB_M_CAP_KILL: u32 = 16;           // ()
pub const TCB_M_CAP_START: u32 = 17;          // () resume/start a suspended task
pub const TCB_M_CAP_FAULT_EP: u32 = 18;       // (caller endpoint cap slot; u64::MAX clears)
pub const TCB_M_CAP_TIMEOUT_EP: u32 = 19;     // (caller endpoint cap slot; u64::MAX clears)
pub const TCB_M_CAP_SUSPEND: u32 = 20;        // () suspend the bound task
pub const TCB_M_CAP_GET_TLS: u32 = 21;        // () -> TLS base
pub const TCB_M_CAP_GET_PRIORITY: u32 = 22;   // () -> priority
pub const TCB_M_CAP_GET_AFFINITY: u32 = 23;   // () -> core (0xff = pooled)
pub const TCB_M_CAP_SET_AFFINITY: u32 = 24;   // (core)
pub const TCB_M_CAP_SET_SPACE: u32 = 25;      // (vspace cap slot)
/// Tcb-cap authorized seL4 TCB operations on the bound task:
pub const TCB_M_CAP_READ_REGS: u32 = 28;      // (out ptr, count) -> nwords
pub const TCB_M_CAP_WRITE_REGS: u32 = 29;     // (in ptr, count) -> nwords
pub const TCB_M_CAP_SAVE_CALLER: u32 = 30;    // () -> reply cap slot in caller
pub const TCB_M_CAP_RESUME: u32 = 31;         // () resume a parked delegated task
// NOTE: root methods live in the same 32-bit method number space as
// object-capability methods, so they must not collide with any Tcb-cap method
// (TCB_M_CAP_*). The task-lifecycle root methods are therefore in the 100..109
// block; the earlier 16..25 values collided with TCB_M_CAP_KILL..TCB_M_CAP_SET_SPACE.
pub const TCB_M_SET_PRIORITY: u32 = 61;
/// seL4 TCB_SetMCPriority / TCB_GetMCPriority (root methods on a tid).
pub const TCB_M_SET_DOMAIN: u32 = 76;  // (tid, domain)
pub const TCB_M_GET_DOMAIN: u32 = 77;  // (tid) -> domain
pub const TCB_M_SET_MCP: u32 = 72;
pub const TCB_M_GET_MCP: u32 = 73;
/// seL4 IRQControl_Get: create an IRQHandler capability for IRQ line a2.
pub const IRQ_M_GET: u32 = 74;
pub const TCB_M_SET_SCHED_CONTEXT: u32 = 62;
pub const TCB_M_TICKS_RUN: u32 = 63;
pub const TCB_M_DISABLE_FPU: u32 = 64;
/// Topology / placement mechanisms (seL4_TCB_SetAffinity + read-only queries so
/// a ring-3 scheduler policy can see the CPU topology and where it runs).
pub const TCB_M_SET_AFFINITY: u32 = 65; // (tid, cpu) pin task to core (0xff = pooled)
pub const TCB_M_CPU_COUNT: u32 = 66;    // () -> number of online cores
pub const TCB_M_CORE_ID: u32 = 67;      // () -> core the caller is running on
/// Save the one-shot reply capability of the last received Call into a new
/// first-class Reply object in the caller's cap table (seL4 TCB_SaveCaller).
pub const TCB_M_SAVE_CALLER: u32 = 68; // () -> reply cap slot / ERR_*
/// Register an Endpoint as a TCB's fault endpoint (seL4 TCB_SetFaultEndpoint).
/// seL4 TCB_SetFaultEndpoint: (tid, endpoint cap slot; u64::MAX clears). This is
/// the only fault-supervision interface (fault message badge = faulting tid).
pub const TCB_M_SET_FAULT_ENDPOINT: u32 = 69;
/// Register an Endpoint as a TCB's timeout endpoint (seL4 MCS Timeout endpoint).
pub const TCB_M_SET_TIMEOUT_ENDPOINT: u32 = 70;
/// Remaining MCS budget ticks of a task's scheduling context (diagnostic).
pub const TCB_M_SC_REMAINING: u32 = 71; // (tid) -> remaining ticks
/// Register an Endpoint as a TCB's fault endpoint (seL4 TCB_SetFaultEndpoint).
pub const TCB_M_THREAD_CREATE: u32 = 100;
pub const TCB_M_THREAD_PARK: u32 = 101;
pub const TCB_M_THREAD_UNPARK: u32 = 102;
pub const TCB_M_TASK_CREATE: u32 = 103;
pub const TCB_M_SPAWN_SUSPEND: u32 = 104;
pub const TCB_M_TASK_START: u32 = 105;
pub const TCB_M_TASK_ALIVE: u32 = 106;
pub const TCB_M_TASK_STATE: u32 = 107;
pub const TCB_M_TASK_KILL: u32 = 108;
pub const TCB_M_TASK_RESUME: u32 = 109;
pub const TCB_M_FAULT_INFO: u32 = 27;
pub const TCB_M_MAP_INTO: u32 = 34;
pub const TCB_M_SPAWN: u32 = 35;
// seL4-style minimal task/delegation mechanism (shared trap frame + handler).
pub const TCB_M_CREATE: u32 = 50;        // (vspace cap, entry, stack, arg) -> tid
pub const TCB_M_SET_TLS: u32 = 53;        // (tid, tls base)
pub const TCB_M_RESUME: u32 = 54;         // (tid) resume delegated syscall/fault
pub const TCB_M_SET_SPACE: u32 = 55;      // (tid, vspace cap) switch a task's address space
// seL4-style register access (full TrapFrame/UserContext) + TLS/exit queries.
pub const TCB_M_READ_REGS: u32 = 56;      // (tid, out ptr, count) -> nwords copied
pub const TCB_M_WRITE_REGS: u32 = 57;     // (tid, in ptr, count) -> nwords written
pub const TCB_M_GET_TLS: u32 = 58;        // (tid) -> tls base / ERR_*
pub const TCB_M_SET_DELEGATE: u32 = 75;  // (tid, on) route syscalls to fault endpoint
pub const TCB_M_TASK_EXIT_CODE: u32 = 59; // (tid) -> exit code / ERR_* if alive

pub const VSPACE_M_MAP: u32 = 10;      // (frame cap, va, rights)
pub const VSPACE_M_UNMAP: u32 = 11;    // (va)
pub const VSPACE_M_PROTECT: u32 = 12;  // (va, rights)
pub const VSPACE_M_UNMAP_FRAME: u32 = 13; // (frame cap)
/// Explicit huge-page split: split the 2 MiB/1 GiB leaf covering `va` into
/// 512 smaller mappings (4 KiB pages / 2 MiB blocks), preserving backing and
/// permissions. No implicit splitting happens anywhere else (seL4-style).
pub const VSPACE_M_SPLIT: u32 = 14;       // (va) -> 1 ok / 0 fail
/// Batch map (mechanism batching, like batched Untyped_Retype): a1 = user ptr
/// to an array of u64 Frame cap slots (4 KiB frames), a2 = start VA, a3 = map
/// rights, a4 = count (1..=64). All Frame caps must cover the requested rights
/// (no amplification) and the batch is all-or-nothing. Consecutive frames map
/// at va + i*4 KiB with ONE TLB notification for the batch. Returns the number
/// of pages mapped, or ERR_* on bad args / rights refusal.
pub const VSPACE_M_MAP_RANGE: u32 = 15;
/// Batch unmap: a1 = start VA, a2 = count (1..=4096) of consecutive 4 KiB
/// pages. Drops Frame refs and performs ONE synchronous TLB shootdown for the
/// whole range. Returns the number of pages unmapped.
pub const VSPACE_M_UNMAP_RANGE: u32 = 16;
/// Batch protect: a1 = start VA, a2 = count (1..=4096) of consecutive 4 KiB
/// pages, a3 = new rights. ONE synchronous TLB shootdown for the range; pages
/// that are not mapped are skipped. Returns the number of pages changed.
pub const VSPACE_M_PROTECT_RANGE: u32 = 17;
/// Query a VSpace's paging structure: (level 0..3, vaddr) -> physical address
/// of the page-table page at that level covering vaddr, or ERR_FAILED_LOOKUP when the
/// table does not exist (or a huge leaf stops the walk). This is the
/// VSpace/PageTable split hook: ring 3 can locate the lower tables the kernel
/// built (seL4 PageTable_Map/Unmap work through PageTable capabilities).
pub const VSPACE_M_PT_AT: u32 = 18;
/// Mint a PageTable capability for an existing lower table of this VSpace at
/// `level` covering `vaddr` (the table is borrowed: destroying the cap does
/// not free the VSpace's page). Requires READ on the VSpace and GRANT to hand
/// the cap on.
pub const VSPACE_M_PT_CAP: u32 = 19;
/// Put the VSpace in explicit-pagetable mode (a1=1) or back to implicit (a1=0).
/// In explicit mode VSpace_Map refuses to allocate intermediate tables: ring 3
/// must build them with PageTable objects (VSPACE_M_ATTACH_PT / PT_M_*).
pub const VSPACE_M_EXPLICIT: u32 = 20;
/// Install a PageTable capability's page into this VSpace's paging structure
/// at (level 1..3, vaddr). Parent tables must already exist. The VSpace keeps
/// owning the page (the PageTable object is borrowed), so destroying the
/// PageTable cap does not free it while the VSpace is alive.
pub const VSPACE_M_ATTACH_PT: u32 = 21;
pub const FRAME_M_MAP: u32 = 10;
pub const FRAME_M_UNMAP: u32 = 11;
pub const UNTYPED_M_RETYPE: u32 = 10;
pub const UNTYPED_M_SPLIT: u32 = 11;
/// Revoke every object retyped from this untyped (seL4 Untyped_Revoke).
pub const UNTYPED_M_REVOKE: u32 = 13;
pub const SC_M_CONFIGURE: u32 = 10;
/// Bind this SchedContext to a TCB/task (seL4 SchedContext_Bind): one SC per thread.
pub const SC_M_BIND: u32 = 11;      // (tid) -> 0 / ERR_*
/// Unbind this SchedContext from its thread (seL4 SchedContext_Unbind).
pub const SC_M_UNBIND: u32 = 12;
/// Append a (budget, period) refill to this SC's refill list (seL4 MCS refill
/// list); refused once bound or when the list is full.
pub const SC_M_ADD_REFILL: u32 = 13;
pub const REGION_M_MAP: u32 = 10;
pub const REGION_M_PHYS: u32 = 11;
pub const REGION_M_FRAME: u32 = 12;
pub const REGION_M_PAGES: u32 = 13;
pub const REGION_M_CREATE: u32 = 14;
pub const PAGE_M_MAP: u32 = 10;
pub const PAGE_M_PHYS: u32 = 11;
pub const DEVICE_M_MAP: u32 = 10;
pub const DEVICE_M_PLATFORM: u32 = 11;
/// Device capability: query the device's platform IRQ line (GSI / GIC INTID /
/// PLIC source) so a ring-3 driver can request the matching IRQHandler cap.
pub const DEVICE_M_IRQ: u32 = 12;
/// Bind a Notification to a TCB (seL4 Notification_Bind): signalling wakes it.
pub const NOTIF_M_BIND_TCB: u32 = 11;
/// IRQHandler capability methods (seL4 IRQHandler_*):
pub const IRQ_H_BIND_NOTIFICATION: u32 = 10; // (caller's Notification cap slot)
pub const IRQ_H_UNBIND: u32 = 11;            // (caller's Notification cap slot)
/// Endpoint capability methods (seL4 Endpoint_*): non-blocking send, cancel
/// badged sends, yield-to.
pub const EP_M_NB_SEND: u32 = 10;
pub const EP_M_CANCEL_BADGED_SENDS: u32 = 11;
pub const EP_M_YIELD_TO: u32 = 12;
pub const VCPU_M_CREATE: u32 = 10;
pub const VCPU_M_VMWRITE: u32 = 11;
pub const VCPU_M_VMREAD: u32 = 12;
pub const VCPU_M_RUN: u32 = 13;
pub const VCPU_M_EXITINFO: u32 = 14;
pub const VCPU_M_CAPMSR: u32 = 15;
pub const VCPU_M_SETESI: u32 = 16;
pub const VCPU_M_GETGPR: u32 = 17;
pub const VCPU_M_SETGPR: u32 = 18;
pub const VCPU_M_TRAPIO: u32 = 19;
pub const VCPU_M_MSR_PASSTHRU: u32 = 20;
pub const VCPU_M_SETMSRSHADOW: u32 = 21;
pub const VCPU_M_FAULT_GPA: u32 = 22;
pub const VCPU_M_SET_EPT: u32 = 26;
pub const VCPU_M_GET_EPT: u32 = 27;
pub const IOMMU_M_MAP: u32 = 10;
pub const IOMMU_M_UNMAP: u32 = 11;
pub const IOMMU_M_TRANSLATE: u32 = 12;
/// Attach a PCI requester id (bus<<8|dev<<3|fn) to this DMA domain: builds the
/// VT-d root/context entries pointing at the domain's second-level page table.
pub const IOMMU_M_ATTACH: u32 = 13;
/// Query the context entry for a requester id: returns
/// `(present ? 1 : 0) | (s2_root << 1) | (aw << 57)` or ERR_FAILED_LOOKUP.
pub const IOMMU_M_CONTEXT: u32 = 14;
/// Program the platform IOMMU unit (from ACPI DMAR) with this domain's root
/// table (returns 1 if a unit was programmed, 0 if no unit / not supported).
pub const IOMMU_M_PLATFORM: u32 = 15;
pub const PT_M_LEVEL: u32 = 10;
pub const PT_M_PHYS: u32 = 11;
pub const PT_M_MAP: u32 = 12;
pub const PT_M_UNMAP: u32 = 13;
pub const PT_M_ENTRY: u32 = 14;
pub const PT_M_INSTALL: u32 = 15;
pub const PT_M_SETLEVEL: u32 = 16;
pub const EPT_M_MAP: u32 = 10;
pub const EPT_M_UNMAP: u32 = 11;
pub const EPT_M_TRANSLATE: u32 = 12;
pub const VCPU_M_SET_TCB: u32 = 23;
pub const VCPU_M_GET_TCB: u32 = 24;
pub const VCPU_M_INJECT_IRQ: u32 = 25;
pub const OBJ_M_MSR: u32 = 43;

// ---- Internal operation codes (dispatch targets of core syscalls + INVOKE) ----
pub const OP_LOG: u64 = 1;
pub const OP_EXIT: u64 = 2;
pub const OP_SEND: u64 = 10;
pub const OP_SENDV: u64 = 55;
pub const OP_RECVV: u64 = 56;
pub const OP_RECVV_NB: u64 = 103;
pub const OP_VCPU_FAULT_GPA: u64 = 216;
pub const OP_IOMMU_MAP: u64 = 228;
pub const OP_IOMMU_UNMAP: u64 = 229;
pub const OP_IOMMU_TRANSLATE: u64 = 230;
pub const OP_PT_LEVEL: u64 = 234;
pub const OP_PT_PHYS: u64 = 235;
pub const OP_PT_MAP: u64 = 236;
pub const OP_PT_UNMAP: u64 = 237;
pub const OP_PT_ENTRY: u64 = 238;
pub const OP_PT_INSTALL: u64 = 239;
pub const OP_PT_SETLEVEL: u64 = 240;
pub const OP_IOMMU_ATTACH: u64 = 231;
pub const OP_IOMMU_CONTEXT: u64 = 232;
pub const OP_IOMMU_PLATFORM: u64 = 233;
pub const OP_VCPU_SET_EPT: u64 = 223;
pub const OP_VCPU_GET_EPT: u64 = 224;
pub const OP_EPT_MAP: u64 = 225;
pub const OP_EPT_UNMAP: u64 = 226;
pub const OP_EPT_TRANSLATE: u64 = 227;
pub const OP_VCPU_SET_TCB: u64 = 220;
pub const OP_VCPU_GET_TCB: u64 = 221;
pub const OP_VCPU_INJECT_IRQ: u64 = 222;
pub const OP_VCPU_CREATE: u64 = 104;
pub const OP_VCPU_VMWRITE: u64 = 105;
pub const OP_VCPU_VMREAD: u64 = 106;
pub const OP_VCPU_RUN: u64 = 107;
pub const OP_VCPU_EXITINFO: u64 = 108;
pub const OP_VCPU_CAPMSR: u64 = 109;
pub const OP_VCPU_SETESI: u64 = 110;
pub const OP_VCPU_GETGPR: u64 = 111;
pub const OP_VCPU_SETGPR: u64 = 112;
pub const OP_MSR: u64 = 113;
pub const OP_VCPU_TRAPIO: u64 = 114;
pub const OP_CALL: u64 = 58;
pub const OP_CALLV: u64 = 59;
pub const OP_SELF: u64 = 98;
pub const OP_UNMAP_FRAME: u64 = 99;
pub const OP_VSPACE_MAP: u64 = 100;
pub const OP_VSPACE_UNMAP: u64 = 101;
pub const OP_UNTYPED_SPLIT: u64 = 102;
pub const OP_CAP_COUNT: u64 = 22;
pub const OP_SHARED_MAP: u64 = 24;
pub const OP_CONSOLE_PUT: u64 = 28;
pub const OP_CAP_FIND: u64 = 32;
pub const OP_CAP_LAST: u64 = 33;
pub const OP_SEND_CAPS: u64 = 34;
pub const OP_DEVICE_MAP: u64 = 40;
pub const OP_SHARED_PHYS: u64 = 41;
pub const OP_PLATFORM_DEVICE: u64 = 42;
pub const OP_DEVICE_IRQ: u64 = 43;
pub const OP_SPAWN: u64 = 50;
pub const OP_WAIT: u64 = 51;
pub const OP_YIELD: u64 = 52;
pub const OP_SLEEP: u64 = 53;
pub const OP_REGION_CREATE: u64 = 60;
pub const OP_REGION_MAP: u64 = 61;
pub const OP_REGION_PHYS: u64 = 62;
pub const OP_REGION_FRAME: u64 = 63;
pub const OP_REGION_PAGES: u64 = 64;
pub const OP_NOTIFY: u64 = 70;
pub const OP_WAIT_NOTIFY: u64 = 71;
pub const OP_CAP_DERIVE: u64 = 73;
pub const OP_CAP_REVOKE: u64 = 74;
pub const OP_CAP_COPY: u64 = 75;
pub const OP_TASK_CREATE: u64 = 80;
pub const OP_THREAD_CREATE: u64 = 115;
pub const OP_THREAD_PARK: u64 = 116;
pub const OP_THREAD_UNPARK: u64 = 117;
pub const OP_VCPU_MSR_PASSTHRU: u64 = 118;
pub const OP_VCPU_SETMSRSHADOW: u64 = 119;
pub const OP_CALL_TIMEOUT: u64 = 120;
pub const OP_TASK_ALIVE: u64 = 122;
pub const OP_NOTIFY_TRY: u64 = 123;
pub const OP_TASK_STATE: u64 = 124;
pub const OP_TCB_SET_DELEGATE: u64 = 211;
pub const OP_SPAWN_SUSPEND: u64 = 125;
pub const OP_TASK_START: u64 = 126;
pub const OP_FAULT_INFO: u64 = 82;
pub const OP_TASK_KILL: u64 = 83;
pub const OP_TASK_RESUME: u64 = 84;
pub const OP_MAP_INTO: u64 = 85;
pub const OP_CAP_OBJID: u64 = 86;
pub const OP_SET_PRIORITY: u64 = 88;
pub const OP_REPLY: u64 = 89;
pub const OP_REPLY_RECV: u64 = 66;
pub const OP_REPLY_RECV_REGS: u64 = 215;
pub const OP_DISABLE_FPU: u64 = 67;
pub const OP_UNTYPED_RETYPE: u64 = 91;
pub const OP_MAP_FRAME: u64 = 92;
pub const OP_SET_SCHED_CONTEXT: u64 = 93;
pub const OP_TICKS_RUN: u64 = 94;
pub const OP_TCB_CONFIGURE: u64 = 95;
pub const OP_SC_CONFIGURE: u64 = 96;
pub const OP_TCB_BIND_RUN: u64 = 97;
pub const OP_TCB_CREATE: u64 = 140;
pub const OP_TCB_SET_TLS: u64 = 143;
pub const OP_TCB_RESUME: u64 = 144;
pub const OP_TCB_SET_SPACE: u64 = 145;
pub const OP_VSPACE_PROTECT: u64 = 146;
pub const OP_VSPACE_UNMAP_FRAME: u64 = 147;
pub const OP_VSPACE_MAP_RANGE: u64 = 212;
pub const OP_VSPACE_UNMAP_RANGE: u64 = 213;
pub const OP_VSPACE_PROTECT_RANGE: u64 = 214;
pub const OP_VSPACE_PT_AT: u64 = 241;
pub const OP_VSPACE_PT_CAP: u64 = 242;
pub const OP_VSPACE_EXPLICIT: u64 = 243;
pub const OP_VSPACE_ATTACH_PT: u64 = 244;
pub const OP_TCB_READ_REGS: u64 = 148;
pub const OP_TCB_WRITE_REGS: u64 = 149;
pub const OP_TCB_GET_TLS: u64 = 150;
pub const OP_TCB_TASK_EXIT_CODE: u64 = 151;
/// seL4 ReplyRecv analogue for the trap-frame delegation protocol: resume a
/// parked client and block the server on its handler notification in ONE invoke
/// (removes a scheduler round-trip per delegated syscall).
pub const OP_VSPACE_SPLIT: u64 = 153;
pub const OP_SET_AFFINITY: u64 = 154;
pub const OP_CPU_COUNT: u64 = 155;
pub const OP_CORE_ID: u64 = 156;
pub const OP_SAVE_CALLER: u64 = 157;
pub const OP_REPLY_CAP: u64 = 158;
pub const OP_SET_FAULT_ENDPOINT: u64 = 159;
pub const OP_EP_NB_SEND: u64 = 160;
pub const OP_EP_CANCEL_BADGED_SENDS: u64 = 161;
pub const OP_EP_YIELD_TO: u64 = 162;
pub const OP_NOTIF_BIND_TCB: u64 = 163;
pub const OP_CAP_DELETE: u64 = 210;
pub const OP_CAP_MOVE: u64 = 164;
pub const OP_CAP_MUTATE: u64 = 165;
pub const OP_CAP_ROTATE: u64 = 166;
pub const OP_SC_BIND: u64 = 168;
pub const OP_SC_UNBIND: u64 = 169;
pub const OP_CNODE_COPY: u64 = 170;
pub const OP_CNODE_MINT: u64 = 171;
pub const OP_CNODE_GET: u64 = 172;
pub const OP_CNODE_DELETE: u64 = 173;
pub const OP_CNODE_REVOKE: u64 = 174;
pub const OP_CNODE_MOVE: u64 = 199;
pub const OP_CNODE_ROTATE: u64 = 200;
pub const OP_CNODE_MUTATE: u64 = 201;
pub const OP_TCB_CREATE_THREAD: u64 = 175;
pub const OP_TASK_SUSPEND: u64 = 176;
pub const OP_TCB_CAP_SET_TLS: u64 = 177;
pub const OP_TCB_CAP_SET_PRIORITY: u64 = 178;
pub const OP_TCB_CAP_KILL: u64 = 179;
pub const OP_TCB_CAP_START: u64 = 180;
pub const OP_TCB_CAP_FAULT_EP: u64 = 181;
pub const OP_TCB_CAP_TIMEOUT_EP: u64 = 182;
pub const OP_TCB_CAP_SUSPEND: u64 = 183;
pub const OP_TCB_CAP_GET_TLS: u64 = 187;
pub const OP_TCB_CAP_GET_PRIORITY: u64 = 188;
pub const OP_TCB_CAP_GET_AFFINITY: u64 = 189;
pub const OP_TCB_CAP_SET_AFFINITY: u64 = 190;
pub const OP_CAP_KIND: u64 = 191;
pub const OP_TCB_CAP_SET_SPACE: u64 = 192;
pub const OP_TCB_CAP_READ_REGS: u64 = 195;
pub const OP_TCB_CAP_WRITE_REGS: u64 = 196;
pub const OP_TCB_CAP_SAVE_CALLER: u64 = 197;
pub const OP_TCB_CAP_RESUME: u64 = 198;
pub const OP_SET_MCP: u64 = 202;
pub const OP_GET_MCP: u64 = 203;
pub const OP_SET_DOMAIN: u64 = 217;
pub const OP_GET_DOMAIN: u64 = 218;
pub const OP_DOMAIN_SCHEDULE: u64 = 219;
pub const OP_IRQ_HANDLER_GET: u64 = 204;
pub const OP_IRQ_BIND_NOTIF: u64 = 205;
pub const OP_IRQ_UNBIND_NOTIF: u64 = 206;
pub const OP_UNTYPED_REVOKE: u64 = 184;
pub const OP_SC_ADD_REFILL: u64 = 185;
pub const OP_TCB_SC_REMAINING: u64 = 186;
pub const OP_SET_TIMEOUT_ENDPOINT: u64 = 167;

/// Per-CPU syscall counts (plain, lock-free).
pub static mut SYSCALLS_PERCPU: [u64; crate::smp::MAX_CPUS] = [0; crate::smp::MAX_CPUS];
#[inline]
pub fn bump_syscall() {
    let me = crate::smp::this_cpu() & (crate::smp::MAX_CPUS - 1);
    unsafe { SYSCALLS_PERCPU[me] = SYSCALLS_PERCPU[me].wrapping_add(1); }
}
pub fn syscall_count() -> u64 {
    let mut n = 0u64;
    for i in 0..crate::smp::MAX_CPUS { unsafe { n = n.wrapping_add(SYSCALLS_PERCPU[i]); } }
    n
}

/// Copy `len` bytes from task `tid`'s user virtual address `uva` into a fresh
/// kernel buffer. The kernel NEVER dereferences a user VA directly: it walks
/// the task's page tables and requires every byte to be a USER-accessible
/// mapping (supervisor-only pages are refused), so a bad pointer produces a
/// clean error instead of a kernel-mode page fault. Works identically on all
/// three architectures.
fn copy_user_into(tid: usize, uva: u64, len: usize) -> Option<alloc::vec::Vec<u8>> {
    // User address-space root of the target task (shared_vspace threads share
    // the owner's CR3, so every task has a valid cr3).
    let cr3 = crate::sched::task_run_info(tid).0;
    if cr3 == 0 { return None; }
    // Reject wraps and the non-canonical user range.
    let end = uva.checked_add(len as u64)?;
    if uva < crate::user::USER_BASE || end > u64::MAX {
        // allow low user mappings? all user images live >= USER_BASE.
        return None;
    }
    let mut out = alloc::vec::Vec::with_capacity(len);
    let mut off = 0usize;
    while off < len {
        let va = uva + off as u64;
        let pa = crate::arch::probe_user_paddr(cr3, va, false)?;
        let page_off = (va & 0xfff) as usize;
        let chunk = core::cmp::min(0x1000 - page_off, len - off);
        for k in 0..chunk {
            out.push(unsafe { core::ptr::read_volatile((pa as usize + k) as *const u8) });
        }
        off += chunk;
    }
    Some(out)
}

/// Write `data` into `tid`'s address space at user VA `uva`, walking the page
/// tables and requiring every byte to be a writable USER mapping. Returns false
/// on any unmapped/read-only/foreign pointer.
fn copy_user_out(tid: usize, uva: u64, data: &[u8]) -> bool {
    let cr3 = crate::sched::task_run_info(tid).0;
    if cr3 == 0 { return false; }
    if data.is_empty() { return true; }
    if uva < crate::user::USER_BASE || uva.checked_add(data.len() as u64).is_none() { return false; }
    let mut off = 0usize;
    while off < data.len() {
        let va = uva + off as u64;
        let pa = match crate::arch::probe_user_paddr(cr3, va, true) { Some(p) => p, None => return false };
        let page_off = (va & 0xfff) as usize;
        let chunk = core::cmp::min(0x1000 - page_off, data.len() - off);
        for k in 0..chunk {
            unsafe { core::ptr::write_volatile((pa as usize + k) as *mut u8, data[off + k]); }
        }
        off += chunk;
    }
    true
}

/// Read `count` u64 words from `tid`'s user pointer `uva` through its page
/// tables. Returns false if any byte is not a readable USER mapping (out is
/// left unchanged in that case). Cross-arch: never dereferences the user VA.
///
/// A word that does not cross a page boundary is fetched with ONE page-table
/// probe (the probe returns the byte-exact physical address), instead of one
/// probe per byte (the register read/write paths copy 22 words at a time).
fn read_user_words(tid: usize, uva: u64, count: usize, out: &mut [u64]) -> bool {
    if count == 0 { return true; }
    let cr3 = crate::sched::task_run_info(tid).0;
    if cr3 == 0 { return false; }
    if uva < crate::user::USER_BASE || count > out.len() { return false; }
    if uva.checked_add((count as u64) * 8).is_none() { return false; }
    let mut cached_page = u64::MAX; // virtual page base
    let mut cached_phys = 0u64;     // matching physical page base
    for i in 0..count {
        let va = uva + (i as u64) * 8;
        let page = va & !0xfff;
        let mut v = 0u64;
        if (va & 0xfff) <= 0xff8 {
            if page != cached_page {
                let pa = match crate::arch::probe_user_paddr(cr3, va, false) { Some(p) => p, None => return false };
                cached_page = page;
                cached_phys = pa & !0xfff;
            }
            let pa = cached_phys + (va & 0xfff);
            unsafe {
                let src = pa as *const u8;
                for b in 0..8usize {
                    v |= (core::ptr::read_volatile(src.add(b)) as u64) << (b * 8);
                }
            }
        } else {
            for b in 0..8u64 {
                let pb = match crate::arch::probe_user_paddr(cr3, va + b, false) { Some(p) => p, None => return false };
                let byte = unsafe { core::ptr::read_volatile(pb as *const u8) };
                v |= (byte as u64) << (b * 8);
            }
        }
        out[i] = v;
    }
    true
}

/// Write `count` u64 words to `tid`'s user pointer `uva` through its page
/// tables. Returns false if any byte is not a writable USER mapping.
fn write_user_words(tid: usize, uva: u64, words: &[u64], count: usize) -> bool {
    if count == 0 { return true; }
    let cr3 = crate::sched::task_run_info(tid).0;
    if cr3 == 0 { return false; }
    let n = count.min(words.len());
    if uva < crate::user::USER_BASE || uva.checked_add((n as u64) * 8).is_none() { return false; }
    let mut cached_page = u64::MAX;
    let mut cached_phys = 0u64;
    for i in 0..n {
        let va = uva + (i as u64) * 8;
        let page = va & !0xfff;
        let w = words[i];
        if (va & 0xfff) <= 0xff8 {
            if page != cached_page {
                let pa = match crate::arch::probe_user_paddr(cr3, va, true) { Some(p) => p, None => return false };
                cached_page = page;
                cached_phys = pa & !0xfff;
            }
            let pa = cached_phys + (va & 0xfff);
            unsafe {
                let dst = pa as *mut u8;
                for b in 0..8usize {
                    core::ptr::write_volatile(dst.add(b), (w >> (b * 8)) as u8);
                }
            }
        } else {
            for b in 0..8u64 {
                let pb = match crate::arch::probe_user_paddr(cr3, va + b, true) { Some(p) => p, None => return false };
                unsafe { core::ptr::write_volatile(pb as *mut u8, (w >> (b * 8)) as u8); }
            }
        }
    }
    true
}


// ---- Unix-syscall delegation (issue #4, option A) -------------------------

/// Per-CPU syscall counts (plain, lock-free): each core increments ONLY its own
/// slot, so no atomic RMW / lock prefix is needed on the syscall hot path (the
/// global `SYSCALLS` atomic's `lock xadd` cost ~10-25 cycles/syscall). Read via
/// `syscall_count()`, which sums the slots.

/// May `caller` perform a task-CONTROL action (kill/resume/map/regs/...) on
/// `target`?
///
/// Two authorities (mirroring seL4's capability model while keeping the
/// root-task spawn convention):
///  1. **Tcb capability** — the caller holds a capability to the Tcb object
///     bound to `target` with WRITE (seL4 TCB authority). This makes task
///     control capability-based: handing a Tcb cap delegates control, and a
///     cap without WRITE only observes.
///  2. **Parentage** — `target`'s direct parent (the spawner) may always
///     control its own child, so a process tree can supervise its children
///     without needing a Tcb object for each (the root/init convention).
///
/// A foreign zone that has neither is denied (cross-zone isolation).
#[inline]
fn may_control(caller: usize, target: usize) -> bool {
    if target == 0 || target >= crate::sched::MAX_TASKS { return false; }
    if caller == target { return true; }
    let t = crate::sched::task_ref(target);
    if t.parent as usize == caller { return true; }
    // Tcb capability authority: a WRITE Tcb cap bound to `target`.
    let caps = & { sched::task_mut_ref(caller) }.caps;
    let cap = caps.capacity();
    for slot in 0..cap {
        if let Some(c) = caps.get(slot) {
            if !c.rights.contains(crate::cap::Rights::WRITE) { continue; }
            if let crate::cap::ObjKind::Tcb(obj_id) = c.kind {
                if crate::object::tcb_bound_tid(obj_id) == target as i16 {
                    return true;
                }
            }
        }
    }
    false
}

/// True if `caller` controls `target` through a WRITE Tcb capability (not
/// parentage). Used by tests to prove cap-based delegation.
#[inline]
fn tcb_cap_controls(caller: usize, target: usize) -> bool {
    if target == 0 || target >= crate::sched::MAX_TASKS { return false; }
    let caps = & { sched::task_mut_ref(caller) }.caps;
    let cap = caps.capacity();
    for slot in 0..cap {
        if let Some(c) = caps.get(slot) {
            if !c.rights.contains(crate::cap::Rights::WRITE) { continue; }
            if let crate::cap::ObjKind::Tcb(obj_id) = c.kind {
                if crate::object::tcb_bound_tid(obj_id) == target as i16 {
                    return true;
                }
            }
        }
    }
    false
}

/// ABI v2 top-level dispatch: 25 core syscalls + `INVOKE`.
pub fn dispatch(num: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> u64 {
    bump_syscall();
    let tid = sched::cur_tid();
    match num {
        SYS_LOG => op(tid, OP_LOG, a0, a1, a2, a3, a4),
        SYS_EXIT => op(tid, OP_EXIT, a0, a1, a2, a3, a4),
        SYS_YIELD => op(tid, OP_YIELD, a0, a1, a2, a3, a4),
        SYS_SLEEP => op(tid, OP_SLEEP, a0, a1, a2, a3, a4),
        SYS_SEND => op(tid, OP_SEND, a0, a1, a2, a3, a4),
        SYS_CALL => op(tid, OP_CALL, a0, a1, a2, a3, a4),
        SYS_REPLY => op(tid, OP_REPLY, a0, a1, a2, a3, a4),
        SYS_REPLY_RECV => op(tid, OP_REPLY_RECV, a0, a1, a2, a3, a4),
        SYS_REPLY_RECV_REGS => op(tid, OP_REPLY_RECV_REGS, a0, a1, a2, a3, a4),
        SYS_SENDV => op(tid, OP_SENDV, a0, a1, a2, a3, a4),
        SYS_RECVV => op(tid, OP_RECVV, a0, a1, a2, a3, a4),
        SYS_RECVV_NB => op(tid, OP_RECVV_NB, a0, a1, a2, a3, a4),
        SYS_CALL_TIMEOUT => op(tid, OP_CALL_TIMEOUT, a0, a1, a2, a3, a4),
        SYS_NOTIFY => op(tid, OP_NOTIFY, a0, a1, a2, a3, a4),
        SYS_WAIT_NOTIFY => op(tid, OP_WAIT_NOTIFY, a0, a1, a2, a3, a4),
        SYS_NOTIFY_TRY => op(tid, OP_NOTIFY_TRY, a0, a1, a2, a3, a4),
        SYS_SELF => op(tid, OP_SELF, a0, a1, a2, a3, a4),
        SYS_CONSOLE_PUT => op(tid, OP_CONSOLE_PUT, a0, a1, a2, a3, a4),
        SYS_WAIT => op(tid, OP_WAIT, a0, a1, a2, a3, a4),
        SYS_SEND_CAPS => op(tid, OP_SEND_CAPS, a0, a1, a2, a3, a4),
        SYS_CALLV => op(tid, OP_CALLV, a0, a1, a2, a3, a4),
        SYS_INVOKE => invoke(tid, a0, a1, a2, a3, a4),
        n => {
            serial::write_str("[mk]   unknown syscall ");
            serial::write_u32(n as u32);
            serial::write_str("\n");
            ERR_NOT_SUPPORTED
        }
    }
}

/// Capability invocation: `a0 = cap_slot | (method << 32)`, `a1..a4` args.
/// The capability at `cap_slot` selects the object kind, which selects the
/// method table (seL4 model). `cap_slot == 0xffff_ffff` addresses the caller's
/// own TCB / kernel root (task control, object creation, cap-table queries).
fn invoke(tid: usize, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> u64 {
    let raw_slot = a0 & 0xffff_ffff;
    let method = (a0 >> 32) as u32;
    // seL4 model: there is no magic "root slot". Every invocation names a real
    // capability; kernel-root methods (IRQControl_Get, platform enumeration,
    // system queries) are invoked on a `Root` capability explicitly granted at
    // boot and delegatable like any other capability.
    if raw_slot == 0xffff_ffff {
        return ERR_INVALID_CAPABILITY;
    }
    let slot = raw_slot as usize;
    let kind = match  { sched::task_mut_ref(tid).caps.get(slot) } {
        Some(c) => c.kind,
        None => return ERR_INVALID_CAPABILITY,
    };
    // Generic capability methods (valid on every capability kind).
    match method {

        CAP_M_COPY => return op(tid, OP_CAP_COPY, slot as u64, a1, a2, a3, a4),
        CAP_M_DERIVE => return op(tid, OP_CAP_DERIVE, slot as u64, a1, a2, a3, 0),
        CAP_M_REVOKE => return op(tid, OP_CAP_REVOKE, slot as u64, a1, a2, a3, 0),
        CAP_M_OBJID => return op(tid, OP_CAP_OBJID, slot as u64, a1, a2, a3, 0),
        CAP_M_REPLY => return op(tid, OP_REPLY_CAP, slot as u64, a1, a2, a3, 0),
        CAP_M_MOVE => return op(tid, OP_CAP_MOVE, slot as u64, a1, 0, 0, 0),
        CAP_M_MUTATE => return op(tid, OP_CAP_MUTATE, slot as u64, a1, a2, 0, 0),
        CAP_M_ROTATE => return op(tid, OP_CAP_ROTATE, slot as u64, a1, 0, 0, 0),
        CAP_M_DELETE => return op(tid, OP_CAP_DELETE, slot as u64, 0, 0, 0, 0),
        CAP_M_KIND => return op(tid, OP_CAP_KIND, slot as u64, a1, 0, 0, 0),
        _ => {}
    }
    match (kind, method) {
        // ---- Kernel root capability: all former root-slot methods ----
        (crate::cap::ObjKind::Root, CAP_M_FIND) => op(tid, OP_CAP_FIND, a1, a2, a3, 0, 0),
        (crate::cap::ObjKind::Root, CAP_M_LAST) => op(tid, OP_CAP_LAST, 0, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, CAP_M_COUNT) => op(tid, OP_CAP_COUNT, 0, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, OBJ_M_MSR) => op(tid, OP_MSR, a1, a2, a3, 0, 0),
        (crate::cap::ObjKind::Root, VCPU_M_CREATE) => op(tid, OP_VCPU_CREATE, 0, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, DEVICE_M_PLATFORM) => op(tid, OP_PLATFORM_DEVICE, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, REGION_M_CREATE) => op(tid, OP_REGION_CREATE, a1, a2, a3, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_THREAD_CREATE) => op(tid, OP_THREAD_CREATE, a1, a2, a3, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_THREAD_PARK) => op(tid, OP_THREAD_PARK, 0, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_THREAD_UNPARK) => op(tid, OP_THREAD_UNPARK, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_TASK_CREATE) => op(tid, OP_TASK_CREATE, a1, a2, a3, a4, 0),
        (crate::cap::ObjKind::Root, TCB_M_SPAWN_SUSPEND) => op(tid, OP_SPAWN_SUSPEND, a1, a2, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_TASK_START) => op(tid, OP_TASK_START, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_TASK_ALIVE) => op(tid, OP_TASK_ALIVE, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_TASK_STATE) => op(tid, OP_TASK_STATE, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_TASK_KILL) => op(tid, OP_TASK_KILL, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_TASK_RESUME) => op(tid, OP_TASK_RESUME, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_FAULT_INFO) => op(tid, OP_FAULT_INFO, a1, a2, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_CREATE) => op(tid, OP_TCB_CREATE, a1, a2, a3, a4, 0),
        (crate::cap::ObjKind::Root, TCB_M_SET_TLS) => op(tid, OP_TCB_SET_TLS, a1, a2, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_RESUME) => op(tid, OP_TCB_RESUME, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_SET_SPACE) => op(tid, OP_TCB_SET_SPACE, a1, a2, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_READ_REGS) => op(tid, OP_TCB_READ_REGS, a1, a2, a3, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_WRITE_REGS) => op(tid, OP_TCB_WRITE_REGS, a1, a2, a3, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_GET_TLS) => op(tid, OP_TCB_GET_TLS, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_SET_DELEGATE) => op(tid, OP_TCB_SET_DELEGATE, a1, a2, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_TASK_EXIT_CODE) => op(tid, OP_TCB_TASK_EXIT_CODE, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_MAP_INTO) => op(tid, OP_MAP_INTO, a1, a2, a3, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_SPAWN) => op(tid, OP_SPAWN, a1, a2, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_SET_PRIORITY) => op(tid, OP_SET_PRIORITY, a1, a2, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_SET_SCHED_CONTEXT) => op(tid, OP_SET_SCHED_CONTEXT, a1, a2, a3, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_TICKS_RUN) => op(tid, OP_TICKS_RUN, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_DISABLE_FPU) => op(tid, OP_DISABLE_FPU, 0, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_SET_AFFINITY) => op(tid, OP_SET_AFFINITY, a1, a2, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_CPU_COUNT) => op(tid, OP_CPU_COUNT, 0, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_CORE_ID) => op(tid, OP_CORE_ID, 0, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_SAVE_CALLER) => op(tid, OP_SAVE_CALLER, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_SET_FAULT_ENDPOINT) => op(tid, OP_SET_FAULT_ENDPOINT, a1, a2, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_SET_TIMEOUT_ENDPOINT) => op(tid, OP_SET_TIMEOUT_ENDPOINT, a1, a2, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_SC_REMAINING) => op(tid, OP_TCB_SC_REMAINING, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_SET_MCP) => op(tid, OP_SET_MCP, a1, a2, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_GET_MCP) => op(tid, OP_GET_MCP, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_SET_DOMAIN) => op(tid, OP_SET_DOMAIN, a1, a2, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_GET_DOMAIN) => op(tid, OP_GET_DOMAIN, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, 78) => op(tid, OP_DOMAIN_SCHEDULE, a1, a2, 0, 0, 0), // SCHED_DOMAIN_SCHEDULE
        (crate::cap::ObjKind::Root, IRQ_M_GET) => op(tid, OP_IRQ_HANDLER_GET, a1, 0, 0, 0, 0),
        // UNTYPED_CREATE is intentionally NOT available: all memory reaches
        // tasks solely through the boot untyped capability (split only).
        (crate::cap::ObjKind::Root, _) => unknown_method(method),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CONFIGURE) => op(tid, OP_TCB_CONFIGURE, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_BIND_RUN) => op(tid, OP_TCB_BIND_RUN, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CREATE_THREAD) => op(tid, OP_TCB_CREATE_THREAD, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_SUSPEND) => op(tid, OP_TASK_SUSPEND, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_SET_TLS) => op(tid, OP_TCB_CAP_SET_TLS, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_SET_PRIORITY) => op(tid, OP_TCB_CAP_SET_PRIORITY, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_KILL) => op(tid, OP_TCB_CAP_KILL, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_START) => op(tid, OP_TCB_CAP_START, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_FAULT_EP) => op(tid, OP_TCB_CAP_FAULT_EP, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_TIMEOUT_EP) => op(tid, OP_TCB_CAP_TIMEOUT_EP, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_SUSPEND) => op(tid, OP_TCB_CAP_SUSPEND, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_GET_TLS) => op(tid, OP_TCB_CAP_GET_TLS, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_GET_PRIORITY) => op(tid, OP_TCB_CAP_GET_PRIORITY, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_GET_AFFINITY) => op(tid, OP_TCB_CAP_GET_AFFINITY, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_SET_AFFINITY) => op(tid, OP_TCB_CAP_SET_AFFINITY, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_SET_SPACE) => op(tid, OP_TCB_CAP_SET_SPACE, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_READ_REGS) => op(tid, OP_TCB_CAP_READ_REGS, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_WRITE_REGS) => op(tid, OP_TCB_CAP_WRITE_REGS, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_SAVE_CALLER) => op(tid, OP_TCB_CAP_SAVE_CALLER, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_RESUME) => op(tid, OP_TCB_CAP_RESUME, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_MAP) => op(tid, OP_VSPACE_MAP, slot as u64, a1, a2, a3, 0),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_UNMAP) => op(tid, OP_VSPACE_UNMAP, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_PROTECT) => op(tid, OP_VSPACE_PROTECT, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_UNMAP_FRAME) => op(tid, OP_VSPACE_UNMAP_FRAME, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_SPLIT) => op(tid, OP_VSPACE_SPLIT, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_MAP_RANGE) => op(tid, OP_VSPACE_MAP_RANGE, slot as u64, a1, a2, a3, a4),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_UNMAP_RANGE) => op(tid, OP_VSPACE_UNMAP_RANGE, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_PROTECT_RANGE) => op(tid, OP_VSPACE_PROTECT_RANGE, slot as u64, a1, a2, a3, 0),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_PT_AT) => op(tid, OP_VSPACE_PT_AT, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_PT_CAP) => op(tid, OP_VSPACE_PT_CAP, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_EXPLICIT) => op(tid, OP_VSPACE_EXPLICIT, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_ATTACH_PT) => op(tid, OP_VSPACE_ATTACH_PT, slot as u64, a1, a2, a3, 0),
        (crate::cap::ObjKind::Frame(_), FRAME_M_MAP) => op(tid, OP_MAP_FRAME, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Frame(_), FRAME_M_UNMAP) => op(tid, OP_UNMAP_FRAME, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Untyped(_), UNTYPED_M_RETYPE) => op(tid, OP_UNTYPED_RETYPE, slot as u64, a1, a2, a3, a4),
        (crate::cap::ObjKind::Untyped(_), UNTYPED_M_SPLIT) => op(tid, OP_UNTYPED_SPLIT, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::Untyped(_), UNTYPED_M_REVOKE) => op(tid, OP_UNTYPED_REVOKE, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::SchedContext(_), SC_M_CONFIGURE) => op(tid, OP_SC_CONFIGURE, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::SchedContext(_), SC_M_BIND) => op(tid, OP_SC_BIND, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::SchedContext(_), SC_M_UNBIND) => op(tid, OP_SC_UNBIND, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::SchedContext(_), SC_M_ADD_REFILL) => op(tid, OP_SC_ADD_REFILL, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::SharedRegion(_), REGION_M_MAP) => op(tid, OP_REGION_MAP, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::SharedRegion(_), REGION_M_PHYS) => op(tid, OP_REGION_PHYS, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::SharedRegion(_), REGION_M_FRAME) => op(tid, OP_REGION_FRAME, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::SharedRegion(_), REGION_M_PAGES) => op(tid, OP_REGION_PAGES, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::SharedPage(_), PAGE_M_MAP) => op(tid, OP_SHARED_MAP, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::SharedPage(_), PAGE_M_PHYS) => op(tid, OP_SHARED_PHYS, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Device(_), DEVICE_M_MAP) => op(tid, OP_DEVICE_MAP, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Device(_), DEVICE_M_IRQ) => op(tid, OP_DEVICE_IRQ, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Notification(_), NOTIF_M_BIND_TCB) => op(tid, OP_NOTIF_BIND_TCB, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::IrqHandler(_), IRQ_H_BIND_NOTIFICATION) => op(tid, OP_IRQ_BIND_NOTIF, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::IrqHandler(_), IRQ_H_UNBIND) => op(tid, OP_IRQ_UNBIND_NOTIF, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Endpoint(_), EP_M_NB_SEND) => op(tid, OP_EP_NB_SEND, slot as u64, a1, a2, a3, 0),
        (crate::cap::ObjKind::Endpoint(_), EP_M_CANCEL_BADGED_SENDS) => op(tid, OP_EP_CANCEL_BADGED_SENDS, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Endpoint(_), EP_M_YIELD_TO) => op(tid, OP_EP_YIELD_TO, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::CNode(_), CNODE_M_COPY) => op(tid, OP_CNODE_COPY, slot as u64, a1, a2, a3, 0),
        (crate::cap::ObjKind::CNode(_), CNODE_M_MINT) => op(tid, OP_CNODE_MINT, slot as u64, a1, a2, a3, a4),
        (crate::cap::ObjKind::CNode(_), CNODE_M_GET) => op(tid, OP_CNODE_GET, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::CNode(_), CNODE_M_DELETE) => op(tid, OP_CNODE_DELETE, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::CNode(_), CNODE_M_REVOKE) => op(tid, OP_CNODE_REVOKE, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::CNode(_), CNODE_M_MOVE) => op(tid, OP_CNODE_MOVE, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::CNode(_), CNODE_M_ROTATE) => op(tid, OP_CNODE_ROTATE, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::CNode(_), CNODE_M_MUTATE) => op(tid, OP_CNODE_MUTATE, slot as u64, a1, a2, a3, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_VMWRITE) => op(tid, OP_VCPU_VMWRITE, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_VMREAD) => op(tid, OP_VCPU_VMREAD, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_RUN) => op(tid, OP_VCPU_RUN, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_EXITINFO) => op(tid, OP_VCPU_EXITINFO, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_CAPMSR) => op(tid, OP_VCPU_CAPMSR, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_SETESI) => op(tid, OP_VCPU_SETESI, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_GETGPR) => op(tid, OP_VCPU_GETGPR, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_SETGPR) => op(tid, OP_VCPU_SETGPR, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_TRAPIO) => op(tid, OP_VCPU_TRAPIO, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_MSR_PASSTHRU) => op(tid, OP_VCPU_MSR_PASSTHRU, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_SETMSRSHADOW) => op(tid, OP_VCPU_SETMSRSHADOW, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_FAULT_GPA) => op(tid, OP_VCPU_FAULT_GPA, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_SET_TCB) => op(tid, OP_VCPU_SET_TCB, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_GET_TCB) => op(tid, OP_VCPU_GET_TCB, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_INJECT_IRQ) => op(tid, OP_VCPU_INJECT_IRQ, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_SET_EPT) => op(tid, OP_VCPU_SET_EPT, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_GET_EPT) => op(tid, OP_VCPU_GET_EPT, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::PageTable(_), PT_M_LEVEL) => op(tid, OP_PT_LEVEL, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::PageTable(_), PT_M_PHYS) => op(tid, OP_PT_PHYS, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::PageTable(_), PT_M_MAP) => op(tid, OP_PT_MAP, slot as u64, a1, a2, a3, 0),
        (crate::cap::ObjKind::PageTable(_), PT_M_UNMAP) => op(tid, OP_PT_UNMAP, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::PageTable(_), PT_M_ENTRY) => op(tid, OP_PT_ENTRY, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::PageTable(_), PT_M_INSTALL) => op(tid, OP_PT_INSTALL, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::PageTable(_), PT_M_SETLEVEL) => op(tid, OP_PT_SETLEVEL, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Ept(_), EPT_M_MAP) => op(tid, OP_EPT_MAP, slot as u64, a1, a2, a3, a4),
        (crate::cap::ObjKind::Ept(_), EPT_M_UNMAP) => op(tid, OP_EPT_UNMAP, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Ept(_), EPT_M_TRANSLATE) => op(tid, OP_EPT_TRANSLATE, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Iommu(_), IOMMU_M_MAP) => op(tid, OP_IOMMU_MAP, slot as u64, a1, a2, a3, a4),
        (crate::cap::ObjKind::Iommu(_), IOMMU_M_UNMAP) => op(tid, OP_IOMMU_UNMAP, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Iommu(_), IOMMU_M_TRANSLATE) => op(tid, OP_IOMMU_TRANSLATE, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Iommu(_), IOMMU_M_ATTACH) => op(tid, OP_IOMMU_ATTACH, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Iommu(_), IOMMU_M_CONTEXT) => op(tid, OP_IOMMU_CONTEXT, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Iommu(_), IOMMU_M_PLATFORM) => op(tid, OP_IOMMU_PLATFORM, slot as u64, a1, 0, 0, 0),
        _ => unknown_method(method),
    }
}

/// True if the caller holds a capability referencing object `id`: in its own
/// table, or inside the capability table of any CNode object it holds.
fn caller_holds_object(tid: usize, id: u64) -> bool {
    let caps = & { sched::task_mut_ref(tid) }.caps;
    let cap = caps.capacity();
    for slot in 0..cap {
        if let Some(c) = caps.get(slot) {
            if c.kind.references(id) { return true; }
            if let crate::cap::ObjKind::CNode(cn_id) = c.kind {
                if let Some(t) = crate::object::cnode_table(cn_id) {
                    let n = t.capacity();
                    for s2 in 0..n {
                        if let Some(c2) = t.get(s2) {
                            if c2.kind.references(id) { return true; }
                        }
                    }
                }
            }
        }
    }
    false
}

fn unknown_method(m: u32) -> u64 {
    serial::write_str("[mk]   unknown invoke method ");
    serial::write_u32(m);
    serial::write_str("\n");
    ERR_NOT_SUPPORTED
}

/// Operation implementations (one arm per kernel operation).
/// Resolve a Tcb cap slot to (tcb object id, bound task tid) when the cap has
/// WRITE and the Tcb object is bound to a live task.
/// True if `caller` is the fault-endpoint handler currently servicing `target`
/// (target parked on a one-shot reply to caller). seL4 grants the fault
/// handler TCB register access through the reply capability, not parentage.
fn fault_handler_for(caller: usize, target: usize) -> bool {
    if target == 0 || target >= sched::MAX_TASKS { return false; }
    let t = sched::task_ref(target);
    t.faulting && t.call_server == caller as i16
}

fn tcb_cap_target(tid: usize, slot: u64) -> Option<(u64, usize)> {
    let c =  { sched::task_mut_ref(tid).caps.get(slot as usize) }?;
    if !c.rights.contains(crate::cap::Rights::WRITE) { return None; }
    let tcb_id = match c.kind {
        crate::cap::ObjKind::Tcb(x) => x,
        _ => return None,
    };
    let bound = crate::object::tcb_bound_tid(tcb_id);
    if bound <= 0 || (bound as usize) >= sched::MAX_TASKS { return None; }
    Some((tcb_id, bound as usize))
}

fn op(tid: usize, code: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> u64 {
    let _ = a4;
    match code {
        OP_LOG => {
            // Ring-3 diagnostic tag line ("[mk] syscall#1 log from task T
            // (rdi=tag)"). Mechanism only — the kernel keeps no marker state
            // and does not interpret tags. High-frequency trace tags are
            // filtered so the shared UART stays readable for the guest.
            let show = matches!((a0 >> 8) & 0xff, 0xDE | 0xC7 | 0xC8 | 0xDC | 0xDB | 0xDA | 0xE0 | 0xD0 | 0xE1 | 0xFA | 0xBE | 0xCC | 0xEF | 0xA0 | 0xB0 | 0xC0 | 0xC5 | 0xF0 | 0x70 | 0x61 | 0x62 | 0x63 | 0x64 | 0x71);
            if show {
                serial::write_str("[mk]   syscall#1 log from task ");
                serial::write_u32(tid as u32);
                serial::write_str(" (rdi=");
                serial::write_u64(a0);
                serial::write_str(")\n");
            }
            0
        }
        OP_EXIT => {
            serial::write_str("[mk]   task ");
            serial::write_u32(tid as u32);
            serial::write_str(" exit\n");
            sched::exit_with(a0 as i64);
        }
        OP_SEND => {
            // rdi = ep, rsi = word, rdx = cap slot to transfer (or u64::MAX)
            let ep = a0;
            let word = a1;
            let cap = if a2 == u64::MAX {
                None
            } else {
                match  { sched::task_mut_ref(tid).caps.get(a2 as usize) } {
                    Some(c) => {
                        if !c.rights.contains(crate::cap::Rights::GRANT) { return ERR_MISSING_CAPABILITY; }
                        Some(c)
                    }
                    None => None,
                }
            };
            sched::send(tid, ep, word, cap);
            0
        }
        OP_CAP_COUNT => {
            let mut n = 0u64;
            let cap = sched::task_mut_ref(tid).caps.capacity();
            for slot in 0..cap {
                if sched::task_mut_ref(tid).caps.get(slot).is_some() {
                    n += 1;
                }
            }
            n
        }
        OP_SHARED_MAP => {
            // rdi = cap slot. If that cap references a shared-page object, map its
            // physical frame into the caller's address space; return the user VA.
            let slot = a0 as usize;            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::SharedPage(id) => {
                        // Rights enforcement: the cap must grant READ to map, and
                        // WRITE to be mapped writable (a READ-only cap is mapped
                        // read-only — no privilege escalation via mapping).
                        if !c.rights.contains(crate::cap::Rights::READ) {
                            ERR_MISSING_CAPABILITY
                        } else {
                            match sched::map_shared_with_rights(tid, id, c.rights) {
                                Some(va) => va,
                                None => ERR_OUT_OF_MEMORY,
                            }
                        }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_CONSOLE_PUT => {
            // rdi = char. The minimal console primitive: emit one byte. Policy
            // (buffering, multi-client) lives in the ring-3 console server.
            crate::serial::write_byte(a0 as u8);
            0
        }
        OP_CAP_FIND => {
            // rdi = kind_tag (0=endpoint,1=sharedpage,3=region,4=notif,5=device),
            // rsi = id (u64::MAX = any object id), rdx = nth match to return (0-based).
            let tag = a0;
            let id = a1;
            let want_nth = a2 as usize;
            let any = id == u64::MAX;
            let mut found = ERR_FAILED_LOOKUP;
            let mut seen = 0usize;
            let cap = sched::task_mut_ref(tid).caps.capacity();
            for slot in 0..cap {
                if let Some(c) = sched::task_mut_ref(tid).caps.get(slot) {
                    let m = match (tag, c.kind) {
                        (0, crate::cap::ObjKind::Endpoint(x)) => any || x == id,
                        (1, crate::cap::ObjKind::SharedPage(x)) => any || x == id,
                        (3, crate::cap::ObjKind::SharedRegion(x)) => any || x == id,
                        (4, crate::cap::ObjKind::Notification(x)) => any || x == id,
                        (5, crate::cap::ObjKind::Device(x)) => any || x == id,
                        _ => false,
                    };
                    if m {
                        if seen == want_nth {
                            found = slot as u64;
                            break;
                        }
                        seen += 1;
                    }
                }
            }
            found
        }
        OP_CAP_LAST => {
            let s =  { sched::task_mut_ref(tid).last_recv_slot };
            if s < 0 { ERR_FAILED_LOOKUP } else { s as u64 }
        }
        OP_SEND_CAPS => {
            // rdi=ep, rsi=word, rdx=user ptr to array of u64 cap slots, r10=count.
            let ep = a0;
            let word = a1;
            let count = (a3 as usize).min(sched::MAX_XFER_CAPS);
            let mut x = sched::CapXfer::empty();
            // Read the caller's cap-slot array through its page tables.
            let mut slots = [0u64; 16];
            if count > 0 && !read_user_words(tid, a2, count, &mut slots) { return ERR_FAILED_LOOKUP; }
            for i in 0..count {
                let slot = slots[i] as usize;
                if let Some(c) = sched::task_mut_ref(tid).caps.get(slot) {
                    // seL4: transferring a capability over IPC requires the GRANT
                    // right on the source capability (no amplification: the
                    // receiver gets a cap no stronger than the source).
                    if !c.rights.contains(crate::cap::Rights::GRANT) { return ERR_MISSING_CAPABILITY; }
                    // Capability transfer is a derivation too: record this cap's
                    // parent so revoking the sender's cap revokes the received one.
                    x.push(c);
                }
            }
            sched::send_multi(tid, ep, word, x);
            0
        }
        OP_DEVICE_MAP => {
            // rdi = Device cap slot. Maps the device's MMIO window into the
            // caller's address space (user-accessible, cache disabled). Returns
            // the virtual address of the window (= physical, identity-mapped).
            let slot = a0 as usize;
            // Rights enforcement: a device cap must grant READ or WRITE to map,
            // and the mapping is writable only if the cap carries WRITE (seL4
            // Page_Map: no rights amplification from a read-only Device cap).
            let dev = match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ)
                    || c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Device(id) => Some((id, c.rights.contains(crate::cap::Rights::WRITE))),
                    _ => None,
                },
                _ => None,
            };
            let (dev_id, dev_write) = match dev {
                Some(v) => v,
                None => return ERR_INVALID_CAPABILITY,
            };
            match crate::object::device_mmio(dev_id) {
                Some((base, len)) => {
                    let cr3 =  { sched::task_mut_ref(tid).cr3 };
                    if cr3 == 0 {
                        ERR_INVALID_STATE
                    } else {
                        // Map the device MMIO window at a high user VA
                        // (PML4[1]) so every page-table level can be U/S=1
                        // without exposing the kernel's low identity map.
                        let va_base = crate::user::DEVICE_VA_BASE + (base & 0xffff);
                        let mut off = 0u64;
                        let end = (len + 0xfff) & !0xfff;
                        while off < end {
                            crate::paging::map_mmio_user_rw(cr3, va_base + off, base + off, dev_write);
                            off += 0x1000;
                        }
                        va_base
                    }
                }
                None => ERR_FAILED_LOOKUP,
            }
        }
        OP_DEVICE_IRQ => {
            // a0 = Device cap slot (READ) -> platform IRQ line, or ERR_*.
            let slot = a0 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::Device(id) => {
                        crate::object::device_irq(id).map(|i| i as u64).unwrap_or(ERR_FAILED_LOOKUP)
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_SHARED_PHYS => {
            // rdi = SharedPage cap slot. Returns the physical address of the
            // page (identity-mapped, so a ring-3 driver can put it in DMA rings).
            let slot = a0 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::SharedPage(id) => {
                        crate::object::shared_frame(id).unwrap_or(ERR_FAILED_LOOKUP)
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_PLATFORM_DEVICE => {
            // rdi = virtio-mmio slot index. Mints a Device capability covering
            // that slot's MMIO window into the caller's table. Returns the cap
            // slot, or ERR_*.
            let slot_idx = a0;
            match crate::platform::slot_window(slot_idx) {
                Some((base, len)) => {
                    match crate::object::create_full(crate::object::ObjType::Device, base, len) {
                        Some(id) => {
                            if let Some(irq) = crate::platform::slot_irq(slot_idx) {
                                if irq < 255 {
                                    crate::object::set_device_irq(id, irq as u8);
                                }
                            }
                            let kind = crate::cap::ObjKind::Device(id);
                            match  { sched::task_mut_ref(tid).caps.mint(kind, crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT, 0) } {
                                Some(slot) => slot as u64,
                                None => ERR_OUT_OF_MEMORY,
                            }
                        }
                        None => ERR_OUT_OF_MEMORY,
                    }
                }
                None => ERR_FAILED_LOOKUP,
            }
        }
        OP_SPAWN => {
            // TCB_M_SPAWN (root method 35): a1 = user ptr to an ELF image, a2 = length.
            // Returns child tid or ERR_*.
            let ptr = a0 as *const u8;
            let len = a1 as usize;
            if len == 0 || len > 8 * 1024 * 1024 {
                ERR_RANGE_ERROR
            } else {
                let _ = ptr;
                match copy_user_into(tid, a0, len) {
                    Some(buf) => match sched::spawn_child(tid, &buf) {
                        Some(c) => c as u64,
                        None => ERR_OUT_OF_MEMORY,
                    },
                    None => ERR_FAILED_LOOKUP,
                }
            }
        }
        OP_WAIT => {
            // Issue #5: only wait a task you are the parent of (no cross-zone wait).
            // A child that already exited and whose slot was reclaimed is still
            // waitable while its pending exit record exists.
            let target = a0 as usize;
            if !may_control(tid, target) && !sched::has_exit_record(tid, target) {
                ERR_MISSING_CAPABILITY
            } else {
                sched::wait(target)
            }
        }
        OP_YIELD => {
            sched::yield_now();
            0
        }
        OP_SLEEP => {
            sched::sleep(a0);
            0
        }
        OP_SENDV => {
            // rdi = ep, rsi = user ptr to u64 words, rdx = count (<= MSG_WORDS).
            let ep = a0;
            let count = (a2 as usize).min(sched::MSG_WORDS);
            let mut m = sched::Msg::empty();
            // Read the caller's word array through its page tables; a bad
            // pointer is an error, never a kernel fault.
            if count > 0 {
                let cr3 =  { sched::task_mut_ref(tid).cr3 };
                if cr3 == 0 || a1 < crate::user::USER_BASE
                    || crate::arch::probe_user_paddr(cr3, a1, false).is_none() { return ERR_FAILED_LOOKUP; }
            }
            if !read_user_words(tid, a1, count, &mut m.words) { return ERR_FAILED_LOOKUP; }
            m.len = count;
            sched::send_words(tid, ep, m);
            0
        }
        OP_RECVV => {
            // rdi = ep, rsi = user ptr to out u64 array, rdx = want count,
            // rcx = optional user ptr to receive the sender's BADGE (0 = skip).
            // seL4 seL4_Recv returns the capability badge with the message; this
            // replaces the former root OBJ_MSG_BADGE query.
            let ep = a0;
            let want = (a2 as usize).min(sched::MSG_WORDS);
            // Reject an invalid output pointer before blocking (consistent error
            // whether or not a message is pending).
            let cr3 =  { sched::task_mut_ref(tid).cr3 };
            if want > 0 {
                if cr3 == 0 || a1 < crate::user::USER_BASE
                    || crate::arch::probe_user_paddr(cr3, a1, true).is_none() { return ERR_FAILED_LOOKUP; }
            }
            if a3 != 0 && (cr3 == 0 || a3 < crate::user::USER_BASE
                || crate::arch::probe_user_paddr(cr3, a3, true).is_none()) { return ERR_FAILED_LOOKUP; }
            // seL4 abort semantics: an endpoint/notification destroyed while
            // waiting unblocks the waiter with ERR_REVOKED (same as the removed
            // single-word receive syscall).
            let r = sched::recv_words(tid, ep, want);
            if is_err(r) { return r; }
            let mut m = sched::Msg::empty();
            let n = sched::recv_message(tid, &mut m);
            let ncopy = n.min(want);
            if !write_user_words(tid, a1, &m.words, ncopy) { return ERR_FAILED_LOOKUP; }
            if a3 != 0 {
                let b = [m.badge];
                if !write_user_words(tid, a3, &b, 1) { return ERR_FAILED_LOOKUP; }
            }
            ncopy as u64
        }
        OP_CALL => {
            // rdi = send_ep, rsi = reply_ep, rdx = word. Atomic send+recv.
            let send_ep = a0;
            let reply_ep = a1;
            let mut m = sched::Msg::empty();
            m.words[0] = a2;
            m.len = 1;
            sched::call(tid, send_ep, reply_ep, m)
        }
        OP_CALLV => {
            // rdi = user ptr to a crate::idt::CallDesc. Full multi-word + capability Call.
            // Read the descriptor and its pointed-to arrays through the caller's page
            // tables (riscv M-mode does not translate user VAs).
            #[repr(C)]
            #[derive(Clone, Copy)]
            struct CD { send_ep: u64, reply_ep: u64, in_words: u64, in_nwords: u64,
                        in_caps: u64, in_ncaps: u64, out_words: u64, out_nwords: u64,
                        out_caps: u64, out_ncaps: u64 }
            let mut cw = [0u64; 10];
            if !read_user_words(tid, a0, 10, &mut cw) { return ERR_FAILED_LOOKUP; }
            let d = CD { send_ep: cw[0], reply_ep: cw[1], in_words: cw[2], in_nwords: cw[3],
                         in_caps: cw[4], in_ncaps: cw[5], out_words: cw[6], out_nwords: cw[7],
                         out_caps: cw[8], out_ncaps: cw[9] };
            let mut m = sched::Msg::empty();
            let in_n = (d.in_nwords as usize).min(sched::MSG_WORDS);
            if !read_user_words(tid, d.in_words, in_n, &mut m.words) { return ERR_FAILED_LOOKUP; }
            m.len = in_n;
            let cap_n = (d.in_ncaps as usize).min(sched::MAX_XFER_CAPS);
            if cap_n > 0 {
                let mut cs = [0u64; 16];
                if !read_user_words(tid, d.in_caps, cap_n, &mut cs) { return ERR_FAILED_LOOKUP; }
                for i in 0..cap_n {
                    let slot = cs[i] as usize;
                    if let Some(c) = sched::task_mut_ref(tid).caps.get(slot) {
                        if !c.rights.contains(crate::cap::Rights::GRANT) { return ERR_MISSING_CAPABILITY; }
                        m.xfer.push(c);
                    }
                }
            }
            sched::call_expect(tid, d.send_ep, d.reply_ep, m, (d.out_nwords as usize).min(sched::MSG_WORDS));
            // Copy the full reply message back to the caller's out arrays.
            let mut rm = sched::Msg::empty();
            let rn = sched::recv_message(tid, &mut rm);
            let out_n = (d.out_nwords as usize).min(rn).min(sched::MSG_WORDS);
            let mut wok = write_user_words(tid, d.out_words, &rm.words, out_n);
            // A capability delivered with the reply was minted into this task's
            // table by install_xfer; expose its slot (the most recent one).
            let last_slot =  { sched::task_mut_ref(tid).last_recv_slot };
            if last_slot >= 0 && (d.out_ncaps as usize) >= 1 {
                wok &= write_user_words(tid, d.out_caps, &[last_slot as u64], 1);
            }
            if !wok { return ERR_INVALID_CAPABILITY; }
            out_n as u64
        }
        OP_REGION_CREATE => {
            // rdi = pages, rsi = untyped cap slot (u64::MAX = kernel-chosen allocation).
            // rdx = byte offset into the untyped (0 for kernel-chosen).
            // Preferred form carves the region from caller-owned untyped memory
            // (seL4-style); the kernel-chosen form is used by scatter regions (guest RAM).
            let pages = a0 as usize;
            let uslot = a1;
            let off = a2;
            let carved = if uslot == u64::MAX {
                // kernel-chosen allocation; if a contiguous run isn't
                // available, fall back to a non-contiguous (scatter) region so a
                // large guest RAM does not require one physically contiguous run.
                crate::object::create_region(pages)
                    .or_else(|| crate::object::create_region_scatter(pages))
            } else {
                match  { sched::task_mut_ref(tid).caps.get(uslot as usize) } {
                    Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                        crate::cap::ObjKind::Untyped(uid) => {
                            crate::object::untyped_retype_region(uid, off, pages)
                        }
                        _ => return ERR_INVALID_CAPABILITY,
                    },
                    _ => return ERR_MISSING_CAPABILITY,
                }
            };
            match carved {
                Some(id) => match  { sched::task_mut_ref(tid).caps.mint(crate::cap::ObjKind::SharedRegion(id), crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT, 0) } {
                    Some(slot) => slot as u64,
                    None => { let _ = crate::object::destroy(id); ERR_OUT_OF_MEMORY }
                },
                None => ERR_OUT_OF_MEMORY,
            }
        }
        OP_REGION_MAP => {
            let slot = a0 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::SharedRegion(id) => {
                        if c.rights.contains(crate::cap::Rights::READ) {
                            sched::map_region_with_rights(tid, id, c.rights).unwrap_or(ERR_OUT_OF_MEMORY)
                        } else {
                            ERR_MISSING_CAPABILITY
                        }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_REGION_PHYS => {
            let slot = a0 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::SharedRegion(id) => sched::region_phys(id).unwrap_or(ERR_FAILED_LOOKUP),
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_REGION_FRAME => {
            // rdi = region cap slot, rsi = page index -> host-physical address of
            // that page (uniform for contiguous and scatter regions).
            let slot = a0 as usize;
            let p = a1 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::SharedRegion(id) => {
                        crate::object::region_frame(id, p).unwrap_or(ERR_FAILED_LOOKUP)
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_REGION_PAGES => {
            // rdi = region cap slot -> number of 4 KiB pages in the region.
            let slot = a0 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::SharedRegion(id) => {
                        match crate::object::region_pages(id) {
                            Some(n) => n as u64,
                            None => ERR_FAILED_LOOKUP,
                        }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_REPLY_RECV => {
            // seL4 ReplyRecv: reply to caller (rdx=word) + receive next on ep (rdi).
            sched::reply_recv(tid, a0, a2, 1)
        }
        OP_REPLY_RECV_REGS => {
            // a0 = recv_ep, a1 = reply word, a2 = out ptr, a3 = want | regs_n<<16,
            // a4 = regs ptr (0 = none). Write the replied task's TCB registers,
            // reply, then receive the next message on recv_ep.
            let recv_ep = a0;
            let word = a1;
            let out_ptr = a2;
            let want = (a3 & 0xffff) as usize;
            let regs_n = ((a3 >> 16) & 0xffff) as usize;
            let regs_ptr = a4;
            if want > sched::MSG_WORDS { return ERR_RANGE_ERROR; }
            let mut regs = [0u64; crate::arch::TRAP_WORDS];
            let mut have_regs = false;
            if regs_ptr != 0 {
                if regs_n == 0 || regs_n > crate::arch::TRAP_WORDS { return ERR_RANGE_ERROR; }
                if !read_user_words(tid, regs_ptr, regs_n, &mut regs[..regs_n]) { return ERR_FAILED_LOOKUP; }
                have_regs = true;
            }
            if have_regs {
                // The task awaiting our reply is the caller of the last Call /
                // fault-endpoint message (its one-shot reply binding).
                let target =  { sched::task_mut_ref(tid).pending_reply_to };
                if target >= 0 {
                    let t = target as usize;
                    if !sched::write_delegated_frame(t, &regs[..regs_n], regs_n) {
                        return ERR_INVALID_CAPABILITY;
                    }
                }
            }
            let r = sched::reply_recv(tid, recv_ep, word, want.max(1));
            if is_err(r) { return r; }
            let mut m = sched::Msg::empty();
            let n = sched::recv_message(tid, &mut m);
            let ncopy = n.min(want);
            if ncopy > 0 && out_ptr != 0 {
                if !write_user_words(tid, out_ptr, &m.words, ncopy) { return ERR_FAILED_LOOKUP; }
            }
            if out_ptr != 0 {
                let b = [m.badge];
                if !write_user_words(tid, out_ptr + (want as u64) * 8, &b, 1) { return ERR_FAILED_LOOKUP; }
            }
            ncopy as u64
        }
        OP_DISABLE_FPU => {
            // seL4_TCBFlag_fpuDisabled for the caller: subsequent switches skip its
            // FXSAVE/FXRSTOR (like sel4bench's default IPC threads). Returns 0.
             { sched::task_mut_ref(tid).fpu_disabled = true; }
            0
        }
        OP_NOTIFY => {
            let slot = a0 as usize;
            // rsi = bits to OR into the notification (0 => bit 0).
            let bits = if a1 == 0 { 1 } else { a1 };
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Notification(id) => {
                        if c.rights.contains(crate::cap::Rights::WRITE)
                            || c.rights.contains(crate::cap::Rights::SEND)
                            || c.rights.contains(crate::cap::Rights::GRANT) {
                            sched::notify_bits(id, bits);
                            0
                        } else {
                            ERR_MISSING_CAPABILITY
                        }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_WAIT_NOTIFY => {
            let slot = a0 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Notification(id) => {
                        if c.rights.contains(crate::cap::Rights::READ)
                            || c.rights.contains(crate::cap::Rights::RECV)
                            || c.rights.contains(crate::cap::Rights::GRANT) {
                            // Return the accumulated pending bits (seL4-style word).
                            sched::wait_notification(id)
                        } else {
                            ERR_MISSING_CAPABILITY
                        }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_CAP_DELETE => {
            // a0 = invoked cap slot. seL4 CNode_Delete: finalise the object this
            // capability refers to (destroy it and revoke every capability to it
            // in every task/CNode). Requires the cap to carry WRITE (the right to
            // destroy), and the object is addressed ONLY through the cap — a
            // guessed numeric id can no longer reach it.
            let slot = a0 as usize;
            // seL4 CNode_Delete: holding the cap is the authority (no extra
            // right beyond the cap itself), unlike operations the cap gates.
            let (id, ok) = match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.kind != crate::cap::ObjKind::Empty => {
                    let id = match c.kind {
                        crate::cap::ObjKind::Endpoint(x)
                        | crate::cap::ObjKind::SharedPage(x)
                        | crate::cap::ObjKind::Device(x)
                        | crate::cap::ObjKind::SharedRegion(x)
                        | crate::cap::ObjKind::Notification(x)
                        | crate::cap::ObjKind::Untyped(x)
                        | crate::cap::ObjKind::Frame(x)
                        | crate::cap::ObjKind::Tcb(x)
                        | crate::cap::ObjKind::SchedContext(x)
                        | crate::cap::ObjKind::VSpace(x)
                        | crate::cap::ObjKind::Vcpu(x)
                        | crate::cap::ObjKind::Reply(x)
                        | crate::cap::ObjKind::CNode(x)
                        | crate::cap::ObjKind::IrqHandler(x)
                        | crate::cap::ObjKind::PageTable(x) => x,
                        _ => 0,
                    };
                    (id, true)
                }
                _ => (0, false),
            };
            if id == 0 || !ok { return ERR_INVALID_CAPABILITY; }
            let n = crate::object::destroy(id);
            n as u64
        }
        OP_CAP_MOVE => {
            // a0 = src slot, a1 = dst slot in the caller's table.
            let ok =  { sched::task_mut_ref(tid).caps.move_cap(a0 as usize, a1 as usize) };
            if ok { a1 } else { ERR_INVALID_CAPABILITY }
        }
        OP_CAP_MUTATE => {
            // a0 = slot, a1 = new rights mask, a2 = new badge (u64::MAX keeps).
            let cur =  { sched::task_mut_ref(tid).caps.get(a0 as usize) };
            let badge = if a2 == u64::MAX { cur.map(|c| c.badge).unwrap_or(0) } else { a2 };
            let ok =  { sched::task_mut_ref(tid).caps.mutate_cap(a0 as usize, crate::cap::Rights(a1 as u8), badge) };
            if ok { 0 } else { ERR_MISSING_CAPABILITY }
        }
        OP_CAP_ROTATE => {
            // a0 = slot A (the invoked cap), a1 = slot B.
            let ok =  { sched::task_mut_ref(tid).caps.rotate_caps(a0 as usize, a1 as usize) };
            if ok { 0 } else { ERR_INVALID_STATE }
        }
        OP_CAP_DERIVE => {
            // rdi = src slot, rsi = rights bits -> new slot (weaker) or ERR_*.
            match  { sched::task_mut_ref(tid).caps.derive(a0 as usize, crate::cap::Rights(a1 as u8)) } {
                Some(s) => s as u64,
                None => ERR_MISSING_CAPABILITY,
            }
        }
        OP_CAP_REVOKE => {
            // rdi = slot; recursively revoke the derivation subtree across ALL
            // task tables (seL4 cteRevoke: descendants granted/copied to other
            // tasks are revoked too). Returns total count or ERR_*.
            let slot = a0 as usize;
            let root_id =  { sched::task_mut_ref(tid).caps.cap_id_of(slot) };
            if root_id == 0 { return ERR_INVALID_CAPABILITY; }
            let n = crate::object::revoke_cap_subtree(root_id);
            if n == 0 { ERR_REVOKED } else { n as u64 }
        }
        OP_CAP_COPY => {
            // seL4 CNode_Copy / CNode_Mint: rdi = own src slot, rsi = target tid,
            // rdx = rights bits, rcx = badge override (0 keeps the source badge,
            // i.e. mint), r8 = destination slot in the target's CNode (u64::MAX
            // lets the kernel pick a free slot). The new cap records the source
            // cap's global id as parent (seL4 MDB), so a later CAP_REVOKE on the
            // source removes the granted copy.
            let src = a0 as usize;
            let target = a1 as usize;
            let rights = crate::cap::Rights(a2 as u8);
            let want_badge = a3;
            let dest = a4;
            match  { sched::task_mut_ref(tid).caps.get(src) } {
                // No amplification (rights ⊆ source) AND the source must carry
                // GRANT to be handed to another task (seL4 rule).
                Some(c) if c.rights.contains(rights)
                    && c.rights.contains(crate::cap::Rights::GRANT)
                    && target != 0 && target < sched::MAX_TASKS
                    && may_control(tid, target) => {
                    let badge = if want_badge != 0 { want_badge } else { c.badge };
                    if dest == u64::MAX || dest == 0 {
                        match  { sched::task_mut_ref(target).caps.mint_from(c.kind, rights, badge, c.id) } {
                            Some(s) => s as u64,
                            None => ERR_OUT_OF_MEMORY,
                        }
                    } else if sched::task_mut_ref(target).caps.mint_at(dest as usize, c.kind, rights, badge, c.id) {
                        dest
                    } else {
                        ERR_DELETE_FIRST
                    }
                }
                _ => ERR_MISSING_CAPABILITY,
            }
        }
        OP_TASK_CREATE => {
            // rdi=entry, rsi=user stack top, rdx=ptr to seg array, rcx=count.
            // Each seg = 4*u64: [vaddr, filesz, memsz, src]. The kernel copies
            // file bytes to vaddr and zero-fills to memsz. No ELF knowledge here.
            let entry = a0;
            let stack = a1;
            let _ptr = a2 as *const u64;
            // 4th arg arrives in r10 (see sc4 in user programs).
            let n = a3 as usize;
            if n == 0 || n > 16 {
                ERR_RANGE_ERROR
            } else {
                let mut segs: [crate::sched::Seg; 16] = [crate::sched::Seg { vaddr: 0, filesz: 0, memsz: 0, src: 0 }; 16];
                let mut ok = true;
                // Read the caller's seg array through its page tables (riscv M-mode
                // does not translate user VAs).
                let mut words = [0u64; 64];
                if !read_user_words(tid, a2, n * 4, &mut words) { words[0] = 0; ok = false; }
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
                            Some(c) => c as u64,
                            None => ERR_OUT_OF_MEMORY,
                        }
                    }
                }
            }
        }
        OP_EP_NB_SEND => {
            // a0 = Endpoint cap slot, a1 = word, a2 = optional cap slot (u64::MAX none).
            let slot = a0 as usize;
            let eid = match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Endpoint(x) => x,
                    _ => return ERR_INVALID_CAPABILITY,
                },
                None => return ERR_INVALID_CAPABILITY,
            };
            let mut m = sched::Msg::one(a1);
            if a2 != u64::MAX {
                if let Some(c) =  { sched::task_mut_ref(tid).caps.get(a2 as usize) } {
                    // seL4 Grant rule: NBSend capability transfer requires GRANT
                    // on the source capability (consistent with SYS_SEND /
                    // SYS_SEND_CAPS / SYS_CALLV).
                    if !c.rights.contains(crate::cap::Rights::GRANT) { return ERR_MISSING_CAPABILITY; }
                    m.xfer.push(c);
                }
            }
            // Returns 0 on delivered, 1 if no receiver was waiting (not queued).
            if sched::nb_send(tid, eid, m) { 0 } else { 1 }
        }
        OP_EP_CANCEL_BADGED_SENDS => {
            // a0 = Endpoint cap slot, a1 = badge to cancel.
            let slot = a0 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Endpoint(eid) => sched::cancel_badged_sends(tid, eid, a1),
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_EP_YIELD_TO => {
            // a0 = Endpoint cap slot: yield to the oldest task blocked on it.
            let slot = a0 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Endpoint(eid)
                        if c.rights.contains(crate::cap::Rights::SEND) =>
                    {
                        if sched::yield_to(tid, eid) { 1 } else { 0 }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_NOTIF_BIND_TCB => {
            // a0 = Notification cap slot, a1 = target tid (u64::MAX clears).
            let slot = a0 as usize;
            let nid = match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Notification(x) => {
                        if c.rights.contains(crate::cap::Rights::WRITE)
                            || c.rights.contains(crate::cap::Rights::GRANT) { x }
                        else { return ERR_MISSING_CAPABILITY; }
                    }
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            if a1 == u64::MAX {
                if crate::object::bind_notification_tcb(nid, -1) { 0 } else { ERR_INVALID_STATE }
            } else {
                let target = a1 as usize;
                if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) { return ERR_MISSING_CAPABILITY; }
                if crate::object::bind_notification_tcb(nid, target as i16) { 0 } else { ERR_INVALID_STATE }
            }
        }
        OP_SET_TIMEOUT_ENDPOINT => {
            // a0 = target tid, a1 = caller's Endpoint cap slot (u64::MAX clears).
            let target = a0 as usize;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) { return ERR_MISSING_CAPABILITY; }
            if a1 == u64::MAX {
                if sched::set_timeout_endpoint(target, 0) { 0 } else { ERR_INVALID_STATE }
            } else {
                match  { sched::task_mut_ref(tid).caps.get(a1 as usize) } {
                    Some(c) => match c.kind {
                        crate::cap::ObjKind::Endpoint(eid) => {
                            if !(c.rights.contains(crate::cap::Rights::SEND)
                                || c.rights.contains(crate::cap::Rights::GRANT)) {
                                return ERR_MISSING_CAPABILITY;
                            }
                            if sched::set_timeout_endpoint(target, eid) { 0 } else { ERR_INVALID_STATE }
                        }
                        _ => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                }
            }
        }
        OP_SET_FAULT_ENDPOINT => {
            // a0 = target tid, a1 = caller's Endpoint cap slot (u64::MAX clears).
            let target = a0 as usize;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) { return ERR_MISSING_CAPABILITY; }
            if a1 == u64::MAX {
                if sched::set_fault_endpoint(target, 0) { 0 } else { ERR_INVALID_STATE }
            } else {
                match  { sched::task_mut_ref(tid).caps.get(a1 as usize) } {
                    Some(c) => match c.kind {
                        crate::cap::ObjKind::Endpoint(eid) => {
                            if !(c.rights.contains(crate::cap::Rights::SEND)
                                || c.rights.contains(crate::cap::Rights::GRANT)) {
                                return ERR_MISSING_CAPABILITY;
                            }
                            if sched::set_fault_endpoint(target, eid) { 0 } else { ERR_INVALID_STATE }
                        }
                        _ => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                }
            }
        }
        OP_FAULT_INFO => {
            // rdi = faulted tid, rsi = user ptr to [u64;3] (addr,rip,err).
            // The faulted task's parent OR the handler currently holding its
            // fault reply capability (fault endpoint receiver) may inspect it.
            let ftarget = a0 as usize;
            let is_handler = ftarget != 0 && ftarget < sched::MAX_TASKS
                && sched::task_ref(ftarget).call_server == tid as i16
                && sched::task_ref(ftarget).faulting;
            if !is_handler && !may_control(tid, ftarget) { return ERR_MISSING_CAPABILITY; }
            match sched::fault_info(a0 as usize) {
                Some((addr, rip, err)) => {
                    let words = [addr, rip, err];
                    // Write through the caller's page tables; bad pointer => failure.
                    if !write_user_words(tid, a1, &words, 3) { return ERR_FAILED_LOOKUP; }
                    1
                }
                None => ERR_FAILED_LOOKUP,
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
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) { return ERR_MISSING_CAPABILITY; }
            if sched::suspend_task(target) { 0 } else { ERR_INVALID_STATE }
        }
        OP_TASK_RESUME => {
            // Issue #5: only resume a task you own.
            if !may_control(tid, a0 as usize) { ERR_MISSING_CAPABILITY }
            else if sched::resume_task(a0 as usize) { 0 } else { ERR_INVALID_STATE }
        }
        OP_MAP_INTO => {
            // rdi = target tid, rsi = caller's SharedPage cap slot, rdx = VA.
            // The capability (caller still holds it) authorizes mapping the same
            // frame into another task the caller supervises. Zero-copy fix-up.
            let target = a0 as usize;
            let slot = a1 as usize;
            let va = a2;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) {
                ERR_MISSING_CAPABILITY
            } else {
                match  { sched::task_mut_ref(tid).caps.get(slot) } {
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
        OP_CAP_OBJID => {
            // rdi = cap slot -> the object id behind it (Endpoint/SharedPage/etc).
            match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Endpoint(x)
                    | crate::cap::ObjKind::SharedPage(x)
                    | crate::cap::ObjKind::Device(x)
                    | crate::cap::ObjKind::SharedRegion(x)
                    | crate::cap::ObjKind::Notification(x)
                    | crate::cap::ObjKind::Untyped(x)
                    | crate::cap::ObjKind::Frame(x)
                    | crate::cap::ObjKind::Tcb(x)
                    | crate::cap::ObjKind::SchedContext(x)
                    | crate::cap::ObjKind::VSpace(x)
                    | crate::cap::ObjKind::Vcpu(x)
                    | crate::cap::ObjKind::Reply(x)
                    | crate::cap::ObjKind::CNode(x)
                    | crate::cap::ObjKind::IrqHandler(x) => x,
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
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
        OP_SAVE_CALLER => {
            // Turn the caller's pending one-shot reply binding (from the last
            // received Call) into a first-class Reply object cap in its own
            // table. seL4 TCB_SaveCaller. Consumes the implicit binding.
            let t = sched::task_mut_ref(tid);
            if t.pending_reply_to < 0 { return ERR_INVALID_STATE; }
            let caller = t.pending_reply_to;
            let seq = t.pending_reply_seq;
            t.pending_reply_to = -1;
            t.pending_reply_ep = 0;
            t.pending_reply_seq = 0;
            match crate::object::create(crate::object::ObjType::Reply) {
                Some(id) => {
                    if !crate::object::reply_obj_set(id, caller, seq) { let _ = crate::object::destroy(id); return ERR_INVALID_STATE; }
                    match t.caps.mint(
                        crate::cap::ObjKind::Reply(id),
                        crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT,
                        0,
                    ) {
                        Some(slot) => slot as u64,
                        None => { let _ = crate::object::destroy(id); ERR_OUT_OF_MEMORY }
                    }
                }
                None => ERR_OUT_OF_MEMORY,
            }
        }
        OP_REPLY_CAP => {
            // a0 = Reply cap slot, a1 = reply word. Validates the cap and the
            // still-pending Call (same caller + call sequence), delivers the
            // reply and consumes the Reply object (one-shot).
            let slot = a0 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Reply(rid) => {
                        if sched::reply_via_obj(tid, rid, a1) { 0 } else { ERR_INVALID_STATE }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_REPLY => {
            // rdi = reply word. Replies ONLY to the caller of the last Call via the
            // kernel-installed one-shot binding — no endpoint argument, so the
            // server cannot target an arbitrary endpoint (no confused deputy).
            if sched::reply(tid, a0) { 0 } else { ERR_INVALID_STATE }
        }
        OP_UNTYPED_RETYPE => {
            // rdi = untyped cap slot, rsi = byte offset, rdx = type
            // (0 = Frame, 1 = TCB, 2 = SchedContext, 3 = VSpace, 4 = Endpoint,
            // 5 = Notification, 6 = Reply, 7 = CNode, 8 = SharedPage,
            // 9 = IrqHandler, 10 = Ept, 11 = Iommu, 12 = PageTable).
            // a3 = frame size in bytes (0 => 4 KiB), a4 = object count
            // (0 or 1 = one object). All-or-nothing batch.
            let slot = a0 as usize;
            let off = a1;
            let ty = a2;
            let fsize = match a3 {
                0 => crate::object::FRAME_SIZE_SMALL,
                v => v,
            };
            let count = if a4 == 0 { 1 } else { a4 };
            if count == 0 || count as usize > crate::cap::MAX_CAP_SLOTS { return ERR_RANGE_ERROR; }
            let stride: u64 = match ty {
                1 => crate::object::FRAME_SIZE_SMALL + crate::sched::KSTACK as u64,
                _ => fsize.max(crate::object::FRAME_SIZE_SMALL),
            };
            let uid = match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Untyped(uid) => uid,
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_MISSING_CAPABILITY,
            };
            if count > 1 {
                let (base, len) = match crate::object::untyped_info(uid) {
                    Some(v) => v,
                    None => return ERR_FAILED_LOOKUP,
                };
                let _ = base;
                let total = match stride.checked_mul(count) {
                    Some(t) => t,
                    None => return ERR_RANGE_ERROR,
                };
                let end = match off.checked_add(total) {
                    Some(e) => e,
                    None => return ERR_RANGE_ERROR,
                };
                if end > len { return ERR_RANGE_ERROR; }
            }
            use crate::cap::Rights;
            // seL4 Untyped_Retype installs the new caps into a contiguous
            // destination range; reserve N contiguous free slots up front.
            let reserved = if count > 1 {
                match  { sched::task_mut_ref(tid).caps.find_contiguous(count as usize) } {
                    Some(s0) => Some(s0),
                    None => return ERR_OUT_OF_MEMORY,
                }
            } else { None };
            let mut first = reserved.map(|s0| s0 as u64).unwrap_or(ERR_OUT_OF_MEMORY);
            for k in 0..count {
                let cur_off = match stride.checked_mul(k).and_then(|v| off.checked_add(v)) {
                    Some(v) => v,
                    None => return if is_err(first) { first } else { first },
                };
                let carved = match ty {
                    1 => crate::object::untyped_retype_tcb(uid, cur_off)
                        .map(|id| (id, crate::cap::ObjKind::Tcb(id))),
                    2 => crate::object::untyped_retype_sched_context(uid, cur_off)
                        .map(|id| (id, crate::cap::ObjKind::SchedContext(id))),
                    3 => crate::object::untyped_retype_vspace(uid, cur_off)
                        .map(|id| (id, crate::cap::ObjKind::VSpace(id))),
                    4 => crate::object::untyped_retype_ep_notif(uid, cur_off, crate::object::ObjType::Endpoint)
                        .map(|id| (id, crate::cap::ObjKind::Endpoint(id))),
                    5 => crate::object::untyped_retype_ep_notif(uid, cur_off, crate::object::ObjType::Notification)
                        .map(|id| (id, crate::cap::ObjKind::Notification(id))),
                    6 => crate::object::untyped_retype_ep_notif(uid, cur_off, crate::object::ObjType::Reply)
                        .map(|id| (id, crate::cap::ObjKind::Reply(id))),
                    7 => crate::object::untyped_retype_ep_notif(uid, cur_off, crate::object::ObjType::CNode)
                        .map(|id| (id, crate::cap::ObjKind::CNode(id))),
                    8 => crate::object::untyped_retype_ep_notif(uid, cur_off, crate::object::ObjType::SharedPage)
                        .map(|id| (id, crate::cap::ObjKind::SharedPage(id))),
                    9 => crate::object::untyped_retype_ep_notif(uid, cur_off, crate::object::ObjType::IrqHandler)
                        .map(|id| (id, crate::cap::ObjKind::IrqHandler(id))),
                    10 => crate::object::untyped_retype_ept(uid, cur_off)
                        .map(|id| (id, crate::cap::ObjKind::Ept(id))),
                    11 => crate::object::untyped_retype_iommu(uid, cur_off)
                        .map(|id| (id, crate::cap::ObjKind::Iommu(id))),
                    12 => crate::object::untyped_retype_pagetable(uid, cur_off)
                        .map(|id| (id, crate::cap::ObjKind::PageTable(id))),
                    _ => crate::object::untyped_retype_frame_sized(uid, cur_off, fsize)
                        .map(|id| (id, crate::cap::ObjKind::Frame(id))),
                };
                match carved {
                    Some((_id, kind)) => {
                        let r = Rights::ALL;
                        if let Some(s0) = reserved {
                            let ok =  { sched::task_mut_ref(tid).caps.mint_at(s0 + k as usize, kind, r, 0, 0) };
                            if !ok {
                                for j in 0..k {
                                     { sched::task_mut_ref(tid).caps.revoke_local(
                                        sched::task_mut_ref(tid).caps.cap_id_of(s0 + j as usize)); }
                                }
                                return ERR_DELETE_FIRST;
                            }
                            if is_err(first) { first = s0 as u64; }
                        } else {
                            match  { sched::task_mut_ref(tid).caps.mint(kind, r, 0) } {
                                Some(s) => { if is_err(first) { first = s as u64; } }
                                None => return if is_err(first) { ERR_OUT_OF_MEMORY } else { first },
                            }
                        }
                    }
                    None => {
                        if let Some(s0) = reserved {
                            for j in 0..k {
                                 { sched::task_mut_ref(tid).caps.revoke_local(
                                    sched::task_mut_ref(tid).caps.cap_id_of(s0 + j as usize)); }
                            }
                            return ERR_RANGE_ERROR;
                        }
                        return if is_err(first) { ERR_RANGE_ERROR } else { first };
                    }
                }
            }
            first
        }
        OP_MAP_FRAME => {
            // rdi = Frame cap slot. Map the frame (4 KiB / 2 MiB / 1 GiB) into the
            // caller's VSpace at a size-aligned VA and return that VA.
            let slot = a0 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::Frame(fid) => {
                        // seL4 Page_Map: mapping rights bounded by the Frame cap
                        // rights (a read-only Frame cap maps read-only).
                        sched::map_frame_into_rights(tid, fid, c.rights).unwrap_or(ERR_OUT_OF_MEMORY)
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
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
        OP_TCB_CAP_SET_TLS => {
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return ERR_INVALID_CAPABILITY };
            sched::set_tls_base(target, a1);
            0
        }
        OP_TCB_CAP_SET_PRIORITY => {
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return ERR_INVALID_CAPABILITY };
            let p = a1 as u8;
            let limit = {
                let c = sched::task_ref(tid);
                let own = c.prio;
                let mcp = c.mcp;
                if mcp < own { mcp } else { own }
            };
            if p < limit { return ERR_MISSING_CAPABILITY; }
            sched::set_priority(target, p);
            0
        }
        OP_TCB_CAP_KILL => {
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return ERR_INVALID_CAPABILITY };
            if sched::kill_task(target) { 0 } else { ERR_INVALID_STATE }
        }
        OP_TCB_CAP_START => {
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return ERR_INVALID_CAPABILITY };
            if sched::start_task(target) { 0 } else { ERR_INVALID_STATE }
        }
        OP_TCB_CAP_GET_TLS => {
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return ERR_INVALID_CAPABILITY };
            sched::get_tls_base(target).unwrap_or(ERR_FAILED_LOOKUP)
        }
        OP_TCB_CAP_GET_PRIORITY => {
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return ERR_INVALID_CAPABILITY };
            sched::priority_of(target) as u64
        }
        OP_TCB_CAP_GET_AFFINITY => {
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return ERR_INVALID_CAPABILITY };
            sched::pref_cpu_of(target) as u64
        }
        OP_TCB_CAP_SET_AFFINITY => {
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return ERR_INVALID_CAPABILITY };
            let n = crate::smp::online_cores() as u64;
            if !(a1 < n || a1 == 0xff) { return ERR_RANGE_ERROR; }
            sched::set_pref_cpu(target, a1 as u8);
            0
        }
        OP_TCB_CAP_SET_SPACE => {
            // a0 = Tcb cap slot, a1 = caller VSpace cap slot. Switch the bound
            // task address space (seL4 TCB_SetSpace) authorized by the TCB cap.
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return ERR_INVALID_CAPABILITY };
            match  { sched::task_mut_ref(tid).caps.get(a1 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::VSpace(vid) => match crate::object::vspace_root(vid) {
                        Some(root) => { sched::set_task_space(target, root); 0 }
                        None => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_TCB_CAP_READ_REGS => {
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return ERR_INVALID_CAPABILITY };
            let n = core::cmp::min(a2 as usize, crate::arch::TRAP_WORDS);
            if n == 0 { return 0; }
            match sched::delegated_frame(target) {
                Some(w) => {
                    if !write_user_words(tid, a1, &w, n) { return ERR_FAILED_LOOKUP; }
                    n as u64
                }
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_TCB_CAP_WRITE_REGS => {
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return ERR_INVALID_CAPABILITY };
            let n = core::cmp::min(a2 as usize, crate::arch::TRAP_WORDS);
            if n == 0 { return 0; }
            let mut w = [0u64; crate::arch::TRAP_WORDS];
            if !read_user_words(tid, a1, n, &mut w) { return ERR_FAILED_LOOKUP; }
            if sched::write_delegated_frame(target, &w, n) { n as u64 } else { ERR_INVALID_STATE }
        }
        OP_TCB_CAP_SAVE_CALLER => {
            // Save the caller's reply binding for the task bound to this Tcb cap
            // into the invoking task's table (seL4 TCB_SaveCaller on a TCB cap).
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return ERR_INVALID_CAPABILITY };
            let t = sched::task_mut_ref(target);
            if t.pending_reply_to < 0 { return ERR_INVALID_STATE; }
            let caller = t.pending_reply_to;
            let seq = t.pending_reply_seq;
            t.pending_reply_to = -1;
            t.pending_reply_ep = 0;
            t.pending_reply_seq = 0;
            match crate::object::create(crate::object::ObjType::Reply) {
                Some(id) => {
                    if !crate::object::reply_obj_set(id, caller, seq) { let _ = crate::object::destroy(id); return ERR_INVALID_STATE; }
                    match  { sched::task_mut_ref(tid).caps.mint(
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
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return ERR_INVALID_CAPABILITY };
            if sched::resume_task(target) { 1 } else { ERR_INVALID_STATE }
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
                return ERR_INVALID_CAPABILITY;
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
                return ERR_INVALID_CAPABILITY;
            }
            sched::task_domain_of(target) as u64
        }
        OP_DOMAIN_SCHEDULE => {
            // a0 = user ptr to domain list (u64 words, 0..=MAX_DOMAINS entries),
            // a1 = count. Configures the BSP domain schedule (seL4 sched_domain)
            // or disables it when count == 0. Requires Root cap (dispatch).
            let count = a1 as usize;
            if count > sched::MAX_DOMAINS { return ERR_RANGE_ERROR; }
            let mut words = [0u64; sched::MAX_DOMAINS];
            if count > 0 && !read_user_words(tid, a0, count, &mut words) { return ERR_FAILED_LOOKUP; }
            let mut doms = [0u8; sched::MAX_DOMAINS];
            for i in 0..count {
                if words[i] as usize >= sched::MAX_DOMAINS { return ERR_RANGE_ERROR; }
                doms[i] = words[i] as u8;
            }
            if sched::set_domain_schedule(&doms[..count]) { 0 } else { ERR_INVALID_STATE }
        }
        OP_IRQ_HANDLER_GET => {
            // a1 = IRQ line number (0..255). Creates an IRQHandler object and
            // installs a capability to it in the caller (seL4 IRQControl_Get).
            let irq = a1 as u8;
            match crate::object::create_irq_handler(irq) {
                Some(id) => {
                    match  { sched::task_mut_ref(tid).caps.mint(
                        crate::cap::ObjKind::IrqHandler(id),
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
        OP_IRQ_BIND_NOTIF => {
            // a0 = IRQHandler cap slot, a1 = caller's Notification cap slot.
            let hid = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::IrqHandler(x) => x,
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            let nid = match  { sched::task_mut_ref(tid).caps.get(a1 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE)
                    || c.rights.contains(crate::cap::Rights::RECV)
                    || c.rights.contains(crate::cap::Rights::GRANT) => match c.kind {
                    crate::cap::ObjKind::Notification(x) => x,
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            if !crate::object::bind_irq_via_handler(hid, nid) { return ERR_INVALID_STATE; }
            // Route the device IRQ line at the platform interrupt controller:
            // x86 IOAPIC GSI -> vector 0x40+gsi; aarch64 GICv2 SPI enable;
            // riscv PLIC source enable. IRQ 0 is the arch timer (already wired).
            let irq = crate::object::irq_of_handler(hid);
            if irq != 0 {
                crate::ioapic::route(irq as u32, 0x40u8.wrapping_add(irq));
            }
            // x86: the device IRQ vector is 0x40+gsi; IDT dispatches by vector.
            // On arm/rv the interrupt controller delivers the INTID/source itself.
            0
        }
        OP_IRQ_UNBIND_NOTIF => {
            // a0 = IRQHandler cap slot (unused beyond authority), a1 = Notification slot.
            match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::IrqHandler(_) => {
                        match  { sched::task_mut_ref(tid).caps.get(a1 as usize) } {
                            // Unbinding mutates the Notification binding: require
                            // WRITE/RECV/GRANT on the Notification cap (same rule as
                            // IRQ_H_BIND_NOTIFICATION).
                            Some(nc) if nc.rights.contains(crate::cap::Rights::WRITE)
                                || nc.rights.contains(crate::cap::Rights::RECV)
                                || nc.rights.contains(crate::cap::Rights::GRANT) => match nc.kind {
                                crate::cap::ObjKind::Notification(nid) => {
                                    if crate::object::unbind_notification_irq(nid) { 0 } else { ERR_INVALID_STATE }
                                }
                                _ => ERR_INVALID_CAPABILITY,
                            },
                            _ => ERR_INVALID_CAPABILITY,
                        }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_CAP_KIND => {
            // a0 = invoked cap slot (unused), a1 = slot to identify.
            use crate::cap::ObjKind;
            match  { sched::task_mut_ref(tid).caps.get(a1 as usize) } {
                Some(c) => match c.kind {
                    ObjKind::Empty => 0,
                    ObjKind::Endpoint(_) => 1,
                    ObjKind::Notification(_) => 2,
                    ObjKind::Frame(_) => 3,
                    ObjKind::Tcb(_) => 4,
                    ObjKind::SchedContext(_) => 5,
                    ObjKind::VSpace(_) => 6,
                    ObjKind::Untyped(_) => 7,
                    ObjKind::CNode(_) => 8,
                    ObjKind::Reply(_) => 9,
                    ObjKind::Device(_) => 10,
                    ObjKind::SharedPage(_) => 11,
                    ObjKind::SharedRegion(_) => 15,
                    ObjKind::Vcpu(_) => 12,
                    ObjKind::ClockPage => 13,
                    ObjKind::IrqHandler(_) => 14,
                    ObjKind::Root => 16,
                    ObjKind::Ept(_) => 17,
                    ObjKind::Iommu(_) => 18,
                    ObjKind::PageTable(_) => 19,
                },
                None => 0,
            }
        }
        OP_TCB_CAP_SUSPEND => {
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return ERR_INVALID_CAPABILITY };
            if sched::suspend_task(target) { 0 } else { ERR_INVALID_STATE }
        }
        OP_TCB_CAP_FAULT_EP => {
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return ERR_INVALID_CAPABILITY };
            if a1 == u64::MAX {
                if sched::set_fault_endpoint(target, 0) { 0 } else { ERR_INVALID_STATE }
            } else {
                match  { sched::task_mut_ref(tid).caps.get(a1 as usize) } {
                    Some(c) => match c.kind {
                        crate::cap::ObjKind::Endpoint(eid) => {
                            if !(c.rights.contains(crate::cap::Rights::SEND)
                                || c.rights.contains(crate::cap::Rights::GRANT)) {
                                return ERR_MISSING_CAPABILITY;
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
            let (_, target) = match tcb_cap_target(tid, a0) { Some(v) => v, None => return ERR_INVALID_CAPABILITY };
            if a1 == u64::MAX {
                if sched::set_timeout_endpoint(target, 0) { 0 } else { ERR_INVALID_STATE }
            } else {
                match  { sched::task_mut_ref(tid).caps.get(a1 as usize) } {
                    Some(c) => match c.kind {
                        crate::cap::ObjKind::Endpoint(eid) => {
                            if !(c.rights.contains(crate::cap::Rights::SEND)
                                || c.rights.contains(crate::cap::Rights::GRANT)) {
                                return ERR_MISSING_CAPABILITY;
                            }
                            if sched::set_timeout_endpoint(target, eid) { 0 } else { ERR_INVALID_STATE }
                        }
                        _ => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                }
            }
        }
        OP_TCB_CREATE_THREAD => {
            // a0 = Tcb cap slot, a1 = VSpace cap slot, a2 = arg -> tid or ERR_*.
            let tcb_id = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Tcb(x) => x,
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            let vs = match  { sched::task_mut_ref(tid).caps.get(a1 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::VSpace(vid) => crate::object::vspace_root(vid),
                    _ => None,
                },
                _ => None,
            };
            match vs {
                Some(root) => match sched::create_task_with_tcb(tid, tcb_id, root, a2) {
                    Some(t) => t as u64,
                    None => ERR_OUT_OF_MEMORY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_TCB_CONFIGURE => {
            // rdi = TCB cap slot, rsi = entry, rdx = stack top.
            match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Tcb(id) => {
                        if crate::object::tcb_configure(id, a1, a2) { 0 } else { ERR_INVALID_STATE }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_CNODE_COPY => {
            // a0 = CNode cap slot, a1 = caller's source cap slot, a2 = dst slot
            // in the CNode, a3 = rights mask. Copies a (weakened) cap into the
            // CNode; the new cap is a child in the global derivation tree.
            let cnode_id = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::CNode(x) if c.rights.contains(crate::cap::Rights::WRITE) => x,
                    _ => return ERR_INVALID_CAPABILITY,
                },
                None => return ERR_INVALID_CAPABILITY,
            };
            let src = match  { sched::task_mut_ref(tid).caps.get(a1 as usize) } {
                Some(c) => c,
                None => return ERR_INVALID_CAPABILITY,
            };
            let rights = crate::cap::Rights(a3 as u8);
            if !src.rights.contains(rights) || !src.rights.contains(crate::cap::Rights::GRANT) {
                return ERR_MISSING_CAPABILITY;
            }
            match crate::object::cnode_table(cnode_id) {
                Some(t) => {
                    if t.mint_at(a2 as usize, src.kind, rights, src.badge, src.id) { 0 } else { ERR_DELETE_FIRST }
                }
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_CNODE_MINT => {
            // a0 = CNode cap slot, a1 = caller src cap slot, a2 = dst slot,
            // a3 = rights, a4 = badge override (0 keeps source badge).
            let cnode_id = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::CNode(x) if c.rights.contains(crate::cap::Rights::WRITE) => x,
                    _ => return ERR_INVALID_CAPABILITY,
                },
                None => return ERR_INVALID_CAPABILITY,
            };
            let src = match  { sched::task_mut_ref(tid).caps.get(a1 as usize) } {
                Some(c) => c,
                None => return ERR_INVALID_CAPABILITY,
            };
            let rights = crate::cap::Rights(a3 as u8);
            let want_badge = a4;
            if !src.rights.contains(rights) || !src.rights.contains(crate::cap::Rights::GRANT) {
                return ERR_MISSING_CAPABILITY;
            }
            let badge = if want_badge != 0 { want_badge } else { src.badge };
            match crate::object::cnode_table(cnode_id) {
                Some(t) => {
                    if t.mint_at(a2 as usize, src.kind, rights, badge, src.id) { 0 } else { ERR_DELETE_FIRST }
                }
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_CNODE_GET => {
            // a0 = CNode cap slot, a1 = slot in the CNode -> object id (or ERR_*).
            let cnode_id = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::CNode(x) if c.rights.contains(crate::cap::Rights::READ) => x,
                    _ => return ERR_FAILED_LOOKUP,
                },
                None => return ERR_FAILED_LOOKUP,
            };
            match crate::object::cnode_table(cnode_id) {
                Some(t) => match t.get(a1 as usize) {
                    Some(c) => match c.kind {
                        crate::cap::ObjKind::Empty => ERR_FAILED_LOOKUP,
                        crate::cap::ObjKind::Endpoint(x)
                        | crate::cap::ObjKind::Frame(x)
                        | crate::cap::ObjKind::SharedPage(x)
                        | crate::cap::ObjKind::Device(x)
                        | crate::cap::ObjKind::SharedRegion(x)
                        | crate::cap::ObjKind::Notification(x)
                        | crate::cap::ObjKind::Untyped(x)
                        | crate::cap::ObjKind::Tcb(x)
                        | crate::cap::ObjKind::SchedContext(x)
                        | crate::cap::ObjKind::VSpace(x)
                        | crate::cap::ObjKind::Vcpu(x)
                        | crate::cap::ObjKind::Reply(x)
                        | crate::cap::ObjKind::CNode(x)
                        | crate::cap::ObjKind::IrqHandler(x) => x,
                        crate::cap::ObjKind::Ept(x) => x,
                        crate::cap::ObjKind::Iommu(x) => x,
                        crate::cap::ObjKind::PageTable(x) => x,
                        crate::cap::ObjKind::ClockPage | crate::cap::ObjKind::Root => ERR_FAILED_LOOKUP,
                    },
                    None => ERR_FAILED_LOOKUP,
                },
                None => ERR_FAILED_LOOKUP,
            }
        }
        OP_CNODE_DELETE => {
            // a0 = CNode cap slot, a1 = slot in the CNode -> 0 if deleted.
            let cnode_id = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::CNode(x) if c.rights.contains(crate::cap::Rights::WRITE) => x,
                    _ => return ERR_INVALID_CAPABILITY,
                },
                None => return ERR_INVALID_CAPABILITY,
            };
            match crate::object::cnode_table(cnode_id) {
                Some(t) => {
                    let id = t.cap_id_of(a1 as usize);
                    if id == 0 { return ERR_FAILED_LOOKUP; }
                    if t.revoke_local(id) > 0 { 0 } else { ERR_FAILED_LOOKUP }
                }
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_CNODE_MOVE => {
            // a0 = CNode cap slot, a1 = src slot in the CNode, a2 = dst slot.
            let cnode_id = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::CNode(x) if c.rights.contains(crate::cap::Rights::WRITE) => x,
                    _ => return ERR_INVALID_CAPABILITY,
                },
                None => return ERR_INVALID_CAPABILITY,
            };
            let ok = match crate::object::cnode_table(cnode_id) {
                Some(t) => t.move_cap(a1 as usize, a2 as usize),
                None => return ERR_INVALID_CAPABILITY,
            };
            if ok { 0 } else { ERR_INVALID_STATE }
        }
        OP_CNODE_ROTATE => {
            // a0 = CNode cap slot, a1 = slot A in the CNode, a2 = slot B.
            let cnode_id = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::CNode(x) if c.rights.contains(crate::cap::Rights::WRITE) => x,
                    _ => return ERR_INVALID_CAPABILITY,
                },
                None => return ERR_INVALID_CAPABILITY,
            };
            let ok = match crate::object::cnode_table(cnode_id) {
                Some(t) => t.rotate_caps(a1 as usize, a2 as usize),
                None => return ERR_INVALID_CAPABILITY,
            };
            if ok { 0 } else { ERR_INVALID_STATE }
        }
        OP_CNODE_MUTATE => {
            // a0 = CNode cap slot, a1 = slot in the CNode, a2 = new rights,
            // a3 = new badge (0 keeps the current badge).
            let cnode_id = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::CNode(x) if c.rights.contains(crate::cap::Rights::WRITE) => x,
                    _ => return ERR_INVALID_CAPABILITY,
                },
                None => return ERR_INVALID_CAPABILITY,
            };
            let rights = crate::cap::Rights(a2 as u8);
            let badge = a3;
            match crate::object::cnode_table(cnode_id) {
                Some(t) => {
                    let cur = match t.get(a1 as usize) {
                        Some(c) => c,
                        None => return ERR_INVALID_CAPABILITY,
                    };
                    let nb = if badge == 0 { cur.badge } else { badge };
                    if t.mutate_cap(a1 as usize, rights, nb) { 0 } else { ERR_INVALID_STATE }
                }
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_CNODE_REVOKE => {
            // a0 = CNode cap slot, a1 = slot in the CNode: revoke that cap and its
            // derivation subtree across all tables (seL4 CNode_Revoke).
            let cnode_id = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::CNode(x) if c.rights.contains(crate::cap::Rights::WRITE) => x,
                    _ => return ERR_INVALID_CAPABILITY,
                },
                None => return ERR_INVALID_CAPABILITY,
            };
            let id = match crate::object::cnode_table(cnode_id) {
                Some(t) => t.cap_id_of(a1 as usize),
                None => return ERR_INVALID_CAPABILITY,
            };
            if id == 0 { return ERR_FAILED_LOOKUP; }
            let n = crate::object::revoke_cap_subtree(id);
            if n == 0 { ERR_REVOKED } else { n as u64 }
        }
        OP_SC_BIND => {
            // a0 = SC cap slot, a1 = target tid. Binds this SC to the task (one
            // SC per thread; refuses if the SC is held by another task).
            match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::SchedContext(id) => {
                        let target = a1 as usize;
                        if !may_control(tid, target) { return ERR_MISSING_CAPABILITY; }
                        // Unbind the target's previous SC first if different.
                        let prev = crate::object::sc_unbind_task(target);
                        if prev != 0 && prev != id { sched::unbind_sc_from_task(target); }
                        let (b, p) = match crate::object::sc_config(id) {
                            Some(v) => v,
                            None => return ERR_INVALID_CAPABILITY,
                        };
                        if crate::object::sc_bind(id, target) {
                            sched::bind_sc_refills_pub(target, id, b, p);
                            0
                        } else { ERR_INVALID_CAPABILITY }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_SC_UNBIND => {
            // a0 = SC cap slot: unbind the SC from whatever task holds it.
            match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::SchedContext(id) => {
                        let bound = crate::object::sc_bound_task(id);
                        if bound <= 0 { return ERR_INVALID_CAPABILITY; }
                        if !may_control(tid, bound as usize) { return ERR_MISSING_CAPABILITY; }
                        crate::object::sc_unbind_task(bound as usize);
                        sched::unbind_sc_from_task(bound as usize);
                        0
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_SC_ADD_REFILL => {
            // a0 = SC cap slot, a1 = budget, a2 = period. Append a refill entry.
            match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::SchedContext(id) => {
                        if crate::object::sc_add_refill(id, a1, a2) { 0 } else { ERR_INVALID_STATE }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_SC_CONFIGURE => {
            // rdi = SC cap slot, rsi = budget, rdx = period.
            match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::SchedContext(id) => {
                        if crate::object::sc_configure(id, a1, a2) { 0 } else { ERR_INVALID_STATE }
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
            if !may_control(tid, a2 as usize) { return ERR_MISSING_CAPABILITY; }
            let tcb_cap =  { sched::task_mut_ref(tid).caps.get(a0 as usize) };
            let sc_cap =  { sched::task_mut_ref(tid).caps.get(a1 as usize) };
            let tcb_ok = tcb_cap.map(|c| c.rights.contains(crate::cap::Rights::WRITE)).unwrap_or(false);
            let sc_ok = sc_cap.map(|c| c.rights.contains(crate::cap::Rights::WRITE)).unwrap_or(false);
            if !tcb_ok || !sc_ok { return ERR_INVALID_CAPABILITY; }
            let tcb_kind = tcb_cap.map(|c| c.kind);
            let sc_kind = sc_cap.map(|c| c.kind);
            match (tcb_kind, sc_kind) {
                (Some(crate::cap::ObjKind::Tcb(tcb_id)), Some(crate::cap::ObjKind::SchedContext(sc_id))) => {
                    if sched::bind_tcb_sc(tcb_id, sc_id, a2 as usize) { 0 } else { ERR_INVALID_STATE }
                }
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_SELF => tid as u64,
        OP_UNMAP_FRAME => {
            // rdi = Frame cap slot. Unmap that physical frame from the caller's
            // address space (VSpace map/unmap semantics) and return the number of
            // mappings cleared.
            match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::Frame(fid) => {
                        let cr3 =  { sched::task_mut_ref(tid).cr3 };
                        if cr3 == 0 { return ERR_INVALID_CAPABILITY; }
                        // Goes through vspace_unmap_in_root: drops frame refs and
                        // performs the synchronous TLB shootdown (revocation must
                        // be globally effective before returning).
                        crate::object::vspace_unmap_in_root(cr3, fid)
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VSPACE_MAP => {
            // a0 = VSpace cap slot, a1 = Frame cap slot, a2 = vaddr, a3 = rights
            // (map::READ|WRITE|USER; 0 => READ|WRITE|USER). Maps the frame into the
            // VSpace object's page tables through the VSpace cap (seL4 Page_Map).
            // seL4 Page_Map: the requested mapping rights must be covered by the
            // Frame capability's own rights (READ/WRITE); a read-only Frame cap
            // cannot be mapped writable.
            let fcap =  { sched::task_mut_ref(tid).caps.get(a1 as usize) };
            let vcap =  { sched::task_mut_ref(tid).caps.get(a0 as usize) };
            // seL4 Page_Map: the VSpace capability must carry WRITE (mapping
            // modifies the address space) and READ (the mapping is usable).
            if !vcap.map(|c| c.rights.contains(crate::cap::Rights::WRITE)
                && c.rights.contains(crate::cap::Rights::READ)).unwrap_or(false) {
                return ERR_MISSING_CAPABILITY;
            }
            let vk = vcap.map(|c| c.kind);
            let fk = fcap.map(|c| c.kind);
            match (vk, fk) {
                (Some(crate::cap::ObjKind::VSpace(vid)), Some(crate::cap::ObjKind::Frame(fid))) => {
                    let mut perms = a3;
                    if perms == 0 { perms = crate::arch::map::READ | crate::arch::map::WRITE | crate::arch::map::USER; }
                    let cr = fcap.unwrap().rights;
                    if (perms & crate::arch::map::READ) != 0 && !cr.contains(crate::cap::Rights::READ) {
                        return ERR_MISSING_CAPABILITY;
                    }
                    if (perms & crate::arch::map::WRITE) != 0 && !cr.contains(crate::cap::Rights::WRITE) {
                        return ERR_MISSING_CAPABILITY;
                    }
                    // A VSpace permission request always produces a user-accessible
                    // mapping (cap rights are READ/WRITE/GRANT; USER is implied).
                    perms |= crate::arch::map::USER;
                    let fsz = crate::object::frame_size(fid);
                    if fsz != 0 && a2 & (fsz - 1) != 0 { return ERR_ALIGNMENT_ERROR; }
                    if crate::object::vspace_map_rights(vid, fid, a2, perms) { 0 } else { ERR_INVALID_STATE }
                }
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VSPACE_UNMAP => {
            // seL4: mutating a VSpace requires WRITE on the VSpace capability.
            let vcap =  { sched::task_mut_ref(tid).caps.get(a0 as usize) };
            if !vcap.map(|c| c.rights.contains(crate::cap::Rights::WRITE)
                && c.rights.contains(crate::cap::Rights::READ)).unwrap_or(false) {
                return ERR_MISSING_CAPABILITY;
            }
            // a0 = VSpace cap slot, a1 = vaddr -> unmap that page (1/0).
            let vk =  { sched::task_mut_ref(tid).caps.get(a0 as usize) }.map(|c| c.kind);
            match vk {
                Some(crate::cap::ObjKind::VSpace(vid)) => {
                    if crate::object::vspace_unmap_va(vid, a1) { 1 } else { 0 }
                }
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VSPACE_PROTECT => {
            // seL4: mutating a VSpace requires WRITE on the VSpace capability.
            let vcap =  { sched::task_mut_ref(tid).caps.get(a0 as usize) };
            if !vcap.map(|c| c.rights.contains(crate::cap::Rights::WRITE)
                && c.rights.contains(crate::cap::Rights::READ)).unwrap_or(false) {
                return ERR_MISSING_CAPABILITY;
            }
            // a0 = VSpace cap slot, a1 = vaddr, a2 = rights -> 1/0.
            let vk =  { sched::task_mut_ref(tid).caps.get(a0 as usize) }.map(|c| c.kind);
            match vk {
                Some(crate::cap::ObjKind::VSpace(vid)) => {
                    let mut perms = a2;
                    if perms == 0 { perms = crate::arch::map::READ | crate::arch::map::USER; }
                    // USER is implied: the mapping stays user-accessible; only
                    // WRITE is toggled by the request.
                    perms |= crate::arch::map::USER;
                    if crate::object::vspace_protect(vid, a1, perms) { 1 } else { 0 }
                }
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VSPACE_SPLIT => {
            // seL4: mutating a VSpace requires WRITE on the VSpace capability.
            let vcap =  { sched::task_mut_ref(tid).caps.get(a0 as usize) };
            if !vcap.map(|c| c.rights.contains(crate::cap::Rights::WRITE)
                && c.rights.contains(crate::cap::Rights::READ)).unwrap_or(false) {
                return ERR_MISSING_CAPABILITY;
            }
            // a0 = VSpace cap slot, a1 = vaddr inside a huge leaf -> 1/0.
            let vk =  { sched::task_mut_ref(tid).caps.get(a0 as usize) }.map(|c| c.kind);
            match vk {
                Some(crate::cap::ObjKind::VSpace(vid)) => {
                    if crate::object::vspace_split(vid, a1) { 1 } else { 0 }
                }
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VSPACE_UNMAP_FRAME => {
            // a0 = VSpace cap slot, a1 = Frame cap slot -> unmap every mapping of
            // that frame from the VSpace; returns count cleared. Goes through
            // object::vspace_unmap so frame refs are dropped AND a synchronous
            // TLB shootdown is performed (the old direct arch::unmap_frame_sized
            // skipped both).
            let vcap =  { sched::task_mut_ref(tid).caps.get(a0 as usize) };
            if !vcap.map(|c| c.rights.contains(crate::cap::Rights::WRITE)
                && c.rights.contains(crate::cap::Rights::READ)).unwrap_or(false) {
                return ERR_MISSING_CAPABILITY;
            }
            let vk = vcap.map(|c| c.kind);
            let fk =  { sched::task_mut_ref(tid).caps.get(a1 as usize) }.map(|c| c.kind);
            match (vk, fk) {
                (Some(crate::cap::ObjKind::VSpace(vid)), Some(crate::cap::ObjKind::Frame(fid))) => {
                    crate::object::vspace_unmap(vid, fid)
                }
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VSPACE_MAP_RANGE => {
            // a0 = VSpace cap slot (WRITE|READ), a1 = user ptr to u64 frame slots,
            // a2 = start VA, a3 = rights, a4 = count (1..=64). Each Frame cap
            // must cover the requested READ/WRITE (seL4 Page_Map: no
            // amplification); the batch is validated up front and all-or-nothing.
            let vcap =  { sched::task_mut_ref(tid).caps.get(a0 as usize) };
            if !vcap.map(|c| c.rights.contains(crate::cap::Rights::WRITE)
                && c.rights.contains(crate::cap::Rights::READ)).unwrap_or(false) {
                return ERR_MISSING_CAPABILITY;
            }
            let vid = match vcap.map(|c| c.kind) {
                Some(crate::cap::ObjKind::VSpace(vid)) => vid,
                _ => return ERR_INVALID_CAPABILITY,
            };
            let count = a4 as usize;
            if count == 0 || count > 64 { return ERR_RANGE_ERROR; }
            let mut slots = [0u64; 64];
            if !read_user_words(tid, a1, count, &mut slots) { return ERR_FAILED_LOOKUP; }
            let mut perms = a3;
            if perms == 0 {
                perms = crate::arch::map::READ | crate::arch::map::WRITE | crate::arch::map::USER;
            }
            perms |= crate::arch::map::USER;
            let mut frames = [0u64; 64];
            for i in 0..count {
                let c = match  { sched::task_mut_ref(tid).caps.get(slots[i] as usize) } {
                    Some(c) => c,
                    None => return ERR_INVALID_CAPABILITY,
                };
                let fid = match c.kind {
                    crate::cap::ObjKind::Frame(fid) => fid,
                    _ => return ERR_INVALID_CAPABILITY,
                };
                if (perms & crate::arch::map::READ) != 0 && !c.rights.contains(crate::cap::Rights::READ) {
                    return ERR_MISSING_CAPABILITY;
                }
                if (perms & crate::arch::map::WRITE) != 0 && !c.rights.contains(crate::cap::Rights::WRITE) {
                    return ERR_MISSING_CAPABILITY;
                }
                frames[i] = fid;
            }
            let n = crate::object::vspace_map_range(vid, &frames[..count], a2, perms);
            if n == count as u64 { n } else { ERR_INVALID_STATE }
        }
        OP_VSPACE_UNMAP_RANGE => {
            // a0 = VSpace cap slot (WRITE|READ), a1 = start VA, a2 = count of
            // consecutive 4 KiB pages. One synchronous shootdown for the range.
            let vcap =  { sched::task_mut_ref(tid).caps.get(a0 as usize) };
            if !vcap.map(|c| c.rights.contains(crate::cap::Rights::WRITE)
                && c.rights.contains(crate::cap::Rights::READ)).unwrap_or(false) {
                return ERR_MISSING_CAPABILITY;
            }
            let vid = match vcap.map(|c| c.kind) {
                Some(crate::cap::ObjKind::VSpace(vid)) => vid,
                _ => return ERR_INVALID_CAPABILITY,
            };
            crate::object::vspace_unmap_range(vid, a1, a2)
        }
        OP_VSPACE_PROTECT_RANGE => {
            // a0 = VSpace cap slot (WRITE|READ), a1 = start VA, a2 = count,
            // a3 = rights. One synchronous shootdown for the range.
            let vcap =  { sched::task_mut_ref(tid).caps.get(a0 as usize) };
            if !vcap.map(|c| c.rights.contains(crate::cap::Rights::WRITE)
                && c.rights.contains(crate::cap::Rights::READ)).unwrap_or(false) {
                return ERR_MISSING_CAPABILITY;
            }
            let vid = match vcap.map(|c| c.kind) {
                Some(crate::cap::ObjKind::VSpace(vid)) => vid,
                _ => return ERR_INVALID_CAPABILITY,
            };
            let mut perms = a3;
            if perms == 0 { perms = crate::arch::map::READ | crate::arch::map::USER; }
            perms |= crate::arch::map::USER;
            crate::object::vspace_protect_range(vid, a1, a2, perms)
        }
        OP_VSPACE_PT_AT => {
            // a0 = VSpace cap slot (READ), a1 = level (0=root..3=PT), a2 = vaddr
            // -> physical PA of the page-table page at that level covering
            // vaddr, or ERR_FAILED_LOOKUP. Exposes the VSpace's lower page tables to
            // ring 3 (VSpace/PageTable split).
            let vid = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::VSpace(x) => x,
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            let root = match crate::object::vspace_root(vid) { Some(r) => r, None => return ERR_FAILED_LOOKUP };
            let level = a1;
            if level > 3 { return ERR_RANGE_ERROR; }
            crate::arch::pt_table_at(root, level, a2).unwrap_or(ERR_FAILED_LOOKUP)
        }
        OP_VSPACE_PT_CAP => {
            // a0 = VSpace cap slot (READ), a1 = level (0..3), a2 = vaddr ->
            // cap slot of a borrowed PageTable object for the existing table.
            let vid = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::VSpace(x) => x,
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            let root = match crate::object::vspace_root(vid) { Some(r) => r, None => return ERR_FAILED_LOOKUP };
            let level = a1;
            if level > 3 { return ERR_RANGE_ERROR; }
            let pa = match crate::arch::pt_table_at(root, level, a2) { Some(p) => p, None => return ERR_FAILED_LOOKUP };
            let ptid = match crate::object::create_pagetable_borrowed(pa, level) { Some(id) => id, None => return ERR_OUT_OF_MEMORY };
            match  { sched::task_mut_ref(tid).caps.mint(
                crate::cap::ObjKind::PageTable(ptid),
                crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT, 0) } {
                Some(s) => s as u64,
                None => { let _ = crate::object::destroy(ptid); ERR_INVALID_CAPABILITY }
            }
        }
        OP_VSPACE_EXPLICIT => {
            // a0 = VSpace cap (WRITE), a1 = 1 explicit / 0 implicit.
            let vid = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::VSpace(x) => x,
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            if crate::object::vspace_set_explicit(vid, a1 != 0) { 0 } else { ERR_INVALID_STATE }
        }
        OP_VSPACE_ATTACH_PT => {
            // a0 = VSpace cap (WRITE), a1 = level (1..3), a2 = vaddr, a3 = PageTable cap slot (READ).
            let vid = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::VSpace(x) => x,
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            let root = match crate::object::vspace_root(vid) { Some(r) => r, None => return ERR_FAILED_LOOKUP };
            let child_pa = match  { sched::task_mut_ref(tid).caps.get(a3 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::PageTable(id) => match crate::object::pagetable_pa(id) { Some(pa) => pa, None => return ERR_FAILED_LOOKUP },
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            let level = a1;
            if level == 0 || level > 3 { return ERR_RANGE_ERROR; }
            if !crate::arch::attach_table(root, level, a2, child_pa) { return ERR_INVALID_STATE; }
            // A page table installed into a VSpace is owned by it from now on:
            // mark the PageTable object borrowed so destroying the cap cannot
            // free a page the VSpace still references.
            if let Some(c) =  { sched::task_mut_ref(tid).caps.get(a3 as usize) } {
                if let crate::cap::ObjKind::PageTable(id) = c.kind {
                    crate::object::mark_pagetable_borrowed(id);
                }
            }
            0
        }
        OP_UNTYPED_REVOKE => {
            // a0 = untyped cap slot (needs WRITE). Destroy every object retyped
            // from this untyped and clear its bitmap pages; returns the count.
            let slot = a0 as usize;
            let uid = match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Untyped(uid) => uid,
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            crate::object::untyped_revoke(uid) as u64
        }
        OP_UNTYPED_SPLIT => {
            // rdi = parent untyped cap, rsi = offset, rdx = pages. Carve a child
            // Untyped node (hierarchical retype); install its cap in the caller.
            match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Untyped(uid) => {
                        match crate::object::untyped_split(uid, a1, a2 as usize) {
                            Some(child) => match  {
                                sched::task_mut_ref(tid).caps.mint(
                                    crate::cap::ObjKind::Untyped(child),
                                    crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT,
                                    0,
                                )
                            } {
                                Some(s) => s as u64,
                                None => ERR_RANGE_ERROR,
                            },
                            None => ERR_RANGE_ERROR,
                        }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_RECVV_NB => {
            // rdi = ep, rsi = out u64 array, rdx = want count, rcx = optional
            // badge out ptr (0 = skip). Non-blocking.
            let ep = a0;
            let want = (a2 as usize).min(sched::MSG_WORDS);
            let cr3 =  { sched::task_mut_ref(tid).cr3 };
            if want > 0 {
                if cr3 == 0 || a1 < crate::user::USER_BASE
                    || crate::arch::probe_user_paddr(cr3, a1, true).is_none() { return ERR_FAILED_LOOKUP; }
            }
            if a3 != 0 && (cr3 == 0 || a3 < crate::user::USER_BASE
                || crate::arch::probe_user_paddr(cr3, a3, true).is_none()) { return ERR_FAILED_LOOKUP; }
            let mut m = sched::Msg::empty();
            let n = sched::try_recv_words(tid, ep, &mut m, want);
            if !write_user_words(tid, a1, &m.words, n) { return ERR_FAILED_LOOKUP; }
            // Only write the badge when a message was actually consumed (n > 0);
            // otherwise leave the caller's out word untouched.
            if n > 0 && a3 != 0 {
                let b = [m.badge];
                if !write_user_words(tid, a3, &b, 1) { return ERR_FAILED_LOOKUP; }
            }
            n as u64
        }
        OP_VCPU_CREATE => {
            // Pure mechanism: build a Vcpu object (VMXON/VMPTRLD + host return
            // state). All guest policy is the caller's job via vmwrite below.
            match crate::object::create_vcpu() {
                Some(id) => {
                    match  { sched::task_mut_ref(tid).caps.mint(
                        crate::cap::ObjKind::Vcpu(id),
                        crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT, 0) } {
                        Some(slot) => slot as u64,
                        None => { let _ = crate::object::destroy(id); ERR_OUT_OF_MEMORY }
                    }
                }
                None => ERR_OUT_OF_MEMORY,
            }
        }
        OP_VCPU_VMWRITE => {
            let slot = a0 as usize;
            let field = a1 as u32;
            let val = a2;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) if c.rights.contains(crate::cap::Rights::WRITE) => match crate::object::vcpu_handle(id) {
                        Some(h) if crate::vmm::vmwrite_field(h, field, val) => 0,
                        _ => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VCPU_VMREAD => {
            let slot = a0 as usize;
            let field = a1 as u32;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) if c.rights.contains(crate::cap::Rights::READ) => match crate::object::vcpu_handle(id) {
                        Some(h) => crate::vmm::vmread_field(h, field).unwrap_or(ERR_FAILED_LOOKUP),
                        None => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VCPU_RUN => {
            let slot = a0 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) if c.rights.contains(crate::cap::Rights::WRITE) => match crate::object::vcpu_handle(id) {
                        Some(h) => {
                            // seL4 VCPU_SetTCB: the vCPU runs under its bound
                            // TCB; only that TCB's task (or a caller holding
                            // it) may run it. Unbound vCPUs run in the caller.
                            let bound = crate::vmm::get_tcb(h).unwrap_or(0);
                            if bound != 0 {
                                let bt = crate::object::tcb_bound_tid(bound);
                                if bt > 0 && (bt as usize) != tid && !may_control(tid, bt as usize) {
                                    return ERR_INVALID_CAPABILITY;
                                }
                            }
                            let opt = crate::vmm::run(h);
                            if opt.is_none() { crate::serial::write_str("[mk]   RUN: run()=None\n"); }
                            opt.unwrap_or(ERR_INVALID_STATE)
                        }
                        None => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VCPU_FAULT_GPA => {
            // a0 = Vcpu cap slot -> GPA of the last EPT violation (seL4
            // VCPU_GET_FAULT_GPA). READ right required.
            let slot = a0 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) if c.rights.contains(crate::cap::Rights::READ) => {
                        crate::object::vcpu_handle(id).and_then(|h| crate::vmm::fault_gpa(h)).unwrap_or(ERR_FAILED_LOOKUP)
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_IOMMU_MAP => {
            // a0 = Iommu cap slot (WRITE), a1 = IOVA, a2 = HPA, a3 = size
            // (4096 or 2 MiB, 0 => 4096), a4 = perms bits (0 => RWX).
            let root = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Iommu(x) => match crate::object::iommu_root(x) { Some(r) => r, None => return ERR_FAILED_LOOKUP },
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            let size = if a3 == 0 { 4096u64 } else { a3 };
            let perms = if a4 == 0 { 7u64 } else { a4 };
            if crate::vmm::iommu_map(root, a1, a2, size, perms) { 0 } else { ERR_INVALID_STATE }
        }
        OP_IOMMU_UNMAP => {
            let root = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Iommu(x) => match crate::object::iommu_root(x) { Some(r) => r, None => return ERR_FAILED_LOOKUP },
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            if crate::vmm::iommu_unmap(root, a1) { 0 } else { ERR_INVALID_STATE }
        }
        OP_IOMMU_TRANSLATE => {
            // a0 = Iommu cap slot (READ), a1 = IOVA -> HPA | perms<<56 or u64::MAX.
            let root = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::Iommu(x) => match crate::object::iommu_root(x) { Some(r) => r, None => return ERR_FAILED_LOOKUP },
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            match crate::vmm::iommu_translate(root, a1) {
                Some((hpa, perms)) => (hpa & 0x000f_ffff_ffff_ffff) | ((perms & 7) << 56),
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_PT_SETLEVEL => {
            // a0 = PageTable cap (WRITE), a1 = level (0..3). The level defines
            // which bits of vaddr index the table (0=root .. 3=PT).
            match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::PageTable(id) => {
                        if a1 > 3 { return ERR_RANGE_ERROR; }
                        if crate::object::pagetable_set_level(id, a1) { 0 } else { ERR_INVALID_STATE }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_PT_LEVEL => {
            // a0 = PageTable cap slot: the level comes from the object's
            // frame-size-encoded tag: we store the level in frame_size bits
            // (0..3); default 3 (PT). Requires READ.
            match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::PageTable(id) => crate::object::pagetable_level(id).unwrap_or(ERR_FAILED_LOOKUP),
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_PT_PHYS => {
            match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::PageTable(id) => crate::object::pagetable_pa(id).unwrap_or(ERR_FAILED_LOOKUP),
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_PT_MAP => {
            // a0 = parent PageTable cap (WRITE), a1 = vaddr, a2 = child
            // PageTable cap slot (READ), a3 = perms (bit0 write, bit1 user).
            let (parent_pa, parent_level) = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::PageTable(id) => match (crate::object::pagetable_pa(id), crate::object::pagetable_level(id)) {
                        (Some(pa), Some(l)) => (pa, l),
                        _ => return ERR_INVALID_CAPABILITY,
                    },
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            let child_pa = match  { sched::task_mut_ref(tid).caps.get(a2 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::PageTable(id) => match crate::object::pagetable_pa(id) { Some(pa) => pa, None => return ERR_FAILED_LOOKUP },
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            if parent_level >= crate::pagetable::LEVEL_PT { return ERR_INVALID_ARGUMENT; }
            let slot = match crate::pagetable::slot_index(parent_level, a1) { Some(s) => s, None => return ERR_INVALID_CAPABILITY };
            if crate::pagetable::read_entry(parent_pa, slot) != 0 { return ERR_INVALID_CAPABILITY; }
            let mut perms = 0u64;
            if a3 & 1 != 0 { perms |= crate::pagetable::ENTRY_USER; } // write bit encoded by caller as 1=user,2=write? keep simple: bit0=user, bit1=write
            let _ = perms;
            let entry = crate::pagetable::table_entry(child_pa, (a3 & 1) << 2);
            crate::pagetable::write_entry(parent_pa, slot, entry);
            0
        }
        OP_PT_UNMAP => {
            let (pa, level) = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::PageTable(id) => match (crate::object::pagetable_pa(id), crate::object::pagetable_level(id)) {
                        (Some(pa), Some(l)) => (pa, l),
                        _ => return ERR_INVALID_CAPABILITY,
                    },
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            let slot = match crate::pagetable::slot_index(level, a1) { Some(s) => s, None => return ERR_INVALID_CAPABILITY };
            let old = crate::pagetable::read_entry(pa, slot);
            crate::pagetable::write_entry(pa, slot, 0);
            if old != 0 { 1 } else { 0 }
        }
        OP_PT_ENTRY => {
            let (pa, level) = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::PageTable(id) => match (crate::object::pagetable_pa(id), crate::object::pagetable_level(id)) {
                        (Some(pa), Some(l)) => (pa, l),
                        _ => return ERR_INVALID_CAPABILITY,
                    },
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            let slot = match crate::pagetable::slot_index(level, a1) { Some(s) => s, None => return ERR_INVALID_CAPABILITY };
            crate::pagetable::read_entry(pa, slot)
        }
        OP_PT_INSTALL => {
            // a0 = PageTable cap (WRITE, level 3), a1 = vaddr, a2 = Frame cap slot.
            let (pa, level) = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::PageTable(id) => match (crate::object::pagetable_pa(id), crate::object::pagetable_level(id)) {
                        (Some(pa), Some(l)) => (pa, l),
                        _ => return ERR_INVALID_CAPABILITY,
                    },
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            if level != crate::pagetable::LEVEL_PT { return ERR_INVALID_ARGUMENT; }
            let (phys, rights) = match  { sched::task_mut_ref(tid).caps.get(a2 as usize) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Frame(id) => match crate::object::frame_info(id) {
                        Some(p) => (p, c.rights),
                        None => return ERR_INVALID_CAPABILITY,
                    },
                    _ => return ERR_INVALID_CAPABILITY,
                },
                None => return ERR_INVALID_CAPABILITY,
            };
            let slot = match crate::pagetable::slot_index(level, a1) { Some(s) => s, None => return ERR_INVALID_CAPABILITY };
            if crate::pagetable::read_entry(pa, slot) != 0 { return ERR_INVALID_CAPABILITY; }
            let mut perms = crate::pagetable::ENTRY_USER | crate::pagetable::ENTRY_NX;
            if rights.contains(crate::cap::Rights::WRITE) { perms |= crate::pagetable::ENTRY_WRITE; }
            crate::pagetable::write_entry(pa, slot, crate::pagetable::leaf_entry(phys, perms));
            0
        }
        OP_IOMMU_ATTACH => {
            // a0 = Iommu cap slot (WRITE), a1 = PCI requester id. Builds the
            // VT-d root/context entries pointing at this domain's second-level
            // page table (seL4 IOMMU/DMA-domain attach).
            let root = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Iommu(x) => match crate::object::iommu_root(x) { Some(r) => r, None => return ERR_FAILED_LOOKUP },
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            if crate::vmm::iommu_attach(root, a1 as u16) { 0 } else { ERR_INVALID_STATE }
        }
        OP_IOMMU_CONTEXT => {
            // a0 = Iommu cap slot (READ), a1 = requester id -> encoded context
            // entry or ERR_FAILED_LOOKUP when the bus/context entry is absent.
            let root = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::Iommu(x) => match crate::object::iommu_root(x) { Some(r) => r, None => return ERR_FAILED_LOOKUP },
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            match crate::vmm::iommu_context(root, a1 as u16) {
                Some((present, s2, aw)) => (if present { 1u64 } else { 0 }) | (s2 << 1) | (aw << 57),
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_IOMMU_PLATFORM => {
            // a0 = Iommu cap slot (WRITE), a1 = optional unit MMIO base override
            // (0 = platform DT/ACPI node). Programs the remapping unit with this
            // domain's root/stream/context table. Returns 1 if a unit was
            // programmed, 0 when no unit exists, u64::MAX on a bad cap.
            let root = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Iommu(x) => match crate::object::iommu_root(x) { Some(r) => r, None => return ERR_FAILED_LOOKUP },
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            if crate::vmm::iommu_platform_attach_at(root, a1) { 1 } else { 0 }
        }
        OP_VCPU_SET_EPT => {
            // a0 = Vcpu cap slot (WRITE), a1 = Ept cap slot (READ). seL4
            // VCPU_SetEPTP: the kernel programs EPTP from a validated Ept object
            // (the VMM never writes EPTP itself).
            let vid = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Vcpu(x) => x,
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            let eid = match  { sched::task_mut_ref(tid).caps.get(a1 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::Ept(x) => x,
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            let ept_root = match crate::object::ept_root(eid) { Some(r) => r, None => return ERR_FAILED_LOOKUP };
            let vh = match crate::object::vcpu_handle(vid) { Some(h) => h, None => return ERR_FAILED_LOOKUP };
            if crate::vmm::set_eptp(vh, ept_root) { 0 } else { ERR_INVALID_STATE }
        }
        OP_VCPU_GET_EPT => {
            let vid = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::Vcpu(x) => x,
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            crate::object::vcpu_handle(vid)
                .and_then(|h| crate::vmm::get_eptp(h))
                .unwrap_or(ERR_INVALID_CAPABILITY)
        }
        OP_EPT_MAP => {
            // a0 = Ept cap slot (WRITE), a1 = gpa, a2 = hpa, a3 = size
            // (4096 or 2 MiB), a4 = perms bucket (bit0=R, bit1=W, bit2=X; 0 = RWX).
            // seL4 EPT_Map: kernel allocates the lower tables, validates
            // alignment and replaces nothing.
            let root = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Ept(x) => match crate::object::ept_root(x) { Some(r) => r, None => return ERR_FAILED_LOOKUP },
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            let size = if a3 == 0 { 4096u64 } else { a3 };
            let perms = if a4 == 0 { 7u64 } else { a4 };
            if crate::vmm::ept_map(root, a1, a2, size, perms) { 0 } else { ERR_INVALID_STATE }
        }
        OP_EPT_UNMAP => {
            let root = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Ept(x) => match crate::object::ept_root(x) { Some(r) => r, None => return ERR_FAILED_LOOKUP },
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            if crate::vmm::ept_unmap(root, a1) { 0 } else { ERR_INVALID_STATE }
        }
        OP_EPT_TRANSLATE => {
            // a0 = Ept cap slot (READ), a1 = gpa -> HPA | (perms << 56), or
            // u64::MAX when unmapped.
            let root = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::Ept(x) => match crate::object::ept_root(x) { Some(r) => r, None => return ERR_FAILED_LOOKUP },
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            match crate::vmm::ept_translate(root, a1) {
                Some((hpa, perms)) => (hpa & 0x000f_ffff_ffff_ffff) | ((perms & 7) << 56),
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VCPU_SET_TCB => {
            // a0 = Vcpu cap slot (WRITE), a1 = caller's Tcb cap slot (or
            // u64::MAX to unbind). seL4 VCPU_SetTCB: the vCPU runs under the
            // bound TCB; a task that does not own the bound TCB cannot run it.
            let slot = a0 as usize;
            let vid = match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Vcpu(x) => x,
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            let tcb_id = if a1 == u64::MAX { 0 } else {
                match  { sched::task_mut_ref(tid).caps.get(a1 as usize) } {
                    Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                        crate::cap::ObjKind::Tcb(x) => x,
                        _ => return ERR_INVALID_CAPABILITY,
                    },
                    _ => return ERR_INVALID_CAPABILITY,
                }
            };
            match crate::object::vcpu_handle(vid) {
                Some(h) if crate::vmm::set_tcb(h, tcb_id) => 0,
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VCPU_GET_TCB => {
            let slot = a0 as usize;
            let vid = match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::Vcpu(x) => x,
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            match crate::object::vcpu_handle(vid).and_then(|h| crate::vmm::get_tcb(h)) {
                Some(0) => ERR_INVALID_CAPABILITY, // unbound
                Some(t) => t,
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VCPU_INJECT_IRQ => {
            // a0 = Vcpu cap slot (WRITE), a1 = vector (0 clears the pending
            // injection). seL4 VCPU_InjectIRQ equivalent.
            let slot = a0 as usize;
            let vid = match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Vcpu(x) => x,
                    _ => return ERR_INVALID_CAPABILITY,
                },
                _ => return ERR_INVALID_CAPABILITY,
            };
            match crate::object::vcpu_handle(vid) {
                Some(h) if crate::vmm::inject_irq(h, a1 as u8) => 0,
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VCPU_EXITINFO => {
            let slot = a0 as usize;
            let which = a1;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) if c.rights.contains(crate::cap::Rights::READ) => match crate::object::vcpu_handle(id) {
                        Some(h) => if which == 1 {
                            crate::vmm::exit_reason(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 5 {
                            crate::vmm::host_cr3(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 6 {
                            crate::vmm::guest_rax(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 7 {
                            crate::vmm::io_qual(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 8 {
                            crate::vmm::guest_rbx(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 9 {
                            crate::vmm::guest_rcx(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 10 {
                            crate::vmm::guest_rdx(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 11 {
                            crate::vmm::guest_rsi(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 12 {
                            crate::vmm::guest_rdi(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 13 {
                            crate::vmm::guest_rbp(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 20 {
                            crate::vmm::guest_r8(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 21 {
                            crate::vmm::guest_r9(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 22 {
                            crate::vmm::guest_r10(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 23 {
                            crate::vmm::guest_r11(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 24 {
                            crate::vmm::guest_r12(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 25 {
                            crate::vmm::guest_r13(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 30 {
                            crate::vmm::last_cr2(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 31 {
                            crate::vmm::last_pgs(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else if which == 32 {
                            crate::vmm::last_pkgs(h).unwrap_or(ERR_FAILED_LOOKUP)
                        } else {
                            crate::vmm::exit_qual(h).unwrap_or(ERR_FAILED_LOOKUP)
                        },
                        None => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VCPU_CAPMSR => {            // Read-only VMX capability MSRs (IA32_VMX_*). These encode which
            // control bits the CPU supports; the userland VMM needs them to pick
            // valid execution controls. Pure read mechanism — no policy.
            let slot = a0 as usize;
            let msr = a1 as u32;
            let is_cap = matches!(msr, 0x480..=0x490);
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if is_cap => match c.kind {
                    crate::cap::ObjKind::Vcpu(_) if c.rights.contains(crate::cap::Rights::READ) => crate::vmm::cap_msr(msr),
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VCPU_SETESI => {
            let slot = a0 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) if c.rights.contains(crate::cap::Rights::WRITE) => match crate::object::vcpu_handle(id) {
                        Some(h) => { crate::vmm::set_guest_esi(h, a1); 0 }
                        None => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VCPU_GETGPR => {
            let slot = a0 as usize;
            let idx = a1;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) if c.rights.contains(crate::cap::Rights::READ) => match crate::object::vcpu_handle(id) {
                        Some(h) => crate::vmm::guest_gpr(h, idx).unwrap_or(ERR_FAILED_LOOKUP),
                        None => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VCPU_SETGPR => {
            let slot = a0 as usize;
            let idx = a1;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) if c.rights.contains(crate::cap::Rights::WRITE) => match crate::object::vcpu_handle(id) {
                        Some(h) => { crate::vmm::set_guest_gpr(h, idx, a2); 0 }
                        None => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_MSR => {
            // Host MSR mechanism. rdi=0 => read (rsi=msr); rdi=1 => write (rsi=msr,
            // rdx=value).
            //
            // Reads go through vmm::msr_read, which only services an allowlist of
            // architectural MSRs (others read as 0), so a read cannot #GP the host.
            //
            // Writes are a ring-0 privilege: an arbitrary wrmsr (LSTAR/EFER/
            // APIC_BASE/...) would let any task hijack the kernel or wedge a CPU.
            // The only legitimate writer is a ring-3 VMM emulating guest MSR
            // writes (the syscall/segment-base MSRs of a Vcpu it owns), so a write
            // requires:
            //   (1) the caller holds a WRITE capability to a Vcpu object, and
            //   (2) the MSR is in the guest-emulation allowlist (STAR/LSTAR/CSTAR/
            //       FMASK and FS_BASE/GS_BASE/KERNEL_GS_BASE).
            let msr = a1 as u32;
            // Write value: explicit third argument (a2) when supplied, else the
            // packed msr|value<<32 form used by easyrt msr_write.
            let val = if a2 != 0 { a2 } else { a1 >> 32 };
            if a0 == 1 {
                let allowed = matches!(msr,
                    0xc0000081..=0xc0000084 | 0xc0000100..=0xc0000103);
                let has_vcpu = {
                    let caps = & { sched::task_mut_ref(tid) }.caps;
                    let cap = caps.capacity();
                    let mut found = false;
                    for slot in 0..cap {
                        if let Some(c) = caps.get(slot) {
                            if c.rights.contains(crate::cap::Rights::WRITE) {
                                if let crate::cap::ObjKind::Vcpu(_) = c.kind { found = true; break; }
                            }
                        }
                    }
                    found
                };
                if !allowed || !has_vcpu { return ERR_NOT_SUPPORTED; }
                crate::vmm::msr_write(msr, val);
                0
            } else {
                crate::vmm::msr_read(msr)
            }
        }
        OP_VCPU_TRAPIO => {
            let slot = a0 as usize;
            let port = a1 as u16;
            let trap = a2 != 0;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) if c.rights.contains(crate::cap::Rights::WRITE) => match crate::object::vcpu_handle(id) {
                        Some(h) => { crate::vmm::trap_io(h, port, trap); 0 }
                        None => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_THREAD_CREATE => {
            // rdi = entry, rsi = user stack top, rdx = arg (passed in a register to
            // the new thread's start). Creates a TCB that SHARES the caller's CR3
            // (seL4 VSpace sharing): memory is common to both threads. Returns tid.
            match sched::thread_create(tid, a0, a1, a2) {
                Some(c) => c as u64,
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
        OP_VCPU_MSR_PASSTHRU => {
            let slot = a0 as usize;
            let msr = a1 as u32;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) if c.rights.contains(crate::cap::Rights::WRITE) => match crate::object::vcpu_handle(id) {
                        Some(h) => { crate::vmm::msr_passthrough(h, msr); 0 }
                        None => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_VCPU_SETMSRSHADOW => {
            let slot = a0 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) if c.rights.contains(crate::cap::Rights::WRITE) => match crate::object::vcpu_handle(id) {
                        Some(h) => { crate::vmm::set_guest_msr_shadow(h, a1 as u32, a2); 0 }
                        None => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_CALL_TIMEOUT => {
            // rdi = send_ep, rsi = reply_ep, rdx = word, r10 = timeout ticks.
            // Returns the reply word, or ERR_PEER_DIED / ERR_TIMEOUT if the peer
            // died / the deadline elapsed (liveness).
            let mut m = sched::Msg::empty();
            m.words[0] = a2;
            m.len = 1;
            sched::call_expect_timeout(tid, a0, a1, m, 1, a3)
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
        OP_NOTIFY_TRY => {
            // Non-blocking notification consume: take the pending bits of the
            // Notification cap in slot rdi (0 if none). Lets a supervisor poll in
            // its own loop without blocking on a single notification.
            let slot = a0 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Notification(id)
                        if c.rights.contains(crate::cap::Rights::READ)
                            || c.rights.contains(crate::cap::Rights::WRITE)
                            || c.rights.contains(crate::cap::Rights::SEND)
                            || c.rights.contains(crate::cap::Rights::GRANT) =>
                    {
                        crate::object::try_consume(id).unwrap_or(0)
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_TASK_STATE => {
            // Raw task state (for supervisors to tell FAULTED from DEAD).
            let t = a0 as usize;
            if t < sched::MAX_TASKS { sched::task_ref(t).state as u64 } else { 0 }
        }
        OP_SPAWN_SUSPEND => {
            // Like TCB_M_SPAWN but the child is left STOPPED (not runnable): the
            // spawner wires its caps, then releases it with TCB_M_TASK_START.
            let ptr = a0 as *const u8;
            let len = a1 as usize;
            if len == 0 || len > 8 * 1024 * 1024 {
                ERR_RANGE_ERROR
            } else {
                let _ = ptr;
                match copy_user_into(tid, a0, len) {
                    Some(buf) => match sched::spawn_child_suspended(tid, &buf) {
                        Some(c) => c as u64,
                        None => ERR_OUT_OF_MEMORY,
                    },
                    None => ERR_FAILED_LOOKUP,
                }
            }
        }
        OP_TASK_START => {
            // Ownership gate (issue #5 pattern): only the spawner/parent (or the
            // task itself) may release a suspended task. Without this any task
            // could start any other zone's suspended task.
            if !may_control(tid, a0 as usize) { ERR_MISSING_CAPABILITY }
            else if sched::start_task(a0 as usize) { 1 } else { ERR_INVALID_STATE }
        }
        OP_TCB_CREATE => {
            // a0 = VSpace cap slot, a1 = entry, a2 = stack top, a3 = arg.
            // Create a user task running in that VSpace (seL4 TCB+VSpace model: a
            // user-space loader builds the VSpace from Frames, then creates a TCB
            // bound to it). The caller owns the task (parent = caller).
            let vs = match  { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::VSpace(vid) => Some(vid),
                    _ => None,
                },
                _ => None,
            };
            match vs.and_then(|vid| crate::object::vspace_root(vid)) {
                Some(root) => match sched::create_task_in_space(tid, root, a1, a2, a3) {
                    Some(c) => c as u64,
                    None => ERR_OUT_OF_MEMORY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_TCB_SET_DELEGATE => {
            // a0 = tid, a1 = 0/1: enable (or clear) syscall delegation. When on,
            // the task's syscalls are saved into its TCB register context and
            // delivered to its fault endpoint as kind-3 fault messages.
            let target = a0 as usize;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) { return ERR_MISSING_CAPABILITY; }
            if sched::set_delegating(target, a1 != 0) { 0 } else { ERR_INVALID_STATE }
        }
        OP_TCB_SET_TLS => {
            // a0 = tid, a1 = TLS base (x86 FS_BASE / aarch64 TPIDR_EL0 / riscv tp).
            let target = a0 as usize;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) { return ERR_MISSING_CAPABILITY; }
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
            if !is_handler && !may_control(tid, target) { return ERR_MISSING_CAPABILITY; }
            if sched::resume_task(target) { 1 } else { ERR_INVALID_STATE }
        }
        OP_TCB_SET_SPACE => {
            // a0 = tid, a1 = VSpace cap slot: switch a task's address space.
            let target = a0 as usize;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) { return ERR_MISSING_CAPABILITY; }
            match  { sched::task_mut_ref(tid).caps.get(a1 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::VSpace(vid) => match crate::object::vspace_root(vid) {
                        Some(root) => { sched::set_task_space(target, root); 0 }
                        None => ERR_INVALID_CAPABILITY,
                    },
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_TCB_READ_REGS => {
            // a0 = tid, a1 = caller out ptr, a2 = count (<= TRAP_WORDS).
            // Reads the task's TCB register context (seL4 TCB.ReadRegisters).
            let target = a0 as usize;
            if !may_control(tid, target) && !fault_handler_for(tid, target) { return ERR_MISSING_CAPABILITY; }
            let n = core::cmp::min(a2 as usize, crate::arch::TRAP_WORDS);
            if n == 0 { return 0; }
            match sched::delegated_frame(target) {
                Some(w) => {
                    if !write_user_words(tid, a1, &w, n) { return ERR_FAILED_LOOKUP; }
                    n as u64
                }
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_TCB_WRITE_REGS => {
            // a0 = tid, a1 = caller in ptr, a2 = count (<= TRAP_WORDS).
            let target = a0 as usize;
            if !may_control(tid, target) && !fault_handler_for(tid, target) { return ERR_MISSING_CAPABILITY; }
            let n = core::cmp::min(a2 as usize, crate::arch::TRAP_WORDS);
            if n == 0 { return 0; }
            let mut w = [0u64; crate::arch::TRAP_WORDS];
            if !read_user_words(tid, a1, n, &mut w) { return ERR_FAILED_LOOKUP; }
            if sched::write_delegated_frame(target, &w, n) { n as u64 } else { ERR_INVALID_STATE }
        }
        OP_TCB_GET_TLS => {
            let target = a0 as usize;
            if !may_control(tid, target) { return ERR_MISSING_CAPABILITY; }
            sched::get_tls_base(target).unwrap_or(ERR_FAILED_LOOKUP)
        }
        OP_TCB_TASK_EXIT_CODE => {
            let target = a0 as usize;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) {
                return ERR_INVALID_CAPABILITY;
            }
            // A full u64::MAX is also the "not available" sentinel: report a
            // recorded -1 exit code as u64::MAX (indistinguishable, same value).
            sched::task_exit_code_opt(target).unwrap_or(ERR_FAILED_LOOKUP)
        }
        n => {
            serial::write_str("[mk]   unknown op ");
            serial::write_u32(n as u32);
            serial::write_str("\n");
            ERR_INVALID_CAPABILITY
        }
    }
}
