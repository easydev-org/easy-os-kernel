//! ABI v2 syscall numbers, INVOKE method numbers and internal opcodes.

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
/// Configure this CNode's guard word and guard depth (seL4 CNode guard): when
/// the CNode is a task's CSpace root, slots are decoded as
/// `guard(depth bits) | index`. depth 0 disables the guard.
pub const CNODE_M_SET_GUARD: u32 = 18;
/// Configure the CNode fixed size (2^bits slots, seL4 CNode size).
pub const CNODE_M_SET_SIZE: u32 = 19;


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
pub const TCB_M_CAP_RESUME: u32 = 31;
/// Tcb-cap query: the scheduler task tid bound to this Tcb capability.
pub const TCB_M_CAP_TID: u32 = 32;
/// seL4 TCB_GetCSpace: install a CNode cap to the bound task CSpace.
pub const TCB_M_CAP_GET_SPACE: u32 = 33;
/// easyos extension methods on the caller's Tcb capability (platform/virt
/// helpers; distinct numbers so they never collide with TCB_M_CAP_*).
pub const TCB_M_VCPU_CREATE: u32 = 200;
pub const TCB_M_REGION_CREATE: u32 = 201;
pub const TCB_M_DEVICE_PLATFORM: u32 = 202;
pub const TCB_M_DOMAIN_SCHEDULE: u32 = 203;
// All TCB methods are invoked on a Tcb object capability (seL4 model); there
// is no Root/tid-based TCB method anymore.
pub const TCB_M_SET_PRIORITY: u32 = 61;
/// seL4 TCB_SetMCPriority / TCB_GetMCPriority (root methods on a tid).
pub const TCB_M_SET_DOMAIN: u32 = 76;  // (tid, domain)
pub const TCB_M_GET_DOMAIN: u32 = 77;  // (tid) -> domain
pub const TCB_M_SET_MCP: u32 = 72;
pub const TCB_M_GET_MCP: u32 = 73;
/// seL4 IRQControl_Get: invoked on the IRQControl capability; a1 = IRQ line.
pub const IRQCONTROL_M_GET: u32 = 10;
/// IRQControl_Get (no longer a Root method).
#[allow(dead_code)]
pub const IRQ_M_GET: u32 = IRQCONTROL_M_GET;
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
/// Query the bound task's IPC buffer user VA (seL4 IPC buffer pointer).
pub const TCB_M_CAP_IPC_BUF: u32 = 36;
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
/// Retype into a target CNode with explicit destination slot and guard depth
/// (seL4 Untyped_Retype destination). a1 = user pointer to a u64[6] descriptor:
/// [offset, type, fsize, count, dst_cnode_cap_slot, dst_offset].
/// dst_cnode_cap_slot == u64::MAX -> the caller's own CSpace root;
/// dst_offset == u64::MAX -> pick the first contiguous free run.
pub const UNTYPED_M_RETYPE_INTO: u32 = 14;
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
#[allow(dead_code)]
pub const REGION_M_CREATE: u32 = 14;
pub const PAGE_M_MAP: u32 = 10;
pub const PAGE_M_PHYS: u32 = 11;
pub const DEVICE_M_MAP: u32 = 10;
#[allow(dead_code)]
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
#[allow(dead_code)]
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
pub const OP_CNODE_SET_GUARD: u64 = 245;
pub const OP_UNTYPED_RETYPE_INTO: u64 = 246;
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


// ---- Tcb-capability methods (seL4 TCB_*), all addressed by the Tcb cap ----
pub const OP_CNODE_SET_SIZE: u64 = 261;
pub const OP_TCB_CAP_SET_SC: u64 = 248;
pub const OP_TCB_CAP_TICKS_RUN: u64 = 249;
pub const OP_TCB_CAP_DISABLE_FPU: u64 = 250;
pub const OP_TCB_CAP_SET_MCP: u64 = 251;
pub const OP_TCB_CAP_GET_MCP: u64 = 252;
pub const OP_TCB_CAP_SET_DOMAIN: u64 = 253;
pub const OP_TCB_CAP_GET_DOMAIN: u64 = 254;
pub const OP_TCB_CAP_SET_DELEGATE: u64 = 255;
pub const OP_TCB_CAP_EXIT_CODE: u64 = 256;
pub const OP_TCB_CAP_ALIVE: u64 = 257;
pub const OP_TCB_CAP_STATE: u64 = 258;
pub const OP_TCB_CAP_FAULT_INFO: u64 = 259;
pub const OP_TCB_CAP_SC_REMAINING: u64 = 260;
pub const OP_TCB_CAP_TID: u64 = 262;
pub const OP_TCB_CAP_UNPARK: u64 = 263;
pub const OP_TCB_CAP_GET_SPACE: u64 = 264;
pub const OP_TCB_CAP_IPC_BUF: u64 = 265;
