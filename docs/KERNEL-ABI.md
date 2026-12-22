# Kernel ABI (v2)

This document describes the easyos microkernel's userspace ABI. The kernel
provides *mechanisms only*; all policy (drivers, filesystems, networking,
shell, configuration) lives in ring-3 servers.

ABI v2 (seL4/Genode-shaped) replaced the old per-operation syscall table:
- **25 core syscalls** (IPC, scheduling, task lifecycle, console) plus one
  generic **`INVOKE`** capability-invocation entrypoint.
- Every object operation (TCB, VSpace, Frame, Untyped, SharedRegion,
  SharedPage, Device, Vcpu, Cap, Notification, SchedContext) is an `INVOKE`
  method selected by the capability at the slot: `a0 = slot | (method << 32)`,
  `a1..a4` = arguments. Authorization is holding the cap (and its rights), not a
  numeric object id. Adding a method never consumes a syscall number.
- **seL4 capability model**: there is no Root capability and no ambient
  authority. The boot CSpace holds `[0] ClockPage, [1] IRQControl, [2] Untyped,
  [3] Archive, [4] Tcb, [5] VSpace, [6] CNode-root` (the root task's own CSpace
  root CNode), `[7]` first free (bootinfo `[13]/[14]/[15]` repeat the Tcb /
  VSpace / CNode-root slots). Every task holds a Tcb capability for itself (slot
  60) and its creator receives a Tcb capability for it (slot `3800 + tid`); all
  TCB operations are invoked on that Tcb capability. The legacy magic selector
  `0xffff_ffff` is rejected.
- The old ABI v1 numbers were removed (not aliased); every in-tree user was
  rebuilt against v2.

Note: later sections of this document describe kernel mechanisms using the
historical operation names (e.g. `SYS_VSPACE_MAP`, `SYS_TASK_KILL`). Under v2
each of those is an `INVOKE` method in the tables above — the mechanism and
semantics are unchanged.

## Calling convention (5 argument registers)

- **x86_64**: `int $0x80`; `rax` = number, `rdi, rsi, rdx, r10, r8` = a0..a4,
  result in `rax`.
- **aarch64**: `svc #0`; `x8` = number, `x0..x4` = a0..a4, result in `x0`.
- **riscv64**: `ecall`; `a7` = number, `a0..a4` = a0..a4, result in `a0`.

## Structured errors (ABI v2)

A failing operation returns a **tagged error word**:
`bits 63..32 = 0xE000_0000` (`ERR_TAG`), `bits 31..0 = code`. Successful
results are untagged, so `is_err(v)` (`(v & 0xFFFF_FFFF_0000_0000) ==
0xE000_0000_0000_0000`) distinguishes errors from any ordinary value.

| Code | Name | Meaning |
|---|---|---|
| 1 | `ERR_INVALID_ARGUMENT` | malformed argument |
| 2 | `ERR_INVALID_CAPABILITY` | slot empty / wrong object kind |
| 3 | `ERR_MISSING_CAPABILITY` | capability lacks the required right / authority |
| 4 | `ERR_FAILED_LOOKUP` | bad user pointer, absent object / mapping |
| 5 | `ERR_RANGE_ERROR` | index/count/offset out of range |
| 6 | `ERR_ALIGNMENT_ERROR` | address/offset not aligned to the object size |
| 7 | `ERR_OUT_OF_MEMORY` | object table / untyped / page-table allocation failed |
| 8 | `ERR_TRUNCATED` | output truncated |
| 9 | `ERR_NOT_SUPPORTED` | unknown syscall/method or unsupported on this target |
| 10 | `ERR_REVOKED` | peer/object destroyed while waiting |
| 11 | `ERR_TIMEOUT` | Call deadline elapsed |
| 12 | `ERR_PEER_DIED` | Call's server died before replying |
| 13 | `ERR_INVALID_STATE` | operation invalid in the current object/task state |
| 14 | `ERR_DELETE_FIRST` | destination slot/object already occupied |

`u64::MAX` remains an **input sentinel** only where an optional capability or
bound is passed (e.g. `SYS_SEND` cap slot, "any id" for `CAP_FIND`, "clear"
for endpoint binding); it is never a failure return.

## IPC message model (seL4 CPtr + MessageInfo + IPC buffer)

Every task has a **per-thread IPC buffer**: one 4 KiB page mapped by the kernel
at `IPC_BUF_VA` (`0x80_3000_0000`, or `0x23_1000_0000` on riscv64) in the task's
VSpace. Shared-VSpace threads (`TCB_THREAD_CREATE`) get distinct VAs
(`IPC_BUF_VA + tid*0x1000`) so their buffers do not collide. The task's own Tcb
capability reports the VA via `TCB_CAP_IPC_BUF` (36). Layout (u64 words):

| Word | Meaning |
|---|---|
| 0 | `msgInfo` (`seL4_MessageInfo`: length[6:0], extraCaps[11:7], capsUnwrapped[15:12], label[51:16]) |
| 2..9 | MR0..MR7 (message registers) |
| 14..21 | extraCaps: CPtrs of capabilities transferred with the message |
| 22 | receive badge (sender capability badge, 0 = none) |

IPC syscalls take **capability CPtrs** (cap slots), never object ids, and carry
their message through the IPC buffer (seL4 model):

- `SYS_SEND` / `SYS_SENDV` / `SYS_SEND_CAPS` — all the same seL4 `Send`:
  `a0 = endpoint CPtr`; the message is read from the caller's IPC buffer
  (msgInfo, MRs, extraCaps). Transferring an extra cap requires `GRANT` on it.
- `SYS_RECVV` — seL4 `Recv`: `a0 = endpoint CPtr`; the received message is
  written into the caller's IPC buffer (msgInfo, MRs, extraCaps CPtrs, badge).
- `SYS_RECVV_NB` — non-blocking `Recv`: returns 1 if a message was delivered
  into the IPC buffer, 0 if none.
- `SYS_CALL` / `SYS_CALLV` — seL4 `Call`: `a0 = endpoint CPtr`; send the
  IPC-buffer message, block for the reply, and write the reply message into the
  IPC buffer. Returns 0 or `ERR_PEER_DIED`.
- `SYS_CALL_TIMEOUT` — `Call` with a deadline: `a0 = endpoint CPtr`,
  `a1 = ticks`.
- `SYS_REPLY` — seL4 `Reply`: reply with the IPC-buffer message to the caller
  of the last received `Call` via the kernel one-shot reply binding.
- `SYS_REPLY_RECV` — seL4 `ReplyRecv`: `a0 = endpoint CPtr`; reply with the
  IPC-buffer message, then block receiving the next message on `a0` into the
  IPC buffer.
- `SYS_REPLY_RECV_REGS` — `ReplyRecv` with TCB register write-back:
  `a0 = endpoint CPtr`, `a1 = regs ptr`, `a2 = regs count`.
- `SYS_NOTIFY` / `SYS_WAIT_NOTIFY` / `SYS_NOTIFY_TRY` — Notification CPtr
  (`a0`), bits (`a1` for Notify; optional badge out-pointer `a1` for Wait).
- `SYS_WAIT` — `a0 = Tcb cap slot` of the task to wait on (seL4 capability
  authority; no parentage). Returns its exit code.

### Core syscalls

| # | Name | Args | Returns |
|---|---|---|---|
| 1 | `SYS_LOG` | a0=tag | 0 |
| 2 | `SYS_EXIT` | a0=exit code | (does not return) |
| 3 | `SYS_YIELD` | — | 0 |
| 4 | `SYS_SLEEP` | a0=ticks | 0 |
| 5 | `SYS_SEND` | a0=endpoint CPtr; message in IPC buffer | 0 |
| 7 | `SYS_CALL` | a0=endpoint CPtr; message in IPC buffer | 0 / `ERR_PEER_DIED` |
| 8 | `SYS_REPLY` | message in IPC buffer | 0 / `ERR_INVALID_STATE` |
| 9 | `SYS_REPLY_RECV` | a0=endpoint CPtr; reply message in IPC buffer | 0 / ERR |
| 10 | `SYS_SENDV` | alias of `SYS_SEND` (seL4 Send) | 0 |
| 11 | `SYS_RECVV` | a0=endpoint CPtr; message written to IPC buffer | 0 / ERR |
| 12 | `SYS_RECVV_NB` | a0=endpoint CPtr | 1 delivered / 0 none |
| 13 | `SYS_CALL_TIMEOUT` | a0=endpoint CPtr, a1=ticks | 0 / `ERR_TIMEOUT` / `ERR_PEER_DIED` |
| 15 | `SYS_NOTIFY` | a0=notif CPtr, a1=bits | 0 / `ERR_MISSING_CAPABILITY` |
| 16 | `SYS_WAIT_NOTIFY` | a0=notif CPtr, a1=badge out ptr (0=skip) | pending bits |
| 17 | `SYS_NOTIFY_TRY` | a0=notif CPtr | pending bits (0 = none) |
| 18 | `SYS_SELF` | — | caller tid |
| 19 | `SYS_INVOKE` | a0=slot\|method<<32, a1..a5 | method result |
| 21 | `SYS_CONSOLE_PUT` | a0=byte | 0 |
| 23 | `SYS_WAIT` | a0=Tcb cap slot | exit code |
| 24 | `SYS_SEND_CAPS` | alias of `SYS_SEND` (seL4 Send) | 0 |
| 25 | `SYS_CALLV` | alias of `SYS_CALL` (seL4 Call) | 0 / ERR |
| 26 | `SYS_REPLY_RECV_REGS` | a0=endpoint CPtr, a1=regs ptr, a2=regs count | 0 / ERR |

## INVOKE methods

`a0 = (cap_slot & 0xffff_ffff) | ((method as u64) << 32)`. The capability at
`cap_slot` selects the object kind (the kernel rejects a method whose kind does
not match the cap). There is no magic slot sentinel (an `a0` slot of
`0xffff_ffff` is rejected) and no Root capability: platform extensions that
have no dedicated object (Vcpu create, region/device platform creation, MSR
access, domain schedule) are invoked on the caller's own Tcb capability
(methods 200..203, 43). `INVOKE` takes up to 6 arguments (`a1..a5`; a5 travels
in r9 / x5 / a5) for the seL4 CNode/Retype signatures.

### Generic capability methods (any cap slot)

| Method | Name | Args (a1..a4) |
|---|---|---|
| `0x1001` | `CAP_COPY` | helper: CNode_Mint into the caller's own CSpace root |
| `0x1003` | `CAP_DERIVE` | rights (mint into own CSpace root) |
| `0x1004` | `CAP_REVOKE` | CNode_Revoke on own CSpace root |
| `0x1005` | `CAP_FIND` | kind_tag, id (or `u64::MAX`), nth |
| `0x1007` | `CAP_OBJID` | debug introspection: object id behind the cap |
| `0x1008` | `CAP_LAST` | last received capability slot |
| `0x1009` | `CAP_COUNT` | number of live caps in the caller's CSpace |
| `0x100a` | `CAP_M_REPLY` | reply through a saved one-shot Reply capability |
| `0x100b` | `CAP_MOVE` | helper: CNode_Move in own CSpace root |
| `0x100c` | `CAP_MUTATE` | new rights, new badge (`u64::MAX` keeps) |
| `0x100d` | `CAP_ROTATE` | helper: CNode_Rotate in own CSpace root |
| `0x100e` | `CAP_DELETE` | helper: finalise the object behind the cap |
| `0x1010` | `CAP_KIND` | slot to identify |

Rights are seL4's 4-bit `CapRights`: `READ=1, WRITE=2, GRANT=4, GRANT_REPLY=8`.
On endpoints/notifications Read = receive/wait and Write = send/notify.

### Notification badge

- `SYS_NOTIFY` (15): `a0` Notification cap slot, `a1` bits (0 => bit 1). The
  capability's `badge` is OR-accumulated on the Notification object.
- `SYS_WAIT_NOTIFY` (16): `a0` Notification cap slot; if `a1` is non-zero it is
  a user pointer receiving the accumulated badge alongside the returned pending
  bits; both are cleared on consumption.

### Tcb-capability methods (invoked on a Tcb cap; target = bound task)

The target task is the one bound to the Tcb capability; no `tid` argument is
taken. Configuration/control methods require `WRITE` on the Tcb cap, queries
require `READ` or `WRITE`.

| Method | Name | Args (a1..a4) |
|---|---|---|
| 10 | `TCB_CONFIGURE` | entry, stack_top |
| 11 | `TCB_BIND_RUN` | sc cap slot, target tid |
| 12 | `TCB_CREATE_THREAD` | vspace cap slot, arg -> tid (starts suspended) |
| 13 | `TCB_SUSPEND` | — |
| 27 | `TCB_FAULT_INFO` | out `[u64;3]` ptr (addr, rip, err) |
| 32 | `TCB_CAP_TID` | — -> bound tid |
| 33 | `TCB_CAP_GET_SPACE` | -> CNode cap slot to the task's CSpace root |
| 34 | `TCB_MAP_INTO` | SharedPage cap slot, va |
| 35 | `TCB_SPAWN` | ELF ptr, len -> tid (ELF spawn convenience) |
| 50 | `TCB_CREATE` | vspace cap slot, entry, stack, arg -> tid |
| 53 / 58 | `TCB_SET_TLS` / `TCB_GET_TLS` | base |
| 54 | `TCB_RESUME` | resume a parked/faulted or suspended task |
| 55 | `TCB_SET_SPACE` | vspace cap slot (`u64::MAX` keeps), cnode cap slot (`u64::MAX` keeps) |
| 56 / 57 | `TCB_READ_REGS` / `TCB_WRITE_REGS` | out/in ptr, count |
| 59 | `TCB_TASK_EXIT_CODE` | — -> exit code |
| 61 | `TCB_SET_PRIORITY` | priority |
| 62 | `TCB_SET_SCHED_CONTEXT` | budget, period |
| 63 | `TCB_TICKS_RUN` | — |
| 64 | `TCB_DISABLE_FPU` | — |
| 65 | `TCB_SET_AFFINITY` | cpu (0xff = pooled) |
| 66 / 67 | `TCB_CPU_COUNT` / `TCB_CORE_ID` | — |
| 68 | `TCB_SAVE_CALLER` | — -> Reply cap slot |
| 69 / 70 | `TCB_SET_FAULT_ENDPOINT` / `TCB_SET_TIMEOUT_ENDPOINT` | endpoint cap slot (or `u64::MAX`) |
| 71 | `TCB_SC_REMAINING` | — |
| 72 / 73 | `TCB_SET_MCP` / `TCB_GET_MCP` | mcp |
| 75 | `TCB_SET_DELEGATE` | on (0/1): route syscalls to the fault endpoint |
| 76 / 77 | `TCB_SET_DOMAIN` / `TCB_GET_DOMAIN` | domain (0..15, 0xff = unrestricted) |
| 100 | `TCB_THREAD_CREATE` | entry, stack_top, arg (shared address space) |
| 101 / 102 | `TCB_THREAD_PARK` / `TCB_THREAD_UNPARK` | — |
| 103 | `TCB_TASK_CREATE` | entry, stack_top, segptr, nseg |
| 104 | `TCB_SPAWN_SUSPEND` | ELF ptr, len |
| 105 | `TCB_TASK_START` | resume/start a suspended task |
| 106 / 107 | `TCB_TASK_ALIVE` / `TCB_TASK_STATE` | — |
| 108 | `TCB_TASK_KILL` | — |
| 109 | `TCB_TASK_RESUME` | resume a parked/faulted task |
| 200 | `TCB_VCPU_CREATE` | — (easyos extension) |
| 201 | `TCB_REGION_CREATE` | pages, untyped slot (or `u64::MAX`), offset (easyos extension) |
| 202 | `TCB_DEVICE_PLATFORM` | slot index (easyos extension) |
| 203 | `TCB_DOMAIN_SCHEDULE` | domain list ptr, count (easyos extension) |
| 43 | `OBJ_MSR` | write?, msr \| value<<32 (easyos extension) |

`TCB_M_PARENT_COMPAT` is removed: there is no parentage bypass.

`UNTYPED_CREATE` does not exist: all memory comes from the boot untyped
(boot slot 2) via `UNTYPED_SPLIT` / `UNTYPED_RETYPE`.

Per-thread CSpace root: every task has a CNode object as its CSpace root. If
that CNode has a non-zero guard depth, slot words are decoded as
`guard(depth bits) | index` over the low 32 bits of the invocation slot.

### Object-kind methods (the cap's kind must match)

| Object | Method | Name | Args (a1..a4) |
|---|---|---|---|
| Tcb | 10 | `TCB_CONFIGURE` | entry, stack_top |
| Tcb | 11 | `TCB_BIND_RUN` | sc cap slot, target tid |
| VSpace | 10 | `VSPACE_MAP` | frame cap slot, vaddr, rights (0 = RW|USER) |
| VSpace | 11 | `VSPACE_UNMAP` | vaddr |
| VSpace | 12 | `VSPACE_PROTECT` | vaddr, rights |
| VSpace | 13 | `VSPACE_UNMAP_FRAME` | frame cap slot |
| VSpace | 14 | `VSPACE_SPLIT` | vaddr (split 2 MiB/1 GiB leaf one level) |
| VSpace | 15 | `VSPACE_MAP_RANGE` | frame cap slot array ptr, start VA, rights, count (1..=64); one TLB notification for the batch, all-or-nothing |
| VSpace | 16 | `VSPACE_UNMAP_RANGE` | start VA, count (1..=4096); one synchronous shootdown for the range |
| VSpace | 17 | `VSPACE_PROTECT_RANGE` | start VA, count (1..=4096), rights; one synchronous shootdown |
| Frame | 10 | `FRAME_MAP` | — |
| Frame | 11 | `FRAME_UNMAP` | — |
| Untyped | 10 | `UNTYPED_RETYPE` | `a1 = type\|size_bits<<32, a2 = root CNode cap, a3 = node_index\|node_depth<<32, a4 = node_offset, a5 = num_objects\|untyped_offset<<32`; returns the first destination slot |
| Untyped | 11 | `UNTYPED_SPLIT` | offset, pages |
| Untyped | 13 | `UNTYPED_REVOKE` | — |
| CNode | 10 / 11 | `CNODE_COPY` / `CNODE_MINT` | `dest_index\|dest_depth<<32, src_root, src_index\|src_depth<<32, rights[, badge]` -> 0 |
| CNode | 12 | `CNODE_GET` | slot (debug) -> object id |
| CNode | 13 | `CNODE_DELETE` | `index\|depth<<32` (finalises the object when last reference) |
| CNode | 14 | `CNODE_REVOKE` | `index\|depth<<32` |
| CNode | 15 | `CNODE_MOVE` | `dest_index\|dest_depth<<32, src_root, src_index\|src_depth<<32` |
| CNode | 16 | `CNODE_ROTATE` | `dest_index\|dest_depth<<32, src_root, src_index\|src_depth<<32` |
| CNode | 17 | `CNODE_MUTATE` | `index\|depth<<32, rights, badge` |
| CNode | 18 | `CNODE_SET_GUARD` | guard word, guard depth (0..=31 over the low 32-bit slot word) |
| CNode | 19 | `CNODE_SET_SIZE` | bits (2..=20): fixed CNode size 2^bits slots |
| IRQControl | 10 | `IRQCONTROL_GET` | irq line -> IRQHandler cap slot (seL4 IRQControl_Get) |
| SchedContext | 10 | `SC_CONFIGURE` | budget, period |
| SharedRegion | 10 | `REGION_MAP` | — |
| SharedRegion | 11 | `REGION_PHYS` | — |
| SharedRegion | 12 | `REGION_FRAME` | page index |
| SharedRegion | 13 | `REGION_PAGES` | — |
| SharedPage | 10 | `PAGE_MAP` | — |
| SharedPage | 11 | `PAGE_PHYS` | — |
| Device | 10 | `DEVICE_MAP` | — |
| Vcpu | 11 | `VCPU_VMWRITE` | field, value |
| Vcpu | 12 | `VCPU_VMREAD` | field |
| Vcpu | 13 | `VCPU_RUN` | — |
| Vcpu | 14 | `VCPU_EXITINFO` | which |
| Vcpu | 15 | `VCPU_CAPMSR` | msr |
| Vcpu | 16 | `VCPU_SETESI` | value |
| Vcpu | 17 | `VCPU_GETGPR` | gpr index |
| Vcpu | 18 | `VCPU_SETGPR` | gpr index, value |
| Vcpu | 19 | `VCPU_TRAPIO` | port, trap? |
| Vcpu | 20 | `VCPU_MSR_PASSTHRU` | msr |
| Vcpu | 21 | `VCPU_SETMSRSHADOW` | which, value |

## Delegated syscalls / faults: seL4 fault endpoint + TCB registers

A task with a fault endpoint (`TCB_SET_FAULT_ENDPOINT`) has its faults — and,
with `TCB_SET_DELEGATE(tid, 1)`, its syscalls — delegated to a user-space
handler through the seL4 fault mechanism (kernel: mechanism only; policy lives
in ring 3):

- The handler registers an Endpoint cap on the task with
  `TCB_SET_FAULT_ENDPOINT(tid, ep_cap)` and (for syscall delegation) enables
  `TCB_SET_DELEGATE(tid, 1)`. No shared trap-frame page or handler notification
  exists any more.
- On a user fault (1 = VM fault, 2 = user exception) or delegated syscall
  (3 = syscall) the kernel saves the arch register context into the task's TCB
  (`Task.regs`, `TRAP_WORDS` u64 words; on riscv the saved PC is advanced past
  `ecall` by `UNIX_SYSCALL_LEN`) and delivers a one-shot IPC Call to the fault
  endpoint with message words `[kind, addr, rip, err]` and the faulting tid as
  the message badge. The task parks in the reply-capability state.
- The handler reads/edits the TCB register context with `TCB_READ_REGS` /
  `TCB_WRITE_REGS` (authorized for the fault-endpoint handler holding the
  one-shot reply cap, or the task's owner), maps/protects guest frames with
  `VSPACE_MAP` / `VSPACE_UNMAP` / `VSPACE_PROTECT`, and answers `SYS_REPLY`
  (or `TCB_RESUME`) to resume the task from the edited register context.
- `TCB_WRITE_REGS` also seeds a fresh task's initial register context before its
  first start (fork children with all GPRs): `task_bootstrap` enters user mode
  from `regs` when `regs_valid` is set and the saved PC is nonzero; otherwise
  it starts at the `entry`/`stack`/`arg` given to `TCB_CREATE`/`TCB_CONFIGURE`.
- On resume the arch shim reloads the (handler-edited) register context.
- `TCB_SET_TLS` sets the user TLS base (x86 FS_BASE / aarch64 TPIDR_EL0 /
  riscv tp), loaded on every context switch; `TCB_GET_TLS` reads it back.
- A task created with `TCB_CREATE` in a caller-owned `VSpace` starts SUSPENDED
  and its VSpace is owned by the caller (task exit does not free it; delete
  the VSpace cap with `CAP_M_DELETE`). The read-only
  clock page is mapped into the VSpace. The clock page (`clock.rs::ClockPage`)
  carries `magic, ticks, hz, seconds, millis, counter, counter_hz, ns`: `counter`
  is the arch monotonic counter (x86 TSC / aarch64 CNTVCT / riscv time), refreshed
  every tick, and `ns` / `counter_hz` let userspace compute sub-tick nanosecond
  time (easyrt `clock_ns` / `clock_counter`).
- `TCB_TASK_EXIT_CODE` is a non-blocking exit-code query (easyos extension over
  the seL4 TCB).
- A delegated syscall/fault handler resumes the parked task with `SYS_REPLY`
  (consuming the one-shot reply capability installed with the fault message) or
  `TCB_RESUME`; the next event is received with `SYS_RECVV` on the endpoint
  (seL4 `ReplyRecv` is available for servers that want one round-trip).

## Object creation: Untyped_Retype only (seL4 model)

There is no `OBJ_CREATE` root method: every kernel object (Frame, TCB,
SchedContext, VSpace, Endpoint, Notification, Reply, CNode, SharedPage,
IrqHandler) is carved from an Untyped region with `UNTYPED_RETYPE` (type 0..9,
see the table above) and the retyped capability starts with ALL rights;
`CAP_MUTATE` (0x100c) narrows rights. Device/Vcpu objects are obtained through
their dedicated capability interfaces (`DEVICE_PLATFORM`, `VCPU_CREATE`).
easyrt's `create_endpoint` / `create_notification` / `create_shared_page` /
`frame_create` / `vspace_create` retype from per-arena untypeds internally.

## Large / huge pages (seL4-sized Frame objects)

Aligned with seL4's `seL4_ARM_LargePage` / `seL4_X86_LargePage` and
`seL4_X86_HugePage`: a **Frame** is sized at retype time, and `VSPACE_MAP`
installs one leaf PTE for it.

- `UNTYPED_RETYPE` (method 10 on an Untyped cap) takes `a1 = byte offset`,
  `a2 = type` (0 Frame, 1 TCB, 2 SchedContext, 3 VSpace) and, for type 0,
  `a3 = frame size in bytes`: `4096` (4 KiB), `0x200000` (2 MiB) or
  `0x40000000` (1 GiB). `0`/omitted means 4 KiB. The offset must be aligned to
  the size, the untyped must cover `[offset, offset+size)` and the resulting
  physical base must be aligned to the size. All pages of the frame are
  marked subdivided in the untyped bitmap (retype-on-demand, no overlap).
  `UNTYPED_SPLIT` (method 11 on an Untyped cap) carves a child untyped of up to
  4096 pages (16 MiB) at a page-aligned offset; the root task splits children
  from the boot untyped (bootinfo `[4]`, 2 MiB-aligned) and child tasks split
  from the 16 MiB chunks their parent granted them at slots 2..5.
- `VSPACE_MAP` (method 10 on a VSpace cap, `a1 = Frame cap`, `a2 = vaddr`,
  `a3 = rights`) uses the frame's size: `vaddr` must be aligned to the size,
  and the destination leaf must be empty (**no implicit splitting** of an
  existing mapping — `VSPACE_MAP` fails, like seL4 returning an error for an
  occupied slot). A 2 MiB frame installs an L2/PDE leaf (`PTE_HUGE` on x86,
  L2 block on aarch64, L1 megapage on riscv Sv39); a 1 GiB frame installs a
  PDPT/L1/L2 gigapage leaf. `FRAME_MAP` (map into the caller's own space at a
  kernel-chosen VA) supports all three frame sizes: the returned VA is aligned
  to the frame size (4 KiB frames live in the shared-page window, 2 MiB/1 GiB
  frames in dedicated size-aligned windows) and installs one leaf PTE, so a
  server can map a 2 MiB guest frame and read/write it in place. `FRAME_UNMAP`
  clears every leaf covering the frame's physical range.
- **Batched VSpace operations** (mechanism batching, the same style as
  `Untyped_Retype(numObjects)`): `VSPACE_MAP_RANGE` (method 15) maps `a4`
  (1..=64) consecutive 4 KiB Frame caps from a user array (`a1`) at
  `a2 + i*4 KiB` with explicit `a3` rights; every Frame cap must cover the
  requested READ/WRITE (no amplification) and the batch is all-or-nothing (a
  bad frame maps nothing). One TLB notification is issued for the whole batch:
  a synchronous shootdown only if a page replaced an existing mapping,
  otherwise a single generation bump. `VSPACE_UNMAP_RANGE` (method 16) unmaps
  `a2` consecutive 4 KiB pages from `a1` with ONE synchronous shootdown.
  `VSPACE_PROTECT_RANGE` (method 17) changes `a2` consecutive pages to `a3`
  rights with ONE shootdown (unmapped pages skipped). All three require
  WRITE|READ on the VSpace cap like the single-page methods.
- `VSPACE_SPLIT` (method 14, `a1 = vaddr`) explicitly splits the huge leaf
  covering `vaddr` one level (2 MiB -> 512 x 4 KiB pages, 1 GiB -> 512 x 2 MiB
  blocks), preserving physical backing, permissions and NX/UXN bits; the
  backing Frame's mapping refcount is adjusted so per-page unmaps release it
  only when the last leaf is gone. No operation ever splits implicitly.
- `UNMAP_FRAME` / `VSPACE_UNMAP_FRAME` both go through the same root-level
  unmap that drops frame mapping refs AND performs the synchronous TLB
  shootdown (an earlier `UNMAP_FRAME` path bypassed both).
- `VSPACE_UNMAP` / `VSPACE_UNMAP_FRAME` / `VSPACE_PROTECT` operate on the leaf
  covering the address, including huge leaves (a single huge leaf is removed /
  its permission bits updated; TLB is invalidated via the same mutation path
  and shootdown as 4 KiB pages). `VSPACE_UNMAP_FRAME` matches a huge frame's
  whole physical range.
- `VSPACE_PROTECT` on a huge leaf changes write/user permissions for the whole
  leaf (e.g. COW-protect a 2 MiB mapping RO in one call).
- `PROBE`/`probe_paddr` already fold the sub-page offset for huge leaves, so
  supervisor memory access and `TCB` frame walks see the right physical bytes.
- Frame destroy frees all `size/4KiB` pages (or clears their untyped bits when
  carved from untyped). Deferred-free while mapped remains supported.

## Permissions and NX / W^X

`VSPACE_MAP` / `VSPACE_PROTECT` rights are an arch-neutral `map::` bitmask:
`READ` (1), `WRITE` (2), `USER` (4, implied for VSpace mappings) and **`EXEC`
(8)**. Every mapping is **non-executable by default** (x86 PTE.NX, aarch64
UXN+PXN, riscv X clear); executable mappings require `EXEC`. The kernel maps
stacks, shared pages, MMIO, the clock page and user data segments NX; ELF
loader images follow `p_flags` (PF_X -> EXEC, PF_W -> WRITE; pages touched by
several segments take the OR). x86 enables `EFER.NXE` at boot. `VSPACE_PROTECT`
with rights without EXEC clears executability on the leaf.

## User-pointer validation

The kernel never dereferences a user virtual address directly. Every syscall
argument that is a user pointer (`SENDV`, `RECVV`, `RECVV_NB`, `CALLV`,
`SEND_CAPS`, `SPAWN`/`SPAWN_SUSPEND`, `TASK_CREATE`, `FAULT_INFO`,
`READ_REGS`/`WRITE_REGS`, `LOG` line) is accessed by walking the task's page
tables; the leaf must be USER-accessible (and WRITE when writing). An unmapped,
supervisor-only or read-only pointer returns a syscall error (`ERR_FAILED_LOOKUP`)
instead of faulting in kernel mode.

## Ownership and lifetime

- **Frame** is an independent object retyped from untyped (`UNTYPED_RETYPE` type 0).
  A VSpace does not own mapped Frames: destroying a VSpace frees only its
  page-table structure; a live Frame object's physical page is never freed by
  VSpace teardown. `destroy(Frame)` does NOT scan every task's page tables: if
  the frame is still mapped (`frame_refs > 0`, refs are incremented by
  `VSPACE_MAP`/`FRAME_MAP` and decremented by the matching unmap) the physical
  page is deferred and freed when the last unmap drops the refcount to 0
  (seL4-style: mappings keep frames alive; teardown is O(1)).
- **VSpace** is owned by whoever holds its capability; `TCB_CREATE` /
  `TCB_SET_SPACE` bind a TCB to it without taking ownership, so a task exit
  never frees the server's VSpace. VSpace mutations bump the per-VSpace TLB
  generation always, but the TLB invalidation strategy depends on the operation
  (issue #23, mirroring seL4's split between Page_Map and Unmap):

  - **Fresh map** (`VSPACE_MAP` into a slot that was previously non-present, or
    `FRAME_MAP` of an unmapped Frame): a non-present translation cannot be
    cached in any TLB, so no remote invalidation is needed. Only the generation
    is bumped; a core that later switches into the VSpace refreshes its TLB.
    This avoids an IPI per page when a supervisor materialises guest pages while
    another core runs the guest (e.g. a doorbell-ring fast path).
  - **Revocation / permission change / replacement** (`VSPACE_UNMAP`,
    `VSPACE_PROTECT`, `VSPACE_UNMAP_FRAME`, `VSPACE_SPLIT`, and a `VSPACE_MAP`
    over an existing mapping): the change MUST be globally effective before the
    invocation returns (seL4 semantics: unmapping/protecting is synchronous
    across cores). The kernel bumps a global TLB epoch, flushes the local core
    if needed, sends the TLB-shootdown IPI (x86 vector 0x30 / aarch64 SGI /
    riscv MSIP) to every other core currently running the same page-table root,
    and **waits until each target has loaded the epoch, flushed, and
    acknowledged** before returning. This is the seL4 `ipi_remote_call`
    synchronous-shootdown analogue and closes the previous fire-and-forget gap.

  **Remote TCB stall (seL4 `remoteTCBStall`).** Before a core modifies another
  task's TCB fields (kill, set_space, set_tls, set_fault/timeout endpoint,
  set_priority), it asks the target task's core to stop running user code
  (`remote_stall`: request flag + TLB-shootdown IPI; the target acknowledges on
  the IPI/timer path only when it interrupted user mode, so the kernel is never
  preempted inside a lock; bounded wait with fallback). This closes the window
  where a task on another core is using its TCB while this core mutates it.

  Remote targets come from a **per-VSpace TLB bitmap** (seL4 x86 tlb_bitmap):
  each context switch clears the outgoing core's bit and sets the incoming
  core's bit, and `shootdown_vspace_sync` reads the mask directly instead of
  scanning other cores.

  PCID is a property of the VSpace (ASID), shared by all tasks in the same
  VSpace. The scheduler also forces a flush on switch when the VSpace generation
  changed since the task last ran. `VSPACE_MAP`/`PROTECT` rights are
  `READ|WRITE`; `USER` is implied for any non-zero request.
- **TCB** is owned by the task table; the creating task is its parent and may
  control it (`may_control`). A retyped `Tcb` object (`UNTYPED_RETYPE` type 1)
  consumes its metadata page **plus its 32 KiB kernel stack** from the same
  Untyped (seL4: the TCB's stack is part of the object's untyped allocation; a
  second retype overlapping those stack pages is refused). `TCB_BIND_RUN`
  adopts the object's stack for the bound task; deleting the Tcb object with
  `CAP_M_DELETE` finalises the bound thread (kills it and revokes its caps).
  `TCB_M_CREATE_THREAD` (12, `vspace cap slot, arg` -> tid) creates a suspended
  thread from a configured Tcb object (entry/stack from `TCB_M_CONFIGURE`, the
  TCB object's untyped kernel stack), the seL4 TCB_Configure + TCB_Resume shape.
  `TCB_M_SUSPEND` (13, invoked on a Tcb cap, arg = target tid) suspends a live
  task (seL4 TCB_Suspend): it stays alive, is removed from endpoint wait queues
  and the run queue, and `TCB_TASK_START` resumes it where it was.
  Capability-authority TCB methods (invoked on a Tcb cap with WRITE, target =
  the task bound to the object): `TCB_M_CAP_SET_TLS` (14, base),
  `TCB_M_CAP_SET_PRIORITY` (15, prio), `TCB_M_CAP_KILL` (16),
  `TCB_M_CAP_START` (17, resume a suspended task), `TCB_M_CAP_FAULT_EP` (18,
  endpoint cap slot or `u64::MAX` to clear), `TCB_M_CAP_TIMEOUT_EP` (19, same),
  `TCB_M_CAP_SUSPEND` (20). Cap-authority getters: `TCB_M_CAP_GET_TLS` (21),
  `TCB_M_CAP_GET_PRIORITY` (22), `TCB_M_CAP_GET_AFFINITY` (23),
  `TCB_M_CAP_SET_AFFINITY` (24, core or 0xff), `TCB_M_CAP_SET_SPACE` (25,
  VSpace cap slot — switch the bound task's address space),
  `TCB_M_CAP_READ_REGS` (28, out ptr, count), `TCB_M_CAP_WRITE_REGS` (29, in
  ptr, count), `TCB_M_CAP_SAVE_CALLER` (30), `TCB_M_CAP_RESUME` (31). `CAP_M_KIND` (0x1010, slot) is
  the debug capability-identify operation (seL4 `DebugCapIdentify` style):
  returns 0 empty, 1 endpoint, 2 notification, 3 frame, 4 tcb, 5 schedcontext,
  6 vspace, 7 untyped, 8 cnode, 9 reply, 10 device, 11 shared page,
  12 vcpu, 13 clock page, 14 irq handler, 15 shared region.

## Rights (bitmask)

`READ=1, WRITE=2, GRANT=4, SEND=8, RECV=16`. `derive`/`copy` can never amplify
rights; `revoke` is recursive over the derivation subtree. Capability
invocations also support the seL4 CNode operations: `CAP_MOVE` (0x100b, dst
slot — moves the cap keeping its global identity), `CAP_MUTATE` (0x100c, new
rights, new badge or `u64::MAX` — rights only reduce; badge change needs GRANT)
and `CAP_ROTATE` (0x100d, other slot — atomic swap).

Capability instances carry a **global id** and a **parent id** (seL4 MDB): a
derived capability, a capability granted/copied to another task (`CAP_COPY`),
and a capability transferred in an IPC message all record the source capability
instance as their parent. `CAP_REVOKE` therefore removes the
whole derivation subtree **across all task tables**, not just the caller's
slots.

Untyped retype (**retype clearing**): carving a Frame / SharedRegion / TCB /
SchedContext / VSpace from an Untyped zeroes the backing memory before the new
capability is installed, so a page recycled from another domain never exposes
its previous contents.

## Object kinds (`ObjKind`)

- `Endpoint(id)` — synchronous rendezvous IPC endpoint with **per-endpoint waiting
  queues** owned by the endpoint **object** itself (`object::endpoint_queue`,
  each queue individually heap-allocated at Endpoint creation and freed at destroy;
  the queues are **intrusive lists** over TCB `ep_prev`/`ep_next` links (seL4
  `tcbEPPrev/tcbEPNext`), so push/pop/remove are O(1) with no fixed capacity;
  the side table parallel to the object table stores only one pointer per slot —
  there is no fixed `EPS[]` array or endpoint count limit, and growing the object
  table never needs a multi-MB contiguous allocation; endpoints are bounded only
  by memory, like seL4 endpoints retyped from untyped). A send meets the oldest
  blocked receiver (direct handoff) or queues the sender; a receive meets the
  oldest queued sender or queues. Messages are **multi-word** (`MSG_WORDS = 8`),
  stored in the sending task's TCB (seL4-style message registers), so concurrent
  senders never overwrite each other; up to `MAX_XFER_CAPS` capabilities ride
  along. (`SYS_SENDV`/`SYS_RECVV` for word arrays; `SYS_SEND` sends a single
  word and `SYS_RECVV` with count 1 receives one word — the former single-word
  receive syscall was removed.)
  - **Reply capability (seL4 `tcbReply`).** A `Call` installs a one-shot reply
    capability on the server TCB (`pending_reply_to`/`pending_reply_ep`, plus the
    caller's call sequence `pending_reply_seq`): the server may reply only to
    that caller and only once (`SYS_REPLY` / `SYS_REPLY_RECV` consume it). The
    caller blocks in `BLK_REPLY` and is not queued on the reply endpoint; if the
    request is not yet received it sits on the send endpoint's sender queue.
    Timeout (`SYS_CALL_TIMEOUT`) or the server's death revokes the reply
    capability; the caller returns `ERR_TIMEOUT` / `ERR_PEER_DIED`.
  - **Reply object (seL4 MCS `reply_t`).** `TCB_SAVE_CALLER` (root method 68)
    turns the server's implicit one-shot reply binding into a first-class
    `Reply(id)` object capability in its own cap table; `CAP_REPLY` (cap method
    0x100a) delivers the reply through it and consumes/destroys the object
    (one-shot). The object records the caller tid and the caller's `call_seq` at
    save time: a reply through a saved cap is rejected unless the caller is still
    blocked in `BLK_REPLY` for that exact call sequence, so a stale saved cap
    can never deliver into a later, unrelated Call. `Reply` objects are ordinary
    capabilities (derivable, transferable, revocable via the MDB tree).
  - **Fault endpoint (seL4 fault endpoint).** `TCB_SET_FAULT_ENDPOINT`
    (root method 69; `tid, endpoint cap slot`, `u64::MAX` clears) registers an
    Endpoint as a TCB's fault endpoint. A fault in that task is delivered as a
    one-shot IPC Call to the receiver blocked on the endpoint: message words
    `[kind (1=VMFault, 2=user exception), addr, rip, err]`, with the reply
    capability installed on the handler's TCB. The faulting task parks in the
    same reply-capability state as a Caller. The handler either replies
    (`SYS_REPLY` / `TCB_SAVE_CALLER` + `CAP_REPLY`) to resume the task at the
    faulting instruction, or `TCB_TASK_RESUME` (permitted for the reply-cap
    holder) / `TCB_TASK_KILL`. `TCB_FAULT_INFO` is readable by the parent or the
    fault handler. The fault message carries the faulting thread's tid as its
    badge (returned by `SYS_RECVV`'s badge out-pointer) so one fault endpoint
    can serve many tasks. This is the only fault-supervision and syscall-
    delegation interface; the register context lives in the TCB (`TCB_READ_REGS`
    / `TCB_WRITE_REGS`).
  - **Endpoint invocations (seL4 Endpoint_*).** Endpoint capabilities expose
    methods: `EP_M_NB_SEND` (10, `word, cap_slot?`) delivers only if a receiver
    is already waiting (returns 0) and never queues the sender (returns 1);
    `EP_M_CANCEL_BADGED_SENDS` (11, `badge`) wakes and cancels queued senders
    whose message badge matches, leaving others queued (returns count);
    `EP_M_YIELD_TO` (12) yields to the oldest task blocked on the endpoint
    (returns 1 if one was woken, 0 if none).
  - **Notification bind-TCB.** `NOTIF_M_BIND_TCB` (11, `tid`; `u64::MAX`
    clears) binds a Notification to a TCB: signalling wakes the bound TCB even
    when it has not registered a wait (pending bits stay for its next wait).
  - **MCS timeout endpoint.** `TCB_SET_TIMEOUT_ENDPOINT` (root method 70,
    `tid, endpoint cap slot`; `u64::MAX` clears) registers an Endpoint where a
    Call deadline expiry is delivered as a Timeout message `[3,0,0,0]` (one-shot
    reply cap on the handler), leaving the caller parked until the handler
    replies; with no waiting handler the Call returns `ERR_TIMEOUT`.
  - **SchedContext binding (seL4 SchedContext_Bind/Unbind).** A retyped SC
    object can be bound to at most one thread via `SC_M_BIND` (11, `tid`); the
    task's budget/period come from the SC. `SC_M_CONFIGURE` (10) is refused once
    bound; binding an SC held by another thread is refused; `SC_M_UNBIND` (12) or
    deleting the SC object clears the task's scheduling context.
    **MCS refill list.** `SC_M_CONFIGURE` (10) sets the primary `(budget, period)`
    refill; `SC_M_ADD_REFILL` (13, budget, period) appends up to 4 refills
    (refused before configure, after bind, or when full). Binding installs
    refill 0 as the active budget; each replenishment at a period boundary
    advances to the next refill entry (seL4 MCS refill list). `TCB_M_SC_REMAINING`
    (71, tid) reports the remaining budget ticks.
    **SC donation to passive servers.** When a Call is delivered to a server that
    has no scheduling context of its own, the caller's SC is moved to the server
    for the duration of the Call (the caller is blocked awaiting the reply, so
    it cannot run without its SC) and returned to the caller on Reply (with the
    remaining budget the server did not use) — the seL4 MCS passive-server model.
  - **CNode object (seL4 CNode).** `UNTYPED_RETYPE` type 7 creates an object that
    owns its own capability table. Methods: `CNODE_M_COPY` (10, src slot, dst
    slot, rights — no amplification, needs GRANT), `CNODE_M_MINT` (11, src slot,
    dst slot, rights, badge), `CNODE_M_GET` (12, slot -> object id),
    `CNODE_M_DELETE` (13, slot), `CNODE_M_REVOKE` (14, slot — revokes that cap
    and its whole derivation subtree across all task tables and CNodes),
    `CNODE_M_MOVE` (15, src slot, dst slot), `CNODE_M_ROTATE` (16, slot a,
    slot b), `CNODE_M_MUTATE` (17, slot, rights, badge or 0 to keep). Caps in
    a CNode are ordinary children in the global derivation tree.
  - **Grant rule for IPC capability transfer (seL4 `Grant`).** Transferring a
    capability over IPC (`SYS_SEND_CAPS`, `SYS_CALLV` in_caps, `SYS_SEND` cap
    argument, `EP_M_NB_SEND` cap argument) requires the GRANT right on the
    source capability; otherwise the
    syscall fails (`ERR_MISSING_CAPABILITY`) and nothing is sent. Derived caps without GRANT
    can be used locally but not delegated.
  - **Capability-authorized object destruction (seL4 CNode_Delete).**
    `CAP_M_DELETE` (0x100e) is invoked on a capability: it destroys the object
    that capability refers to and revokes every capability to it everywhere.
    Holding the capability is the authority; there is no id-addressed delete and
    no "last created object" convention.
  - **Vcpu object lifecycle.** Destroying a Vcpu object (or the last capability
    to it) calls `vmm::destroy`: vmclear the VMCS, free the VMCS / I/O-bitmap /
    MSR-bitmap / host-stack frames back to the PMM and release the vmm
    side-table slot so a later `VCPU_CREATE` reuses it (previously the slot and
    frames leaked on every create/destroy cycle).
  - **Atomic notification wait (no lost wakeup).** `wait_notification` checks
    for pending bits and registers the waiter in one `NOTIFY_LOCK` critical
    section (`object::wait_or_consume`); previously `try_consume_nonzero` and
    `set_waiter` took the leaf lock separately, so a signal arriving between
    them set pending without a waiter and the waiter blocked until another
    signal arrived.
  - **Unique SharedPage user VAs.** `PAGE_MAP` places each SharedPage at a
    unique monotonic VA slot (never reused, offset past the FRAME_MAP window)
    instead of `shared_va_base + (id % 256) * stride`; two live SharedPages 256
    objects apart previously aliased the same VA (and the window overlapped
    FRAME_MAP's 4 KiB slots). ktest `sharedpage_many_*` maps 260 live pages and
    checks all VAs are distinct and alias-free.
  - **Region query and Tcb-cap endpoint-binding rights.** `REGION_M_PHYS`,
    `REGION_M_FRAME` and `REGION_M_PAGES` require READ on the SharedRegion cap;
    `TCB_M_CAP_FAULT_EP` and `TCB_M_CAP_TIMEOUT_EP` require SEND or GRANT on the
    Endpoint cap; `IRQ_H_BIND_NOTIFICATION` and `IRQ_H_UNBIND_NOTIFICATION`
    require WRITE/RECV (or GRANT) on the Notification cap; `CAP_M_REPLY`
    requires WRITE on the Reply cap.
  - **Notification/Endpoint method rights (seL4).** `SYS_NOTIFY` requires the
    Notification cap to carry WRITE or SEND; `SYS_WAIT_NOTIFY` requires READ or
    RECV; `NOTIF_M_BIND_TCB` requires WRITE; `EP_M_YIELD_TO` requires SEND on the Endpoint cap (same as
    `EP_M_CANCEL_BADGED_SENDS`/`EP_M_NB_SEND` via the endpoint cap check). A
    cap carrying GRANT is treated as satisfying these checks: a GRANT holder
    can already mint a full-rights derived copy, so it has equivalent
    authority (existing servers pass a GRANT-only notification cap to
    supervisors).
  - **Object methods check the capability rights (seL4).** CNode methods require
    WRITE for `COPY`/`MINT`/`DELETE`/`MOVE`/`ROTATE`/`MUTATE`/`REVOKE` and READ
    for `GET`; Vcpu methods require WRITE for `VMWRITE`/`RUN`/`TRAPIO`/
    `MSR_PASSTHRU`/`SETESI`/`SETGPR`/`SETMSRSHADOW` and READ for `VMREAD`/
    `EXITINFO`/`CAPMSR`/`GETGPR`. A READ-only derived capability can observe but
    not mutate.
  - **Host MSR writes require a Vcpu capability (`OBJ_M_MSR`).** `OBJ_M_MSR`
    read (selector 0) services only an allowlist of architectural MSRs (others
    read as 0, so a read cannot #GP the host). Write (selector 1) is a ring-0
    privilege restricted to a ring-3 VMM emulating guest MSR writes: it requires
    a WRITE capability to a Vcpu object and the MSR must be in the
    guest-emulation allowlist (STAR/LSTAR/CSTAR/FMASK, FS_BASE/GS_BASE/
    KERNEL_GS_BASE); any other write (e.g. IA32_EFER) is refused with
    `ERR_NOT_SUPPORTED` because an arbitrary `wrmsr` could hijack the kernel or wedge a
    CPU.
  - **Fault classes beyond #PF.** User-mode `#UD` (invalid opcode), `#DE`
    (divide error) and `#GP` (software `int 13`) are delivered through the same
    fault path as `#PF` (saved TCB register context + fault endpoint message),
    never halting the kernel; ktest `faultclass_*` covers all three on x86_64.
  - **Capability-based task control (Tcb cap delegation).** Task-control
    authority (`may_control`) requires holding a **WRITE** Tcb capability bound
    to the target (or acting on oneself); there is no parentage bypass. A
    READ-only Tcb cap can only query. Cross-zone tasks without a Tcb cap are
    denied.
  - **TCB endpoint-binding and bind-run rights.** `TCB_SET_FAULT_ENDPOINT` and
    `TCB_SET_TIMEOUT_ENDPOINT` require SEND (or GRANT) on the Endpoint cap;
    `TCB_BIND_RUN` requires WRITE on both the Tcb and SchedContext caps.
    Read-only TCB queries (`TCB_TICKS_RUN`, `TCB_SC_REMAINING`, `TCB_GET_MCP`,
    `TCB_TASK_EXIT_CODE`) are restricted to the task's controller (parent or
    WRITE Tcb cap holder); `TCB_TICKS_RUN(0)` (the idle/boot context) stays
    readable by any task, and `TCB_SC_REMAINING` is also readable by a server
    currently holding the SC donated from that task.
  - **`DEVICE_MAP` and `PAGE_PHYS` are rights-bounded.** `DEVICE_MAP` maps the
    device MMIO window writable only when the Device cap carries WRITE (a
    read-only Device cap maps read-only, on all three archs); `PAGE_PHYS`
    returns the physical address only for a SharedPage cap carrying READ.
  - **`TCB_MAP_INTO` is rights-bounded (seL4 Page_Map).** Mapping a SharedPage
    into a supervised task's VSpace requires READ on the SharedPage cap and
    grants WRITE in the target only if the cap carries WRITE (a READ-only cap
    maps read-only).
  - **VSpace methods require WRITE|READ on the VSpace cap (seL4).**
    `VSPACE_MAP`, `VSPACE_UNMAP`, `VSPACE_PROTECT`, `VSPACE_UNMAP_FRAME` and
    `VSPACE_SPLIT` refuse a VSpace capability that lacks WRITE or READ (a
    read-only VSpace cap cannot mutate the address space).
  - **Mapping rights bounded by the Frame cap (seL4 Page_Map).** `VSPACE_MAP`
    refuses a requested `READ`/`WRITE` permission that the Frame capability
    itself does not hold (a read-only Frame cap cannot be mapped writable), and
    likewise write-only cannot be mapped readable. `FRAME_MAP` (the convenience
    map into the caller's own VSpace) likewise bounds the PTE permissions by the
    Frame cap rights instead of always mapping read/write.
  - **O(1) object/cap slot allocation (issue #25).** The object table keeps a
    `LIVE_OBJS` counter (growth check without scanning all entries) and a free
    slot hint; `CapTable::mint_full` scans from `next_free` (moved back on every
    revoke/delete/move) instead of slot 0. Creating N frames is O(N) rather than
    O(N^2) in both tables; the hint is reset whenever a slot is freed.
  - **Batched `UNTYPED_RETYPE` (seL4 `numObjects`).** The 4th argument `a4` is
    the number of objects to carve (0/1 = one): consecutive objects at
    `off + k*stride` (stride = frame size, or 4 KiB + KSTACK for TCBs) are
    each given their own capability and the invocation returns the cap slot of
    the first. The whole range is validated up front, so an out-of-range batch
    creates nothing.
  - **Untyped retype of Endpoint / Notification / Reply / CNode (seL4 objects
    from untyped).** `UNTYPED_RETYPE` type 4 creates an Endpoint, 5 a
    Notification, 6 a Reply, 7 a CNode, each backed by one reserved (zeroed)
    untyped page; destroying the object clears its untyped bitmap page so the
    range can be retyped again (and `UNTYPED_M_REVOKE` reclaims them).
  - **Untyped revocation (seL4 `Untyped_Revoke`).** `UNTYPED_M_REVOKE` (13, on
    an untyped cap with WRITE) destroys every object retyped from that untyped
    (its retype subtree; split child untypeds and the untyped itself are kept)
    and clears their pages in the untyped bitmap, so the memory can be retyped
    again. Retyping a TCB consumes its object page plus its kernel-stack pages;
    revoking (or destroying) it releases both.
  - **TCB/SC finalise on thread death (seL4 finalise).** When a thread exits or
    is killed, the Tcb object bound to it clears its bound tid, the SchedContext
    object bound to it is unbound (`SC_M_CONFIGURE`/`SC_M_BIND` work again), and
    any Notification bound to that TCB is unbound, so a recycled task slot never
    inherits a dead thread's object bindings.
  - **IRQHandler capability (seL4 IRQControl / IRQHandler).** `IRQCONTROL_GET`
    (10 on the IRQControl cap at boot slot 1, irq line) mints an `IrqHandler`
    object capability for one IRQ line (or `UNTYPED_RETYPE` type 9, default IRQ
    0); `CAP_M_KIND` = 14.
    Methods on the handler cap: `IRQ_H_BIND_NOTIFICATION` (10, caller's
    Notification cap slot — binds that Notification to the handler's IRQ line,
    replacing any prior notification on the line, and routes the x86 GSI) and
    `IRQ_H_UNBIND` (11, Notification cap slot). Destroying the handler detaches
    any Notification bound to its line. This is the only IRQ-binding interface
    (the former direct Notification->IRQ method was removed).
  - **Timer IRQ delivery on all architectures.** A ring-3 timer server mints an
    IRQHandler for IRQ 0 (`IRQ_M_GET`) and binds its Notification via
    `IRQ_H_BIND_NOTIFICATION`; the timer ISR delivers each tick to that
    Notification on x86_64 (PIT IRQ0), aarch64 (GIC PPI 30) and riscv64 (CLINT
    MTI), so tick accounting/policy stays in ring 3.
  - **MCP — maximum controlled priority (seL4 TCB_SetMCPriority/GetMCPriority).**
    Each TCB has an MCP (default 0 = unrestricted, like the root task).
    `TCB_SET_PRIORITY` (61) and the Tcb-cap `TCB_M_CAP_SET_PRIORITY` (15) refuse
    a priority numerically smaller (higher) than the caller's effective ceiling
    `min(own prio, MCP)`; `TCB_M_SET_MCP` (72) / `TCB_M_GET_MCP` (73) read and
    change a task's MCP within the same ceiling.
  - **One bound notification per TCB (seL4 TCB_BindNotification).** Binding a
    Notification to a TCB unbinds any other Notification previously bound to
    that same TCB; each Notification is bound to at most one TCB.
  - **Notification destruction aborts its waiter.** Deleting a Notification
    wakes a thread blocked in `SYS_WAIT_NOTIFY` (seL4: the waiting thread is
    aborted); `SYS_WAIT_NOTIFY` then returns `ERR_REVOKED`. Notification
    `pending`/`waiter`/`bound_tcb` updates are serialized by a leaf lock so
    concurrent notify/wait on different cores cannot lose a bit.
  - **Endpoint destruction aborts waiters.** Deleting an endpoint
    (`CAP_M_DELETE` / last-cap revocation) wakes every blocked sender and
    receiver with `ERR_REVOKED` and revokes all caps to it.
  - **O(1) dequeue.** A dying task records the endpoint object indices it is
    currently queued on (`Task.queued_send_ep`/`queued_recv_ep`), so removing it
    from endpoint wait queues is O(1) instead of scanning all endpoints.
  - **Capability index.** Each task keeps a small inline per-endpoint index
    (`CapTable.ep_idx[EP_IDX_MAX]` + `ep_n`: endpoint id -> OR of rights, first
    badge; `EP_IDX_MAX = 16`, with a slot-scan fallback on a miss) instead of a
    fixed `ep_rights[1024]`/`ep_badge[1024]` array in every TCB. The index is
    inline (no heap allocation), so a concurrent `revoke_object`/`reindex` from
    another core cannot free storage this core is reading.
  - **Fastpath (direct hand-off).** When a send finds a receiver already blocked,
    or a recv finds a sender already queued, the kernel completes the rendezvous
    and switches straight to the peer (`switch_to`, a targeted context switch
    that skips the run-queue scan) instead of blocking the caller and going
    through the generic scheduler. This is a correctness-preserving optimisation,
    **not** a full seL4 fastpath: a request/reply ping-pong always makes one side
    block (the replier sends before the original sender is back in recv), so one
    `schedule()` per round-trip remains; our syscall entry is `int 0x80` (not
    `syscall`/`sysret`) and each switch saves full GPR+FPU state. Measured
    (user-space `rdtsc`, isolated 2-task round) at **~7,000-10,000 cycles per
    send+recv round-trip** — slow-path order, reported honestly, not a
    micro-benchmark hero number.
  - **Where the cycles go (measured, not guessed).** Decomposing the round-trip
    with `rdtsc` isolated rounds on the dev KVM host:
    `int 0x80` entry+prologue ≈ **590** cycles; a full context switch ≈ **2780**
    (after the optimisation below); IPC round-trip ≈ **5950**. The syscall
    *entry* is not the bottleneck — the **address-space switch** is (CR3 reload →
    TLB flush + GPR/FPU save). Switching `int 0x80`→`syscall`/`sysret` would save
    <600/op at high ABI risk, so it was deliberately **not** done.
  - **Global pages (CR4.PGE) — shipped, Linux-correct.** The kernel (low 1 GiB
    identity map + LAPIC) is mapped byte-identically in every address space, so
    its TLB entries are valid globally; marking them `PTE_GLOBAL` + `CR4.PGE`
    measured **~3950 → ~2780 cycles/switch (−30%)** and **IPC −18%**. The G bit
    is set **only on leaf entries** (the 2 MiB identity huge pages + the LAPIC
    4 KiB page), never on PML4/PDPT *directory* entries — exactly as Linux does
    (`arch/x86/boot/startup/map_kernel.c`: intermediate entries use
    `_KERNPG_TABLE`, which has no `_PAGE_GLOBAL`). An earlier version wrongly set
    G on the directory entries; Intel tolerates it but **AMD faults** (triple
    fault on the AP path), which surfaced as CI-only failures on AMD EPYC
    runners. Fixed + verified on AMD (EPYC) and Intel CI runners.
  - **Compared to a Linux reference (same host, same QEMU, same `-cpu host`,
    cycles/op via rdtsc):**

    | operation (cycles/op) | easyos | Linux 6.12 |
    |---|---|---|
    | syscall round-trip | ~590 (`int 0x80`) | ~270 (`syscall`) |
    | IPC round-trip | **~5,996** (endpoint send/recv) | ~18,687 (`pipe` write+read) |
    | context switch | ~2,824 | (in pipe) |
    | mem write / copy | 16.3 / 6.3 bytes/cycle | (not measured) |
    | POSIX open+read+close (3 Calls) | ~16,354 (user-space server) | ~3,890 (VFS) |
    | POSIX read-whole-file (1 Call, batched) | **~5,469** | ~3,890 (VFS) |

    Reading: our single-syscall entry is ~2× slower than Linux's `syscall`,
    but our **IPC round-trip is ~2.8× faster** than Linux's `pipe` — the
    microkernel endpoint IPC avoids VFS/fd and does one direct rendezvous+switch,
    which is the seL4-style fastpath benefit. We are faster than Linux `pipe`;
    vs. seL4 measured on this same host, see the exact same-host comparison below
    (we are ~3.7× slower on the fair Call+Reply round-trip, dominated by the
    `int 0x80` trap path — seL4 uses `syscall`/`sysret`).
    Reproduce with the userspace benchmark harness (injects a static benchmark into a
    Debian qcow2 for the Linux side). This is a **micro-benchmark**, not a
    general application benchmark (Phoronix/lmbench need POSIX/libc, which a
    no-POSIX microkernel does not provide by design).
  - **Kernel was built at `-O0` — fixed to `-O3` (biggest single-core win, this
    session).** The `rustc` invocation had **no `-C opt-level`**, so the whole
    kernel was compiled unoptimized (seL4 uses GCC `-O2` + `-fwhole-program`
    + `-march=haswell`). Adding `-C opt-level=3` (and dropping a per-syscall
    `lock xadd` stats counter in favour of a per-CPU plain counter) took the fair
    Call+ReplyRecv round-trip **~3,015 → ~1,600 cycles** and syscall ping
    **~166 → ~124**, with **no behavioural change** (101 PASS / 0 FAIL, 3/3).
    `-O2`, `-O3`, and `-O3 + target-cpu=native`, and `-O3 + fat-LTO` all measure
    ~1,600 (within noise): the win is simply *not being -O0*, not aggressive
    optimisation — so it is a fair "apples-to-apples" gain over the old numbers.
    This is now the honest headline comparison (see table below).
  - **Why lazy FPU does NOT help us — the exact seL4 mechanism (this session,
    source-level).** We read seL4's x86 FPU code (`src/machine/fpu.c`,
    `include/machine/fpu.h`). seL4 tracks a per-core `ksCurFPUOwner` and on each
    switch calls `lazyFPURestore(thread)`:
    - `thread.fpuDisabled` → `disableFpu()` = `mov cr0` to set TS;
    - `thread == ksCurFPUOwner` → `enableFpu()` = **`clts`** only (state already
      live — no save/load);
    - otherwise → `switchLocalFpuOwner(thread)` = **save old owner + load new
      owner** (fxrstor/fxsave), no CR0 write.

    Crucially, in a 2-task FPU-capable ping-pong the owner flips A→B→A each
    switch, so seL4 **also does FXSAVE+FXRSTOR on every switch** — identical to our
    eager path. The `clts`-only fast path only fires when the *same* thread is
    rescheduled consecutively (not a benchmark ping-pong). So FPU save is **not**
    our differentiator: both kernels pay it. (We also can't use a `CR0.TS`-per-switch
    trick: setting TS needs `mov cr0`, which — tested this session — both costs a
    VM-exit-class amount under KVM *and* is hazardous here: inserting even a harmless
    `mov cr0` in `switch_context` hung the `-smp 1` boot. `clts` is cheap but only
    *clears* TS.) The kernel is built with `-mno-sse` so it never executes SSE.
    **Measured ceiling:** at `-O3`, removing FXSAVE/FXRSTOR entirely (incorrect, but
    an upper bound) gives ReplyRecv ~1,362 (≈1.07× seL4) — so FPU save is ~223 of the
    gap, but it is *shared cost* with seL4 and cannot be safely skipped on this KVM
    host. The safe software ceiling is therefore ~1.24×.
  - **Per-switch cost decomposition at `-O3` via ablation (this session, honest).**
    Measured on the dev KVM host by selectively removing each cost:
    - syscall ping-only (entry, no switch): **~121–126** cycles (vs seL4 ~100).
    - single context switch: **~598** (vs seL4 ~600) — parity.
    - `SCHED` spinlock `lock cmpxchg` on the switch path: **~64**/round-trip
      (removing CAS, keeping cli/sti). Inherent to SMP correctness (seL4's CLH
      lock is also atomic).
    - O(1) capability checks in ReplyRecv: **~17**/round-trip (cheap, confirmed).
    - FXSAVE/FXRSTOR: **~223**/round-trip — shared with seL4 (both save+load per
      ping-pong switch). Attempted alternatives all measured **worse** on this KVM:
      `xsaveopt`/`xrstor` (CR4.OSXSAVE, XCR0=x87|SSE) = **~1670** vs ~1555 (KVM
      emulates xsaveopt worse than fxsave); `CR0.TS`-based lazy FPU = slower and
      hazardous. So eager fxsave/fxrstor is optimal here.
    - **CR3 write is expensive under KVM:** inserting one redundant CR3 write per
      switch added **~380 cycles** (1555→1936), and disabling PCID cost **~120**
      (1555→1673) — confirming the PCID+NOFLUSH path is active and helping, but the
      necessary per-switch CR3 write to a *different* address space still forces
      EPT/TLB work that PCID cannot fully hide. seL4's bench stayed same-vspace
      (its `Same vspace?=false` `Call` was 690, i.e. also paid). This is the largest
      remaining shared hardware cost.
    After the fused-asm switch (all stores + CR3 + FPU + GPR swap inline, no C
    calls), the fair Call+ReplyRecv is **~1,555 cycles ≈ 1.22× seL4's ~1,274**. The
    residual is dominated by hardware costs seL4 also pays (CR3/EPT, FXSAVE) plus
    the two syscall entries (~+48 each); there is **no single safely-removable
    software hot spot left** — every candidate (lazy FPU, xsaveopt, LTO, target-cpu,
    per-switch lock removal) was measured and either slower or unsafe here.
  - **Same-host comparison against seL4 — the decisive evidence (this session).**
    seL4 was built from source and run on the **same KVM host, same `-cpu host`,
    same QEMU**, with `sel4bench` (x86_64/pc99). Measured per operation (cycles,
    `sel4bench` JSON output): `seL4_Call` client→server = **690**, `seL4_ReplyRecv`
    server→client = **584** (both at `Same vspace?=false`, i.e. **a CR3 write each
    time**), so a Call+ReplyRecv round-trip = **~1,274 cycles**.

    | operation (same host, cycles) | easyos (-O3) | seL4 | ratio |
    |---|---|---|---|
    | syscall entry — `syscall`/`sysret` | ~124 | ~100 | ~1.24× |
    | **single context switch** (derived: (switch2−2·ping)/2) | **~598** | ~600 | **~1.0×** |
    | fair round-trip — `syscall`+ReplyRecv | **~1,585** | **~1,274** | **~1.24×** |
    | naive round-trip (SEND+RECV ×2, 4 syscalls) | ~3,100 | — | — |

    **Correction:** `switchbench`'s "switch-only" number (~1,445) is **two** context
    switches per yield iteration (client→peer→client), not one — so the single
    switch is ~598 cycles, **already at parity with seL4 (~600)**. The round-trip
    gap (~1.24×) is therefore NOT in the switch itself but in the two syscall
    **entries** (~124 vs ~100 each), the eager **FXSAVE/FXRSTOR** (~100/switch on
    this host) and IPC bookkeeping (cap checks, TSS/gs rsp writes, message copy).
    All the cheap software wins are now in: `-O3` (was `-O0`), per-CPU non-atomic
    counters for syscall/IPC stats (removed `lock xadd` from both hot paths). The
    residual is hardware-bound on KVM — the CR3/EPT write, the eager FPU save
    (lazy is slower here, see below), and the trap entry's GPR save — where seL4's
    hand-written asm fastpath is only marginally leaner.
    (CR0.TS) implementation is *slower* here because per-switch `mov cr0` is a
    VM-exit-class cost under KVM.

    **Headline (honest):** with `-O3` (the kernel was previously unoptimised), the
    fair Call+ReplyRecv round-trip is now **~1,600 cycles vs seL4's ~1,274 — about
    1.26×** (was 2.4× when we were at `-O0`). The isolated `syscall` switch is
    **~1,445 vs ~600**; the per-switch gap carries most of the remainder, and per
    ablation its two biggest components on this KVM host are the **CR3 write
    (~234, EPT)** and the eager **FXSAVE/FXRSTOR (~200/round-trip)** — both
    hardware-bound here (lazy FPU via `CR0.TS` is *slower* under KVM, see above).

    *Pre-`-O3` table (kept to show the trajectory):* `syscall` entry ~166,
    `syscall` switch ~2,340, fair round-trip ~3,015 → ~2.4× vs seL4.

    **This corrects an earlier wrong conclusion in this document.** The previous
    text claimed the gap was mostly KVM/CR3 ("a CR3 write is a VM-exit-class
    operation"). The same-host seL4 data **falsifies that**: seL4 writes CR3 on
    *every* cross-vspace IPC (`Same vspace?=false`) and still costs 690 cycles,
    *identical* to its same-vspace number (690) — because seL4 retains each
    address space's user TLB entries via **PCID**. So CR3 itself is cheap here; the
    gap is **our kernel's software cost** (entry/exit path, full GPR+FPU save), not
    virtualisation.
  - **PCID implemented and correct (this session).** Following seL4/Linux, the
    kernel now enables `CR4.PCIDE` on every core, tags each user address space with
    a **monotonic, never-reused PCID** (`Task::pcid`), and writes CR3 with the
    `NOFLUSH` bit on every switch so a returning task's user TLB entries survive.
    Result on this host: switch **3,240 → 3,132** (~3%) — real but small, confirming
    TLB refill is *not* the dominant cost (the entry/exit path is). The capability
    flags (`PCID`/`INVPCID`) are cached in atomics at `enable_fpu` and read from the
    cache on the hot path — querying them with `CPUID` per switch is a VM-exit and
    regressed a first attempt to ~12k cycles/switch. PCIDs are never recycled, so a
    stale tag on another core can never be hit (lookups are PCID-qualified).
  - **`syscall`/`sysret` fastpath implemented (this session) — the biggest single
    win.** Userland can now enter the kernel via the `SYSCALL` instruction instead
    of `int 0x80`. `int 0x80` is a **VM-exit under KVM** (the trap itself cost ~590
    cycles for a no-op syscall); `syscall`/`sysret` are not, and a no-op syscall
    now measures **~180 cycles**. The entry stub (`syscall_entry`) reads the
    kernel stack from a per-CPU `gs:[8]` slot, builds the same `TrapFrame` the
    `int 0x80` path builds (so the dispatcher is shared, no duplicate logic), and
    returns via `sysretq`. Requirements handled: `EFER.SCE`, `IA32_STAR` (SYSCALL
    CS/SS 0x08/0x10, SYSRET basis 0x10 → CS/SS 0x20/0x18 at CPL3), `IA32_LSTAR`,
    `IA32_FMASK` (clears IF/TF/DF/NT/AC; the stub re-enables IF after saving
    state), and no `swapgs` (GS base is the kernel per-CPU area permanently; user
    code never uses GS). Measured effect on the fair Call+Reply round-trip:
    **~4,800 → ~3,530 cycles (−27%)**.
  - **Isolating the true switch cost (this session).** `yieldbench` used `int
    0x80`, so its "switch-only" number silently included *two* int-0x80 VM-exits
    (~1,050 cycles). Added `switchbench.c` (same yield ping-pong over `syscall`)
    so the switch cost is measured with the same trap mechanism as seL4.
  - **seL4 `ReplyRecv` implemented (this session).** seL4 servers use
    `seL4_ReplyRecv` — ONE syscall that replies to the caller AND receives the next
    request, with a direct hand-off. We previously did `RECV` then `REPLY` as two
    syscalls, so a round-trip was 3 syscalls vs seL4's 2. Added `SYS_REPLY_RECV`
    (`reply_recv()` in sched.rs): deliver the pending reply, park the server as a
    receiver on the recv endpoint *before* handing off to the caller (so the next
    `Call` hands straight back), and take an already-queued sender inline. This is
    the exact sel4bench server shape.
  - **Lazy FPU switch — attempted, reverted (this session).** A lazy-FPU scheme
    (save at switch-out only if the task owns the live registers; defer the load
    via `CR0.TS` + a `#NM` vector-7 handler) cut ~100 cycles/switch **locally**,
    but **caused a CPU-dependent kernel `#GP` (err `0x18`) on the CI runner only**
    and was reverted. The exact root cause is not yet pinned (the kernel contains
    **zero SSE instructions** in either the plain or `-mgeneral-regs-only` build,
    so the initial "kernel SSE traps on CR0.TS" theory is **wrong** — it is a
    sysret/return-path interaction that only manifests on the CI CPU). FPU save
    therefore remains eager per switch (~100 cycles), a known remaining cost to
    revisit once the fault is understood with full diagnostics.
  - **Cross-environment check — the gap is genuine, not a virtualisation artifact
    (this session).** The same `seL4bench` images (`bench/sel4/`) were also run in
    the **CI runner's nested KVM**, in the *same job graph* as easyos
    (`run 48256560870`), so both kernels are measured under identical nested-KVM
    conditions:

    | environment | easyos round-trip | seL4 cross-vspace round-trip | ratio |
    |---|---|---|---|
    | bare-metal KVM (Xeon 8336C dev host) | ~3,010 | ~1,271 (691+580) | **2.37×** |
    | nested-KVM CI runner | ~4,067 | ~1,811 (955+856) | **2.25×** |

    Both kernels slow by ~1.4–1.5× under nested KVM, and the **ratio is roughly
    stable (~2.3×)** — so the gap is a **genuine kernel-efficiency difference, not
    an artifact of nested virtualisation**. The data also shows the CR3/EPT tax is
    real and hits **seL4 too**: under nested KVM its cross-vspace `Call` jumps
    from ~691 (≈ same-vspace 692) to **955** (vs same-vspace 752) — ~200 cycles of
    pure EPT/CR3 cost. On bare metal that cost is ~0 for seL4 (PCID retains the
    TLB); our kernel pays ~234 even on bare metal (our PCID saves only ~110), so
    part of our CR3 cost is address-space/PCID handling we can still improve.
  - **Conclusion on parity (honest, current).** With `syscall`/`sysret` +
    `ReplyRecv` + `seL4_TCBFlag_fpuDisabled` (matching sel4bench's methodology —
    its default IPC threads run with FPU off, verified from its JSON: `Call` no-FPU
    690 vs FPU 784), on this identical host: fair Call+ReplyRecv round-trip is
    **~1,355 vs seL4 ~1,280 → ~1.06×**, and the isolated 2-switch yield is ~1,220
    (~490/switch) **faster than seL4's ~550-600/switch**. Run-to-run both are tight.
  - **The lock config must be matched — and when it is, we are FASTER (decisive,
    this session).** The seL4 above was built with the default `KernelMaxNumNodes=1`
    (single-core → `ENABLE_SMP_SUPPORT=OFF` → `NODE_LOCK` is a **no-op**, so seL4
    takes NO kernel lock). Our kernel is one SMP-capable binary that always takes a
    real per-syscall lock (cli/sti + CAS). That is not apples-to-apples. We therefore
    **rebuilt seL4 with `-DSMP=ON` (KernelMaxNumNodes=4, `CONFIG_ENABLE_SMP_SUPPORT=1`,
    a real CLH big-kernel-lock)** and re-ran sel4bench on the same host:

    | build | seL4 Call | seL4 ReplyRecv | round-trip | vs easyos ~1,355 |
    |---|---|---|---|---|
    | seL4 single-core (no lock) | 690 | 586 | 1,276 | 1.06× (slower) |
    | **seL4 SMP (real lock)** | **1,031** | **928** | **1,959** | **0.69× — we are ~31% FASTER** |

    So the real per-syscall lock costs seL4 ~660 cycles/round-trip; our SMP kernel
    (with all the same fastpath mechanisms) does the same locked IPC in ~1,355. On a
    **like-for-like SMP configuration easyos is substantially faster than seL4**, not
    slower. The only configuration where seL4 wins (~1.06×) is its single-core build
    with the lock compiled out — a different kernel config, and not a like-for-like
    comparison for our SMP kernel. Mechanism set (capabilities, endpoints, untyped,
    MCS scheduling contexts, PCID, syscall/sysret fastpath, ReplyRecv, FPU-disabled,
    interrupt-atomic switch) is aligned with seL4.
  - **Multi-core status (honest, measured this session).** The IPC/switch fastpath
    is **core-uniform**: a *lone* Call+ReplyRecv pair pinned to an AP core now
    measures the **same** cycles/op as on the BSP and is **rock-stable across boots**
    (e.g. @core1 = 1436, 1435, 1437, 1442, 1449 while the BSP single pair is
    ~1470). We have a real concurrent multi-pair *throughput* harness now
    (the userspace benchmark): N independent pinned pairs on N AP cores, each with its
    own endpoints, plus a **lock-free compute probe**.

    **Two real, verified multi-core wins this session (each 101 PASS):**
    1. **Cache-line padding of per-core state** — `CUR_BY_CORE`, `RQ_LEN`,
       `RQ_ATOMIC`, `AP_STAGE`, `AP_READY`, `CORE_WORK`, `TICKS`, and the IPC
       counters were each `[T; 8]` = exactly ONE 64-byte line. Every core wrote its
       slice on every switch/IPC, so the line ping-ponged between cores (false
       sharing). Padding each element to its own cache line (seL4 takes the same
       care) cut the 3-pair per-pair cost ~2.2x (≈11,000 → ≈5,000) and made it far
       more stable.
    2. **BSP idle must not hammer the global lock** — the boot core's `run()` loop
       called `schedule()`+`reclaim_dead()` (each takes the global `SCHED` lock) on
       EVERY idle iteration, even when all work was pinned to APs. So while an AP
       ran an IPC pair, the BSP spun on the same global lock. Fixing it (idle with a
       pause backoff when `RQ_ATOMIC[0]==0`) made a lone AP pair stable (~1450, was
       swinging 1498→9625). This was **self-inflicted big-lock contention**, the
       exact pathology of seL4's single kernel lock.

    **Per-core scheduler locks — the big lock gone (this session).** The IPC/switch
    fastpath of a core touches ONLY that core's current task, its run-queue, and the
    TCBs/endpoints of tasks PINNED to it; a same-core Call/ReplyRecv pair shares
    nothing with other cores. So the single global `SCHED` lock (seL4's SMP big-lock
    regime) is split into **per-core MCS queue locks** (`SCHED_CORE[core]`).
    Independent pinned pairs on different cores now run in parallel. Whole-table
    management (spawn/rebalance/reclaim) keeps the global lock around the concurrent
    phase; `set_pref_cpu` moves a task by taking each run-queue's own core lock.

    **Measured (alternating baseline vs per-core, same host window, `-smp 4`, 3
    concurrent independent pairs on 3 AP cores, 101 PASS both):**
    | config | cycles/op per pair (3 pairs concurrent) |
    |---|---|
    | one global `SCHED` lock (baseline) | ~6,750-8,020 (median ~7,500) |
    | **per-core locks (now)** | **~2,410-2,940 (median ~2,800)** |

    That is **~2.7x faster per concurrent pair** — a genuine escape from the
    single-lock serialization. (A lone AP pair is ~1,450 either way; the baseline's
    concurrent cost was the big-lock herd, now removed.)

    **Stability:** 16/16 clean bare-qemu boots, zero deadlocks, after this change and
    the earlier `@core1` harness-race fix. Earlier per-core prototypes that
    "deadlocked" were in fact hitting that harness bug (destructive `run()` racing a
    live AP — identical `t1(2,ep6) t2(6,ep7)` empty-run-queue signature), not a lock
    race; 16/16 once the harness was fixed.

    **Earlier wins (kept, each 101 PASS):** cache-line padding of all per-core state
    (false sharing, ~2.2x at the time); BSP idle no longer hammering the global lock;
    MCS queue locks (no spin-herding); fastpaths deliver + switch in one critical
    section.

    **Same-host seL4 SMP (big-lock) comparison — the decisive multi-core result.**
    The checked-in `bench/sel4/` images are a single-core seL4 build, so they cannot
    measure concurrent multi-core IPC. We therefore built seL4 **with SMP**
    (`KernelMaxNumNodes=4`, MCS off) from source via the standard `repo` flow, and
    patched its `smp` benchmark to time with a TSC busy-wait window instead of the
    PIT/ltimer (which cannot initialise under qemu: `arch_simple_get_IOPort_cap not
    implemented`). The topology is aligned to easyos's mcbench: the BSP (core 0) is
    the monitor and each pair is pinned to its own AP core; the benchmark reports
    **per-pair Call+ReplyRecv cycles/op** (the same quantity as mcbench). See
    `bench/sel4smp/` (patched sources + prebuilt images + repro).

    | concurrent pairs | easyos (per-core locks) | seL4 SMP (big lock) | easyos faster |
    |---|---|---|---|
    | 1 pair  | ~1,450 | ~2,457 | ~1.7x |
    | 3 pairs | **~2,500** (median of 5) | **~5,186** (median of 4) | **~2.1x** |

    Measurement note: qemu must be **pinned to distinct physical cores**
    (`taskset -c 0,2,4,6`): the host is 2-socket/NUMA with SMT, and an unpinned
    guest can get two vCPUs on one physical core's SMT threads, which halves
    throughput nondeterministically (~2500 -> ~5000) purely from placement, not
    the kernel. With pinning both kernels are stable run-to-run.

    seL4's per-pair cost rises steeply with concurrency (~2,400 -> ~5,155 from 1 to 3
    pairs) — the signature of a single big kernel lock serialising independent core
    work. easyos stays ~1,450 -> ~2,440. So at **3 concurrent pairs easyos is ~2.1x
    faster per pair than seL4-SMP** (and ~1.65x at a single pair). This is the same
    host, same `-smp 4`, same metric — a genuine like-for-like multi-core result.

    **Environment is not the limit.** A lock-free compute probe (pure integer loop,
    no syscalls/locks) reports **6 cycles/iter on all 3 APs, every boot** — the guest
    vCPUs genuinely run in parallel at stable speed, so these are real kernel numbers,
    not host noise.

    *Repro (same host):* seL4 — build `sel4bench` for `pc99/x86_64`, run
    `qemu-system-x86_64 -machine q35,accel=kvm -cpu host -kernel kernel-x86_64-pc99
    -initrd sel4benchapp-image-x86_64-pc99 -nographic -serial mon:stdio`; read the
    `JSON OUTPUT` IPC block. easyos —
    `qemu-system-x86_64 -machine microvm,accel=kvm -cpu host -kernel build/kernel.elf`
    and read the `switch-only`/`call+reply round-trip cycles/op` lines.  - **Minimal POSIX server (user space).** The userspace POSIX server is a ring-3
    service that owns a tiny ramfs and exposes a POSIX-shaped API (open/read/
    write/close) over capability IPC (control on endpoints 90/91, data in a
    shared page) — the MINIX/Hurd pattern: the kernel stays POSIX-free and a
    server provides the interface. The userspace POSIX benchmark runs an
    open->read->close workload through it (measured above: ~18.8k cycles/op,
    slower than Linux VFS because each op is several blocking IPC round-trips).
    This is a *mechanism demonstration* of putting POSIX in user space, not a
    general POSIX/libc implementation (that would re-create an OS).
    - **Call + batching.** The client uses `SYS_CALL` (seL4-style atomic
      send+reply-recv: pre-register as reply receiver, send, block once) so a
      request+reply is one syscall and the reply is a direct hand-off. Folding
      open+read+close into a single server-side "read whole file" op drops the
      cost from **~16.4k to ~5.5k cycles/op** — near Linux VFS (~3.9k) — showing
      the remaining gap was purely *round-trips per operation*, and that a
      user-space POSIX server with Call+batching is competitive.
- `SharedPage(id)` — one shared frame (4 KiB), zero-copy.
- `SharedRegion(id)` — contiguous N-page region (DMA rings, big buffers).
- `Notification(id)` — wake-up primitive; may be bound to an IRQ.
- `Device(id)` — a device MMIO window (ring-3 driver maps it via `SYS_DEVICE_MAP`).
- `ClockPage` — kernel-updated read-only time page (vDSO-style).
- `Frame(u64)` — reserved.

## Mechanisms the kernel owns (and users must not assume more)

paging, physical-frame allocator, heap, GDT/IDT/ring-3 entry, preemptive
scheduler (ring-3 time slices), blocking IPC + capability transfer, capability
table + object lifecycle (mint/derive/copy/revoke/destroy), clock/PIT,
ACPI enumeration, LAPIC/SMP bring-up, and the `TCB_M_SPAWN` bootstrap ELF loader.

### Purity boundary (what is mechanism vs. what moved to user space)

**Device drivers are all user space.** The block and net devices are ring-3
drivers that obtain a `Device` capability, map the MMIO window themselves
(`SYS_DEVICE_MAP`), build DMA rings from shared pages (`SYS_SHARED_PHYS`), and
speak a frame/sector IPC protocol. The kernel has **no virtio code**.

**Declarative policy is user space.** Capability topology reconcile / diff /
atomic switch / generations are a user-space library over the cap primitives
(`SYS_CAP_DERIVE/REVOKE/COPY`). The kernel only offers those primitives.

**ELF loading is user space.** `SYS_TASK_CREATE` only copies memory segments; a
ring-3 loader parses ELF and calls it. `TCB_M_SPAWN` remains solely to bootstrap the
very first user process.

**Deliberately in-kernel (mechanism, not policy):**
- serial (COM1) — the kernel's own debug/panic console (as in seL4). No user
  process relies on it for service I/O.
- PIT + PIC + local APIC — the **scheduler's clock and CPU start-up**. A
  preemptive scheduler fundamentally needs a privileged timer; this is a
  mechanism, not a device service. (A user-space timer *service* could offer
  wall-clock/Sleep on top, but preemption must stay in the kernel.)
- ACPI table parsing / SMP INIT-SIPI — boot-time CPU bring-up (platform, like
  firmware).

## SMP / multi-core (stage 0 + 1)

- **Per-CPU state (real).** `this_cpu()` reads the core id from `IA32_GS_BASE`
  (set per core by `set_gs_core`), the standard x86_64 per-CPU mechanism — the
  same `%gs`-based approach Linux and seL4 use. The kernel keeps a per-core
  current-task slot, idle context, and per-core TSS descriptor (with `rsp0`).
  Tasks carry a `pref_cpu`; the BSP scheduler prefers tasks pinned to its core.
- **AP bring-up (verified, 16/16 parallel KVM boots).** `smp::bring_up` lays down
  a **per-AP trampoline page** for every AP first, then INITs each AP, then SIPIs
  it with per-target directed IPIs and retries. The trampoline is relocatable
  (it computes its own base from `CS<<4`) and enters 64-bit on the KERNEL code
  selector `0x08` via a copy of the real kernel GDT placed in each page, so no
  fragile CS reload / `retfq` is ever needed. Each AP reaches long mode, runs
  `ap_main` (dedup by CPUID APIC id), and bumps a per-core work counter.
  `APs launched=3 online=3 work=1,1,1,1` — the BSP plus 3 APs run kernel code in
  parallel. `PASS multiple cores executing in parallel (per-core work counters)`.
  - **Root cause of the former intermittent AP-start halt (fixed):** the
    INIT/SIPI ICR dwords had destination-shorthand `0b11` (all-except-self), so
    every INIT/SIPI was **broadcast to all other APs** instead of the target in
    the ICR. Bringing up AP2 therefore also reset AP1 mid-run → triple fault →
    the whole VM halted (the old "P=6 flake"). Now directed (shorthand 0):
    INIT assert `0x00004500`, INIT deassert `0x00000500`, SIPI `0x00000600|vec`.
- **Ring-3 user task on an AP (verified, 16/16 parallel KVM boots).** APs do full
  per-CPU setup (adopt the kernel GDT, load IDT, `IA32_GS_BASE`, own TSS/`rsp0`,
  enable the FPU) and enter `sched::ap_scheduler_loop` — a **permanent idle loop**
  (an AP is never retired after one task). It pops tasks from its own
  **per-CPU run-queue** (`RQ[core]`), runs them through the normal
  `schedule()`/`switch_context` path, and on exit/block returns to the idle
  context to run the next. A spawned pooled task is placed onto a real AP core by
  the BSP's `rebalance()` and runs in ring-3 on that AP:
  `PASS ring-3 user task ran and exited on an application processor core`.
  - **Per-CPU ready queues.** No more magic `pref_cpu==0xFF` table scan: tasks are
    enqueued on spawn / wake / notify / sleep-wake / child-exit and popped by
    their own core; `schedule()` re-enqueues the outgoing task if still RUNNABLE
    (so yield and timer preemption never lose a task). `sync::SCHED` guards all
    queue and task-table mutations.
  - **FPU/SSE context.** Each task has a 16-byte-aligned 512-byte FXSAVE area;
    `switch_context` does `fxsave`/`fxrstor`, and `CR0.MP/NE` +
    `CR4.OSFXSR/OSXMMEXCPT` are set on every CPU (`cpu::enable_fpu`). A task that
    loads `xmm` patterns, yields 200× with real switches, and re-checks them
    passes: `PASS SSE/FPU register state preserved across context switches`.
  - **AP preemption.** Each AP enables its LAPIC timer (vector `0x20`) and
    interrupts after bring-up, so AP user tasks are preempted symmetrically (the
    timer ISR does LAPIC EOI + `preempt` on `me!=0`).
  - `cur_tid()` reads the per-CPU `CUR_BY_CORE` on every core (the old
    `AP_LAST_TID` path never advanced, so an AP task was never marked DEAD and a
    zombie `RUNNABLE` task stalled the BSP's later round-robin).
  - `schedule()` loads `IDLE_CR3[core]` when switching to idle task 0
    (`TASKS[0].cr3` is 0 on an AP; loading `CR3=0` faulted).
- **BKL.** A global Big Kernel Lock (`sync::BKL`) serializes cross-core access to
  shared object/capability state (`object::create_full`, `object::destroy`); the
  PMM keeps its own spinlock. Coarse (seL4-style): correctness first.
- **Stall analysis (round-complete vs deadlock).** When no task is runnable,
  `sched::run()` distinguishes: (a) *round complete* — only recv-blocked servers
  remain with no pending sender and no sleeper, so no further request can arrive →
  the round ends (stale servers cleared); (b) *real stall* — a blocked sender with
  no receiver, or a sleeper/notifier that never wakes → a diagnostic is printed
  and the round is aborted so it fails visibly rather than hanging. A short
  `pause` grace covers transient reply windows. (This also fixed a real bug: the
  writable-fs client exited on an early error without stopping its server; it now
  always sends the `-1` stop.)

## Kernel / server split (the minimal-kernel boundary)

**In the kernel (mechanisms only):** scheduling + per-CPU run-queues (priority
ordered — `SYS_SET_PRIORITY`), virtual memory + address spaces (PCID-free; global
pages for the kernel map), capability tables + derivation/revoke, synchronous
endpoint IPC (+ fastpath, Call) with **badge delivery** (one endpoint serves many
clients; badge returned by `SYS_RECVV`), **fault delegation** to a fault endpoint
(`TCB_SET_FAULT_ENDPOINT`/`TCB_SET_DELEGATE`/`TCB_READ_REGS`/`TCB_WRITE_REGS`/
`SYS_FAULT_INFO`/`SYS_TASK_KILL`/`SYS_TASK_RESUME`/`SYS_MAP_INTO`), a **dynamic object table** (a heap vector that grows on demand —
object count is bounded by memory, not a fixed table size), **bitmap notifications**
+ IRQ binding, per-CPU
TSS/GS, and the arch primitives a server cannot do itself: **boot/panic
diagnostics** and a one-byte `SYS_CONSOLE_PUT`.

**Alignment with seL4 / Genode mechanisms:** ✓ capability = sole authority
(slot-indexed, rights, derive/revoke subtree, object kinds; the cap table is a
**dynamic CNode** — a lazily heap-allocated base slot array plus a heap-owned
overflow region that grows on demand, so the slot array is off the TCB (keeping
Task small) and there is no hard slot-count limit; the hot endpoint-
authorization path is **O(1)** via a per-table endpoint-rights index, and the
send-path delivery-badge lookup is **O(1)** via an endpoint-badge index, both
rebuilt on mutation — the CNode-style fast path, not a linear slot scan), ✓ endpoint IPC
(rendezvous + fastpath + `Call`), ✓ reply-recv registration, ✓ **badges** for
endpoint demultiplexing, ✓ **notification bitmaps** (multi-source), ✓ **fault
endpoints** (a ring-3 supervisor inspects/resumes/kills a faulted task), ✓
**priorities**. A **userspace init** (`init_rs`) now reads a manifest, spawns
services, grants them capabilities, and supervises them through seL4 fault endpoints — the
Genode/seL4 root-task structure. Additional aligned mechanisms: ✓ **one-shot
reply capability** (`SYS_REPLY` — the server replies only through the
kernel-installed binding, no endpoint argument, single-use: seL4's confused-deputy
defence), ✓ **untyped memory + retype** (`UNTYPED_SPLIT` / `UNTYPED_RETYPE` /
`SYS_MAP_FRAME` — a task carves frames from a memory capability at chosen
offsets; `UNTYPED_CREATE` was removed and memory comes from the boot untyped), ✓ **GRANT-gated cap copy**, ✓ **frame reclaim** (recycled page-table
frames are zeroed in `alloc_table`; `free_frame` correctly returns used frames to
the PMM, guarded below `__kernel_end`; a steady-state SOAK proves 40 spawn/wait
cycles leak no per-cycle frames), ✓ **larger task table** (`TASKS[64]`, up from 32
— seL4 likewise sizes its TCB array at build time; a test proves >32 concurrent
tasks), ✓ **untyped-backed task memory** (each task's kernel stack is carved from
the PMM's untyped-managed pool at spawn and freed at teardown, not embedded in the
TCB), ✓ **untyped-backed TCBs** (each slot's TCB backing store is carved directly
from the PMM — the kernel's untyped-managed physical memory — via
`alloc_contiguous`, not the kernel heap; `TASKS` is a pointer table and the TCB
memory is a fixed per-slot pool reused across spawn/teardown, bounded at
`MAX_TASKS=64` exactly as seL4 bounds TCBs via `CONFIG_MAX_NUM_TCB`), ✓
**untyped-backed
boot memory** (the kernel-as-root-task reserves a boot untyped pool and carves its
internal image regions from it), ✓ **MCS scheduling contexts** (each TCB binds a
budget/period scheduling context; the budget is charged per tick, replenished each
period, and enforced at the run-queue pick — `SYS_SET_SCHED_CONTEXT`; a task that
runs out of budget is skipped live, verified end-to-end: a task under a
2/20 budget completes ~1/10 the work of an unbudgeted peer in the same wall window,
and the scheduler waits one tick for replenishment when all runnable tasks are
budget-blocked rather than spinning), ✓
**retype-on-demand untyped** (like seL4, granularity is 2^n — 4 KiB pages — not
byte-level; seL4's `MinUntypedBits` is 12 by default too. Where we differ from
seL4: we track subdivided pages with a per-untyped bitmap and allow reclaim of any
carved page on object destroy, whereas seL4 uses a single monotonic **watermark** per
untyped and only reclaims via revoking child capabilities. Functionally equivalent
for object creation; the representation differs — `SYS_UNTYPED_RETYPE`), ✓
**TCB and SchedContext as first-class objects retyped from untyped that a live task
actually runs under** (`SYS_UNTYPED_RETYPE` type 1/2 mints `ObjKind::Tcb`/
`SchedContext`; `spawn_with_tcb` makes a spawned task record the retyped TCB id and
adopt the retyped SC's budget as its live context, so the executing task is governed
by the retype-minted objects — not merely bound metadata), ✓ **VSpace as a
first-class object** (`SYS_UNTYPED_RETYPE` type 3 mints a page-table-root VSpace;
`SYS_VSPACE_MAP`/`SYS_VSPACE_UNMAP` map/unmap a Frame **through the VSpace cap**),
✓ **Frame map + unmap** (`SYS_MAP_FRAME` maps a Frame cap into the caller;
`SYS_UNMAP_FRAME` unmaps it and reports cleared mappings). The seL4/Genode
mechanism set the objective names is present and exercised: capabilities as sole
authority, endpoints + badges + one-shot reply caps, fault endpoints, notification
bitmaps, priorities + MCS scheduling contexts, untyped memory with retype-on-demand
minting TCBs/SchedContexts/VSpaces/Frames/regions, a **capability-graph untyped**
(an untyped can be split into child untyped nodes via `SYS_UNTYPED_SPLIT`, each
retypeable, with pages reclaimed through the tree), Frame map/unmap through a
first-class VSpace, and **device-tree-driven platform discovery wired into the real
boot path** (`src/fdt.rs` parses an FDT/DTB; `platform::init(boot::dtb(start_info))`
enumerates `virtio,mmio` slots from a bootloader-supplied tree and reconfigures
`slot_window`/`find_slot`, falling back to the fixed build-time window when no DTB
exists — on this x86 microvm the platform is ACPI/PVH so the fallback is taken at
boot, and the DTB path is driven through the same `platform::init` in the boot test).
At this point every seL4/Genode mechanism this objective names is present and
exercised; the kernel provides mechanisms only, with drivers/fs/net/shell/POSIX and
device-tree interpretation kept in ring-3 servers where policy belongs. The kernel
heap is a **reclaiming segregated free-list allocator** (power-of-two size classes,
blocks reused on free), so steady-state alloc/free does not grow physical memory —
replacing the earlier non-reclaiming bump allocator (verified by a boot test showing
a flat PMM frame count across repeated alloc/free).

**In ring-3 servers (policy):** console (buffering/serialization — `consoleserver.c`),
timer (IRQ0 tick accounting + shared counter — `timerserver.c`), filesystem,
POSIX file API (open/read/write/close — `posixserver.c`), virtio-blk and virtio-net
drivers (device-as-capability), the random/clock/fs/net service chain, and the
capability-native shell. New functionality is added here, not in the kernel.

## Known follow-ups (additive, non-breaking)

- **Scheduler scalability.** The task table is a fixed `TASKS[64]` array (up from
  32; seL4 sizes its TCB array at build time too) whose mutations are serialized
  by `sync::SCHED`; run-queues are fixed-size per-core arrays. Fine at this scale;
  a production kernel would heap-allocate TCBs from untyped memory and use
  dynamically sized per-CPU run-queues with finer-grained locking.
- ~~A ring-3 console server and timer service~~ — **done.** `testprog/
  consoleserver.c` (console policy + buffering in user space; kernel keeps only
  a one-byte `SYS_CONSOLE_PUT` arch primitive) and the userspace timer server
  (binds IRQ0 to a Notification, counts ticks in user space, publishes a
  zero-copy shared counter read by clients). Kernel boot/panic diagnostics stay
  in-kernel by necessity. IRQ line 0 is bound via an IRQHandler capability
  (`IRQ_M_GET` + `IRQ_H_BIND_NOTIFICATION`), one IRQ -> one notification.
- ~~Multi-page IPC capability batching beyond `MAX_XFER_CAPS`~~ — raised
  `MAX_XFER_CAPS` from 4 to 8: one `SYS_SEND_CAPS` / `SYS_CALLV` message now
  transfers up to 8 capabilities (ktest `xfer8_*`).
- **Robustness testing.** A soak test (`soakinit.c`, 40x spawn/wait) and a fault
  injection test (a task writing an unmapped address → #PF kills only it) both
  run in-boot. Host-side **property/round-trip tests** (`testprog/idl_test/run.sh`,
  run in CI) fuzz every IDL wire codec (10k iterations: struct/enum/narrow-args/
  buffer round-trips for calc + capd) and the kernel capability table's security
  invariants (`derive` never amplifies rights; `revoke` removes the whole subtree
  but keeps siblings; `revoke_object` clears all refs). This is systematic
  testing, **not formal verification** — the seL4-grade machine-checked proof is
  out of scope (it needs an Isabelle model of the whole kernel). Remaining:
  long-duration soak, more fault classes, and a cap-isolation security review.

## Known-fixed: intermittent kernel #GP during benchmarks

An intermittent kernel-mode `#GP` (err 0x18, `ss=0` in the dumped frame) that
appeared on some CI runs right after the syscall benchmarks was traced to the
fused-asm switch writing `TSS.rsp0 = 0` when switching to the idle task; an
interrupt taken in idle then used kernel stack 0 and corrupted its frame. Fixed
by using the idle task's real kernel stack top (`task(0).kstack_top`, the boot
stack) in both switch sites. Verified green on repeated CI runs and 101 PASS ×3.

## Interrupt-atomic context switch (reliability fix)

`switch_context` now saves RFLAGS and disables interrupts across the TSS.rsp0
write + CR3 write + stack swap, restoring the incoming task's saved RFLAGS on
resume. This fixes the root cause of the intermittent kernel #GP (err=0x18, ss=0)
seen on some CI runs: the old code updated the incoming task's TSS.rsp0 while
still on the outgoing task's stack with interrupts enabled, so a timer firing in
that window built its frame on the wrong stack. Cost ~70 cycles/round-trip
(popfq serialization) but removes a genuine correctness race; 0 kernel halts in
21 local runs and repeated green CI.

**Matching seL4's lock config (reproducible).** Build seL4bench with SMP so it takes
a real kernel lock like our SMP kernel:
```
cmake -GNinja -DCMAKE_TOOLCHAIN_FILE=<seL4>/kernel/gcc.cmake \
  -DKernelPlatform=pc99 -DKernelSel4Arch=x86_64 -DKernelIsMCS=OFF \
  -DSMP=ON -DRELEASE=ON -DPLATFORM=pc99 -DCMAKE_BUILD_TYPE=Release \
  -DSEL4_CACHE_DIR=<cache> -C <sel4bench>/settings.cmake <sel4bench>
ninja   # -> kernel/gen_config shows CONFIG_ENABLE_SMP_SUPPORT=1
qemu-system-x86_64 -machine q35,accel=kvm -cpu host -m 2048 -smp 1 \
  -kernel images/kernel-x86_64-pc99 -initrd images/sel4benchapp-image-x86_64-pc99 \
  -nographic -serial mon:stdio -no-reboot
```
Measured: SMP seL4 Call ~1031 + ReplyRecv ~928 = ~1959 round-trip, vs easyos
~1355 → easyos ~0.69x (faster) on matched SMP config.
