# Kernel ABI

This document describes the easyos microkernel's userspace ABI. The kernel
provides *mechanisms only*; all policy (drivers, filesystems, networking,
shell, configuration) lives in ring-3 servers.

The ABI is the **seL4 ABI** (MCS + SMP + VTX + IOMMU reference configuration):

- System call numbers (negative, seL4 `syscalls.h`):
  `Call -1`, `ReplyRecv -2`, `NBSendRecv -3`, `NBSendWait -4`, `Send -5`,
  `NBSend -6`, `Recv -7`, `NBRecv -8`, `Wait -9`, `NBWait -10`, `Yield -11`,
  `DebugPutChar -12`, `DebugDumpScheduler -13`, `DebugHalt -14`,
  `DebugCapIdentify -15`, `DebugSnapshot -16`, `DebugNameThread -17`,
  `DebugSendIPI -18`, `DebugGetThreadAffinity -19`, `DebugRun -20`,
  benchmark `-21..-29`, `X86DangerousWRMSR/RDMSR -30/-31`, `VMEnter -32`,
  `SetTLSBase -33`.
- The invocation is selected by the **capability type** at the CPtr in the
  cap register and the `label` field of `MessageInfo` (seL4
  `decodeInvocation`), with seL4 XML invocation-label values: API labels
  1..38, then the architecture segment (x86_64: sel4_arch 39..42 = PDPT
  Map/Unmap, VCPU ReadMSR 41, WriteMSR 42; arch 43..77 = PD/PT/IOPT/Page/
  ASID/IOPort/IOAPIC/MSI/TCBSetEPTRoot/VCPU/EPT; aarch64 39..64; riscv
  39..46). `abi/src/abi_invocation.rs` is the single source of truth and
  `easyrt/tests/abi_check.py` checks it.
- **Capability model**: no Root capability and no ambient authority. Initial
  slots (seL4 `RootCNodeCapSlots`): 1 TCB, 2 CNode, 3 VSpace, 4 IRQControl,
  5 ASIDControl, 6 ASIDPool, 7 IOPortControl, 8 master IOSpace (if a DMAR
  IOMMU exists), 9 BootInfo frame, 10 IPC buffer frame, 11 Domain,
  14 SchedContext, first free 16. A TCB's embedded slots are the seL4 ones:
  CTable(0), VTable(1), Buffer(2), FaultHandler(3), TimeoutHandler(4).

## Calling convention

- **x86_64** (`syscall`): `rdx` = syscall number, `rdi` = cap/CPtr,
  `rsi` = msgInfo, `r10/r8/r9/r15` = MR0..MR3, `r12` = reply CPtr,
  `r13` = nbsendRecvDest; returns `rdi` = badge, `rsi` = msgInfo, MRs updated.
- **aarch64** (`svc #0`): `x7` = number, `x0` = cap, `x1` = msgInfo,
  `x2..x5` = MR0..3, `x6` = reply, `x8` = nbsendRecvDest.
- **riscv64** (`ecall`): `a7` = number, `a0` = cap, `a1` = msgInfo,
  `a2..a5` = MR0..3, `a6` = reply, `t0` = nbsendRecvDest.

## MessageInfo / IPC buffer

`msgInfo` word: `length[6:0]`, `extraCaps[11:7]`, `capsUnwrapped[15:12]`,
`label[51:16]`. The IPC buffer is a 1024-byte Frame capability set with
`TCB_SetIPCBuffer(addr)` (1024-byte aligned, non-device Frame); the root
task's IPC buffer VA is `BootInfo.ipcBuffer` (`IPC_BUF_VA` x86/aarch64 =
`0x80_3000_0000`, riscv = `0x23_1000_0000`); tasks created in a shared
VSpace get `IPC_BUF_VA + ((handle >> 12) & 0xff) * 4096`. Layout (u64 words): 0 msgInfo,
1 userData, 2..9 MR0..MR7, 10..13 MR8..MR11 (within `seL4_MsgMaxLength`=120
words total from index 2), 14..21 extraCaps CPtrs, 22 receive badge,
23 receive CNode, 24 receive index, 25 receive depth.

## Syscalls

- `Call(cap, msgInfo, MR0..)`: endpoint/notification send + block for reply
  (Call semantics depend on the endpoint state), or invoke a capability
  (decode by cap type + label).
- `ReplyRecv(replyCap, cap, msgInfo, MR0..)`: MCS two-phase — reply phase is
  a non-blocking first-phase invocation on `replyCap`, then receive on `cap`
  (`firstPhase=true`, so lookup failures do not raise a fault and the
  receive always runs).
- `NBSendRecv(dest, replyCap, cap, ...)`, `NBSendWait(replyCap, ...)`: same
  two-phase pattern with a non-blocking send.
- `Send` / `NBSend` to an Endpoint or Notification; `Recv` / `NBRecv` /
  `Wait` / `NBWait` from an Endpoint or Notification.
- `Yield`: charge the current SC's remaining head refill and reschedule.
- `SetTLSBase(base)`: requires a scheduling context with budget (MCS).
- `DebugPutChar`, `DebugHalt`, `DebugCapIdentify` (returns seL4 cap type tag
  in capRegister), `DebugNameThread`, `DebugDumpScheduler`,
  `DebugGetThreadAffinity`; `DebugSnapshot` is a no-op success (easyos has
  no capDL writer); unimplemented debug/benchmark/dangerous numbers go to
  `handleUnknownSyscall` (UnknownSyscall fault).
- `VMEnter` (x86 VTX): enters the guest bound to the current thread's VCPU
  with MR0=guest RIP, MR1=primary controls, MR2=entry interruption info;
  returns result NOTIF(0) or FAULT(1) with MR0..24 per
  `libsel4/arch_include/x86/sel4/arch/vmenter.h`.

## Invocations by capability type

### TCB (label names from seL4)
`ReadRegisters`, `WriteRegisters`, `CopyRegisters`, `Configure`,
`SetPriority`, `SetMCPriority`, `SetSchedParams`, `SetTimeoutEndpoint`,
`SetIPCBuffer`, `SetSpace`, `Suspend`, `Resume`, `BindNotification`,
`UnbindNotification`, `SetAffinity` (non-MCS), `SetBreakpoint/GetBreakpoint/
UnsetBreakpoint/ConfigureSingleStepping` (HARDWARE_DEBUG_API),
`SetTLSBase`, `SetFlags`, and x86 `SetEPTRoot` (CONFIG_VTX, extra cap an
EPT PML4 cap). Error codes and check order follow seL4 decode.

UserContext order (`frameRegisters ++ gpRegisters`) matches seL4; the GP
registers are arch-specific and not part of the trap frame:
- **x86_64**: `FS_BASE` (`TLS_BASE`), `GS_BASE`. User `FS_BASE`/`GS_BASE` are
  captured on every ring-3 entry and restored on every return (SMP `swapgs`
  scheme for the kernel GS base; `CR4.FSGSBASE` is enabled when the CPU
  supports it, so user `rdfsbase/wrfsbase/rdgsbase/wrgsbase` work as in seL4
  `CONFIG_FSGSBASE_INST`). `FS_BASE`/`GS_BASE`/`FaultIP` are canonicalised to 0
  if non-canonical; `FLAGS` is masked as in seL4.
  A UP (single-core) kernel is built with `EASYOS_UP=1 ./build.sh` (or
  `./build.sh up`), matching seL4's UP configuration (`KernelMaxNumNodes=1`,
  `ENABLE_SMP_SUPPORT` off): no `swapgs`, no `%gs`-based per-CPU state, user
  `GS_BASE` is the hardware `GS_BASE`, `BootInfo.numNodes` is 1, and only one
  `SchedControl` cap is exposed. The ABI seen by user mode is otherwise
  identical.
- **aarch64**: `X9..X28`, `TPIDR_EL0` (`TLS_BASE`), `TPIDRRO_EL0`. EL0 can
  write `TPIDR_EL0`; both are captured on trap entry and restored on return.
  `SPSR_EL1` is sanitised to EL0t unless the TCB has a bound VCPU (EL1
  modes allowed), matching `Arch_getSanitiseRegisterInfo`.
- **riscv64**: `a0..a7`, `t0..t6`, `tp` (`TLS_BASE`). `tp` is part of the
  saved GPR context; `SetTLSBase` and `Read/WriteRegisters`/`CopyRegisters`
  stay in sync.

`SetTLSBase` (syscall `-33`) accepts a canonical base on x86_64 and returns
`InvalidArgument(0)` otherwise; like seL4 x86 `Arch_setTLSRegister` it writes
the hardware FS base (the TCB copy is refreshed on the next entry).

### CNode
`Revoke` / `Delete` / `CancelBadgedSends` / `Copy` / `Mint` / `Move` /
`Mutate` / `Rotate`. Delete of a final TCB/CNode cap creates a zombie and
reduces its embedded entries. Delete of the last Untyped cap does not revoke
its children (only Revoke does, recursively through child untypeds).

### Untyped
`Retype(type, size_bits, dest_root, dest_index, dest_depth, node_offset,
num_objects)` with the seL4 argument order: `(new_type=arg0, size_bits=
arg1, node_index=arg2, node_depth=arg3, node_offset=arg4, num_objects=arg5)`
and destination CNode as extra cap. Device untypeds accept Frames and
child Untyped only. When Retaping a device untyped into an ASIDPool the
untyped is marked full.

### Endpoint / Notification

- `SysSend` on a Notification cap takes the seL4 `CONFIG_SIGNAL_FASTPATH`
  fastpath (`sched::fastpath_signal`) for the two non-blocking cases: Active
  (badge OR into the pending identifier) and Idle with no bound TCB (set
  Active). Both leave the caller's scheduling state untouched, matching seL4
  `fastpath_signal` -> `restore_user_context()`; the woken-thread cases
  (Idle with a bound TCB blocked on receive, Waiting) fall back to the slow
  path (`object::notify_signal`), which keeps seL4 `sendSignal` semantics.
Endpoint caps implement Send/Recv/Call/Reply via the syscalls above and can
be invoked to CancelBadgedSends (through CNode). Notification caps are
signalled/wait via Send/Recv/Wait; `SchedContext_Bind` can bind an SC to a
Notification.

### SchedControl / SchedContext (MCS)
- `SchedControl_ConfigureFlags(budget_us, period_us, extra_refills, badge,
  flags)` + SC extra cap: seL4 range checks, `budget == period` stores
  period 0 (round-robin), an active runnable SC uses `refill_update`
  (preserve bandwidth), sets `scCore` and migrates the bound TCB.
- `SchedContext_Bind/Unbind/UnbindObject/Consumed/YieldTo`: blocked TCB bind
  requires `sc_released`; YieldTo records `sc_yield_from` completed when the
  target is switched in; Consumed returns microseconds since last call.

### IRQHandler / IRQControl
- x86 (IOAPIC reference config): `X86IRQIssueIRQHandlerIOAPIC(index, depth,
  ioapic, pin, level, polarity, irq)` and `X86IRQIssueIRQHandlerMSI(index,
  depth, pci_bus, pci_dev, pci_func, handle, irq)` with the destination CNode
  as extra cap; MSI stores bus/dev/func/handle on the handler. The legacy
  `IRQIssueIRQHandler` is `IllegalOperation` under IOAPIC.
- aarch64: `ARMIRQIssueIRQHandlerTrigger(irq, trigger, index, depth)` and
  `ARMIRQIssueIRQHandlerTriggerCore(irq, trigger, index, depth, target)`
  (PPI < 32 requires TriggerCore; GICD_ICFGR trigger programmed).
- riscv: `RISCVIRQIssueIRQHandlerTrigger(irq, trigger, index, depth)`.
- `IRQHandler AckIRQ` unmasks the interrupt (x86 IOAPIC pin / riscv PLIC
  complete), `SetIRQHandler(notificationCap)`, `ClearIRQHandler`.

### VSpace / PageTable / Frame
- `Page_Map(vaddr, rights, attrs)` + VSpace extra cap; `Page_Unmap`;
  `Page_MapIO(rights, ioaddr)` + IOSpace extra cap (x86, requires a
  PCI-assigned IOSpace with rid != 0); `Page_MapEPT(gpa, rights, attr)` +
  EPT PML4 extra cap (x86); `Page_GetAddress`.
- Explicit PageTable model (seL4 `lookupPTSlot`): `Page_Map` never allocates
  intermediate page tables. If the leaf table path for `vaddr`/frame size is
  missing, the invocation returns `FailedLookup` with the seL4 MR layout
  (`MR0 = 0` wasSource, `MR1 = LUF_MISSING_CAPABILITY + 1`, `MR2 = bitsLeft`);
  ring 3 retypes PageTable objects from untyped and installs them with
  `PDPT Map` / `PageDirectory Map` / `PageTable Map` (x86_64) or the
  auto-level `PageTable Map` (aarch64 L1/L2/L3, riscv64 L1/L0). A missing
  parent table on a table map is likewise `FailedLookup` with `bitsLeft`.
- VSpace roots retyped from untyped (`PML4` / `ARM VSpace` / riscv
  `PageTable` size 0) are initialised by the kernel (`init_vspace_root`):
  the object's own page is zeroed and the shared global kernel mappings are
  copied into it (seL4 `copyGlobalMappings`).
- x86 `PDPT Map/Unmap`, `PageDirectory Map/Unmap`, `PageTable Map/Unmap`:
  vaddr is masked down to the table's span (no AlignmentError), USER_TOP is
  checked, Unmap requires the final capability. Unmapped/detached tables are
  zeroed (clearMemory).
- `VSpace Clean_Data/Invalidate_Data/CleanInvalidate_Data/Unify_Instruction`
  (aarch64): range sanity, USER_TOP check, resolve the page containing
  `start`; unmapped pages succeed silently; a range crossing a 4 KiB page
  is `RangeError`; maintenance is performed on the resolved physical
  address.

### VCPU
- x86: `SetTCB(tcbCap)`, `ReadVMCS(field)` / `WriteVMCS(field, value)`
  (seL4 field whitelist; missing length is IllegalOperation),
  `EnableIOPort(low, high)` + IOPort extra cap / `DisableIOPort`,
  `WriteRegisters` (15 GPRs), `ReadMSR` / `WriteMSR` (STAR/LSTAR/CSTAR/
  FMASK; ReadMSR also accepts IA32_VMX_MISC). The I/O bitmap starts
  all-trap; EnableIOPort clears trap bits in the cap's range.
- aarch64: `SetTCB(tcbCap)`, `InjectIRQ(mr0 = vid | priority<<16 |
  group<<24 | index<<32)` into the vGIC list register, `ReadReg/WriteReg`
  using the `seL4_VCPUReg` enum (0..24; invalid field is
  InvalidArgument(1)), `AckVPPI(irq)`.
- riscv64 has no VCPU object type (as in seL4).

### IOPort / IOPortControl (x86)
`IOPortControl_Issue(first_port, last_port, index, depth)` + CNode extra cap:
ports masked to 16 bits, `last < first` is InvalidArgument(1), overlapping
allocated range is RevokeFirst; allocates from the global port bitmap.
`IOPort In/Out8/16/32(port[, data])`: the accessed range must lie within
the cap's `[first, last]` (else IllegalOperation). Deleting the final IOPort
cap frees the range and re-traps it on every VCPU.

### ASIDControl / ASIDPool
`ASIDControl_MakePool(index, depth)` + Untyped (4 KiB) and root CNode extra
caps: registers the pool in the ASID table and marks the untyped full.
`ASIDPool_Assign()` + VSpace extra cap: allocates the first free ASID,
records its type (VSpace/EPT), and writes the mapped VSpace cap back into
the extra cap slot. Destroying a VSpace frees its ASID only if the map type
is valid.

### IOSpace / IOPageTable (x86 IOMMU)
`IOSpace` CapData is the seL4 `seL4_X86_IOSpace_CapData` word (bits 32..47
domainID, 48..55 pciBus, 56..60 pciDev, 61..63 pciFun); the master cap has
rid 0. `IOPageTable_Map(ioaddr)` + IOSpace extra cap installs the first
level context root or a second-level table into the device's context
entry; `IOPageTable_Unmap` requires the final capability and clears the
table page.

### EPT (x86 VTX)
`X86EPTPDPT/PD/PT Map(gpa, attr)` + EPT PML4 extra cap: label must match
the table kind, gpa alignment at the level, EPT memory type from attr;
`Unmap` requires the final capability, detaches and zeroes the table.

### Reply / Notification
Reply caps are invoked by `Reply`/`ReplyRecv`. Notification caps take
signal/wait.

## Error words

Failures return a seL4 error code in the `msgInfo` label:
`NoError 0`, `InvalidArgument 1` (MR0 = arg number), `InvalidCapability 2`
(MR0 = cap number), `IllegalOperation 3`, `RangeError 4` (MR0=min, MR1=max),
`AlignmentError 5`, `FailedLookup 6` (MR0=wasSource, MR1=lufType+1,
MR2=bitsLeft, MR3=bitsFound/guardFound, MR4=bitsFound), `TruncatedMessage 7`,
`DeleteFirst 8`, `RevokeFirst 9`, `NotEnoughMemory 10` (MR0 = memory left).

## Faults

Fault delivery is a Call to the thread's fault endpoint with a Fault record
in the reply slot: CapFault (IP, addr, inReceivePhase, lookup failure),
UnknownSyscall (seL4 syscall register context + syscall number),
UserException (FaultIP, SP, FLAGS, number, code), VMFault (IP, addr,
prefetch, FSR), Timeout (badge, consumed time). The handler replies with
`Reply`, restoring context registers (`copyMRsFaultReply`; the Timeout
reply also restores the full `TimeoutReply` register context). A thread
with no valid fault handler becomes Inactive.

## Capability rights

4-bit seL4 mask: `WRITE(0) = Send`, `READ(1) = Recv`, `GRANT(2)`,
`GRANT_REPLY(3)`. Frame caps: ReadOnly/ReadWrite mapping rights are masked
as seL4 `maskVMRights`.

## User-pointer validation

Kernel reads of user buffers go through the ipc buffer or
`probe_user_paddr`, which validates the VA against the task's VSpace and
permissions. SMAP is enabled on x86 (kernel transitions use the CPU
`stac/clac` discipline where user memory is touched).

## SMP

Per-core scheduler state (`CUR_BY_CORE`, per-core run queues, idle
contexts), `pref_cpu` affinity with `migrateTCB` semantics and cross-core
reschedule IPIs (x86 vector 0x31, aarch64 SGI 2, riscv MSI), remote TCB
stall (`remote_stall`) and synchronous TLB shootdown, per-core domain
accounting, per-core VMXON with reference counting on x86.

x86 context switch follows seL4's `switchToThread_fp` / `fastpath_restore`:
`fastpath_restore` is `#[inline(always)]` and performs the CR3 write (only
when the VSpace root changes, with the VSpace PCID cached in the Task —
never reading the root page on the hot path), the `lazyFPURestore` CR0.TS
toggle (`stts`/`clts` inline; only an FPU owner change calls
`switch_local_fpu_owner`), and the cached FS/GS base writes inline before
the `sysretq` stub. The VSpace TLB bitmap (`root[VS_META_TLB]`) is set on
switch-in only (plain load, atomic OR only when the bit is clear; switch-out
never clears it — `shootdown_vspace_sync` clears a core's bit after the
flush when that core is no longer running the VSpace, matching seL4
`invalidateLocalASID`).

## Object model (seL4 convergence)

- **Capabilities**: a `Cap` is the seL4 16-byte `cap_t` tagged union (two
  64-bit words, 5-bit `capType` in bits 59..63, per-arch payload bitfields
  from `structures_64.bf`/arch `structures.bf`). A CNode slot is a 32-byte
  `cte_t` = `cap_t` (16 B) + `mdb_node_t` (16 B: `prev/next/revocable/
  firstBadged`), equal to `1 << seL4_SlotBits` (compile-time asserted).
- **CNode**: the capability slot array is the CNode object's own untyped
  memory (`2^(radix + SlotBits)` bytes); CNode_Revoke/Delete follow the seL4
  MDB list (`cteInsert`, `cteMove`, `cteSwap`, `emptySlot`, `isMDBParentOf`,
  `cteRevoke`, `isFinalCapability`).
- **Capability finalisation**: `finaliseCap(cap, final, ...)` follows seL4.
  `final` is `isFinalCapability(slot)` (the MDB neighbours alone decide,
  no global scan); a non-final copy only drops its own cell (and, for a
  mapped Frame, its own mapping — seL4 `Arch_finaliseCap` frame case has no
  `final` guard; PageTable unmap is gated on `final`). Leaf objects (Frame /
  PageTable) whose final cap is deleted take an O(1) teardown path
  (`object::destroy_leaf_final`). All other object kinds (Endpoint,
  Notification, Reply, TCB, CNode, SchedContext, VSpace, IRQ, IOMMU, EPT,
  VCPU, ...) also finalise only when `final` — the same shape as seL4
  `finaliseCap`: there is no `any_cap_to` global capability scan on the
  deletion path. `Untyped` is a no-op (seL4 `sameObjectAs(untyped) == false`
  so `final` is always true and `finaliseCap(untyped)` does nothing).
  `object::destroy` no longer calls the global `revoke_object_everywhere`
  sweep: MDB revocation (`CNode_Revoke`) owns capability cleanup, as in seL4;
  `destroy` only clears the object's own scheduler/notification/TCB state.
  TCB embedded slots (cTable/vTable/buffer/fault/timeout) are first-class MDB
  CTEs (`object::tcb_cte_register`: the TCB object's own `cte_t[16]` array at
  offset 0, addressed by the TCB base exactly like seL4 `TCB_PTR_CTE_PTR`),
  so `isFinalCapability` sees them through the global MDB list; TCB runtime
  invocations install them with `object::tcb_install_cap` (`cteDelete` of the
  old slot + `cteInsert(newCap, srcSlot, rootSlot)`, seL4 `installTCBCap`),
  and the boot path links them with `cteInsert_cross` under the root CNode's
  InitThread* slots (`create_initial_thread`). `slotCapLongRunningDelete`
  checks `isFinalCapability` on the TCB embedded CTE slots (seL4
  `slotCapLongRunningDelete`).
- **TCB**: the TCB object's untyped memory holds `cte_t[16]` at offset 0
  (indices CTable/VTable/Buffer/FaultHandler/TimeoutHandler) and the
  `TcbObjectState` at `TCB_OFFSET` (half the object): user register context,
  TLS base, FPU state, entry/stack, space, priority/MCP/domain/flags,
  fault/lookup fault, bound notification, scheduling context, VCPU/EPT
  binding and debug name. The TCB object is the authority for these fields
  and for the embedded CNode capabilities; the scheduler's `Task` is a
  per-thread scheduler cache mirroring the TCB on writes. There is no fixed
  per-thread kernel side allocation for untyped TCBs.
- **Endpoint/Notification/Reply**: seL4 `endpoint_t` (16 B send/recv wait
  queues), `notification_t` (MCS 64 B: bound TCB, badge, wait queue, state,
  SC) and `reply_t` (32 B: replyTCB+replyCanGrant, replySC, replyPrev,
  replyNext) live in the object's own untyped memory at `Entry.frame`
  (zeroed on retype); compile-time asserts keep each struct within its seL4
  object size. The Entry copies are fallbacks for kernel-created objects
  without untyped backing.
- **SchedContext / ASID pool**: `sched_context_t` core state plus the
  `(rTime, rAmount)` refill queue live in the SC object's untyped memory
  (core at base, refill array immediately after); an ASID pool created via
  `ASIDControlMakePool` lives in the caller's 4 KiB untyped page.
- **Mapping metadata**: Frame/PageTable/EPT/IOPageTable mapping state
  (isMapped, mappedASID, mappedAddress, level, IOASID) lives in the
  capability only, as in seL4; finalising the last cap detaches the mapping
  from those capability fields (`Arch_finaliseCap`). IRQ handler state
  (line ownership, bound notification, IOAPIC pin / MSI routing, trigger
  mode) lives in the kernel-global IRQ table mirroring seL4
  `x86KSIRQState[]`/`intStateIRQTable`. An ASID pool is a 4 KiB object
  holding 512 `asid_map_t` entries (type + root page) in its own untyped
  memory; the I/O port range is read from the `io_port_cap`. Reply matching
  uses `replyTCBPtr` plus the caller's pending-reply back-pointer (seL4
  `doReplyTransfer`), with no call-sequence side counter. VSpace TLB
  generation/PCID/bitmap and the assigned ASID live in the VSpace root page's
  reserved upper entries (entries 509..511, shifted left by one so the
  hardware present bit stays clear).
- **Object table / object pointers**: object ids are the identity-mapped
  address of the object's table entry (`&Entry as u64`, seL4 object-pointer
  model); a capability payload carries that pointer and the object table
  resolves pointer -> index in O(1) through an open-addressing page-frame
  map. The per-object `Entry` state is split into per-type structs
  (Endpoint/Notification/SchedContext/VSpace/Reply/Frame/Table/IrqHandler/
  AsidPool) and allocated in 4 KiB PMM slabs (no KernelHeap 1024-byte
  size-class rounding).

## Kernel address-space layout (seL4 alignment, issue #46)

The kernel pointer (`pptr`) model follows seL4: objects, capabilities and
`Entry.frame` hold kernel pointers; `ptrFromPAddr`/`addrFromPPtr`
(`arch::pa_to_va`/`arch::va_to_pa`) are the only physical<->kernel-pointer
translation, and hardware fields (PTE, CR3/TTBR0/satp, EPTP, VMCS, IOMMU,
ASID map, PMM bitmap) carry physical addresses converted at the boundary.

| arch | direct map (`PPTR_BASE`) | kernel image (`KERNEL_ELF_BASE`) | device window |
|---|---|---|---|
| x86_64 | `0xffffff8000000000` (PML4[511], 1 GiB leaves, XD=0, RW+global) | `0xffffffff80100000` (`PPTR_TOP + 0x100000`, PDPT[510]) | `KDEV_BASE = 0xffffffffc0000000` (4 KiB PT: `PPTR_APIC`, `PPTR_IOAPIC_START`, `PPTR_DRHU_START`; PCD+WT+global) |
| aarch64 | `0xffffff8000000000` (`PPTR_BASE`, TTBR1 L0[511]; L1[0] = 512 x 2 MiB Device blocks for low 1 GiB MMIO, L1[1..510] 1 GiB Normal blocks) | `KERNEL_ELF_BASE = 0xffffffffc0000000` (L1[511] -> L2: 2 MiB Normal blocks to physical `0x4000_0000`; `.boot` stays at `0x4000_0000`) | `KDEV_BASE = 0xffffffffffc00000` reserved; platform MMIO via direct-map Device blocks |
| riscv64 | `0xffffffc000000000` (`PPTR_BASE`, L2[256..510] 1 GiB leaves; L2[258] = `PPTR_BASE + 0x80000000` shares the 2 MiB image table) | `KERNEL_ELF_BASE = 0xffffffff80000000` = `PPTR_TOP` (L2[510], 2 MiB blocks to physical `0x80000000`; `.boot` stays at `0x80000000`) | `KDEV_BASE = 0xffffffffc0000000` (L2[511] reserved); platform MMIO via the direct-map leaves |

- **x86_64** matches seL4 `include/plat/pc99/plat/64/plat_mode/machine/hardware.h`
  exactly (`PPTR_BASE`, `PPTR_TOP`, `KERNEL_ELF_BASE`, `KDEV_BASE`), and
  `copyGlobalMappings` copies PML4[510..511] into every new VSpace (the low
  half is user-private).
- **aarch64** uses the seL4 high-half layout: TTBR1 is the shared kernel root
  (`PPTR_BASE` direct map + `KERNEL_ELF_BASE` image window), TTBR0 is the
  per-task user VSpace (user mappings only); `pa_to_va(pa) = PPTR_BASE + pa`,
  `va_to_pa` handles the direct map and the image window, `kimg_pa` maps image
  symbols. The kernel is linked at `KERNEL_ELF_BASE` (LMA `0x4000_0000`).
- **riscv64** uses the seL4 S-mode high-half layout: the M-mode boot shim
  builds the Sv39 root (`PPTR_BASE` direct map L2[256..510] + `KERNEL_ELF_BASE`
  image at L2[510] aliasing L2[258], `KDEV_BASE` L2[511] reserved), installs
  `satp` and `mret`s to S-mode; each user VSpace root is a copy of the kernel
  half (L2[256..512], seL4 `copyGlobalMappings`) plus the user half L2[0..256].
  `pa_to_va(pa) = PPTR_BASE + pa`, `va_to_pa`/`kimg_pa` handle the image
  window; platform MMIO and DTB/ACPI reads go through `pa_to_va`. The kernel
  executes in S-mode only; `mhartid` is unavailable so `this_cpu()` is derived
  from the SP offset into the contiguous `_kernel_stacks` array, and timer/IPI
  calls use SBI ecalls handled by the M-mode shim (CLINT).
- seL4 benchmark kernel-entry tracking is implemented
  (`CONFIG_BENCHMARK_TRACK_KERNEL_ENTRIES`): `BenchmarkSetLogBuffer`
  (`-24`, requires a 2 MiB LargePage Frame), `BenchmarkResetLog` (`-22`),
  `BenchmarkFinalizeLog` (`-23`, returns the entry count in the cap
  register), `BenchmarkNullSyscall` (`-25`); each log record is seL4's
  16-byte `benchmark_track_kernel_entry_t` (`start_time`, `duration`,
  `entry` word: path:3, syscall_no:4, cap_type:5, is_fastpath:1,
  invocation_tag:19).

## Deliberate differences from seL4

- Kernel-internal allocations (page tables, kernel metadata and the
  object table's Entry slabs) come from the PMM, with a
  RAM-scaled reserve (2% of RAM, 32..256 MiB) kept out of the root untyped;
  user-visible objects are retyped from untyped.
- Object ids are entry addresses (object pointers) as in seL4. TCB, VSpace
  (root-page reserved entries 496..503), VCPU, Notification (offset 32 of the
  64-byte notification page) and SchedContext (last 24 bytes of the page)
  objects keep their `Entry` record inside their own untyped memory. Frame
  (id = page base), PageTable (id = table page), ASID pool (id = pool page),
  Endpoint (id = 16 B object address) and Reply (id = 32 B object address)
  have no `Entry`: their metadata lives in kernel-global tables keyed by
  object id, and Frame/PageTable capability fields carry size/device and
  level/mapping. Untyped objects are the memory region itself (id = region
  base; size/device in a kernel-global untyped table). CNode (id = CTE array
  base), IrqHandler (id = IRQ line), IoPort (tagged id), IOSpace (id = IOMMU
  root), EPT tables and I/O page tables (id = table page) also live in
  kernel-global registries, not Entries. There is no kernel Entry pool:
  `ObjTable` is only the slot pointer vector plus the Entry-address -> slot
  hash, and every live object's Entry lives in its own untyped memory. Untyped child/ownership tracking is the capability MDB
  (`insertNewCap` under the untyped cap, `ensureNoChildren`, MDB revoke).
  `Entry` is a flat 24-byte `repr(C)` record: frame size / PageTable level /
  VCPU size / CNode radix live in `mmio_len`, the MMIO flag in `device`, and
  untyped ownership is derived from the object type and backing pool (no
  stored `from_untyped`); there is no kernel-global untyped table: an untyped
  is only a capability (`capPtr`/`capBlockSize`/`capFreeIndex`/`capIsDevice`)
  plus MDB children, as in seL4, and VSpace teardown uses the boot untyped
  ranges (`pmm::in_boot_untyped`) and the Frame registry for ownership checks;
  a CNode's `CapTable` is a derived view (validated against the object's
  Entry), not a registry. There is no scheduler task table (§ `TASKS_VEC`
  removed): a thread handle is the kernel pointer (`tcb_t*`) of the TCB
  object's in-memory state (`Task` is `TcbObjectState`), 0 means idle/none,
  thread iteration walks the live TCB objects, and queue links / reply /
  SC / notification binding fields store `tcb_t*` handles. Notification bound-TCB (`ntfnBoundTCB`)
  and VCPU bound-TCB live in the notification/VCPU objects, not the Entry.
- Kernel-internal / boot mappings (kernel image, IPC buffers, BootInfo,
  device MMIO) use a kernel-side `map_page_alloc` helper that may allocate
  intermediate tables from the PMM. This is the boot/kernel-only counterpart
  of seL4's `map_kernel_window` / `newVSpace` boot helpers: ring-3 `Page_Map`
  never allocates page tables (missing intermediate tables are
  `FailedLookup`; ring 3 creates PageTable objects and maps them), and the
  shared object decoders only call the checked `map_page`/`map_page_size`.
  `(removed) Page_Map` implicit intermediate-table allocation.
- (removed) `easyos_payload`/`EASY_BOOTINFO_PAYLOAD` boot chunk (an extra BootInfo
  chunk, allowed by seL4).
- x86 VMM nested-KVM compatibility heuristics (guest MSR shadows, EFER/IA32e
  reconciliation, manual host MSR restore) instead of VM-entry/exit MSR
  load lists.
- `DebugSnapshot` is a no-op success.
- riscv has no VCPU object type (matching seL4); internal stage-2/IOMMU
  helpers exist without a ring-3 VCPU path.
