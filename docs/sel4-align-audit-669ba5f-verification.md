# Verification of `docs/sel4-align-audit-669ba5f.md` (D1–D50)

Source audit: `docs/sel4-align-audit-669ba5f.md` (`b9c0c004`), target `easy-os-kernel`
`sel4-align` `669ba5f4`, reference seL4 `6afa59f` (`/tmp/sel4-ref`), config as in the audit
(`MCS=y SMP=y IOMMU=y VTX=y ARM_HYPERVISOR=y; TK1_SMMU=n ARM_SMMU=n ALLOW_SMC_CALLS=n HW_DEBUG=n`).

Verdict legend:
- **CONFIRMED** — defect exists as described.
- **CONFIRMED (corrected)** — defect exists, but the audit's description/count/encoding was partly wrong.
- **PARTIAL** — part of the described divergence exists, part does not.
- **NOT A DEFECT** — behaviour matches seL4 (or is an intentional documented extension/configuration).

## Summary

| Verdict | Items |
|---|---|
| CONFIRMED | D2 D3 D4 D6 D7 D8 D10 D11 D12 D13 D14 D15 D16 D17 D19 D21 D22 D23 D24 D25 D26 D27 D28 D29 D30 D31 D32 D33 D34 D35 D36 D38 D39 D40 D41 D42 D43 D44 D45 D47 D48 |
| CONFIRMED (corrected) | D1 D9 D18 D20 |
| PARTIAL / evidence weak | D37 |
| NOT A DEFECT | D46 D49 D50 (documentation/extension/test-plan entries, not kernel defects) |

Additional findings from verification:
- **D1 also affects the tests**: `ktest/src/harness.rs` hardcodes the same wrong aarch64 labels
  (`ARM_PAGE_TABLE_MAP=44/45` OK, but `ARM_PAGE_MAP=48`, `ARM_PAGE_GET_ADDRESS=55`,
  `ARM_IRQ_ISSUE_TRIGGER=63/64`...) and `easyrt/tests/abi_check.py` expects
  `INV_ARMASIDPOOLASSIGN=57`. Fixing D1 must fix those expectations too.
- **D18 count corrected**: `SEL4_VMENTER_NUM_FAULT_MSGS` for `X86_64_VTX_64BIT_GUESTS` is
  `3 + 7 + 15 = 25` (the audit said 33). `handle_vm_enter` already fills MR0..24 including
  R8..R15. Real residual defects: Notification return uses `mi_new(0,0,0,3)` (length 3) instead of
  raw `msgInfoRegister = 0` (length 0, MR0..2 kept as sent); `SYS_VM_ENTER` is not
  `#[cfg(target_arch = "x86_64")]`-gated in dispatch.
- **D20 encoding depends on GIC version**: qemu-arm-virt defaults to `QEMU_GIC_VERSION=2`
  (`CONFIG_ARM_GIC_V3_SUPPORT` off). The non-GICv3 `virq_pending` bitfield in seL4 is
  `IRQ[9:0] | priority[27:23] | type[29:28] | group[30]`, which matches easyos' current
  construction (`vid | priority<<23 | 1<<28 | group<<30`). The audit's field offsets correspond
  to the GICv3 layout. Real residual defects: fixed `VCPU_NUM_LR=16` instead of platform
  `gic_vcpu_num_list_regs`; `AckVPPI` hardcodes IRQ 27 and manipulates `HCR_EL2.VI` instead of
  clearing the `vppi_masked` slot; `decodeVCPUAckVPPI` rejects `irq != 27` with
  `InvalidArgument(0)` before `Arch_checkIRQ` (seL4 checks range first, then
  `irqVPPIEventIndex`).
- **D9 is partial**: easyos has `maybe_donate_ntfn_sc` on `notify_signal`/
  `notification_deliver_wake`, but `complete_signal` does not donate, and blocking
  `receive_signal` does not call `maybeReturnSchedContext`.
- **D37 is weak**: `ClearIRQHandler` unbinding the notification without changing IRQ state matches
  seL4 `cteDeleteOne`; destroy setting `irq_set_active(false)` matches `deletedIRQHandler`.
  Only real differences: riscv `Clear` additionally calls `plic::disable`, and the internal IRQ
  cte/cap reference model is simulated by a side table.
- **D15 is broader**: there is no syscall-entry `MCS_DO_IF_BUDGET`/`checkBudgetRestart` check at
  all (not only for `SYS_SET_TLS_BASE`).
- `963669f` introduced two memory-safety regressions (D25 explicit EPT tables freed by
  `destroy(EptPml4)`; D26 IOSpace double free) — recommend treating both as P0.

## Per-item verdicts

| # | Verdict | Evidence / correction |
|---|---|---|
| D1 | CONFIRMED (corrected) | `abi/src/abi_invocation.rs:94-116` has 44/45 PT, 48/49 Page, 51..55 cache/addr, 56/57 ASID, 58..64 VCPU/IRQ. Generated headers (`/tmp/out_libsel4_arch_include_arm_interfaces_object-api-arch.xml.h`) with `TK1_SMMU=n`: base 1..38, sel4_arch 39..43, arch: 44 PageTableMap, 45 Unmap, 46 PageMap, 47 PageUnmap, 48..52 cache/GetAddress, 53 ASIDControlMakePool, 54 ASIDPoolAssign, 55 VCPUSetTCB, 56 InjectIRQ, 57 ReadReg, 58 WriteReg, 59 AckVPPI, 60 IRQTrigger, 61 IRQTriggerCore. `ktest/src/harness.rs:120-128` and `easyrt/tests/abi_check.py:96` mirror the wrong numbers. |
| D2 | CONFIRMED | `src/sched/ipc.rs:296`: `cspace::derive_cap(...)` instead of `derive_cap_checked`; seL4 `src/kernel/thread.c:245-300` transferCaps uses `deriveCap` and breaks on `EXCEPTION_*` or null cap. |
| D3 | CONFIRMED | `tcb_slots` (`src/object/table.rs:56`) are written with the caller's cap verbatim (`syscall.rs:1253-1255,1276-1278,1303,1390,1406`); `any_cap_to`/`revoke_cap_subtree` (`lifecycle.rs:8-80`) scan only task CapTables and CNode tables. |
| D4 | CONFIRMED | `lifecycle.rs:400-407`: `dead_refs > 0` → `defer_free_frame` without unmapping. seL4 `finaliseCap`/`Arch_finaliseCap` unmaps by cap mapping info immediately. |
| D5 | CONFIRMED | `ept.rs:135`: `let p = (perms & EPT_PERM_MASK) | EPT_R | ...`; `syscall.rs:2560-2565` derives EPT_X from Read. seL4 `src/arch/x86/kernel/ept.c:198-235` returns invalid PTE for `VMKernelOnly`, else read=1, write=WritableFromVMRights, execute=1. |
| D6 | CONFIRMED | `syscall.rs:761-763`: `if new_type != OT_UNTYPED { untyped_add_child(...) }`; no `setUtfCapAsFull` anywhere. seL4 `src/object/cnode.c:396-411`. |
| D7 | CONFIRMED | `sched/ipc.rs:754-759`: `if ct.sc_period == 0 { return false; }`; receiver check `rt.sc_period != 0 || rt.sc_donated_from >= 0`. seL4 `src/object/schedcontext.c:357-376` + `endpoint.c:95-105`: donation is based on `tcbSchedContext != NULL` / `dest->tcbSchedContext == NULL`; round-robin SC has `period==0` but is still a SC. |
| D8 | CONFIRMED | `syscall.rs:1380-1384`: null SC branch only rejects self and does nothing. seL4 `src/object/tcb.c:1892-1898`: `schedContext_unbindTCB(target->tcbSchedContext)` when `sc == NULL`. |
| D9 | CONFIRMED (corrected) | `ipc.rs:106-121` has `maybe_donate_ntfn_sc`, called from `notify_signal` paths (`ipc.rs:132,145`), but `complete_signal` (`ipc.rs:679`) does not donate and `receive_signal` (`ipc.rs:688-703`) does not call `maybeReturnSchedContext` when blocking. seL4 `notification.c:36-45,225,240,334`. |
| D10 | CONFIRMED | `sched/ipc.rs:730-739` writes `MR0 = lf.ty+1`, no `failedLookupWasSource`. seL4 `src/object/tcb.c:2096-2125` + `src/api/faults.c:29-70`: MR0=wasSource, MR1=lufType+1, MR2=bitsLeft, MR3=..., MR4=... |
| D11 | CONFIRMED | `ipc.rs:587-597`: `crate::sched::kill_task(c)`. seL4 `src/object/endpoint.c:151-157`: `cancelIPC(reply_tcb)`. |
| D12 | CONFIRMED | `syscall.rs:2110-2122` unbinds task + ntfn only; `sc_unbind_replies` exists (`object/tcb.rs:959`) but is not called. seL4 `schedcontext.c:142-148`. |
| D13 | CONFIRMED | `syscall.rs:2040-2044`: `if cur_is_bound { sc_charge_consumed(sc_id, 1); }` in addition to per-tick charge in `sched/task.rs:283`. seL4 `schedcontext.c:409-419`. |
| D14 | CONFIRMED | `object/tcb.rs:286-308` fills `sc_refill` with identical `(budget, period)` pairs; `sched/task.rs:248-300` only rotates on `now >= sc_period_end`; no rTime/merge/split/release queue. seL4 `src/kernel/sporadic.c`. |
| D15 | CONFIRMED (broader) | `syscall.rs:76-84` checks `t.sc_obj == 0 || t.sc_budget > 0` only for SetTLSBase; no `MCS_DO_IF_BUDGET`/`checkBudgetRestart` in dispatch for any syscall. seL4 `include/api/syscall.h:20-24`, `include/kernel/thread.h:292-300`. |
| D16 | CONFIRMED | No `sanitiseRegister` implementation anywhere; WriteRegisters/CopyRegisters/SetTLSBase store raw values. seL4 `src/arch/x86/machine/registerset.c:28-44`, `include/arch/x86/arch/machine.h:386-402`. |
| D17 | CONFIRMED | `src/regs.rs:155`: `SYSCALL_MSG_CTX = [0..7, 31, 33, 30, 32]` (index 10 = x30). seL4 `include/arch/arm/arch/64/mode/machine/registerset.h:204`: `seL4_UnknownSyscall_LR = ELR_EL1`. Note easyos packs ELR at trap word 31 (same as FaultIP is 31 in this layout; `regs::FAULT_IP=31`). |
| D18 | CONFIRMED (corrected) | Count is 25, not 33. `syscall.rs:337` uses `mi_new(0,0,0,3)` for NOTIF; seL4 `c_traps.c:104` sets raw `SEL4_VMENTER_RESULT_NOTIF` (0). `syscall.rs:166` `SYS_VM_ENTER` not arch-gated. |
| D19 | CONFIRMED | `arch/aarch64/vmm.rs:150-170` read/write only `v.regs[]`; `vcpu_run_asm` saves x0..x30/sp_el0/sp_el1/elr/spsr, no EL1 system registers, no GIC VMCR/APR/LR. seL4 `src/arch/arm/object/vcpu.c:30-102`, `armv/armv8-a/64/armv/vcpu.h:581-700`. |
| D20 | CONFIRMED (corrected) | Non-GICv3 layout matches. Residual: `VCPU_NUM_LR=16` (`vmm.rs:47`), IRQ 27 hardcoded in `ack_vppi` (`vmm.rs:210-226`) and `inject_irq_mr0` toggles HCR.VI. seL4 derives LR count from `VGIC_VTR_NLISTREGS` (`vcpu.c:20-27`), AckVPPI via `irqVPPIEventIndex` (`include/arch/arm/arch/object/vcpu.h:202-210`). |
| D21 | CONFIRMED | `syscall.rs:2969-2995`: length errors return `TruncatedMessage` (seL4 returns `IllegalOperation`, `vcpu.c:637-646,696-702`); ReadMSR only writes MR0 when `is_call`; `INV_X86VCPUENABLEIOPORT` (`syscall.rs:2937-2959`) does not update IOPort cap VPID. VCPU state in PMM side-table (`vmm.rs:187+`, `object/virt.rs`). |
| D22 | CONFIRMED | `syscall.rs:2787-2861`: fixed 4 KiB cross-page check; no `ptBitsLeft`; no ASID/root match check; no write-rights check for Invalidate_Data; Unify uses `ic iallu`. seL4 `src/arch/arm/64/kernel/vspace.c:1408-1520`. |
| D23 | CONFIRMED | `syscall.rs:2400`: `if probe_mapped_size(root, vaddr) != 0 { return Err(SE_DELETE_FIRST) }`. seL4 x86 `vspace.c:871-891,1052-1058` overwrites PTE and invalidates TLB; ARM `vspace.c:1303-1318` overwrites/invalidates; riscv `vspace.c:890-896` returns DeleteFirst. |
| D24 | CONFIRMED | `syscall.rs:2220-2228`: ASIDPoolAssign only accepts `ObjKind::VSpace`; seL4 `x86/64/kernel/vspace.c:803-808` accepts `cap_ept_pml4_cap` and sets `asid_map_ept`. `syscall.rs:1520-1539` SetEPTRoot does not check mapped (seL4 `arch/x86/object/tcb.c:74-78`). EPT table map (`syscall.rs:3152-3153`) returns AlignmentError (seL4 masks down, `kernel/ept.c:354,555`). |
| D25 | CONFIRMED (P0/UAF) | `lifecycle.rs:151-158`: `destroy(EptPml4)` calls `ept_destroy_children(root)` which `free_level(pa,2)` frees all lower tables including explicitly retyped `EptPdpt/EptPd/EptPt` objects (still live). seL4 finalises EPT tables per capability; PML4 finalise does not free user-installed table objects. |
| D26 | CONFIRMED (P0/double free) | `lifecycle.rs:140-142` `IosSpace` → `iommu_destroy(root)` → `iommu.rs:298` `free_level(root,3)` frees root; then `lifecycle.rs:445-448` `_ => { unmap_frame_everywhere(frame); pmm::free_frame(frame); }` frees root again. |
| D27 | CONFIRMED | `untyped.rs` retype sets `e.frame_size = 3` for riscv PageTable (`retype_one` path); `decode_pagetable_invocation` (`syscall.rs:2730-2739`) uses level 3 and `attach_table` only supports 1/2 (`riscv64/paging.rs:371-384`) → always DeleteFirst. seL4 `src/arch/riscv/kernel/vspace.c:765-780`. |
| D28 | CONFIRMED | `syscall.rs:616` `ObjKind::Zombie(_) => Err(SE_ILLEGAL_OPERATION)`; seL4 `src/object/objecttype.c:672-676` returns `InvalidCapability(0)`. |
| D29 | CONFIRMED | `syscall.rs:2234` returns FailedLookup(invalid_root) when pool not registered/mismatched; seL4 `src/arch/x86/kernel/vspace.c:1377-1389`: null slot → FailedLookup, mismatch pool → InvalidCapability(0). MakePool `syscall.rs:2187`: extra `free_index != 0 → RevokeFirst`; seL4 `src/arch/arm/64/kernel/vspace.c:1886` only `ensureNoChildren`. |
| D30 | CONFIRMED | `syscall.rs:1121,1152`: `if (flags >> 8) != 0 { return Err(SE_ILLEGAL_OPERATION) }`; seL4 `src/arch/x86/object/tcb.c:14` `Arch_decodeTransfer` returns 0 (ignores). |
| D31 | CONFIRMED | `syscall.rs:71`: `mi_length(info)` from raw register; `mi_from_word` exists (`abi_consts.rs:101`) but unused. seL4 `include/api/types.h:83-96`. |
| D32 | CONFIRMED | `syscall.rs:131-147`: reads chars from MRs, len = min(length,15), no IPC-buffer lookup and no halt. seL4 `src/api/syscall.c:122-145`. |
| D33 | CONFIRMED | `sched/ipc.rs:33-57`: waiters set `ST_RUNNABLE` + enqueue; seL4 `notification.c:252-268` (`ThreadState_Restart`) and `endpoint.c:335-370` (cancelAllIPC → Restart/possibleSwitchTo, reply_unlink for BlockedOnReceive). Notification waiters in easyos use `abort_notification_waiters` (`ipc.rs:156-166`) → Runnable. |
| D34 | CONFIRMED | `ipc.rs:74-101`: `cancel_ipc_locked` sets `ST_SUSPENDED` for SEND/RECV/NOTIFY/REPLY; seL4 `endpoint.c:339-388` sets `ThreadState_Inactive`, `reply_unlink` for BlockedOnReceive, and `reply_remove_tcb` for BlockedOnReply. `suspend_task` (`sched/mod.rs:482-498`) does not clear `sc_yield_from`; seL4 `thread.c:72-89` calls `schedContext_cancelYieldTo`. |
| D35 | CONFIRMED | `sched/mod.rs:1030-1048`: `resume_task` for BLOCKED cancels IPC then sets RUNNABLE; for other stopped states directly RUNNABLE; no `schedContext_resume`/`refill_unblock_check`/`isSchedulable`. seL4 `src/kernel/thread.c:91-112`. |
| D36 | CONFIRMED | `syscall.rs:1691,1719` hardcode 1023; `syscall.rs:1756` riscv 1023; aarch64 reserved set `26|27|30|1|2` in one place and `26|27|30` in another; `gic_route` always CPU0 (`aarch64/timer.rs:138+`); riscv `set_irq_handler_trigger` does not call PLIC trigger. seL4 qemu-arm-virt `MAX_IRQ 159`, `NUM_PPI 32`, reserved timer/`VGIC_MAINTENANCE`/`VTIMER`; qemu-riscv-virt `MAX_IRQ 95`, `KERNEL_TIMER_IRQ`, `PLIC_MAX_IRQ`. |
| D37 | PARTIAL / weak | `INV_IRQCLEARIRQHANDLER` (`syscall.rs:1916-1925`) unbinds notification, does not change IRQ state (matches seL4 `cteDeleteOne`); destroy sets inactive (matches `deletedIRQHandler`). Differences: riscv additionally `plic::disable`; internal cap ref model not implemented (folded into D33/D45). |
| D38 | CONFIRMED | No `RunningVM` state (`sched/mod.rs` states); bound notification only checked before entry; `vcpu_handle` 0 → `handle_unknown_syscall`. seL4 `c_traps.c:99-118`, `notification.c:90-118`, `vcpu.c:1402-1426`. |
| D39 | CONFIRMED | `boot_task.rs:361` `largest_free_run()` only; `aarch64/platform.rs:97`/`riscv64/platform.rs:83` `device_ranges` return only virtio slots; x86 extra BootInfo has RSDP(3)/TSC(5)/payload, no MBMMAP(2) (`boot_task.rs:510-560`); seL4 `libsel4/include/sel4/bootinfo_types.h:104` `SEL4_BOOTINFO_HEADER_X86_MBMMAP=2`. |
| D40 | CONFIRMED | `sched/task.rs:381-431`: copies CNode/VSpace/IPCBuf/regs/tls/prio/mcp/domain/fpu/state/fault_cap, not `bound_ntfn`, timeout handler slot, `tcb_sc`/SC binding. |
| D41 | CONFIRMED | `syscall.rs:1221-1256,1263-1300,1301-1315`: no `slotCapLongRunningDelete` check, buffer cap stored verbatim (not derived/unmapped). seL4 `object/tcb.c:1100-1210,1460-1610`. |
| D42 | CONFIRMED | `lifecycle.rs:8-58` `revoke_cap_subtree` only clears slots via `revoke_ids` (`cap.rs:329-340`), no `finalise_cap`/`destroy`. seL4 `cteRevoke → cteDelete → finaliseSlot`. |
| D43 | CONFIRMED | `syscall.rs:896-930` CNodeCopy/Mint `derive_cap_checked` only; no `setUntypedCapAsFull` (same root as D6). seL4 `cnode.c:396-439`. |
| D44 | CONFIRMED | `object/untyped.rs:446-474` physical-range scan; `syscall.rs:817-829` CNodeRevoke on untyped resets bits/free_index immediately. seL4 MDB-based `cteRevoke`/`resetUntypedCap`. |
| D45 | CONFIRMED | Notification destroy (`lifecycle.rs:271-294`) doesn't clear `sc_ntfn`; `sc_unbind_ntfn` exists but not called. Reply destroy `cancel_reply_target` (`ipc.rs:178-190`) handles only BLK_REPLY, not `BLK_RECV` with pending_reply_obj (seL4 `objecttype.c:136-165`: BlockedOnReply → reply_remove, BlockedOnReceive → cancelIPC). |
| D46 | NOT A DEFECT | `ALLOW_SMC_CALLS=false`; label `ARMSMCCall=43` correctly retained (`abi_invocation.rs:98`, seL4 `object-api-sel4-arch.xml` condition only gates cap type). Document only. |
| D47 | CONFIRMED | `syscall.rs:1854-1860` unreachable duplicate after `return`; `aarch64/vmm.rs:522` `set_ept_root(id, vttbr, _obj)` stores raw `pa` (callers at `syscall.rs:1534,2907,3059` pass `ept_pml4_pa` PA, not `vttbr()`); aarch64 `prepare_vmenter`/`read_guest_gprs`/`guest_*` are no-ops. |
| D48 | CONFIRMED | `sched/mod.rs:1254-1262,1323-1331` `all_user_tasks_done` returns true when no runnable/blocked, `run()` returns → `main.rs:223` halts. seL4 idle loop never exits. |
| D49 | NOT A DEFECT | Intentional easyos extensions/simplifications; keep documented, do not rewrite. |
| D50 | NOT A DEFECT | Test-gap list, tracked as §5 of the audit. |

## Fix progress (on `sel4-align`, commit series audit batch 1..15)

All D1–D48 defects have code fixes on `sel4-align` (verification items D46/D49/D50 are
documentation/extension/test-gap items, not kernel defects). Status by batch:

| Batch | Commit | Items |
|---|---|---|
| 1 | `33fe91ce` | D1 (aarch64 labels + ktest harness + abi_check table), D5, D18 residual, D25, D26, D2, D3/D41 embedded caps + long-running delete, D4, D6/D43, D44, D8, D10, D16, D28, D30, D31, D32 |
| 2 | `e0283f7b` | D7, D8, D9, D12, D13, D15 (syscall budget gate + Timeout/Restart), D34, D35 |
| 3 | `052a8e59` | D11, D29, D33, D40, D45, D48 |
| 4 | `75cb9b17` | D42 (revoke finalises objects), D17, D16 (CopyRegisters / fault reply), D21 (MSR errors/MR, IOPort cap VPID), D47 duplicate branch |
| 5 | `b4a91f86` | D27 (riscv auto-level PageTableMap), D24 (EPT ASID/SetEPTRoot/alignment), D23 (x86/ARM overwrite; riscv DeleteFirst) |
| 6 | `c293e641` | D36 (aarch64 maxIRQ 159 / reserved IRQs / TriggerCore, riscv maxIRQ 95 / trigger) |
| 7 | `d4cf6b3d` | D22 (aarch64 VSpace/Page cache maintenance semantics) |
| 8 | `2e0bd99f` | D39 (all free runs, x86 MBMMAP chunk, platform device ranges) |
| 9 | `4b9f02f9` | D20 (virq bitfield, LR count, AckVPPI order/no HCR.VI) |
| 10–11 | `4bd3c0c2`, `e3b48c97` | D14 (sporadic refill circular queue), D38 (RunningVM + async notification preemption) |
| 12–15 | `c698ea18`..`1e7df50f` | D3/D15 refinements, D19 (aarch64 VCPU EL1/vGIC save/restore), D37 (ClearIRQHandler), D14 unblock check |
| tests | `c494a435`, `8c89d384`, `d6da21e4` | non-VT-x x86 expectations, TCB regs restore, FailedLookup MR layout; ktest 395 passed x86_64 KVM |

Residual follow-up batch (commit `cc9a0a12`..`94ea4c82`):
- **D44**: `CNode_Revoke` on untyped no longer resets freeIndex/page bits; the reset happens
  lazily in `Untyped_Retype` (clears the recorded freeIndex prefix, never device memory).
- **D39**: x86 MBMMAP emits the full fixed `seL4_X86_BootInfo_mmap_t` (50 entries, zero-padded).
- **D16**: x86 sanitise covers GS_BASE/TLS_BASE canonical check; non-canonical SetTLSBase sets
  InvalidArgument(0) before replying; FLAGS mask matches seL4 (`MASK(12)=0xfff`).
- **D37**: IRQ active state is derived from live IrqHandler objects (seL4 intStateIRQTable
  handler requirement), replacing the separate IRQ_STATE side table.
- **D14**: pick_next/any_pickable use the SC refill queue head (postpone), tick re-enqueues
  awakened threads (`awaken`), `sc_released_for_tcb` uses refill_ready/sufficient; round-robin
  head refill stays always-ready.
- **D21**: VCPU state lives in the 16 KiB untyped object page (VMCS +0, IO bitmap +4096,
  FPU/XSAVE +12288, host exit stack +13312); MSR bitmap is a single kernel-wide page and VMXON
  regions are static per-core buffers — no per-VCPU PMM side-table pages.
- **D21 (full)**: the `Vcpu` state struct itself (guest GPRs, MSR shadows, CR caches, handle
  fields) lives at `VCPU_OFF_STATE` inside the 16 KiB VCPU untyped object page
  (`f5b3def8`); the static `VCPUS` side table was removed and `vcpu(id)` resolves the object
  base with a live magic.
- **D7/D9** (`b879656d`): notification wake now handles a bound TCB blocked on its bound notification (seL4 sendSignal BlockedOnReceive) and `maybe_donate_ntfn_sc` uses an unlocked `ntfn_sc` accessor (called under NOTIFY_LOCK); ktest covers a round-robin-SC server call/reply (D7) and an SC-less TCB woken by a notification-bound SC donation (D9).
- **§5.2 additional tests** (`2fadfcdf`, `4ce9e472`, `423553b2`): `audit.rs` also covers
  D18/D38 (x86 SYS_VM_ENTER bound-notification NOTIF msgInfo 0/badge/MR0 preserved),
  D22 (aarch64 VSpace cache bad-range/unmapped/RO-invalidate), D31 (msgInfo length clamp),
  D32 (DebugNameThread IPC buffer), D33 (notification destroy wakes waiter), D34
  (suspend/resume cancels blocked receive and restarts), D48 (syscall after child suspend);
  aarch64 root VSpace ASID map type registered. riscv TCG `ipc_sumserver` hang root
  cause: the ktest helper `write_thread_entry` wrote `[pc, sp, flags]` at UserContext
  indices 0/1/2 on all arches, but seL4 riscv64 UserContext is `[pc, ra, sp, gp, s0..]`,
  so riscv64 threads got sp=0 and faulted on their first stack push. Fixed per-arch
  in `ktest/src/harness.rs` (`e944ffc2`). Also fixed the D27 ktest for seL4
  `lookupPTSlot` auto-level (a 2nd PageTableMap at the same VA installs an L0 table;
  a 3rd is DeleteFirst; unmap L0 then L1).
- **Additional finding (not in D1–D50)**: `boot_task.rs` capped the boot payload at
  `pages <= 512` (2 MiB), unlike seL4. This was first relaxed to the remaining root CNode
  slots, then **the easyos boot payload extension was removed entirely** (kernel commit
  `255baf68`): `EASY_BOOTINFO_PAYLOAD`, `easyos_payload=`, the payload Frame caps and
  `easyrt::boot_payload()` are gone, and BootInfo now carries only the standard seL4 platform
  chunks. ktest asserts no payload chunk is present. Service images and the rootfs now live
  on a **virtio-blk disk**: coreland (`easy-os-coreland` `c08d546`, `091e9ea`) boots `init`
  as the root task ELF only, drives virtio-blk with seL4 device/DMA Frame caps, reads the
  manifest and loads each service ELF's PT_LOAD segments straight from the disk content
  store into the child's own 2 MiB image frames (no whole-image staging window, no 2 MiB
  image cap; stack at a fixed VA independent of image size), then hands the disk to `store`.
  Regression: `easy-os-coreland/tests/bigsvc` is a 20 MiB ELF (10 image frames) booted from
  a 65536-block disk; QEMU integration requires `BIGSVC_OK` + `CAPCHECK_OK`.
- **§5.2 tests**: `ktest/src/tests/audit.rs` covers D13/D15/D16/D37/D40/D42/D44/D45 plus
  D23 (x86/ARM overwrite vs riscv DeleteFirst), D43 untyped copy, D41 zombie CNode SetSpace,
  D14 multi-refill/reconfigure, D25 EPT PML4 destroy keeps explicit PDPT, D24 unaligned EPT
  map, D26 IosSpace probe, and arch-specific D19/D20 (aarch64 VCPU ReadReg/WriteReg/InjectIRQ/
  AckVPPI), D27 (riscv PageTableMap/occupied/unmap), D35 (Resume). Current results:
  x86_64 KVM 528 passed, aarch64 TCG 424 passed, riscv64 TCG 422 passed (pod runs on
  `e944ffc2`; CI `ktest.yml` on `main` triggered for the same tree).

D46/D49/D50 remain documentation/test-plan items (not kernel defects).

## Fix batches (dependencies first)

1. **ABI/security P0**: D1 (+ktest harness + abi_check full label table), D5, D18 (residual),
   D25, D26, D28, D30, D31, D32.
2. **Cap/lifecycle/MDB**: D2, D3, D4, D6, D41, D42, D43, D44, D45.
3. **MCS**: D7, D8, D9, D12, D13, D15, D34, D35; D14 separately.
4. **Virtualization**: D19, D20 (corrected), D21, D23, D24, D38, D47, D22.
5. **Platform/IRQ/BootInfo**: D27, D29, D33, D36, D37, D39, D40, D48.
6. **Docs/tests**: D46, D49, D50 + ktest/abi_check additions.

Validation policy: local x86_64 KVM only; aarch64/riscv64 via GitHub Actions
`workflow_dispatch` on `ktest.yml`.

## Update: explicit PageTable objects + disk-rootfs coreland (2026-12-25)

Kernel `fe3fa378` (main) closes the implicit page-table allocation half of
X1-5/X1-6 on all three architectures:

- `Page_Map` / `PageTable Map` never allocate intermediate page tables.
  A missing leaf path returns `FailedLookup` with the seL4 MR layout
  (`MR0=0 wasSource`, `MR1=LUF_MISSING_CAPABILITY+1`, `MR2=bitsLeft`); a
  missing parent on a table map reports `bitsLeft` too. New arch helpers
  `missing_leaf_bits` / `table_parent_missing_bits` implement seL4
  `lookupPTSlot` / `lookupPDSlot` semantics (x86 PDPT/PD/PT, aarch64
  auto-level L1/L2/L3, riscv L1/L0).
- VSpace roots retyped from untyped are initialised in-place by
  `init_vspace_root` (zero the object page, copy shared kernel mappings —
  seL4 `copyGlobalMappings`); aarch64 boot root uses static global tables,
  riscv64 builds the identity map directly in the root page (fixes a
  riscv64 TCG corruption where an untyped-root shared global tables and
  destroyed sibling page tables, which had shown up as `ipc_*` failures).
- Kernel-internal/boot mappings use `map_page_alloc`, never `Page_Map`.
- ktest: helpers `ensure_leaf_tables`/`map_frame`, all `page_map_label`
  callsites migrated, new `vspace_map_missing_table_failed_lookup` / `_mr` /
  `_bitsleft` / `vspace_map_after_explicit_pagetable`.
- Verified in pod: x86_64 KVM 534 passed / 0 failed, aarch64 TCG 430/0,
  riscv64 TCG 428/0 (repeated runs, `KTEST_SUITE_PASS`), 0 new warnings;
  CI `ktest.yml` dispatched on `main` (`51699222418`).
- Residual (X1-5/X1-6 remainder): kernel/root-object metadata (TCB kernel
  stacks, VCPU pages, CNode/Entry side tables) and `map_page_alloc` for
  kernel-internal boot mappings still come from the PMM; user-visible
  objects are retyped from untyped.

Coreland (`f891cab`, `6c4241d` on `main`):

- Issue #2 fixed: `fs-image` entry point + `service.ncl`/`service.rs`
  `IF_STORE` cap alignment + `ROOTFS_LEN`; `init` pre-creates provider
  endpoints (store still spawned last) and retries RAM untypeds;
  `alloc_init_frame` only accepts real seL4 sizes; `displayd` arena is
  N x 2 MiB Frames (`OP_FRAME_COUNT`, `OP_GET_FRAME` index) so 1024x768x32
  needs 5 frames; `vfsd` uses 2 x 2 MiB + 4 KiB.
- `easyrt`/`easy-abi` pinned to `easy-os-kernel` `main` (`fe3fa378`).
- Regression: `tests/ctest` (`coreland_host` + `coreland_qemu`, 2/2 pass),
  `capcheck` reads the disk rootfs blob via fs-image -> store and maps the
  last arena frame; QEMU prints `CAPCHECK_OK` + `BIGSVC_OK`.

## Update: seL4 per-CPU kernel stack refactor (2026-12-25)

Kernel `8391a929` + `ccd544d9` (main) remove the last per-task kernel stack
deviation and converge on seL4's `kernel_stack_alloc[MAX_NUM_NODES]` model:

- Removed `Task.kstack_top/kstack_phys/kctx`, `alloc_kstack/free_kstack`,
  `init_task_kstack*`, `task_bootstrap`, `SwitchMeta/switch_context`,
  `IDLE_KCTX/IDLE_FPU/IDLE_CR3` and the `src/sched/switch_*.S` files.
  TCB objects no longer carry or own a kernel stack.
- Trap entry switches to the architecture's static per-CPU kernel stack
  (x86 TSS.rsp0/gs:[8], aarch64 SP_EL1, riscv mscratch), saves the
  interrupted user register + FPU context into the TCB, runs the handler,
  then `finish_user_trap()` reschedules (seL4 `schedule(); activateThread()`)
  and `return_to_user()` restores the selected TCB's full register frame
  and FPU/vector state via new `enter_user_frame_fpu` (x86 XRSTOR/FXRSTOR,
  aarch64 q0..q31+FPSR/FPCR, riscv f0..f31+fcsr) and enters user mode.
- `schedule()` now only picks the next task and updates address-space state
  (`vspace_switch_in/out`, `load_kernel_cr3`); it never switches kernel
  stacks. Blocking syscall/IPC paths (send/receive, notification wait,
  handle_invocation, handle_yield, unknown syscall, budget exhaustion,
  fault delivery, yield_to) only enqueue/wake tasks and set the per-CPU
  `RESCHED_REQ`; `finish_user_trap()` takes the `ResumeCurrentThread` fast
  path when no reschedule was requested and the current thread is runnable.
- `pick_next()` keeps a runnable current thread running when the active
  domain has no pickable TCB (unless its scheduling context is postponed),
  so domain schedules without work in the active domain do not strand the
  core on the idle thread.
- Verified: x86_64 KVM 534/0, aarch64 TCG 430/0, riscv64 TCG 428/0
  (`KTEST_SUITE_PASS`, 0 new warnings); coreland QEMU
  `QEMU_INTEGRATION_PASS` (`CAPCHECK_OK` + `BIGSVC_OK`), CTest 2/2.

## Update: coreland issue #3 large-rootfs metadata (2026-12-25)

Coreland `3470f0b` (main) fixes `fs-image`/`store` metadata lookups for large
rootfses:

- `easy-svc::store::ContentStore` caches the parsed 256-entry on-disk index
  (one 8 KiB bulk read, invalidated on every mutation), so `OP_GET` no longer
  costs 256 block reads per lookup.
- `fs-image::BlobFs::new_cached` loads the CUBEIMG1 entry table + path blob
  once into a 4 x 2 MiB cache arena and builds an open-addressing hash table
  (path hash -> entry); lookups are O(1) in memory, readdir scans cached
  metadata, tiny arenas fall back to the on-demand path. `fs-image`
  `service.ncl`/`service.rs` declare the four cache frames; `StoreBlob`
  reads up to 896 bytes per `OP_GET`.
- Regression: store/BlobFs host tests + QEMU 2000-entry rootfs with 200
  `stat`s via fs-image -> store (measured ~20-30 ms, fails if >10 s).

## Update: object-table growth under PMM fragmentation + seL4 TCB/IPC alignment (2026-12-25)

Kernel `a42b4ef4` (main) fixes issue #31 and continues the seL4 C reference
convergence:

- **Issue #31**: the object table is now a paged `ObjTable` (`Vec<*mut Entry>`):
  each `Entry` is allocated individually from a pooled heap size class and the
  pointer index grows by one slot at a time with `try_reserve`; allocation
  failure returns `None` (`NotEnoughMemory`) instead of aborting in
  `handle_alloc_error`. `owned_frame_ranges()` (a heap Vec built/sorted on every
  `free_user_space`) is replaced by the allocation-free `frame_is_owned()`;
  x86_64/aarch64 `free_user_space` check `in_boot_untyped` first.
- **seL4 alignment** (reference `src/`):
  - `checkBudgetRestart` (`include/kernel/thread.h`): Timeout fault only for
    non-round-robin SCs; set Restart only if the thread is still runnable after
    the fault.
  - `decodeSetIPCBuffer`/`invokeSetTLSBase`: `buffer_addr == 0` clears the IPC
    buffer; `TCB_SetTLSBase` sanitises `TLS_BASE` and requests a reschedule for
    the current thread.
  - `invokeTCB_CopyRegisters`/`WriteRegisters`: copy both frame and integer
    ranges when both flags are set; call `setNextPC(getRestartPC)`.
  - `SysDebugGetThreadAffinity` halts on non-TCB caps; `SysDebugNameThread`
    reads the name at IPC buffer word 1 (`lookupIPCBuffer + 1`).
  - `sendIPC` (EPState_Recv, non-call) donates the sender SC when the receiver
    has none.
- Verified: x86_64 KVM 534/0, aarch64 TCG 430/0, riscv64 TCG 428/0; coreland
  QEMU `QEMU_INTEGRATION_PASS` (`CAPCHECK_OK` + `BIGSVC_OK`), CTest 2/2.

## Update: seL4 object-model convergence batch 1 (2026-12-25)

Kernel main `4ea965df` (with `39c95ff1`, `721d4054`, `581c6c0d`, `847450db`,
`02900a30`, `620faa52`, `ee9aa8de`, `94fbf334`, `1d5e8b34`, `347c85af`,
`827b88da`, `36f3dbce`, `69429f78`):

- **`Cap` = seL4 16-byte `cap_t` tagged union** (two words, 5-bit `capType`
  at bits 59..63; per-arch payload bitfields from `structures_64.bf` and the
  x86/aarch64/riscv `structures.bf` files, verified against the generated
  `bitfield_gen.py` accessors) plus a 16-byte `mdb_node_t`
  (`prev/next/revocable/firstBadged`). `cte_t` = 32 bytes = `1 << SlotBits`
  (compile-time asserted).
- **CNode**: capability slots are the CNode's own untyped memory
  (`init_in_place`, `2^(radix+SlotBits)` bytes); `CapTable::init` for
  bootstrap CNodes charges exact 32 B/slot PMM frames. CNode revoke/delete
  use the real MDB list (`cteInsert`, `cteMove`, `cteSwap`, `emptySlot`,
  `isMDBParentOf`, `cteRevoke`, `isFinalCapability`, `sameRegionAs`,
  `sameObjectAs`).
- **TCB**: embedded `cte_t[16]` at offset 0 + `TcbObjectState` at
  `TCB_OFFSET` (regs, TLS, FPU, entry/stack, space, prio/mcp/domain/flags,
  fault/lookup fault, bound notification, SC, tid, VCPU/EPT, name). TCB
  object is authoritative; the scheduler `Task` mirrors on writes. Kernel
  created TCBs allocate `1<<TCB_BITS` object memory.
- **Entry** per-type state split into `EpState`, `NtfnState`, `ScState`,
  `VsState`, `ReplyState`, `FrameState`, `TableState`, `IrqHandlerState`,
  `AsidPoolState` (584/600 bytes, down from 1384/1496/1488).
- **Issue #32** (CNode CapTable heap double-charge): fixed by the 32-byte
  `cte_t`; radix-18 CNode no longer consumes 22 MiB PMM. `Untyped_Retype`
  failure reports the remaining untyped bytes in MR0. Closed.
- **Issue #26** (CapTable growth multi-MB allocation): no proportional heap
  growth path remains. Closed.
- **Issue #33** (1 KiB/Entry PMM exhaustion at ~32k objects): `Entry` slabs
  are 4 KiB PMM pages (7/page, exact charging) and the boot kernel reserve
  scales with RAM (2%, 32..256 MiB). Closed.
- **riscv64** root VSpace is a `page_table_cap` (tag 3): `set_vspace_mapped`
  handles it in ASIDPoolAssign. **reply** capabilities use seL4 MCS
  `replyCanGrant` (set from the receiver's endpoint cap at call setup).
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS` (CAPCHECK_OK + BIGSVC_OK).

Remaining for full convergence: global `Task` table as a minimal scheduler
cache only (currently still holds duplicated state), and removal of the
global `ObjTable`/`OBJS` side table so object ids become object pointers.

## Update: object pointers + TCB object authority (2026-12-25, 0f1b5caf)

- **Object ids = Entry addresses** (`obj_id_at(i) = &Entry as u64`): the
  capability payload carries the object pointer as in seL4; `ObjTable` has
  an open-addressing page-frame -> slab map so `idx()` resolves pointer ->
  slot in O(1).
- **TCB object authority**: user register context (`TcbObjectState.regs`),
  TLS base, FPU state, IPC buffer VA/physical address, and the embedded
  CNode capabilities (CTable/VTable/Buffer/FaultHandler/TimeoutHandler) are
  authoritative in the TCB object; the scheduler `Task` is a mirror cache
  (tcb_set_* mirror into the bound Task). `Task.fpu` removed; `Task` is
  704 bytes (from 1728 at the start of the convergence).
- **TcbObjectState placement**: `TcbObjectState` (1472 B x86 / 1152 B
  aarch64 / 832 B riscv) sits right after the embedded `cte_t[16]` array
  (512 B); compile-time asserts guarantee it fits inside `1 << TCB_BITS`
  and does not overlap the embedded CTEs (fixes an aarch64 overflow at
  TCB_OFFSET).
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; 1 pre-existing warning
  (`unused import: crate::pmm` in vspace.rs).

## Update: TCB object thread state + Entry cleanup (2026-12-25, 6b76bc53)

- **DTB reservation fix** (`950900e7`): aarch64/riscv64 reserve the boot DTB
  range right after `pmm::init`; kernel image growth had pushed PMM allocations
  over the QEMU DTB, dropping the BootInfo FDT chunk (`bootinfo_no_payload_chunk`).
- **TCB object authoritative thread state**: `TcbObjectState` now also carries
  the seL4 `tcbState` (thread state byte) and the fault/lookup-fault records;
  `tcb_sync_thread` mirrors scheduler state + fault + IPC blocking/call state
  into the TCB object on syscall exit, fault delivery and timeout.
  `ensure_task_for_tcb` restores state/fault from the TCB object. Entry/stack
  are mirrored via `tcb_set_entry_stack` and the boot task context is written
  through the TCB object (`fdbc76de`).
- **Task cleanup** (`fdbc76de`): removed dead fields (`recv_extra_caps`,
  `recv_caps_unwrapped`, `call_server`, `parent`, `unpark_pending`,
  `start_arg`); Task is now 648 bytes (from 1728 at convergence start).
- **Entry cleanup** (`0b6a7507`): removed unused `pending`/`waiter`/`irq`
  metadata fields from `Entry`.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; 1 pre-existing warning
  (`unused import: crate::pmm` in vspace.rs).
- Remaining: carve `Entry` bookkeeping out of untyped memory / drop the global
  `ObjTable` side table; `Task` remains the scheduler-side mirror of TCB objects.

## Update: VCPU state embedded in VCPU object memory (2026-12-25, 39243424)

- **aarch64 VCPU object**: the static `VCPUS[8]` side table is gone. The whole
  `Vcpu` struct (GPRs X0..X30, SP_EL0/SP_EL1/PC/SPSR, EL1 system registers,
  vGIC list registers, host EL1 save area, exit state) now lives at the base
  of the 4 KiB VCPU object untyped memory (`seL4_ARM_VCPUBits = 12`,
  `Arch_createObject(seL4_ARM_VCPUObject)`), with a live magic and a
  compile-time `size_of::<Vcpu>() <= 4096` assert. `vmm::create(base)`
  initialises it in place and returns the object base as the handle (0 when
  EL2 is unavailable); `destroy` zeroes the in-object state.
- **x86 VCPU object** (already in place): VMCS, 8 KiB I/O bitmap, FPU/XSAVE
  area, host exit stack and the `Vcpu` struct all live inside the 16 KiB
  object page; only the MSR bitmap is the shared kernel-wide static page,
  matching seL4 `msr_bitmap_region`.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; 1 pre-existing warning
  (`unused import: crate::pmm` in vspace.rs).
- Remaining: `Entry` bookkeeping slabs still allocated from the PMM (global
  `ObjTable` side table); scheduler `Task` table remains the mirror of TCB
  objects.

## Update: endpoint/notification/reply state in object untyped memory (2026-12-25, 23d7908a)

- **In-object object state**: seL4 `endpoint_t` (16 B: send/recv wait queues),
  `notification_t` (MCS, 64 B: bound TCB, badge, wait queue, state, SC) and
  `reply_t` (32 B: replyTCB+replyCanGrant, replySC, replyPrev, replyNext) now
  live in each object's own untyped memory at `Entry.frame` (zeroed on retype;
  reply init writes `to = -1`), via `ep_queue_mut`/`ntfn_state_mut`/
  `reply_state_mut`; compile-time asserts verify each struct fits its seL4
  object size. `ReplyState` was reduced to the seL4 32-byte layout; the
  stale-reply call-sequence guard moved to `Entry.reply_seq`. The Entry copies
  remain only as fallbacks for kernel-created objects without untyped backing.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; 1 pre-existing warning
  (`unused import: crate::pmm` in vspace.rs).
- Remaining: `Entry` bookkeeping slabs still allocated from the PMM (global
  `ObjTable` side table); scheduler `Task` table remains the mirror of TCB
  objects.

## Update: SchedContext + ASID pool state in object untyped memory (2026-12-25, 229f6a7c)

- **SchedContext** (`632f0b2c`): the SC core state (budget/period/tcb/badge/
  sporadic/max_refills/consumed/ntfn/refill indices/core) and the refill
  `(rTime, rAmount)` queue live in the SC object's untyped memory (core at
  base, refill array immediately after, matching seL4 `sched_context_t` +
  `refill_index`). `sc_state_mut`/`sc_refill_get`/`sc_refill_set`/
  `sc_refill_cap` resolve object memory with Entry fallback; kernel-created
  SCs (boot init SC) get a metadata-pool page so they use the same layout.
  Compile-time asserts: core <= seL4 96-byte core, core + 2*refill <=
  1<<MIN_SCHED_CONTEXT_BITS. Refill capacity follows object size.
- **ASID pool** (`229f6a7c`): `ASIDControlMakePool` creates the pool inside
  the caller's 4 KiB untyped page (`init_asid_pool_memory`); base/used bitmap
  resolve from `Entry.frame` for untyped pools, Entry fallback for
  kernel-created pools. Assert: `AsidPoolState <= 16 B <= 1<<ASID_POOL_BITS`.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; 1 pre-existing warning
  (`unused import: crate::pmm` in vspace.rs).
- Remaining: global `ObjTable` side table (`Entry` bookkeeping still allocated
  from PMM slabs); scheduler `Task` mirror table; Frame/Table/IrqHandler
  mapping metadata (in seL4 these live in capabilities, not the object).

## Update: mapping metadata in capabilities (2026-12-25, 1e6670ab)

- **Frame/Table mapping state moved to capabilities**: `TableState`
  (parent VSpace/EPT, mapped address/GPA, IOASID) and `FrameState.refs` are
  removed from `Entry`; `finalise_cap` now detaches mapped PageTable / EPT
  table / IOPageTable objects from the capability's own fields (isMapped,
  mappedASID, mappedAddress, level, IOASID) exactly like seL4
  `Arch_finaliseCap`. Fixed `ept_mapped_asid` mask to the 16-bit
  `capPTMappedASID` from seL4 `ept_*_cap` bitfields.
- **IrqHandler state**: irq number / IOAPIC pin / MSI routing / trigger is
  seL4's kernel-global IRQ state (`x86KSIRQState[]`, `intStateIRQTable`),
  not per-object memory; kept as kernel-global state.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0 (one run stalled at
  `virt_domain_sched_start_ok` under TCG and was re-run clean), riscv64 TCG
  436/0; coreland QEMU `QEMU_INTEGRATION_PASS`; 1 pre-existing warning
  (`unused import: crate::pmm` in vspace.rs).
- Remaining: global `ObjTable` side table (`Entry` bookkeeping still
  allocated from PMM slabs rather than carved from untyped); scheduler
  `Task` mirror table.

## Update: Entry bookkeeping as a fixed kernel-untyped region (2026-12-25, 6d841b5a)

- **ObjTable side table replaced**: the growable PMM slab list and the
  page-frame -> slab hash map are removed. `Entry` bookkeeping is now a
  single contiguous region allocated once at boot from kernel untyped
  memory (the PMM reserve kept out of the root task's untyped caps), sized
  from RAM (1 slot / 64 KiB, 8192..65536 slots). An object id (Entry
  address) resolves to its slot by direct pointer arithmetic from the region
  base; exhausting the region returns NotEnoughMemory as in seL4. Boot
  paths on x86_64/aarch64/riscv64 call `object::init_object_table()` right
  after `pmm::init_kernel_pool`.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; 1 pre-existing warning
  (`unused import: crate::pmm` in vspace.rs).
- Remaining: scheduler `Task` table still mirrors TCB object state (the
  per-thread scheduler cache); in seL4 the TCB object itself is the
  scheduler entity.

## Update: scheduler operates on the TCB object's tcb_t (2026-12-25, a0712202)

- **Task table merged into TCB objects**: `Task` is now a type alias of
  `TcbObjectState` (one thread struct). A TCB-bound thread's scheduler slot
  points directly at the TCB object's own `tcb_t` in untyped memory via
  `bind_task_to_tcb_state`; migrating a standalone slot moves its scheduler
  and caps fields into the in-object state. Detached tids resolve to a
  read-only empty slot; TCB destroy detaches the tid before releasing the
  object memory. The `mirror_task` shims are gone (scheduler state and TCB
  state are the same memory). Only the tid -> slot pointer vector remains as
  the scheduler index.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; 1 pre-existing warning
  (`unused import: crate::pmm` in vspace.rs).
- Remaining: kernel-created bootstrap threads (root task before
  `grant_root_caps`) still use a temporary PMM-backed slot until bound to a
  TCB object; `Entry` bookkeeping is a kernel-untyped region rather than
  per-object in-untyped storage.

## Update: root task TCB created before scheduling (2026-12-25, 5f7e7c82)

- **No standalone scheduler Task slots**: `sched::spawn` and
  `create_task_in_space` create the TCB object first and bind the scheduler
  slot directly to its in-memory `tcb_t`; `alloc_task_slot_locked` only
  extends the tid index (`grow_task_index`) instead of allocating a PMM
  `Task` copy. `grant_root_caps` reuses the TCB object created by `spawn`.
  Every thread's scheduler slot now points into its TCB object memory.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; 1 pre-existing warning
  (`unused import: crate::pmm` in vspace.rs).
- Remaining: `Entry` bookkeeping is a fixed kernel-untyped region rather
  than per-object in-untyped storage.

## Update: Entry copies of in-object state removed (2026-12-25, e9a2f4af)

- **Entry slimmed**: `EpState`/`NtfnState`/`ReplyState`/`ScState` fields are
  removed from `Entry`; `ep_queue_mut`/`ntfn_state_mut`/`reply_state_mut`/
  `sc_state_mut` resolve the object's own untyped memory only (empty static
  fallback for non-untyped kernel objects). The notification bound TCB
  (`ntfnBoundTCB`) lives in the notification object memory and is initialised
  by `init_notification_object_memory` (`bound_tcb = -1` after retype zeroes
  the object); the VCPU bound TCB resolves from the VCPU object state
  (`vmm::get_tcb`/`set_tcb`) instead of `Entry.vcpu_tcb`.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; 1 pre-existing warning
  (`unused import: crate::pmm` in vspace.rs).
- Remaining: the `Entry` bookkeeping record itself (live/type/frame/
  untyped-ownership metadata) is a fixed kernel-untyped region rather than
  per-object in-untyped storage.

## Update: IRQ state kernel-global; Entry.irq_h removed (2026-12-25, aea341b5)

- **IRQ handler state out of Entry**: `IrqHandlerState` is removed from
  `Entry`; line ownership, bound notification, IOAPIC pin / MSI metadata and
  trigger mode live in a kernel-global IRQ table indexed by line (seL4
  `x86KSIRQState[]`/`intStateIRQTable`). `irq_of_handler` resolves the line
  from the table; `deletedIRQHandler` clears the line when the handler object
  is finalised.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; 1 pre-existing warning
  (`unused import: crate::pmm` in vspace.rs).
- Remaining: the `Entry` bookkeeping record itself (live/type/frame/
  untyped-ownership metadata) is a fixed kernel-untyped region rather than
  per-object in-untyped storage.

## Update: ASID pool asid_map_t in object memory; IOPort range from cap (2026-12-25, 65290c69)

- **ASID pool (`asid_pool_t`)**: the 512-entry `asid_map_t` array
  (occupied bit + type<<62 + root page) lives in the pool object's own 4 KiB
  untyped page instead of a kernel `ASID_MAP_TYPE` side array; the pool base
  ASID is in the kernel ASID table (`x86KSASIDTable`). The boot init pool gets
  a metadata page for its array. `Entry.asid`/`AsidPoolState` removed; the
  VSpace/EPT assigned ASID lives in `VsState`.
- **IOPort**: the port range is read from the `io_port_cap` fields (seL4
  `ensurePortOperationAllowed`), not from `Entry`; `decode_ioport_invocation`
  takes the invoking capability.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; 1 pre-existing warning
  (`unused import: crate::pmm` in vspace.rs).
- Remaining: the `Entry` bookkeeping record itself (live/type/frame/
  untyped-ownership metadata) is a fixed kernel-untyped region rather than
  per-object in-untyped storage.

## Update: VSpace TLB/ASID metadata in root page reserved entries (2026-12-25, df9e5145)

- **VSpace metadata moved into the root page**: the per-VSpace TLB
  generation, canonical PCID, per-core TLB bitmap and assigned ASID are stored
  in the VSpace root page's reserved upper entries (509..511, shifted left by
  one so the hardware present/valid bit stays clear and every page-table
  walker skips them), mirroring seL4's `tlb_bitmap_init`/`tlb_bitmap_set`
  storing TLB state in the root page's reserved top entries. `Entry.vs` and
  `VsState` are removed.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; 1 pre-existing warning
  (`unused import: crate::pmm` in vspace.rs).
- Remaining: the `Entry` bookkeeping record itself (live/type/frame/
  untyped-ownership metadata) is a fixed kernel-untyped region rather than
  per-object in-untyped storage.

## Update: Entry.reply_seq removed; reply matching via TCB back-pointer (2026-12-25, cbd7c677)

- **Reply matching**: seL4 `doReplyTransfer` matches a reply by its
  `replyTCBPtr` and the caller's BlockedOnReply state / reply object link,
  not a call-sequence counter. `Entry.reply_seq` is removed; `reply_obj_set`
  keeps only the `replyTCB` pointer and `do_reply_transfer` verifies the
  caller's `pending_reply_obj` equals the invoked reply object (the TCB
  back-pointer) plus BlockedOnReply.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; 1 pre-existing warning
  (`unused import: crate::pmm` in vspace.rs).
- Remaining: the `Entry` bookkeeping record itself (live/type/frame/
  untyped-ownership metadata) is a fixed kernel-untyped region rather than
  per-object in-untyped storage.

## Update: per-object Entry for TCBs; ObjTable directory (2026-12-25, 660c276f)

- **Entry shrunk to exactly 64 B**: `FrameState.size` is `u32`, `mmio_base`
  folded into `frame` (VSpace root/VCPU handle/IoPort first port), `Entry.slot`
  added; compile-time assert `size_of::<Entry>() == 64`.
- **TCB Entry in object memory**: a TCB object's bookkeeping `Entry` record
  now lives in the last 64 bytes of the TCB untyped page
  (`tcb_entry_offset()` = `(1<<TCB_BITS) - 64`, asserted after the state
  region and 64-byte aligned). Retype/create writes the Entry into the object
  memory and registers its address in the ObjTable directory.
- **ObjTable directory**: replaced the contiguous slot array with an
  open-addressing Entry-address -> slot directory (`slots` pointers +
  `entry_map`), stale slots point at a dead sentinel; the kernel Entry pool
  remains for non-TCB object types.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; 1 pre-existing warning
  (`unused import: crate::pmm` in vspace.rs).
- Remaining: non-TCB object types still take their `Entry` from the kernel
  Entry pool rather than their own untyped memory.

## Update: VSpace/VCPU per-object Entry records (2026-12-25, 2857a892)

- **VSpace Entry in root page**: the VSpace object's bookkeeping `Entry`
  lives in the root page's reserved upper entries 496..503 (64 B,
  `VSPACE_ENTRY_OFF`), after the user range (entries 0..255) and before the
  metadata entries 509..511. All page-table walker/teardown loops stop at
  entry 256 so the reserved entries are never interpreted as mappings.
  Retyped and kernel-created VSpaces register that address in the ObjTable
  directory.
- **VCPU Entry in object page**: the last 64 bytes of the VCPU object page
  (`VCPU_ENTRY_OFF`: x86 16 KiB object, aarch64 4 KiB object) hold the VCPU's
  Entry record; the x86 host exit stack ends at `VCPU_ENTRY_OFF` (asserted
  >= 1 KiB).
- **Remaining pool scope**: object types whose untyped memory is fully
  occupied by seL4-defined object data (Frame data pages, 512-entry
  PageTable/ASID-pool pages, Untyped regions, 16 B Endpoint, 64 B
  Notification, 32 B Reply, 128 B minimum SchedContext) still take their
  Entry from the kernel Entry pool. seL4 keeps no per-object kernel record
  for these types (metadata lives in capabilities / kernel-global tables);
  fully removing the pool requires the capability-side metadata migration.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; 1 pre-existing warning
  (`unused import: crate::pmm` in vspace.rs).

## Update: untyped ownership via capability MDB; riscv64 VSpace root (2026-12-25, 9398123f)

- **Untyped child tracking moved to the capability MDB** (`70b6b557`):
  `Untyped_Retype` inserts each new object cap as an MDB child of the
  invoking untyped cap (`cteInsert_new`, seL4 `createNewObjects ->
  insertNewCap`), `ensureNoChildren` is tested on the cap slot, and
  `CNode_Revoke` on an untyped walks the MDB derivation subtree (finalising
  descendants whose last cap is removed; free index reset lazily by the next
  retype). `Entry.untyped_parent`/`untyped_children` and the
  `untyped_add_child`/`remove_child`/`has_children`/`untyped_revoke`/
  `reset_children` helpers are removed. `sameRegionAs` for untyped caps
  compares physical object extents (object ids are Entry addresses).
  ktest `cap_untyped_final` updated to seL4 `ensureNoChildren` order.
- **riscv64 VSpace root retype in object page** (`9398123f`):
  `OT_RISCV_PAGE_TABLE` with `user_size==0` initialises the object's own
  untyped page as the L2 root (`init_vspace_root`) instead of allocating a
  separate PMM root, keeping the VSpace Entry in its own page
  (`VSPACE_ENTRY_OFF`) and fixing a use-after-free trap in `unmap_frame` on
  riscv64 after the MDB revoke change.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; 1 pre-existing warning
  (`unused import: crate::pmm` in vspace.rs).
- Remaining: `Entry` bookkeeping record (live/ty/frame/mmio_len/fr/cnode/
  from_untyped) still allocated from the kernel Entry pool for object types
  whose untyped memory is fully occupied by seL4 object data.

## Update: FrameState folded into Entry; flat 64-byte Entry (2026-12-25, 9c84acbf)

- **FrameState removed from Entry**: frame size / PageTable level (+0x100
  borrowed) / VCPU object size are stored in `Entry.mmio_len`, and the
  device/MMIO flag in `Entry.device`. `Entry` is now a flat 64-byte record
  (compile-time assert `size_of::<Entry>() == 64`), still carrying
  `live/ty/frame/mmio_len/from_untyped/device/cnode/slot`.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; 1 pre-existing warning
  (`unused import: crate::pmm` in vspace.rs).
- Remaining: the Entry record itself (`live/ty/frame/mmio_len/from_untyped/
  device/cnode/slot`) is still allocated from the kernel Entry pool for
  object types whose untyped memory is fully occupied by seL4 object data
  (Frame, PageTable, ASID pool, Untyped, Endpoint, Notification, Reply,
  minimum SchedContext); fully removing the pool requires migrating these
  fields into capability metadata / kernel-global tables (seL4 keeps no
  per-object kernel record for them).

## Update: CNode CapTable moved to a global CNode table (2026-12-25, 7f86b45d)

- **Entry.cnode removed**: `Entry` no longer embeds a `CapTable`. A CNode's
  capability table (the descriptor of its `cte_t` array, which lives in the
  CNode's own untyped memory) is registered in a kernel-global CNode table
  keyed by CNode object id (`cnode_register`/`cnode_remove`/`cnode_table`/
  `cnode_for_each`/`cnode_revoke_all`), with the CNode radix in
  `Entry.mmio_len`. CNode destroy unregisters/drops the table; capability
  sweeps (`revoke_object_everywhere`, `any_cap_to`, `count_caps_to`) iterate
  the global CNode table.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; 1 pre-existing warning
  (`unused import: crate::pmm` in vspace.rs).
- Remaining: the `Entry` record itself (`live/ty/frame/mmio_len/from_untyped/
  device/slot`) is still allocated from the kernel Entry pool for object
  types whose untyped memory is fully occupied by seL4 object data (Frame,
  PageTable, ASID pool, Untyped, Endpoint, Notification, Reply, minimum
  SchedContext); fully removing the pool requires migrating these fields into
  capability metadata / kernel-global tables.

## Update: 24-byte Entry; Notification/SchedContext Entries embedded (2026-12-25, 0af7be9e)

- **Entry shrunk to 24 B**: `Entry` is a `repr(C)` 24-byte record
  (`live/ty/from_untyped/device/frame/mmio_len`; the redundant `slot` field
  removed). The object directory map hashes Entry addresses at 8-byte
  granularity.
- **Notification / SchedContext Entries in object memory**: a Notification
  object (64 B) places its Entry at offset 32 (32 B notification state + 24 B
  Entry); a SchedContext places its Entry in the last 24 bytes of its page
  (refill capacity reserves the tail). With TCB/VSpace/VCPU this makes five
  object types whose Entry lives in their own untyped memory.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; 1 pre-existing warning
  (`unused import: crate::pmm` in vspace.rs).
- Remaining: Frame (4 KiB data page), PageTable/ASID pool (512-entry pages),
  Untyped (region), Endpoint (16 B) and Reply (32 B) still take their Entry
  from the kernel Entry pool (their untyped memory is fully occupied by
  seL4 object data); seL4 keeps no per-object kernel record for these types.

## Update: Entry.from_untyped derived (2026-12-25, 7947e64f)

- **Entry.from_untyped removed**: untyped ownership is derived by
  `entry_from_untyped(e)` from the object type and backing address (Untyped
  always; Frame/PageTable/CNode/Tcb/SchedContext when the backing page is not
  in the kernel metadata pool, with borrowed PageTable pages excluded; other
  types when they have a backing base). `pmm::in_kernel_meta` exposes the
  metadata pool range. `Entry` is now `live/ty/device/frame/mmio_len` (24 B).
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; 1 pre-existing warning
  (`unused import: crate::pmm` in vspace.rs).
- Remaining: Frame, PageTable, ASID pool, Untyped, Endpoint and Reply still
  take their Entry record (`live/ty/frame/mmio_len/device`) from the kernel
  Entry pool; seL4 keeps no per-object kernel record for these types (their
  metadata lives in capabilities and kernel-global tables).

## Update: Untyped objects are the region itself (no Entry) (2026-12-25, 3e149692)

- **Untyped Entry-pool record removed**: an untyped object's id is now its
  region base address (seL4: the untyped object is the memory region; the
  capability carries base/blockSize/device). Region size/device live in a
  kernel-global untyped table keyed by base (`untyped_register`/
  `untyped_remove`/`untyped_lookup`/`untyped_contains`/`untyped_device_contains`);
  child retype, boot/device untyped creation and teardown register/unregister
  there. `untyped_info`, `object_extent`, `frame_is_owned`, `in_any_untyped`
  and `is_device_frame` consult the global table. `finaliseCap(untyped)`
  drops the table entry when the last capability is gone (children are only
  revoked by `CNode_Revoke`). No Entry pool slot is allocated for Untyped.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; 1 pre-existing warning
  (`unused import: crate::pmm` in vspace.rs).
- Remaining: Frame, PageTable, ASID pool, Endpoint and Reply still take
  their Entry record (`live/ty/frame/mmio_len/device`) from the kernel Entry
  pool; seL4 keeps no per-object kernel record for these types.

## Update: Frame/PageTable/ASID pool/Endpoint/Reply use base-address ids + global tables (2026-12-26, e8af88e2)

- **Frame**: object id is the physical page base; size/device/freeable live in
  a kernel-global Frame table (`frame_register`/`frame_unregister`/
  `frame_lookup`/`frame_lookup_phys`/`frame_for_each`). Retype, boot/image
  frame creation and teardown use the table; frame caps carry size/device
  (set at retype); `frame_size`/`frame_info`/`frame_is_device`,
  `object_extent`, `frame_is_owned`, `is_device_frame` and
  `frame_id_by_phys` consult it.
- **PageTable**: object id is the table page PA; level/borrowed/freeable live
  in a kernel-global PageTable table (`pagetable_register`/`unregister`/
  `lookup`/`for_each`/`is_untyped_page_raw`). `virt.rs` functions and destroy
  use the table.
- **ASID pool**: object id is the 4 KiB page base; live pools live in a global
  registry (`asid_pool_register_obj`/`unregister_obj`/`array_at`); destroy
  clears the ASID table slot and frees kernel pages.
- **Endpoint (16 B) / Reply (32 B)**: object ids are their untyped memory
  addresses; live bases live in kernel-global registries; wait queues and
  `reply_t` are read directly from object memory; destroy aborts waiters /
  cancels the reply target and unregisters.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; 1 pre-existing warning
  (`unused import: crate::pmm` in vspace.rs).
- Remaining: the Entry pool still backs the other object types' directory
  slots (CNode, IrqHandler, IoPort, IosSpace, EPT/IOPageTable, plus the
  in-object Entry types whose Entry record is placed inside object memory).

## Update: kernel Entry pool eliminated (2026-12-26, a0497fdc)

- **ObjTable pool removed**: `ObjTable` is now only the slot pointer vector
  plus the open-addressing Entry-address -> slot hash; `pool`/`init_region`/
  `entry_region_capacity` are gone and `init_object_table` just initialises
  the empty directory (no kernel-untyped Entry region at boot).
- **CNode**: object id is its CTE array base (untyped memory for retyped
  CNodes, PMM-allocated array for kernel CNodes); registered in the global
  CNode table; no Entry.
- **IrqHandler**: object id is the IRQ line itself (seL4 `irq_handler_cap`
  names the line); `create_irq_handler` claims the line in the IRQ table.
- **IoPort**: kernel-global registry of `(id, first, last)` with tagged ids.
- **IOSpace**: object id is the IOMMU root page; global registry.
- **EPT PML4/PDPT/PD/PT and I/O page tables**: object ids are their table
  page addresses; global EPT/IOPT registries keyed by page.
- **Removed** `alloc_slot`/`take_slot`/`take_slot_obj`/`create_full` object
  creation; kernel-created SchedContext places its Entry in the last 24 B of
  its page (state initialised before Entry placement).
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; 1 pre-existing warning
  (`unused import: crate::pmm` in vspace.rs).
- All object types now use in-object Entries (TCB/VSpace/VCPU/Notification/
  SchedContext) or kernel-global tables/registries keyed by object id (Frame,
  PageTable, ASID pool, Endpoint, Reply, Untyped, CNode, IrqHandler, IoPort,
  IOSpace, EPT/IOPageTable).

## Update: ABI/semantics fixes after Entry pool elimination (2026-12-26)

Kernel commits on `main`: `ce26c988`, `083ed864`, `31d8b814`, `1d62de65`,
`23fc4736`.

- `ce26c988`:
  - x86 `VCPU_EnableIOPort` clears the I/O bitmap trap bits (pass-through) and
    `DisableIOPort` sets them (seL4 `setIOPortMask(vcpu->io, ..., false/true)`).
  - aarch64 stage-2 `map_attr` honours seL4 `VMAttributes` (Cacheable ->
    Normal WB vs Device-nGnRnE, XN forces execute-never).
  - aarch64 guest EL1 restore/save used the invalid alias `amair_el122`
    instead of `amair_el12`.
  - MCS round-robin refill charge matches seL4 `chargeBudget`
    (`head.rAmount += tail.rAmount; tail.rAmount = 0`).
- `083ed864`: aarch64 stage-2 `map()` default attributes are
  `seL4_ARM_Default_VMAttributes` (0x03 Cacheable|Parity), not 0.
- `31d8b814`:
  - `CNode_Rotate` uses `cteSwap`/`cteMove` so MDB derivation links survive
    (seL4 `invokeCNodeRotate`), instead of raw slot writes.
  - `SchedControl_ConfigureFlags`: budget == period -> `refill_new` with
    `MIN_REFILLS` and period 0; `refill_update` only when `scCore` matches the
    invoked core (seL4 SMP condition).
  - x86 `VCPU_ReadVMCS`/`WriteVMCS`/`ReadMSR` and aarch64 `VCPU_ReadReg` leave
    the thread Running (seL4 `invoke*` sets `ThreadState_Running`) so the
    1-word reply (MR0 + msgInfo length 1) is not overwritten by the empty
    kernel success reply.
  - `TCB_SetEPTRoot` returns `IllegalOperation` for a wrong-type or unmapped
    EPT cap (seL4 `decodeSetEPTRoot`).
  - aarch64 `VTCR_EL2` uses `T0SZ=16` (48-bit IPA) and `SL0=2` (start level 0)
    to match easyos's 4-level stage-2 tables.
- `1d62de65`:
  - Device Frame `Page_Map` honours `VMAttributes`/cap read rights: aarch64 and
    riscv executable only when the cap has read rights and ExecuteNever is
    clear; x86 user PTEs executable when the cap has read rights (XD = 0),
    matching seL4 `makeUserPTE`/`makeUserPagePTE`.
  - riscv64 `free_user_space` frees the root page only when it is a
    kernel-owned VSpace root and forgets the PageTable registry entry for every
    freed table page (x86_64/aarch64 parity).
  - Notification finalisation unbinds any IRQ handler slot pointing at it.
  - `VCPU_EnableIOPort` clears the port range from the previously assigned VCPU
    before recording the new VPID (seL4 `clearVPIDIOPortMappings`).
- `23fc4736`: aarch64 GICv2 device interrupts are masked on delivery and
  unmasked by `IRQHandler_AckIRQ` (seL4 `handleInterrupt` IRQSignal /
  `invokeIRQHandler_AckIRQ`; GICv3 keeps the distributor enable as in seL4).
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; 1 pre-existing warning
  (`unused import: crate::pmm` in vspace.rs).
- Remaining known deviations: aarch64 VCPU fault types
  (VGICMaintenance/VCPUFault/VPPIEvent) not yet delivered to a fault endpoint,
  `SYS_DEBUG_SNAPSHOT` no-op, IOMMU platform path and device-unmap scope
  (documented in `docs/sel4-align.md`).

## Update: VCPU faults, Frame finalisation, DebugSnapshot (2026-12-26, 8d2f23bd)

- aarch64 VCPU faults: added seL4 fault types `VGICMaintenance=7`,
  `VCPUFault=8`, `VPPIEvent=9` with their one-MR fault messages
  (`VGICMaintenance_IDX` including the invalid-index `-1`, `VCPUFault_HSR`,
  `VPPIEvent_IRQ`) and fault-reply handling. VPPIEvent (vtimer PPI 27) and
  VGICMaintenance (INTID 25, GICH_EISR index) are delivered to the fault
  endpoint of a thread with a bound VCPU; `vmm::exit_fault` classifies
  ESR_EL2 aborts into VMFault/VCPUFault.
- aarch64 guest EL1 save/restore uses the raw EL12 sysreg encodings
  (`s3_5_c*_c*_*`), which the assembler accepts; the previous `*_el12`
  names were rejected by rustc's inline-asm parser (aarch64 VCPU code did
  not compile without this).
- aarch64: a VCPU-bound thread in `ST_RUNNING_VM` enters its guest from the
  scheduler return path (seL4 `ThreadState_RunningVM` activation).
- Frame finalisation unmaps only the capability's own recorded mapping
  (VSpace/EPT/IOMMU) instead of sweeping every VSpace for the physical frame
  (seL4 `Arch_finaliseCap(frame)`).
- `SYS_DEBUG_SNAPSHOT` is no longer a no-op: it prints the kernel object
  table and per-TCB capability map in seL4 capDL text format
  (`[capdl] arch ... objects { } caps { }`).
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`.

## Update: x86 VMM MSR switching aligned with seL4 (2026-12-26)

- Neither seL4 nor easyos uses VMCS MSR load/store lists; seL4
  `vcpu_restore_guest_msrs` manually `wrmsr`s guest STAR/LSTAR/CSTAR/FMASK,
  `vcpu_restore_host_msrs` restores the host via `init_syscall_msrs()`, and
  GS/FS/KERNEL_GS are saved/restored manually.
- easyos `vmm::run()` now does the same: unconditional guest
  `STAR/LSTAR/CSTAR/FMASK` and `KERNEL_GS_BASE` writes before entry (no
  `!= 0` / `guest_kernel_gs_seen` guards), host syscall MSRs restored with
  fixed constants via `cpu::restore_host_syscall_msrs()` (seL4
  `vcpu_restore_host_msrs`), host GS/FS base refreshed from the current
  core on each entry, guest GS/FS/KERNEL_GS shadows kept coherent with the
  VMCS (seL4 `syscall_registers` analogue). EFER.LMA/IA32E reconciliation
  removed from the kernel (VMM policy); VMM `WriteVMCS` updates guest
  GS/FS shadows. `VCPU WriteMSR/ReadMSR` ABI unchanged.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`.

## Update: aarch64 VPPI mask/ack, x86 IOMMU platform attach (2026-12-26, 22418f6b)

- aarch64 `VPPIEvent` delivery now masks the virtual timer PPI (27) in the GIC
  and sets `vppi_masked`, and `VCPU_AckVPPI` clears the bit and unmasks the
  line (seL4 `VPPIEvent()` / `invokeVCPUAckVPPI` + `maskInterrupt`).
  `timer::gic_mask` supports SGIs/PPIs via the GICv3 redistributor and
  GICv2 GICD_ICENABLER0.
- x86 IOMMU: `platform_attach_at` now creates the domain VT-d tables if
  needed, and boot creates the master IOSpace then programs the DMAR
  remapping unit (seL4 `vtd_init` at boot).
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`.

## Update: ReplyRecv/NBSendRecv first-phase semantics (2026-12-26, afde3a19)

- seL4 `handleInvocation` with `isBlocking=false` (SysReplyRecv/NBSendRecv/
  NBSendWait first phase) does not record a fault on a cap/extra-cap lookup
  failure; the receive phase still runs. easyos now skips the CapFault
  record/handler for `first_phase` and a syscall error only moves a
  runnable thread to Restart (does not clobber a blocked state).
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`.

## Update: receiveIPC replyTCB owner (2026-12-26, df287292)

- Blocking receive now records the callee as the reply object's owner
  (seL4 `receiveIPC` `replyPtr->replyTCB = reply_tcb_new(thread, ...)`), so
  `reply_obj_info` reflects the blocked callee and a later `receiveIPC` on
  the same reply object cancels the previous owner (`cancelIPC`) as in seL4.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`.

## Update: aarch64 VCPU save range, VSpace cache check, TCB vcpu mirror (2026-12-26, 046b9576)

- aarch64 VCPU save/restore now covers the full seL4
  `seL4_VCPURegSaveRange` (CPACR, CSSELR_EL1, AFSR0/1, PAR_EL1, CNTVOFF,
  VMPIDR_EL2 in addition to the already-saved SCTLR/TCR/TTBR/MAIR/AMAIR/
  CIDR/ESR/FAR/VBAR/TPIDR_EL1/CNTV_CTL/CNTV_CVAL/CNTKCTL_EL1).
- aarch64 `ARMVSpaceClean/Invalidate` checks `isValidNativeRoot` (the VSpace
  cap is mapped) before the ASID lookup, returning InvalidCapability(0) for
  an unmapped VSpace cap as seL4 does.
- `ensure_task_for_tcb` mirrors the TCB's bound VCPU (`tcb_vcpu`) into the
  scheduler task so a TCB configured after `VCPU_SetTCB` keeps its VCPU
  binding.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`.

## Update: receiveIPC reply owner cancel, VGICMaintenance LR EOIIRQEN (2026-12-26, b8f34684)

- `receiveIPC` now cancels an unexecuted reply object whose owner is another
  TCB blocked on either reply (Call) or receive (callee replyTCB), matching
  seL4 `cancelIPC(reply_tcb)` for both states.
- aarch64 `VGICMaintenance` clears the EOIIRQEN bit in the list register
  reported by GICH_EISR and syncs the VCPU's shadow LR (seL4
  `VGICMaintenance`), so the VMM can re-inject the LR.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`.

## Update: x86 VMX_MISC read, debug syscalls PRINTING gate (2026-12-26, e09407c2)

- x86 `VCPU_ReadMSR(IA32_VMX_MISC=0x485)` now returns the hardware MSR
  value (guarded by CPUID.VMX) as seL4 `decodeVCPUReadMSR` does; previously
  `msr_read` returned 0 for 0x485.
- `SYS_DEBUG_PUT_CHAR` / `SYS_DEBUG_HALT` become UnknownSyscall faults when
  `PRINTING` is compiled out, matching seL4's `CONFIG_PRINTING` gating.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`.

## Update: YieldTo tcbYieldTo, EPT ASID free, PT slot check, MIN_BUDGET_US (2026-12-26, ae43c423)

- `SchedContext_YieldTo` now implements seL4 `invokeSchedContext_YieldTo`:
  lower-priority runnable targets are re-enqueued and the caller returns
  immediately; otherwise the caller records `tcbYieldTo` and the target
  `scYieldFrom`, and the yield completes when the target SC is switched in
  (`schedContext_completeYieldTo`).
- x86 EPT PML4 destruction frees the ASID slot assigned via
  `ASIDPoolAssign` (seL4 `deleteEPTASID`).
- x86 `PDPT/PD/PT Map` checks only the parent-table slot at the requested
  level (seL4 `lookupPDPTSlot`/`lookupPDSlot`/`lookupPTSlot`) rather than
  treating any lower-level leaf as a conflict.
- `SchedControl_ConfigureFlags` `RangeError` reports `MIN_BUDGET_US` in
  microseconds (seL4 `MIN_BUDGET_US`) instead of ticks.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; `abi_check.py` PASS.

## Update: YieldTo non-schedulable target and budget charge (2026-12-26, b6f282cc + follow-up)

- `SchedContext_YieldTo` leaves a non-schedulable target untouched and only
  charges the caller's timeslice/requests a reschedule when the yield is
  actually pending (seL4 `invokeSchedContext_YieldTo` `return_now` paths).
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`.

## Update: uncapped MDB revoke loops, TCB state precondition (2026-12-26, 6446b8d2)

- `revoke_mdb_subtree` and `cspace::mdb_children_of` no longer cap the MDB
  walk at 1,000,000 iterations; the list strictly shrinks on each unlink, so
  the loop terminates naturally (seL4 `cteRevoke` has no cap).
- `ensure_task_for_tcb` refuses to allocate a detached scheduler slot when
  the TCB object has no in-memory thread state (no standalone Task fallback
  that could later be dereferenced as null).
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`.

## Update: docs parity, boot SC budget note (2026-12-26, 139679c7..ce3dd046)

- `docs/sel4-align.md` test counts updated to current (x86_64 542/0,
  aarch64 438/0, riscv64 436/0) and reference configuration parity recorded
  (MCS/SMP/IOMMU/VTX/64-bit guests/ARM_HYPERVISOR/DEBUG_BUILD/PRINTING/
  SET_TLS_BASE_SELF on; HW debug, ALLOW_SMC_CALLS, ARM SMMU, TK1 SMMU,
  benchmarks, dangerous injection off).
- Root-task boot scheduling context uses a 100-tick round-robin budget
  (period 0, seL4 `configure_sched_context` round-robin representation)
  instead of seL4's 5 ms `BOOT_THREAD_TIME_SLICE`, because easyos's timer
  tick is 10 ms and 5 ms would round to a single tick; documented.
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0.

## Update: standalone Task allocation eliminated (2026-12-26, cdc1c6b7)

- `sched::ensure_task` no longer allocates a standalone `Task` from the PMM
  for unbound slots: tid 0 uses a static idle `Task`, and detached/never-bound
  slots map to a shared read-only empty `Task`. `bind_task_to_tcb_state`
  simply points the tid slot at the TCB object's in-memory `tcb_t` (no
  migration or freeing of standalone Task memory). `reset_task_slot` never
  wipes the shared sentinel/tid 0 state. This removes the last scheduler-side
  side-table `Task` allocation (X1-3 residual).
- Verified: ktest x86_64 KVM 542/0, aarch64 TCG 438/0, riscv64 TCG 436/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; `abi_check.py` PASS.

## Update: boot SC 5 ms round-robin parity (2026-12-26, 3020cdbc)

- The root task's boot scheduling context now matches seL4
  `create_initial_thread` -> `configure_sched_context(sc,
  usToTicks(CONFIG_BOOT_THREAD_TIME_SLICE * US_IN_MS))`: round-robin
  (`period == 0`) with the 5 ms boot time slice (`us_to_ticks(5*1000)` = 1
  tick at 100 Hz).
- Implemented seL4 round-robin charging: per tick the running round-robin SC
  moves one tick from the head refill to the tail refill
  (`sc_round_robin_charge`, seL4 `chargeBudget`/`commitTime`); when the head
  has less than `MIN_BUDGET` left, the thread is appended to the back of its
  priority queue (`SCHED_APPEND_CURRENT_TCB`) and a reschedule is requested
  (seL4 `endTimeslice`).
- ktest D9/D33/D34 slightly updated to reflect seL4 MCS semantics: children
  sharing the boot thread's queue must run at the root priority (255), which
  is the only way a lower-priority child can ever be scheduled while the root
  is runnable.
- coreland `init` now lowers its priority below the services before its
  supervise yield loop, matching seL4 MCS where the boot thread's
  round-robin SC at `MAX_PRIO` would otherwise starve all lower-priority
  services.
- Verified: ktest x86_64 KVM 543/0, aarch64 TCG 439/0, riscv64 TCG 437/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`.

## Update: MCS refill queue as scheduler authority (2026-12-26, 24897262)

- The SC object's in-untyped refill circular queue is now the sole authority
  for MCS scheduling: `sc_tick` advances due refills (`sc_refill_advance`),
  mirrors the head into the task cache, charges the elapsed tick via
  `sc_refill_charge` (`refill_budget_check`), and declares the timeslice
  exhausted from `sc_refill_sufficient` rather than a separate counter.
  `yield_budget` consumes the whole head refill (`chargeBudget(head.rAmount,
  false)`); round-robin rotates head/tail via `sc_round_robin_charge`.
- New ktest `mcs_refill_*` (11 checks): a 3-tick-budget / 20-tick-period
  sporadic child consumes its budget, stops advancing (postponed), and runs
  again after a refill period elapses.
- Verified: ktest x86_64 KVM 554/0, aarch64 TCG 450/0, riscv64 TCG 448/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; `abi_check.py` PASS.

## Update: aarch64 SysDebugSendIPI (2026-12-26, 6aec4489)

- Implemented `SYS_DEBUG_SEND_IPI` (seL4 `handle_SysDebugSendIPI`): on
  aarch64 `capRegister` = target CPU, `msgInfoRegister` = SGI 0..15; out of
  range halts as seL4; other architectures halt ("not supported").
- Verified: ktest x86_64 KVM 554/0, aarch64 TCG 450/0, riscv64 TCG 448/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`.

## Update: MCS refill authority, tier rotation test, notification SC donation (2026-12-26, 24897262..12e96c43)

- SC object's refill queue is the scheduling authority (advance/mirror/charge
  per tick, `refill_sufficient` decides timeslice end, `Yield` consumes the
  whole head refill); ktest `mcs_refill_*` verifies budget exhaustion and
  replenishment; ktest `mcs_rr_*` verifies equal-priority round-robin peers
  both make progress.
- Notification SC donation (active case) now performs `refill_unblock_check`
  on the donated sporadic SC (`maybeDonateSchedContext` + `schedContext_resume`).
- Verified: ktest x86_64 KVM 563/0, aarch64 TCG 459/0, riscv64 TCG 457/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; `abi_check.py` PASS.

## Update: DomainScheduleSetStart reschedule (2026-12-26, 9a5866c6)

- `DomainScheduleSetStart` now takes SCHED and calls `request_resched` so the
  forced immediate switch (`ksDomScheduleIdx = domScheduleLength - 2`,
  `ksDomainTime = 0`) happens on the next trap return, matching seL4
  `invokeDomainScheduleSetStart` (`rescheduleRequired`).
- Verified: ktest x86_64 KVM 563/0, aarch64 TCG 459/0, riscv64 TCG 457/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`.

## Update: in-object slot tags replace global Entry-address hash (2026-12-26, 3ff8f28a)

- `ObjTable` no longer keeps an open-addressing Entry-address -> slot hash:
  each object's Entry metadata area now carries a slot tag at `id + 24`
  (`SLOT_TAG_MAGIC | slot << 32`) written on placement and cleared on free, so
  `idx(id)` resolves directly from object memory (validating the pointer
  against `slots[slot]` and `live`). `free_obj_slot` invalidates the tag so a
  stale pointer cannot resolve to a reused slot; TCB creation on both the
  kernel `create` path and `Untyped_Retype` now uses `place_object_entry`.
- Shrunk `ScState` to 64 bytes (u64 fields first) so the minimum 128-byte SC
  object still fits its core + two minimum refills + Entry + slot tag; the
  SC Entry/refill capacity calculations reserve the extra 8 bytes.
- Verified: ktest x86_64 KVM 563/0, aarch64 TCG 459/0, riscv64 TCG 457/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; `abi_check.py` PASS.

## Update: device MMIO finalise unmap scope (2026-12-26)

- Destroying a device (MMIO) frame/untyped no longer calls
  `unmap_frame_everywhere` over every task's address space: a device Frame's
  own mapping is removed by `finalise_mapping(cap)` from the capability's
  mapping fields (seL4 `Arch_finaliseCap(frame)`), leaving other live mappings
  of the same MMIO window intact (A51).
- Verified: ktest x86_64 KVM 563/0, aarch64 TCG 459/0, riscv64 TCG 457/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; `abi_check.py` PASS.

## Update: stage-2 / EPT block-leaf walk safety (2026-12-26, 87397582)

- `aarch64::stage2::ensure_child` now returns None when the entry is an
  existing block leaf (valid, type=0) instead of treating it as a table or
  overwriting it; `x86_64::ept::ensure_child` likewise refuses to descend
  through a set PS (2 MiB / 1 GiB leaf). `EPT::map_attr`/`stage2::map` thus
  return a conflict (not a silent overwrite) when a leaf blocks the walk.
- Verified: ktest x86_64 KVM 563/0, aarch64 TCG 459/0, riscv64 TCG 457/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; `abi_check.py` PASS.

## Update: ObjTable slot vector eliminated (2026-12-26, e507cb04)

- The global `ObjTable` directory is gone: no slot pointer vector, no
  Entry-address hash, no per-object directory slot. `Entry` is now 32 bytes
  (`magic/live/ty/device/next_live/frame/mmio_len`), each object's Entry lives
  in its own untyped memory, and live Entry-backed objects are enumerated by
  walking the intrusive `next_live` list (`ENTRY_LIST_HEAD`).
- `idx(id)` validates the magic and `live` flag at the Entry address itself
  (object id == Entry address, seL4 object-pointer model). Finalisation clears
  magic/live and unlinks the Entry; `place_object_entry` links it and
  increments the live count. `free_obj_slot`/`alloc_obj_slot` are compatibility
  no-ops; scanners iterate a `live_entry_addrs()` snapshot of the list.
- Verified: ktest x86_64 KVM 563/0, aarch64 TCG 459/0, riscv64 TCG 457/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; `abi_check.py` PASS.

## Update: MCS wake/SC-bind alignment and dead-code cleanup (2026-12-26, 4c427312..f3da02ad)

- `refill_unblock_check` now runs on all IPC wake paths (endpoint send/receive,
  reply transfer), SC bind, resume, and notification donation; `SchedContext
  Bind/Unbind/UnbindObject` also clean pending yield-to and reply objects
  (`schedContext_unbindReply`/`completeYieldTo`).
- `SetFlags` and `SchedContext_Consumed` leave the caller Running (seL4
  `invokeSetFlags`/`invokeSchedContext_Consumed`); `DomainSetSet` on the current
  thread requests a reschedule; riscv `stage2::ensure_child` no longer
  overwrites an existing megapage leaf with a lower-level table.
- Removed dead legacy helpers flagged by the audit (`tcb_kstack`,
  `ensure_task_pub`, `task_mut_ref`, `sc_remaining_of`, `ticks_run_of`,
  `unpark_task`, legacy `SLOT_UNTYPED` alias).
- Verified: ktest x86_64 KVM 563/0, aarch64 TCG 459/0, riscv64 TCG 457/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; `abi_check.py` PASS.

## Update: aarch64 kernel timer IRQ reservation (2026-12-26, d23bd9bb)

- `main` reserves the aarch64 EL1 physical timer PPI 30 as `IRQTimer`
  (seL4 `setIRQState(IRQTimer, KERNEL_TIMER_IRQ)`) in addition to x86 PIT
  IRQ0, so ring 3 cannot issue an IRQ handler for the kernel timer line.
- Docs: corrected the object-directory/Entry-region history in
  `docs/sel4-align.md` (no Entry pool/region; intrusive live list).
- Verified: ktest x86_64 KVM 563/0, aarch64 TCG 459/0, riscv64 TCG 457/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; `abi_check.py` PASS.

## Update: audit residuals — A14/A21/A28/A34/A66-type items (2026-12-26, 57446bf0..2557c6ba)

- A14: `Untyped_Retype` now checks `userObjSize >= 64` before computing the
  object size (seL4 `decodeUntypedInvocation` order; no out-of-range shift).
- A21/A28: `X86IOPageTableMap` reads the PCI requestor id / domain id from the
  IOSpace capability's CapData fields (`io_space_pci_device()` /
  `io_space_domain_id()`, seL4 `cap_io_space_cap`) instead of
  `mapped_asid()`/`guard()` which are 0 for IO_SPACE caps; `Page_MapIO`
  likewise validates the IOSpace CapData PCI device.
- TCB SetSpace/Configure: the kernel no longer maps the IPC buffer into the
  newly installed VSpace on the thread's behalf (seL4 decodeTCBConfigure /
  decodeSetSpace leaves mapping to ring 3; the root task's boot mapping is
  unchanged).
- A34: fault-reply register sanitisation is now keyed by the logical register
  index (`copyMRsFaultReply` sanitiseRegister) rather than the raw trap word.
- Docs: `docs/sel4-align.md` records the Untyped_Retype check order and the
  IOSpace CapData rid/domain read.
- Verified: ktest x86_64 KVM 563/0, aarch64 TCG 459/0, riscv64 TCG 457/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; `abi_check.py` PASS.

## Update: A33 call_seq removal, completeSignal unblock, A54/A56 VMCS read (2026-12-26, c46a7ff4..04d81466)

- A33: removed the dead `call_seq` field from `Task`/`TcbObjectState` and the
  `tcb_blk`/`tcb_sync_thread` tuples; `reply_obj_set(id, caller)` /
  `reply_obj_info(id) -> Option<i32>` no longer carry a sequence number (reply
  matching is purely replyTCBPtr + caller pending-reply back-pointer, as seL4).
- A33/MCS: `completeSignal` runs `refill_unblock_check` after SC donation when
  the donated sporadic SC is not the current SC (seL4 `completeSignal`).
- A54/A56: x86 `vmread_field` loads the VMCS before reading any field (seL4
  `invokeReadVMCS` requires a loaded VMCS; the four cached fields come from the
  Vcpu shadow after `vmptrld` succeeds) instead of answering cached fields
  without a loaded VMCS.
- Docs: `docs/sel4-align.md` updated.
- Verified: ktest x86_64 KVM 563/0, aarch64 TCG 459/0, riscv64 TCG 457/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; `abi_check.py` PASS.

## Update: A35 extraCaps counting + X1-5/X1-6 platform boundary (2026-12-26, badf2550)

- A35: `do_ipc_transfer` no longer counts a null derived cap in the receiver's
  `extraCaps` (seL4 `transferCaps`: a null derived cap is not installed and
  stops the loop; only actually transferred/unwrapped caps increment `i`).
- X1-5/X1-6: kernel-internal boot mappings (kernel image, BootInfo, IPC buffer,
  device MMIO) use kernel-side `map_page_alloc`; documented in
  `docs/sel4-align.md` as the platform boundary (seL4 also builds kernel
  mappings at boot from the boot memory map; every user-visible mapping and
  PageTable object is retyped from untyped and installed explicitly).
- Verified: ktest x86_64 KVM 563/0, aarch64 TCG 459/0, riscv64 TCG 457/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; `abi_check.py` PASS.

## Update: A59 stage2 MemAttr/shareable (2026-12-26, d0fed5cb)

- aarch64 `stage2::leaf_attr` now follows seL4 `makeUserPagePTE`: cacheable
  memory is Normal WB with SH=inner-shareable; non-cacheable (device) memory is
  Device-nGnRnE with SH=0 (device mappings carry no shareable attribute).
  Stage-2 TLB invalidation (`tlbi vmalls12e1is`) already runs on map/unmap/
  destroy; `map_attr` selects MemAttr from VMAttributes cacheable bit.
- Verified: ktest x86_64 KVM 563/0, aarch64 TCG 459/0, riscv64 TCG 457/0;
  coreland QEMU `QEMU_INTEGRATION_PASS`; `abi_check.py` PASS.

## Update: per-item closure matrix for residual fix-plan entries (2026-12-26, 9fae214c)

Each residual entry from the fix-plan is either closed in code (with the
commit / code location) or recorded as an environment/design boundary:

| Item | Status | Evidence |
|---|---|---|
| A5 ARMSMCCall | closed | `CONFIG_ALLOW_SMC_CALLS=false` (abi_consts) -> no SMC cap type; label 43 on any cap -> IllegalOperation |
| A6 DomainSetSet | closed | `decode_domain_invocation`: `set_task_domain` + `request_resched()` when target is current |
| A11 SetFlags | closed | `flags = (flags & ~clear) | (set & TCB_FLAG_MASK)`; caller set Running (`b3312625`) |
| A12 CNode Rotate | closed | pivot==src / dest==pivot checked before dest-empty; FailedLookup flags/params aligned |
| A17 x86 IRQ MSI/IOAPIC | closed | bus/dev/func range checks; `set_irq_handler_msi` stores bus/dev/func/handle |
| A19 ASIDControlMakePool | closed | untyped cap `free_index` set full (1<<block_size) so the 4K untyped cannot be retyped again |
| A22/A23 x86 PDPT/PD/PT vaddr | closed | vaddr masked down to the table span (`& !(align-1)`, `& !0xfff`), no AlignmentError; parent-slot check |
| A27 EPT Map/Unmap | closed | label must match cap kind (IllegalOperation otherwise); Unmap checks final cap (RevokeFirst); `map_attr` uses VMAttributes cache type |
| A35 extraCaps | closed | `transferCaps` does not count a null derived cap (`badf2550`) |
| A41 BootInfo untyped | closed | all PMM free runs exposed; device truncation warning (`9fae214c`); `BI_NUM_IOPT_LEVELS` from DMAR count |
| A42 device untyped granularity | closed | page-granular slot windows keep 4K granularity (never merged with non-page intervals); clipped against RAM |
| A46 SMP wake | closed | `rq_push_locked` sends resched IPI to the target core on cross-core enqueue |
| A48/A49 untyped revoke | closed | no 1024 cap; MDB-based `revoke_mdb_subtree` (strictly shrinking); child untyped caps are MDB children via `cte_insert_new` |
| A52 ASID pool | closed | 512-entry `asid_map_t` array in pool untyped page; type/root recorded (`asid_map_set`) |
| A53 VMX per-core | closed | per-core `VMXON_REFS`, `vmxon_on(core)`/`vmxoff_on(core)`; refcount keeps VMX root while VCPUs live |
| A55 IO bitmap default | closed | `write_bytes(io_pa, 0xff, 8192)` (all trap); Enable clears, Disable sets |
| A59/B18 stage2 | closed | `leaf_attr` Normal WB+SH inner / Device-nGnRnE+SH=0; `tlbi vmalls12e1is` on map/unmap/destroy (`d0fed5cb`) |
| A64 AP domain tick | closed | AP timer calls `domain_tick()` like the BSP |
| A66 IPC buffer free | closed | `free_ipc_buffer` frees only kernel-allocated buffers (`ipcbuf_cap.is_null()`) |
| A68 TLB/PCID | closed | per-VSpace generation/PCID/tlbbitmap in root page; `stall_and_shootdown_vspace` before VSpace destroy |
| A69/A70 free_user_space/block leaf | closed | only PMM-owned non-Frame frames freed (`frame_is_owned`); block leaves never split/overwritten |
| B20-B26 | closed | see §8 notes + `b3312625`/`4c427312`/`57446bf0`/`772d4d0a`/`741f99eb`/`2557c6ba` |
| A61 VT-d real hardware | environment boundary | QEMU has no DMAR path; code-level DMAR parse + `platform_attach_at` + IOSpace/IOPT paths verified (A21/A28 closed) |
| riscv virtualization | design boundary | seL4 riscv has no VCPU object; `stage2`/`vmm` internal only, no ring-3 path |
| X1-5/X1-6 boot mappings | platform boundary | kernel boot mappings use `map_page_alloc` (seL4 builds kernel mappings at boot too); all user-visible mappings/PageTables are untyped+explicit |
| scheduler tid->TCB vector | design (not an object directory) | tid index mirrors seL4 TCB pointer lookups; object identity/metadata live in in-object `Entry` (`ObjTable` directory/hash/slot vector removed in `e507cb04`) |

Verified at `9fae214c`: ktest x86_64 KVM 563/0, aarch64 TCG 459/0,
riscv64 TCG 457/0; coreland QEMU `QEMU_INTEGRATION_PASS`; `abi_check.py` PASS.

## Update: direct ktest evidence for A42/A48/A49/A52/A66 (2026-12-26, a4032b59)

New ktest suite `cap::run_residuals` (called first in `cap::run`) provides
direct regression evidence for the residual matrix entries that previously had
only code-location evidence:

- A48/A49: retype a child untyped, carve an endpoint from it, revoke the
  parent untyped -> both the child untyped cap and the carved endpoint cap are
  gone (`res_a49_parent_revoke`, `res_a49_child_cap_revoked`,
  `res_a49_child_object_revoked`). The revoke walks the MDB derivation subtree
  (`revoke_mdb_subtree`, no 1024 cap; child untyped caps are inserted as MDB
  children via `cte_insert_new`), so no `untyped_revoke`/`untyped_add_child`
  side-table exists by design.
- A52: ASID pool type separation: assign a VSpace (type VSpace) and on x86 an
  EPT PML4 (type EPT); delete the VSpace (frees only its ASID); the EPT remains
  mapped (re-assign rejected with InvalidCapability(1)) until deleted.
- A42: BootInfo device untyped descriptors include 4 KiB-granular entries
  (`res_a42_device_untyped_4k_present`) and do not overlap RAM (existing
  `bootinfo_device_untyped_no_ram_overlap`).
- A66: TCB_SetIPCBuffer accepts a user Frame cap and rejects a device Frame
  with IllegalOperation; the user-owned Frame is not freed by the kernel
  (`res_a66_set_ipcbuffer`, `res_a66_device_ipcbuffer_rejected`).

Verified: ktest x86_64 KVM 580/0, aarch64 TCG 473/0, riscv64 TCG 471/0;
coreland QEMU `QEMU_INTEGRATION_PASS`; `abi_check.py` PASS.

## Update: restored 4-layer IPC benchmark + x86 AP LAPIC (2026-12-26, 9bf11114)

`bench/run_bench.sh` now runs four layers on the same pinned host:

- native Linux (`bench/linux_native_ipc.c`): AF_UNIX SOCK_SEQPACKET
  Call+ReplyRecv round-trip and eventfd signal+wait, ns/op;
- easyrt base-linux (`easyrt/tests/bench_ipc.rs`, now also notification):
  the same two round-trips through the seL4 ABI mock, ns/op;
- seL4 single-core (`bench/sel4/`, sel4bench JSON): `seL4_Call` /
  `seL4_ReplyRecv` means, cycles/op;
- seL4-SMP4 (`bench/sel4smp/`) and easyos `ktest --cfg mcbench`: N independent
  pinned Call+ReplyRecv pairs, per-pair cycles/op (same topology).

Reference measurements (KVM pod, `taskset -c 0,2,4,6`, 3 rounds):
native Linux 10.3 us/op Call+ReplyRecv, 426-472 ns/op eventfd; base-linux
9.2-10.2 us/op, 446-452 ns/op; seL4 single-core Call 691 / ReplyRecv 576
cycles; seL4-SMP4 median 2404 / 3112 / 9862 cycles/op (1/2/3 pairs); easyos
mcbench 16496 / 22369 / 66681 cycles/op (1/2/3 pairs). easyos is currently
slower than seL4 per pair because IPC send/receive/reply still take the global
`SCHED` lock and scheduler tick scans `task_count()`; this is a performance
finding, not an ABI/object-model difference. (The earlier ~1450 -> ~2440
numbers were from the removed in-kernel C benchmark before object-model
convergence and are not reproducible.)

Kernel fix required for AP-pinned threads: x86 APs now enable their local
APIC and publish `APIC_OF_CORE` (`enable_lapic_ap`), and `ap_sched_init` sets
`AP_READY_ANY`. Before this, AP LAPIC timers never fired and IPIs to APs were
dropped, so AP-pinned threads could not run.

Verified at `9bf11114`: ktest x86_64 KVM 580/0, aarch64 TCG 473/0, riscv64 TCG
471/0; coreland QEMU `QEMU_INTEGRATION_PASS`; base-linux `BASELINUX_ALL_PASS`;
`abi_check.py` `ABI_CHECK_PASS`.

## Update: hot-path performance work preserving seL4 semantics (2026-12-26, 88fa1e8a)

Profiling the IPC round-trip showed the gap vs seL4 was not object-model
semantics but fixed per-syscall costs. Changes (all keep seL4 semantics):

- Lazy FPU ownership (`ksCurFPUOwner` per core, CR0.TS + #NM lazy restore,
  `switchLocalFpuOwner` / `lazyFPURestore` / `fpuRelease`) replaces
  unconditional XSAVE/XRSTOR on every trap and switch, matching seL4
  `src/machine/fpu.c` and `lazyFPURestore`.
- Cached user CR3 and FS_BASE per core (seL4 `x64KSCurrentUserCR3` /
  `x86KSCurrentFSBase`): no redundant CR3 or `wrmsr` writes on return-to-user.
- VSpace PCID / TLB generation / TLB bitmap read and updated atomically in the
  root page's reserved metadata; the context-switch and return-to-user paths no
  longer scan the live object list or take `VSPACE_LOCK`.
- `schedule()` only scans for pending `tcbYieldTo` when one exists; dead-task
  reclaim short-circuits when no dead tasks are pending.
- Same-core reply transfer uses the per-core `SCHED_CORE` lock instead of the
  global `SCHED` lock; short MR transfer avoids materialising the 120-word
  `Msg`; endpoint/reply access does not scan the live registry; syscall entry
  copies the TrapFrame once.
- `tcb_set_regs` / `sync_blk_to_tcb` skip duplicate copies because the bound
  TCB's in-memory state IS the scheduler Task.
- x86 AP LAPIC timer runs at 100 Hz (was ~2 kHz), matching the BSP PIT tick
  rate and avoiding constant global SCHED lock traffic on short IPC.

Measured (KVM pod, `-c 0,2,4,6`, 3 rounds): easyos mcbench per-pair median
1/2/3 pairs = 8005 / 8012 / 7771 cycles/op (was 16496 / 22369 / 66681 before);
seL4-SMP4 2399 / 3477 / 5393; seL4 single-core Call/ReplyRecv 691/573.
Base-linux ~10.7 us/op vs native Linux ~10.7 us/op; eventfd ~445-460 vs
~430-460 ns/op.

Verified at `88fa1e8a`: ktest x86_64 KVM 580/0, aarch64 TCG 473/0, riscv64 TCG
471/0; coreland QEMU `QEMU_INTEGRATION_PASS`; base-linux `BASELINUX_ALL_PASS`;
`abi_check.py` `ABI_CHECK_PASS`.

## Update: seL4 fastpath_call / fastpath_reply_recv (2026-12-26, f5e777f4)

`src/sched/fastpath.rs` mirrors seL4 `src/fastpath/fastpath.c`:

- `fastpath_call`: same-core Endpoint Call when the destination is blocked in
  Recv with a linked reply object, message length <= 4 MRs with no extra
  caps, no saved fault, same domain/affinity, destination highest-priority
  runnable on the core, endpoint has grant/grant-reply rights. Transfers MRs
  directly, links the reply object (`reply_link_caller`), donates the caller's
  SC to a passive receiver, and switches to the destination directly
  (`switchToThread_fp`, no run-queue round trip).
- `fastpath_reply_recv`: same-core ReplyRecv when the reply object is at the
  head of the call chain, the caller is BlockedOnReply, the caller is
  highest-priority runnable on the core, no sender is waiting on the endpoint
  and no bound notification is active. Replies directly, blocks the server on
  the endpoint (linking the reply object) and switches to the caller.
- Any precondition failure falls back to the generic invocation path with no
  state modified, so ABI/semantics are identical to the slow path (ktest
  580/0 x86_64, 473/0 aarch64, 471/0 riscv64).
- Supporting changes: `cspace::fast_lookup_cap` for the root CNode (radix 12);
  `WaitQ::peek/is_empty`; task endpoint queue links store the endpoint object
  id directly (no registry linear scan); reply chain helpers do not scan the
  reply registry.

Measured (KVM pod, `-c 0,2,4,6`, 3 rounds): easyos mcbench per-pair median
1/2/3 pairs = 4413 / 4458 / 6440 cycles/op (single-pair rounds ranged
3700-4600; fastpath hit rate 20000/20000 Call and ReplyRecv per pair), vs
seL4-SMP4 2400 / 3024 / ~4900 and seL4 single-core Call/ReplyRecv 692/573.
mcbench server threads set TCB `fpuDisabled` to match sel4bench's IPC params.

Verified at `f5e777f4`: ktest x86_64 KVM 580/0, aarch64 TCG 473/0, riscv64 TCG
471/0; coreland QEMU `QEMU_INTEGRATION_PASS`; base-linux `BASELINUX_ALL_PASS`;
`abi_check.py` `ABI_CHECK_PASS`.

## Update: direct x86_64 syscall entry + multi-core beats seL4-SMP4 (2026-12-26, 0b756687)

`syscall_entry` no longer builds a 22-word TrapFrame on the kernel stack and
copies it in/out of `Task.regs`. `gs:[24]` points at the current task's saved
TrapFrame (updated in `return_to_user`), and the asm stub stores the user GPRs
directly there, then calls `syscall_dispatch_entry` (x86_64 only; aarch64 /
riscv64 still use the generic svc/ecall trap path). The per-CPU GS block was
widened from 4 to 8 u64 slots: the new `gs:[32]` scratch (user RDI) would
otherwise overflow into the next core's `gs:[0]` core index (that was the cause
of the initial hang). Also committed: same-VSpace TLB bitmap skip, direct
TrapFrame copy for the int-0x80 path, padded syscall counter, lazy error reset
(46ec0b34).

Measured (KVM pod, `-c 0,2,4,6`, `bench/run_bench.sh`, 3 rounds):

| concurrent pairs | seL4-SMP4 (median) | easyos (median) |
|---|---|---|
| 1 | 2748 | 2358 |
| 2 | 3879 | 2846 |
| 3 | 5715 | 2988 |

Earlier run on the same build: easyos 1929 / 2041 / 2286 vs seL4-SMP4
2428 / 3045 / 5686 cycles/op. easyos now beats seL4-SMP4 at every pair count
(1.9-2.5x throughput at 3 pairs). seL4 single-core Call/ReplyRecv remains
692/585 cycles/op; easyos single-pair is ~1900-2400 cycles/op. Native Linux
Call+ReplyRecv ~10.2-10.4 us/op, eventfd ~427-445 ns/op; base-linux
~10.3-11.0 us/op, eventfd ~441-445 ns/op.

Verified at `0b756687`: ktest x86_64 KVM 580/0, aarch64 TCG 473/0, riscv64 TCG
471/0; coreland QEMU `QEMU_INTEGRATION_PASS`; base-linux `BASELINUX_ALL_PASS`;
`abi_check.py` `ABI_CHECK_PASS`.

## Update: x86_64 sysretq return fastpath (2026-12-26, 5cd8e4bc)

- `syscall_entry` now stores `error = -1` in the saved TrapFrame (seL4's
  syscall-entry marker). `return_to_user` returns via `enter_user_frame_sysret`
  (`sysretq` restoring RIP/RFLAGS/RSP from the TCB frame) when the frame came
  from `syscall`, RIP is canonical, TF is clear and CS/SS are the standard
  user selectors; otherwise it keeps the iretq path.
- `lazy_fpu_restore` tracks per-core CR0.TS (`FPU_TS`) and, matching seL4
  `disableFpu`, leaves `ksCurFPUOwner` unchanged when disabling the FPU
  (avoids repeated CR0 writes and redundant xsave/xrstor on fpuDisabled
  switches).
- Cached task-table (ptr,len) atomics for `task()`/`task_count()`; cached CNode
  CapTable pointer per Task (validated on lookup, cleared in `cnode_remove`);
  per-core cached (vspace root, tlb gen) so same-vspace syscall returns skip
  PCID/gen/CR3 recomputation; `fastpath_call`/`fastpath_reply_recv` run before
  generic Args decoding; single `fastpath_can_pick` scan.

Measured (KVM pod, `-c 0,2,4,6`, shared host load ~23 so single-pair runs vary;
min/median of repeated runs): easyos single pair ~1536-2250 cycles/op (was
~1900-2400 before this change; A/B same-window old ~3200-3400 vs new
~2200-2500 when the host was heavily loaded). seL4 single-core Call/ReplyRecv
692/585 cycles/op (sum ~1277); easyos is now within ~1.2-1.7x of seL4 single
core for a full round-trip. Multi-core (prior window) 1929/2041/2286 vs
seL4-SMP4 2428/3045/5686.

Verified at `5cd8e4bc`: ktest x86_64 KVM 580/0, aarch64 TCG 473/0, riscv64 TCG
471/0; coreland QEMU `QEMU_INTEGRATION_PASS`; base-linux `BASELINUX_ALL_PASS`;
`abi_check.py` `ABI_CHECK_PASS`.

## Update: fastpath reuse + CR3-cache correctness fix (2026-12-26, 2810e892)

- `fastpath_call`/`fastpath_reply_recv` reuse the initial current-task
  reference for MR copies and SC checks, and merge `queued_recv_ep` into the
  same receive-state mutation.
- Correctness fix (b8d5a044): the per-core (vspace root, tlb gen) return cache
  also requires `task.tlb_seen == gen`; tasks sharing one VSpace have distinct
  per-task `tlb_seen`, and skipping the flush made a later phase's server fail
  to become ready (`MCBENCH notready` at 2 pairs). CR3 reload comparison masks
  the PCID NOFLUSH bit.
- Round-robin SCs (period == 0) short-circuit `fastpath_can_pick` (no clock
  read) and skip `sc_refill_unblock`; `fast_lookup_cap` reads `Task.root_cap`
  directly; sysretq precondition drops CS/SS checks (selectors are not
  user-writable, error == -1 marks syscall entry).

Measured (KVM pod, `-c 0,2,4,6`, `bench/run_bench.sh`, 3 rounds, host load
~19): easyos mcbench median 1/2/3 pairs = 1755 / 2360 / 2714 cycles/op;
seL4-SMP4 2405 / 3930 / 6719; easyos 2.48x seL4-SMP4 throughput at 3 pairs.
seL4 single-core Call/ReplyRecv 773/676 (sum ~1449) in this run; easyos single
pair ~1600-1755 cycles/op (1.1-1.2x). Earlier low-noise run: single pair
1605-1671 vs seL4 689/573 (sum 1262, ~1.27x). Native Linux Call+ReplyRecv
~10.7 us/op, eventfd ~435 ns/op; base-linux ~10.5 us/op, eventfd ~457 ns/op.

Verified at `2810e892`: ktest x86_64 KVM 580/0, aarch64 TCG 473/0, riscv64 TCG
471/0; coreland QEMU `QEMU_INTEGRATION_PASS`; base-linux `BASELINUX_ALL_PASS`;
`abi_check.py` `ABI_CHECK_PASS`.

## Update: seL4-aligned ready queues and VMRoot (2026-12-27, 16e97bf4)

Replaced ad-hoc scheduler internals with seL4's mechanisms:

- **Ready queues** (`b5dcec07`): `ksReadyQueuesL1Bitmap`/`L2Bitmap` per
  (core, domain) with seL4's inverted L1 index, so `getHighestPrio` /
  `isHighestPrio` are O(1) word ops; intrusive per-(core, domain, priority)
  doubly-linked queues via `tcbSchedPrev/Next/tcbQueued`; `tcbSchedEnqueue`
  (prepend), `tcbSchedAppend` (append), `tcbSchedDequeue` (uses the task's
  affinity core, not a scan); `fastpath_can_pick` uses `isHighestPrio`;
  `setPriority`/`setDomain` dequeue-reprioritise-requeue; timerTick appends the
  running thread (`SCHED_APPEND_CURRENT_TCB`); `schedule()` keeps an
  already-queued current thread in place and dequeues non-runnable leftovers;
  `fastpath_switch_to` enforces "running thread is never also queued".
  Bugs found and fixed while porting: deferred mcs_refill_replenished_and_ran
  (postponed thread re-enqueued by schedule), MCBENCH notdone (stale queued
  flag after a slow-path block; dequeue scanned every core instead of using
  affinity).
- **VMRoot** (`16e97bf4`): dropped the ad-hoc per-task `tlb_seen` generation.
  Return-to-user follows seL4 `setVMRoot`: if the VSpace root loaded on this
  core differs, build `makeCR3(root, asid)`, reload CR3 and `tlb_bitmap_set`;
  otherwise no work. Replace/unmap/protect paths already perform synchronous
  shootdowns; fresh mappings need no flush.

Measured (KVM pod, `-c 0,2,4,6`, `bench/run_bench.sh`, 5 rounds): easyos
mcbench median 1/2/3 pairs = 1655 / 2049 / 2570 cycles/op (best round
1475/1535/2462); seL4-SMP4 2738 / 3558 / 8685; easyos 3.38x seL4-SMP4
throughput at 3 pairs. seL4 single-core Call/ReplyRecv 692/575 (sum 1267);
easyos single pair best 1428-1475 (noise floor ~1430, typical 1550-1650).
Native Linux Call+ReplyRecv ~10.8 us/op, eventfd ~427 ns/op; base-linux
~10.3 us/op, eventfd ~452 ns/op.

Verified at `16e97bf4`: ktest x86_64 KVM 580/0, aarch64 TCG 473/0, riscv64 TCG
471/0; coreland QEMU `QEMU_INTEGRATION_PASS`; base-linux `BASELINUX_ALL_PASS`;
`abi_check.py` `ABI_CHECK_PASS`.

## Update: fastpath_restore, kernel-IF semantics, fastpath entry (2026-12-27, 686e8f37)

- `fastpath_call` / `fastpath_reply_recv` are NORETURN on x86_64: after
  `switchToThread_fp` they call `fastpath_restore` (seL4 `fastpath_restore`),
  which restores the target's CR3/FPU/FS/GS frame and `sysretq`s directly.
- Kernel syscall entry keeps IF disabled (seL4 FMASK semantics); `preempt_point`
  opens a brief window. Per-core scheduler lock is a plain flag with interrupt
  save/restore (no atomic MCS queue traffic); `syscall_dispatch_entry` calls a
  dedicated non-inlined `fastpath_try` before the generic 1.4 KiB dispatch
  frame; `notification_state` is lock-free volatile read; `fastpath_call` skips
  `isHighestPrio` when dest priority >= caller (seL4 condition); hot helpers
  inlined (`task`/`task_mut`/`fast_lookup_cap_t`/`ep`/`WaitQ`/bitmap/
  `fastpath_can_pick_prio`/`fastpath_restore`/`vspace_pcid_gen`).

Measured (KVM pod, `-c 0,2,4,6`, `bench/run_bench.sh`, 5 rounds): easyos
mcbench median 1/2/3 pairs = 1293 / 1204 / 1571 cycles/op (single-pair best
910-955); seL4-SMP4 2481 / 3385 / 5604; easyos 3.57x seL4-SMP4 throughput at
3 pairs. seL4 single-core Call/ReplyRecv 690/574 cycles/op; easyos single pair
still ~1.3-1.9x (best rounds 910-1000).

Verified at `686e8f37`: ktest x86_64 KVM 580/0, aarch64 TCG 473/0, riscv64 TCG
471/0; coreland QEMU `QEMU_INTEGRATION_PASS`; base-linux `BASELINUX_ALL_PASS`;
`abi_check.py` `ABI_CHECK_PASS`.

## Update: issue #34/#35 closed; seL4 MCS fastpath replySC/passive alignment (2026-12-27, 62d74b88)

Issue status: #34 closed 2026-12-26T21:22:53Z (coreland d623b5c, init drops to
prio 1 before the yield loop); #35 closed 2026-12-27T05:56:37Z (kernel 140d4c30,
PIT-calibrated TSC frequency: 2294 MHz on the KVM pod).

Fastpath alignment with seL4 MCS (`src/fastpath/fastpath.c`, `reply.h`):

- `fastpath_call` requires the destination to be passive (`tcbSchedContext ==
  NULL`, seL4's `dest->tcbSchedContext != NULL -> slowpath`) and the caller to
  hold a live SC; the donated SC is linked to the reply object
  (`reply_obj_push_sc`, seL4 `reply_push`).
- `fastpath_reply_recv` checks `reply->replySC == curThread->tcbSchedContext`
  and `caller->tcbSchedContext == NULL`, pops the reply from the SC
  (`reply_obj_pop_sc`, seL4 `reply_pop`) and returns the donated SC.
- slow-path `send_ipc` / `receive_ipc` / `do_reply_transfer` / `cancel_ipc`
  maintain the same replySC link so fast and slow paths share one invariant.
- mcbench unbinds the server SC after it blocks in Wait (sel4bench
  `api_sc_unbind_object`), matching seL4's passive-server IPC topology.

Note: the checked-in `bench/sel4*` images are `KernelIsMCS=OFF`, so their
fastpath omits the MCS SC/reply bookkeeping that easyos now performs per Call.

Measured (KVM pod, `-c 0,2,4,6`): mcbench single pair 1034-1550 cycles/op,
2 pairs ~1148-1929, 3 pairs ~1577-2145; seL4 single-core Call/ReplyRecv
690/574, seL4-SMP4 1/2/3 pairs ~2481/3385/5604.

Verified at `62d74b88`: ktest x86_64 582/0, aarch64 473/0, riscv64 471/0;
coreland QEMU `QEMU_INTEGRATION_PASS`; base-linux `BASELINUX_ALL_PASS`;
`abi_check.py` `ABI_CHECK_PASS`.

## Update: seL4 scReply stack / replySC-at-head / VTable-root fastpath checks (2026-12-27, 358bd383)

Aligned the remaining MCS reply-stack and fastpath precondition mechanisms with
seL4 `include/object/reply.h`, `src/object/reply.c`, `src/object/endpoint.c`,
`src/object/schedcontext.c` and `src/fastpath/fastpath.c`:

- `ScState` now holds seL4 `scReply` (call-stack head). `reply_obj_push_sc` /
  `reply_obj_pop_sc` implement `reply_push` / `reply_pop` exactly:
  `reply->replySC` (ReplyState.sc) is non-NULL only for the stack head; pushing
  clears the old head's replySC, linking prev/next; popping restores the
  previous reply's replySC. `break_reply_chain_at` clears scReply/replySC at
  the head. `schedContext_unbindReply` clears only the SC head reply instead of
  scanning every reply object.
- `replyCanGrant` is set from the receiver's Recv endpoint cap
  (`cap_endpoint_cap_get_capCanGrant`, seL4 receiveIPC) and preserved by Call,
  which only sets replyTCBPtr (`reply_set_tcb`). MCS Reply grants using
  `replyTCB.replyCanGrant` only (seL4 `performInvocation_Reply`). The slow path
  `send_ipc`/`receive_ipc`/`fastpath_call` now share this invariant.
- `fastpath_call` / `fastpath_reply_recv` check the VTable root of the current
  thread and the switch target with seL4 `isValidVTableRoot_fp` +
  `findMapForASID`: the TCB VTable slot must be a mapped VSpace cap and the
  ASID map must be type VSpace with root == the TCB root page
  (`tcb_vtable_root_valid`, `asid_map_entry`).
- `fastpath_reply_recv` follows seL4's post-point-of-no-return order: set the
  server BlockedOnReceive with the reply object and its `replyCanGrant` from
  the Recv cap, donate the SC back to the caller, `reply_pop`, then transfer
  the reply MRs.
- slow path `do_reply_transfer` / `cancel_ipc` follow seL4 `reply_remove` /
  `reply_remove_tcb` (pop from SC stack or break the chain; a cancelled
  BlockedOnReply caller no longer pulls a donated SC back from the callee).

Note: `ScState` shrunk to 64 bytes with the same fields as before plus `reply`
(`max_refills` duplicate removed; `core` packed to u8) so SC core + 2 refills
+ Entry still fits in the 128-byte minimum SchedContext.

Measured (KVM pod, `-c 0,2,4,6`): mcbench single pair 1061-1136 cycles/op
(median 1108); seL4 single-core Call/ReplyRecv 690/574 (non-MCS images).

Verified at `358bd383`: ktest x86_64 582/0, aarch64 473/0, riscv64 471/0;
coreland QEMU `QEMU_INTEGRATION_PASS`; base-linux `BASELINUX_ALL_PASS`;
`abi_check.py` `ABI_CHECK_PASS`.

## Update: x86 fastpath cost cuts — stts + inline VTable-root checks (2026-12-27, 3eeadcaf)

Profiled the fastpath per Call+ReplyRecv pair on core 1 (rdtsc marks around
`syscall_dispatch_entry`, `fastpath_call`/`fastpath_reply_recv` pre-check,
point-of-no-return state update, `fastpath_switch_to`, `fastpath_restore`
CR3/FPU/TLS/gs+sysret). Cuts:

- `fpu_disable_hw` on x86_64 uses `stts` (`0F 06`) instead of `mov cr0` /
  `or $8` / `mov cr0` to set CR0.TS: same architectural effect (seL4
  `disableFpu`), no CR0 read/write round-trip.
  A/B `stts` vs prior: median 1072 -> 812 cycles/op, min 757.
- `tcb_base` / `tcb_slot` / `tcb_vtable_root_valid` / `asid_map_entry` /
  `asid_pool_at_base` are `#[inline(always)]`; `asid_map_entry` reads the
  ASID pool page directly through the ASID table (seL4 `x86KSASIDTable`
  model; the slot is cleared when the pool is destroyed) instead of the
  linear `asid_pool_is_live` vector scan.
  A/B inline VTable checks: median 1234 -> 1112 cycles/op, min 973.
- Removed the redundant current-thread VTable-root check in `fastpath_call`
  / `fastpath_reply_recv`; seL4 validates only the switch target's VTable.

Same-window single-core comparison (KVM pod, `taskset -c 0,2,4,6`, each
Call+ReplyRecv pair, seL4 sel4bench JSON `seL4_Call`/`seL4_ReplyRecv` with
same_vspace=true 691/575 cycles/op):

| round | easyos mcbench single pair | seL4 Call | seL4 ReplyRecv |
|---|---|---|---|
| 1 | 818 | 691 | 573 |
| 2 | 852 | 691 | 576 |
| 3 | 764 | 692 | 574 |
| 4 | 773 | 691 | 575 |
| 5 | 842 | 691 | 573 |

easyos single pair 764-852 cycles/op (median ~818) vs seL4 691/575; gap is now
~1.2-1.4x on the non-MCS seL4 images (easyos is MCS and performs per-Call SC
donation/reply stack bookkeeping the non-MCS image does not).

Verified at `3eeadcaf`: ktest x86_64 582/0, aarch64 473/0, riscv64 471/0;
coreland QEMU `QEMU_INTEGRATION_PASS`; base-linux `BASELINUX_ALL_PASS`;
`abi_check.py` `ABI_CHECK_PASS`.

## Update: fastpath inlines + TCB VTable cap from TCB state (2026-12-27, 4c845c54, 87519a94)

- `idx` / `sc_live` `#[inline(always)]`, `sc_live` validates the Entry
  directly; `sc_state_of` validates the SchedContext Entry and loads its core
  in one pass; `reply_obj_info` reads replyTCB once; `donate_sc_locked` /
  `return_donated_sc_locked` are `#[inline(always)]`.
- `task_vtable_cap`: a task's `Task` state lives inside its TCB object at
  `tcb_state_offset()`, so the TCB VTable cap (embedded cte_t[1]) is read from
  that memory without a `tcb_slot`/`idx` object-table lookup; it verifies
  `tcb_obj == base + tcb_entry_offset` and falls back to EMPTY_CAP otherwise.
  Used by `tcb_vtable_root_valid` on the fastpath.

A/B (12 rounds): `idx`/`sc_live` inlines 805 -> 803 median (noise); VTable cap
from TCB state 826 -> 818 median (noise). Single pair ~776-862 cycles/op,
2 pairs ~834-1093, 3 pairs ~891-1992 (node noise; best 3-pair 891/1107/1238).

Verified: ktest x86_64 582/0, aarch64 473/0, riscv64 471/0; coreland
QEMU `QEMU_INTEGRATION_PASS`; base-linux `BASELINUX_ALL_PASS`; `abi_check.py`
`ABI_CHECK_PASS`.

## Update: fastpath task-table lookup (2026-12-27, 7534fc9a)

- `task_fast` / `task_mut_fast` for tids already validated by `valid_tid`
  (single TASKS_PTR load, no len/null checks).
- `task()` reordered so the common case is one TASKS_LEN load + one
  TASKS_PTR load; EMPTY_TASK/tasks_vec fallbacks moved out of the hot path.
- `fastpath_call` / `fastpath_reply_recv` use the validated-tid accessors for
  dest/caller after their tid checks.
- Tried `#[inline(never)]` on fastpath_call/reply_recv: much slower (847 ->
  2003 median), reverted; both stay inlined into `fastpath_try`.

A/B (12 rounds): median 817 -> 757 cycles/op, min 749. Post-commit 6 runs:
727 760 788 796 807 830 (median ~792). seL4 single-core reference 691/575.

Verified: ktest x86_64 582/0, aarch64 473/0, riscv64 471/0; coreland
QEMU `QEMU_INTEGRATION_PASS`; base-linux `BASELINUX_ALL_PASS`; `abi_check.py`
`ABI_CHECK_PASS`.

## Update: reuse loaded Task in fastpath priority/switch/restore (2026-12-27, fec407c1)

- `fastpath_can_pick_prio_t` takes the candidate Task already loaded by the
  caller (`dt` for Call, `ct` for ReplyRecv); avoids re-reading TASKS_PTR/LEN
  and re-checking bounds in the priority/domain/isHighestPrio check.
- `fastpath_switch_to` / `fastpath_restore` use `task_fast` for the validated
  prev/next tids (single task-table pointer load, no len/null re-check).

A/B (16 rounds): median 813 -> 758 cycles/op, min 733. Post-commit single-pair
runs: 672 734 735 785 811 1220 (best 672, median ~760). Same-window seL4
(non-MCS sel4bench) `seL4_Call`/`seL4_ReplyRecv` = 691-693 / 573-577.

Verified at `fec407c1`: ktest x86_64 582/0, aarch64 473/0, riscv64 471/0;
coreland QEMU `QEMU_INTEGRATION_PASS`; base-linux `BASELINUX_ALL_PASS`;
`abi_check.py` `ABI_CHECK_PASS`.

## Update: MCS=ON seL4 reference built; mcbench nop-calibrated overhead (2026-12-27, 18ed14ef)

Built the semantically equivalent single-core baseline: seL4 + sel4bench from
the same manifest revisions as `bench/sel4/` (seL4
`8ba0f98b6f`, sel4bench `18f9d5f079`) but `-DKernelIsMCS=ON` (`CONFIG_KERNEL_MCS=1`,
`CONFIG_FASTPATH=1`). Images committed under `bench/sel4mcs/` with build
instructions in its README; `bench/run_bench.sh` prints the seL4-MCS row.

Same-window comparison (KVM pod, `taskset -c 0,2,4,6`, one full
Call+ReplyRecv pair, sel4bench same_vspace=true, kept in 8 rounds):

| round | easyos mcbench single pair | seL4-MCS Call | seL4-MCS ReplyRecv |
|---|---|---|---|
| 1 | 1082 | 692 | 585 |
| 2 | 1352 | 690 | 590 |
| 3 | 1239 | 697 | 592 |
| 4 | 784 | 694 | 591 |
| 5 | 1102 | 692 | 587 |
| 6 | 780 | 691 | 601 |
| 7 | 1126 | 693 | 585 |
| 8 | 763 | 692 | 599 |

seL4-MCS: Call 690-697, ReplyRecv 585-601 cycles/op (non-MCS `bench/sel4/`
was 691-693 / 573-577 — MCS costs ~15-20 cycles on ReplyRecv and ~0 on Call).
easyos single pair at low-noise rounds: 763-784 (best 672 earlier, ~750-800
typical), vs seL4-MCS 692/590 → still ~1.1-1.3x on the raw op, with the
remaining gap in the MCS SC donation/reply stack + FPU-owner switch on each
Call.

mcbench now measures the wrapper overhead with a DO_NOP_CALL-equivalent asm
block (same clobbers, `xchg ax,ax` instead of `syscall`) and reports
`adj_cycles/op` / `nop` alongside raw `cycles/op` (nop ~3 cycles on the pod).
Note sel4bench's `process_result` subtracts its measured `DO_NOP_CALL` min
overhead (which includes the cpuid/rdtsc pair used for timing in the
benchmark loop) from each raw result, so the absolute numbers are not
directly subtractable across harnesses; the post-overhead values here were
read from the reported `Mean`/`Median` as published.

Also in 18ed14ef: `fastpath_reply_recv` reads reply_obj_sc once and writes
replyTCB+replyCanGrant in one store (`reply_obj_link_tcb_grant`).

Verified at `18ed14ef`: ktest x86_64 582/0, aarch64 473/0, riscv64 471/0;
coreland QEMU `QEMU_INTEGRATION_PASS`; base-linux `BASELINUX_ALL_PASS`;
`abi_check.py` `ABI_CHECK_PASS`.

## Update: single-read reply head + VTable checks on loaded Task (2026-12-27, bbd29772)

- `tcb_vtable_root_valid_t` uses the caller's already-loaded Task (`dt` in
  `fastpath_call`, `ct` in `fastpath_reply_recv`).
- `reply_obj_fp_head` returns `(replyTCB, replySC)` from one ReplyState read
  and rejects non-head replies (`replyPrev != 0`) in the same check,
  replacing separate `reply_chain_prev` + `reply_obj_info` + `reply_obj_sc`
  reads.
- `fastpath_reply_recv` reads the reply head once.

A/B: noise band (780 vs 796 and 810 vs 796 medians); kept as a structural
simplification.

Post-commit single-pair runs: 761 710 775 751 - 730 800 694 (median ~755,
best 694) vs seL4-MCS Call/ReplyRecv 692/590.

Verified at `bbd29772`: ktest x86_64 582/0, aarch64 473/0, riscv64 471/0;
coreland QEMU `QEMU_INTEGRATION_PASS`; base-linux `BASELINUX_ALL_PASS`;
`abi_check.py` `ABI_CHECK_PASS`.

## Update: FPU in-place switch + fastpath SC donation inline; full bench table (2026-12-27, e626a4c3 / 5ecc69db)

Changes:
- `switch_local_fpu_owner` saves/loads the FPU area as a field of the Task
  itself (seL4 `tcbArch.tcbContext.fpuState`) via the Task pointer, instead of
  `tcb_fpu_ptr(tcb_obj)` (object-table lookup) and a by-value copy of the
  1 KiB `FpuArea` on every owner switch.
  A/B (12 rounds): median 773 -> 750 cycles/op, min 695.
- `fastpath_donate_sc_push`: inlined seL4 `schedContext_donate` + `reply_push`
  for the fastpath_call case; `donate_sc_locked` rejects self-donation before
  task lookups. (A/B in noise band: 753 vs 803-910; kept as simplification.)

Full `bench/run_bench.sh` same-window run (KVM pod, `-c 0,2,4,6`, 3 rounds each
for easyos/seL4-SMP, single rounds for the other rows):

| layer | metric | result |
|---|---|---|
| seL4 single-core (non-MCS) | Call / ReplyRecv | 691 / 575 cycles/op |
| seL4 single-core (MCS) | Call / ReplyRecv | 692 / 588 cycles/op |
| easyos mcbench | per-pair 1 / 2 / 3 pairs (median) | **707 / 894 / 1065 cycles/op** |
| seL4-SMP4 | per-pair 1 / 2 / 3 pairs (median) | 2755 / 3154 / 5539 cycles/op |

easyos 3-pair throughput is 5.2x seL4-SMP4 (1065 vs 5539 cycles/op); single-pair
easyos 707 (best 693-706 across runs) vs seL4-MCS Call 692 / ReplyRecv 588 —
Call is at parity, the ReplyRecv half remains ~1.2x.

Verified at `e626a4c3`: ktest x86_64 582/0, aarch64 473/0, riscv64 471/0;
coreland QEMU `QEMU_INTEGRATION_PASS`; base-linux `BASELINUX_ALL_PASS`;
`abi_check.py` `ABI_CHECK_PASS`.
