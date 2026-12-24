# sel4-align 全量复核：`669ba5f`（相对上游 seL4 `6afa59f`）

本文件是 easy-os-kernel `sel4-align` 在 `669ba5f`（含新提交 `963669f` 的 object 内存模型收敛与 MCS/lifecycle ktest）上的**新一轮从零静态审计**结果。只列**当前仍未对齐的项**；前几轮已关闭的项不再重复（历史记录见同分支 `docs/sel4-align-fix-plan.md`）。

- 审计基线：`easy-os-kernel` `669ba5f4` vs `sel4` `6afa59f`。
- 参考配置（与 ktest 一致）：`MCS=y SMP=y IOMMU=y DEBUG_BUILD=y PRINTING=y SET_TLS_BASE_SELF=y VTX=y X86_64_VTX_64BIT_GUESTS=y ARM_HYPERVISOR=y`；`HW_DEBUG=n ALLOW_SMC_CALLS=n ARM_SMMU=n TK1_SMMU=n BENCHMARKS=n DANGEROUS=n`；`NUM_DOMAINS=16 NUM_DOMAIN_SCHEDULES=16 MAX_NUM_BOOTINFO_UNTYPED_CAPS=230 ROOT_CNODE_SIZE_BITS=12`。
- 方法：逐文件/逐函数对照 seL4 源码与 libsel4 XML/生成头；**只做静态审计，未运行 ktest，未修改内核代码**。
- 修复约束：每一项只给**一个**与 seL4 对齐的修法，不提供 easyos 私有语义替代；任何后续内核改动必须通过 `bash ktest/build.sh x86_64|aarch64|riscv64`，提交身份 `easyos <easyos@localhost>`，通过代理 `https_proxy=http://mihomo.infra.svc.cluster.local:7890` 推送，且保持工作区干净。
- 计数：**P0 6 项，P1 20 项，P2 18 项，P3 6 项；另 §4 为已确认的 easyos 刻意扩展/简化（不是本轮修复项），§5 为测试覆盖缺口（含逐条验收用例要求）。**

---

## 0. 新提交 `963669f` 复核结论

`963669f` 把 PageTable/EPT/IOPT/VCPU 的对象页纳入 untyped 对象模型并增加 ktest，方向正确，但引入了两处必须随本清单一起修的问题：

1. `destroy(EptPml4)` 现在会遍历并 `pmm::free_frame` 所有子表（本文件 D25）；显式由 `EptPdpt/EptPd/EptPt` 对象拥有的表页可能仍被 live cap 持有，提前释放会造成 use-after-free。
2. `IosSpace` 路径仍存在 double free（D26，与 `963669f` 之前相同，当前未被新测试捕获）。
3. `stage2.rs destroy_root_children`（aarch64/riscv）同样释放所有孩子表；这两架构当前没有显式二级表对象 cap，因此风险低于 x86，但应确保未来若暴露表对象 cap 时不沿用该释放策略。

除此之外，`963669f` 未改变本清单其余条目的结论。

---

## 1. P0 —— ABI / 权限 / 安全

### D1. aarch64 invocation label 编号与参考配置 seL4 不一致
- **位置**：`abi/src/abi_invocation.rs:94-116`
- **现状**：easyos `ARMPAGEMAP=48`、`ARMPAGEUNMAP=49`、`ARMPAGECLEAN_DATA=51`…`ARMVCPUSETTCB=58`…`ARMIRQISSUEIRQHANDLERTRIGGERCORE=64`，等于按 `TK1_SMMU=y` 的数表但省略了 46/47/50 三个常量。
- **seL4 行为**：`object-api-arch.xml` 中 `ARMIOPageTableMap/Unmap`、`ARMPageMapIO` 都带 `<condition><config var="CONFIG_TK1_SMMU"/></condition>`；参考配置 `TK1_SMMU=n` 下编号为 base 1..38 → sel4_arch 39..43（VSpace cache ×4 + `ARMSMCCall`）→ arch 44 `ARMPageTableMap`、45 `Unmap`、46 `ARMPageMap`、47 `Unmap`、48..52 cache/GetAddress、53 `ASIDControlMakePool`、54 `ASIDPoolAssign`、55 `VCPUSetTCB`、56 `VCPUInjectIRQ`、57 `ReadReg`、58 `WriteReg`、59 `AckVPPI`、60 `IRQIssueIRQHandlerTrigger`、61 `IRQIssueIRQHandlerTriggerCore`。easyos 整体偏移 +2/+3。
- **影响**：按参考配置编出的 libsel4 / easyrt 调用 ARM Page/VCPU/IRQ invocation 时全部落到错误 label。
- **唯一修法**：按参考配置（`TK1_SMMU=n`）重排 46..61（删除不存在的 TK1 项对应编号空洞）；`abi_check.py` 对 aarch64 编号全表校验（见 §5）。
- **测试缺口**：`easyrt/tests/abi_check.py` 只抽查 `ASIDPoolAssign`，未覆盖 46..64 全表。

### D2. `do_ipc_transfer` 传权未做 seL4 `deriveCap` 校验
- **位置**：`src/sched/ipc.rs:296-303`
- **现状**：使用 `cspace::derive_cap`（不做 capability 合法性/可派生性校验）。
- **seL4 行为**：`deriveCap`：有 children 的 untyped → `EXCEPTION_REVOKE_FIRST`（停止传权）；未映射 PageTable/VSpace → null；zombie / IRQControl → null；只有返回 null cap 才 `break` 停止 extra caps 传递。
- **影响**：本应被 seL4 拒绝的 cap 被安装给接收方，权限/类型非法传递。
- **唯一修法**：改用 `derive_cap_checked`；对 null 结果按 seL4 `break`（RevokeFirst 按错误路径停止）。
- **测试缺口**：ktest 未覆盖向 endpoint Send 一个未映射 PageTable / 有子 untyped 的 extra cap。

### D3. TCB 嵌入式槽与任务根 cap 不参与 derive/revoke/引用计数
- **位置**：`src/syscall.rs`（`Configure`/`SetSpace`/`SetIPCBuffer`/`SetTimeoutEndpoint`/`SetSchedParams`）、`src/sched/task.rs`、`src/object/lifecycle.rs`
- **现状**：直接把 extra cap / `task.ipcbuf_cap` / `fault_cap` / `timeout_cap` / `tcb_slots` 复制进 TCB/task，不 `derive_cap`（复用原 `cap.id`），不登记 MDB；`revoke_cap_subtree` / `revoke_object_everywhere` / `any_cap_to` 只扫描 task 的 CapTable 与独立 CNode 表，不扫描 `tcb_slots` 与 task 根 cap。
- **seL4 行为**：TCB 的 embedded caps（IPC buffer、cRoot、vRoot、timeout endpoint、fault handler 等）由 `deriveCap` 产生独立 capability 并经 CNode slot 管理/可 revoke；删除 CNode cap 后对象仍由 TCB 内 cap 引用。
- **影响**：同一 `cap.id` 同时出现在用户 CNode 与 TCB 嵌入槽时按 id revoke 会误删/漏删；用户删除最后一个 CNode Frame cap 时 `any_cap_to` 看不到 TCB 内副本导致 `destroy` 释放 Frame，而 TCB 仍持悬空 `ipcbuf_cap`；嵌入槽 cap 永远不被 revoke/统计。
- **唯一修法**：为每个嵌入式槽 derive 出独立 cap（新 id、parent 链），并让 `any_cap_to` / `revoke_*` 覆盖 `tcb_slots` 与 Task 根 cap。
- **测试缺口**：ktest 未覆盖 revoke 含 TCB embedded IPC buffer cap / 删除用户侧最后一份 Frame cap 后 TCB 仍可用。

### D4. Frame finalise 不解除映射，deferred free 可永久泄漏
- **位置**：`src/object/lifecycle.rs:355-370`
- **现状**：`frame_refs > 0` 时只 `defer_free_frame`，不 unmap；`frame_id_by_phys` 只查 live Frame，Frame 已 dead 后任何 unmap 路径都不会再减 refcount。
- **seL4 行为**：`Arch_finaliseCap(cap_frame_cap)` 按 cap 记录的 ASID/VA 调用 `unmapPage` 立即撤销该 Frame 的全部映射，再处理释放。
- **影响**：无 cap 的 Frame 仍可被用户页表访问（权限泄漏）；延迟页无法回收导致帧泄漏。
- **唯一修法**：finalise Frame 时按 `cap.map_type/mapped_asid/mapped_vaddr` 分别从 VSpace/EPT/IOMMU 解除映射，再按引用释放。
- **测试缺口**：ktest 未覆盖删除最后一个 mapped Frame cap 后 `Page_Unmap`/再次访问 fault 与内存计数。

### D5. x86 EPT 权限生成错误（VMKernelOnly 仍可读、X 按 Read 推导）
- **位置**：`src/syscall.rs` `INV_X86PAGEMAPEPT`；`src/arch/x86_64/ept.rs:123-127`
- **现状**：`map_attr` 强制 `| EPT_R`；X 仅在 rights 与 cap 都含 Read 时设置。
- **seL4 行为**：`makeEPTPTE`/`makeEPTPDELargePage`：`vm_rights == VMKernelOnly` 返回 invalid PTE（不映射）；否则 `read=1`、`write=WritableFromVMRights`、`execute=1`（与 Read 无关）。
- **影响**：无 Read 权限的 Frame 仍可建可读 EPT；只读映射在 easyos 中不可执行，guest fault 行为偏离 seL4。
- **唯一修法**：按 seL4 `makeEPTPTE/makeEPTPDELargePage` 生成叶项，`VMKernelOnly` 返回 invalid 不安装。
- **测试缺口**：ktest 未覆盖 kernel-only / read-only EPT 映射的读/写/执行权限位。

### D6. untyped 子块未计入父对象，父 untyped 可再次从偏移 0 覆盖；缺 `setUntypedCapAsFull`
- **位置**：`src/syscall.rs:820` 附近；`src/object/untyped.rs`
- **现状**：`if new_type != OT_UNTYPED { untyped_add_child(...) }`；未实现 `setUntypedCapAsFull`。
- **seL4 行为**：`cteInsert → setUntypedCapAsFull`：从 untyped 复制/铸出同区同块大小 child untyped 时把父 cap `freeIndex` 置满；`ensureNoChildren` 能看到该子树；父 untyped 的 Copy/Mint 报 `RevokeFirst`。
- **影响**：创建 child untyped 后父 untyped 仍 `has_children=false`；下一次从父 retype 会 `reset=true/free_index=0` 从偏移 0 重新分配，覆盖已存在的 child untyped 区域。
- **唯一修法**：child untyped 也计入父 children；实现 `set_untyped_cap_as_full` 并在所有 copy/mint 插入路径调用；`ensureNoChildren` 用统一 MDB 子树判定。
- **测试缺口**：ktest 未覆盖 untyped → child untyped → 父 untyped 再次 retype 的覆盖检测，以及父 untyped Copy 返回 RevokeFirst。

---

## 2. P1 —— 用户态可观察语义 / MCS / IPC / 虚拟化

### D7. round-robin SC 无法捐赠，接收方已有 SC 判断错误
- **位置**：`src/sched/ipc.rs:754-759`（`donate_sc_locked`）
- **现状**：开头 `if ct.sc_period == 0 { return false; }`；用 `rt.sc_period != 0 || rt.sc_donated_from >= 0` 判断接收方是否已有 SC。
- **seL4 行为**：以 `tcb->tcbSchedContext != NULL` 判断有无 SC；round-robin 以 `period==0` 表示但仍可捐赠；接收方只要已有 SC（含 round-robin）就不能再被捐赠。
- **影响**：round-robin SC 的 Call/fault 不捐赠（seL4 会捐）；接收方持 round-robin SC 时被误判为无 SC，两个 SC 对象 `scTcb` 指向同一 TCB。
- **唯一修法**：以 `sc_obj != 0 && sc_live(sc_obj)` 判断捐赠者；接收方用 `sc_obj == 0`（并保留 `sc_donated_from < 0` 保护），不看 `period`。
- **测试缺口**：ktest 未覆盖 round-robin SC 捐赠与“接收方已有 round-robin SC 时不被覆盖”。

### D8. `TCB_SetSchedParams` 传 null SC 未解绑旧 SC
- **位置**：`src/syscall.rs` `INV_TCBSETSCHEDPARAMS`
- **现状**：`sc_cap.is_null()` 分支仅检查 `target_tid != tid` 后跳过。
- **seL4 行为**：`decodeSetSchedParams`: null SC 且目标非当前线程时，`invokeTCB_ThreadControlSched` 调 `schedContext_unbindTCB(tcb->tcbSchedContext)`，线程变 passive（dequeue/release remove）。
- **影响**：线程仍保留旧 SC 与调度能力。
- **唯一修法**：null SC 且非当前线程时 `tcb_set_sc(0)`、`unbind_sc_from_task`、`sc_unbind_task`，并按 seL4 `schedContext_unbindTCB` 处理线程调度状态。
- **测试缺口**：ktest 未覆盖对另一线程 `TCB_SetSchedParams(sc=0)` 后其是否成为 passive。

### D9. Notification 路径缺少 MCS SC 捐赠/归还
- **位置**：`src/sched/ipc.rs:679-707`（`complete_signal`、`receive_signal`）
- **现状**：`complete_signal` 只取 badge；阻塞 `receive_signal` 入队后未调用 `maybeReturnSchedContext`。
- **seL4 行为**：`notification.c completeSignal` 在 Active→Idle 后调 `maybeDonateSchedContext(tcb, ntfn)`；`receiveSignal` 阻塞分支入队后调 `maybeReturnSchedContext(ntfnPtr, thread)`（归还要求 `sc == tcb->tcbSchedContext` 才解绑）。
- **影响**：经 bound notification 的 Receive 路径 SC 不捐赠/不归还，线程 passive/持 SC 行为与 seL4 不同。
- **唯一修法**：在 `notification_deliver_wake`/`complete_signal` 增加 `maybe_donate_ntfn_sc`；阻塞 `receive_signal` 增加与 `receive_ipc` 相同的归还逻辑。
- **测试缺口**：ktest 未覆盖 MCS notification SC 捐赠及阻塞 Recv 归还。

### D10. FailedLookup syscall error MR 布局错位
- **位置**：`src/sched/ipc.rs:728-738`（`reply_from_kernel_error`）
- **现状**：MR0 = `lf.ty + 1`，缺 `failedLookupWasSource`。
- **seL4 行为**：`setMRs_syscall_error`：MR0 = `failedLookupWasSource ? 1 : 0`，随后 `setMRs_lookup_failure(..., offset=1)`：MR1=lufType+1、MR2=bitsLeft、MR3=bitsFound/guardFound、MR4=boundsBitsFound。
- **影响**：所有 CNode/Untyped/Reply 查找失败的用户态错误回复错位且少一个字。
- **唯一修法**：按 seL4 `setMRs_lookup_failure(offset=1)` 重写。
- **测试缺口**：ktest 未断言 FailedLookup 的 MR0..MR4 与 length=5。

### D11. `receive_ipc` 对外来 reply 对象直接 `kill_task`
- **位置**：`src/sched/ipc.rs:590-599`
- **现状**：发现 reply owner 是其他线程且 `BlockedOnReply` 时 `kill_task(c)`，置 DEAD 并释放 kstack。
- **seL4 行为**：`receiveIPC`: `reply_tcb != NULL && reply_tcb != thread` → `cancelIPC(reply_tcb)`；对 `BlockedOnReply` 是 `reply_remove_tcb`（解链、Inactive），线程保留。
- **影响**：一个进程复用/伪造 reply cap 可让另一线程被永久杀死；seL4 仅取消 IPC 后线程可恢复。
- **唯一修法**：改为仅取消 IPC（解链、`blk_kind=NONE`、置 Inactive/可恢复状态），不销毁 TCB/任务栈。
- **测试缺口**：ktest 未覆盖外来 reply cap 复用导致对方仅被 cancelIPC 而非 DEAD。

### D12. `INV_SCHEDCONTEXTUNBIND` 未调用 `sc_unbind_replies`
- **位置**：`src/syscall.rs` `INV_SCHEDCONTEXTUNBIND`
- **现状**：只解绑 TCB/ntfn。
- **seL4 行为**：`invokeSchedContext_Unbind` = `schedContext_unbindAllTCBs + schedContext_unbindNtfn + schedContext_unbindReply`。
- **影响**：SC 解绑后 `reply->replySC` 仍指向该 SC，销毁/复用时悬挂。
- **唯一修法**：补 `object::sc_unbind_replies(sc_id)`。
- **测试缺口**：ktest 未覆盖带 reply 对象的 SC Unbind 后 reply 状态。

### D13. `SchedContext_Consumed` 每次多计 1 tick
- **位置**：`src/syscall.rs` `INV_SCHEDCONTEXTCONSUMED`
- **现状**：`if cur_is_bound { object::sc_charge_consumed(sc_id, 1); }`。
- **seL4 行为**：`schedContext_updateConsumed` 只把已累计 `scConsumed` 折算为微秒并清零，不额外加消耗。
- **影响**：返回值偏大，累计消耗被污染。
- **唯一修法**：删除额外 `+1`（当前线程 tick 已由 `sc_tick` 计入）。
- **测试缺口**：ktest 只判返回 0 与长度，未断言具体微秒值。

### D14. MCS refill 队列是简化模型，与 seL4 `sporadic.c` 不兼容
- **位置**：`src/object/tcb.rs:286-308`、`src/sched/task.rs:248-306`、`src/syscall.rs` `SchedControlConfigureFlags`
- **现状**：固定 `MAX_SC_REFILL=16`，额外 refill 全填相同 `(budget, period)`；`sc_tick` 只按 `now >= sc_period_end` 轮转 `sc_refill_idx`；无每项 rTime、拆分/合并、release queue；`sc_update_refill_params` 只改 head 并截断 n。
- **seL4 行为**：`sporadic.c` 环形缓冲每项 `(rTime, rAmount)`；`refill_new/update`、`schedule_used`、head/tail 合并拆分、`refill_unblock_check`、release queue、`postpone`/`awaken`、`chargeBudget` 按时间精确推进。
- **影响**：多 refill/不同 budget、阻塞后 unblock 检查、超时时刻、refill_update 后带宽行为全部偏离 seL4。
- **唯一修法**：按 `src/kernel/sporadic.c` 实现 `(rTime,rAmount)` 环形队列、合并/拆分、unblock/release queue 与 `refill_update` 滑动窗口语义。
- **测试缺口**：ktest 未覆盖多 refill 时间点、refill_update 保留已用预算、阻塞唤醒 unblock check。

### D15. `SYS_SET_TLS_BASE` 预算判定错误
- **位置**：`src/syscall.rs:73-82`
- **现状**：`has_sc = t.sc_obj == 0 || t.sc_budget > 0`；预算不足只打印并 return。
- **seL4 行为**：`MCS_DO_IF_BUDGET` 走 `checkBudgetRestart()`：`refill_sufficient(ksCurSC, ksConsumed)` 与 `isCurDomainExpired`，不足时 `chargeBudget(consumed, true)` 并置 `Restart`（可触发 Timeout fault）；无 SC 线程不可调度。
- **影响**：用静态 `sc_budget>0` 而非当前剩余/refill 状态，不足时不 charge、不 fault、不 Restart；无 SC 线程被放行。
- **唯一修法**：按 MCS 检查剩余预算，失败时走 `chargeBudget/endTimeslice` + Timeout fault/Restart；删除 `sc_obj==0` 放行。
- **测试缺口**：ktest 未覆盖 SetTLSBase 耗尽预算触发 Timeout/Restart。

### D16. x86 `sanitiseRegister` 缺失
- **位置**：`src/syscall.rs`、`src/object/tcb.rs`（WriteRegisters/CopyRegisters/SetTLSBase）、`src/sched/ipc.rs copy_fault_reply_mrs`
- **现状**：所有写寄存器路径都不清洗。
- **seL4 行为**：x86 `sanitiseRegister`：FaultIP/NextIP/FS_BASE/GS_BASE 非 canonical → 0；FLAGS 置固定高位、强制 IF=1、清 TF、按 `FLAGS_MASK` 裁剪；`Arch_setTLSRegister` 非 canonical 返回 syscall error。
- **影响**：可写入非 canonical RIP/TLS；可设置 TF/IOPL/NT 等任意用户 RFLAGS 位，绕过权限模型。
- **唯一修法**：实现 arch `sanitise_register` 并在所有写入路径调用；x86 SetTLSBase 非法返回错误。
- **测试缺口**：ktest 未覆盖写非 canonical RIP/FS_BASE 与非法 RFLAGS 位的过滤。

### D17. aarch64 UnknownSyscall fault 消息 LR 字段错误
- **位置**：`src/regs.rs:68`（`SYSCALL_MSG_CTX` 第 10 项为 x30）
- **现状**：`[0..7, 31, 33, 30, 32]`。
- **seL4 行为**：arm `registerset.h`：`[seL4_UnknownSyscall_LR] = ELR_EL1`（NextIP/FaultIP）。
- **影响**：fault handler 拿到的 LR 错误；fault reply 按 `copy_fault_reply_mrs` 写 x30 而非 ELR。
- **唯一修法**：第 10 项改为 `FAULT_IP`（31）。
- **测试缺口**：ktest 未断言 UnknownSyscall 的 LR 字段等于 ELR，也未断言 reply 后 ELR 被更新。

### D18. x86 VMEnter ABI 不完整
- **位置**：`src/syscall.rs:286-347`（`handle_vm_enter`）、`src/arch/x86_64/vmm.rs`
- **现状**：只填 25 个 MR（缺 R8..R15），`mi_new(..., 25)`；Notification 返回 `mi_new(0,0,0,3)`；`SYS_VM_ENTER` 未按 arch 条件化，aarch64 有绑定 VCPU 时也会走 x86 语义。
- **seL4 行为**：x86_64 + `X86_64_VTX_64BIT_GUESTS` 下 `SEL4_VMENTER_NUM_FAULT_MSGS = 3 + 7 + 15 + 8 = 33`，MR25..32 返回 R8..R15；Notification 返回 `msgInfoRegister = SEL4_VMENTER_RESULT_NOTIF`（裸 0，length=0，MR0..2 保留用户传入）；aarch64 无 `VMEnter`。
- **影响**：VMM 读不到 R8..R15；Notification 返回 length=3 破坏用户 MR；aarch64 错误进入 VMEnter。
- **唯一修法**：补齐 R8..R15 与长度 33；NOTIF 用 `msgInfo=0`；仅 x86_64 暴露 `SYS_VM_ENTER`。
- **测试缺口**：ktest 未覆盖 33 MR 布局与 Notification 返回 msgInfo=0。

### D19. aarch64 VCPU 只是影子状态，未加载/保存 EL1 系统寄存器与 vGIC LR
- **位置**：`src/arch/aarch64/vmm.rs`（`vcpu_read_reg/write_reg`、`vcpu_run_asm`）
- **现状**：读写只操作 `v.regs[]`；run 只保存/恢复 x0..x30、pc、spsr、sp_el0、sp_el1；InjectIRQ 只写 shadow LR。
- **seL4 行为**：`arch/arm/object/vcpu.c` + armv8-a `vcpu.h` 的 `vcpu_save/restore` 在切换/VM entry 边界读写 SCTLR/TTBR0/TTBR1/TCR/MAIR/AMAIR/ESR/FAR/VBAR 等 EL1 寄存器与 vGIC VMCR/APR/LR。
- **影响**：guest 读写这些系统寄存器不生效，宿主/上次 guest 状态残留，虚拟中断不真正注入。
- **唯一修法**：按 seL4 `vcpu_save/restore` 实现硬件寄存器加载/保存并在 run/exit 边界执行。
- **测试缺口**：ktest 未在硬件/aarch64 上验证 guest 写 EL1 寄存器后宿主读到对应值。

### D20. aarch64 `ARMVCPUInjectIRQ` virq 编码错误及 VPPI/LR 差异
- **位置**：`src/arch/aarch64/vmm.rs:143-175`
- **现状**：构造 `vid | priority<<23 | 1<<28 | group<<30`；`VCPU_NUM_LR=16` 硬编码；`AckVPPI` 硬编码 27 且用 HCR.VI 清除。
- **seL4 行为**：`virq` bitfield（`arch/64/mode/object/structures.bf`）：`virqType[63:62]`、`virqGroup[60]`、`virqPriority[55:48]`、`virqEOIIRQEN[41]`、`virqIRQ[31:0]`；`virq_virq_pending_new(group, priority, 1, vid)`。`VCPU_NUM_LR` 用平台 `gic_vcpu_num_list_regs`（qemu virt 为 4）；`AckVPPI` 用 `irqVPPIEventIndex(irq)` 判定并清 `vppi_masked`；不额外改 HCR_EL2.VI。
- **影响**：写入 LR 的值不是合法 GIC list register（类型/IRQ/优先级/group 全错位）；虚拟 PPI 无法按 seL4 语义 ack。
- **唯一修法**：按 seL4 bitfield 生成 virq；平台化 LR 数量；AckVPPI 按 `irqVPPIEventIndex` 清 mask，不操作 HCR.VI。
- **测试缺口**：ktest 未验证 InjectIRQ 的 LR 编码与 AckVPPI。

### D21. x86 VCPU MSR/VMCS/IOPort 细节与对象模型
- **位置**：`src/syscall.rs` `X86VCPUReadMSR/WriteMSR/EnableIOPort`；`src/arch/x86_64/vmm.rs`
- **现状**：MSR length 不足返回 `TruncatedMessage`；Read/WriteMSR 只在 `is_call` 时写 MR；EnableIOPort 直接改 VCPU bitmap，不更新 IOPort cap 的 `capIOPortVPID`；VCPU 16 KiB 对象外的真实状态仍放 PMM side-table 页 + `Vmm` 句柄。
- **seL4 行为**：MSR length<1/<2 返回 `IllegalOperation`；`invokeReadMSR/invokeWriteMSR` 无论 call 与否都写 MR0/msgInfo；`invokeEnableIOPort` 把 IOPort cap 的 `capIOPortVPID` 更新为当前 VCPU 的 VPID 并清该 VPID 旧映射；VCPU 内嵌 VMCS/IO bitmap/FPU/MSR/GPR。
- **影响**：错误码/MR 行为不一致；重复绑定不同 VCPU 时旧 VPID 映射残留；VCPU 状态仍部分游离于对象模型之外。
- **唯一修法**：按 seL4 修改 length 错误码、MSR MR 写入与 IOPort cap VPID 更新；把 VCPU 子状态并入对象页布局（去除 side-table PMM 分配）。
- **测试缺口**：ktest 未覆盖 Read/WriteMSR 非 call 返回及 EnableIOPort 后 cap 状态。

### D22. aarch64 VSpace/Page 缓存维护语义不一致
- **位置**：`src/syscall.rs:2788-2860`（`decode_vspace_invocation`）
- **现状**：先按固定 4 KiB 判跨页再 resolve；未映射跨页也返回 RangeError；整页清/刷；`Unify_Instruction` 末尾全量 `ic iallu`；未检查 ASID 映射/`findVSpaceForASID`；`Invalidate_Data` 未检查可写权限。
- **seL4 行为**：`decodeARMVSpaceRootInvocation` 先 `lookupPTSlot`（未映射静默成功）；跨页按 `ptBitsLeft`（2M/1G）；按 `[start,end)` 精确 flush；`Unify_Instruction` 只对指定区间 clean PoU + invalidate；非 hypervisor 下 `Invalidate_Data` 要求 VMReadWrite；校验 ASID/root 匹配；`set_invalid_capability(0)`。
- **影响**：错误码与缓存操作范围不符，未映射 VA 也做全局 flush；大页边界处理错；未检查 VSpace 有效映射。
- **唯一修法**：按 seL4 `decodeARMVSpaceRootInvocation` 重写顺序与范围语义。
- **测试缺口**：ktest 未覆盖未映射区间、2M 大页跨页、`Invalidate_Data` 权限不足与精确区间 flush。

### D23. `Page_Map` 覆盖既有映射的语义与 seL4 不同
- **位置**：`src/syscall.rs:2360-2410`
- **现状**：新映射只要 `probe_mapped_size(root, vaddr) != 0` 就 `DeleteFirst`。
- **seL4 行为**：x86 `createSafeMappingEntries_PTE/PDE` 直接覆盖旧叶项并 TLB invalidate；ARM `ARMPageMap` 检查 `ptBitsLeft == pageBits` 后覆盖且 invalidate 旧项；riscv `RISCVPageMap` 显式检查已映射返回 `DeleteFirst`。
- **影响**：ARM/x86 不能按 seL4 用另一 Frame cap 覆盖已有映射；错误码不同；`probe_mapped_size` 对大页/表存在差异。
- **唯一修法**：逐架构按 seL4 实现（x86/ARM 允许覆盖并 flush；riscv 保留 DeleteFirst）。
- **测试缺口**：ktest 未覆盖 ARM/x86 覆盖已映射页成功、riscv 返回 DeleteFirst。

### D24. EPT 表对象/ASID 机制不完整
- **位置**：`src/syscall.rs`（`decode_asid_pool_invocation`、`TCB_SetEPTRoot`、`decode_ept_invocation`）
- **现状**：ASIDPoolAssign 只接受 `ObjKind::VSpace`，不接受 `EptPml4`；SetEPTRoot 不检查 `capPML4IsMapped`；EPT 表 Map 要求 GPA 按表跨度对齐返回 `AlignmentError`。
- **seL4 行为**：x86 `X86ASIDPoolAssign` 允许 `cap_ept_pml4_cap` 并写 `asid_map_ept`；`decodeSetEPTRoot` 要求 EPT PML4 已 mapped；表 Map 用 `vaddr & ~MASK(INDEX_OFFSET)` 向下取整不报 Alignment。
- **影响**：seL4 风格 EPT 初始化（MakePool→Assign EPT→Map 表→SetEPTRoot）部分调用失败，错误码不同。
- **唯一修法**：ASIDPoolAssign 支持 EPT 并设置 asid_map 类型；SetEPTRoot 校验 mapped；表 Map 向下取整。
- **测试缺口**：ktest 未覆盖 EPT PML4 经 ASIDPoolAssign 绑定、SetEPTRoot 未 mapped 返回错误、非对齐表 Map 成功。

### D25. `destroy(EptPml4)` 释放显式 EPT 表对象页（UAF）
- **位置**：`src/object/lifecycle.rs:172`；`src/arch/x86_64/ept.rs`；`src/arch/{aarch64,riscv64}/stage2.rs`
- **现状**：新提交 `963669f` 的 `ept_destroy_children(root)` 及 stage2 `destroy_root_children` 遍历并 `pmm::free_frame` 所有孩子表。
- **seL4 行为**：EPT 表是独立 untyped 对象，由各自 PageTable/EPT cap finalise；PML4 finalise 不清空/不释放用户显式安装的表对象。
- **影响**：`EptPdpt/EptPd/EptPt` 对象仍 live/cap 仍存在，但页已被归还 PMM 并可重新分配，造成别名/破坏。
- **唯一修法**：只释放内核隐式分配（非对象持有）的中间表；对象持有的表由各自对象 finalise 释放。
- **测试缺口**：ktest 未覆盖 `destroy(EptPml4)` 后显式 EPT 表 cap 仍可用/不被重复分配。

### D26. `IosSpace` 销毁 double free
- **位置**：`src/object/lifecycle.rs:147-150` + `src/arch/x86_64/iommu.rs:288-299`
- **现状**：`iommu_destroy(root)` 已 `free_level(root,3)` + `pmm::free_frame(root)`，之后 `destroy` 尾部按普通路径 `_ => pmm::free_frame(frame)` 再次释放同一个 root。
- **seL4 行为**：IOMMU root/表生命周期只释放一次。
- **影响**：同一物理页二次归还 PMM，重复分配后再释放，破坏内存分配器。
- **唯一修法**：`IosSpace` 分支设 `frame=0`（或像 EptPml4 跳过后续释放），`iommu_destroy` 只释放一次。
- **测试缺口**：ktest 未覆盖 IosSpace 销毁两次/后续分配该页。

---

## 3. P2 —— 边界 / 错误码 / 平台 / BootInfo

### D27. riscv `PageTableMap` 恒定失败
- **位置**：`src/object/untyped.rs`（retype 后 `frame_size=3` → `pagetable_level=3`）、`src/syscall.rs decode_pagetable_invocation`、`src/arch/riscv64/paging.rs attach_table`
- **现状**：检查 `pt_table_at(root, level-1=2)` 后调 `attach_table(root, level=3)`；riscv `attach_table` 只支持 level 1/2，level 3 返回 false → `DeleteFirst`。
- **seL4 行为**：`decodeRISCVPageTableInvocation` 按 `lookupPTSlot` 的 `ptBitsLeft` 自动决定安装层级（L1/L0），不依赖 cap 预置 level。
- **影响**：riscv 用户态无法按当前 ABI 映射页表，页表建立路径不可用。
- **唯一修法**：riscv 按 lookup 剩余层级/地址索引实现表安装，不再复用 x86 固定 level=3 路径。
- **测试缺口**：riscv ktest 未覆盖三级页表创建与 map/unmap。

### D28. `decode_invocation` Zombie cap 错误码
- **位置**：`src/syscall.rs:606`
- **现状**：返回 `IllegalOperation`。
- **seL4 行为**：`objecttype.c:672` 对 `cap_zombie_cap` 返回 `InvalidCapability(0)`。
- **影响**：错误码不一致。
- **唯一修法**：改 `set_invalid_capability(0); Err(SE_INVALID_CAPABILITY)`。
- **测试缺口**：ktest 未覆盖调用 zombie cap 的错误码/MR0。

### D29. ASIDPoolAssign / ASIDControlMakePool 错误码与检查
- **位置**：`src/syscall.rs:2234-2236`、`decode_asid_control_invocation`
- **现状**：pool 未注册/不匹配返回 `FailedLookup(invalid_root)`；MakePool 额外 `if untyped_cap.free_index != 0 { return Err(SE_REVOKE_FIRST); }`。
- **seL4 行为**：pool 与 `ASID_POOL_PTR` 不匹配返回 `InvalidCapability(0)`；ASID table 槽为空才是 `FailedLookup(invalid_root)`；MakePool 只 `ensureNoChildren(parentSlot)` 后直接设 `freeIndex = MAX_FREE_INDEX`。
- **影响**：错误码/优先级不同；非零 free_index 但无 children（如 reset 后）被错误拒绝。
- **唯一修法**：按 seL4 对齐错误码与检查顺序。
- **测试缺口**：ktest 未覆盖错误 pool cap 与带 free_index 但无 children 的 MakePool。

### D30. TCB ReadRegisters/WriteRegisters 对 `flags >> 8` 过严
- **位置**：`src/syscall.rs` `INV_TCBREADREGISTERS/INV_TCBWRITEREGISTERS`
- **现状**：`if (flags >> 8) != 0 { return IllegalOperation }`。
- **seL4 行为**：x86/arm/riscv `Arch_decodeTransfer` 恒返回 0，忽略未识别的 arch flags。
- **影响**：带高位 flags 的合法调用被拒。
- **唯一修法**：忽略 `flags >> 8`（对齐 `Arch_decodeTransfer` 语义）。
- **测试缺口**：ktest 未覆盖 flags 高位非零的 Read/WriteRegisters。

### D31. `messageInfoFromWord` 长度未 clamp 到 120
- **位置**：`src/syscall.rs` dispatch（直接 `mi_length(info)`）；`abi/src/abi_consts.rs` 有 `mi_from_word` 未使用
- **现状**：length 可到 127。
- **seL4 行为**：`messageInfoFromWord` 将 length > `seL4_MsgMaxLength(120)` clamp 到 120。
- **影响**：syscall length、错误返回长度、`get_arg`/MR 读取可能超过 120 并越过 IPC buffer 的消息区。
- **唯一修法**：dispatch 读取 info 时使用 `mi_from_word`（clamp）。
- **测试缺口**：ktest 未覆盖 msgInfo length=127 的截断行为。

### D32. `SYS_DEBUG_NAME_THREAD` 名称来源错误
- **位置**：`src/syscall.rs:128-146`
- **现状**：从 MR 寄存器取字符，用 `a.length` 限制，不 halt。
- **seL4 行为**：`c_traps.c`：`name = (char *)(lookupIPCBuffer(true, thread) + 1)`（IPC buffer 的 msg[0] 起）；长度 `strnlen(name, seL4_MsgMaxLength*sizeof(word))`；非 TCB cap/无 IPC buffer/名字过长直接 `halt()`。
- **影响**：libsel4 `seL4_DebugNameThread` 写入 IPC buffer 的名字被错误解析。
- **唯一修法**：按 seL4 读取 IPC buffer +1 word，`strnlen` 上限 120*8，校验失败 halt。
- **测试缺口**：ktest 未覆盖 `DebugNameThread` 读 IPC buffer 与失败 halt 语义。

### D33. Endpoint / Notification 销毁唤醒线程状态
- **位置**：`src/object/lifecycle.rs`、`src/object/notify.rs`、`src/sched/ipc.rs`（`abort_endpoint_waiters`/`abort_notification_waiters`）
- **现状**：被取消的等待线程置 `Runnable` 并入队。
- **seL4 行为**：`cancelAllIPC`/`cancelAllSignals` 置 `Restart` 并 `possibleSwitchTo`；对 BlockedOnReceive 线程还 `reply_unlink`。
- **影响**：用户态观察到被唤醒线程状态/回复链接不同；receive 阶段 reply 关系残留。
- **唯一修法**：按 seL4 置 `Restart` 并处理 receive-phase `reply_unlink`。
- **测试缺口**：ktest 未在 Destroy Endpoint/Notification 后检查 waiter 处于 Restart 且 reply 已解链。

### D34. `cancel_ipc_locked` 与 suspend 状态语义偏差
- **位置**：`src/sched/ipc.rs:74-101`；`src/sched/mod.rs suspend_task`
- **现状**：BLK_SEND/RECV/NOTIFY/REPLY 取消后置 `ST_SUSPENDED`；suspend 不取消 `scYieldFrom`；BlockedOnReply 取消不归还 SC。
- **seL4 行为**：`cancelIPC` 置 `ThreadState_Inactive`；BlockedOnReceive 调 `reply_unlink`；BlockedOnReply 的 `reply_remove` 在调用方无 SC 时归还 SC；`suspend` 调 `schedContext_cancelYieldTo`。
- **影响**：取消后线程状态可被用户恢复/观察不一致；yield-to 残留；SC 未归还。
- **唯一修法**：统一为 Inactive，处理 reply 链接/SC 归还与 yield-to 取消。
- **测试缺口**：ktest 未覆盖 cancelIPC 后状态、suspend 取消 YieldTo、reply SC 归还。

### D35. `restart` / `TCB_Resume` 语义
- **位置**：`src/sched/mod.rs` `resume_task`
- **现状**：BLOCKED 时取消 IPC 后置 RUNNABLE；SUSPENDED/FAULTED/INACTIVE 直接 RUNNABLE；不检查 SC 是否存在、不调 `schedContext_resume`/`refill_unblock_check`。
- **seL4 行为**：`restart()` 只对 `isStopped` 线程生效；`cancelIPC` + `ThreadState_Restart` + `schedContext_resume`（不满足 ready/sufficient 则 postpone）+ `isSchedulable` 才 `possibleSwitchTo`。
- **影响**：无 SC 或被 postpone 的线程会被直接入队执行。
- **唯一修法**：按 seL4 `restart` 流程实现状态检查、SC resume/postpone 与调度资格。
- **测试缺口**：ktest 未覆盖 Resume 后 SC postpone 的线程不被执行。

### D36. IRQ 控制器平台参数硬编码/差异
- **位置**：`src/syscall.rs` `en/decode_irq_control_invocation`；`src/arch/aarch64/vmm.rs gic_route`；`src/arch/riscv64/plic.rs`
- **现状**：aarch64/riscv IRQ 上限硬编码 1023；aarch64 Trigger 拒绝 `<32`；保留 IRQ 只查 26/27/30/1/2；`gic_route` 总路由 CPU0；riscv PLIC 未按 trigger 配置。
- **seL4 行为**：aarch64 用平台 `maxIRQ`（qemu-arm-virt 159）；riscv `maxIRQ = KERNEL_TIMER_IRQ`（qemu-riscv-virt PLIC_MAX_IRQ=95 + timer）；SMP 下拒绝 PPI；reserved 包括 timer/GIC maintenance/vtimer/PI 等；`Arch_invokeIRQControl` 只 `setIRQTrigger`；riscv `setIRQTrigger` 调 `plic_irq_set_trigger`；TriggerCore 使用 target core。
- **影响**：非法 IRQ 范围/保留中断可申请；触发类型与目标核配置错。
- **唯一修法**：按平台 `maxIRQ`、`Arch_checkIRQ` 与 seL4 reserved 初始化表对齐；TriggerCore 用 target core；实现 riscv trigger。
- **测试缺口**：ktest 未覆盖超范围 IRQ、reserved PPI/timer、TriggerCore 与 riscv trigger。

### D37. IRQHandler Clear / destroy 差异
- **位置**：`src/syscall.rs INV_IRQCLEARIRQHANDLER`；`src/object/lifecycle.rs` IRQ Handler destroy
- **现状**：Clear 只解绑 notification（riscv 额外 PLIC disable）；destroy 清所有绑定并 `irq_set_active(false)`。
- **seL4 行为**：`invokeIRQHandler_ClearIRQHandler` 删除内部 IRQ cte（减少 notification cap 引用、必要时 finalise）且不改 IRQ 状态；删除 handler 通过 `deletingIRQHandler/deletedIRQHandler` 置 Inactive。
- **影响**：notification 引用计数/绑定关系与 IRQ 状态不同。
- **唯一修法**：按 seL4 IRQ 内部 cap 引用模型清理（或让 token side-table 严格对应该模型）。
- **测试缺口**：ktest 未覆盖 ClearIRQHandler 后 IRQ 状态与 notification 引用。

### D38. x86 VMEnter 其他行为
- **位置**：`src/sched/mod.rs`、`src/syscall.rs handle_vm_enter`
- **现状**：无 `RunningVM` 状态，只在每次 VMEnter 前检查 bound notification；`vcpu_handle` 为 0/NONE 时当 unknown syscall。
- **seL4 行为**：VM 运行期间 bound notification 被信号通过 `VMCheckBoundNotification → Arch_leaveVMAsyncTransfer` 抢占；有 VCPU 但 entry 失败进 `handleVmEntryFail`（reason=-1）。
- **影响**：长期运行 guest 无法被通知异步打断；entry fail 分类错误。
- **唯一修法**：实现 `RunningVM`/异步通知抢占路径与 `handleVmEntryFail`。
- **测试缺口**：ktest 未覆盖 VM 中通知抢占及 VM entry fail 返回值。

### D39. BootInfo / Boot 机制差异
- **位置**：`src/boot_task.rs:361, 430-575`；`src/arch/{aarch64,riscv64}/platform.rs device_ranges`
- **现状**：RAM 只用 `pmm::largest_free_run()` 单个最大空闲段切 untyped；aarch64/riscv `device_ranges` 只返回 DTB `virtio,mmio` 窗口；x86 extra BootInfo 缺 `SEL4_BOOTINFO_HEADER_X86_MBMMAP`（id=2）。
- **seL4 行为**：`create_untypeds` 遍历全部 `ndks_boot.freemem` 区间；全部非 RAM 区间（GIC/UART/空洞等）作 device untyped；x86 始终输出 MBMMAP chunk。
- **影响**：多段 RAM 的其余 free region 不可用；arm/riscv 用户拿不到 GIC/UART device untyped；BootInfo 工具缺 MBMMAP。
- **唯一修法**：遍历所有 free runs；按真实内存图生成非 RAM device untyped；补 MBMMAP chunk。
- **测试缺口**：ktest 未覆盖多段 RAM、GIC/UART device untyped、x86 MBMMAP chunk。

### D40. `ensure_task_for_tcb` 未同步 bound_ntfn/timeout_cap/SC
- **位置**：`src/sched/task.rs:381-431`
- **现状**：新建 task 槽只复制 CNode/VSpace/IPC buffer/regs/tls/prio/mcp/domain/fpu/state，不复制 `tcb_bound_ntfn`、`tcb_slots[TIMEOUT_HANDLER]`、`tcb_sc` 及 SC 绑定。
- **seL4 行为**：TCB 即线程本身，无后绑定镜像。
- **影响**：先 BindNotification/SetTimeoutEndpoint/SetSchedParams 再 SetSpace/Configure 触发 task 创建时，镜像字段与 SC 绑定丢失或不同步。
- **唯一修法**：`ensure_task_for_tcb` 从 TCB 补齐所有镜像字段与 SC 绑定/调度状态。
- **测试缺口**：ktest 未覆盖先绑通知/SC 后 Configure/SetSpace 的字段保持。

### D41. `TCB_SetIPCBuffer / Configure` 缺 zombie 检查与 derive 语义
- **位置**：`src/syscall.rs`
- **现状**：未做 `slotCapLongRunningDelete` 检查；buffer cap 保存原 cap（mapped 状态与 id 保留）。
- **seL4 行为**：`decodeTCBConfigure/decodeSetSpace` 先检查 `slotCapLongRunningDelete(tcbCTable/tcbVTable)`（zombie → IllegalOperation）；`SetIPCBuffer/Configure` 对 buffer cap derive（Frame derive 返回 unmapped 副本）。
- **影响**：zombie CNode/VSpace 在删除进行中可被设为根；IPC buffer cap 的 mapped 状态/id 被复用（与 D3 联动）。
- **唯一修法**：补长期删除检查；buffer/cRoot/vRoot 走 derive。
- **测试缺口**：ktest 未覆盖 zombie CNode/VSpace SetSpace 与 IPC buffer derive 后原 cap 删除仍可写。

### D42. CNode Revoke 不 finalise 被 revoke 的对象
- **位置**：`src/object/lifecycle.rs:8-58`（`revoke_cap_subtree`）
- **现状**：只用 `revoke_ids` 清空 cap 槽，不调 `finalise_cap/destroy`。
- **seL4 行为**：`cteRevoke → cteDelete → finaliseSlot → finaliseCap`：被 revoke 的最后一个 cap 对应对象立即 finalise（释放对象/内存/唤醒等待线程/释放 ASID）。
- **影响**：revoke 后对象仍 live、帧/表/内存不释放，Endpoint/Notification/Reply 不被 cancel waiters。
- **唯一修法**：revoke 子树每个 slot 走 `delete_slot`/`finalise_cap_value`（区分 exposed 语义），并处理部分失败/抢占。
- **测试缺口**：ktest 未覆盖 revoke 后对象被 finalise、等待线程被唤醒、内存计数下降。

### D43. `CNode_Copy/Mint` 未应用 `setUntypedCapAsFull`
- **位置**：`src/syscall.rs` `INV_CNODECOPY/MINT`
- **现状**：仅 `derive_cap_checked` 做 `untyped_has_children` 检查，复制 untyped cap 后不把源 cap 标记 full。
- **seL4 行为**：`cteInsert` 对同区同块大小 child untyped 将源 cap `freeIndex` 置满，防止再 retype，之后 `resetUntypedCap` 不覆盖。
- **影响**：Copy/Mint 的 untyped 子 cap 不阻止父 cap 重分配，可能覆盖。
- **唯一修法**：实现 `set_untyped_cap_as_full` 并在所有插入路径调用。
- **测试缺口**：ktest 未覆盖 untyped Copy/Mint 后父 cap 再 retype 被拒/不覆盖。

### D44. `untyped_revoke` 按物理地址扫描，未按 MDB 派生树
- **位置**：`src/object/untyped.rs:450-474`（`untyped_revoke`）
- **现状**：遍历 destroy 所有 `from_untyped && frame in [base, base+len)`，不检查 `untyped_parent`/子 untyped 链；`untyped_revoke` 在每次 `CNode_Revoke` 直接 `untyped_reset_bits` + 清 `free_index`，即使 cap 为中间/非根 untyped cap。
- **seL4 行为**：`cteRevoke` 沿 MDB `mdbNext` 只删当前 cap 的派生子树；`resetUntypedCap` 仅在 `invokeUntyped_Retype` 按 `capFreeIndex` 清零已用区域，不在 `CNode_Revoke` 清空位图。
- **影响**：revoke 一个 child untyped cap 可能销毁物理范围内其他对象；free_index 被重置错乱。
- **唯一修法**：以 `parent_id/untyped_parent` 派生树为准；reset 放回 retype 路径。
- **测试缺口**：ktest 未覆盖 child untyped revoke 不影响兄弟对象、reset 时机。

### D45. `destroy(Notification)` / `destroy(Reply)` 反向引用清理不全
- **位置**：`src/object/lifecycle.rs`；`src/object/notify.rs`
- **现状**：Notification destroy 清 `tcb_bound_ntfn`/task 侧但不清 SC `sc_ntfn` 反向绑定；Reply destroy 的 `cancel_reply_target` 只处理 `BLK_REPLY` 且 `pending_reply_obj` 匹配，对 `BLK_RECV` 且 `pending_reply_obj==reply` 的线程不清等待状态/不 cancelIPC。
- **seL4 行为**：`finaliseCap(notification)` 调 `schedContextMaybeUnbindNtfn(ntfn)` 清 SC 侧；Reply finalise 按 `cancelIPC` 清理 BlockedOnReceive 绑定。
- **影响**：已销毁通知/回复对象仍被 SC/Receiver 引用，悬挂或误唤醒。
- **唯一修法**：按 seL4 `finaliseCap`/`cancelIPC` 补齐双向清理。
- **测试缺口**：ktest 未覆盖 destroyed notification 的 SC 绑定与 destroyed reply 的 BlockedOnReceive 线程状态。

---

## 4. P3 —— 配置 / 清理 / 已知简化

### D46. aarch64 `ARMSMCCall` 只有 label，无 SMC cap/实现
- **位置**：`abi/src/abi_invocation.rs`（`INV_ARMSMCCALL=43`）；`ObjKind` 无 SMC
- **说明**：seL4 XML 中 `ARMSMCCall` 无条件保留（编号 43 正确），但 `CONFIG_ALLOW_SMC_CALLS=y` 才有 `cap_smc_cap` 与 `decodeARMSMCInvocation`。当前参考配置 `ALLOW_SMC_CALLS=n`，label 保留正确；easyos 未实现该能力对象。
- **唯一修法**：保持 `ALLOW_SMC_CALLS=n` 并在文档明确不支持该配置；若未来开启，按 seL4 `src/arch/arm/object/smc.c` 实现 `cap_smc_cap`/invocation。
- **测试缺口**：`abi_check` 应明确记录当前参考配置该 label 存在但无 cap 类型。

### D47. 死代码/编码一致性清理
- **位置**：`src/syscall.rs` `decode_x86_irq_control_invocation` 末尾不可达重复代码；`src/arch/aarch64/vmm.rs` `inject_irq_mr0` 编码同 D20、`set_ept_root` 直接 root PA 当 VTTBR 绕过 `vttbr()`；`prepare_vmenter`/`read_guest_gprs`/`guest_*` 多为 no-op。
- **唯一修法**：删除不可达分支；`set_ept_root` 使用 stage2 `vttbr(root)`；aarch64 VMEnter 路径按 D18/D19 条件化或删除误用。
- **测试缺口**：编译器警告与 abi_check 未覆盖。

### D48. `all_user_tasks_done` 将 SUSPENDED/INACTIVE 视为完成并可能提前退出调度循环
- **位置**：`src/sched/mod.rs:1440+`
- **现状**：只有 runnable/blocked 算活着；全部用户线程 suspend/无 handler fault 后 `run()` 返回 kmain → halts。
- **seL4 行为**：内核永远 idle 等待中断/新事件（无“所有用户线程结束”退出语义）。
- **影响**：所有用户线程被挂起或 fault 无 handler 时内核停机，而非继续响应中断/系统调用。
- **唯一修法**：以是否存在任何 live TCB（非 UNUSED/DEAD）判定；非测试模式不移除 idle 循环。
- **测试缺口**：ktest 未覆盖全部用户线程 suspend 后中断仍被处理。

### D49. 刻意扩展/简化（不是本轮 seL4 对齐修复项，但必须与缺陷区分）
以下为 easyos 设计选择或已知简化，**不应在本轮按 seL4 改写**，但应在 `docs/sel4-align.md` / `docs/sel4-vs-easyos-comparison.md` 保持记录：

- 内核内部对象（页表、VCPU VMCS/bitmap/host stack、TCB 内核栈、side-table 等）仍从 PMM/堆分配；`Map` 自动分配中间页表（seL4 要求显式 PageTable 对象）。`963669f` 仅把 PageTable/EPT/IOPT/VCPU 对象页纳入 untyped，未移除 kernel-internal PMM。
- x86 VMM 的 nested-KVM MSR 影子、手动 host STAR/GS 恢复、EFER/IA32E 重写（seL4 用 VM-entry/exit MSR load/store list）。
- riscv 无 VCPU 类型（已与 seL4 对齐），但保留内部 stage2/vmm 模块。
- `clock`/`timer`：AP LAPIC 定时器与 BSP PIT 双时间源（测试环境 workaround）；seL4 单全局时间/每核 reprogram。
- x86 内核 `int 0x80`/`syscall` 双入口及 syscall fastpath；`SYS_DEBUG_*`/benchmark 编号无条件暴露（除 D32 的名称来源缺陷外，配置差异已文档化）；`SYS_DEBUG_SNAPSHOT` 空成功。
- `NUM_DOMAINS=16/NUM_DOMAIN_SCHEDULES=16` 为 easyos 配置选择。
- BootInfo extra 区按精确页数而非 2 的幂（D39 另含实际缺失项）。
- aarch64 VSpace/Page 的 cache 维护（D22 为语义对齐缺陷）之外，具体 cache 操作序列可按平台实现差异文档化，但不豁免 D22。

### D50. 测试覆盖缺口（须随修复补充，见 §5 逐条）

---

## 5. 验收与测试缺口

### 5.1 必须补充的 `easyrt/tests/abi_check.py`
- aarch64：校验全部 39..61 编号（含 `ARMPageMap=46`、`ARMVCPUSetTCB=55`），不再只抽查 `ASIDPoolAssign`；同时校验 x86_64 39..77 与 riscv64 全部标签（防止 D1 类似整体偏移）。
- 校验默认参考配置下 `TK1_SMMU=n` 的条件裁剪结果。

### 5.2 必须补充的 ktest 用例（每项修复需至少一个正/反用例）
- MCS：round-robin SC 捐赠（D7）、notification 绑定 SC 捐赠/阻塞归还（D9）、多 refill 队列/rTime/refill_update/unblock（D14）、Consumed 微秒值（D13）、SetTLSBase 预算耗尽 Timeout/Restart（D15）、Resume 后 postpone 不执行（D35）。
- IPC/错误：FailedLookup MR0..MR4 与 length（D10）、foreign reply cap 仅 cancelIPC 不 DEAD（D11）、传权 derive 拒绝有子 untyped/未映射表（D2）、msgInfo length=127 clamp（D31）。
- Cap/lifecycle：TCB embedded cap derive/revoke（D3）、删除最后 Frame cap 即 unmap 且无泄漏（D4）、CNode revoke 触发对象 finalise（D42）、child untyped + `setUntypedCapAsFull` + Copy/Mint 防覆盖（D6/D43）、untyped revoke 仅删派生树（D44）、IosSpace double-free（D26）、destroy(EptPml4) 不释放显式表（D25）。
- 虚拟化：x86 EPT kernel-only/read-only 权限位（D5）、VMEnter 33 MR / NOTIF msgInfo=0 / VM 中通知抢占（D18/D38）、Read/WriteMSR 非 call 返回与 EnableIOPort cap VPID（D21）、aarch64 VCPU 硬件 EL1 寄存器与 vGIC LR、InjectIRQ 编码、AckVPPI（D19/D20）。
- 架构/平台：riscv 三级页表 map/unmap（D27）、ARM/x86 覆盖已有页映射 vs riscv DeleteFirst（D23）、aarch64 cache 精确范围与权限（D22）、IRQ maxIRQ/reserved/TriggerCore/riscv trigger/Clear（D36/D37）、BootInfo 多 RAM 段 + GIC/UART device untyped + x86 MBMMAP（D39）、TCB 字段同步（D40）、zombie 与长期删除检查（D28/D29/D41）、aarch64 UnknownSyscall LR 与 x86 sanitiseRegister（D16/D17）、TCB flags 高位（D30）、DebugNameThread IPC buffer（D32）、Endpoint/Notification/Reply 销毁与 cancelIPC/suspend 状态（D33/D34/D45）、全部线程 suspend 后内核不休眠（D48）。

### 5.3 验证命令（任何后续代码改动）
```bash
bash ktest/build.sh x86_64
bash ktest/build.sh aarch64
bash ktest/build.sh riscv64
```
提交使用 `git -c user.name=easyos -c user.email=easyos@localhost commit ...`；推送使用 `https_proxy=http://mihomo.infra.svc.cluster.local:7890 git push ...`；完成后确认 worktree 干净。

---

## 6. 修复优先级建议

1. **先修 P0 D1–D6**（ABI 错位、传权校验、embedded cap 生命周期、Frame unmap、EPT 权限、untyped 覆盖），它们直接影响权限边界/ABI 正确性。
2. **再修 P1 D7–D26**，其中 D14（MCS sporadic 模型）工作量最大，建议单独提交并配套 ktest；D15/D19/D20 与虚拟化/MCS 语义联动。
3. **P2/P3 D27–D48** 按平台/错误码分批清理；D49 的既有扩展不要在本轮“对齐”中误改，仅更新文档描述使其与 `963669f` 现状一致。
4. 每批修复同步更新 `docs/sel4-align.md`、`docs/sel4-vs-easyos-comparison.md` 与 `abi_check.py`/ktest，避免再次出现“测试把错误编号硬编码为期望值”的掩盖问题。
