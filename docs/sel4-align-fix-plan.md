# sel4-align 代码全量复核与新版修复计划

- 复核对象：`sel4-align` 分支 `e3b97184`（`riscv: remove the VCPU object/H-extension mechanism`）。
- 参照实现：seL4 `17.0.0-dev`（`/tmp/sel4-ref`，commit `6afa59f`）。
- 参照配置（与 `docs/sel4-kernel-audit.md` 一致）：`CONFIG_KERNEL_MCS=y`、`CONFIG_ENABLE_SMP_SUPPORT=y`、
  `CONFIG_IOMMU=y`、`CONFIG_VTX=y`、`CONFIG_X86_64_VTX_64BIT_GUESTS=y`、
  `CONFIG_ARM_HYPERVISOR_SUPPORT=y`、`CONFIG_DEBUG_BUILD=y`、`CONFIG_PRINTING=y`、
  `CONFIG_SET_TLS_BASE_SELF=y`、`CONFIG_HARDWARE_DEBUG_API=n`、`CONFIG_ALLOW_SMC_CALLS=n`、
  `CONFIG_ARM_SMMU=n`、`CONFIG_TK1_SMMU=n`、`CONFIG_DANGEROUS_CODE_INJECTION=n`、
  `CONFIG_ENABLE_BENCHMARKS=n`、`CONFIG_NUM_DOMAINS=1`（seL4 默认）/ easyos 现用 `NUM_DOMAINS=16`、
  `CONFIG_NUM_DOMAIN_SCHEDULES=100`（seL4 默认，仅在 NUM_DOMAINS>1）/ easyos 现用 16、
  `CONFIG_MAX_NUM_BOOTINFO_UNTYPED_CAPS=230`、`CONFIG_ROOT_CNODE_SIZE_BITS=12`。
- 方法：从 `abi/src/`、`src/syscall.rs`、`src/cspace.rs`、`src/cap.rs`、`src/boot_task.rs`、
  `src/object/*`、`src/sched/*`、`src/arch/*/`、`ktest/`、`easyrt/` 逐文件与 seL4 的
  `libsel4` XML/`.bf`、`src/api/syscall.c`、`src/object/*.c`、`src/arch/*/object/*.c` 对照。
- 术语（本文对“sel4-align 里不一样的代码”的三类判定）：
  - **缺陷（D）**：与 seL4 ABI / 语义 / 错误码 / 错误优先级不一致，或自身逻辑错误（会导致用户态可观察行为错、权限/隔离漏洞、资源泄漏、崩溃）。
  - **性能优化（P）**：语义与 seL4 一致，只是为了性能/规模做的内部实现选择（不要求改，仅需在文档标注）。
  - **扩展机制（X）**：seL4 没有、easyos 自加的对象/字段/接口/行为（分两类：X1 = 保留但有文档的平台/启动内部机制；X2 = 与 seL4 语义冲突、应删除或收回的私有扩展）。

---

## 复核修正记录（对 01b5e265 初稿的更正）

- **撤回 B7**（误报）：`sched/ipc.rs` 非 call 分支 `switch_prep_locked(dest, true)` 的 `keep_prev=true` 在 `sched/mod.rs:753` 已把 runnable 的 `prev`（=sender）`rq_enqueue_locked`；sender 未丢调度。
- **更正 A31**（原描述方向反了）：seL4 `src/kernel/faulthandler.c:15-52` `handleFault` → `sendFaultIPC(tptr, handlerCap, tptr->tcbSchedContext != NULL)`，有 SC 时**允许**捐赠；`sendIPC(true, false, ...)`（do_call=false）。easyos 的错误是 `can_donate = t.sc_period != 0`（round-robin SC period=0 被误判为无 SC）且 `handle_fault`/`timeout_fault_pub` 传 `do_call=true`；原计划“改传 can_donate=false”错误，已改为按绑定的 SC 判 can_donate + do_call=false（timeout 另 can_donate=false）。
- **撤回 A71**（误报）：seL4 `src/kernel/cspace.c:81` 就是 `if (depth < 1 || depth > wordBits) → RangeError(1, wordBits)`，easyos `cspace.rs:112-116` 一致；resolve guard 计算也一致。
- **撤回 A47**（非缺陷）：seL4 `invokeCNodeCancelBadgedSends` 即 `if (badge) cancelBadgedSends`（`src/object/cnode.c:325-334`），easyos 一致。
- **更正 A9**：seL4 `checkValidIPCBuffer`（`arch/x86/kernel/vspace.c:651-671`）只查 Frame → 非 device frame（IllegalOperation）→ 1024 对齐（AlignmentError）；**没有** page 对齐/不跨页检查（初稿多加并会偏离 seL4）。easyos 缺的是 device frame 检查、Configure/SetSpace 的 deriveCap 与 `slotCapLongRunningDelete`。`SetTimeoutEndpoint` 的 length（seL4 不检查）一条删除。
- **撤回 A63**（初稿自判对齐却列入待修）：用户异常/fault MR 布局与 riscv fault 分类均与 seL4 一致，不计入待修。
- **撤回 B27**（非 ABI 缺陷）：zombie 编码为内部表示；`TCB_EMBEDDED_ENTRIES=5` 与 easyos 5 个嵌入式 slot 自洽（无 x86 seL4 `tcbArchEPTRoot` slot）；0x7f 不与 CNode radix 冲突。
- **降级为配置/文档差异**：A1（仅 `SYS_DEBUG_SNAPSHOT` 静默成功 + 常量无条件暴露需整理；`SYS_DEBUG_RUN` 等走 unknown-syscall 与 seL4 关选项行为一致）、A3（`NUM_DOMAINS=16/NUM_DOMAIN_SCHEDULES=16` 为 easyos 配置选择）、A45（extra BI 页数非 2 的幂仅布局差异，文档说明即可）。

---

## 0. 上轮审计（`d8a757bb`）后已关闭的项（`e3b97184` 已修）

| 上轮条目 | 状态 | 证据（提交 / 位置） |
|---|---|---|
| §1.1 `SYS_VM_ENTER` 返回布局 / 返回码 | 已对齐 | `handle_vm_enter`：NOTIF=0 先查 bound notification，FAULT=1，MR0..24 逐字段按 `vmenter.h`（`src/syscall.rs:272-332`） |
| §1.2 `sync_guest_regs` 写错 VMCS | 已修 | 已删除；GPR 只存 `Vcpu.guest_*`，`write_registers` 按 `seL4_VCPUContext` 顺序（`src/arch/x86_64/vmm.rs:952`） |
| §1.3 `prepare_vmenter` 写进 RDI | 已修 | 写 `GUEST_RIP`/`PRIMARY`/`ENTRY_INT_INFO` 且对 PPC 做 `applyFixedBits`（`vmm.rs:883`） |
| §1.4 aarch64 VCPU retype 未调 `vmm::create()`；riscv VCPU | 已处理 | aarch64 retype 调 `vmm::create()`；riscv 已删除旧 VCPU 扩展（`e3b97184`，见 §9 取舍说明） |
| §1.5 VMCS 白名单 / 固定位 | 已对齐 | `READ_VMCS_FIELDS`/`WRITE_VMCS_FIELDS` + 4 字段缓存 + `CR0_MASK` 内核保留位（`vmm.rs:706-816`） |
| §2.1 ASIDPoolAssign 不写回 cap；VSpace 派生/映射/回收 | 已对齐 | `decode_asid_pool_invocation` 写回 `extra.slots[0]`；`derive_cap_checked` 要求 mapped；`destroy` 调 `vspace_free_asid` |
| §3.1 BootInfo `untyped`/`schedcontrol`/`userImage`/`empty` 槽区 | 已对齐 | `src/boot_task.rs:355-635` 按 seL4 顺序分配，`empty.start = slot` |
| §3.2 extra BootInfo (RSDP 36 / TSC 4 / 完整 FDT / 多页) | 已对齐 | `boot_task.rs:430-575` |
| §4.1 riscv 页/访问错 fault 编号 1/5/7、instruction 标志 | 已对齐 | `src/arch/interface.rs:244-252` |
| §4.2 `ST_RESTART` 调度可运行 | 已对齐 | `is_runnable_state = RUNNABLE|RESTART`（`src/sched/mod.rs:47`） |
| §4.3 `deliver_user_fault` 返回后 `words_apply` | 已修 | 入口直接返回/不再回写（`src/arch/*/entry.rs`） |
| §5.1 IRQ Ack / ISR 屏蔽 / reserved timer / IOAPIC+MSI issue | 已对齐 | `8e7ee785`（`syscall.rs:1640-1760`、`ioapic.rs`、`main.rs:174`） |
| §5.2 `yield_budget` 计 `scConsumed` | 已修 | `src/sched/mod.rs:931` |
| §5.3 MCS extra_refills 容量、Consumed µs、SetPriority 自身、SetSchedParams 顺序 | 已对齐 | `ff226941`（`syscall.rs:1360-1430, 1812-1900`、`object/tcb.rs:269-305`） |
| §5.5 `TCB_SetFlags` FPU 释放/懒恢复 | 已对齐 | `ff226941`（`syscall.rs:1461-1495`、`sched/mod.rs:770-782`） |
| §6.1 `mapped_asid` 高位标记 EPT/IO | 已修 | 显式 `Cap.map_type`（`src/cap.rs:108-114`，`b7ecd229`） |
| §6.2 EPT 表 Map/Unmap 写回与 detach | 已对齐 | `b7ecd229`（`syscall.rs:2835-2915`、`lifecycle.rs:147-160`） |
| §6.3 `X86PDPTMap/Unmap`、`X86PageDirectoryMap/Unmap` | 已实现 | `556e0441`（`syscall.rs:2436-2503`） |
| §7 设备页 `VMAttributes`；设备 untyped 从真实非 RAM 区间 carve | 已对齐 | `ac57b2cf`、`a3e8aef3`（`impl_arch.rs`、`paging.rs`、`pmm.rs`、`boot_task.rs:235-350`） |
| §8 CNode zombie caps（TCB/CNode 最终 cap） | 已实现 | `20214747`（`syscall.rs:952-1066`、`cap.rs:175-184`、`object/tcb.rs`） |
| §8 CNode_Delete 仅删一格，不隐式 revoke 子树 | 已对齐 | `20214747` 同上 |
| §10 riscv 旧 VCPU 对象/invocation 删除；easyrt/abi_check mock 同步 | 已做 | `e3b97184`、`d284bc5b` |

---

## 1. 全量复核发现的**缺陷**（按严重度）

> 每条格式：**位置** → **seL4 行为** → **影响** → **修复**。优先级：P0 立即（安全/ABI 错/崩溃），
> P1 高（用户态可观察语义错），P2 中（边界/错误码/一致），P3 低（清理/完善）。

### 1.1 ABI 常量与分发

| # | 级别 | 位置 | 现状 | seL4 行为 | 影响 | 修复 |
|---|---|---|---|---|---|---|
| A1 | P3 | `abi/src/abi_consts.rs:20-45` | ① `SYS_DEBUG_SNAPSHOT` 空返回（静默成功，无任何输出/状态）；② 所有 debug/benchmark/dangerous/MSR 编号（-12..-33）无条件暴露，未按配置条件化。**注意**：`SYS_DEBUG_RUN`/`SYS_BENCHMARK_*`/`SYS_X86_DANGEROUS_*` 落入 `handle_unknown_syscall` 是**与 seL4 一致的**（seL4 关选项时这些编号不在 enum 里，unknown-syscall 路径拿到原始负值号，同样是 UnknownSyscall fault）——**不是缺陷** | seL4 编号按配置条件生成；`DebugSnapshot` 仅 `CONFIG_DEBUG_BUILD=y` 时存在并调用 `debug_capDL()`；`DebugNameThread` 失败 halt；`DebugCapIdentify` 写 capRegister（easyos 已做） | `SYS_DEBUG_SNAPSHOT` 空桩（低）；ABI 常量无条件暴露属配置/文档差异 | `dispatch` 为 `SYS_DEBUG_SNAPSHOT` 加 debug 输出（或 `handle_unknown_syscall`，与 seL4 `DEBUG_BUILD=n` 一致）；`abi_consts.rs` 注释/条件化说明当前选项集合（PRINTING/DEBUG_BUILD/SMP/SET_TLS_BASE_SELF/VTX 开，其余关） |
| A2 | P2 | `abi/src/abi_consts.rs:113` | `IPC_BUF_WORDS = 256`（注释自认与 1024 字节=128 words 矛盾） | `seL4_IPCBufferSizeBits=10` → 1024 B / 128 words | 常量无人使用，但误导；若后续使用会越界 | 改为 128 |
| A3 | P3 | `abi/src/abi_consts.rs:223-224` | `NUM_DOMAINS = 16`、`NUM_DOMAIN_SCHEDULES = 16` | 参考配置 `NUM_DOMAINS=1`（此时 `NUM_DOMAIN_SCHEDULES` 不生效）；>1 时默认 100；合法域数 1–256，schedule 数组含末尾 end marker | 纯配置差异（不是缺陷）：ktest 依赖 16 域/16 条 schedule；需在文档明确这是 easyos 选择的配置值，不要再当成“应与 seL4 默认一致” | 文档注明 easyos 配置为 16/16（或若要贴参考配置改回 1/100 并同步 ktest）；不在代码缺陷清单 |
| A4 | P2 | `abi/src/abi_invocation.rs:44-86` | x86_64 的 `INV_X86VCPUREADMSR/WRITEMSRS` 放在 `arch_labels` 末尾（76/77）；seL4 的 `X86VCPUReadMSR/WriteMSR` 属 **sel4_arch** 层（`object-api-sel4-arch.xml`），编号在 sel4_arch 段（`X86PDPTMap/Unmap` 之后、arch 层之前） | seL4 XML 生成顺序与值：base(1..38) → sel4_arch: 39 X86PDPTMap, 40 X86PDPTUnmap, 41 X86VCPUReadMSR, 42 X86VCPUWriteMSR → arch: 43 X86PageDirectoryMap, 44 Unmap, 45 PTMap, 46 PTUnmap, 47 IOPageTableMap, 48 Unmap, 49 PageMap, 50 PageUnmap, 51 PageMapIO, 52 PageGetAddress, 53 PageMapEPT, 54 ASIDControlMakePool, 55 ASIDPoolAssign, 56 IOPortControlIssue, 57..62 IOPort In/Out(8/16/32), 63 IOAPIC, 64 MSI, 65 TCBSetEPTRoot, 66 VCPUSetTCB, 67 ReadVMCS, 68 WriteVMCS, 69 EnableIOPort, 70 DisableIOPort, 71 WriteRegisters, 72..77 EPT Mgmt(PDPT/PD/PT Map/Unmap) | easyos 用 **43..75**（PD 41/42 而非 43/44，PT 43/44 而非 45/46，…，VCPUSetTCB 64 而非 66，WriteRegisters 69 而非 71，EPT 70..75 而非 72..77），整体错位且与 seL4 不同。`abi_check.py` 把错误编号硬编码成“期望值”，掩盖了问题 | 按 seL4 XML 重排：VCPUReadMSR/WriteMSR 移到 41/42，arch 段 43..77 依次为 PD/PT/IOPT/Page/ASID/IOPort/IOAPIC/MSI/TCBSetEPTRoot/VCPU/EPT；同步 `easyrt`、`ktest/src/harness.rs`（`X86_PDPT_MAP=39`… 现错）、`abi_check.py` 期望表 |
| A5 | P2 | aarch64 `abi_invocation.rs:88-114` | 编号 39..64 与 seL4 XML 逐项核对**一致**（sel4_arch: 39..42 VSpace cache、43 ARMSMCCall；arch: 44/45 PT、48/49 Page、51..55 cache/addr、56/57 ASID、58..62 VCPU、63/64 IRQTrigger(与 Core)）。但 `INV_ARMVCPUACKVPPI=62` 在 `decode_vcpu_invocation`（`syscall.rs:2778-2820`）**无分支** → 返回 IllegalOperation，seL4 有实现（确认 vGIC 对应 LIST 寄存器/清除 `vppi_masked`） | seL4 `src/arch/arm/object/vcpu.c:decodeVCPUAckVPPI`（`ARCH_NODE_STATE(armHSCurVCPU)->vppi_masked[irqVPPIEventIndex(irq)] = false; unmaskInterrupt(true, irq)`） | aarch64 虚拟 PPI 中断无法被 VMM ack（虚拟定时器 PPI 永久 mask） | 实现 `INV_ARMVCPUACKVPPI`（参数 `irq`）：清对应 vppi mask、unmask 中断；同时把 `vGIC LR`/VPPI 状态纳入 VCPU 结构 |
| A6 | P1 | `src/syscall.rs:1555-1630`（Domain） | `DomainSetSet` 用 `tcb_set_domain(tcb_id, domain)` 修改 TCB 对象；但 TCB 若绑定 task 则通过 `bound` 改 task.domain —— 与 seL4 `setDomain()`（仅改 TCB 的 tcbDomain；调度器从 TCB 读）等价可接受 | 同 | 无（与 seL4 等价，仅实现为任务镜像）；但 `DomainScheduleConfigure` 校验 `duration == 0 && domain != 0` / start 项 duration≠0 与 seL4 一致 ✓ | — |
| A7 | P1 | `src/syscall.rs:1812-1880`（SchedControl） | 错误码/优先级与 seL4 基本一致；但 **`ConfigureFlags` 未处理已绑定线程的“preserve bandwidth / refill_update”及 `scCore` 迁移**；当前直接 `sc_configure_refills` 覆盖 | seL4：`budget==period` → `refill_new(MIN_REFILLS,...)`；若 SC active 且有 bind 线程且 runnable → `refill_update`（保留带宽）；否则 `refill_new(max_refills,...)`；并设置 `scCore=core`、`migrateTCB`、`schedContext_resume`、`possibleSwitchTo` | 运行中线程改参数可能丢失已用预算/把线程留在 release queue；多核上 `core` 参数被忽略 | 按 seL4 `invokeSchedControl_ConfigureFlags` 分支实现；至少处理 `refill_update` 与 `scCore`/迁移 |
| A8 | P1 | `src/syscall.rs:1882-2000`（SchedContext） | `Bind` 对 TCB 未检查 `isBlocked && !sc_released`；`UnbindObject`/`Unbind` 未 `sc_unbind_reply`/complete yield；`YieldTo` 只唤醒+`yield_budget`+`schedule`，未实现 `scYieldFrom`/`schedContext_completeYieldTo`/`postpone` 语义；`Consumed` 对当前线程只 `charge(1)` | seL4：`decodeSchedContext_Bind` 检查 blocked+`sc_released`；`invokeSchedContext_YieldTo` 设 `tcbYieldTo`，目标欠预算时进 release queue；`Consumed` fold `ksConsumed` | 边界行为不一致（用户态阻塞线程绑 SC 不报 IllegalOperation；YieldTo 不能正确让出给被 postpone 的线程） | 补 blocked 检查、`tcbYieldTo` 语义、Consumed 真实 tick 计入 |
| A9 | P1 | `src/syscall.rs:1085-1520`（TCB） | 与 seL4 decode 不一致：① `SetIPCBuffer`/`Configure` 只检查 1024 对齐（与 seL4 一致；**seL4 没有 page 对齐/不跨页检查**，见 `arch/x86/kernel/vspace.c:651-671`），但**缺 `device frame → IllegalOperation`**（`cap_frame_cap_get_capFIsDevice` 检查）；② `Configure`/`SetSpace` 未 derive cRoot/vRoot cap（只 `is_valid_*`；seL4 先 `deriveCap` 再判 CNode/`isValidVTableRoot`）；③ `Configure`/`SetSpace` 不检查 `slotCapLongRunningDelete`（zombie CNode/VSpace → IllegalOperation）；④ `SetTimeoutEndpoint` 的 `length` 检查：seL4 **只查 extra cap**（不查 length），easyos 仅查 extra cap，**一致**——去掉此条 | seL4 `decodeSetIPCBuffer`→`checkValidIPCBuffer`: cap 为 Frame → 非 device frame（IllegalOperation）→ `IS_ALIGNED(vptr, seL4_IPCBufferSizeBits)` 否则 AlignmentError；`decodeTCBConfigure`/`decodeSetSpace`: deriveCap(cRoot/vRoot) → CNode/`isValidVTableRoot`，且先 `slotCapLongRunningDelete(tcbCTable/tcbVTable)` | ①device frame 可被设为 IPC buffer（seL4 拒绝）；②未 derive 的 CNode/VSpace cap 可绕过派生检查；③zombie 中的 CNode/VSpace 可被当作有效根 | ①`SetIPCBuffer`/`Configure` 加 `object::frame_is_device` → IllegalOperation；②`Configure`/`SetSpace` 按 seL4 derive/validate（`update_cap_data` + `derive_cap_checked`）；③加长期删除（zombie）检查；**不要**加 seL4 没有的页对齐/不跨页检查 |
| A10 | P1 | `src/syscall.rs:1289-1330`（SetSchedParams） | `sc_cap` 非 null 非 SC 返回 `InvalidCap 2` ✓；但 `tcb_set_sc/tcb_set_sc` 与 `sc_bind` 失败不检查；sc bound 到别的 tcb 的判断用 `sc_bound_task(sc_id)>=0 && != target_tid` ✓；`blocked && !active` 判据近似 | seL4：`isBlocked(tcb) && sc_released(sc)` | 近似判据可能误判（阻塞线程 SC 有剩余预算但 head refill not ready） | 暴露 `sc_released()`（ready && sufficient）并替换近似判断 |
| A11 | P2 | `src/syscall.rs:1461-1495`（SetFlags） | 非 call 时直接把任务置 `ST_RUNNABLE`（seL4 `setThreadState(Restart)` 后由 handleInvocation 统一转 Running）；`flags & ~clear` 未 mask `TCB_FLAG_MASK`（set 已 mask） | seL4 `flags &= ~clear; flags |= set & mask`（clear 不过滤） | 行为等价 | —（低） |
| A12 | P1 | `src/syscall.rs:781-940`（CNode Rotate） | 轴心/源同为 null 时：seL4 只检查 `pivotSlot == srcSlot || pivotSlot == destSlot`（IllegalOperation）——easyos 检查的是 `pivot==src` 与 `dest==pivot` ✓，等价；`Rotate` 未按 seL4 在 `srcSlot != destSlot` 时 `ensureEmptySlot(destSlot)` 前先查 `srcSlot != pivot`（顺序差，错误码优先级可不同）；`Copy/Mint` 对 unt末尾 empty src 的 `FailedLookup` 标志/lookup fault 参数用 `src_depth` 而非剩余 bits ✓近似 | 同 | 边界错误码优先级不同 | 对齐检查顺序（pivot==src/dest，再 ensureEmpty） |
| A13 | P2 | `src/syscall.rs:781-800`（CNode Revoke/Delete） | `Revoke` 对 unt末尾派生子树后 `untyped_revoke(uid) + reset_bits`；seL4 `cteRevoke` 不主动清 bitmap（reset 发生在下次 retype 的 `resetUntypedCap`），但对外可见“revoke 后全部可重分配”一致；`Delete` 对 unt 最后一个 cap 调 `reclaim_untyped`（revoke children）——**seL4 `cteDelete` 不 revoke untyped 的 children**（仅当后代被 revoke 后，unt cap 才可被重分配；`finaliseCap(Untyped)` 返回 null，不触发 revoke）。easyos 在 `finalise_cap_value` 中对最后一个 untyped cap 主动 `reclaim_untyped`，属于语义扩展（ktest `cap_untyped_final_*` 已按此写） | seL4 manual §s:cspace-revoke：unt 区域的子对象只由 `CNode_Revoke` 删除；“删除最后一个 untyped cap 不会撤销子对象”（对象仍由其它 cap 引用；否则是 UAF 风险的反向：删除 unt cap 时子对象仍活着，其后 unt 区域被新 unt cap 重用，需先 revoke） | **高**：easyos 删除 unt 最后 cap 会递归销毁其所有子对象（包括其它仍被引用的对象 cap）——但 seL4 中最后一个 unt cap 意味着“unt 区域没有新对象可 carve”，然而子对象本身仍可活；easyos 的 `any_cap_to(Untyped)` 只判 unt cap 最后一份，与 seL4 的“最后一个资源 cap”不同，行为偏离 | 删除 `reclaim_untyped`（改为只清 free_index/记录），保留 `Revoke` 的 children 回收；同步改 ktest `cap_untyped_final_*` 期望（或把该扩展明确列入 X2 并文档化——推荐改为 seL4 语义） |
| A14 | P1 | `src/syscall.rs:606-780`（UntypedRetype） | ① `device && !is_frame` 时 seL4 允许 `newType == Untyped`（`deviceMemory && !Arch_isFrameType(newType) && newType != seL4_UntypedObject` 才拒绝）；easyos 只允许 frame（拒绝 device 内 retype Untyped）——small; ② 未在 `reset` 时设置 cap `free_index = 0`（只在无 children 时）；③ 重试/失败回滚：循环中中途失败不回收已建对象（seL4 `createNewObjects` 无失败路径）；④ `user_obj_size >= 64` 溢出检查在 `object_size_bits` 之后（`1<<64` 已截断/panic?） | 同 | ①device 内 retype untyped 被拒；②逻辑基本 OK（无 children 时 free_index 已在前面取 0，最后 `uc.free_index=cur`）；④`user_obj_size >= 64` 应放前面避免 `<<user_obj_size` 溢出 | ①允许 `new_type == OT_UNTYPED`；④先检查 `user_obj_size >= 64` 再做 size 计算 |
| A15 | P2 | `src/syscall.rs:606-780` | `new_type==OT_CAP_TABLE && user_obj_size==0` 拒绝 ✓；`OT_SCHED_CONTEXT` min bits ✓；`node_depth==0` 用 root cap ✓；`node_depth!=0` 时对 `lookup_target_slot` 后再取 `node_cap` 但错误码 `SE_FAILED_LOOKUP`/missing cap 参数 ✓近似；`num_objects` 上限、`node_size` ✓ | 同 | 与 seL4 基本一致 | — |
| A16 | P1 | `src/syscall.rs:1632-1676`（IRQIssueIRQHandler） | x86 的 `Arch_checkIRQ`：参考配置 `KernelIRQControllerIOAPIC`（默认）下 seL4 对 `IRQIssueIRQHandler` 返回 **IllegalOperation**（`Arch_checkIRQ`：`config_set(IRQ_IOAPIC)` 时 IllegalOperation；只有 PIC 模式才允许 0..15）；easyos 在 x86 上允许 0..15 并硬编码 RangeError >15。另外 seL4 对 **aarch64/riscv** 使用 `ARMIRQIssueIRQHandlerTrigger` / `RISCVIRQIssueIRQHandlerTrigger`（不同 label，参数 `(irq, trigger, root, index, depth)`），`INV_IRQISSUEIRQHANDLER` 在 arm/riscv 架构上**不存在**其 decode 分支 | 见左 | x86 上 PIC 语义与 IOAPIC 配置混用；aarch64/riscv 上 easyos 只接受 `INV_IRQISSUEIRQHANDLER`（label 26）3 参数形式（且 seL4 的 `ARMIRQIssueIRQHandlerTrigger`=63/64 与 `RISCVIRQIssueIRQHandlerTrigger`=46 全都返回 IllegalOperation）。**用户态按 seL4 调用 arm/riscv IRQ trigger 会被拒绝** | 实现 `decode_irq_control_invocation` 的 arm（Trigger/TriggerCore）与 riscv（Trigger）分支：4 参数 `(irq, trigger, root, index, depth)`，`Arch_checkIRQ`（arm/riscv 范围与 reserved timer），`isIRQActive`→RevokeFirst，设置 trigger 到 IRQHandler；x86 按配置选择 PIC/IOAPIC 语义（IOAPIC 模式下 `IRQIssueIRQHandler` 返回 IllegalOperation，61/62 为 IOAPIC/MSI） |
| A17 | P1 | `src/syscall.rs:1679-1780`（x86 IOAPIC/MSI） | `decode_x86_irq_control_invocation` 中 IOAPIC 的 `irq_w` 从 arg6 读 ✓、向量 = irq+0x20 ✓、校验 pin/level/polarity ✓；**MSI** 只校验 bus/dev/func，未保存 `handle`/PCI 元数据；`create_irq_handler` 后 `irq_active=true` 且 `IRQ_STATE` 1；`set_irq_handler_pin` ✓。返回 `SE_RANGE_ERROR` 的 `range_error_min/max` 在 MSI 分支用 `0..MAX` ✓ 但 IOAPIC 分支 `map_pin` 失败写 `(0,1)` 与 seL4 `ioapic_decode_map_pin_to_vector` 错误不同 | seL4 MSI 存 `x86_irq_state_irq_msi_new(bus,dev,func,handle)` 供后续 `irqState` 查询（capDL/中断重映射）；IOAPIC 校验 `ioapic_decode_map_pin_to_vector` 返回 RangeError 的字段是 pin/level/polarity 各自范围 | MSI 无状态记录（后续 IOMMU 中断重映射无法用）；IOAPIC 错误码细节 | 记录 MSI PCI 元数据；IOAPIC 校验错误按 seL4 的 `RangeError min/max` |
| A18 | P1 | `src/syscall.rs:1782-1810`（IRQHandler） | `INV_IRQACKIRQ` 未对 riscv 做“QEMU claim/complete”特殊处理；`IRQSetIRQHandler` 仅检查 `can_send` ✓；`IRQClearIRQHandler` 未清 `IRQ_STATE`（seL4 `invokeIRQHandler_ClearIRQHandler` 删的是 notification cap slot，不改变 IRQ 状态，等价）；x86 自动给 ISA irq≥1 绑 IOAPIC 在 SetHandler 时（seL4 在 issue 时已 `ioapic_map_pin_to_vector`） | 见左 | riscv 中断在 Ack 时未 complete（可能丢中断）；x86 对 ISA issue 的 GSI 在 Set 时编程而非 issue 时，窗口内 IRQ 未路由 | 按 seL4 在 issue 时完成路由；riscv `AckIRQ` 调用 `plic::complete` |
| A19 | P1 | `src/syscall.rs:2002-2045`（ASIDControlMakePool） | 与 seL4 `decodeX86ASIDControlInvocation` 比较：seL4 先 `asid_pool_find_free_slot`? 实际 seL4 顺序：查 extra caps/untyped 类型/`block_size == ASIDPoolBits`/`is_device`? seL4 检查 untyped `ensureNoChildren`（RevokeFirst）与 `freeIndex != MAX_FREE_INDEX`?（seL4 `isUntypedFull` 检查 `free_index == MAX_FREE_INDEX` 即完全未用）；easyos 用 `free_index != 0` → RevokeFirst（等价于未分配）。seL4 还 `memzero(frame, 4096)` + 设置 untyped cap freeIndex=MAX（使 unt 不可再 carve）；easy4 此处在 `create_asid_pool` 后 `untyped_add_child`，并**未**阻止该 unt 再 carve（`untyped_has_children` 会阻止 `derive_cap_checked`，但 retype 的 `has_children` 为 true 时会继续在 free_index 分配） | 见左 | 把 4K untyped 转成 ASID pool 后，同一 untyped 还能继续被 retype（seL4 禁止） | 设置 untyped cap 的 `free_index = 1<<block_size`（full），或 retype 时检查 pool 占用（untyped_add_child 已有 children 计数，但 retype 仍允许） |
| A20 | P2 | `src/syscall.rs:2046-2100`（ASIDPoolAssign） | 校验 vcap 为 VSpace 且未 mapped ✓；池合法性 ✓；分配失败 DeleteFirst ✓；写回 extra slot ✓。但 `vs_id` 取 `cap.kind` 前先查 `is_valid_vspace`？没有，只 match VSpace + mapped ✓。seL4 还查 `asid_pool_registered` 用 `x86KSASIDTable[base] == pool`（easyos `asid_pool_registered` 只查对象 live，未查注册表 —— `asid_pool_register_slot` 是空函数！） | seL4：pool cap 必须真正的 ASID table 项（`asid_pool_cap` 的 base 指向注册池） | 伪造的 AsidPool 对象（若有 cap）可通过校验（目前 AsidPool 只能由 MakePool/boot 创建，风险低） | 实现 `asid_pool_register_slot` 表并在校验时匹配 |
| A21 | P1 | `src/syscall.rs:2151-2430`（Frame） | ① `Page_Map` 对已映射 frame 的重映射检查了同 VSpace/同 VA ✓，但 `remap` 路径调用 `protect_va` 时不检查“VDMA/设备属性”一致；② `Page_MapIO`（x86）：Rights 检查用 `rights & cap.rights` ✓，但未检查 `iospace` 是 **已 assign 的 PCI 设备**（seL4 `pci_request_id == asidInvalid` → InvalidCap 0）；③ `Page_MapEPT` 忽略 `attr`（seL4 `vmAttributes`→EPT cache option）；④ `Page_MapEPT` 只允许 `!cur.mapped`，但 seL4 frame cap 映射状态对 EPT 是 `capFMapType=MappingEPT` + `mappedASID=ept`；⑤ `Page_Unmap` 对 EPT/IOSpace 未清 `bump_frame_refs`（seL4 卸载也释放 ref——easyos 仅在 VSPACE 分支前 bump? 实际在 `if !done && map_type==VSPACE` 后统一 bump -1 ✓）；⑥ `Page_Unmap` for EPT 泛型调用 `ept::unmap(root, gpa)` 未带 size（大页可能不释放） | 见左 | EPT attr 忽略→缓存属性错；MapIO 无 PCI 归属校验→未授权设备可把任意 page 映射到任意 iospace（若拿到 IOSpace cap）；MapEPT 未设 cache 属性 | 按 seL4 `decodeX86EPTPageMap`/`decodeX86IOMapInvocation` 校验与属性转换；IOSpace cap 携带 PCI rid（目前 `boot_task` 给的是 master iospace，rid=0 表示未绑定） |
| A22 | P1 | `src/syscall.rs:2436-2503`（x86 PDPT/PD） | 错误码：对齐错误用了 `SE_ALIGNMENT_ERROR`（seL4 不对齐先 mask 掉低位后不报错：`vaddr & ~MASK(...)`）；`x86_table_invoke` 对 vaddr 做对齐检查并返回 `AlignmentError`，seL4 是**直接向下取整**（`getSyscallArg(0)&~MASK(PDPT_INDEX_OFFSET)`），不报错；并且 seL4 不检查 `parent table present`（PML4 空则 `lookupPDPTSlot` 返回 FailedLookup for PD/PDPT；对 PDPT 只查 pml4 slot 是否 present→DeleteFirst）；`x86_table_invoke` 对 `vspace not assigned ASID` 返回 InvalidCap(1) ✓；但 `x86_table_invoke` Unmap 后没有 `clearMemory`? 有 zero ✓；`attached table` 时未检查 `pt_table_at(level-1)` 对 PDPT(level 1) 是 root ✓。此外 `x86_table_invoke` Map 只检查 `probe_mapped_size(root,vaddr)!=0`（对 PDPT 覆盖 512GiB 的非对齐区域内的 4K 映射会误判 DeleteFirst，seL4 只查 pml4/pdpt slot present） | 见左 | 用户态传非对齐 vaddr 时 seL4 成功（向下取整）而 easyos 报错；对 PDPT/PD 区域内有更低级映射时的冲突判定不一致 | 按 seL4 对 vaddr 向下取整（不报 AlignmentError）；检查该 level 对应 slot 是否 present（`pt_table_at`/probe 对应层级） |
| A23 | P1 | `src/syscall.rs:2505-2596`（PageTable map/unmap） | 对齐检查 `vaddr & 0xfff` 报 AlignmentError；seL4 `decodeX86PageTableInvocation/ARMPageTableInvocation` 也**不检查**对齐，只 `vaddr & ~MASK(PT_INDEX_BITS+PAGE_BITS)` 取整（ARM 同样 `vaddr` 直接用 `lookupPTSlot` 不检查分页对齐，只有 `vaddr > USER_TOP` 检查）；另一方面 ARM seL4 对 PT Map 不要求 `PT cap unmapped`? 要求 ✓，`isValidNativeRoot` ✓，`vaddr > USER_TOP` ✓，`lookupPTSlot` 发现 `ptBitsLeft == PageBits` 或 slot valid → DeleteFirst/FailedLookup 区分；easyos 对 `level > 1 && parent missing` 返回 FailedLookup ✓，对 level==1 (PT cap in x86) `parent missing` 也返回 FailedLookup ✓；`PageTable_Unmap` 要求 final cap ✓ | 见左 | 非对齐 vaddr 错误一致性问题 | 按 seL4 取整（x86/arm PT map），或至少让错误码仅 `InvalidArgument` 而非 Alignment（seL4 文档错误列表有 `AlignmentError` for ARMPageMap，实际代码 checkVPAlignment 对 Frame 有，PT 无） |
| A24 | P2 | `src/syscall.rs:2600-2653`（VSpace） | aarch64 cache 维护：范围检查 `end > user_top` 返回 IllegalOperation ✓（seL4 一致）；`end<=start`→InvalidArgument(1) ✓；`!isValidNativeRoot` seL4 用 InvalidCap(0)，easyos 用 `vspace_root(vs_id).is_none()`→InvalidCap ✓但参数不带 invalid_cap_number（`error::set_invalid_capability(0)` 缺）→ 返回的 errno 一样，MR0 缺 0；`user_top` 对 aarch64：seL4 非 hypervisor 为 0x7fff_ffff_ffff；easyos 0x0000_7fff_ffff_ffff ✓；cache 操作按 VA 迭代 `dc cvau` 步长 64 ✓但未检查该 VA 是否映射到目标 VSpace 的物理页（seL4 走 `resolve_ret` 并仅对有效映射 clean，且要求 range 不跨页 `RANGE_CROSS`? 看 seL4 decode 后续） | 见左 | 包含未映射 VA 时不会报错，且对任意 VA 做 dc 操作可能异常；MR0 缺省 | 按 seL4 逐页 resolve 并对未映射返回 InvalidArgument/RangeError；补 `set_invalid_capability(0)` |
| A25 | P1 | `src/syscall.rs:2655-2832`（VCPU） | ① x86 `ReadVMCS` 长度 <1 返回 `TruncatedMessage`，seL4 `decodeReadVMCS` 长度不足返回 **IllegalOperation**（`if (length < 1) { ... seL4_IllegalOperation }`）；`WriteVMCS` 同理 seL4 返回 IllegalOperation 而非 Truncated；`WriteRegisters` 返回 Truncated ✓（seL4 Truncated）；`Enable/DisableIOPort` Truncated ✓；② `X86VCPUSetTCB` 缺 cap 时返回 Truncated ✓（seL4）；但 `set_tcb` 未处理双向解绑旧 vcpu/旧 tcb 的 `dissociateVcpUTCB`（easyos 只清 task.vcpu_obj，未清旧 TCB 的 `tcb_vcpu` 与旧 VCPU 的 bound）；③ `VCPUReadMSR` 的合法 MSR 列表缺 `IA32_VMX_MISC`（seL4 `decodeVCPUReadMSR` 允许 0x485 读，返回 `IA32_VMX_MISC`）；④ `WriteMSR` 未在 `is_call` 时写 MR0（seL4 `invokeWriteMSR` 总是 `setMR(0, value)`）；⑤ `VCPUWriteRegisters` 无 is_call 返回（正确）；⑥ `TCB_SetEPTRoot` 只在 `target_tid!=0` 且已有 vcpu 时调 `set_ept_root`，若之后绑定 vcpu 则 EPT 根未设置；且 `set_ept_root` 只存 `ept_root_id` 未在切换 vcpu 时恢复；⑦ `ReadVMCS`/`WriteVMCS` 成功路径对 `WriteVMCS` 仅 is_call 时置 RUNNABLE（seL4 `invokeWriteVMCS` 总是 `setThreadState(Running)`），非 call 时状态由统一路径改 Restart 亦等价 | 见左 | 错误码不一致（用户态按 seL4 判 `IllegalOperation` 会对不上）；`VCPUSetTCB` 旧绑定残留；`ReadMSR(VMX_MISC)` 被拒；WriteMSR 不返回 written MR；TCB_SetEPTRoot 绑定顺序敏感 | 按 seL4 decode 错误码修正；实现双向解绑；补 `VMX_MISC` 读；WriteMSR 写 MR0；`TCB_SetEPTRoot` 存 TCB 字段并在 `VCPUSetTCB` 时应用 |
| A26 | P1 | `src/syscall.rs:2655-2832`（aarch64 VCPU） | ① `ARMVCPUSetTCB` 同上双向解绑缺；② `ARMVCPUReadReg`/`WriteReg` 的字段是 **伪 VMCS 字段号**（`0x4000/0x4001/0x4100+i/0x4200...`），而 seL4 aarch64 `seL4_VCPUReg_*` 是枚举（SCTLR=0, CPACR, TCR, TTBR0.., VMPIDR_EL2, SP_EL1, ELR_EL1, SPSR_EL1, CNTV_CTL, ...）；**这是最严重的 aarch64 ABI 偏离**：按 seL4 传 `ARMVCPUWriteReg(ELR_EL1, x)` 会被 easyos 拒绝（field 不在伪字段范围）或写到错误字段；③ `ARMVCPUInjectIRQ` seL4 参数 `(virq u16, priority u8, group u8, index u8)`，easyos 只读 arg0 作为 vector 并设 `HCR_EL2.VI`；④ `ARMVCPUAckVPPI` 完全未实现（返回 IllegalOperation，seL4 清除 `vppi_masked` 并可能 `gic_vcpu_ctrl_lr` ack）；⑤ `ARMVCPUReadReg`/`WriteReg` 未实现完整 `seL4_VCPUReg` 集合（SCTLR/TTBR/MAIR/VBAR/CNTV 等） | 见左 | **aarch64 用户态 VMM 无法按 seL4 语义配置 guest**（无法写 ELR_EL1/SCTLR/HCR 等），无法跑 seL4 VMM；InjectIRQ 语义错误（缺 priority/group/index，不能注入 GICv2/v3 LR）；AckVPPI 缺失 → 虚拟中断无法清除 | 用 `seL4_VCPUReg` 枚举实现 Read/WriteReg（覆盖 SCTLR/CPACR/TCR/TTBR0/TTBR1/MAIR/AMAIR/CIDR/AFSR/ESR/FAR/PAR/VBAR/TPIDR_EL1/VMPIDR_EL2/SP_EL1/ELR_EL1/SPSR_EL1/CSSELR/VDISR/CNTV_CTL/CNTV_CVAL/CNTVOFF/CNTKCTL）；InjectIRQ 按 4 参数注入 vGIC LR（或至少保存 virq/prio/group/index）；实现 AckVPPI |
| A27 | P1 | `src/syscall.rs:2835-2915`（EPT mgmt） | `decode_ept_invocation` 对 Map 的 level 与 label 不匹配时可能已用 `cap.kind` 定 level 而非 label（e.g. 用 `INV_X86EPTPDMap` 调 PDPT cap：level 由 cap 决定而非 label，会映射成 PDPT 仍接受）；seL4 `decodeX86EPTInvocation` 按 `invLabel` 分派到 `decodeX86EPTPDPTInvocation` 等，且每个只接受自己的 label（错误 label→IllegalOperation）；另外 seL4 Map 参数第二个是 `attr`（EPT VMAttributes），easyos 读后忽略；Unmap seL4 要求 final cap（non-final→RevokeFirst），easyos 未检查；`align = 1 << (12 + 9*(3-level+1))` ✓；`table_at` 冲突→DeleteFirst ✓；`attach_table` 后设置 `parent/gpa` ✓；Map 后未 bump/记录 EPT 层引用（无需） | 见左 | 错误 label 被接受（ABI 宽松但行为错）；Unmap 可撤销仍有派生 cap 的表；attr 忽略 | 按 label 校验 level；Unmap 加 `cap_has_children`→RevokeFirst；attr 转 EPT cache 位 |
| A28 | P1 | `src/syscall.rs:2917-2935`（IOPageTable） | `decode_iopagetable_invocation` 对 Map/Unmap **直接成功返回**（空实现）——完全不校验、不映射、不写回 cap | seL4 `decodeX86IOPTInvocation`：Unmap 要求 final cap（RevokeFirst），否则 `performX86IOPTInvocationUnmap`；Map 要求 length≥1 + extra cap，check cap not mapped，io_space 为 `cap_io_space_cap` 且 `capPCIDevice != asidInvalid`，写入 VTD context entry 或 lookup 下级 slot，写回 cap mapped/level/ioasid | **高**：I/O 页表对象 capability 可“假成功”，VMM 以为 DMA 页表已建立，实际 IOMMU 无翻译/未绑定 → DMA 失败或（若仅 context 存在）翻译到旧表 | 实现真实 `iospace` I/O 页表映射（包含 context root 安装、二级页表 walk、写回 cap）；补齐 `decode_iopagetable_invocation` 的校验与错误码 |
| A29 | P2 | `src/syscall.rs:2937-3030`（IOPort） | `decode_ioport_control_invocation` 未检查端口范围是否已被占用（seL4 `isIOPortRangeFree`→RevokeFirst）与 `last_port < first_port` 的 InvalidArgument(1)（easyos 用 RangeError）；`decode_ioport_invocation` **未检查操作是否在 cap 的 [first,last] 范围内**（seL4 `ensurePortOperationAllowed`）→ 任意 IOPort cap 可操作全部 65536 端口（权限放大缺陷）；`In` 结果在非 call 时也写 MR/msgInfo（seL4 仅 call 时） | 见左 | **高**：IOPort 权限失效（拿到 1 个端口 cap 即可 in/out 任意端口） | 在 `decode_ioport_invocation` 按 `ioport_range(id)` 校验 `port..port+size-1` 在范围内；控制 issue 加占用检查（全局 bitmap）与范围错误码 |
| A30 | P2 | `src/syscall.rs:77-145`（dispatch debug/set_tls） | `SYS_SET_TLS_BASE`（-33）直接改 `t.tls_base` 并写硬件，但**不校验当前线程是否有预算**（seL4 在 `MCS_DO_IF_BUDGET` 内）；`SYS_DEBUG_PUT_CHAR`/`HALT` 未在 `CONFIG_PRINTING=n` 时拒绝；`SYS_DEBUG_NAME_THREAD` 按 `len = min(length,15)` 而非 seL4 的 strnlen（读到 NUL 截止；且 seL4 对非 TCB cap/超长 halt） | 见左 | 小 | 按 seL4 处理（可后续） |
| A31 | P1 | `src/syscall.rs:344-412, 3014-3040`（handle_fault / timeout_fault_pub / complete_invocation_success） | seL4 MCS `faulthandler.c:15`：`handleFault` 调 `sendFaultIPC(tptr, handlerCap, tptr->tcbSchedContext != NULL)` 即**有 SC 时允许捐赠**，`sendFaultIPC` 调 `sendIPC(true, **false**, ...)`（fault IPC 的 do_call=false，不是 Call）；`handleTimeout` 调 `sendFaultIPC(..., false)`（超时 handler 不捐赠）。easyos 序列；`handle_fault` 两个问题：① `can_donate = t.sc_period != 0` 用 period≠0 判“有无 SC”，**round-robin SC（period=0）被误判为无 SC→不捐赠**；应以“绑定了 SC（`sc_obj != 0` 且 SC live）”为准；② `send_ipc(true, **true**, ...)` 传 `do_call=true`，seL4 是 `do_call=false` → 语义上把 fault IPC 当成 Call（对方必须 reply 才唤醒、且 `call_seq/reply` 逻辑不同）；`timeout_fault_pub` 也传 `do_call=true`（应为 false）；③ `complete_invocation_success`/`handle_invocation` 错误路径把状态置 `ST_RESTART`（seL4 syscall error 保持原状态，只在 Restart 时由 activateThread 转 Running）——与未阻塞线程等价，低 | `faulthandler.c:15-52`；`sendIPC(true, false, badge, canGrant, canGrantReply, can_donate, ...)`；`handleTimeout` can_donate=false | round-robin SC 的线程在 fault 时不捐赠 SC；fault 被当作 Call 改变对端/调用者状态语义（如 fault handler 不 reply 则 faulting 线程永久 BlockedOnReply 而非 seL4 的 BlockedOnFault 行为） | `handle_fault`：`can_donate = sc_obj != 0 && sc_live(sc_obj)`（不看 period）；`send_ipc(..., do_call=false, can_donate,...)`；`timeout_fault_pub` 同 `do_call=false, can_donate=false`；不要改成 `can_donate=false` |
| A32 | P1 | `src/syscall.rs:428-495`（handle_recv） | `handle_recv` 对 `REPLY_RECV`: 先 `handle_invocation(...,first_phase=true)` 然后 `if fault.ty==FAULT_NULL { handle_recv }`。seL4 `SysReplyRecv`：`ret = handleInvocation(false,false,true,true,reply)`；若 preempted 则 break；**否则（包括 syscall error）继续 handleRecv**? 实际 seL4：handleInvocation 返回 EXCEPTION_NONE 时（包括 syscall error，因为错误被 replyFromKernel_error 吃掉）继续 `handleRecv(true,true)`；只有 `EXCEPTION_PREEMPTED` 才 break。easyos 用 `fault.ty == FAULT_NULL` 判断：若 first phase syscall error 发生在 CNode 上不会设 fault（fault 仍 null）→ 继续 recv ✓；若 `reply_cptr` 查找失败设 fault → 不 recv，但 seL4 在 handleInvocation 内 lookupCap 失败 `isBlocking=false` 不会 handleFault（`if isBlocking { handleFault }`）→ 所以 seL4 会继续 recv，easyos 会因 fault.ty!=null 不 recv；且 `handle_invocation` 错误路径始终 `sched::task_mut(tid).state = ST_RESTART`，可能覆盖被 reply 路径设置的阻塞状态 | 见左 | ReplyRecv/NBSendRecv 在 first-phase 查找失败时的语义偏离 | 让 `handle_invocation` 返回是否继续；first_phase 失败不计入 fault、继续 handle_recv（并在错误路径不覆盖已阻塞状态） |
| A33 | P1 | `src/sched/ipc.rs:540-620`（receive_ipc） | 与 seL4 `receiveIPC` 比较：① 当 bound notification active 时 `complete_signal` 后直接 return，**未处理 thread 已绑定的 reply_obj**（seL4 `completeSignal` 同样直接返回，但 seL4 在 `handleRecv` 里 lookupReply 后调用 `receiveIPC`，reply cap 已 lookup 并随后由 `completeSignal`? seL4 `completeSignal` 不处理 replyPtr，但 `replyPtr` 在 `receiveIPC` 开头若存在且 `reply_tcb` 指向别的线程会 cancelIPC；easyos 无该检查）；② seL4 `receiveIPC` 在阻塞 recv 且 thread 有 bound notification 时 `maybeReturnSchedContext`（归还从 ntfn 捐赠的 SC），easyos 无；③ 阻塞 recv 时 `t.pending_reply_obj = reply_obj` 但 `reply_obj`（从 replyRegister 查到的 Reply cap）在 seL4 中是保护到被 sender 使用时才 link，且 seL4 `replyPtr->replyTCB = reply_tcb_new(thread, capCanGrant...)` 把 reply 指向当前接收者——easyos 只在 sender 阻塞（do_call）时才 `reply_obj_set(reply_obj,...,seq)`，未在 recv 阻塞时记录 reply 归属，且 `reply_obj_set` 的 seq 用 `st.call_seq`（0 永不递增！`call_seq` 全仓无递增）→ `do_reply_transfer` 的 `ct.call_seq != seq` 检查：sender 的 call_seq==0 与 reply.seq==0 相等所以通过，但若将来复用 reply 对象会误匹配；④ `if do_call && (can_grant||can_grant_reply)` 检查：seL4 用 **sender 的** canGrant/canGrantReply（来自 cap）——easyos `receive_ipc` 取 `sender.blk_can_grant` ✓；但 `send_ipc` 非阻塞分支：当 receiver 存在且 `do_call` 时若没有 grant 设 `ST_INACTIVE` ✓；`send_ipc` 的 blocking 分支在 receiver 不存在时 `t.state=BLOCKED` 后仍可能继续 `schedule()` ✓；⑤ `send_ipc` 非 call 非 fault 直接 `t.state=ST_RUNNABLE` 并 `switch_prep_locked(dest,true)`，但未 `rq_enqueue` sender（sender 变 runnable 但未入队！`switch_prep_locked(dest,true)` 的 keep_prev 是 enqueue dest 不是 sender）— 实际 `task_mut(thread).state = ST_RUNNABLE` 后没有 `rq_enqueue_locked(thread)` → **发送者丢失运行队列**（NBSend/Send 到等待接收者时，sender 线程被踢出运行队列直到下次事件） | 见左 | 被唤醒的 sender 无法再次被调度（丢运行队列缺陷）；reply 链/seq 不严格；SC 归还缺失 | 在 `send_ipc` 非 call 分支 `rq_enqueue_locked(thread)`（或保持运行时不 enqueue，需确认 `switch_prep_locked` 对 prev 处理）；`call_seq` 递增；阻塞 recv 记录 reply 归属；`maybeReturnSchedContext` |
| A34 | P1 | `src/sched/ipc.rs:300-380`（handle_fault_reply / copy_fault_reply_mrs） | `handle_fault_reply` 的 `FAULT_TIMEOUT` 返回 `label == 0` 但 seL4 对 Timeout reply 还要 `copyMRsFaultReply(MessageID_TimeoutReply, min(length,n_timeoutMessage))`（把回复的寄存器写回被超时线程上下文）；easyos 只判断 label==0，**丢弃回复寄存器**（被超时线程恢复时的用户寄存器不更新）；`FAULT_CAP`/`FAULT_VM` 返回 true（seL4 `Arch_handleFaultReply` VM 返回 true，Cap 返回 true ✓）；未知 syscall/用户异常 `copy_fault_reply_mrs` ✓；但 `copy_fault_reply_mrs` 从 sender 的 MR/ipc 读，设置到 `receiver.regs[r]` 对 gp regs（TLS/TPIDR）不处理（如 `GP_REGS` 中负值 -1/-3 被 `r>=0` 过滤——seL4 会写 TPIDR） | 见左 | Timeout fault handler 回复的寄存器丢失；ARM/x86 TLS 通过 fault reply 写不生效 | 实现 `TIMEOUT_REPLY_MESSAGE`（各 arch 的 17/34/32 项映射）；`copy_fault_reply_mrs` 支持负索引特殊寄存器（用 `ctx_set`） |
| A35 | P1 | `src/sched/ipc.rs:190-250`（do_ipc_transfer） | `do_ipc_transfer` 的 extra caps：seL4 `transferCaps` 只用 `current_extra_caps.excaprefs[0]`（一次最多 1 个接收槽，`getReceiveSlots` 只返回一个 slot）；easyos 支持 up to 3 个连续放入 `dest+0` 后 `dest=None`（第 2 个 start break）→ 实际也只放 1 个 ✓；但 seL4 对 unwrapped endpoint cap 仍继续循环（i 递增），easyos 在 unwrapped 时 `extra_caps_count=i+1`、`continue` ✓；seL4 对 `cap==null` 的 extra cap（excaprefs 非 null 但 null cap）`deriveCap` 返回 null→break；easyos `lookup_extra_caps` 会 push `EMPTY_CAP`，`derive_cap` 后 set 空 cap? `s.set(receiver, nc)` 会把 EMPTY_CAP 写入 slot（相当于没有 cap，但 `extra_caps_count` 递增并 break 后 `extra_caps_count` 可能标成已有 cap）——小偏差；`do_ipc_transfer` 接收方的 `msgInfo` 长度用 `msg.len`（load_msg 会 min(MSG_WORDS)）✓；`load_msg` 在 <4 MR 时读寄存器、>=4 读 ipc buffer ✓ | seL4 `transferCaps` 的 `info.extraCaps = i`（成功传输个数），easyos `extra_caps_count=(i+1)` 在失败/break 时未回退 | 小 | 对齐 `transferCaps` 的 i 计数与 null cap 处理 |
| A36 | P1 | `src/sched/mod.rs:1290-1350`（SMP AP loop） | `ap_scheduler_loop` 每次循环只是 `schedule()` 后 `AP_STAGE=11`，没有处理 IPI/TLB shootdown 响应（那在 idt 0x30 分支）；但 AP 的 timer `enable_lapic_timer(0x20)` + `clock` 只有 BSP 推进；`preempt(from_user)` 里 `if me != 0 && !AP_READY` 才检查，`SCHED_ACTIVE` 等；`run()` 主循环 `if RQ_ATOMIC[0].0.load == 0 { spin; continue; }` —— **BSP 只检查 core 0 的运行队列**，如果 BSP 上无任务但 AP 队列有任务，BSP 空转（不影响 AP 运行但 BSP 空转耗 CPU）；且 `any_runnable()/any_pickable()` 全局扫描，`pick_next` 只取本核队列 → 任务 `pref_cpu` 错配时可饿死；`set_pref_cpu` 仅在改亲和时迁移 | seL4 SMP 每核独立调度、`migrateTCB` 在 affinity 改后迁移，不要求用户态约束 | 多核：若任务绑定到 core 1，但 BSP 没有 core 0 任务时 BSP 空转；`all_user_tasks_done` 认为 runnable（core 1 上）没完成 → 不会退出；基本可运行但 CPU 空转 | 性能/健壮性：BSP 主循环检查 `any_pickable()` 而非只看 core 0 队列；AP 循环目标队列有活才 schedule（已有 has_work） |
| A37 | P1 | `src/sched/mod.rs:748-860`（switch） | `switch_prep_locked(next, keep_prev)` 与 `schedule()` 里有一段完全重复的 switch 准备逻辑（switch_to 用前者，schedule 内联后者）——两处逻辑必须同步修改，已有细微差异：`switch_to` 在 `keep_prev && prev!=0 && runnable` 时 enqueue prev，但 `schedule()` 里无条件 enqueue runnable prev ✓；`switch_prep_locked` 与 schedule 都调用 `vspace_switch_out(prev.cr3)` / `vspace_switch_in(next)`，但当 `next == 0`（idle）时 `CR3` 用 `IDLE_CR3[c]` 且 **没有 `vspace_switch_out` 当前 next?** prev 已 out ✓；`need_flush` 仅比较 gen 与 `tlb_seen`，fresh map 只 bump gen 不 shootdown ✓（除 map 到当前核已缓存的同 VA？fresh 不会覆盖）| 同（实现自洽） | 维护性差；重复代码有漂移风险 | 重构为单一 `prepare_switch(prev,next,keep_prev)` |
| A38 | P1 | `src/sched/mod.rs:1350-1405`（deliver_user_fault） | `deliver_user_fault` 记录 fault 到 task，`handle_fault_pub`，之后 `if faulting || st == BLOCKED || st == INACTIVE { schedule(); }`；`handle_fault` 对无 fault handler 设 `ST_INACTIVE`，但**未恢复 `t.regs` 到 trap frame 之外**；对缺省 handler seL4 会把线程停为 Inactive ✓；fault 时 `sc_charge_consumed(sc,1)` 近似 seL4 `MCS_DO_IF_BUDGET`（实际扣真实 ticks）| 见左 | 小：fault 计费 1 tick 而非实际；`deliver_user_fault` 未检查 `fault` 是否已有 fault handler 的 `can_grant`/`can_grant_reply`（handle_fault 查 ✓） | — |
| A39 | P2 | `src/object/notify.rs:1-120`（notification） | `notify_signal` NTFN_IDLE 时若 `bound_tcb>=0` 尝试 `notification_wake_bound`：seL4 `sendSignal` 当 ntfn 有 bound TCB 且 TCB **BlockedOnReceive** 时 cancelIPC+wake，否则置 Active；easyos `notification_wake_bound` 只处理 `blk_kind==BLK_RECV`（包含阻塞在 endpoint recv，seL4 也处理任意 BlockedOnReceive ✓ 注释也如此），但 seL4 还会处理 `ThreadState_RunningVM`（VM 异步通知）——easyos 无 VM 异步状态；NOT WATING 时 `pop()` 后 `clear_queue_slot_pub(tid,false)` — seL4 dequeue + set running + badge；wake 后通知状态回 Idle 当队列空 ✓；`NTFN_ACTIVE` 时 badge OR ✓；`notification_bind_tcb` 拒绝 ntfn 已被别的 TCB 绑定 ✓ 但 `notification_unbind_tcb(ntfn)` 只清 `bound_tcb` 未清 **TCB 的 bound_ntfn**（由 caller 清）——解除绑定路径 `finish unbind` 在 syscall 里清了 ✓；`notify_signal` 在 WAITING 分支 `notification_deliver_wake` → `maybe_donate_ntfn_sc` 检查 `t.sc_obj==0` ✓ seL4 `MCS_DO_IF_SC(dest, ntfnPtr)` 在 ntfn 有 SC 且 dest 无 SC 时 donate ✓ | 见左 | 基本一致；小：`NTFN_WAITING` 队列空置 IDLE 与 seL4 条件一致 | — |
| A40 | P2 | `src/object/notify.rs:157-230`（IRQ 表） | `IRQ_STATE` 仅 0/1/2 且 `u8` 数组 256；`irq_is_active` 把 reserved(2) 视为 active ✓；`create_irq_handler` 设 active；`irq_reserve_timer(0)` 只在 x86 main.rs 调；**aarch64/riscv 未 reserve 内核 timer IRQ**（aarch64 用 CNTHP PPI 26 / GICv3? riscv 用 MTI 或 SBI timer 非 PLIC source）所以不会与 PLIC/GIC SPI 冲突 — 但 aarch64 timer 以 PPI 26 存在，用户可用 `IRQIssueIRQHandlerTrigger` 申请 PPI 26? 目前 arm/riscv 分支未实现（见 A16），但若实现需拒绝 timer PPI；`IRQ_STATE` 在 handler 销毁时清 active ✓ 但 reserved 值 2 会被清成 0 → `deletingIRQHandler` 不会销毁 reserved（因为 reserved 不可 issue）✓ | 见左 | 小 | 文档化 timer IRQ reserved 行；实现 arm/riscv trigger 时检查 `IRQ_IS_PPI`/reserved |
| A41 | P1 | `src/boot_task.rs:355-430`（BootInfo untyped） | `untyped_start = slot` 仅在第一个 RAM untyped 成功时常量；但 `slot` 先 `NUM_INITIAL_CAPS`，ram untyped 循环里 `give_cap_raw(t, slot as usize, cap)` 失败时 `destroy(uid)` 且 **break 但 untyped_start 仍可能 0**（若第一个失败）；device untyped 追加在 RAM 后 ✓；`BI_NUM_IOPT_LEVELS = 0` 硬编码（seL4 x86 IOMMU 时 = 4/3/2 依据 VT-d 能力；easyos `CONFIG_IOMMU=true` 应填实际 level，目前 0 → 用户态以为无 I/O 页表层级）；`KERNEL_RESERVE_FRAMES=8192`（32 MiB 保留不给 root）→ **seL4 把除内核镜像/rootserver 对象外所有可用 RAM 都作为 untyped**（不留 runtime reserve）；easyos 保留 32 MiB 是 X（内部 PMM 分配依赖，见 §2 X1）；`create_untypeds` 只取 `largest_free_run()`（单段），若内存碎片/多段会漏给 root 其它可用段（seL4 遍历所有 freemem 段）；`untyped_list` 上限 230 包含 device；`dev untyped` 最多 96 且合并后区间可能超 230 被截断（不报错） | 见左 | `numIOPTLevels=0` 与 `CONFIG_IOMMU` 矛盾；多 RAM 段内存丢失；device 超限静默丢失 | 用 PMM 全部 free runs 建 unt；`BI_NUM_IOPT_LEVELS` 按 `CONFIG_IOMMU`/DMAR 填 4（或 VT-d `x86KSnumIOPTLevels`）；device 截断时打印告警 |
| A42 | P1 | `src/boot_task.rs:230-350`（device untyped carve） | 合并/裁剪后 `merged` 里 `pages` 标志仅当 `pages && merged.start == cb` 保留；合并区间若起始是 pages=false 后续 page slot 被合并 → 整段按 power-of-2 分配（不是 4K 粒度）→ 驱动的 `CAP_DEV_UNTYPED(n)` 4K 假设失效（ktest 依赖 device untyped bits=12，仅当 slot 独立不合并时成立；实际 QEMU virt 上 UART/GIC/virtio 等相邻可能合并成大块） | seL4 用真实 memory map `reserved` 区间统一 carve，4K 粒度 device untyped 只在地址对齐/块切分边界自然产生 | 可能给出大块 device untyped（bits>12），用户态按 4K 取失败 | 保持 slot windows 独立 4K 粒度（不与 device ranges 合并）或按 4 KiB 粒度 carve 全部 device 区间（受 230 上限约束需分桶优先） |
| A43 | P1 | `src/boot_task.rs:145-165, 578-590`（InitThread 槽） | 槽分配：`CAP_INIT_THREAD_VSPACE` 在 ASID allocate 后 `give_cap_raw` ✓ mapped；`CAP_INIT_THREAD_SC` 在 `create(object SchedContext)` 后 `MIN_SCHED_CONTEXT_BITS` 但 `sc_configure(sc,100,100)`（round-robin period=0 语义应为 budget=100, period=0；这里传 `period=100` 使 `sc_configure_refills` 存 `(100,100)` **非 round-robin**！seL4 `configure_sched_context(sc, MIN_REFILLS, usToTicks(BOOT_THREAD_TIME_SLICE*US_IN_MS))` → `refill_new(sc, MIN_REFILLS, timeslice, 0)` round-robin period=0）；`init_thread_sc` 的 size bits 为 `MIN_SCHED_CONTEXT_BITS` ✓；`CAP_INIT_THREAD_TCB` 先 create Tcb 再 `tcb_set_slot(CTABLE/VTABLE)`，但 `task.tcb_obj` 绑定，TCB 的 `tcb_bound_ntfn/tcb_sc` 未设（`tcb_set_sc` 有）✓；`CAP_INIT_THREAD_IPCBUFFER` Frame 是 `create(Frame)` 分配的**另一个** `ipb_phys`? 用 `ipb_phys = task_ref(t).ipcbuf_phys`，`ipb_page = ipb_phys & !0xfff`，`create(Frame)` 内部又 `pmm::alloc_frame()` 然后立刻覆盖 `e.frame = ipb_page` → **泄漏一个 PMM frame**（`create` 每次 alloc 一页，随后 `e.frame` 被改成已有 ipb_page，原 alloc 的 page 永不释放）！同样 `CAP_BOOTINFO_FRAME` 的 `create(Frame)` 后覆盖 `e.frame = bi_phys` 泄漏一页；`extra bootinfo` 每个 Frame `create()` 再覆盖 `e.frame = pa` 泄漏 extra_pages 页；`userImage` frames `create()` 再覆盖 `e.frame = pa` 每页泄漏；`payload` 每个 frame 同样 `create()` 后覆盖 → **启动期每页泄漏一帧**（root task 可达内存减少，可能 OOM/ktest 计数偏差） | seL4 rootserver 对象从 `rootserver_mem` 一次性 carve，不重复 alloc | **缺陷（资源泄漏）**：每创建一个“已知物理地址”的 Frame 都多占一个 PMM 帧 | 提供 `object::create_frame_at(phys, size, from_untyped)` 直接建对象不调 `pmm::alloc_frame`；boot_task 所有已知 PA 的 Frame 改用它 |
| A44 | P1 | `src/boot_task.rs:390-430`（用户镜像页 Frame） | `userImageFrames` Frame 用 `create()` + override 也泄漏（同 A43）；`userImagePaging` 只遍历 `root_image_va()` 的 **前 64 页** 收集 page table PA（`vpages.min(64)`），且 `add_va` 按 PA 去重（seL4 对每个 level 每段 vaddr 各给一个 PT cap，同表只给一次? seL4 `create_it_pt_cap` 每个 vptr 一次，同一表可能被多次 `provide_cap` 若跨多 PML4 边界）——近似；`userImagePaging` 给的 PageTable cap 未设 mapped/level（`pagetable_object_by_pa` 建 borrowed 对象 `frame_size=0x100|level` ✓） | 见左 | 大镜像（>64 页）的页表 cap 不全；泄漏 | 遍历完整 vpages；用 `create_frame_at` |
| A45 | P3 | `src/boot_task.rs:430-470`（extra BI） | `extra_pages` 按 `extra_need` 向上取整到页（非 2 的幂）；seL4 `calculate_extra_bi_size_bits` 取 2 的幂帧数（`BIT(size_bits)` 页，`extraBIPages` 区域长度是 2 的幂）。这是**格式/布局差异**，不是功能缺陷：`extra_len` 仍是实际 used bytes，chunk 遍历按 `extraLen` 不受影响；`extraBIPages` 只给实际页的 Frame cap | seL4 2 的幂 over-allocate | 用户态/工具若按 2 的幂假设 `extraBIPages` 长度会不符（当前 ktest 不依赖） | 文档说明 easyos 用精确页数；或在需要与 seL4 BootInfo 完全一致时改 2 的幂（低优先） |
| A46 | P1 | `src/sched/mod.rs:700-745`（schedule/pick） | `pick_next` 只在当前核 `rq_pop_locked(me)`，找不到返回 `from`（不变）；BSP 主循环 `if RQ_ATOMIC[0]==0 spin`；多核下 `possible_switch_to` 若 target.pref_cpu != me 只 enqueue 不 IPI 唤醒目标核，靠目标核空转轮询或节拍；`ap_scheduler_loop` 在 AP 上没有 `domain_tick`（seL4 每核/全局 scheme），AP 也不接收 timer 推进 domain | 见左 | SMP 调度时延/域切换不完整 | P3：AP 进入 `schedule` 前做 domain 检查；cross-core wake 发 IPI |
| A47 | — | `src/sched/ipc.rs` / `src/syscall.rs:820-835` | **非缺陷（对齐）**：seL4 `invokeCNodeCancelBadgedSends` 即 `if (badge) cancelBadgedSends`（`src/object/cnode.c:325-334`）；`hasCancelSendRights`（send+receive+grant+grantReply）与 easyos `decode_cnode_invocation` 一致 | 同 | — | 无需修改 |
| A48 | P2 | `src/object/untyped.rs:447-463`（untyped_revoke） | 用物理地址区间 `frame >= base && frame < base+len` 判定“子对象”；对 **side-table 对象**（Endpoint/Notification/CNode 等 `frame == base` 为 untyped 内偏移地址？）看 `retype_one`：Endpoint `init_entry(ty, base, 0, true)` → `frame = base`（untyped 内基址），若批量 retype 多个对象，每个 `addr = base+cur` ✓；但对 `Tcb`/`Frame`/`PageTable` 等 `frame` 是 untyped 内地址，**但 `create_task_in_space/ensure_task_for_tcb` 的 side-table 可能 `frame=0`**；且 `untyped_revoke` 循环 `break if total>1024` 会**截断未完成 revoke**（>1024 子对象只删前 1024 个，不报错，留下撕裂状态） | seL4 `cteRevoke` 无 1024 上限（用 MDB 链遍历，preemptionPoint 可重入） | 大 untyped（如 4 GiB unt 里 4K frame 上百万个? fanout 限制每 cap 256 但可多 cap）revoke 不彻底 | 移除 1024 上限（或用 preempt_point 循环直到空） |
| A49 | P2 | `src/object/untyped.rs:43-70`（untyped children） | `untyped_add_child` 每次 retype 成功一个对象 `children += 1`，`destroy` 时 `untyped_remove_child` 减；但 `untyped_reset_children(uid)` 只在 Revoke/最后一个 cap 时置 0，之后 `destroy` 子对象会再 `saturating_sub`（0→0 安全）；若 `untyped_revoke` 因 A48 截断，`children` 仍 >0；`has_children` 判定用来决定 `free_index` 重用（seL4 `ensureNoChildren` 用 MDB 关系，且区分“无 children 则 free_index=0 并 reset”）→easyos 用计数近似 ✓；但 `untyped_add_child` 对 **child untyped** 也计数（seL4 child untyped 是父的 MDB child ✓），而 retype 里 `if new_type != OT_UNTYPED { untyped_add_child }` — **不给 child untyped 登记父**！子 untyped 的 `untyped_parent` 为 0 → 父 revoke 时 `untyped_revoke` 按地址范围仍能找到子 unt（跳过 `e.ty == Untyped`! `if e.ty == ObjType::Untyped { continue; }`）→ **父 revoke 不会销毁子 untyped 对象**；且子 unt 的 free_index/children 独立 | seL4 `Untyped_Retype` 创建的 child untyped cap 是父 cap 的 MDB child（`cteInsert`），`CNode_Revoke` 父会删所有 child untyped cap 并触发对象 finalise | 父 untyped revoke 后子 untyped cap 仍存活且能继续 retype（内存隔离泄漏/别名） | `untyped_revoke` 不要跳过 `Untyped`（递归释放子 unt 对象）；或按 `untyped_parent`/MDB 移除 child unt cap；`retype` 对 child untyped 也 `untyped_add_child` |
| A50 | P2 | `src/object/untyped.rs:360-375`（create_boot_untyped / create_device_untyped） | `create_device_untyped` 要求 `bytes.is_power_of_two()` 且对齐；`boot_task` 传入的 dev 块已是 2 的幂 ✓；`create_boot_untyped` 不检查对齐/幂（由调用方保证）✓；`init_entry(..., from_untyped=false)` for boot unt；destroy 时 `from_untyped=false` 走 `free_frame` 每页 → 若 root task 删除 boot untyped 的 cap 会把 boot 内存还 PMM（合理？boot 内存本就 root 的）；`device untyped` `from_untyped=false, is_device=true` → destroy 走 device 分支只 unmap 不 free ✓ | 同 | — | — |
| A51 | P2 | `src/object/lifecycle.rs:96-285`（destroy） | 多处：① `destroy` 在 `free_obj_slot(i)` 之后 `(*objs())[i].frame` 读取 —— `free_obj_slot` 只置 `live=false` 不清 frame ✓；② `if t == ObjType::Tcb { kill_task(bound) }`：`kill_task` 调 `release_task_objects` 等；③ Device untyped branch 里重复计算 pages 且对非 untyped 使用 `dead_fsize`（设备 Frame size ✓），但 device object `frame` 是 MMIO 地址，`unmap_frame_everywhere` 对每个 task `arch::unmap_frame` **按物理地址扫所有 PTE 并清掉**（会 unmap 其他 VSpace 里映射的同一 MMIO 页——seL4 只 unmap 该 cap 的映射）；④ non-device `from_untyped && owns_frame` 的 `pages` 对 `Endpoint/Notification/...` 未 unmap（side-table 无帧 ✓）；⑤ `free_obj_slot` 后 `untyped_remove_child(id)` 用 `idx(id)` 仍可定位 `untyped_parent`（字段还在）✓；⑥ `VSpace` destroy `vspace_free_asid` 在 `free_obj_slot` 前 ✓；⑦ `EptPml4` `ept_destroy(root)` 后 `(*objs())[i].frame = 0`✓ | seL4 finalise 按 cap 的 mapping 信息 unmap，不全局扫 | 设备 unmap 范围过大（会影响共享同一 MMIO 的其他 VSpace 映射），在多 VMM/下可能误删 | 按 cap/映射记录 unmap；或接受（设备 frame 通常唯一映射）并文档化 |
| A52 | P2 | `src/object/tcb.rs:541-660`（ASID pool） | `asid_pool_free(asid)` 按 `asid >> ASID_POOL_INDEX_BITS` 找 pool slot，但 `asid_base` 已是 `base<<ASID_POOL_INDEX_BITS`；`vspace_set_asid` 用对象 `asid_used` 存 ASID **与 pool 的 `asid_used` 位图同字段名**（VSpace 对象复用 `asid_used` 字段存 asid 值 ✓ 无冲突）；`asid_pool_alloc` 从 `base + bit`（bit from 0）并跳过 `base+bit==0`；`ASID_POOL_INDEX_BITS=9`, `NUM_ASID_POOLS_BITS=3` 与 x86 seL4 一致 ✓；`asid_pool_free` 的 `bit = asid - e.asid_base` 对 asid_base 正确；`vspace_free_asid` 调 `vspace_get_asid` 若 VSpace 从未分配 asid=0 跳过 ✓ | seL4 `ASIDPool` 使用 array of asid_map_t（支持 EPT/VTD 类型），easyos 只存位图（无 EPT/VTD asid 分配 type） | 多 VSpace/EPT 共享 ASID 空间语义不够（ASYNC 分配无 type） | P3：扩展 pool entry 记录类型（VSpace/EPT/IO）如 seL4 |
| A53 | P1 | `src/arch/x86_64/vmm.rs:440-500, 637-677, 1098-1285`（VMX 运行机制） | ① `vmxon_core()` 只保存 **单核** `VMXON_REGION`（全局 static），多核上同 BKL 但 VMXON 是 per-core 硬件状态，一个核 `VMXON` 后另一个核 `create()` 认为已在该核 VMXON→直接返回 rev 而未真正在本核 `vmxon`；② `create()` 每次都 `vmxon_core()`，`destroy()` 无条件 `vmxoff_core()` 并 free VMXON 区——若同一核还有其它 live VCPU，销毁一个会把该核的 VMX root 关掉，其它 VCPU `run()` 失败；③ `VMXON` 区地址/清空后没有按 SDM 要求设置 `revision` 到 region 前 4 字节（`write_unaligned(p, revision)` ✓ 有）；④ `run()` 里 `if v.guest_gs_base != 0 { vmwrite(GUEST_GS_BASE) }` 和 `guest_kernel_gs_seen` 守卫是工作区里为 Linux guest 调试留下的 heuristics，注释大量 “nested KVM proven/not honored” 等——**seL4 VMCS 由 guest 全权 vmwrite/VM-entry 载入，内核不做 host MSR 手工保存/恢复**（seL4 用 VM-entry/VM-exit MSR load/store lists）；easyos 绕过 lists 手动 `wrmsr` 恢复 host STAR/GS——这是为 nested KVM 兼容的 hack（X/性能），但在裸机上会导致 guest MSR 状态竞争与延迟；⑤ `run()` 中 `VIRT_SYSCALL_MSR` 仅当 guest shadow !=0 才加载（与 seL4 用 MSR load list 无条件语义不同）；⑥ `run()` 重新计算 EFER.LMA/entry.IA32E（机制捕获）属允许；⑦ `inject_irq` 写 `ENTRY_INT_INFO` 后 `init_vmcs` 的 fixed controls 会否被覆盖 ✓ 保留；⑧ `create()` 的末段循环 `for i in 0..MAX_VCPU` 内做 `trap_msr` 每 VCPU 重复写入同一 bitmap（MSR bitmap 是 per-VCPU page，✓ ok）；⑨ `destroy()` 关闭 vmxoff 同时不检查是否还有 guest 在该 Vcpu 上（BKL 保证） | 见左 | **多核 VCPU 无法同时工作（A53①②）**；MSR hack 影响通用性/正确性 | 按 seL4 `vcpu_init/switchVCPU`：VMXON per-core 引用计数；host/guest MSR 用 VM-entry/exit MSR-load/store lists（或 at least per-core VMXON state）；移除 nested-KVM 专用 heuristics 或隔离到 platform quirk |
| A54 | P1 | `src/arch/x86_64/vmm.rs:706-816`（VMCS 白名单） | 与 seL4 `decodeWriteVMCS` 白名单核对：easyos `WRITE_VMCS_FIELDS` 包含 `VMCS_CTL_PRIMARY/SECONDARY/ENTRY/EXIT/PIN` 等 ✓；但 seL4 的 write 白名单**不包含** `VMX_CONTROL_PIN_EXECUTION_CONTROLS`? 看 seL4 列表（上面 grep 结果包含 PIN/PRIMARY/SECONDARY/ENTRY/EXIT）✓；seL4 `decodeReadVMCS` 列表包含 `VMX_CONTROL_PIN/PRIMARY/SECONDARY/EXCEPTION_BITMAP/ENTRY/EXIT` 在列表尾部 ✓；easyos 的 `write_vmcs_transform` 对 `VMCS_CTL_CR0_MASK` 强制 OR `VMX_CR0_KERNEL_OWNED_BITS`（seL4 `vcpu_init` 同样 OR? seL4 decode `case VMX_CONTROL_CR0_MASK: value |= VMX_CR0_KERNEL_OWNED_BITS` ✓）；`VMCS_CTL_CR4_MASK` seL4 是否 OR kernel-owned? seL4 list 中 `VMX_CONTROL_CR4_MASK` 在 break 直通（无 transform）? seL4 decode 只有 CR0_MASK 分支；easyos 对 CR4_MASK 直通 ✓；`VMCS_CTL_CR0_READ_SHADOW`/`CR4_READ_SHADOW` 缓存 ✓；`READ_VMCS_FIELDS` 缺 `VMCS_CTL_CR4_MASK`? 有；缺 `VMCS_GUEST_ES_LIMIT` 等? 有；**缺 `VMCS_GUEST_INTERRUPTABILITY` 的 write?** 有；差 `VMCS_CTL_CR4_READ_SHADOW` write 有；总体对齐，但 `write_vmcs_transform` 只支持 32-bit 截断对 64-bit 控制域（PIN/PRIMARY 等 32 位 ✓，RIP/RSP 走 `_ => Some(value)` 64 位 ✓）| 见左 | 基本对齐；缺 seL4 对 `VMX_GUEST_CR3` 的 write 白名单? 有。 | — |
| A55 | P1 | `src/arch/x86_64/vmm.rs:952-1040`（VCPU 状态） | ① `write_registers` 按 seL4 `VCPUContext` 顺序 `rax,rbx,rcx,rdx,rsi,rdi,rbp,r8..r15` ✓，但 `read_guest_gprs` 同 ✓；seL4 的 `x86_64_vtx` 有 15 项（含 r8..r15），easyos 15 ✓；② `Vcpu.init` 置 `io_bitmap` 全 0（pass-through）——seL4 `vcpu_init` `memset(vcpu->io, ~0, VCPU_IOBITMAP_SIZE)`（**全 trap**，guest 默认无 IO 权限，必须 EnableIOPort 才放行）；easyos 默认全放行——**安全缺陷**：guest 可直接 PIO 任意端口（包括串口/PCI config），与 seL4 “默认 trap”相反；③ `inject_irq` 直接写 VM-entry int info（seL4 无 `X86VCPUInjectIRQ` 公共 invocation，仅 `vmenter` MR1/MR2 控制）；④ `set_eptp` 在 create 已设置 `EPTP`？create 里 `VMCS_CTL_EPT_PTR` 未写，由 `TCB_SetEPTRoot` 写 ✓ | 见左 | **默认 IO bitmap 全放行**（guest 逃逸面/权限模型错）；`vmm::inject_irq` 是 easyos 扩展（seL4 x86 无此 invocation，只有 arm/riscv-N/A 的 InjectIRQ；目前 x86 的 `decode_vcpu_invocation` 未暴露它，不影响 ABI） | `create()` 的 io_bitmap 初始化为 `0xff`（全 trap）；`EnableIOPort` 清 bit（seL4 `setIOPortMask(...,false)` 清 trap bit）；`DisableIOPort` 置 1 |
| A56 | P1 | `src/arch/x86_64/vmm.rs:1098-1285`（VM-entry/exit 返回） | `handle_vm_enter` 在 `run()` 返回后读 `guest_rip` 等；`run()` 对 `VMFAIL` 返回 `u64::MAX`? 送 `handle_vm_enter` 判 `vmfail`；seL4 `handleVmEntryFail` 用 `reason=-1, qual=-1` → vals[3]=vals[4]=u64::MAX ✓；seL4 `setMRs_vmexit` 写 MR0..MR24（`SEL4_VMENTER_FAULT_R15` 最后 index 24 → length 25 ✓）；easyos `vals[10..25]` 15 个 GPR ✓；`notif` 分支 seL4 先 `vcpu_update_state_sysvmenter(vcpu)` 把 MR0..2 写入 VMCS **再检查 bound notification**（seL4 slowpath：先 update_state 再 check notif，notif 时直接 returns with MR0..2 = 调用者传入值）；easyos `prepare_vmenter` 后检查 notif，MR0..2 设置回 eip/ppc/int_info ✓ 等价；seL4 notif 时 `completeSignal` 还会给 `badgeRegister=badge` ✓；easyos 不切 guest，直接 `t.state=ST_RUNNABLE` 并返回 ✓；对 `vmfail` easyos 还需 `last_exit_qual` 读 VMX_DATA_INSTRUCTION_ERROR（目前 `exit_qual` 是 trampoline 存的 last_exit_qual? 见 vmm）；整体对齐 | 见左 | — | — |
| A57 | P1 | `src/arch/x86_64/ept.rs`（EPT 表实现） | 需核对的点：`ept::map` 大页支持、`unmap`/`translate` 1G 页、EPTP memory type（easyos set_eptp 用 6=WB ✓ seL4 `EPTP` 默认 WB）；`ept::unmap` 是否清 `INVEPT`（注释有）；`attach_table` 是否覆盖已有（decode 已检查 table_at）；`ept::create_root` 分配 4K 零页 ✓；`detach_table` 校验 parent entry 指向 `child_pa` ✓（destroy 里）；需后续复核细节 | 见 seL4 `src/arch/x86/kernel/ept.c` | 暂未发现显著缺陷（除 A21 attr） | 见 §3 待复核清单 |
| A58 | P1 | `src/arch/aarch64/vmm.rs`（VCPU 运行） | ① **`Vcpu.hcr` 固定 `E2H(34)|RW(31)|TWI|TWE|TID3`**，`run()` 只切换 VM 位；seL4 aarch64 用 `HCR_VCPU`/`HCR_NATIVE` 宏 + `vcpu_switch`（在 `Arch_switchToThread` 按 TCB 绑定的 vcpu 切换 HCR，并保存/恢复 guest 寄存器与 VGIC 状态），`vcpu_enable` 只设 `HCR_EL2 = HCR_COMMON|...`；easyos 在 `run` 内部 setup；语义上是 VMM 显式调用 run 进入，seL4 是 TCB 被调度时自动进入 guest（`ThreadState_RunningVM`）。**easyos aarch64 没有 “线程处于 RunningVM” 状态/自动进入语义**：guest 运行通过 `SYS_VM_ENTER`? `handle_vm_enter` 用 `crate::vmm::run` 但 aarch64 `vmm::run` 存在 ✓；`decode_vcpu_invocation` aarch64 没处理 `prepare_vmenter` 对 aarch64 是空操作 → guest PC/state 通过 `WriteReg(fake field)` 设置；② `ARMVCPUInjectIRQ` `inject_irq(vector)` 只设 `HCR_EL2.VI`（一条虚拟 IRQ 线，无 vGIC LR），seL4 用 vGIC list registers + `HCR_EL2.VI`? seL4 `vcpu_inject_irq` 写 `vgic.lr[index]`；③ 无 VGIC 维护/VCPU fault（`VGICMaintenance`/`VCPUFault`/`VPPIEvent` fault 类型未实现，`FAULT_*` 常量只有 0/1/2/3/5/6）；④ `run()` 返回 `ESR_EL2.EC`，没有按 seL4 把 guest exit 转成 `VCPUFault` 送到 fault endpoint（easyos 用同 thread 返回的用户态 MR 自己处理，这是 x86 VTX 风格而非 arm seL4 风格）；⑤ `vcpu_run_asm` 使用 `vbar_el2`+`VCPU_CUR` per-core 槽；`VCPU_CUR` 固定 `[u64;8]` 与 `MAX_CORES`；`vttbr` 只在 run 写 `vttbr_el2` 无 `vtcr_el2`（stage-2 配置 VTCR_EL2 未设！硬件复位值 T0SZ=0? 默认未初始化 → stage-2 walk 参数（granule/size/level）未编程，`VTTBR_EL2` 写了也没用） | 见左 | **aarch64 stage-2 无法真正翻译（缺 VTCR_EL2 配置）**；虚拟中断支持太弱；fault 类型缺失 | 设置 `VTCR_EL2`（T0SZ/TSL0/TG0/SH0/ORGN0/IRGN0/PS）与 `VTTBR_EL2` 一致；按 seL4 补 fault 类型与 VGIC LR 注入/维护 |
| A59 | P2 | `src/arch/aarch64/stage2.rs` | `map` 只支持 4K/2M；`translate` 对 2M block 返回 base 掩码 `0x0000_ffff_ffe0_0000` ✓；`free_level(root,3)` 递归释放；`destroy_root` 无 `tlbi ipas2e1is`/`tlbi vmalle1is` 刷新 stage-2 TLB（seL4 `flushTable`/`flushContext`）；`leaf_attr` S2AP_RW 在 `S2_W` 置位，`S2_R` 不置也读（stage-2 无单独 R 位）✓；**不可执行页 `XN` 但未设 `PXN`**（stage-2 用 XN）；`MemAttr` 固定 normal WB，未按设备/内存属性区分（seL4 由 VMAttributes/`isDevice` 决定） | 见左 | stage-2 TLB 陈旧（unmap 后不刷新）；设备页按 normal 缓存 | 增加 TLB 失效（见 seL4 `flush_context`/`flush_table`）；按 attr 选 MemAttr |
| A60 | P2 | `src/arch/riscv64/stage2.rs` | stage2 为 Sv39x4: 16 KiB 根、2048 项/级？看注释 2048-entry 16KiB root, 4K pages & 2MiB megapages；`hgatp` MODE=8 (Sv39x4) 编码 ✓；`map/unmap/translate` 无 TLB 失效（`hfence.gvma`）；destroy 无刷新；`free_level` 释放；由于 riscv VCPU 在 `e3b97184` 已删，此模块现仅被 riscv `iommu.rs`/`vmm.rs` 的 `ept_*`/`iommu_*` 辅助使用（**无 ring-3 对象可达**，见 §2 X2） | seL4 riscv 无 G-stage；RISC-V port 未实现虚拟化 | 模块闲置；缺陷仅当将来恢复 riscv VCPU 时需修 | 见 §9 取舍；若保留为 iommu 后端则加 `hfence.gvma` 刷新 |
| A61 | P2 | `src/arch/riscv64/iommu.rs` / `aarch64/iommu.rs` / `x86_64/iommu.rs` | `create/map/unmap/translate/attach_device` 与 `MAX_DOMAINS=8` 固定表；`ensure_tables` 分配 GPU/STE 表 `alloc_meta_frame().or_else(alloc_frame)`（PMM 泄漏路径若 destroy 不调用 `free_meta_or_frame` ✓ 有）；硬件寄存器编程在平台/ACPI-DMAR 路径；riscv/aarch64 无平台 IOMMU 节点时只建软件表（`IOMMU_M_PLATFORM` 返回 0）——这些 **没有暴露为 ring-3 对象**（x86 有 IOSpace/IOMMU 但 `decode_iopagetable` 空实现 A28；aarch64/riscv 无 IOSpace cap 发布） | seL4 x86 VT-d 有完整 IOSpace/context/IO page table；arm SMMU 有 SID/CB 对象；riscv 无 | 与文档 `docs/sel4-align.md` 描述的 `IOMMU_MAP/ATTACH` 等旧 easyos 对象早已不存在（文档过时） | 见 §4（文档同步）与 §2 X2 |
| A62 | P3 | `src/arch/riscv64/plic.rs` / `sbi.rs` / `timer.rs` | PLIC init/claim/complete；SBI 探测/调用；riscv timer `sbi_set_timer` 或 CLINT；`AckIRQ` 未调 complete（A18） | seL4 riscv PLIC `Arch_invokeIRQHandler_AckIRQ` 在非 QEMU 平台 immediate claim，QEMU 用 claim in getActiveIRQ | 中断 complete 时机（见 A18） | 同 A18 |
| A63 | — | `src/arch/x86_64/idt.rs` & `entry.rs` / `sched/mod.rs` | **非缺陷（对齐）**：用户态异常与 #PF 的 fault 分类、FAULT_USER_EXCEPTION/FAULT_VM 的 MR 布局（x86 3+2、arm 3+2、riscv 2+2）、riscv `classify_fault`（page/access fault→5/7/1，其它→UserException number=scause code=0）都与 seL4 一致 | — | — | 无需修改（本条不计入待修） |
| A64 | P2 | `src/arch/x86_64/idt.rs:230-260`（节拍） | BSP tick: `clock::tick(); wake_sleepers(); timer::eoi(); sc_tick(); domain_tick(); preempt()`；AP: `lapic_eoi(); sc_tick(clock::now()); preempt()`（无 `domain_tick`）；`domain_tick()` 只在 BSP，AP 的 `SCHED_DOMAIN` 不更新（`next_domain_locked(c)` per-core 时间只 BSP 减）→ 多核域调度 AP 永远停在启动时域名 | seL4 `checkDomainTime()` 每核调用（`ksDomainTime` 全局但 timerTick 每核 per-core? MCS `ksDomainTime` per-node? 在 SMP 上是 per-core `NODE_STATE(ksDomainTime)` 由各核 timer tick 更新，schedule 里 `checkDomainTime`） | 多核域调度 AP 不切换域 | AP tick 也调 `domain_tick()`（或改全局） |
| A65 | P2 | `src/arch/x86_64/cpu.rs` / `aarch64/entry.rs` / `riscv64/entry.rs`（syscall MSR / 安全） | x86 `SYSCALL` MSR 设置、SMEP/SMAP/UMIP；aarch64 PAN/SPAN；riscv M-mode 无 PMP（文档说明）；`syscall` 入口校验 CS/SS？x86 64-bit 入口 `syscall` 设置 CS/SS 为内核段；`sysret` 安全（CR3 切换后）；`set_hw_tls_base` 直接 wrmsr FS_BASE（x86 用 FS_BASE 作为 TLS，seL4 x86 TLS_BASE=FS_BASE ✓；但 easyos x86_64 入口 `syscall` 保存/恢复用户 FS_BASE？`SYS_SET_TLS_BASE` 写 FS_BASE 直接生效，切换线程时 `SwitchMeta.tls_base` 写入硬件（switch_x86.S）✓ | seL4 `Arch_setTLSRegister` 对 x86 写 FS_BASE（当 thread==cur 立即写）✓ | — | — |
| A66 | P1 | `src/sched/task.rs:390-467`（ensure_task_for_tcb） | `ensure_task_for_tcb` 在 `tcb_configure` 等时创建 task：设 `t.tcb_obj=tcb_id`，`shared_vspace=true`，从 tcb slots 复制 root_cap/cr3/ipcbuf；但**未设置 `t.fault_cap`? 有 `let fh = tcb_slot(FAULT_HANDLER); t.fault_cap=fh;`** ✓；`t.state=ST_SUSPENDED`；`t.prio/mcp/domain/flags` ✓；`t.ipcbuf_phys` 用 `phys + (buf_va & 0xfff)` ✓；`alloc_kstack` 分配**新内核栈**（seL4 TCB 对象自带内核栈/寄存器上下文在 TCB 对象内存里；easyos TCB 对象为 4 KiB（TCB_BITS=11/12）但内核栈 32 KiB 另从 PMM 分配 → **TCB 对象不包含内核栈**，destroy 时 `free_kstack`? `reclaim_dead` 只在 `t.tcb_obj==0` 才 free_kstack（`if t.tcb_obj == 0 { free_kstack(t.kstack_phys) }`）→ 绑定 TCB 死亡后内核栈**泄漏**；同样 `free_ipc_buffer` 只在 reclaim 里调用但 tcb 绑定 task 走 `shared_vspace` 也释放了 ipc buffer? `free_ipc_buffer` 用 `if !t.shared_vspace` 才 free → shared_vspace task 的 ipcbuf 页（若是内核 alloc 的）不释放 | seL4 TCB 自带 kstack 内嵌 TCB 对象（`TCB_SIZE` 含 kstack），destroy 时随对象释放；IPC buffer 是用户 Frame cap 不归内核 | 绑定 TCB 的 task 生命周期泄漏内核栈；`shared_vspace` 泄漏 IPCBUF 帧（boot root task 的 ipc buffer 也是内核 alloc 的，永久不释放可接受；子 task 用 `tcb_configure` 的 Frame cap 不重复 alloc） | `reclaim_dead`/TCB destroy 时 free_kstack 无论 tcb_obj；`free_ipc_buffer` 判 `ipcbuf_cap.is_null()` 才 free |
| A67 | P1 | `src/object/tcb.rs:700-780`（vcpu/destroy 挂钩） | `object::destroy(ObjType::Vcpu)` 解绑 TCB `tcb_vcpu` 字段但**不清 task.vcpu_obj**（`syscall` SYS_VM_ENTER 检查 `task.vcpu_obj != 0`，销毁 VCPU 后 task.vcpu_obj 指向已销毁 id，`vcpu_handle` 返回 None → `handle_vm_enter` 走 `handle_unknown_syscall`，行为可接受但状态残留）；`destroy Vcpu` 调 `vmm::destroy(h)` 对 x86 会 `vmxoff_core()`（A53②）；`tcb_set_vcpu_ept` 不检查 EPT 对象后续销毁时 TCB `tcb_ept` 悬空（`destroy(EptPml4)` 未清 TCB 的 `tcb_ept` 和 VCPU 的 `ept_root_id`/已写 EPTP）→ **use-after-free 风险**：EPT 根页被释放后 VCPU 仍持 EPTP 指向该页，VM entry 会走悬空 EPT（硬件读已释放/重用页） | seL4：`cap_ept_pml4_cap` 引用计数/`tcbArchEPTRoot` 内嵌 cap（`performSetEPTRoot` 用 `cteInsert` 把 EPT cap 存到 TCB 专用 slot `tcbArchEPTRoot`，删除旧 cap 会 `cteDelete`）；VCPU `finaliseCap` 解绑 TCB | **高**：销毁 EPT PML4 后 TCB/VCPU 的 EPT root 悬空 | 在 `destroy(EptPml4)` 时清所有 TCB `tcb_ept` 与 VCPU EPTP（或在 `TCB_SetEPTRoot` 记录到 TCB 后由 EPT 销毁通知）；`destroy(Vcpu)` 清 task.vcpu_obj |
| A68 | P1 | `src/object/vspace.rs:1-120` / `sched/mod.rs`（TLB/PCID） | ① `vspace_pcid` 懒惰分配、超 `MAX_PCID(4094)` 返回 0 后永久全刷；② `vspace_switch_in` 对 `VSpace root` 记录 tlbbitmap；`shootdown_vspace_sync` 只对 `tlbbitmap` 内核发 IPI 并等 `TLB_ACK[c] >= epoch`——**AP 的 idt 0x30 IPI 处理是否 `tlb_shootdown_ack(epoch)`?** 需核 idt 0x30 分支（上面看到 0x30 注释 TLB shootdown，doc 说 load epoch before flush + ACK）；③ `x86 cr3_value(new_cr3,0)` 在 need_flush 时用 PCID=0 写 CR3（无 PCID tag）→ 清非 global 全部含 PCID 0 空间，但其它 PCID 空间 stale 条目仍在（若之后切回带 PCID 会命中 stale）？`need_flush` 是 (gen 变) 时候，用 PCID 0 刷当前核全部非 global TLB（CR3 write with PCID 0 and NOFLUSH? `cr3_value` with pcid=0 不加 NOFLUSH → 写 CR3 清全部非 global ✓；若 `PCID_ENABLED` 且 pcid!=0 → +NOFLUSH 保留其它空间 ✓）；④ **`note_vspace_fresh_map` 不刷新该 VSpace 已经在其它核的 TLB**：fresh mapping 到“曾经映射过的 VA”（unmap 后 TLB 里该 VA 可能还有 non-present? TLB 不缓存 non-present 通常；x86 TLB 不缓存 absent；ARM/riscv 不缓存 invalid ✓）；⑤ `free_user_space` 释放页表帧前不 shootdown 其它核（VSpace 销毁时 `detach_vspace` 只清任务 cr3 但正在别的核跑该 space 的任务会被 `remote_stall`？`destroy` 未 stall 远程核！`lifecycle::destroy` VSpace 路径 `sched::detach_vspace` + `free_user_space` 没有 `remote_stall` 等待 -> 远程核可能正在使用即将释放的页表帧（UAF）——**SMP use-after-free** | seL4 `deleteASID` 做 `doRemoteFlush`/stall；VSpace finalise (`deleteASID`) 等远程核 TLB/页表失效 | SMP 下销毁正在其它核运行的 VSpace → 远程核页表走已释放帧 | `detach_vspace`/destroy VSpace 前 `remote_stall(Some(core))` for 所有 tlbbitmap 核；或 `shootdown` + 重定向 cr3 |
| A69 | P2 | `src/arch/x86_64/paging.rs:890-955`（free_user_space） | `free_user_space` 对 non-kernel_slot 的 4K leaf：`!owned && !pmm::in_boot_untyped` 的 frame 都 `pmm::free_frame`——**把 map 到该 VSpace 的其它 Frame 对象（如用户映射的 malloc 页由 pmm 分配但没从 untyped copy? object::owned_frame_ranges 只列 `ObjType::Frame`/拥有 mmio 的 Untyped 的 frame 范围；pmm::alloc_frame 创建的 Frame 对象在 objects 里被 `create(Frame)` 设 `e.frame` ✓ 会覆盖；但若用户通过 `map_page` 直接映射 root 自己的栈/镜像（未建 Frame 对象）会 free；**boot-root 的 user image 页/栈页**由 user build 用 pmm 分配但 `record_root_image` 记录范围 → 无 Frame 对象 → 它们不在 `owned`（owned 仅 object 表）→ VSpace 销毁释放它们（ok, 属于 root）；**共享同一 VSpace 的多个 task 共享页表** `shared_vspace=true` 的 task 不各自 free ✓；`free_user_space` 还会释放 `PageTable` 对象拥有的 frame（若该页表对象仍在对象表且 `owned_frame_ranges` 列出 → 跳过 ✓）；但 `pmm::free_frame(pt)` 直接释放表帧（绕过 `free_meta_or_frame`？用了 free_meta_or_frame ✓） | seL4 页表帧是 PageTable 对象（由 unt 管理），删除 VSpace 不自动删 PageTable 对象（手动 unmap/revoke） | 设计差异（对象模型不同），暂不判缺陷 | §3 收敛计划 |
| A70 | P2 | `src/arch/aarch64/paging.rs` / `riscv64/paging.rs`（map_page_size, walk_to_l0） | aarch64 `map_page_size` 对 1G block/2M block 检查叶冲突；`walk_to_l3` 遇 block leaf 直接 None（不 split ✓）；riscv `walk_to_l0` 遇 leaf 返回 None（不 split ✓）；aarch64 `map_device_user_attrs` 固定 `D_UXN|D_PXN`（设备 NX ✓ seL4 device memory 也 NX? seL4 `makeUserPTE` for device 设 XN ✓）；riscv `map_device_user_attrs` 应设 NX（A 中已改）；`unmap_frame_sized` riscv 跳过 i2<4（kernel 低 4GiB）✓ 但用户若将 Frame map 到低地址（USER_TOP 对 riscv 是 0x3fffff000 < 4GiB? 0x3F_FFFF_F000 = 256GiB-4K > 4GiB ✓ 所以低 4G 用户不可映射）✓ | 同 | — | — |
| A71 | — | `src/cspace.rs:78-140`（resolve/lookup） | **误报（已对齐）**：seL4 `src/kernel/cspace.c:81` 即 `if (depth < 1 || depth > wordBits) → RangeError(1, wordBits)`，easyos `cspace.rs:112-116` 完全一致；`resolve` 的 guard 计算、`guard_mismatch(capGuard, n_bits, guardBits)` 参数、`depth_mismatch(levelBits, n_bits)` 参数顺序、`level_bits==0` 前提（CNode radix≥1）均一致 | 同 | — | 无需修改 |
| A72 | P2 | `src/cspace.rs:180-215`（mask_cap_rights / derive_cap） | `mask_cap_rights` 对 Frame：seL4 `Arch_maskCapRights`→`maskVMRights(current, mask)`：ReadOnly/ReadWrite 规则（`maskVMRights` 实际：`capAllowWrite` 且 `capAllowRead` → RW；只 Read → RO；只 Write？seL4 cap rights 必须 read+write 才能 write；easyos 实现 `if rights.contains(READ) { if !cap.READ -> NONE; else if !rights.WRITE -> drop WRITE } else NONE` ✓ 近似 seL4 `maskVMRights`）；但 **`derive_cap` 对 Frame 把 `mapped=false, mapped_asid=0, mapped_vaddr=0` 但未清 `map_type`/`mapped` 对应 EPT/IO（只用于 Frame ✓）；对 `PageTable/VSpace` derive 保留 mapped ✓ seL4 Arch_deriveCap 保持 cap 原样（mapped 保留 ✓）；对 `Untyped` derive 未扣 `free_index`（seL4 复制 cap 原样）✓；`update_cap_data` 对 CNode guard 计算：seL4 `guard = seL4_CNode_CapData_get_guard(w) & MASK(guardSize)`，`seL4_CNode_CapData` bf guard 58 bits + guardSize 6 bits → `guard = newData >> 6`；easyos `guard = (new_data >> 6) & ((1<<guard_size)-1)` ✓，但 guard_size 取 `new_data & 0x3f` ✓；`if guard_size + radix > 64 → null` ✓ | 同 | 基本一致 | — |
| A73 | P2 | `src/cspace.rs:160-170`（derive_cap 对 IrqHandler/Domain 等） | seL4 `deriveCap`: `cap_irq_handler_cap` → 默认返回 cap 原样（可复制/派生）；easyos `derive_cap_checked` 默认 `_ => {}` 返回派生 ✓；`IrqControl` 返回 None ✓；`Reply`? seL4 MCS `deriveCap` 对 reply_cap 默认返回 cap（可复制）——easyos 允许 Reply copy ✓；`Zombie` 返回 None（seL4 derive zombie→null→`CNode_Copy` 由 `deriveCap` 返回 null? seL4 `deriveCap(zombie)` 返回 `null_cap` 且 status=EXCEPTION_NONE → `decodeCNodeInvocation` 检查 `cap_get_capType(newCap)==cap_null_cap → IllegalOperation` ✓ easyos Copy/Mint 检查 `matches!(masked.kind, Zombie)=>Err(IllegalOperation)` ✓ | 同 | — | — |
| A74 | P2 | `src/error.rs`（错误 MR 布局） | `reply_from_kernel_error` 的 FailedLookup：MR0=was_source, MR1=lf.ty+1, MR2=bits_left, MR3 根据 kind（`LUF_DEPTH_MISMATCH => MR2=bits_left, MR3=bits_found`；seL4 `setMRs_lookup_failure(offset=1)`：MR1=lufType+1, MR2=bitsLeft, MR3=bitsFound/guardFound, MR4=guard mismatch bitsFound）→ **easyos 用 MR2/MR3（少 1 偏移）**：seL4 的 `offset=1` 表示 `setMR(...,offset, lufType+1)` 在 MR1，然后 `setMR(offset+1)=MR2 bitsLeft`，`offset+2=MR3 bitsFound/guardFound`，`offset+3=MR4 bitsFound`（guard）→ easyos `set_mr(t,2,lf.bits_left); set_mr(t,3,lf.bits_found)` ✓ 与 seL4 一致（seL4 MR2=bitsLeft! 因为 MR0=wasSource, MR1=type, 然后 offset=1 → setMR(1, type), setMR(2,bitsLeft) ✓）；guard：easyos MR2=bitsLeft, MR3=guard_found, MR4=bits_found ✓ 和 seL4 一致；`CapFault` 传输：`words[CAPFAULT_LOOKUP_FAILURE_TYPE]=lf.ty+1` ✓（seL4 `setMRs_lookup_failure(offset=3)`：MR3=lufType+1=CAPFAULT_LOOKUP_FAILURE_TYPE ✓；MR4=bitsLeft ✓；MR5=bitsFound/guardFound ✓；MR6=guard bitsFound ✓）easyos 用 `CAPFAULT_BITS_LEFT=4`, `DEPTH_BITS_FOUND=5`, `GUARD_GUARD_FOUND=5`, `GUARD_BITS_FOUND=6` ✓；**但 easyos `FAULT_CAP` 分支 `words[CAPFAULT_LOOKUP_FAILURE_TYPE] = lf.ty + 1` 当 `lf.ty == LUF_NO_FAILURE(0)` 时写 1（InvalidRoot）而 seL4 的 lookup_fault_* 编号从 1 开始（lookup_fault_invalid_root=0 → +1=1）✓；`LUF_INVALID_ROOT => n=4`（IP,Addr,InRecv,Type）✓ seL4 返回 `setMRs_lookup_failure` 返回 offset+1=4 → length 4 ✓；Missing=5 ✓；Depth=6 ✓；Guard=7 ✓ | 同 | 对齐 | — |
| A75 | P2 | `src/error.rs` + `syscall.rs`（错误码优先级/字段） | 多处 decode 用 `SE_TRUNCATED_MESSAGE`/`SE_INVALID_ARGUMENT` 与 seL4 次序有差（A9、A13、A16、A18、A25、A29、A39 已列），以及 `error::set_range_error` 的 `min/max` 未总与 seL4 一致（如 SchedControl budget range min 用 0 而 seL4 MIN_BUDGET_US） | — | 用户态错误诊断 MR 字段不同 | 逐 decode 对齐 (P3 清单) |
| A76 | P2 | `src/boot_task.rs:90-130`（cmdline payload） | `parse_payload_arg` 解析 `easyos_payload=pa:size`；archive 也作为 payload；这是 easyos 启动私有扩展（seL4 无）→ X1（启动平台机制）；`EASY_BOOTINFO_PAYLOAD=0x1000` 自定义 BootInfo chunk ID（seL4 全局 namespace 未注册）→ X1，文档化 | seL4 无 payload，root task 从 initrd/镜像；BootInfo 无此 chunk | 用户态 boot 依赖；不冲突 seL4 语义（额外 chunk 是 seL4 允许的机制） | 保留为 X1 并在 `sel4-beyond-seL4.md` 注明；长期按 issue #29 用 virtio-blk 去掉（见 `docs/next-plan-2026-12-23.md`） |
| A77 | P2 | `src/boot_task.rs:70-110`（`SLOT_*` 常量） | `SLOT_IRQCONTROL=CAP_IRQ_CONTROL(4)`, `SLOT_ROOT=CAP_IRQ_CONTROL`(误), `SLOT_UNTYPED=NUM_INITIAL_CAPS(16)`（实际 untyped 起点 = 16 ✓）, `SLOT_ARCHIVE=CAP_NULL(0)`, `SLOT_TCB=1`,`SLOT_VSPACE=3`,`SLOT_CNODE=2` — 旧兼容常量；`SLOT_ROOT` 指向 IRQControl 是遗留误导 | — | 仅源码兼容 | 清理或修正注释 |
| A78 | P2 | `src/main.rs:170-180` / `arch/*/main.rs` | x86 `kmain` 调 `object::irq_reserve_timer(0)`；aarch64/riscv `kmain`（其 arch main）**未调用** `irq_reserve_timer`（aarch64 timer 是 PPI，不占 GIC SPI 号；riscv timer 是 MTI/SBI 不占 PLIC source ✓，所以无冲突，但文档要说明“reserved timer line”是 x86 PIT IRQ0）；`PRINTING` 编译开关在 serial 的 `write_byte`/`write_str` 检查 ✓ | — | 小 | — |

### 1.2 已在其他模块发现的缺陷（汇总）

| # | 级别 | 位置 | 缺陷 | 修复 |
|---|---|---|---|---|
| B1 | P1 | `src/syscall.rs:1632-1810` | 见 A16：aarch64/riscv 的 `ARMIRQIssueIRQHandlerTrigger(63/64)`、`RISCVIRQIssueIRQHandlerTrigger(46)` 未实现；x86 `IRQIssueIRQHandler` 与 `KernelIRQControllerIOAPIC` 语义不符 | 见 A16 |
| B2 | P1 | `src/arch/aarch64/vmm.rs:222-245` | 见 A58：`VTCR_EL2` 未配置 → stage-2 不可用；fault 类型缺失 | 见 A58 |
| B3 | P1 | `src/arch/x86_64/vmm.rs:501-620` | 见 A55：IO bitmap 默认 0 = 全放行，seL4 默认全 trap | 见 A55 |
| B4 | P1 | `src/syscall.rs:2917-2935` | 见 A28：`X86IOPageTableMap/Unmap` 空实现成功 | 见 A28 |
| B5 | P1 | `src/syscall.rs:2965-3010` | 见 A29：IOPort 越界未检查 | 见 A29 |
| B6 | P1 | `src/boot_task.rs:130-215, 580-635` | 见 A43/A44：已知 PA 的 Frame 用 `create(Frame)` 造成 PMM 帧泄漏 | `create_frame_at` |
| B7 | — | `src/sched/ipc.rs:495-530` | **误报（撤回）**：`send_ipc` 非 call 分支调用 `switch_prep_locked(dest, true)`，其中 `keep_prev=true` 会把 `prev`（`cur()`，syscall 路径下即 `thread`=sender）在 `ST_RUNNABLE` 时 `rq_enqueue_locked(prev)`（`sched/mod.rs:753`）；sender 未丢调度。队列路径真正的结构问题在 `receive_ipc`（见 A33 其余点），不是“sender 未入队” | — | 无需修改 |
| B8 | P1 | `src/sched/ipc.rs:435-480` | 见 A34：Timeout fault reply 丢失寄存器恢复 | 实现 `TIMEOUT_REPLY_MESSAGE` |
| B9 | P1 | `src/syscall.rs:991-1018` | 见 A13：删除最后一个 untyped cap 时递归摧毁子对象（与 seL4 不同） | 改回 seL4 |
| B10 | P1 | `src/arch/x86_64/vmm.rs:440-500,637-677` | 见 A53：VMXON per-core / 多 VCPU 冲突 | per-core 引用计数 |
| B11 | P1 | `src/object/lifecycle.rs:96-140` | 见 A67：销毁 EPT Pml4 时 TCB/VCPU 的 EPTP 悬空 | 清引用 |
| B12 | P1 | `src/object/lifecycle.rs:96-285` | 见 A68：销毁 VSpace 未 stall 远程核（SMP UAF）；`free_user_space` 远程 TLB | `remote_stall` + shootdown |
| B13 | P1 | `src/object/untyped.rs:447-463` | 见 A48/A49：revoke 1024 上限截断；child untyped 不在父 revoke 范围 | 无上限；递归 child unt |
| B14 | P1 | `src/syscall.rs:2655-2832` | 见 A25/A26：VCPU Read/Write 错误码、aarch64 VCPUReg 伪字段 ABI（**aarch64 VMM 无法按 seL4 用**）、InjectIRQ/AckVPPI | 重写 aarch64 VCPU reg enum 与 InjectIRQ/AckVPPI |
| B15 | P1 | `src/boot_task.rs:355-430` | 见 A41：`numIOPTLevels=0`；只取最大单段 free run | 全段 + numIOPT |
| B16 | P1 | `src/syscall.rs:1812-1880` | 见 A7：SchedControl ConfigureFlags 未实现 refill_update/scCore | 见 A7 |
| B17 | P1 | `src/arch/x86_64/ept.rs`（全文件） | 尚未逐行复核（`create_root/map/unmap/translate/attach_table/detach_table/table_at`）；已知 x86 `decode_ept_invocation` 问题 A27 | 列入 §3 待复核；补 `INVEPT` 覆盖 2M/1G leaf 的 unmap |
| B18 | P1 | `src/arch/aarch64/stage2.rs` | 见 A59：无 TLB 失效、MemAttr 固定 | 见 A59 |
| B19 | P2 | `src/syscall.rs:1555-1630` | 见 A6：DomainSetSet 检查 `length < 1` 后 extra caps 检查（seL4 先 length==0 Truncated，再 domain range，再 extra cap Truncated，再 cap type InvalidArg(1) ✓ easyos 顺序 `length<1`→extra==0→domain→tcap 类型，**domain 检查在 extra cap 之后**，而 seL4 先 domain 后 extra cap：`domain >= numDomains` 与 extra cap 同时坏时错误码不同） | 交换顺序 |
| B20 | P2 | `src/syscall.rs:1289-1305` | `SetSchedParams` 错误码：`auth` 非 TCB → `InvalidCapability(1)` ✓；`mcp > auth.mcp` → RangeError(0, mcp) ✓（seL4 `rangeErrorMin=seL4_MinPrio(0)` ✓）；`sc bound` → IllegalOperation ✓ | — |
| B21 | P2 | `src/syscall.rs:606-780` | Untyped retype 对 `node_depth==0` 时跳过 `lookup_target_slot` 直接取 root cap 为 node 且不查 root 是 CNode（若 root 非 CNode 返回 FailedLookup(missing, depth=0) ✓ 与 seL4 一致）| — |
| B22 | P2 | `src/sched/task.rs:46-58, 119-143, 390-410` | `create_task_in_space`/`spawn` 给每任务映射 IPC buffer 到同一 VA `IPC_BUF_VA`（`0x80_3000_0000`）；若多个任务共享同一 VSpace（`shared_vspace=true`），第二个 task 的 `alloc_ipc_buffer(root)` 会覆盖第一个 task 的 IPC buffer VA 映射（seL4 中每个 task 的 IPC buffer 由用户态 `TCB_SetIPCBuffer` 指定不同 VA；内核不应自动分配）。注释说 `IPC_BUF_VA + tid*0x1000`（docs）但代码没有加 tid 偏移 | 共享 VSpace 下多 task IPC buffer 冲突 → IPC 串扰/踩内存 | 按 tid 偏移（或只在 root task 自动分配；子任务通过 TCB_Configure 指定） |
| B23 | P2 | `src/sched/task.rs:425-467` | `ensure_task_for_tcb` 中 `alloc_kstack()?` 失败时直接 `return None` 但已 `alloc_task_slot_locked` 并设置了部分状态 → 泄漏 task slot（ST_SUSPENDED 但 kstack=0，`t.kctx=0` 调度崩溃） | 失败时回滚 `t.state = ST_UNUSED` |
| B24 | P2 | `src/object/lifecycle.rs:96-285` | `destroy` 对 `ObjType::SchedContext` 调 `sc_unbind_tcb_by_sc` 与 `sc_unbind_ntfn` 但未 `completeYieldTo`；对 `Notification` 未 `notification_unbind_tcb`（解绑 bound TCB 的 `tcb_bound_ntfn`）→ destroy notification 后 TCB 仍持 `tcb_bound_ntfn` 指向已销毁 id（A67 类似悬空） | `destroy(Notification)`: 遍历 TCB 清 `tcb_bound_ntfn` 并清 task.bound_ntfn 与通知 waiter；`destroy(IrqHandler)` 清 notification.irq（已有）+ `IRQ_STATE` ✓ 但未清 `Notif irq` 的绑定? 有遍历清 `(*objs())[k].irq = 255` ✓ |
| B25 | P2 | `src/object/table.rs:308-318`（create VSpace） | `ObjType::VSpace => new_kernel_space()` 每次新建（`create(ObjType::VSpace)` 供 boot? `create_vspace_for_root` 被 boot_task 用）；`vspace_root` 存 `mmio_base`；destroy 时 `vspace_root` 非 0 → `free_user_space`；`create(ObjType::Untyped)` 未实现（返回 None ✓）；`ObjType::Tcb => create_full(ty,0,0)` 给 `mmio_base=0`；`ObjType::SchedContext` `create()` 走 create_full → `frame_size=4096`? 但 `SchedContext` 需 `user_size` 初始化（boot_task 用 `create(SchedContext)` 后 `MIN_SCHED_CONTEXT_BITS` 在 cap 里设，对象 `mmio_len=0` → `untyped_revoke`/`untyped_info` 不用；`destroy` 时 `SchedContext` from_untyped=false frame=0 ✓）；`ObjType::Endpoint` create 时 `epq` 分配 `EpQueue*`（Box-like alloc）✓ | 同 | — | — |
| B26 | P2 | `src/object/notify.rs:60-90` | `notification_bound_take`/`notification_take_active` 不负责给绑定 TCB 唤醒（只在 `receive_ipc` 前检查 active 时 `complete_signal`）；seL4 `sendSignal` 对 bound TCB BlockedOnReceive 立即给 badge 并运行；easyos `notify_signal` 在 NTFN_IDLE 对 bound_tcb 调 `notification_wake_bound`（只处理 `blk_kind==BLK_RECV`，且**未处理 BLK_NOTIFY 阻塞在 notify 本身的 TCB**? bound TCB 不会阻塞在 notification receive，它通过 `receive_ipc` 检查 bound ntfn；`blk_kind==BLK_RECV` 包括 blocked on endpoint recv ✓ seL4 cancelIPC+setRunning，easyos `notification_wake_bound` 做了 dequeue + badge + runnable ✓）；`NTFN_ACTIVE` 时若 bound TCB 现在可被唤醒? seL4 在 signal 时如果状态是 Active 只 OR badge（不唤醒）✓ 一致 | 同 | — | — |
| B27 | — | `src/cap.rs:131-133` | **非缺陷（内部表示差异）**：`ZOMBIE_TCB = 0x7f` 与 seL4 的 `ZombieType_ZombieTCB=0x40` 不同，但 zombie 编码是内核内部表示、不面向用户 ABI（cap type 仍是 18）；`TCB_EMBEDDED_ENTRIES=5` 与 easyos 的 5 个 TCB 嵌入式 slot（CTable/VTable/Buffer/FaultHandler/TimeoutHandler）自洽——easyos 没有 seL4 x86 的 `tcbArchEPTRoot` 嵌入式 cap slot（用独立 `tcb_ept` 字段存对象 id）；0x7f 也不与 CNode radix（≤56）冲突 | seL4 内部 0x40/ x86 为 6 项 | 不是 ABI 缺陷 | 不需改（若要“逐字节”对齐内部值可选改 0x40；`tcb_ept` 的悬空清理归 A67） |
| B28 | P2 | `src/object/table.rs:8-90` | `Entry` 表为全局 `Vec<Entry>` 增长，`idx(id)` 用 `id - OBJ_ID_BASE - 1`；对象 id 随 free slot 复用；**cap 的 `ObjKind` 存 object id，destroy 后 id 复用给新对象 → 若有悬空 cap/引用指向旧 id，会指向新对象（ABA）**：`destroy` 调 `revoke_object_everywhere(id)` 清所有 cap 的该 id ✓；但 A67 的 TCB/VCPU 字段（`tcb_vcpu/tcb_ept/vcpu_obj/vcpu_handle`）不在 cap 表，未清 → ABA（新 VCPU 占用同一 object id，旧 task.vcpu_obj 指向新 VCPU）| seL4 对象由 untyped 地址标识 + cap 指针，无 id 复用 ABA | 低-中（需销毁+复用顺序） | 跟随 A67：在 destroy 中清所有非 cap 引用（tcb_vcpu、tcb_ept、vcpu_obj、sc_tcb、sc_ntfn、bound_tcb、irq 等），或 id 永不复用 |
| B29 | P2 | `src/object/tcb.rs:657-668`（create_ioport） | `create_ioport` 先 `take_slot_obj(ObjType::IrqHandler)` 再改 `ty=IoPort`（借用 IrqHandler 的分配路径 ✓），但未设 `irq_active/irq_ioapic/irq_pin`? `take_slot_obj` 用 `DEAD` 初值 irq=255 ✓；`destroy(IoPort)` 无处理（无资源）；`ioport_range` 用 `asid_base/asid_used` 存 first/last ✓ | seL4 `cap_io_port` 有 VPID 字段（VTX 下）；easyos 无（`EnableIOPort` 用 `set_io_bitmap` 直接改 VCPU bitmap ✓ 但 seL4 `setIOPortMask` 记录哪个 VPID 拥有该端口用于 `clearVPIDIOPortMappings`——easyos 销毁 IoPort cap 时不从 VCPU bitmap 清 trap bit（seL4 `finaliseCap(io_port)` 清）→ 销毁 IOPort cap 后 guest 仍能访问该端口 | `destroy(IoPort)` 遍历 VCPU bitmap 清除；`VCPU_EnableIOPort` 记录 cap 的 vpid 绑定 | 中（安全：权限回收不彻底） |
| B30 | P2 | `src/object/tcb.rs:700-745`（VCPU helpers） | `vcpu_set_tcb(vcpu_id, tcb_id)` 把 `tcb_tid = tcb_id as i32`（字段名 tcb_tid 实际存 tcb object id）；`vcpu_tcb` 若 tcb id 为 0 返回 0（seL4 tcbId 0 表示 NULL/解绑 ✓）；`task_of_vcpu` 用 `tcb_bound_tid(t)` 得 task tid；`tcb_set_vcpu` 只写 TCB 字段未写 `vcpu.tcb_tid`（由 `vcpu_set_tcb` 写 ✓）；**`VCPUSetTCB` 未解绑旧 vcpu 的 `vcpu.tcb_tid`**（easyos `decode_vcpu_invocation` 里当 `prev != 0 && prev != vcpu_id` 调 `vcpu_set_tcb(prev, 0)` ✓ 但未清旧 TCB 的 `tcb_vcpu` 字段（只清 task.vcpu_obj）→ 旧 TCB 的 `tcb_vcpu` 仍指向旧 vcpu（悬空绑定）| 同 A25 | 同 A25 |
| B31 | P2 | `src/sched/mod.rs:560-620`（rq/domain） | `rq_pop_locked` 对 `sc_period != 0 && sc_remaining == 0` 跳过（postpone）；对 domain 不匹配跳过；对 `ST_RESTART` 置 RUNNABLE ✓；`rq_push_locked` 不检查重复已存在 ✓；`rq_remove_locked` 遍历所有核队列（O(8*len)）；`rq_enqueue_locked` 用 `task(tid).pref_cpu`（若 pref_cpu==0xFF 会 push 到 rq[255] 越界 mask 成 rq[7]！`pref_cpu` 默认在 Task::new 为 0，`pref_cpu_of` 返回 0xff 当无效；`ensure_task` 不设 pref_cpu（=0），`spawn/ensure_task_for_tcb` 设 `this_cpu` ✓；但 `Task::new` 默认 pref_cpu=0，`reset_task_slot` 后任务在 core0 — ok）；`set_pref_cpu` 用 `task(tid).pref_cpu` 作为旧 core 锁一个*不同的* core 的 SCHED 锁（`sched_lock_core(oc)`）— 但 `task_mut(tid)` 的 RQ 修改在 `rq_remove_from_locked(oc,...)` 直接操作而没持全局锁（`sched_lock_core` 是 per-core 锁？看 sync.rs 中 sched_lock/sched_lock_core）需核 | seL4 调度器无全局任务表/RQ 数组；easyos per-core RQ 搭配全局 SCHED 锁（`schedule` 持 `sched_lock()` 全局）但 `set_pref_cpu` 用 `sched_lock_core(oc)` 且 `rq_push_locked(nc)` 用另一个 core 锁——死锁/不一致风险 | P2 核实现 | §3 复核 |

---

## 2. 性能优化（P）与扩展机制（X）分类

### 2.1 性能优化（语义与 seL4 一致，保留）

| # | 位置 | 优化 | 说明 |
|---|---|---|---|
| P1 | `src/object/vspace.rs` + `x86_64/paging.rs:741`、`sched/mod.rs:718` | PCID/ASID per-VSpace、CR3 NOFLUSH、`tlb_seen` 代际避免无谓全刷、`tlbbitmap` 精准 IPI shootdown、fresh map 不 IPI | seL4 也有 ASID/TLB bitmap/`invalidatePageStructureCacheASID` 类似机制；easyos 的 `CR3_NOFLUSH`、gen 懒刷是性能优化，语义同 seL4 |
| P2 | `src/sched/mod.rs:1220-1250` | 自旋 512/8192 次再 idle/hlt 而非立即切 | 性能取舍，不改语义 |
| P3 | `src/sched/mod.rs:820-845` | 调度临界区 fpu 懒恢复（`fpuDisabled` 目标置 init_state；仅切换时 XSAVE） | 与 seL4 `lazyFPURestore` 等价 |
| P4 | `src/sched/mod.rs` | per-CPU 运行队列、每核 `CUR_BY_CORE`、`Pad64` 对齐避免 false sharing、`McsLock` | 实现优化；seL4 也用 per-core 队列 |
| P5 | `src/arch/x86_64/vmm.rs:1185-1200` | `VIRT_SYSCALL_MSR` 仅在 guest shadow 非 0 时加载、`guest_kernel_gs_seen` 条件 | 性能/兼容优化（但在裸机正确性见 A53） |
| P6 | `src/sched/mod.rs:1020-1030`、`object/vspace.rs:420` | `deferred_free` 帧延后释放、huge/page refcount | 语义等价（seL4 用 untyped 回收） |
| P7 | `src/arch/riscv64/paging.rs:205-220`、`x86/paging.rs:700` | 叶级批量 unmap / 惰性页表分配（`get_or_alloc_lvl` 用空槽复用） | 性能 |
| P8 | `src/sched/mod.rs:340-380` | `preempt` 仅用户态返回才调度、`SCHED_ACTIVE` 门控、`domain_tick` 计数 | 与 seL4 调度点模型一致 |
| P9 | `src/object/untyped.rs:280` | `reset`/重试时按 64 KiB 分块清零并 `preempt_point` | 与 seL4 `resetUntypedCap` CHUNK 机制一致（优化） |
| P10 | `src/cspace.rs` | `CapTable` 以 `Vec`/CNode 的 Box 分配；cap id 用原子递增 | 内部实现 |

### 2.2 扩展机制（seL4 没有的机制）

#### X1：平台/启动/配置内部机制（保留、文档化，不冲突 seL4 ABI）
| # | 位置 | 扩展 | 处理 |
|---|---|---|---|
| X1-1 | `abi/src/abi_consts.rs:305-310`、`boot_task.rs:90-130,540-560` | 自定义 BootInfo chunk `EASY_BOOTINFO_PAYLOAD(0x1000)` + `easyos_payload=` cmdline + archive 作为 payload Frame caps | 保留为平台 chunk（seL4 extraLen 机制允许），按 `beyond-seL4.md`；长期按 issue #29 改 virtio-blk |
| X1-2 | `boot_task.rs:355-370` | 32 MiB `KERNEL_RESERVE_FRAMES` 不给 root untyped；内核 PMM 静态 metadata pool（`pmm::init_kernel_pool`） | 内部内存布局，seL4 无“内核自己 PMM 分配对象”；列为对象模型收敛项（§3）；文档写明 |
| X1-3 | `src/sched/mod.rs:1-140`、`object/table.rs` | 全局可增长 `Task` 表（tid）+ 全局 `Entry` 对象表 + side-table（端点队列 Box、CNode Box、SC/refill 数组），对象不是从 untyped 内存 carve 的完整对象（`Tcb` 只 4K 占位，kstack/Task 另分配） | 与 seL4 “TCB/对象在 untyped 内” 模型不同；seL4 语义对用户态不可见（除对象大小/内存归属），列为 §3 收敛项（高工作量）；至少修复 A43/A66 泄漏 |
| X1-4 | `src/sched/mod.rs:1102-1104` | 固定 `IPC_BUF_VA`（`0x23_1000_0000` riscv / `0x80_3000_0000` 其它）自动映射 root/子任务 IPC buffer；`alloc_ipc_buffer` 自动分配 | seL4 root task 的 ipcBuffer VA 由内核选（`ipcbuf_vptr`），子任务由用户 `TCB_SetIPCBuffer` 指定；easyos 自动分配是扩展（且 B22 有 bug） | 
| X1-5 | `src/arch/*/paging.rs`、`object/vspace.rs:150-200` | VSpace 隐式页表分配（`map_page` 自动分配中间页表，`register_pagetable_page` 暴露侧表对象）；旧 `vspace_set_explicit`/`VSPACE_M_ATTACH_PT`（已删但侧表仍在） | seL4 要求用户态先 map PageTable/PD/PDPT 对象（`Untyped_Retype`→`PageTable_Map`）再 map Frame；easyos `Page_Map` 会自动创建中间表（`attach_table`/`walk_to_alloc`）——**这偏离 seL4 页表能力模型**：用户不需要拥有 Table cap 即可让内核分配页表内存（内核从 PMM 拿，非 untyped）。`decode_pagetable_invocation`/`x86_table_invoke` 显式 map 已实现（P1 已对齐）但隐式路径还在。列为 §3 收敛项（重要） |
| X1-6 | `src/arch/*/paging.rs`（`free_user_space`） | 销毁 VSpace 自动 `forget_pagetable_pages` 并释放它“拥有”的页表帧/叶子帧（而非 seL4 不自动释放 Frame/PageTable 对象） | 与 X1-5 相关；收敛后 `free_user_space` 只需释放 `new_kernel_space` 的表 |
| X1-7 | `x86_64/vmm.rs` `host_kgs/guest_gs_base/guest_star` 手动 MSR 保存恢复、`EFER.LMA` 补丁、`inject_irq` | 为 nested KVM/Linux guest 兼容的机制增强；seL4 用 MSR load lists + VMM 自己处理 | 保留但应在文档/注释标明为非 seL4 通用（或改 MSR lists） |
| X1-8 | `abi/src/abi_consts.rs:313-318` `CONFIG_VTX/IOMMU/X86_64_VTX_64BIT_GUESTS = true` | 配置镜像硬编码（参考配置断言）；`NUM_DOMAINS=16`/`NUM_DOMAIN_SCHEDULES=16` | 配置选择（A3） |
| X1-9 | `boot_task.rs` `extra_bi` 2-page/64-page 上限、device untyped 96 上限 | 平台资源上限参数 | 文档化 |
| X1-10 | `arch/riscv64/vmm.rs` 剩余 `ept_*/iommu_*` 辅助 + `stage2.rs` | seL4 riscv 没有 VCPU/G-stage 对象，但 easyos 保留 stage2 作为将来 riscv VCPU/IOMMU 的底层机制（当前无 ring-3 可达路径） | 见 §9 取舍：要么作为 X1 内部机制保留，要么随 `docs/sel4-beyond-seL4.md` 作为待补能力重新接线（不可处于“半删半留”状态） |

#### X2：与 seL4 语义冲突、应删除/收回的扩展
| # | 位置 | 扩展 | 处理 |
|---|---|---|---|
| X2-1 | `src/syscall.rs:991-1018` `finalise_cap_value` | 删除最后一个 Untyped cap 时自动 revoke 全部子对象（`reclaim_untyped`） | **应删**（A13），改为 seL4 语义（cteDelete 只清 cap；revoke 需显式 `CNode_Revoke`） |
| X2-2 | `src/syscall.rs:2655-2832` aarch64 VCPU `ReadReg/WriteReg` 伪 VMCS 字段号（0x4000..） | 自创 ABI，非 seL4 `seL4_VCPUReg` | **应删/替换**（A26） |
| X2-3 | `src/arch/aarch64/vmm.rs`/`x86_64/vmm.rs` `VCPU_InjectIRQ`（x86 未暴露；aarch64 暴露但语义自创 `vector`/HCR.Vi） | seL4 aarch64 InjectIRQ 参数 `(virq,priority,group,index)`→vGIC LR | 替换为 seL4 语义（A26） |
| X2-4 | `src/syscall.rs:272` `handle_vm_enter` 在 **所有 arch** 被调用（`SYS_VM_ENTER` 分发不看 arch；aarch64/riscv 上若 task.vcpu_obj 非 0 也会走 `handle_vm_enter` → `crate::vmm::run`；riscv `create()` 返回 None 所以 vcpu_obj 恒 0 ✓；aarch64 `create()` 返回 Some → `SYS_VM_ENTER` 可用，但 seL4 **arm 的 VM entry 不是 SysVMEnter** Infact seL4 `SysVMEnter` 仅 x86 CONFIG_VTX；arm 靠 `ThreadState_RunningVM`/`vcpu_run`? seL4 aarch64 VMM 通过 `VCPU_Run`? seL4 arm 没有 SysVMEnter，guest 进入由 VMM 执行 `seL4_ARM_VCPU`? 实际 seL4 aarch64：VMM 通过 `seL4_VCpu_Run`? 查 seL4 syscall.xml：VMEnter 只在 CONFIG_VTX（x86）；arm VMM 使用 `seL4_SysCall`? seL4 arm 的 `vcpu` 由 `VCPU_SetTCB` + 调度时 `ThreadState_RunningVM`? 实际 libsel4 arm 有 `seL4_VMEnter`? grep 之前仅 x86_64/ia32 syscalls.h 有 `seL4_VMEnter`；**aarch64 无 SysVMEnter**，guest 通过 `vcpu_switch` 在 TCB 调度时以 `ThreadState_RunningVM` 运行（`Arch_switchToThread`→`vcpu_switch`，`activateThread` RunningVM 直接 `restore_user_context` 进 guest）。easyos 用 `SYS_VM_ENTER` 在 aarch64 扩展了 syscall → X2/A58 应改回 seL4 arm 模型（或作为已文档化扩展保留但 ABI 与 seL4 arm 不同） | **应改**：aarch64 进入 guest 语义按 seL4（RunningVM/自动进入）或明确扩展文档化（目前 `abi_invocation`/`handle_vm_enter` 注释是 x86 VTX；aarch64 用 `SYS_VM_ENTER` 会污染 ABI 语义） |
| X2-5 | `src/syscall.rs:1679-1780` `X86IRQIssueIRQHandlerIOAPIC/MSI` 的 **arg 布局**：easyos 兼容 libsel4 布局（index,depth,ioapic,pin,level,polarity,irq=arg6）✓ 与 seL4 一致；`irq_control_get`（easyrt）对 `INV_IRQISSUEIRQHANDLER` 传 `[irq,index,depth]` ✓ seL4 参数 `irq, root, index, depth`（root 是 extra cap，arg 是 irq/index/depth）✓ | —（无扩展） | — |
| X2-6 | `src/boot_task.rs:145-165` `SLOT_ROOT/SLOT_ARCHIVE/SLOT_UNTYPED` 旧常量 | 早期 easyos boot 槽布局遗留 | 清理（A77） |
| X2-7 | `src/sched/task.rs` `BLK_WAIT/BLK_SLEEP`、`sleep/park_self/unpark_task/exit_with` | seL4 没有 sleep/syscall-exit；这些是旧 easyos `SYS_SLEEP/SYS_EXIT` 遗留（syscall 数已删，函数仍有调用者? `sleep` 无 syscall 调用？grep `sleep(` → `clock`/ktest? 需确认） | 若无人调用，删除 dead code（§3 P3） |
| X2-8 | `src/arch/riscv64/sbi.rs` 的 SBI 探测/使用 | easyos 在 M-mode `-bios none`，SBI probe 走 trap 到自向量；支持 OpenSBI 启动属平台机制（X1）；但 `PCI` io等 `probe_topology` 的 DTB 解析而 seL4 riscv 用 FDT？seL4 riscv 平台静态配置 `platform_gen.h`；easyos DTB 动态解析（X1） | 保留（平台机制） |
| X2-9 | `src/object/virt.rs`（`pagetable_set_level`/borrowed PageTable 注册/`pagetable_object_by_pa`） | 页表对象“借用”VSpace 页帧的私有模型（seL4 PageTable 对象独立拥有内存） | 属 X1-5 对象模型收敛的一部分；rescan |
| X2-10 | `easyrt/src/linux.rs` | base-linux mock 实现内核（fork/AF_UNIX/memfd），支持 `frame_map`/`vm_enter`/`vcpu_*`/`ept_table_*` 等 mock，不是 seL4 ABI 的一部分；但它是测试基建（X1）。其中 `limit`：mock 的 `cap_type_word` 只按 K_* 枚举，与 kernel 一致需随 A4 改标签 | 随 ABI 同步 |

---

## 3. 新版本修复计划（按优先级/阶段）

### P0 —— 立即修（安全/权限/ABI 阻断性）
1. **A29 IOPort 越界**：`decode_ioport_invocation` 校验 port 在 `ioport_range` 内；`IOPortControlIssue` 占用表；错误码按 seL4（`InvalidArgument`/`RevokeFirst`）。
2. **A55 x86 VCPU IO bitmap 默认全 trap**（`memset(io, 0xff)`；EnableIOPort 清、DisableIOPort 置）；B29 `destroy(IoPort)` 清 VCPU trap bit。
3. **A28 X86IOPageTableMap/Unmap 真实实现**（VTD context root / 下级表安装 + cap 写回 + final cap 检查 + 错误码），或至少在未实现时返回 `IllegalOperation`（不要空成功）。
4. **A26 aarch64 VCPU ABI**：`ARMVCPUReadReg/WriteReg` 改用 `seL4_VCPUReg` 枚举；`ARMVCPUInjectIRQ` 4 参数写 vGIC LR（含 priority/group/index）；实现 `ARMVCPUAckVPPI`；`VCPUSetTCB` 双向解绑。
5. **A16/B1 arm/riscv IRQ trigger invocation**：实现 `ARMIRQIssueIRQHandlerTrigger(63)/TriggerCore(64)` 与 `RISCVIRQIssueIRQHandlerTrigger(46)`（4 参数 `irq, trigger, root, index, depth`，`Arch_checkIRQ`/reserved PPI/timer、RevokeFirst、trigger 配置）；x86 按配置（IOAPIC 模式 `IRQIssueIRQHandler`→IllegalOperation，PIC 模式 0..15）并修 `x86 IOAPIC` 错误码。
6. **A53 x86 VMX per-core VMXON 引用计数 + 多 VCPU**；**B10**；`destroy()` 不清其他 VCPU 需要的 VMX root。
7. **A67/B11 销毁 EPT Pml4 清 TCB/VCPU EPTP 引用**；`destroy(Vcpu)` 清 task.vcpu_obj；`destroy(Notification)` 清 TCB `tcb_bound_ntfn`（B24）；统一在 destroy 清所有非 cap 引用防 ABA（B28）。
8. **A68/B12 VSpace 销毁前对 tlbbitmap 内远程核 `remote_stall`/shootdown**（SMP UAF）；`free_user_space` 顺序与 TLB。
9. **B13/A48/A49 unt revoke**：去掉 1024 截断；child untyped 纳入父 revoke（`retype` 给 child unt 记 parent 或 revoke 不跳过 Untyped）。
10. **A13/B9 收回“删最后一个 untyped cap 自动 revoke children”**，改回 seL4；同步 ktest。
11. **A4 x86 标签编号整体修正**（VCPUReadMSR/WriteMSR 挪到 sel4_arch 41/42；PD 起全部后移 2：PD 43/44 … EPT 72..77）并同步 `abi_check.py`/`ktest`/`easyrt`；aarch64 编号核对无误（仅补 `ARMVCPUACKVPPI` 实现与 SMC 条件决策）。
12. **A43/A44/B6 启动 Frame 泄漏**：新增 `create_frame_at` 供 boot_task 使用（bootinfo/ipcbuf/extra BI/userImageFrames/payload/设备页表）；`reclaim_dead`/TCB destroy 释放 kstack（A66）。
13. **B22 共享 VSpace IPC buffer VA 冲突**（按 tid 偏移或仅 root 自动分配）。

### P1 —— 语义对齐（用户态可观察）
14. **A9 TCB decode**：`SetIPCBuffer`/`Configure` 加 device frame → IllegalOperation（**不要**加 seL4 没有的页对齐/不跨页检查）；`Configure/SetSpace` 按 seL4 derive cRoot/vRoot cap + `slotCapLongRunningDelete`；错误码优先级。
15. **A7/A8 SchedControl/SchedContext**：`ConfigureFlags` `refill_update`/`scCore` 迁移/`schedContext_resume`；`Bind` blocked+`sc_released`；`YieldTo` `tcbYieldTo`/completeYieldTo；`Consumed` 计真实 ticks。
16. **A25 x86 VCPU 错误码/VMX_MISC/WriteMSR MR/双向解绑/TCB_SetEPTRoot 顺序**。
17. **A58/B2 aarch64 `VTCR_EL2` 配置**；aarch64 VMM 进入 guest 语义（按 seL4 arm RunningVM 或明确 X 文档化）；补 VGIC/VCPU fault 类型 (`VGICMaintenance/VCPUFault/VPPIEvent`)；`stage2` TLB 失效与 MemAttr（A59/B18）。
18. **A21/A22/A23/A27 页表/EPT/IO 细节**：MapIO PCI 归属校验与 cap 携带 rid；MapEPT attr 转换与 cache 位；x86 PDPT/PD/PT 非对齐向下取整与层级槽位检查；EPT label/level 校验、Unmap final cap、attr。
19. **A33/A34/A35 IPC**：`call_seq` 递增、reply 归属/`maybeReturnSchedContext`、Timeout fault reply 寄存器恢复、extraCaps 计数。
20. **A32 ReplyRecv first-phase 语义**：first_phase 失败不设 fault/不阻断 recv；`handle_invocation` 不覆盖阻塞状态。
21. **A41/A42 BootInfo**：`numIOPTLevels` 按 IOMMU 填；untyped 遍历全部 free runs；device untyped 合并策略不破坏 4K 粒度（A45 的 extra BI 页数非 2^n 仅文档说明）。
22. **A24 VSpace cache 操作逐页 resolve + InvalidCap(0) MR**；riscv `AckIRQ` complete（A18/A62）、`AckIRQ` x86 IOAPIC unmask（已有）+ arm/riscv trigger 的 unmask/ack 语义。
23. **A46/A64 SMP 域调度/唤醒**：AP tick 做 `domain_tick`；cross-core wake IPI；BSP 主循环不只看 core0 RQ。
24. **A66/B23 `ensure_task_for_tcb` 失败回滚**、kstack/IPC buffer 生命周期；B30 `vcpu_set_tcb` 解绑旧 TCB 字段。
25. **A19 ASIDControlMakePool**：untyped full 标记；A20 `asid_pool_register_slot` 表校验。
26. **A31 fault IPC 语义**：`handle_fault` 的 `can_donate` 按“绑定 SC（`sc_obj != 0` 且 live）”而非 `period != 0`（round-robin SC 也要可捐赠）；`handle_fault`/`timeout_fault_pub` 调 `send_ipc(..., do_call=false, ...)`（`timeout_fault_pub` 同时 `can_donate=false`），与 seL4 `sendFaultIPC(true, false, ...)` 一致。
27. **A40 arm/riscv timer/P PI reserved 行**；x86 IOAPIC/MSI 元数据记录（A17）。

### P2 —— 边界/错误码/一致性
28. **A72/A73 cspace**：仅清理（`mask_cap_rights`/`derive_cap` 已基本对齐）；`error::set_*` 的 MR 字段/优先级逐 decode 复查（A12/A19/A30/A75）。（A71 已核对对齐、误报撤回。）
29. **A30/A1 debug syscalls**：`SYS_DEBUG_SNAPSHOT` 加输出或走 unknown-syscall；`abi_consts.rs` 配置注释（编号无条件暴露属配置差异，`SYS_DEBUG_RUN` 等走 unknown-syscall 本与 seL4 一致）；`IPC_BUF_WORDS=128`（A2）；`NUM_DOMAINS`/`NUM_DOMAIN_SCHEDULES` 在文档注明 easyos 选 16/16（A3）；`aarch64 INV_ARMSMCCALL` 条件化或实现 SMC（A5）。
30. **A20/A52 ASID pool 类型/注册**：pool entry 标注 VSpace/EPT/IO（seL4 `asid_map_t`）；`asid_pool_free` 按类型。
31. **A37 refactor** switch 准备去重；`A39` notification 边界；`A40` 清理。
32. **A45 extra BI 页数** 文档说明（非 2^n 属布局差异）；`A48` 无上限 revoke 时的 preemption。
33. **A75 汇总**：全部解码错误码/优先级对照 seL4 表。
34. **A77 清理遗留 `SLOT_*` 常量**；X2-7 删除无用的 `sleep/park_self/exit_with`（确认无调用后）。

### P3 —— 测试/文档/长期收敛
35. **文档同步**：
    - `docs/sel4-align.md` 已严重过时（仍写旧 BootInfo 布局、`SYS_INVOKE/Untyped_Split/SYS_LOG`、旧 `VCPU_CREATE/RUN`、旧 `Device/SharedRegion` 对象、旧 `IOMMU_M_*` 对象等）→ 重写为当前 `e3b97184` 状态 + 指向本文与 `sel4-kernel-audit.md`/`sel4-beyond-seL4.md`。
    - `docs/sel4-vs-easyos-comparison.md` 同步（旧对象/旧 syscall 列表已删）。
    - `docs/KERNEL-ABI.md` 同步 aarch64 VCPU enum（A26 修后）。
36. **对象模型收敛（重要，长期）**：`Tcb`/所有对象真正从 untyped 内存 carve（含内核栈/嵌入式 CNode/页表对象独立拥有）；去掉 `Task`/`Entry` 全局 side-table 或将其变为对象内部指针；这一项同时消除 X1-3/X1-5/X1-6 和 A68 一类 side-table 引用 bug 的根源。
37. **测试补充**：
    - aarch64: `ARMVCPUReadReg/WriteReg`（seL4 enum）、InjectIRQ/AckVPPI、stage-2 `VTCR_EL2` 生效（guest 访问 GVA→IPA→HPA 翻译）、`ARMIRQIssueIRQHandlerTrigger`。
    - x86: VCPU 默认 IO bitmap trap、EnableIOPort 后放行、X86IOPageTableMap 真实映射、IOPort 越界拒绝、destroy EPT 后 VM entry 失败而非 UAF、多 VCPU 并发。
    - riscv: `RISCVIRQIssueIRQHandlerTrigger`、AckIRQ complete、riscv 虚拟化按 §9 决议（若恢复则补 VS-mode guest ktest）。
    - 三架构：untyped 删除/revoke 语义（A13/B13）、ReplyRecv fresh、fault reply timeout 寄存器、共享 VSpace 多 task IPC。
38. **§9 决定 riscv VCPU 去留**。

---

## 4. 与既有文档的关系与冲突处理

- 上轮审计 `docs/sel4-kernel-audit.md`（`d8a757bb` 基线）中 §1–§10 多数已由 `e3b97184` 关闭（见 §0）；剩余仍在 open 的：aarch64 VCPU 字段 ABI（新增）、IRQ trigger（新增）、`numIOPTLevels`（新增）等，需要按本文更新（或本文替代其 open 状态）。
- `docs/sel4-beyond-seL4.md`（`7f66a132`）把 **riscv VCPU** 列为“seL4 未实现、easyos 应按 seL4 语义补”的高优先级项；但 `e3b97184` 刚**删除** riscv VCPU（理由“seL4 riscv has no VCPU type”）。这形成了**方向冲突**：
  - 若当前阶段目标是“严格 ABI 对齐 seL4”：riscv 不应有 `OT_RISCV_VCPU`/VCPU invocation，`e3b97184` 正确；`sel4-beyond-seL4.md` 应把 riscv VCPU 标为“待上游/后续扩展、不是当前对齐项”，且 `src/arch/riscv64/vmm.rs` 应从“no-op stubs + 注释指向已删机制”改为明确的 G-stage/IOMMU-only 内部模块（或随 IOMMU 一并移除，避免半成品）。
  - 若后续要恢复 riscv H 扩展：须按 `beyond-seL4.md` §1 的 seL4 语义（`OT_RISCV_VCPU` + arch cap tag + `VCPU_SetTCB/InjectIRQ/ReadReg/WriteReg/AckVPPI` 用 seL4 aarch64 风格 enum、G-stage 对象化、`SYS_VM_ENTER` 在 riscv 与 x86/arm 一致），并且这是**扩展机制（X1，文档化）**不是对齐缺陷；同时补 `hfence.gvma` 刷新（A60）。
  - 建议：本轮修复计划**不在** riscv 恢复 VCPU（保持 `e3b97184` 方向，保证 ABI 与 seL4 完全一致）；`beyond-seL4.md` 保留为“未来扩展清单”，但把措辞从“应该补”改为“当需要 riscv 虚拟化时的设计基线”，并注明 `e3b97184` 的删除决定。若用户要求保留 riscv 虚拟化能力，则反向：作为 X1 重新接线并按 seL4 aarch64 VCPU 语义重写（A26 同款 enum），并同步 `docs/sel4-beyond-seL4.md`。
- `docs/sel4-align.md` 必须重写（其 bootinfo / syscall / object 描述与当前码完全不符，详见 §3-37）。

---

## 5. 验收要求（每项修复）

- 纯 noreturn 规则：内核改动先在 `sel4-align` 上做，按项提交；每批提交后三架构 ktest：
  `bash ktest/build.sh x86_64`、`bash ktest/build.sh aarch64`、`bash ktest/build.sh riscv64`（x86 需 KVM 主机 / pod）。
- 提交身份 `git -c user.name=easyos -c user.email=easyos@localhost commit`；push 使用 `https_proxy=http://mihomo.infra.svc.cluster.local:7890`；工作区 clean。
- ABI 变更同步：`abi/src/{abi_consts,abi_invocation}.rs`、`easyrt/src/{lib,linux}.rs`、`easyrt/tests/abi_check.py`、`ktest/src/harness.rs` 一次改齐。
- 每项 P0/P1 缺陷至少新增一条 ktest（或明确说明为何无法在 qemu/ktest 触发）。
- 文档：`docs/sel4-align.md`、`docs/sel4-vs-easyos-comparison.md`、`docs/KERNEL-ABI.md` 与代码一致；本文与 `beyond-seL4.md` 的 riscv 冲突按 §4 决议更新。

---

## 6. 待进一步逐行复核的文件（本轮已读核心，但需二次确认细节）

- `src/arch/x86_64/ept.rs`（全部 286 行：EPT 1G 页、INVEPT、walk 边界）
- `src/arch/x86_64/ioapic.rs`（decode_map_pin / map_pin / mask_pin 与 seL4 `ioapic.c`）
- `src/arch/x86_64/smp.rs`、`src/arch/aarch64/smp.rs`、`src/arch/riscv64/smp.rs`（TLB shootdown IPI 与 `tlb_shootdown_ack` 在 idt/entry 的处理）
- `src/arch/x86_64/idt.rs:0x30` TLB shootdown 分支与 `sched::tlb_shootdown_ack` 配对
- `src/sync.rs` 的 `sched_lock/sched_lock_core/SCHED` 与 `set_pref_cpu` 的锁一致性
- `src/arch/aarch64/paging.rs` / `riscv64/paging.rs` 全部 `map/attach/detach` 错误路径
- `src/arch/*/entry.rs` / `user.rs` 的用户内存访问（`probe_user_paddr` 使用与 `words_apply` 回写）
- `src/arch/riscv64/plic.rs` claim/complete 与 enable/disable
- `ktest/src/harness.rs` 的 `OT_*` 常量与 `abi_invocation` 标签同步（A4/A5 后）

---

## 7. 修复进展（`sel4-align` 已推送提交，截至 `669ba5f4`）

- `ced5cc4b`：P0 主体 + 一批 P1/P2：A4（x86 调用号重排，同步 ktest/abi_check/easyrt）、
  A29（IOPort 范围/位图/释放）、A55/B29（IO bitmap 默认全 trap + 删除 IOPort 清 trap）、
  A28（X86IOPageTableMap/Unmap 真实实现 + IOSpace CapData）、
  A26/B14（aarch64 `seL4_VCPUReg` 枚举、InjectIRQ/ACKVPPI、VCPUSetTCB 双向解绑）、
  A16/B1（arm/riscv IRQ trigger + x86 IOAPIC 语义）、A53/B10（per-core VMXON 引用计数）、
  A67/B11/B24/B28（destroy 清 EPT/VCPU/Notification/SC 悬空引用）、
  A68/B12（VSpace 销毁前 stall+shootdown）、A48/A49/B13（untyped revoke 无上限/递归 child）、
  A13/B9（删最后 untyped cap 不自动 revoke，ktest 更新）、A43/A44/B6（`create_frame_at`）、
  A66/B23（kstack/task 槽泄漏）、B22（共享 VSpace IPC buffer VA 按 tid）、
  A2、A8、A9、A14、A19、A20、A22、A23、A25、A32、A33、A34/A35/B8、A41、A42、A58、A64、A74。
- `10be3dd9`：A7（SchedControl `refill_update`/`scCore` 迁移）、A8（YieldTo `scYieldFrom`）、
  A36/A46（跨核唤醒 IPI、BSP idle）。
- `6b8de892`：A18（riscv AckIRQ PLIC complete）、A24（ARM VSpace cache 维护按 PA/页边界）、
  A59/A60（stage-2 TLB 失效）。
- `05a2810c`：A27（EPT label/表类型/final cap）、B19（DomainSetSet 错误顺序）、
  A30（SetTLSBase 预算）、A45（extra BI 2 的幂）、A1（DebugSnapshot 文档化）。
- `938800c2`：B29/A33（destroy IoPort 重 trap、阻塞 recv 归还通知捐赠 SC）。
- `7c63d397`：B31（`pref_cpu=0xff` 归一）。
- `a5613176`：A21（PageMapIO 要求已分配 rid 的 IOSpace、ioaddr 掩码）。
- `3b242ddb`：A17（MSI PCI 元数据记录）、A52（ASID map 类型）、A10（`sc_released` 精确判据）。
- `13733435`：文档重写（`docs/sel4-align.md`、`docs/sel4-vs-easyos-comparison.md`、
  `docs/KERNEL-ABI.md`）。
- `f9c47e90`：A40（arm/riscv 保留 timer PPI/SGI）、A57（EPT 1 GiB leaf）、A75（SchedControl
  RangeError min）。
- `08f864e4`：A31 按评审版实现（`can_donate = sc_obj != 0 && sc_live`；
  `handle_fault`/`timeout_fault_pub` 传 `do_call=false`，与 seL4 `sendFaultIPC` 一致）。
- `e9a49e91`：A77（删除误导性的 `SLOT_ROOT`/`SLOT_ARCHIVE` 别名）、A5（`CONFIG_ALLOW_SMC_CALLS=false`
  文档/配置说明）。
- `bf601332`：A62/A18（riscv 发包时 PLIC route、Clear 时 disable；aarch64 发包时 GIC route）。
- `3457b7f4`：A34（fault reply 对负上下文 id 如 TLS base 走 ctx_set）。
- `ee987565`：X2-7（删除遗留 easyos `sleep`/`park_self`/`exit_with`/`wake_sleepers`/
  `kill_current`/`block_current` 与 `BLK_WAIT`/`BLK_SLEEP`/`BLK_FAULT` 死代码）。
- `67997005`：A33（`receive_ipc` 遇到属于其它 TCB 的未执行 reply 对象先取消）。
- `963669f7`：对象模型收敛（X1-3/X1-5/X1-6 第一阶段）与测试补强：
  - 显式 `PageTable`/PD/PDPT 对象表页改为 untyped carve（不再 `pmm::alloc_frame`），
    记录 `pt_parent_vspace`/`pt_mapped_addr`；finalise 时按 seL4 `Arch_finaliseCap(page_table)`
    从父 VSpace detach + 清零表页 + 释放 untyped 位；`free_user_space` 不再把 untyped 页表
    当 PMM 帧二次释放（新增 `pagetable_is_untyped_page` 守卫，三架构）。
  - EPT PML4/PDPT/PD/PT 与 IOPageTable 表页改用 untyped `base`；新增
    `ept_destroy_children`/`destroy_root_children`（三架构）只释放内核动态分配的中间表；
    销毁 EPT/IOPT 对象只清零其 untyped 页。
  - x86 `OT_X86_VCPU` 对象大小对齐 seL4 `seL4_VCPUBits=14`（2^14 字节）；aarch64 `clear_eptp`
    实际清 `vttbr`。
  - ktest 新增 `tests/mcs.rs`（SchedControl 边界/错误优先级、SchedContext_Consumed、
    YieldTo inactive/MCP 拒绝、SC 重复绑定、Bind/UnbindObject 通知、TCB_SetTimeoutEndpoint
    校验）；`tests/vspace.rs` 新增显式 PageTable 映射后删除自动 detach 用例；`tests/cap.rs`
    新增 untyped 批量 retype 8+9 对象、revoke 后槽位清空且可复用。
  - 验证：本地 x86_64 KVM ktest 388 passed / 0 failed；aarch64/riscv64 移交 GitHub Actions
    `ktest.yml` 跑（不再本地 TCG 跑，CI run 51538900688：x86/riscv 已 success，aarch64 进行中）。
- `e6195dd8`：修复 host-side `testprog/idl_test/cap_props.rs` 的编译（补齐 `abi` 模块路径，
  改用当前 `CapTable` API `init`/`mint_at`/`revoke_ids`）；`bash testprog/idl_test/run.sh`
  恢复 `[idl_proptest] ALL PASS`，`abi_check.py` 仍 `ABI_CHECK_PASS`。
- `a42db88b` / `3c75a8a0` / `a3c024d4`：修复 ktest 在慢速 TCG 下的优先级饥饿与优化器提升问题
  （`tcb_self_auth` 不再把 root 优先级降到其它可运行线程以下；通知等待线程改用 volatile 标志，
  检查后 suspend），aarch64 TCG 从 900s 挂死恢复为 ~50s 通过。
- `669ba5f4`：**x86 AMD `SYSRET` 的 `STAR[63:48]` 由 `0x10` 改为 `0x13`**——AMD 在 SYSRET 时
  不会像 Intel 那样把 SS 强制成 RPL3，旧值导致用户态 SS 加载为 `0x18`(RPL0)，下一次中断
  返回 CPL3 时 `iretq` 触发 `#GP(err=0x18)`（CI AMD runner 上在 `ipc_ntfn_*` 处复现）。
  修复后 GitHub Actions `ktest.yml` 三架构全绿（run 51550962143）：
  x86_64 KVM **388 passed**、aarch64 TCG **302 passed**、riscv64 TCG **300 passed**，0 failed。

按评审撤回、不改的项：B7、A47、A71、A63、B27（见 `ad8e9410`）。A31 已按评审版实现
（`can_donate` 按 SC live 判断；fault/timeout IPC 用 `do_call=false`）。

仍未处理或仅部分处理：A5（ARMSMCCall 条件化/SMC）、A6、A11 其余、A12 细节、A28 真实
VT-d 机器验证、A33 剩余 reply 链细节、A39（已核对基本一致）、A51（设备 unmap 范围）、
A54/A56 细节、A61（IOMMU 平台路径）、A65、A69/A70（设计差异/已核对）、A72/A73（已核对）、
A39/A56 文档项、B17/B18 剩余、B20–B26 剩余、X2 清理项、X1-3/X1-5/X1-6 对象模型收敛剩余：
- VCPU 对象虽按 2^14 对齐分配，但 VMCS/IO bitmap/MSR bitmap/host stack 仍由 `vmm::create`
  从 PMM 分配（尚未内嵌进 VCPU 对象内存）。
- TCB 内核栈 / `Task`/`Entry` 全局 side-table 仍在内核 PMM / heap，未改为 untyped carve。
- 隐式页表路径（`Page_Map` 自动分配中间表）仍在；`free_user_space` 仍负责回收 VSpace 的
  隐式页表树。
- MCS 仍是 `sc_period_end` 单时间点 + `sc_refill_idx` 的近似，不是 seL4 的完整环形 refill
  队列（`refill_budget_check`/`schedule_used`/`refill_unblock_check`）；MCS 测试仅覆盖
  配置/绑定/接口边界，尚无 budget 耗尽精确时刻或 release queue 语义测试。

---

## 8. 后续收敛补记（2026-12-26，main 至 `3020cdbc`）

以下原先列为“仍未处理/仅部分处理”的项已关闭：

- **Boot SC 5 ms `BOOT_THREAD_TIME_SLICE`**（本轮 `3020cdbc`）：root task 的启动 SC
  改为 seL4 `configure_sched_context(sc, usToTicks(5*1000), 0)` 的 round-robin
  （period==0）；实现 round-robin head/tail refill 记账（`sc_round_robin_charge`，
  seL4 `chargeBudget`/`commitTime` 的 `isRoundRobin` 分支）和 tick 上的
  `SCHED_APPEND_CURRENT_TCB` 轮转（seL4 `endTimeslice`）；ktest D9/D33/D34 子线程改为
  与 root 同优先级（seL4 MCS 下低优先级线程不可能抢占可运行的 MAX_PRIO root）；
  coreland `init` 在 supervise yield 循环前降优先级到 1（否则 boot 线程 round-robin
  会饿死服务）。三架构 ktest + coreland QEMU 全部通过。
- **独立 `Task` side-table 分配**（`cdc1c6b7`）：`sched::ensure_task` 不再从 PMM
  分配 `Task`；tid 0 与未绑定槽位映射到静态只读 `Task` 状态，TCB 线程的
  `tcb_t` 只来自 TCB 对象自身内存（`bind_task_to_tcb_state` 仅写指针）。
- **MDB revoke 迭代上限**（`6446b8d2`）：`revoke_mdb_subtree`/`mdb_children_of`
  去掉 1,000,000 上限（list 严格收缩，自然终止）。
- **YieldTo `tcbYieldTo`/`completeYieldTo`/`return_now` 路径**（`ae43c423`、
  `b6f282cc`、`b8565119`）。
- **SchedControl RangeError min 字段**（`ae43c423`）：使用微秒 `MIN_BUDGET_US`。
- **x86 VCPU `IA32_VMX_MISC` / PRINTING 门控 debug syscall**（`e09407c2`）。
- **aarch64 VPPI mask/ack、VGICMaintenance LR EOIIRQEN、VCPU save-range、
  VSpace cache `isValidNativeRoot`**（`22418f6b`、`046b9576`、`b8f34684`）。
- **ReplyRecv/NBSendRecv first-phase、receiveIPC reply owner/cancel、Timeout
  reply 寄存器恢复**（`afde3a19`、`df287292`、`b8f34684`）。
- **x86 EPT PML4 destroy 释放 ASID、PDPT/PD/PT 父槽位检查**（`ae43c423`）。

本轮补记（继续关闭项）：

- **MCS refill 队列权威化**（`24897262`）：SC 对象内的 refill 环形队列成为调度唯一
  权威（`sc_tick` 每 tick 调 `sc_refill_advance` 并镜像 head，`sc_refill_charge` 实现
  `refill_budget_check`，用 `sc_refill_sufficient` 判定时间段耗尽；`yield_budget`
  消耗整个 head `chargeBudget(head.rAmount, false)`）；新增 ktest `mcs_refill_*`
  （11 项：3 tick 预算 / 20 tick 周期线程耗尽后被 postpone、下一个 refill 周期补充后
  再次运行）。
- **aarch64 `SysDebugSendIPI`**（`6aec4489`）：实现 seL4 `handle_SysDebugSendIPI`
  （target/irq 范围校验 + `send_sgi`；非 aarch64 按 seL4 halt）。
- 新增测试基线：ktest x86_64 554、aarch64 450、riscv64 448。

本轮补记：

- **`ObjTable` 去哈希目录**（`3ff8f28a`）：去掉全局 Entry-address -> slot 哈希表，
  改为在对象自身元数据区写入 slot tag（`id + 24`，放置时写入、释放时清除），
  `idx(id)` 直接从对象内存解析；`ScState` 缩至 64 字节以容纳 slot tag，SC Entry /
  refill 容量计算预留该 8 字节。
- 新增测试基线：ktest x86_64 563、aarch64 459、riscv64 457。

本轮补记（2026-12-26，`57446bf0..badf2550`）：

- A14：`Untyped_Retype` 先检查 `userObjSize >= 64` 再计算对象大小。
- A21/A28：`X86IOPageTableMap`/`Page_MapIO` 从 IOSpace cap 的 CapData 字段读取
  PCI rid / domain id（`io_space_pci_device`/`io_space_domain_id`）。
- TCB SetSpace/Configure 不再由内核把 IPC buffer 映射进新 VSpace。
- A34：fault reply 按逻辑寄存器索引做 `sanitise_register`。
- A33：移除失效的 `call_seq` 字段；`completeSignal` 捐赠后执行
  `refill_unblock_check`。
- A35：`transferCaps` 不再把派生为 null 的 cap 计入 `extraCaps`。
- A54/A56：x86 `vmread_field` 先 `vmptrld` 加载 VMCS 再读字段。
- A59/B18：aarch64 `stage2::leaf_attr` 按 seL4 `makeUserPagePTE` 区分
  cacheable（Normal WB + inner-shareable）与 device（Device-nGnRnE + SH=0）；
  map/unmap/destroy 均有 `tlbi vmalls12e1is`。
- X1-5/X1-6：内核启动映射（kernel image/BootInfo/IPC buffer/device MMIO）
  使用内核侧 `map_page_alloc`，明确记录为平台边界（seL4 的 kernel mappings 也在
  boot 阶段从 boot memory map 建立；所有用户可见映射与页表对象均由 untyped retype
  并显式 PageTable Map）。

仍开放（与代码/环境相关）：
- VT-d 在真实带 DMAR 的物理机上的行为验证（A61）：**环境阻塞边界**——当前环境只有
  QEMU（无 DMAR 路径），无法覆盖真机 IOMMU 硬件行为；代码层已实现 DMAR 解析、
  `platform_attach_at` 编程与 IOSpace/IO page table 对象路径（A21/A28 已关闭），
  QEMU 下以无 DMAR 路径（`numIOPTLevels=0`）验证。
- **`ObjTable` 完全移除**（`e507cb04`）：无 slot 指针数组、无 Entry-address hash；
  `Entry` 32 字节（`magic/live/ty/device/next_live/frame/mmio_len`），对象 id 即
  Entry 地址，`idx(id)` 直接校验对象内存中的 magic+live；活跃对象通过 Entry 内嵌
  `next_live` 侵入式链表枚举，释放时清 magic/live 并摘链。
- riscv 虚拟化：**设计边界**——seL4 riscv 无 VCPU 对象，`stage2`/`vmm` 仅保留为内部
  机制，无 ring-3 可达路径。
