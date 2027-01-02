# seL4 与 easyos 内核机制对比报告

本报告对比上游 **seL4**（17.0.0-dev，参考配置 `MCS=y, SMP=y, IOMMU=y,
VTX=y, X86_64_VTX_64BIT_GUESTS=y, ARM_HYPERVISOR_SUPPORT=y`）与 easyos
（本仓库 `main`，v0.0.1）的内核机制。结论先行：

> easyos 的 ABI、能力模型、对象模型（对象状态位于各自 untyped 内存中的
> 对象页内，无全局对象注册表、无调度器任务表）、IPC、MCS 调度、
> VSpace/PageTable、中断、VCPU/IOMMU 已按 seL4 语义实现；剩余差异主要
> 是若干平台扩展机制（见下表 ➕ 项）。完整审计与修复优先级见
> `sel4-ref-audit` 分支的 `docs/sel4-align-fix-plan.md`。

图例：✅ 对齐 / ⚠️ 部分对齐或有差异 / ➕ easyos 扩展 / ❌ 未对齐。

---

## 1. ABI 与系统调用

| 项目 | seL4 | easyos | 状态 |
|---|---|---|---|
| 调用入口 | 每类对象一个 invocation label，`seL4_Invoke` 按 cap 类型分派 | 同一套 seL4 系统调用号（Call/ReplyRecv/NBSendRecv/NBSendWait/Send/NBSend/Recv/NBRecv/Wait/NBWait/Yield，负号编号）+ 通用 `Call` 到 cap 的 invocation label | ✅ |
| 调用号表 | XML 生成 | 按 seL4 XML 顺序：API 1..38、x86 sel4_arch 39..42 + arch 43..77、aarch64 39..64、riscv 39..46 | ✅ `abi_check.py` 校验 |
| MCS 两阶段调用 | ReplyRecv/NBSendRecv/NBSendWait 先 reply/nbsend 再 recv | 同（first-phase 不产生 fault，总是继续 receive） | ✅ |
| 调试/扩展调用 | `Debug*`/`Benchmark*`/`Dangerous*`/`VMEnter`/`SetTLSBase` | 同编号；`SYS_DEBUG_SNAPSHOT` 为 no-op 成功（无 capDL writer） | ⚠️ |
| 错误码与 MR 布局 | seL4_Error + `setMRs_lookup_failure(offset)` | 同（含 FailedLookup 的 MR0..MR3 布局） | ✅ |
| IPC buffer | 用户指定 VA（`TCB_SetIPCBuffer`），1024 B | 同；root task 用内核选的 `BootInfo.ipcBuffer`，共享 VSpace 的子任务使用 `IPC_BUF_VA + tid*4096` | ⚠️ 自动分配为扩展 |
| MessageInfo/MR | 同 libsel4 | 同 | ✅ |

## 2. 引导与初始 CSpace

| 项目 | seL4 | easyos | 状态 |
|---|---|---|---|
| BootInfo 头 | extraLen/nodeID/numNodes/numIOPTLevels/ipcBuffer/empty/sharedFrames/userImageFrames/userImagePaging/ioSpaceCaps/extraBIPages/initThreadCN.../schedControl/untyped/untypedList | 同布局（含 2 的幂 extraBIPages 与 extraLen 精确长度） | ✅ |
| 平台 extra chunk | ACPI RSDP / TSC freq (x86)，FDT (arm/riscv) | 同 | ✅ |
| 初始槽 | 1..15 固定 + 16 起空闲 | 同（含 8 master IOSpace、14 SchedContext） | ✅ |
| 内存 untyped | 全部空闲 RAM/设备区间按 2 的幂对齐切分 | 同；另保留 32 MiB 内核运行时 PMM 保留区 | ⚠️ 保留区为扩展 |
| 设备 untyped | 来自真实非 RAM 区间，仅可 retype Frame/Untyped | 同；4 KiB slot 窗口独立保留 4K 粒度 | ✅ |
| Boot payload | seL4 无（initrd 由 root task 自己找） | 无：已彻底删除 `EASY_BOOTINFO_PAYLOAD` / `easyos_payload`，服务镜像与 rootfs 走 virtio-blk 磁盘 | ✅ 与 seL4 一致 |

## 3. 对象与能力

| 项目 | seL4 | easyos | 状态 |
|---|---|---|---|
| 对象类型 | Untyped/Endpoint/Notification/TCB/CNode/SchedContext/Reply/IRQ/ASID/VSpace/PageTable/Frame/VCPU/IOMMU 等 | 同；riscv 无 VCPU 类型（与 seL4 一致） | ✅ |
| CNode 操作 | Copy/Mint/Move/Mutate/Rotate/Revoke/Delete/CancelBadgedSends | 同；Revoke 删除派生子树，Delete 只删一格 | ✅ |
| Zombie | 最后一个 TCB/CNode cap 变 zombie，逐个 reduce 内嵌槽 | 同 | ✅ |
| Untyped revoke/delete | Revoke 递归删除子对象（含 child untyped）；Delete 不撤销子对象 | 同（无 1024 对象上限） | ✅ |
| 对象内存来源 | 对象全部从 untyped carve | 用户 retype 的全部对象（TCB/Endpoint/Notification/Reply/CNode/SchedContext/Frame/PageTable/VSpace/VCPU）都位于 untyped 内存内（`object::untyped::retype_one` 直接用 untyped base）；内核仅保留自身的元数据页（Entry 记录、内核栈、VMCS 页、内核自建 boot CNode/TCB/SC）在内核元数据池，该池不可用户映射、永不作为 untyped 返回。ktest `audit::run_untyped_provenance` 验证 retype 对象位于子 untyped 且可独立删除/非 untyped 源被拒 | ✅（用户对象语义已对齐；内核内部元数据池与 seL4 的 `ksKernelFrames` 等价） |
| 页表映射 | 用户先 Map PageTable/PD/PDPT 再 Map Frame | 同：`Page_Map` 缺少中间页表返回 `FailedLookup`（不隐式分配）；用户态 `easyrt`/`easy_svc::caps::frame_map` 按 seL4 语义创建并 Map PageTable 对象 | ✅ |
| VSpace/PageTable 生命周期 | untyped 回收；ASID 释放 | 销毁时释放表帧并同步 stall/shootdown 其它核；teardown 用 boot untyped 范围 + Frame 注册表判断帧归属（无全局 untyped 表） | ✅ |
| ASID | ASIDPool + asid_map 类型（VSpace/EPT） | 同；跟踪 asid_map 类型 | ✅ |

## 4. IPC

| 项目 | seL4 | easyos | 状态 |
|---|---|---|---|
| Send/Recv/Call/Reply | 同 | 同（含 Call 序列号与 reply chain） | ✅ |
| Notification | signal/wait + badge | 同；`CONFIG_SIGNAL_FASTPATH` fastpath_signal（Active/Idle/bound TCB/Waiting） | ✅ |
| 能力传递 | extraCaps / capsUnwrapped，计数为实际传输数 | 同 | ✅ |
| MCS SC 捐赠 | Call 捐赠，reply 归还，notification 捐赠在阻塞 recv 归还 | 同 | ✅ |
| Fault 交付 | CapFault/UnknownSyscall/UserException/VMFault/Timeout + 回复恢复寄存器 | 同（含 TimeoutReply 上下文恢复） | ✅ |
| VGIC/VPPI 等 ARM fault 类型 | 有 | 部分（VCPU 通过 run/VMEnter 返回，无独立 fault 类型） | ⚠️ |

## 5. 调度 / MCS / SMP

| 项目 | seL4 | easyos | 状态 |
|---|---|---|---|
| MCS SC/refill | refill_new/refill_update，round-robin period=0，timeout fault | 同 | ✅ |
| SchedControl ConfigureFlags | budget/period/extra_refills/badge/flags + refill_update + scCore 迁移 | 同 | ✅ |
| SchedContext Bind/Unbind/YieldTo | blocked+sc_released 检查、scYieldFrom | 同 | ✅ |
| 多核 | per-core 队列、迁移、IPI、TLB shootdown | 同（跨核唤醒 IPI + 同步 shootdown + remote stall） | ✅ |
| 域调度 | 每核 domain tick | 同（BSP/AP 都做 domain 记账） | ✅ |

## 6. 中断

| 项目 | seL4 | easyos | 状态 |
|---|---|---|---|
| x86 IRQControl | IOAPIC 模式下仅 IOAPIC/MSI，MSI 记录 bus/dev/func/handle | 同 | ✅ |
| arm/riscv IRQ trigger | ARM Trigger/TriggerCore、riscv Trigger | 同（PPI 需 TriggerCore，GIC 配置 trigger） | ✅ |
| IRQHandler Ack/Clear | Ack 解除屏蔽，Clear 解绑通知 | 同；riscv Ack 调 PLIC complete | ✅ |
| IOPort | 端口 cap 范围校验 + 全局占用位图 + 删除时清 VCPU trap 映射 | 同 | ✅ |

## 7. VCPU / IOMMU / 缓存维护

| 项目 | seL4 | easyos | 状态 |
|---|---|---|---|
| x86 VT-x | VCPU VMCS 白名单/固定位、I/O bitmap 默认全 trap、per-core VMXON | 同（另有嵌套 KVM 兼容的 MSR 影子/手动 host MSR 恢复） | ⚠️ 扩展 |
| x86 EPT | EPT 表对象、vaddr 掩码、attr 转 cache 类型、final cap Unmap | 同 | ✅ |
| aarch64 VCPU | seL4_VCPUReg 枚举、vGIC LR 注入、AckVPPI、VTCR_EL2 | 同（EL2 直接 run 语义，guest 退出经 VMEnter 返回） | ⚠️ 运行模型差异 |
| stage-2 TLB | flushContext/flushTable | map/unmap/destroy 清 stage-2 TLB | ✅ |
| cache 维护 | 解析 VA 到 PA，未映射静默成功，跨页 RangeError | 同 | ✅ |
| IOMMU | x86 VT-d：IOSpace CapData(rid)、IOPageTable context/二级表、DMA 权限；ARM SMMUv2 的 SIDControl/CBControl/SID/CB caps（`seL4_CapSMMUSIDControl`/`seL4_CapSMMUCBControl`、`ARMSIDIssueSIDManager`/`ARMSIDBindCB`/`ARMCBIssueCBManager`，CONFIG_ARM_SMMU） | x86 VT-d 对齐；aarch64 SMMUv3 域（stage-2 I/O 页表 + 全局 stream table + 每域 VMID）、CMD_CFGI_STE/CMD_TLBI_S2_IPA + CMD_SYNC、EVTQ drain、GERROR，经 QEMU `-machine virt,iommu=smmuv3` 实机验证（`scripts/smmu_smoke.sh` SMMU_SMOKE_PASS cr0=0xd；`scripts/smmu_e2e.sh` SMMU_E2E_PASS）。riscv 有域 API（riscv-iommu-pci 无内存映射节点未实机）。完整中断重映射未做 | ⚠️ 能力模型偏差（见 §7.1） |
| riscv 虚拟化 | seL4 riscv 无 VCPU | easyos 也无 ring-3 VCPU，保留内部 stage2 模块 | ✅ |

## 7.2 easyos 扩展：syscall 委派与 Notification 定时器（非 seL4）

| 项目 | seL4 | easyos | 状态 |
|---|---|---|---|
| `UnknownSyscall` fault | 原生：未知系统调用号 → `seL4_Fault_UnknownSyscall` + `SYSCALL_MSG_CTX` 寄存器消息，fault reply 写回并重启 | 同（`src/sched/ipc.rs` 的 `do_fault_transfer`/`handle_fault_reply`） | ✅ 对齐 |
| `TCB_FLAG_SYSCALL_DELEGATE`（bit 16，`TCB_SetFlags`） | 无此标志；seL4 线程的 syscall 总按 seL4 系统调用分发 | 置位后该线程**每条** `syscall` 指令都变成 `UnknownSyscall` fault 投递到其 fault endpoint（P0-1；`src/extension/syscall_delegate.rs`）；fastpath 回退慢路径；`easyos_strict_sel4` 构建忽略该位 | ➕ 扩展 |
| `SYS_EXT_NTFN_TIMEOUT`（-1000） | 无（内核定时器只服务 MCS 预算/超时端点） | 扩展 syscall：`Untyped` 的 Notification cap + `timeout_us`，到期由内核以 arm 时 cap 的 badge 触发 `Send`（P1-2；`src/extension/timer_notify.rs`，每 Notification 一个定时器，上限 256）；被委派线程发 -1000 会作为 UnknownSyscall 交给其服务器 | ➕ 扩展 |
| fault reply fastpath 不覆盖寄存器 | seL4 `doReplyTransfer` 对 fault reply 只 `handleFaultReply` 不拷贝 MR | 同（修复：fault reply 不再把 reply MR 当普通消息写入 msgInfo/badge/消息寄存器） | ✅ 对齐 |

## 8. 测试

- 三架构 ktest（x86 KVM / aarch64 TCG / riscv64 TCG）全通过。
- `easyrt/tests/abi_check.py` ABI 一致性检查通过。
- `easy-os-coreland/tests/run_qemu.sh` QEMU 集成通过。


## 7.1 aarch64 IOMMU 能力模型对照（P2-7）

| 项目 | seL4 (CONFIG_ARM_SMMU, SMMUv2) | easyos aarch64 (SMMUv3) | 状态 |
|---|---|---|---|
| 控制 cap | `seL4_CapSMMUSIDControl`(12) / `seL4_CapSMMUCBControl`(13) | `CAP_IO_SPACE`(8) master IOSpace（与 x86 同一槽位） | 偏差（槽位/类型不同） |
| 设备分配 | `ARMSIDIssueSIDManager(sid, root, index, depth)` 产生 SID cap；`ARMCBIssueCBManager(cb, ...)` 产生 CB cap | `platform` `OP_DOMAIN_CREATE(rid, domain)` 代理（seL4 VT-d 风格），kernel 域 API `iommu_create/attach_device/map/unmap` | 偏差（机制等价，接口不同） |
| 绑定 | `ARMSIDBindCB(cb)`（SID cap 绑定已分配 VSpace 的 CB） | `attach_device(root, sid)` 写全局 stream table 的 STE（S2TTB + VMID），发 CMD_CFGI_STE | 偏差（无 SID/CB cap 对象） |
| 页表 | CB 使用 VSpace 的 stage-1 页表（SMMUv2 两级翻译） | stage-2 I/O 页表（独立域 root，`stage2` 复用），DMA IOVA→HPA | 偏差（SMMUv3 stage-2 模型） |
| 失效 | `invalidateSMMUTLBByASID`/`invalidateSMMUTLBByASIDVA` | `map/unmap` 后发 CMD_TLBI_S2_IPA + CMD_SYNC（轮询 CMDQ_CONS） | 已实现（等价语义） |
| fault | `ARMSIDGetFault`/`ARMSIDClearFault`（SMMUv2 全局状态） | EVTQ drain（id/sid/syndrome）+ `smmu_gerror()`/`smmu_clear_gerror()` | 部分（无 fault→fault endpoint 路由） |

结论：easyos aarch64 用 SMMUv3 + IOSpace 风格（与 x86 VT-d 统一），**未**实现 seL4 ARM 的 SID/CB 能力对象。
若要与 seL4 ARM 完全对齐，需要新增 `SIDControl/SID/CBControl/CB` 对象与 `ARMSIDIssueSIDManager`/`ARMSIDBindCB` 等 invocation（属 P3 范围）；当前偏差已在此记录，避免误判为已对齐。
