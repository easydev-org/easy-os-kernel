# seL4 与 easyos 内核机制对比报告

本报告逐项对比上游 **seL4**（master，含 MCS/非 MCS 配置）与 **easyos**
（本仓库 `sel4-align` 分支）的内核机制。结论先行：

> easyos 在 **能力模型、对象模型、IPC 消息模型、调度/域、VSpace/PageTable、
> IRQ/Notification、VCPU/IOMMU** 等主干机制上已按 seL4 语义实现，但仍有
> 一批**自有的扩展机制/编码差异**，以及**未完全对齐的 seL4 细节**（MCS 的
> SchedControl、GrantReply、ASID 能力、120 MR、bootinfo 布局等）。

图例：✅ 对齐 / ⚠️ 部分对齐或有差异 / ❌ 缺失或未对齐 / ➕ easyos 额外扩展。

---

## 1. ABI 与系统调用

| 项目 | seL4 | easyos | 状态 |
|---|---|---|---|
| 调用入口 | 每类对象一个 syscall + `seL4_Invoke`（生成代码按 cap 类型分派） | 22 个核心 syscall（`SYS_*`）+ 通用 `SYS_INVOKE`（`a0 = slot \| method<<32`） | ⚠️ 编号/入口不同，语义同类 |
| Send/Recv/Call/Reply/ReplyRecv | 有 | 有（`SEND/CALL/REPLY/REPLY_RECV`，另有 `SENDV/RECVV/RECVV_NB/CALLV/CALL_TIMEOUT`） | ⚠️ easyos 有额外别名与变体 |
| NBSend/NBRecv/NBWait/Poll | 有（非阻塞变体） | `EP_M_NB_SEND`、`SYS_RECVV_NB`、`SYS_NOTIFY_TRY` | ⚠️ 形态不同 |
| Signal/Wait | 通过 Notification 上的 `Send/Recv` | 独立 `SYS_NOTIFY/SYS_WAIT_NOTIFY/SYS_NOTIFY_TRY` | ❌ 未按 seL4 统一到 Send/Recv |
| Yield | `seL4_Yield` | `SYS_YIELD` | ✅ |
| Sleep | 无独立 syscall（用 timer/notification） | `SYS_SLEEP` | ➕ easyos 扩展 |
| Exit/Wait | 无独立 syscall（task 生命周期由 TCB 操作） | `SYS_EXIT`、`SYS_WAIT` | ➕ easyos 扩展 |
| Log/Console | `seL4_DebugPutChar`（debug 配置） | `SYS_LOG`、`SYS_CONSOLE_PUT` | ➕/⚠️ easyos 扩展 |
| Self | 通过 TCB cap/调度查询 | `SYS_SELF` | ➕ easyos 扩展 |
| 系统调用号空间 | 约 30 个（含 MCS 变体） | 22 个 + `SYS_INVOKE` | ⚠️ 不完全一致 |

---

## 2. 错误模型

| 项目 | seL4 | easyos | 状态 |
|---|---|---|---|
| 错误表示 | `seL4_Error` 枚举（0..11，无 tag） | 带 tag 的 64 位错误字：`ERR_TAG(0xE0000000) << 32 \| code` | ❌ 编码不同 |
| 错误码集合 | NoError/InvalidArgument/InvalidCapability/IllegalOperation/RangeError/AlignmentError/FailedLookup/TruncatedMessage/DeleteFirst/RevokeFirst/NotEnoughMemory | 14 个：在 seL4 基础上增加 `ERR_MISSING_CAPABILITY/ERR_NOT_SUPPORTED/ERR_REVOKED/ERR_TIMEOUT/ERR_PEER_DIED/ERR_INVALID_STATE`，并缺少 `IllegalOperation/RevokeFirst/NotEnoughMemory` 的对应名 | ⚠️ 语义覆盖但集合不同 |
| 返回值约定 | 失败返回 `seL4_Error`；成功返回结果 | 成功为 untagged 值，失败为 tagged | ❌ 不同 |

---

## 3. 能力与 CSpace

| 项目 | seL4 | easyos | 状态 |
|---|---|---|---|
| Cap 结构 | 类型 + 对象指针 + rights(4 bit) + MDB 节点 | `Cap { kind, rights(4 bit), badge, id, parent_id }` | ✅ 概念对齐 |
| Rights | Read/Write/Grant/GrantReply | Read/Write/Grant/GrantReply | ✅ 定义一致 |
| **GrantReply 语义** | Call 需要 endpoint 的 GrantReply（或 Grant）才能生成 reply cap；IPC 传 cap 需 Grant | `GRANT_REPLY` 仅定义，**未在 Call/IPC 中强制检查** | ❌ 未对齐 |
| 根 CNode | 初始 CSpace 根 CNode（slot 1..15 固定 cap） | 每任务 CSpace root CNode，boot 槽 `[0..6]` 自定义 | ⚠️ 槽位布局不同 |
| CNode 大小 | 由 `Untyped_Retype` 的 size_bits 固定，`2^bits` 槽 | `CNODE_SET_SIZE` 可配置，另有 chunk 溢出增长（MAX_CAP_SLOTS=262400） | ⚠️ 固定大小可通过方法改，且支持增长 |
| CNode guard | guard + guard size，CPtr 解析时校验 | `CNODE_SET_GUARD` + `decode_slot`；有 guard/depth | ✅ 基本对齐 |
| CNode 方法 | Copy/Mint/Move/Rotate/Mutate/Delete/Revoke/Get? | `CNODE_M_COPY/MINT/MOVE/ROTATE/MUTATE/DELETE/REVOKE/GET/SET_GUARD/SET_SIZE` | ⚠️ 多出 GET/SET_GUARD/SET_SIZE，参数编码自有 |
| 扁平 CAP_M_* 方法 | 无（用 CNode 方法） | 保留 `CAP_M_COPY/DERIVE/REVOKE/FIND/OBJID/LAST/COUNT/REPLY/MOVE/MUTATE/ROTATE/DELETE/KIND` | ➕ easyos 兼容/调试扩展 |
| 派生树 revoke | MDB 树，跨 CNode/task | 全局 `parent_id` 链 + 跨 task/CNode 的 BFS revoke | ✅ 语义对齐，实现不同 |
| Delete/Revoke 语义 | 删除 cap 且仅当最后引用时 finalise；Revoke 删派生子树 | `CNODE_M_DELETE` 取 cap 并 `any_cap_to` 检查后 destroy；Revoke 删子树 | ⚠️ 近似对齐 |
| Cap 传输 | IPC extraCaps，接收方按 seL4 规则安装 | IPC buffer extraCaps（最多 8 个），需 GRANT | ⚠️ 数量/布局不同 |

---

## 4. 对象与 Untyped

| 项目 | seL4 | easyos | 状态 |
|---|---|---|---|
| 对象类型 | Untyped, TCB, Endpoint, Notification, Reply(MCS), CNode, VSpace, PageTable, Frame, ASIDControl, ASIDPool, IRQControl, IRQHandler, SchedContext/SchedControl(MCS), VCPU, IOPort, IOSpace, SMMU | Untyped, TCB, Endpoint, Notification, Reply, CNode, VSpace, PageTable, Frame, IrqControl, IrqHandler, SchedContext, Vcpu, Ept, Iommu, **SharedPage, SharedRegion, Device, ClockPage** | ⚠️ 缺 ASIDControl/ASIDPool/SchedControl/IOPort/IOSpace/SMC，多出 easyos 对象 |
| 对象表 | 静态/编译期对象池 + untyped 内存 | 动态 `Vec<Entry>`，对象 id 从 1 递增；启动时 `MAX_OBJ=512` 初始容量 | ⚠️ 实现不同（动态增长，非 seL4 编译期上限） |
| Untyped 分配 | 每 untyped 单调水位（free index），不支持回收单页 | 每 untyped 按页位图（bitmap），支持单页回收/重试 | ⚠️ 语义更强，但实现不同 |
| Untyped_Retype 签名 | `(type, size_bits, root, node_index|depth, node_offset, num_objects)`；offset 由内核从 untyped 分配 | `(type|size_bits<<32, root, node_index|depth, a4=node_offset, count|offset<<32)`；**offset 由调用者显式给在 a5 高 32 位**，返回首个目标槽（seL4 返回 0） | ❌ 签名/返回值/offset 分配不同 |
| Untyped_Split | 无此方法（子 untyped 由 retype/revoke 树管理） | `UNTYPED_M_SPLIT`（easyos 层次化 split） | ➕ easyos 扩展 |
| Untyped_Revoke | 有 | `UNTYPED_M_REVOKE`（按物理范围扫对象并销毁） | ✅ 语义对齐，实现不同 |
| Retype 目标 CNode | 通过 root/node_index/depth 解析 | 同左 + `UNTYPED_M_RETYPE_INTO` 便捷方法 | ⚠️ 多一个便捷方法 |
| Retype 清零 | 新对象内存清零 | 是（retype 时 `write_bytes` 清零） | ✅ |
| Frame 大小 | 4K/2M/1G | 4K/2M/1G | ✅ |
| TCB 内存 | TCB 对象 + 内核栈来自 untyped | TCB retype 时同时 reserve 内核栈页 | ✅ 类似 |
| ASID/PCID | ASIDControl/ASIDPool 分配 ASID | 每 VSpace 分配单调 PCID（无 ASID cap） | ❌ 模型不同 |
| Device 内存 | Device Untyped（isDevice） | `Device` 对象（MMIO base/len）+ `PLATFORM_DEVICE`/`DEVICE_MAP` | ⚠️ 语义类似但 ABI 不同 |
| 共享内存 | Frame/SharedPage 通过映射共享 | 额外 `SharedPage`/`SharedRegion` 对象（memfd/共享页，easyos 扩展） | ➕ easyos 扩展 |

---

## 5. IPC 消息模型

| 项目 | seL4 | easyos | 状态 |
|---|---|---|---|
| 消息寄存器数 | 最多 120 words（`seL4_MsgMaxLength=120`） | **8 words**（`MSG_WORDS=8`） | ❌ 数量不同 |
| MessageInfo 布局 | length[6:0], extraCaps[11:7]?（seL4 2-bit 上限 3）, label | length[6:0], extraCaps[11:7]（5 bit，最多 8）, capsUnwrapped[15:12], label[51:16] | ⚠️ 字段位置基本一致，extraCaps 位数/上限不同 |
| IPC buffer | 每线程 IPC buffer，布局固定（msgInfo, MR0..MR119, extraCaps, badge） | 每线程 IPC buffer（`IPC_BUF_VA`，共享 VSpace 线程 `+tid*0x1000`）；布局：word0 msgInfo, word2..9 MR0..MR7, word14..21 extraCaps, word22 badge | ⚠️ 布局基本对齐，MR 数量少 |
| 端点语义 | 同步 rendezvous，send/recv 队列，badge，NBSend/CancelBadgedSends/YieldTo | 同左（per-Endpoint 队列、badge、`EP_M_NB_SEND/CANCEL_BADGED_SENDS/YIELD_TO`） | ✅ 基本对齐 |
| 发送 cap | 需 Grant，安装到接收方 CSpace | 需 GRANT，安装到接收方 CSpace，写 extraCaps | ✅ 基本对齐 |
| Call/Reply | 非 MCS：隐式 reply cap（tcbReply）；MCS：显式 Reply 对象传入 Recv/Call | 隐式 `pending_reply_to` + `call_seq` 校验；`TCB_SAVE_CALLER` 生成 Reply 对象；`CAP_M_REPLY` 使用 Reply 对象 | ⚠️ 混合了非 MCS 与 MCS 的 reply 模型 |
| ReplyRecv | 有（非 MCS `ReplyRecv(dest,msgInfo)`；MCS 带 reply cap） | `SYS_REPLY_RECV` / `SYS_REPLY_RECV_REGS`（后者可写回被回复任务的寄存器） | ⚠️ 多出 regs 变体 |
| 超时 | MCS 下 Call 超时通过 timeout endpoint 收到 Timeout fault | `SYS_CALL_TIMEOUT` + `TCB_SET_TIMEOUT_ENDPOINT`；超时向 timeout endpoint 发 `[3,0,0,0]` | ⚠️ 形态近似 |
| 端点等待队列 | 侵入式 tcbEPPrev/Next | `WaitQ` 侵入式 `ep_prev/ep_next`（u32 tid+1） | ✅ |
| 通知 | Notification 是 pending word；Signal=Send，Wait=Recv；可 bind TCB | 独立 Notification 对象，bits OR + badge；`NOTIF_M_BIND_TCB`；独立 `NOTIFY/WAIT_NOTIFY/NOTIFY_TRY` | ⚠️ 语义对齐但 syscall 形态不同 |

---

## 6. 调度与 MCS

| 项目 | seL4 | easyos | 状态 |
|---|---|---|---|
| 优先级 | 0..255（可配置 `CONFIG_NUM_PRIORITIES`） | u8 0..255，默认 128 | ✅ 近似 |
| MCP | TCB_SetMCPriority/GetMCPriority | `TCB_M_SET_MCP/GET_MCP` + Tcb-cap 变体 | ✅ 基本对齐 |
| 同优先级轮转 | timeslice | 同优先级 FIFO 轮转 + 时间片抢占 | ✅ |
| 域调度 | `CONFIG_NUM_DOMAINS`，domain schedule，`TCB_SetDomain` | `Task.domain`(u8, 0xFF unrestricted)、`TCB_SET_DOMAIN/GET_DOMAIN`、`TCB_DOMAIN_SCHEDULE` | ⚠️ 有域调度，但配置接口/上限自有 |
| MCS SchedContext | 完整：SC 对象、SchedControl_ConfigureFlags、refill 队列、SC 绑定/解绑、SC donation、Reply 对象携带 SC | 部分：SC 对象、`SC_M_CONFIGURE/BIND/UNBIND/ADD_REFILL`、refill 列表（最多 4）、`sc_tick` 周期补充、passive-server donation（复制 Task 字段） | ⚠️ 部分对齐 |
| SchedControl | 每核 SchedControl cap（bootinfo `schedcontrol` 区域），`SchedControl_Configure/ConfigureFlags` | ❌ 无 SchedControl；直接对 SC cap 调 `SC_M_CONFIGURE/ADD_REFILL` | ❌ 未对齐 |
| MCS 强制 SC | MCS 内核中线程无 SC 不能运行（passive） | 无 SC 任务 `sc_period==0` 视为无预算限制、可运行 | ❌ 语义不同 |
| SC donation | 调用 Call 时 SC 对象随消息转移，Reply 归还并带剩余预算 | 在 `Task` 字段间拷贝 budget/period/remaining，Reply 归还 | ⚠️ 近似但非对象所有权转移 |
| 超时/预算精度 | timer 精确补充，sub-tick 预算 | 100Hz tick 全局扫描补充，整 tick 扣减 | ⚠️ 精度不同 |
| 调度模型 | 抢占式，timer tick 驱动，per-core | 抢占式 + 协作式混合，per-core run queue，timer tick 驱动 | ✅ 近似 |
| 空闲线程 | 每核 idle thread | task 0 作为 boot/idle context，每核 idle CR3/FPU/kctx | ⚠️ 实现不同 |

---

## 7. TCB 与线程生命周期

| 项目 | seL4 | easyos | 状态 |
|---|---|---|---|
| TCB 配置 | `TCB_Configure`(cspace, vspace, ipcbuf, fault_ep)、`TCB_SetSpace`、`TCB_SetIPCBuffer`、`TCB_SetFlags` | `TCB_M_CONFIGURE(entry,stack)`、`TCB_M_SET_SPACE(vspace,cnode)`、`TCB_M_CREATE`(vspace,entry,stack,arg)、`TCB_M_CREATE_THREAD`、`TCB_DISABLE_FPU` | ⚠️ 配置接口拆分/签名不同 |
| 寄存器访问 | `TCB_ReadRegisters` / `TCB_WriteRegisters` / `TCB_CopyRegisters` | `TCB_M_CAP_READ_REGS` / `WRITE_REGS`（无 CopyRegisters） | ⚠️ 缺 CopyRegisters |
| 线程创建 | 用户 retype TCB → 配置 → `TCB_Resume` 启动 | 多种：`TCB_M_CREATE`、`TCB_M_CREATE_THREAD`、`TCB_M_THREAD_CREATE`、`TCB_M_SPAWN`、`TCB_M_SPAWN_SUSPEND`、`TCB_M_TASK_CREATE` | ➕ 大量 easyos 创建路径 |
| Suspend/Resume | `TCB_Suspend`/`TCB_Resume` | `TCB_M_CAP_SUSPEND`、`TCB_M_CAP_RESUME`、`TCB_M_TASK_START/RESUME` | ⚠️ 多套等价方法 |
| Kill/Exit | 无 kill（destroy TCB 对象 finalise 线程） | `TCB_M_CAP_KILL`/`TCB_M_TASK_KILL` + `SYS_EXIT` | ➕/⚠️ easyos 扩展 |
| Wait/Exit code | 无（parent 通过其他机制） | `SYS_WAIT` + `TCB_M_TASK_EXIT_CODE` | ➕ easyos 扩展 |
| TLS | `TCB_SetTLSBase`（`CONFIG_SET_TLS_BASE_SELF`） | `TCB_M_CAP_SET_TLS/GET_TLS` | ⚠️ 方法号/形态不同 |
| 绑 Notification | `TCB_BindNotification` | `NOTIF_M_BIND_TCB`（反向在 Notification 上调用） | ⚠️ 调用对象不同 |
| 缺省 fault endpoint | `TCB_SetFaultEndpoint` | `TCB_M_SET_FAULT_ENDPOINT` / `TCB_M_CAP_FAULT_EP` | ✅ 语义对齐 |
| Fault 消息 | fault endpoint 收到 fault IPC（VM fault / user exception / timeout） | fault endpoint 收到 `[kind, addr, rip, err]`，badge=tid；支持 kind 1/2/3 | ⚠️ 消息布局自有 |
| SaveCaller | 有 | `TCB_M_SAVE_CALLER` / `TCB_M_CAP_SAVE_CALLER` | ✅ |
| 线程共享 VSpace | 是（同 VSpace cap） | `TCB_M_THREAD_CREATE`（shared_vspace=true） | ✅ 类似 |
| 内核栈 | TCB 对象一部分/独立分配 | TCB retype 时从 untyped reserve 内核栈页，或 PMM 分配 | ⚠️ 实现不同 |

---

## 8. VSpace / PageTable / 内存映射

| 项目 | seL4 | easyos | 状态 |
|---|---|---|---|
| 映射入口 | `Page_Map(frame, vspace, vaddr, rights, attr)`、`PageTable_Map(pt, vspace, vaddr, attr)`、`Page_Unmap` | `VSPACE_M_MAP(frame, va, rights)`、`FRAME_M_MAP`（映射到自身）、`VSPACE_M_UNMAP/PROTECT/UNMAP_FRAME/SPLIT/MAP_RANGE/UNMAP_RANGE/PROTECT_RANGE` | ⚠️ 语义覆盖，方法集合/签名不同 |
| 页表对象 | PageTable 是一等对象，可显式 Map/Unmap；VSpace 由 PageTable 组成 | PageTable 对象（`PT_M_LEVEL/PHYS/MAP/UNMAP/ENTRY/INSTALL/SETLEVEL`）；VSpace 支持隐式建表 + `VSPACE_M_EXPLICIT/PT_AT/PT_CAP/ATTACH_PT` | ✅ 基本对齐 |
| 大页 | 2M/1G Frame，显式 split 由 `VSpace_Split`?（seL4 无自动 split） | 4K/2M/1G Frame，`VSPACE_M_SPLIT` 显式拆分，禁止隐式 split | ✅ 语义类似 |
| 权限 | rights（Read/Write/Exec/User）+ 属性；Frame cap 权限限制映射 | `map::READ/WRITE/USER/EXEC`，Frame cap rights 限制映射 | ✅ 基本对齐 |
| 缺页/Unmap 语义 | Page_Unmap 清理映射并减引用 | `VSPACE_M_UNMAP` 按 VA 清理并减 frame ref，带 TLB shootdown | ✅ |
| 显式 VSpace 模式 | seL4 默认即由 PageTable 组装（隐式建表是库行为） | 新增 `VSPACE_M_EXPLICIT` 开关，显式模式下拒绝自动建表 | ➕ easyos 扩展 |
| 批量映射 | seL4 无批量 Map（每次一个 Page_Map/PageTable_Map） | `VSPACE_M_MAP_RANGE/UNMAP_RANGE/PROTECT_RANGE`（最多 64/4096） | ➕ easyos 扩展 |
| TLB shootdown | 跨核 IPI / generation | per-VSpace tlbbitmap + generation + 同步 shootdown IPI | ✅ 语义对齐 |
| 地址空间销毁 | VSpace 销毁清理页表 | `vspace_destroy` detach 所有任务并释放页表 | ✅ |

---

## 9. 中断与通知

| 项目 | seL4 | easyos | 状态 |
|---|---|---|---|
| IRQControl | `IRQControl_Get` 生成 IRQHandler | `IRQCONTROL_M_GET` 生成 IrqHandler | ✅ 基本对齐 |
| IRQHandler | `SetNotification` / `Clear` | `IRQ_H_BIND_NOTIFICATION` / `IRQ_H_UNBIND` | ✅ |
| IRQ 路由 | 平台中断控制器（GIC/IOAPIC/PLIC） | x86 IOAPIC/GIC/PLIC 平台路由 | ✅ 类似 |
| Notification | pending word + badge；IRQ 绑定后 signal | pending bits + badge 累积；IRQ 绑定；`NOTIFY/WAIT_NOTIFY/NOTIFY_TRY` | ✅ 基本对齐 |
| 通知唤醒 | 等待队列/TCB 绑定 | `waiter` + `bound_tcb` | ✅ |

---

## 10. 虚拟化 / IOMMU / 平台

| 项目 | seL4 | easyos | 状态 |
|---|---|---|---|
| VCPU | x86 VT-x / ARM VHE / RISC-V H 扩展，VCPU 对象，VMEnter 等 | Vcpu 对象：x86 VMCS、aarch64 EL2/VHE、riscv H-extension；`VCPU_M_*` 方法 | ⚠️ 语义类似，方法/退出码布局自有 |
| EPT / Stage-2 | EPT 对象（x86）、stage2（ARM/RISC-V） | Ept 对象 + `EPT_M_*`；x86 EPT、aarch64 stage2、riscv G-stage | ✅ 基本对齐 |
| IOMMU | IOMMU 对象（SMMU/VT-d） | Iommu 对象 + `IOMMU_M_*`，x86 DMAR、aarch64 SMMU、riscv IOMMU | ✅ 基本对齐 |
| 设备能力 | IOPort/IOSpace/Device untyped | Device 对象 + `PLATFORM_DEVICE/DEVICE_MAP/DEVICE_IRQ` | ⚠️ 模型不同 |
| 平台发现 | 平台编译期配置 / ACPI / DTB | ACPI/DMAR + DTB 解析 + fixed virtio-mmio 窗口 | ⚠️ 自研平台层 |

---

## 11. SMP 与并发

| 项目 | seL4 | easyos | 状态 |
|---|---|---|---|
| 大内核锁 | 有（BKL/内核锁） | `BKL` SpinLock + `SCHED` MCS 队列锁 + per-core `SCHED_CORE` | ⚠️ 细化为多锁，实现不同 |
| 每核调度 | per-core 调度器/runqueue | 每核 `RQ` + `CUR_BY_CORE` + `IDLE_*` | ✅ |
| AP 启动 | INIT-SIPI / PSCI / SBI | x86 trampoline + aarch64/riscv 各自 AP 入口 | ✅ |
| IPI | 有 | TLB shootdown IPI、stall IPI 等 | ✅ |
| 原子/锁 | 自旋锁/队列锁 | `SpinLock` + `McsLock`（8 核） | ✅ |

---

## 12. Boot 与初始状态

| 项目 | seL4 | easyos | 状态 |
|---|---|---|---|
| BootInfo | `seL4_BootInfo` 结构：extraLen/nodeID/numNodes/ipcBuffer/empty/sharedFrames/userImageFrames/userImagePaging/ioSpaceCaps/extraBIPages/initThreadCNodeSizeBits/domain/schedcontrol/untyped/untypedList | 自定义只读 bootinfo page（magic/version/untyped phys/bytes/slot/root slot/archive/CPU count/PMM stats/Tcb/VSpace/CNode slot） | ❌ 布局/字段不同 |
| 初始 CSpace | 固定 cap 槽 1..15（TCB/CNode/VSpace/IRQControl/ASIDControl/ASIDPool/IOPortControl/IOSpace/BootInfoFrame/IPCBuffer/Domain/SMMU/SMC/SchedContext） | 槽 `[0] ClockPage [1] IRQControl [2] Untyped [3] Archive [4] Tcb [5] VSpace [6] CNode-root`，另 60/61/3800+tid | ❌ 槽位约定不同 |
| 初始线程 | root task = init thread，从 boot module 加载 | root task 从 PVH module/DTB initrd 加载；可带 cpio archive | ⚠️ 类似 |
| Boot untyped | 多个 untyped（free RAM + device + 可回收 boot 内存） | 一个 boot untyped（最大连续 RAM 扣 128MiB 内核保留） | ⚠️ 简化 |
| 设备 untyped | 有（isDevice） | 无独立 device untyped；通过 Device 对象 | ❌ |
| Boot payload/rootfs | 内核只加载 root task；其他模块由 bootloader/root task 处理 | 支持 cpio initramfs 并在 kernel 侧解析 `/init`，把 archive 作为 SharedRegion 授予 root task | ⚠️ easyos 有内核侧 cpio 解析（issue #29 计划移除扩展） |

---

## 13. 其他 seL4 机制

| 机制 | seL4 | easyos | 状态 |
|---|---|---|---|
| 调试系统调用 | DebugPutChar/DumpScheduler/Halt/Snapshot/CapIdentify/NameThread 等 | `CAP_M_KIND`、`SYS_LOG`、`SYS_CONSOLE_PUT` 等 | ⚠️ 简化 |
| Benchmark | BenchmarkResetLog/SetLogBuffer/GetThreadUtilisation 等 | `TCB_TICKS_RUN` 等自定义 | ⚠️ 简化 |
| 危险注入 | DebugRun（可选） | 无 | ✅（不启用） |
| 形式化验证 | 有（证明内核正确性） | 无（用户明确不做） | ❌ |
| 内核堆 | 无通用堆（静态池/对象池） | 通用 `heap.rs`  segregated free-list（对象表/容器/页表/TCB 元数据等） | ❌ 实现差异 |
| 硬件调试 API | breakpoint/watchpoint | 无 | ❌ |

---

## 14. 主要差异汇总（按优先级）

### 必须对齐的 seL4 语义缺口
1. **GrantReply**：seL4 Call 需 GrantReply（或 Grant）；当前 easyos 未检查。
2. **MCS 完整模型**：缺 SchedControl cap/bootinfo schedcontrol；SC 配置/refill 接口非 seL4 签名；无 SC 线程在 MCS 下应不可运行；SC donation 是字段拷贝而非对象转移。
3. **IPC 消息规模**：MR 仅 8 个（seL4 120）；extraCaps 上限 8（seL4 2-bit/3）；MessageInfo 字段位数不同。
4. **bootinfo 布局**：与 `seL4_BootInfo` 完全不同（自定义 word 布局）。
5. **错误模型**：tagged 64 位错误字 vs `seL4_Error` 枚举。
6. **ASID 能力模型**：缺 ASIDControl/ASIDPool；使用 PCID 分配。
7. **设备/IO 能力**：Device 对象替代 Device Untyped；无 IOPort/IOSpace/SMC。
8. **Notification syscall 形态**：独立 NOTIFY/WAIT_NOTIFY，而非 Send/Recv。
9. **Reply/ReplyRecv 的 MCS 形态**：未把 Reply 对象作为 Recv/Call 参数传递。
10. **TCB 方法**：缺 CopyRegisters/SetIPCBuffer/SetFlags；多种 easyos 创建/管理方法并存。

### easyos 自有扩展（非 seL4 机制）
- SharedPage / SharedRegion / ClockPage / Device / Ept / Iommu 对象及方法。
- `SYS_SLEEP/EXIT/WAIT/LOG/CONSOLE_PUT/SELF`、`SENDV/RECVV/RECVV_NB/CALLV/CALL_TIMEOUT` 等。
- 扁平 `CAP_M_*` 方法、`CAP_FIND/CAP_COUNT/CAP_LAST/CAP_OBJID/CAP_KIND` 调试/便利接口。
- `UNTYPED_SPLIT`、`UNTYPED_RETYPE_INTO`、批量 `VSPACE_*_RANGE`、`VSPACE_EXPLICIT/ATTACH_PT/PT_CAP`。
- `TCB_SPAWN/SPAWN_SUSPEND/THREAD_CREATE/PARK/UNPARK/TASK_CREATE/TASK_START/KILL/ALIVE/STATE` 等任务管理方法。
- `TCB_REGION_CREATE/DEVICE_PLATFORM/DOMAIN_SCHEDULE/VCPU_*` 扩展。
- bootinfo 自定义布局、boot archive SharedRegion、内核侧 cpio 解析。

### 已基本对齐的核心语义
- 无 Root cap，cap 寻址 + rights（Read/Write/Grant/GrantReply 定义）。
- CNode Copy/Mint/Move/Rotate/Delete/Revoke/Mutate 的 seL4 签名与 guard。
- Untyped retype 的 seL4 参数布局（除 offset 显式编码与返回值）。
- IPC 端点 rendezvous、wait queue、badge、fault endpoint、NBSend/CancelBadgedSends/YieldTo。
- VSpace/PageTable 映射、权限检查、大页、TLB shootdown、显式页表模式。
- IRQControl/IRQHandler/Notification 绑定与 IRQ 路由。
- 调度优先级/MCP/域调度、SMP per-core runqueue、锁与 IPI。
- VCPU/EPT/IOMMU 对象机制。
