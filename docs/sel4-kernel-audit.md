# easy-os-kernel vs seL4 内核逐项差异审计

- 被审计对象：本仓库 `src/`（微内核部分，不含 `easyrt/`、`abi/` 用户侧包装）。
- 参考实现：seL4 `17.0.0-dev`（`/tmp/sel4-ref`，commit `6afa59f`）。
- 参考配置（对照时使用）：
  `CONFIG_KERNEL_MCS=y`、`CONFIG_ENABLE_SMP_SUPPORT=y`、`CONFIG_IOMMU=y`（x86 默认 ON）、
  `CONFIG_DEBUG_BUILD=y`（默认）、`CONFIG_PRINTING=y`、`CONFIG_SET_TLS_BASE_SELF=y`、
  `CONFIG_VTX=n`、`CONFIG_HARDWARE_DEBUG_API=n`、`CONFIG_DANGEROUS_CODE_INJECTION=n`、
  `CONFIG_ENABLE_BENCHMARKS=n`、`CONFIG_NUM_DOMAINS=1`、`CONFIG_NUM_PRIORITIES=256`、
  `CONFIG_MAX_NUM_BOOTINFO_UNTYPED_CAPS=230`、`CONFIG_ROOT_CNODE_SIZE_BITS=12`。
- 每个条目标注：**现状**（本仓库代码位置）→ **seL4 行为**（参考位置）→ **影响** → **推荐修法**。

---

## 0. 总览（按优先级）

| # | 问题 | 严重度 | 建议动作 |
|---|---|---|---|
| 1 | Fault IPC 用 `do_call=false`，故障线程不等待 handler 回复 | 高 | 改为 Call（`do_call=true`、`canGrantReply=true`） |
| 2 | Bound notification 唤醒条件过严（要求阻塞在同一 ntfn 上） | 高 | 满足 `BlockedOnReceive` 即唤醒并 `cancelIPC` |
| 3 | 子 untyped 的 `mmio_len=0` / bitmap 空，不能继续 retype | 高 | 记住子 untyped 的 `block_size` 与范围 |
| 4 | `create_boot_untyped` 每次覆盖全局 range，`free_frame` 可能误回收 | 高 | 改为区间表 / 不再用全局单区间 |
| 5 | `DebugCapIdentify` 返回的 cap tag 编号与 seL4 不同 | 高（ABI） | 对齐 seL4 `cap_tag_t` 并改 ktest/easyrt |
| 6 | BootInfo 在 `untypedList` 后追加 3 个 word | 高（ABI） | 改走 `extraLen`+`extraBIPages` 的 chunk 或在私有扩展里承载 |
| 7 | MCS 预算/refill/Timeout fault 为近似实现 | 高 | 按 seL4 `schedcontrol.c`/`thread.c` 实现 us→ticks、refill、Timeout |
| 8 | `DomainScheduleConfigure/SetStart` 空实现、`domain_tick` 不看 duration | 中高 | 按 `domain.c` 实现校验与 duration 轮转 |
| 9 | `Page_Map` 缺地址范围校验、重映射/属性/按 VA 卸载语义 | 中高 | 按 `arch/x86/kernel/vspace.c` 对齐 |
| 10 | `deriveCap` 缺 untyped 带子对象 `RevokeFirst` 等 | 中 | 按 `objecttype.c:deriveCap` 补 |
| 11 | `IRQIssueIRQHandler` 重复检测只看已绑定 notification | 中 | 加全局 IRQ active 状态 |
| 12 | `TCB_Bind/UnbindNotification` 缺校验 | 中 | 按 `decodeBindNotification` 补 |
| 13 | aarch64 异常分类用 x86 向量号判断 | 中（aarch64） | 按 aarch64 EC 判定 VM fault |
| 14 | 常量不一致（untyped caps、domains、domain schedules、TCB_BITS、RISCV 类型、VTX 标签） | 中 | 与 seL4 配置对齐或显式声明差异 |
| 15 | BootInfo `userImageFrames/Paging` 空、IOMMU caps 空 | 中 | 发放 root image frame caps；IOMMU 字段按配置 |
| 16 | 设备 untyped 仅覆盖 virtio-mmio 窗口 | 中 | 按 seL4“保留区之外全设备空间”切 untyped |
| 17 | `KERNEL_RESERVE_FRAMES=32768` 128 MiB 不给 root task | 中 | 让内核元数据池从 untyped 之外的少量保留区取，或显式文档化 |
| 18 | `handleInvocation` 仅在 `can_grant()` 时解析 extra caps | 中 | 无条件 `lookupExtraCaps`（同 seL4） |
| 19 | `SYS_YIELD` 不扣 MCS budget | 中 | 按 MCS `handleYield` 扣费 |
| 20 | 架构性差异（全局 task 表、内核堆对象、BKL、TLB shootdown 模型） | 设计 | 记录并逐步收敛 |

---

## 1. Syscall / 故障处理

### 1.1 Fault IPC 不是 Call（高）

- **现状**：`src/syscall.rs:203-215` `handle_fault()` 调用
  `sched::send_ipc(true /*blocking*/, false /*do_call*/, ...)`。
- **seL4**：`src/kernel/faulthandler.c:40-45`（MCS）：
  `sendIPC(true, /*do_call=*/true, badge, canGrant, /*canGrantReply=*/true, canDonate, tptr, ep)`。
  即 fault 是 **Call**，故障线程进入 `BlockedOnReply`，只有 fault handler 用 Reply 回复后
  才恢复（或按 reply 修改寄存器）。
- **影响**：我们的故障线程发出 fault 后立即变回 `ST_RUNNABLE`（`sched/ipc.rs:528-536`），
  fault handler 的 Reply（`handleFaultReply`）几乎走不到；`handle_fault_reply` 成为死路径，
  `TCB` 故障恢复语义不成立。
- **推荐**：
  1. `handle_fault` 调 `send_ipc(true, true, cap.badge, cap.can_grant(), true, can_donate, tid, ep_id)`；
  2. 保证 `do_call` 路径建立 reply 对象关联（`pending_reply_obj`）并阻塞 `BLK_REPLY`；
  3. 在 `do_reply_transfer` 中走 `handle_fault_reply` 分支（现在已有，需可达）。

### 1.2 `handleInvocation` 条件解析 extra caps（中）

- **现状**：`src/syscall.rs:230-240`：只有 `cap.can_grant()` 才调 `sched::lookup_extra_caps`。
- **seL4**：`src/api/syscall.c:318-327` 无条件 `lookupExtraCaps`（失败 → CapFault），
  `doNormalTransfer`（`src/kernel/thread.c:211-218`）里才按 `canGrant` 决定是否解析。
- **影响**：无 Grant 的 cap 上带非法 extra CPtr 时，我们不报 CapFault；且 `GetExtraCPtr` 越界
  行为不同。
- **推荐**：`handle_invocation` 无条件解析一次，存入 `Args.extra`；发送路径按 `can_grant` 再决定是否使用。

### 1.3 `SYS_YIELD` 不扣 MCS budget（中）

- **现状**：`src/syscall.rs:167-170` `handle_yield` 只 `sched::schedule()`。
- **seL4**：`src/api/syscall.c:535-548`（MCS `handleYield`）：把当前 `ksConsumed` 计入
  `scConsumed`，`chargeBudget(head.rAmount, false)`，并保留“只计已消费部分”。
- **影响**：yield 不计费导致 SC 预算语义偏差；持有 SC 的服务可免费让出。
- **推荐**：在 `handle_yield` 里按 MCS 逻辑扣当前线程的 `sc_remaining/sc_consumed`，再调度。

### 1.4 `setTLSBase` 只写 Task 字段（低）

- **现状**：`src/syscall.rs:109-113` 只更新 `Task.tls_base`。
- **seL4**：`src/api/syscall.c:242-252` → `Arch_setTLSRegister(tls_base)` 立即写硬件寄存器
  （x86 FS_BASE MSR / aarch64 TPIDR_EL0 / riscv tp）。
- **影响**：当前线程在同一次调度内马上读 TLS（如 FS:0）会读到旧值。
- **推荐**：在当前线程时立即 `arch` 写 TLS 寄存器，同时保存 `Task.tls_base`。

### 1.5 Debug 系 syscall 语义不全（低）

- **现状**：`src/syscall.rs:81-108`：`DebugHalt` 打印后死循环；
  `DebugNameThread` / `DebugDumpScheduler` / `DebugSnapshot` 直接 `return scno`。
- **seL4**：`src/api/syscall.c:96-165`：`DebugHalt` 打印线程名后 `halt()`；
  `DebugNameThread` 校验 cap 必须是 TCB、从 IPC buffer 取名字；
  `DebugSnapshot` 调 `debug_capDL()`。
- **推荐**：至少实现 `DebugNameThread` 的 cap 类型/长度检查；其余可保留空实现并在文档声明未支持。

### 1.6 未知 syscall 的故障投递路径（中，随 1.1 修复）

- **现状**：`src/syscall.rs:179-183` 设置 `FAULT_UNKNOWN_SYSCALL` 后 `handle_fault`。
- **seL4**：`src/api/syscall.c:258-263` 同样设置 `current_fault = UnknownSyscall_new(w)`，
  然后 `handleFault` + `schedule/activateThread`。
- **推荐**：随 1.1 变 Call 后，`handle_unknown_syscall` 需正确以 call 形式发 fault，并保证
  失败回复后线程被挂起。

---

## 2. Capability / CSpace / Untyped

### 2.1 `DebugCapIdentify` 的 cap tag 编号（高，ABI）

- **现状**：`src/syscall.rs:164-186`：
  `0 null, 1 untyped, 2 endpoint, 3 notification, 4 TCB, 5 CNode, 6 Frame, 7 PageTable, 8 VSpace, 9 Reply, 10 SchedContext, 11 SchedControl, 12 IrqControl, 13 IrqHandler, 14 AsidControl, 15 AsidPool, 16 Domain, 17 Vcpu`。
- **seL4**：`include/object/structures_64.bf` + `include/arch/x86/arch/64/mode/object/structures.bf`
  `cap_tag_t`（bitfield 生成顺序）：
  `0 null_cap, 1 untyped_cap, 2 endpoint_cap, 3 notification_cap, 4 reply_cap, 5 cnode_cap, 6 thread_cap, 7 irq_control_cap, 8 irq_handler_cap, 9 zombie_cap, 10 domain_cap, 11 frame_cap, ...`
  （x86 之后是 `page_table_cap`, `page_directory_cap`, `pdpt_cap`, `pml4_cap`, `asid_control_cap`, `asid_pool_cap`, `io_port_control_cap`, `io_port_cap`, `io_space_cap`, `io_page_table_cap`, `vcpu_cap`, `ept_*_cap`）。
- **影响**：用户态（libsel4 `seL4_DebugCapIdentify`）按 seL4 编号判断会全错；ktest 的
  `initial_tcb_cap == 4` 等也按我们的编号写。
- **推荐**：改 `cap_type_word` 为 seL4 编号（`Tcb=6, Frame=11, ...`），同步更新
  `ktest/src/tests/boot.rs`、`easyrt` 中相关断言；若不改，必须在文档显式声明“非 seL4 扩展”。

### 2.2 子 untyped 不能继续 retype（高，功能 bug）

- **现状**：`src/object/untyped.rs:132`（`OT_UNTYPED => ObjType::Untyped`）→ 对象创建分支
  `untyped.rs:279-283`：
  ```rust
  ObjType::Untyped => {
      let id = take_slot(init_entry(ObjType::Untyped, base, 0, true))?;
      (ty, id, ObjKind::Untyped(id))
  }
  ```
  `init_entry(..., len=0)` → `mmio_len=0`；`ubits()[i]` 为空 `Vec`。
  `untyped_info()`（`untyped.rs:313-320`）返回 `(frame, mmio_len)` → 长度 0。
- **seL4**：`src/object/objecttype.c:592-595` `createObject(seL4_UntypedObject)`：
  `cap_untyped_cap_new(0, !!deviceMemory, userSize, WORD_REF(regionBase))`，
  子 untyped 有完整 block size 且 `freeIndex=0`。
- **影响**：任何对子 untyped 的 `Untyped_Retype` 都会因 `untyped_free=0` 返回
  `SE_NOT_ENOUGH_MEMORY`（`syscall.rs:576`）。
- **推荐**：给 `Entry` 复用 `frame_size` 或新字段保存 untyped 的 `size_bits`（或在
  `ObjType::Untyped` 分支设置 `e.mmio_len = 1 << user_size`），并分配空 bitmap；同时
  `untyped_info` 对 child 返回真实长度。`retype_one` 增加 `user_size` 在建 `ObjType::Untyped` 时传入。

### 2.3 内核对象并不从 untyped 内存构造（高，模型差异）

- **现状**：`src/object/untyped.rs:129-286`：`retype_one` 对 Endpoint / Notification /
  Reply / CNode / TCB / SchedContext 忽略 `base`，只在内核对象表/堆中分配；仅 Frame 用 `base`。
  `decode_untyped_invocation`（`syscall.rs:574-585`）仍然对 `addr` 做 `write_bytes(0)` 清零。
- **seL4**：`src/object/objecttype.c:532-645` + `untyped.c`：对象直接落在 untyped 区域，
  用 `ptr_retyp`/`createNewObjects` 写入内存；kernel 不 `Box`/`Vec` 动态分配内核对象。
- **影响**：untyped free index 被消耗但内存未用于该对象；revoke/delete 后 untyped 区域不可复用
  （只是 free index 回退/重置）；`KERNEL_RESERVE` 之外的对象内存实际来自 PMM 元数据池。
- **推荐**：分步收敛：
  1. 短期：`retype_one` 对 CNode/TCB/Endpoint 等仍可用池，但 `Entry.frame` 记录 `base` 并
     让 `untouched` 的 untyped 字节负责清零（现在已清零）；
  2. 中期：CNode 表/Endpoint 队列/Task 上下文放进对应 untyped 区域（对象内嵌布局），
     去掉 `alloc_zeroed`/`Box`。
  3. 与 2.2 一起做，确保 `createNewObjects` 的 fan-out 循环对每个 slot 使用 `addr = nextFreeArea + i<<objSize`。

### 2.4 `create_boot_untyped` 覆盖全局 boot untyped range（高，功能 bug）

- **现状**：`src/object/untyped.rs:300-309`：每次调用 `crate::pmm::set_boot_untyped_range(base, bytes)`；
  `src/pmm.rs:371-383` 只保存单个 `(lo, hi)` 对。
  `boot_task.rs:166` 对每个 RAM untyped 都调用 `create_boot_untyped`。
- **seL4**：`src/kernel/boot.c:787-850`：`ndks_boot.freemem[]` 记录所有空闲区，
  `create_untypeds_for_region` 逐区切 untyped；无“全局单区间”概念。
- **影响**：`in_boot_untyped(addr)` 只覆盖**最后一个** untyped 区间；其它 RAM untyped 分配出的
  Frame 在 `destroy`→`pmm::free_frame` 时不会被拦截，会被错误地还回 PMM（与 untyped 内存叠加）。
- **推荐**：把 `BOOT_UNTYPED_RANGE` 改成 `Vec<(u64,u64)>` 区间表（或直接按 untyped 对象表查：
  `object::is_in_any_untyped(addr)`），`free_frame` 先查该表。

### 2.5 `deriveCap` 语义缺失（中）

- **现状**：`src/cspace.rs:157-164` `derive_cap` 直接拷贝 cap。
- **seL4**：`src/object/objecttype.c:63-100`：
  - `cap_zombie_cap` → null cap；
  - `cap_irq_control_cap` → null cap（之后 Copy/Mint 会因 null 报 IllegalOperation）；
  - `cap_untyped_cap` → `ensureNoChildren` 失败（有子对象）则返回 null cap + `RevokeFirst`；
  - `Arch_deriveCap`：对未映射 PT/PD/PDPT/PML4 等返回 `IllegalOperation`。
- **影响**：带子对象的 untyped 可以被 `CNode_Copy/Mint` 复制；`irq_control_cap` 的复制/薄荷
  不报错；arch caps 复制未校验 mapped 状态。
- **推荐**：在 `cspace::derive_cap` 返回 `Result<(Cap, Option<u64>)>` 或增加 `derive_cap_checked(slot, cap)`，
  按 seL4 分支实现；`decode_cnode_invocation` 用它替换 `derive_cap` 调用。

### 2.6 `retype` 里 reset untyped 不支持 preemption（低-中）

- **现状**：`src/syscall.rs:561-568`：`reset && !device` 时一次 `write_bytes(used)`。
- **seL4**：`src/object/untyped.c:235-270` `resetUntypedCap` 按 `RESET_CHUNK_BITS` 分块清零并
  `preemptionPoint()`。
- **影响**：大 untyped 首次 retype 可能长时间关中断/不可抢占。
- **推荐**：按 chunk（如 256 字节或 1 页）清零，在循环里检查中断/preemption。

### 2.7 设备 untyped 覆盖范围窄（中）

- **现状**：`src/boot_task.rs:143-232`：只把 `platform::slot_window()` 枚举的 virtio-mmio 窗口
  切成每页 4 KiB 的 device untyped（`dev_page_n` 上限 50）。
- **seL4**：`src/kernel/boot.c:787-850`：把 `reserved[]` 之间以及 `[start, CONFIG_PADDR_USER_DEVICE_TOP)`
  的所有未保留物理空间切成 `deviceMemory=true` 的 untyped；x86 上覆盖整个设备 MMIO 空间。
- **影响**：LAPIC/IOAPIC/UART 之外的设备 MMIO（如 PCI ECAM）ring-3 拿不到；设备数量超过 50 页时截断。
- **推荐**：在 arch `platform`/`boot` 暴露“physical memory map + 保留区”；`boot_task` 按 seL4
  `create_untypeds_for_region` 规则遍历所有非 RAM、非保留物理区间生成 device untyped
  （`MAX_NUM_BOOTINFO_UNTYPED_CAPS` 对齐到 230）。同时 `bootinfo_untyped_desc` 描述符保持
  `isDevice` 位（已符合）。

### 2.8 Untyped retype 参数校验细节（低）

- **现状**：`src/syscall.rs:468-545`：
  - 排除了 `user_obj_size >= 64`；`OT_CAP_TABLE` 额外限制 `user_obj_size > 20`（`syscall.rs:495-498`）；
  - 没有 `newType == OT_UNTYPED` 时 `userObjSize < seL4_MinUntypedBits` 的单独检查（`syscall.rs:500-503` 有 ✓）；
  - 没有 `object_size > MAX_UNTYPED_BITS` 之外的 `userObjSize` 高 32 位检查（有 `>=64`）。
- **seL4**：`src/object/untyped.c:56-112`：`newType >= seL4_ObjectTypeCount` → InvalidArgument；
  `userObjSize >= wordBits || objectSize > seL4_MaxUntypedBits` → RangeError(0, MaxUntypedBits)；
  CNode 只检查 `userObjSize == 0`；无 20 上限（由 `MaxUntypedBits` 与 untyped 大小限制）。
- **推荐**：去掉 20 的硬编码（或改为 `object_size > MAX_UNTYPED_BITS` 检查，x86 47）；
  `OT_TCB` 的 `object_size > 12` 检查同理移除（TCB 大小固定由 `seL4_TCBBits` 决定）。

### 2.9 `CNode_Copy/Mint/Move/Mutate/Rotate` 的 MDB/权限语义（中）

- **现状**：`src/syscall.rs:655-756`：
  - `INV_CNODECANCELBADGEDSENDS` 只检查 `Endpoint`，未检查 Send+Receive+Grant+GrantReply；
  - `CNode_Mint` 的 `update_cap_data` 失败判断有；`CNode_Move` 不处理“目标非空”之外的 MDB；
  - `CNode_Revoke/Delete`（`syscall.rs:617-643`）直接调 `delete_slot`/`revoke_cap_subtree`，没有
    `slotCapLongRunningDelete` 保护（当前线程 TCB/CNode 被删时 seL4 用 zombie/long-running delete）。
- **seL4**：`src/object/cnode.c:42-313` + `include/object/objecttype.h:20` `hasCancelSendRights`：
  - `CancelBadgedSends` 要求 endpoint cap 同时有 Send/Receive/Grant/GrantReply（`objecttype.c:282-292`）；
  - `CNode_Delete` 对带子对象的 cap 返回 `RevokeFirst`（僵尸/长删路径）；
  - `CNode_Copy/Mint` 的 `deriveCap` 失败要返回对应错误（见 2.5）。
- **推荐**：补 `has_cancel_send_rights`；`delete_slot`/`finalise_cap` 在删除 TCB/CNode/VSpace
  前检查是否当前线程的根/正在使用，或实现 zombie 占位。

### 2.10 `finalise_cap` 不回收 untyped（低-中）

- **现状**：`src/syscall.rs:757-770`：`finalise_cap` 对所有非 untyped cap 只在 `!any_cap_to`
  时 `object::destroy`；`Untyped` 不释放，子对象销毁只 `untyped_remove_child` 计数。
- **seL4**：删除带子对象的 cap 会最终 revoke 所有子 cap 并回收 untyped 区域（`cteDelete` + zombies）。
- **推荐**：`destroy` 对象时把其占用的 untyped 区间（`frame..frame+size`）清零 bitmap 位并
  从 untyped 子对象移除；`CNode_Revoke` 递归删除子 cap（当前 `revoke_cap_subtree` 已做 cap 层）。

---

## 3. Boot / BootInfo

### 3.1 BootInfo 尾部扩展（高，ABI）

- **现状**：
  - `abi/src/abi_consts.rs:271-278`：
    ```rust
    pub const BI_UNTYPED_LIST: usize = 23; // 50 entries * 2 words
    pub const BI_BOOT_PAYLOAD_SLOT: usize = BI_UNTYPED_LIST + MAX_NUM_BOOTINFO_UNTYPED_CAPS * 2;
    pub const BI_BOOT_PAYLOAD_PAGES: usize = BI_BOOT_PAYLOAD_SLOT + 1;
    pub const BI_BOOT_PAYLOAD_SIZE: usize = BI_BOOT_PAYLOAD_SLOT + 2;
    pub const BI_WORDS: usize = BI_BOOT_PAYLOAD_SLOT + 3;
    ```
  - `src/boot_task.rs:351-353` 写入这 3 个 word。
- **seL4**：`libsel4/include/sel4/bootinfo_types.h:57-78`：`untypedList` **必须是最后一个成员**；
  额外信息走 `extraLen` + `extraBIPages`（`seL4_BootInfoHeader { id, len }` 链，`bootinfo_types.h:100-130`）。
- **影响**：按 `seL4_BootInfo` C 结构体读取的 libsel4 会读到不存在的字段/越界；`MAX_NUM_BOOTINFO_UNTYPED_CAPS`
  变化时偏移也会变。
- **推荐**：
  1. 把 payload 信息放到 `extraBIPages` 指向的额外 BootInfo 页里的自定义 `seL4_BootInfoHeader` chunk
     （例如 `SEL4_BOOTINFO_HEADER_PADDING` 之后的平台自定义 ID，或复用 FDT/vendor chunk ID 约定），
     root task 用 `extraLen` 遍历；
  2. 或保留 payload 信息但只放在 root task 的专用 slot（如 `CAP_*` 保留槽）并用 `easyrt` 约定读取，
     不改 `seL4_BootInfo` 布局；
  3. `BI_WORDS` 回到 `BI_UNTYPED_LIST + MAX_NUM_BOOTINFO_UNTYPED_CAPS * 2` 并与 seL4 一致。

### 3.2 常量不一致（中）

| 常量 | 我们（`abi/src/abi_consts.rs`） | seL4 默认 |
|---|---|---|
| `MAX_NUM_BOOTINFO_UNTYPED_CAPS` | 50 | 230（`config.cmake:178`） |
| `NUM_DOMAINS` | 16 | 1（`config.cmake:185`） |
| `NUM_DOMAIN_SCHEDULES` | 16 | 100（`config.cmake:190`） |
| `ROOT_CNODE_SIZE_BITS` | 12 | 12 ✓ |
| `RETYPE_FAN_OUT_LIMIT` | 256 | 256 ✓ |
| `MIN_UNTYPED_BITS` | 4 | 4 ✓ |
| `MAX_UNTYPED_BITS` x86/arm/riscv | 47/47/38 | 47/47/38 ✓ |
| `TCB_BITS` x86_64 | 12 | `XSAVE_SIZE>=832 ? 12 : 11` |
| `ASID_POOL_BITS` | 12 | 12 ✓ |
| `PAGE_TABLE_BITS`/`VSPACE_BITS` | 12/12 | 12/12 ✓（aarch64 hypervisor 40PA 时 VSpaceBits=13） |
| `MIN_SCHED_CONTEXT_BITS` | 7 | 7 ✓ |
| `MAX_PRIO`/`NUM_PRIORITIES` | 255/256 | 255/256 ✓ |

- **推荐**：把 `MAX_NUM_BOOTINFO_UNTYPED_CAPS` 改为 230（或与 kernel 配置统一 source of truth）；
  `NUM_DOMAINS`/`NUM_DOMAIN_SCHEDULES` 与 `config.cmake` 默认对齐（或显式在 `abi` 配置生成器里定义）；
  `TCB_BITS` 由 `xsave_size` 条件决定。

### 3.3 Invocation 编号未按 VTX 条件（中，ABI）

- **现状**：`abi/src/abi_invocation.rs:56-80` x86 编号假定 `CONFIG_VTX=y`：
  `INV_X86PAGEMAPEPT=51`、`INV_X86ASIDCONTROLMAKEPOOL=52`、`INV_X86ASIDPOOLASSIGN=53`、
  `INV_X86IOPORTCONTROLISSUE=54`、`INV_X86IRQISSUEIRQHANDLERIOAPIC=61`、`MSI=62` 等；
  并把 `INV_TCBSETEPTROOT`/`X86VCPU*`/`X86EPT*` 计入。
- **seL4**：`libsel4/arch_include/x86/interfaces/sel4arch.xml` 中 `X86PageMapEPT`、`TCBSetEPTRoot`、
  `X86VCPUSetTCB`、`X86VCPUReadVMCS`、…、`X86EPTPTUnmap` 都有 `<condition><config var="CONFIG_VTX"/></condition>`；
  `invocation_header_gen.py` 对未启用的 `#if` 直接不编号。`CONFIG_VTX=OFF` 时：
  `X86PageMapIO=51`（IOMMU on），`X86ASIDControlMakePool=52`、`ASIDPoolAssign=53`、`IOPortControlIssue=54`、
  `IRQIssueIRQHandlerIOAPIC=60`、`MSI=61`。开启 VTX 时才出现 `PageMapEPT=51` 并把后续后移。
- **推荐**：明确本内核的 VTX 支持状态：
  - 若 `CONFIG_VTX` 恒关（当前 `src/syscall.rs` 对 VCPU 只实现少量，且无 `X86_EPTPML4` retype 路径），
    按 `VTX=off` 重新生成 `abi_invocation.rs`（去掉 VCPU/EPT/EPT 相关 label，或置为 `u32::MAX` 未支持值）；
  - 若支持 VTX，按 `CONFIG_VTX` 条件分别生成两套/用 `#[cfg(feature)]`。
  - `abi_consts.rs` 同样对 VTX 对象类型做条件。

### 3.4 Root task 的 `userImageFrames`/`userImagePaging` 为空（中）

- **现状**：`src/boot_task.rs:318-327`：`user_image_frames_start = slot; user_image_frames_end = slot;`
  （空区间），`userImagePaging` 同样为空；root ELF 的物理页由 kernel 内部映射，无 Frame/PageTable cap。
  ktest 的 `boot_` 检查未覆盖该区域。
- **seL4**：`src/kernel/boot.c:385-420,493-560`：`create_frames_of_region` 给 root task 每个 image
  页一个 Frame cap（`userImageFrames`），每个页表一个 PageTable cap（`userImagePaging`），
  root task 可自行 map/unmap/protect 自身镜像页。
- **影响**：`init`/用户态无法重映射或释放自身 image；与 seL4 行为不一致（`userImageFrames` 区间为空）。
- **推荐**：在 `spawn_root_task` 时记录 ELF 加载的物理页/页表，`grant_root_caps` 中为它们
  建 Frame/PageTable caps 并填入对应 SlotRegion（槽号从 `slot` 递增，注意 `empty` 起点后移）。

### 3.5 `KERNEL_RESERVE_FRAMES = 32768`（128 MiB）不给 root task（中）

- **现状**：`src/boot_task.rs:217-219`：
  ```rust
  const KERNEL_RESERVE_FRAMES: usize = 32768;
  if frames > KERNEL_RESERVE_FRAMES { frames -= KERNEL_RESERVE_FRAMES; }
  ```
  即 `largest_free_run` 尾部 128 MiB 不出现在 RAM untyped。
- **seL4**：`src/kernel/boot.c`：内核只保留镜像/内核对象/保留区，其余全部切成 untyped 给 root task；
  root task 拿到的是几乎全部空闲物理内存（除 boot 自身的 `rootserver_mem` 分配）。
- **影响**：zone/VM 可用的 untyped 内存少 128 MiB；与 seL4 “untyped = 可用内存”模型不符。
- **推荐**：内核元数据池改为从 `pmm::alloc_meta_frame` 的固定小池（例如 4-8 MiB）
  或从 boot 预留区取，不在 `untyped` 切分前永久扣掉 128 MiB；若确实需要大池，明确写入文档并说明原因。

### 3.6 `KERNEL_PRINTING` / `CONFIG_DEBUG_BUILD` 等编译期裁减开关（低）

- **现状**：所有打印/断言总是编译进去，`serial::write_*` 无条件调用。
- **seL4**：`CONFIG_PRINTING`、`CONFIG_DEBUG_BUILD` 控制 `userError`/`printf`/debug syscall 是否存在；
  `CONFIG_PRINTING=n` 时 debug syscall 与错误打印裁掉。
- **推荐**：可选；若要做 release 构建，加 `#[cfg(feature = "printing")]` 或在 `serial` 层提供
  no-op 版本；非 ABI 一致性问题，优先度低。

---

## 4. 调度 / MCS（SchedContext / SchedControl / Domain）

### 4.1 MCS 预算与 refill 近似（高）

- **现状**：
  - `src/syscall.rs:1280-1318` `decode_sched_control_invocation`：
    `budget`/`period` 直接取 `get_arg` 当 tick 数，**没有 `usToTicks` 转换**，没有
    `MIN_BUDGET`/`MAX_PERIOD_US` 校验，没有 round-robin 特判（`budget == period` → period=0），
    `extra_refills` 只与 `max_refills - 2` 比较；
  - `src/sched/task.rs:234-272` `sc_tick(now)`：每 tick 减 `sc_remaining` 1，到 0 阻塞；
    refill 轮换用 `sc_refill_idx` 在 `sc_refills[sc_id]` 中轮转；**没有** `refill_unblock_check`、
    `sporadic` 行为、`MAX_PERIOD_TICKS`；
  - `object/tcb.rs:415-455` `sc_consumed` 读后清零；
  - `TCB_SetTimeoutEndpoint`（`syscall.rs:1060-1067`）只存 cap，**从不产生 `FAULT_TIMEOUT`**。
- **seL4**：
  - `src/object/schedcontrol.c:54-118` `invokeSchedControl_ConfigureFlags`：
    `budget_us`/`period_us` 范围 `[MIN_BUDGET_US, MAX_PERIOD_US]`、`budget_ticks <= period_ticks`、
    `usToTicks`；`extra_refills` 检查 `max_refills - MIN_REFILLS`；
    `budget == period` → `refill_new(target, MIN_REFILLS, budget, 0)`（round robin）；
    `budget != period` → `refill_new/update(target, max_refills, budget, period)`；
    设置 `scBadge`、`scSporadic`；`SMP` 下 `migrateTCB`；绑定线程时 `possibleSwitchTo`/`rescheduleRequired`。
  - `src/kernel/thread.c:632-672` `chargeBudget`/`endTimeslice`：按时间扣费，到 0 时若有
    `validTimeoutHandler` 生成 `seL4_Fault_Timeout_new(scBadge)` 发给 timeout endpoint（`faulthandler.c:24-29`），
    否则 `postpone(sc)`。
  - `object/schedcontext.c`：`decodeSchedContext_Consumed` 返回 `scConsumed + ksConsumed`。
- **影响**：用户态 MCS 行为（预算单位、超时 fault、sporadic）与 seL4 不兼容；`SchedControl_ConfigureFlags`
  的参数语义变成“tick 数”而非 seL4 的“微秒”。
- **推荐**：
  1. 在 `syscall.rs:decode_sched_control_invocation` 按 `schedcontrol.c` 实现 us→ticks（用
     `arch::timer`/`clock` 的频率换算），加 `MIN_BUDGET`/`MAX_PERIOD_US`/`budget<=period` 校验；
  2. `budget==period` 设 `period=0`（round robin，始终 ready）；
  3. `sc_tick`/`chargeBudget` 维护 `scConsumed` 与实际 tick 消耗，到 0 时对
     `timeout_cap != Empty` 的线程投递 `FAULT_TIMEOUT`（消息 `TIMEOUT_DATA=sc_badge`，
     `TIMEOUT_CONSUMED=scConsumed`），否则阻塞到本 period 的 refill；
  4. `sc_consumed` 返回 `sc_consumed + 当前未记账的 consumed`，并明确是否清零（与 seL4
     `schedContext_updateConsumed` 一致：读取时更新并清零 `scConsumed`，但返回累计值）。

### 4.2 Domain 调度（中高）

- **现状**：
  - `src/syscall.rs:1195-1205`：`DomainScheduleConfigure` / `DomainScheduleSetStart` 只检查长度就返回成功，
    不写 `DOMAIN_SCHEDULE`/`DOMAIN_SCHEDULE_START`，不校验 index/domain/duration；
  - `src/sched/mod.rs:770-783` `domain_tick()`：每个 tick 无条件前进到下一个 schedule entry
    （`DOMAIN_SCHEDULE_IDX[c]` +1），**忽略 duration**；
  - `domain_tick` 在 arch timer ISR 中每个 tick 调用（`x86_64/idt.rs:259`、`aarch64/entry.rs:390`、`riscv64/entry.rs:266`）。
- **seL4**：`src/object/domain.c:71-160`：`DomainScheduleConfigure` 写 `dschedule_make(domain,duration)`
  进 `ksDomSchedule[index]`，校验 `index < domScheduleLength-1`、`domain < numDomains`、
  `duration <= DSCHED_MAX_DURATION`、`duration==0 && domain!=0` 等；`DomainScheduleSetStart(index)`
  设 `ksDomScheduleStart` 并强制下一 tick 切到新起点；`ksDomainTime` 按 duration 递减，
  0 时才切下一个 entry（`kernel/thread.c` `timerTick`）。
- **推荐**：
  1. `decode_domain_invocation` 补写 `DOMAIN_SCHEDULE`/`START` 与全部校验（`abi_consts.rs` 里
     `NUM_DOMAIN_SCHEDULES=16` 可先保留，但校验用实际长度）；
  2. `domain_tick` 改为按 `DOMAIN_TIME` 倒计时，到 0 切 entry 并重置 duration；
  3. `DomainSetSet` 对非 TCB 的错误码改为 `SE_INVALID_ARGUMENT(1)`（`object/domain.c:58-62`）。

### 4.3 `TCB_SetSchedParams` / 优先级细节（低-中）

- **现状**：`src/syscall.rs:1004-1040`：检查 `new_mcp/new_prio > auth_tcb.mcp` 与 fault handler；
  **没有**拒绝 `target == current thread`；`set_priority` 不重新入队/调度；
  `SchedContext` 绑定检查 `sc_bound_task >= 0 && != target_tid`（对未绑定返回 -1 ✓）。
- **seL4**：`src/object/tcb.c:1343-1520`：`decodeSetSchedParams` 检查 `checkPrio`（含 MCP 范围）、
  若 `scCap` 非 null 则要求它未绑定、目标未绑定别的 sc；`invokeTCB_ThreadControlSched` 更新优先级时
  若线程在运行/排队要 `tcbSchedDequeue/tcbSchedEnqueue`（`kernel/thread.c`），并注意当前线程的
  reschedule。`TCB_SetSchedParams` 文档要求 `IllegalOperation if _service is current thread's TCB`。
- **推荐**：加当前线程拒绝检查；修改优先级/SC 参数后按 seL4 做 dequeue/enqueue/rescheduleRequired。

### 4.4 线程状态机（中）

- **现状**：`Task.state` 只有 `UNUSED/RUNNABLE/BLOCKED/DEAD/FAULTED/SUSPENDED` +
  `blk_kind`（`BLK_NONE/SEND/RECV/REPLY/NOTIFY`）。seL4 的 `ThreadState` 更细：
  `Running, Restart, Inactive, BlockedOnReceive, BlockedOnSend, BlockedOnReply, BlockedOnFault,
  BlockedOnNotification`。我们缺 `Restart` 和 `BlockedOnFault` 两个显式状态。
- **seL4**：`include/object/structures_64.bf:330-350` `thread_state` 的 `tsType`；
  `invoke` 结束时若 `ThreadState_Restart` 则 `replyFromKernel_success_empty` + `Running`；
  fault 发送失败/无 handler 是 `Inactive`；`BlockedOnFault` 用于 fault 到达 handler 前。
- **影响**：`complete_invocation_success` 的语义靠 `is_call` 参数分支模拟（`syscall.rs:273-280`），
  某些路径（如 `INV_TCBSETFLAGS` 带 `call`）与 seL4 状态机不同；故障同步也受影响（见 1.1）。
- **推荐**：在 `Task` 增加 `ST_RESTART`（或在 `schedule` 返回前处理 `restart` 标志），把
  `faulting` 标志显式化为 `BlockedOnFault`，逐步对齐 seL4 状态机。

### 4.5 任务表模型（设计差异，中）

- **现状**：`src/sched/mod.rs:180-245`：`TASKS_VEC: Vec<*mut Task>` + `task(tid)` 懒分配
  （`ensure_task` 从 `pmm::alloc_meta_contiguous` 分配 `Task`+内核栈），`TASK_TABLE_HARD_LIMIT = 65536`；
  `Entry(Tcb)` 与 `Task` 用 `tcb_tid` 双向绑定（`object/tcb.rs`, `sched/task.rs:400-425`）。
  `#28` 已把固定 `MAX_TASKS=64` 改成可增长，是正确方向。
- **seL4**：没有按 tid 的全局 table，线程身份就是 `tcb_t *`（untyped 内存），调度器 per-core
  队列里存 `tcb_t*`；TCB 生命周期由 untyped/CSpace 管理。
- **推荐**：继续收敛：`Task` 结构内嵌到 `Tcb` 对象（`Entry` 保存 `Task` 或 `Task*`），调度器直接
  用 TCB 对象 id；`alloc_task_slot_locked` 不再分配 PMM 元数据，而从 TCB 的 untyped 区域来。
  在完全收敛前，把 `TASK_TABLE_HARD_LIMIT` 明确为内存安全上限并加注释。

---

## 5. IPC / Endpoint / Notification / Reply

### 5.1 Bound notification 唤醒条件（高）

- **现状**：`src/object/notify.rs:13-30` `notify_signal`：
  `NTFN_IDLE` → 若 `bound_tcb >= 0` 调 `sched::notification_wake_bound(tcb, id, badge)`；
  `src/sched/ipc.rs:104-116`：
  ```rust
  if t.state != ST_BLOCKED || t.blk_kind != BLK_RECV || t.blk_obj != ntfn_id { return false; }
  ```
  即要求线程正阻塞在**这个 notification**（`blk_obj == ntfn_id`）。
- **seL4**：`src/object/notification.c:67-99` `sendSignal` Idle 分支：若 `tcb`（bound TCB）处于
  `ThreadState_BlockedOnReceive`（阻塞在**任意 endpoint** 上，不要求等于 ntfn），则
  `cancelIPC(tcb)`、置 `Running`、设 badge 寄存器并唤醒；否则（BlockedOnReply 等）才 `ntfn_set_active`。
- **影响**：seL4 里“线程 Recv(endpoint) 时被绑定 notification 的 signal 唤醒”是常见模式（驱动中断
  唤醒阻塞在 EP 上的服务线程）；我们此时不会唤醒线程，通知留在 Active，线程可能永久阻塞。
- **推荐**：`notification_wake_bound` 条件改为 `t.state == ST_BLOCKED && t.blk_kind == BLK_RECV`
  （去掉 `blk_obj == ntfn_id`），唤醒前 `cancel_ipc`（把接收队列里的线程移除、清状态）并设 badge；
  若不满足（BlockedOnReply/BlockedOnSend）返回 false，让 `notify_signal` 走 `NTFN_ACTIVE`。

### 5.2 Notification 的 MCS SC donation 缺失（低-中）

- **现状**：`src/object/notify.rs` 的 `notify_signal` WAITING 分支直接
  `notification_deliver_wake`（`sched/ipc.rs:118-130`），没有把 `ntfn_sc` 指向的 SC 捐给被唤醒线程；
  从未调用 `object::notification_sc`。
- **seL4**：`src/object/notification.c:38-46` `maybeDonateSchedContext(tcb, ntfnPtr)` +
  `MCS_DO_IF_SC`：若被唤醒线程无 SC 且 ntfn 有绑定 SC（且其 `scTcb == NULL`），`schedContext_donate` +
  `schedContext_resume`。
- **推荐**：在 `notification_deliver_wake` / bound-tcb 唤醒路径里，若 `ntfn_sc != 0` 且目标线程
  `sc_obj == 0`，调用 `sched::donate_sc_locked(ntfn_sc 对应任务? / 直接搬 SC 参数)`；
  注意 SC 可能绑定在 notification 而非线程（目前 `sc_bind_ntfn` 已存在，`object/tcb.rs`）。

### 5.3 TCB_BindNotification / UnbindNotification 缺校验（中）

- **现状**：`src/syscall.rs:1078-1100`：
  - Bind：不检查 `tcb_bound_ntfn(tcb_id) != 0`（直接解绑旧的再绑）；
  - 不检查 `ncap.can_receive()`；
  - 不检查 ntfn 的 wait queue 为空 / 未绑定别的 TCB（只会在 `notification_bind_tcb` 里把其他
    TCB 的 bound_tcb 清掉，`object/notify.rs:82-99`）；
  - Unbind：无绑定也直接返回成功。
- **seL4**：`src/object/tcb.c:1632-1692`：
  - Bind：要求 `tcb->tcbBoundNotification == NULL`，否则 `IllegalOperation`；
    cap 必须是 notification 且 `capNtfnCanReceive`，否则 `IllegalOperation`；
    ntfn 队列非空或已有 bound TCB 则 `IllegalOperation`；
  - Unbind：要求已有 bound notification，否则 `IllegalOperation`。
- **推荐**：按上述逐项检查并返回 `SE_ILLEGAL_OPERATION`；`notification_bind_tcb` 不要再静默
  抢占其他 TCB 的绑定。

### 5.4 Reply 对象与嵌套 Call（中）

- **现状**：
  - `src/sched/ipc.rs:363-385` `link_caller_for_reply` 是死代码（全仓无调用）；
  - 实际 `send_ipc`/`receive_ipc` 用目标的 `pending_reply_obj` 单槽（`ipc.rs:490-580`）；
    嵌套 Call/Reply（server 在处理 Call 时再 Call 另一个 server）会覆盖 `pending_reply_obj`；
  - `reply_obj_info` 只有 `reply_to/reply_seq`，无 reply chain（`replyPrev/replyNext`）。
- **seL4**：`src/object/reply.c:13-62` `reply_link_caller` 设置 `reply->replyTCB`，并支持
  `replyPrev/replyNext` 链（MCS call chain）；`reply_remove` 在 doReplyTransfer 时恢复 donated SC。
- **推荐**：至少为每个 Call 分配独立 Reply 对象并与调用方/被调方关联（`Reply` 对象存 caller
  tid + seq + can_grant），支持嵌套（栈式链）或显式 fail 嵌套；删除死函数 `link_caller_for_reply`。

### 5.5 `doReplyTransfer` 细节（低-中）

- **现状**：`src/sched/ipc.rs:407-445`：检查 `call_seq`/`BLK_REPLY`，unlink reply，fault 走
  `handle_fault_reply`，非 fault 走 `do_ipc_transfer`；`return_donated_sc_locked`。
- **seL4**：`src/object/endpoint.c` + `object/reply.c`：`doReplyTransfer` 检查 caller 状态
  （`BlockedOnReply`/`BlockedOnReceive`），`reply_remove` 归还 donated SC/清 reply chain，
  fault case 调 `handleFaultReply` 后根据 restart 状态恢复；`doIPCTransfer` 中 fault transfer 与
  normal transfer 分离。
- **推荐**：核对 `handle_fault_reply` 返回 `restart=false` 时是否把 caller 置 `Inactive`
  （我们 `ipc.rs:425-441` 是 `ST_SUSPENDED`，seL4 是 `ThreadState_Inactive`）；补
  `ThreadState_BlockedOnReceive` 的 caller case（fault handler 自己阻塞在 Receive）。

### 5.6 `sendIPC` 中 Call 但 `canGrant||canGrantReply` 为 false（中）

- **现状**：`src/sched/ipc.rs:490-520`：若 `do_call`，只有当 `(can_grant || can_grant_reply) && reply_obj != 0`
  才 `BLK_REPLY`；否则 `task_mut(thread).state = ST_SUSPENDED`。
- **seL4**：`src/object/endpoint.c:116-124`（非 MCS）：`do_call` 且无 grant/grantReply →
  `setThreadState(thread, ThreadState_Inactive)`；MCS 版 `endpoint.c:88-97` 类似（`reply_link_caller`
  只在 `reply != NULL && (canGrant || canGrantReply)` 时才设，否则 `Inactive`）。
- **推荐**：把 `ST_SUSPENDED` 改为 `ST_INACTIVE`（需在 Task 状态里加），避免被 `TCB_Resume` 意外重启。

### 5.7 Notification 状态转换细节（低）

- **现状**：`src/object/notify.rs:36-45`：WAITING pop 后 `if e.ntfn_q.head() == 0 { e.ntfn_state = NTFN_IDLE; }`；
  `NTFN_ACTIVE` 用 `e.badge |= badge`（badge 累积位或）✓ 与 seL4 `ntfnMsgIdentifier` OR 一致。
- **seL4**：MCS 下每个 notification 通过 `ntfn_state` 显式维护，`receiveSignal`（`notification.c:181+`）
  在 Active 时取走 badge 并清为 Idle；我们 `notification_take_active`（`notify.rs:118-128`）类似 ✓。
- **推荐**：保持；补充 `receive_signal` 收到 `NTFN_ACTIVE` 时若线程是 bound TCB 的 `receiveIPC`
  `completeSignal` 路径（`sched/ipc.rs:521-525`）已处理 ✓。

---

## 6. VSpace / Frame / PageTable

### 6.1 `Page_Map` 缺地址范围校验（中高）

- **现状**：`src/syscall.rs:1510-1558`：
  `vaddr` 只检查 `vaddr & (size-1) == 0`；**没有** `vaddr <= USER_TOP && vaddr + size <= USER_TOP`；
  也**没有**禁止映射到内核地址空间（identity map 所在低地址/内核 VA）。ring-3 可以把 frame 映射到
  任意高端地址甚至覆盖内核映射？`map_page` 会用 `get_or_alloc_lvl` 走页表，若目标是内核 PML4[0]
  的 2 MiB/1 GiB 大页会因 `is_huge_leaf` 拒绝，但用户可选择 PML4[1..] 的任意空 VA。
- **seL4**：`src/arch/x86/kernel/vspace.c:979-989`：检查 `vaddr > USER_TOP || vtop > USER_TOP`
  → `InvalidArgument(0)`；`arch/x86/kernel/vspace.c:927-930` 取 `asid` 校验。
- **推荐**：在 `decode_frame_invocation(page_map)` 开头加：
  `let top = vaddr.checked_add(size).filter(|t| *t <= crate::arch::USER_TOP)...`，失败返回
  `SE_INVALID_ARGUMENT(0)`；`USER_TOP` 按 arch 定义（x86 48-bit canonical 用户上界、aarch64/riscv
  按配置）。

### 6.2 同 frame 重映射/改权限不支持（中）

- **现状**：`src/syscall.rs:1537-1539`：`if probe_mapped_size(root, vaddr) != 0 { return Err(SE_DELETE_FIRST); }`
  —— 对同一 frame 已映射到同 VA 再 `Page_Map`（哪怕只是改权限）会因目标 VA 已占用返回
  `DeleteFirst`；只有先 `Page_Unmap` 才能重映射。
- **seL4**：`src/arch/x86/kernel/vspace.c:951-977`：
  - 若 frame cap 已映射到同一 ASID：必须 `capFMapType==VSpace` 且 `capFMappedAddress == vaddr`，
    否则 `InvalidCapability/IllegalOperation/InvalidArgument`；允许在**同一 VA** 上重新 map 改权限
    （`createSafeMappingEntries_PTE` 覆盖已有 PTE 前会检查占用——同一 frame 同 VA 允许替换）。
  - 若 frame 已映射到不同 ASID/不同地址 → 错误。
- **影响**：`ktest` 的 `vspace_device_frame_ro_map` 容忍了 `DeleteFirst`；用户态无法对已映射 frame
  就地改权限（必须先 unmap 再 map，存在打断/需求分页竞态窗口）。
- **推荐**：在 `decode_frame_invocation(page_map)` 里：若 `slot.cap.mapped`：
  校验 map 目标 VSpace 与 `mapped_asid-1` 一致且 `mapped_vaddr == vaddr`，允许覆盖 PTE 改权限
  （arch `protect_va` 或再次 `map_page`），不再先 `probe_mapped_size` 报 `DeleteFirst`。

### 6.3 `_attr` 被忽略、无 VMAttribute/PAT/PWT（中）

- **现状**：`src/syscall.rs:1521-1522` `let _attr = get_arg(tid, 2);` 丢弃；
  普通 frame 始终用普通缓存属性 + NX（`map_page_size`），device frame 始终 uncached（`map_device_page`）。
- **seL4**：`src/arch/x86/kernel/vspace.c:950-960,1055`：`vmAttr = vmAttributesFromWord(getSyscallArg(2))`；
  `makeUserPTE`/`makeUserPDE` 读取 `x86PATBit`/`x86PCDBit`/`x86PWTBit`（x86 用 `vmAttr` 的 PCD/PWT/PAT
  位控制缓存）；aarch64 `ARMPageMap` 的 `attr` 携带 cacheability；riscv 有 `riscvExecuteNever`。
- **推荐**：把 `attrs` 传入 `arch::map_page_size`/`map_device_page`；x86 至少支持 PCD/PWT（device
  frame 默认 PCD=1，普通 frame 允许用户设 PCD/PWT/PAT 位）；aarch64/riscv 支持 ExecuteNever；在
  `abi_consts.rs` 添加 `VM_ATTR_*` 常量说明。

### 6.4 `Page_Unmap` 按物理帧全局拆卸（中）

- **现状**：`src/syscall.rs:1560-1578`：`unmap_frame_sized(root, phys, sz)` 拆除该 VSpace 内
  **所有**映射到 `phys` 的叶子（`arch/*/paging.rs: unmap_frame_sized` 遍历页表比对 PA）。
  若同一个 frame 被映射到两个 VA（seL4 允许 `CNode_Copy` 出第二个 frame cap 后分别映射，或同一 cap
  在不同 VA 不允许但多 cap 可以），unmap 一个 cap 会把另一个 VA 的映射也拆掉。
- **seL4**：`src/arch/x86/64/kernel/vspace.c` / `arch/x86/kernel/vspace.c` `decodeX86FrameInvocation`
  `X86PageUnmap` → `performX86FrameInvocationUnmap` → `unmapPage(capFSize, mappedASID, mappedAddress, *pptr)`，
  **只按 cap 记录的 `capFMappedAddress` 单页/单块拆**。
- **推荐**：`Page_Unmap` 使用 `cap.mapped_vaddr`（以及 `size`）调用 arch `unmap_va`/`unmap_page(vaddr,size)`，
  不要按物理帧扫描；`Page_Unmap` 后把 `cap.mapped=false`，并按需 `bump_frame_refs(-1)`。

### 6.5 `PageTable_Map/Unmap` 对齐与错误码（中）

- **现状**：`src/syscall.rs:1614-1636`：
  - 不对 `vaddr` 做对齐检查（直接 `& !0xfff`）；
  - 已映射时返回 `SE_INVALID_CAPABILITY`；
  - `pt_unmap` 用 `unmap_va(root, vaddr)` 清单条，而 seL4 拆整个页表并 `clearMemory`。
- **seL4**：`src/arch/x86/kernel/vspace.c:1140-1240` `decodeX86PageTableInvocation`：
  `X86PageTableMap` 检查 `checkPTAlignment`/`IS_ALIGNED(vaddr, seL4_PageTableBits)`（AlignmentError）、
  `ensureEmptySlot`（DeleteFirst）、`isValidNativeRoot(vspaceCap)`（InvalidCapability）；`Unmap`
  要求是 final cap 否则 `RevokeFirst`，然后 `unmapPageTable` + `clearMemory`。
- **推荐**：加 `vaddr & 0xfff != 0 → SE_ALIGNMENT_ERROR`；已映射返回 `SE_DELETE_FIRST`（或按 seL4
  `pt` cap 未映射检查 `SE_INVALID_CAPABILITY` 视具体分支）；`unmap` 拆除整个页表并清零。

### 6.6 `VSpace Clean_Data / Invalidate / Unify` 空实现（低-中，aarch64）

- **现状**：`src/syscall.rs:1668-1688`：aarch64 的 `ARMVSpaceClean_Data` /
  `Invalidate_Data` / `CleanInvalidate_Data` / `Unify_Instruction` 仅检查 `length >= 2` 就返回成功。
- **seL4**：`src/arch/arm/64/kernel/vspace.c` 对应 `decodeARMVSpaceInvocation`：
  检查 `length < 2`、`start/end` 范围与对齐，调用真实 cache 维护操作（`cleanCacheRange` 等），
  并对 `capPML4MappedASID` 校验。
- **推荐**：aarch64 实现至少调用 `dc cvau` / `ic ivau` 范围操作（或 `tlbi`），并加 `start<end`/范围校验；
  若不支持，返回 `SE_ILLEGAL_OPERATION` 而不是假成功。

### 6.7 `ASIDControlMakePool` / `ASIDPoolAssign`（低-中）

- **现状**：`src/syscall.rs:1425-1508`：
  - `MakePool` 用静态原子 `NEXT_POOL` 递增分配 pool base，`base >= 1<<NUM_ASID_POOLS_BITS` 返回
    `SE_DELETE_FIRST`；不检查 `untyped_cap.free_index == 0`；不检查 `block_size == ASID_POOL_BITS`
    之外 `untyped` 是否已经分配过子对象（只用 `block_size` + `is_device`）。
  - `ASIDPoolAssign` 不检查 VSpace 是否已分配 ASID（重复 assign 静默覆盖 `vspace_set_asid`）。
- **seL4**：`src/arch/x86/kernel/vspace.c` `decodeX86ASIDControlInvocation`：
  `isValidNativeRoot`/`cap_untyped_cap` 类型与 `block_size == seL4_ASIDPoolBits`、
  `ensureNoChildren`、slot 空检查；`ASIDPoolAssign` 要求 vcap 是 `cap_pml4_cap` 且
  `capPML4IsMapped == 0`（已分配时报 `DeleteFirst`）；pool 分配用位图找空 ASID，耗尽报 `NotEnoughMemory`。
- **推荐**：补 `free_index==0`、`ensure_empty`、`vspace not mapped` 检查；分配失败错误码按 seL4
  （`NotEnoughMemory`/`DeleteFirst`）对齐；把 `NEXT_POOL` 换成真实的 pool 表记录已分配 base。

### 6.8 `Page_MapIO` / `PDPT` / `PageDirectory` / VCPU / EPT 未实现（低-中）

- **现状**：`src/syscall.rs` 对 `X86_PAGEMAPIO`、`X86_PDPTMap/Unmap`、`X86_PAGEDIRECTORY*`、
  `X86_IOPAGETABLE*`、`X86VCPU*`（仅实现 `VCPUSetTCB/ReadVMCS/WriteVMCS` 三个）、`EPT*` 多数
  返回 `SE_ILLEGAL_OPERATION`；而 `abi_invocation.rs` 已声明这些标签（假定 VTX/IOMMU 开）。
- **seL4**：`arch/x86/object/objecttype.c` + `arch/x86/object/iospace.c` + `arch/x86/64/kernel/vspace.c`
  有完整实现。
- **推荐**：短期：明确不支持并把这些 label 在 `abi_invocation.rs` 中移除/置 `u32::MAX`（与 3.3 一致）；
  长期：如要跑 VM，按 seL4 实现 `X86PageMapIO`/IOMMU 与 VTX 路径。

---

## 7. 架构/异常/fault 分类

### 7.1 aarch64 异常被当成 UserException（中，aarch64）

- **现状**：`src/sched/mod.rs:1183-1214` `deliver_user_fault(words, vector, addr, rip, err)`：
  ```rust
  let is_vm = vector == 14 || vector == 12 || vector == 13 || vector == 15 || vector == 2;
  ...
  instruction_fault: vector == 12 || vector == 20 || (vector == 14 && (err & 16) != 0),
  ```
  这是 x86 向量号（14=#PF, 12=#SS, 13=#GP, 15=#GP 变体? 2=NMI）的判断；aarch64/riscv 入口
  传进来的是 ESLR/EC 或 riscv scause，值不同。aarch64 Data Abort 的 `ESR_EL1.EC` 是 `0x24`（EC=36），
  Instruction Abort 是 `0x20`（EC=32），根本不在 `{14,12,13,15,2}` 里 → 被归类为
  `FAULT_USER_EXCEPTION`，而不是 `FAULT_VM`。
- **seL4**：aarch64 `src/arch/arm/64/c_traps.c` / `src/arch/arm/64/kernel/vspace.c`
  `handleVMFault`：根据 `ESR_EL1.EC`（0x20 instruction abort, 0x24 data abort, …）区分
  `seL4_VMFault` 与 `seL4_UserException`；`aarch64` fault message 字段 `IP/Addr/PrefetchFault/FSR`
  与 `regs.rs` 的 `VMFAULT_*` 一致，但 `is_vm` 判定和 `fsr` 编码必须按 EC 做。
- **推荐**：`deliver_user_fault` 的 `vector`/`err` 参数按 arch 语义传入：
  - x86：向量 12/13/14/20 + `err` 位（bit4 instruction fetch）；
  - aarch64：`EC = (esr >> 26) & 0x3f`，`EC 0x20/0x24`（及 SError?）为 VM fault，`FSR = esr & 0xffffff`；
  - riscv：`scause` 12/13/15（page fault）为 VM fault，`stval` 为 addr，instruction = `scause==12`。
  建议在 `arch/<arch>/` 提供 `fn classify_fault(vector, err) -> (FaultKind, Fsr, is_instr)`，`deliver_user_fault`
  只接收分类结果，避免把 x86 向量号写死在共享代码里。

### 7.2 `deliver_user_fault` 之后的寄存器写回（中）

- **现状**：`src/arch/x86_64/idt.rs:424-445`（`user_exception`/`page_fault`）：
  ```rust
  sched::deliver_user_fault(&w, 14, cr2, f.rip, f.error);
  words_apply(f, &crate::sched::task_ref(crate::sched::cur_tid()).regs);
  ```
  `deliver_user_fault` 末尾已经 `schedule()`；若切换过线程再切回，`task_ref(cur_tid)` 此时是当前线程本身
  （因为回到这里说明又调度回来了）一般正确，但 `deliver_user_fault` 内部 `handle_fault` 发送 fault IPC
  若变成阻塞态（随 1.1 变为 Call 后）时不会返回？返回后线程可能已被 fault handler Reply 修改了 regs
  （`handle_fault_reply` 写的是被回复线程的 regs），写回 `f` 的旧 `w` 之外的新值从 `task_ref(tid).regs` 取，
  逻辑上能取到更新后的 regs（如果 `cur_tid` 仍是 tid）。但若 `deliver_user_fault` 内 `schedule()` 切换到
  另一线程，且该线程在恢复前被 `TCB_Suspend`，`page_fault` 不会返回；若返回，`cur_tid` 就是当前线程
  （即 `tid` 自己）。风险在 `handle_fault` 发送 fault 失败（无 handler）时 `handle_fault` 把线程置
  `ST_SUSPENDED`，`deliver_user_fault` 再 `schedule()` 切走，`words_apply` 就不会执行 ✓。
- **seL4**：`src/arch/x86/64/c_traps.c` / `src/api/syscall.c` `handleVMFaultEvent`：`handleVMFault` 可能
  直接处理（如 kernel fault），返回 `EXCEPTION_NONE` 则不投递 fault；只有需要投递时 `handleFault`。
  并且 MCS 下 `MCS_DO_IF_BUDGET` 包住 `handleVMFault` 与 `handleFault`。
- **推荐**：在 `deliver_user_fault` 里做 `MCS budget` 检查/扣费（随 4.1）；在 `x86_idt` 的 `page_fault`
  处先调用 `arch`/`fault` 分类（7.1）再交给 `deliver_user_fault`；`deliver_user_fault` 返回后不要
  再次 `words_apply` 覆盖 handler 可能已改写的寄存器，直接恢复该线程上下文（或由 `handle_fault_reply`
  在 reply 路径写回）。

### 7.3 用户异常/用户页错误从内核线程触发（低）

- **现状**：`page_fault` 中 `from_user = f.cs & 3 == 3`；非用户态直接 halt + 打印。
- **seL4**：kernel fault（如 `handleVMFault` 识别 kernel fault）会打印并 `halt` 或按配置处理。
- **推荐**：一致；保留。

---

## 8. TCB / 对象细节

### 8.1 `TCB_ReadRegisters/WriteRegisters` 不接受 `arch_flags` 校验（低-中）

- **现状**：`src/syscall.rs:798-853` 忽略 `flags >> 8`（`arch_flags`）。
- **seL4**：`src/object/tcb.c:1006-1095`：`transferArch = Arch_decodeTransfer(flags >> 8)`，
  arch 不支持的 `arch_flags` 返回 `IllegalOperation`（`Arch_decodeTransfer`）；`TCB_ReadRegisters` 若要读
  的目标是当前线程返回 `IllegalOperation`（我们有 ✓ `syscall.rs:806`）；`WriteRegisters` 同（有 ✓）。
- **推荐**：增加 `arch::decode_transfer(arch_flags)`；当前 arch 只接受 0（或 x86 `transferArch` 的
  EPT/FS/GS 位若实现）；非法值返回 `SE_ILLEGAL_OPERATION`。

### 8.2 `TCB_Configure` 的参数顺序/extra cap 检查（低）

- **现状**：`src/syscall.rs:900-940`：MCS 参数 `c_root_data = arg0`, `v_root_data = arg1`,
  `buffer_addr = arg2`；extra caps `[c_root_cap, v_root_cap, buffer_cap]` ✓ 与 seL4 MCS
  `decodeTCBConfigure`（`length < 3`，`getSyscallArg(0/1/2)`，extra[0..2]）一致 ✓。
  `buffer_addr == 0` 时 `bcap = EMPTY`；seL4 是 `bufferSlot=NULL` 且 `bufferCap` 仍传入但
  `invokeTCB_ThreadControlCaps` 仅在 `update_ipc_buffer` 时使用（bufferAddr==0 时保持/清空？）。
- **seL4**：`src/object/tcb.c:1106-1220`，`if (bufferAddr == 0) bufferSlot = NULL; else checkValidIPCBuffer`；
  `TCB_SetSpace` MCS 的 extra caps 是 `[fh_cap, c_root, v_root]` ✓ 我们 `syscall.rs:944-960` 一致。
- **推荐**：核对 `buffer_addr==0` 时是否应清除 TCB buffer slot（seL4 `update_ipc_buffer` 且
  `bufferAddr==0` 会把 buffer cap 设为 null? `invokeTCB_ThreadControlCaps` 在 `bufferSlot==NULL` 时
  可能不更新 IPC buffer；实际 seL4 在 `setIPCBuffer` 里用 `deriveCap` 于 `bufferSlot`——若 bufferAddr==0
  时 `bufferSlot=NULL`，invoke 里 `update_ipc_buffer` 传的 `bufferCap` 是 `cap_null_cap_new()` 而不清）。
  我们当前直接 `bcap=EMPTY` 覆盖 `TCB_BUFFER` 槽，可能比 seL4 更激进；建议与 seL4 一致：`bufferAddr==0`
  时清空/不设置 IPC buffer（seL4 `TCBConfigure` 全量设置，清空是合理语义；需与 ktest/easyrt 对齐即可）。

### 8.3 `TCB_SetSpace` 对 `fh_cap` 的校验位置（低）

- **现状**：`syscall.rs:944-960` 用 `valid_fault_handler(&fh_cap)`（`Name` 在 `syscall.rs:1137-1143`），
  检查 `Empty` 或 `Endpoint && can_send && (can_grant || can_grant_reply)` ✓ 与 seL4 MCS
  `validFaultHandler`（`object/tcb.c:1091-1104`）一致。
- **推荐**：无需改 ✓。

### 8.4 `TCB_SetFlags` 对 FPU 的处理（低）

- **现状**：`syscall.rs:1117-1135` 只更新 `tcb_flags` 和 `task.fpu_disabled`；不调用 `fpuRelease/lazyFPURestore`。
- **seL4**：`src/object/tcb.c:800-826` `invokeSetFlags`：`fpuDisabled` 置位时 `fpuRelease(thread)`；
  否则若 `thread == cur` 则 `lazyFPURestore(thread)`。
- **推荐**：如实现 FPU 懒切换，补上对应调用。

### 8.5 `TCB_Suspend/Resume` 边界（低）

- **现状**：`syscall.rs:1068-1074`（Suspend）对 `target_tid == 0`（未绑定 TCB）调用
  `object::tcb_set_entry_stack(tcb_id, 0, 0)`；`syscall.rs:1075-1087`（Resume）只处理
  `ST_SUSPENDED`→`start_task` 或 `resume_task`。
- **seL4**：`invokeTCB_Suspend` → `suspend(thread)`：`ThreadState_Running`/`BlockedOnReply`/`BlockedOnReceive`
  处理不同（`object/tcb.c` + `kernel/thread.c:suspend`）；`invokeTCB_Resume` → `restart(thread)`：
  `Inactive`→`Running`；`BlockedOnReply`→`Restart`(撤销阻塞)、`BlockedOnReceive`→取消 IPC 后 Running。
- **推荐**：补 `ST_FAULTED`/`BLK_REPLY` 等状态下 suspend 的清理（`cancel_ipc_locked` 已覆盖部分），
  Resume 时若线程在 `BLK_REPLY` 未完成应 `cancel_reply`；`target_tid==0` 的 Suspend 分支奇怪，
  建议直接返回 `IllegalOperation` 或按 seL4 处理未绑定 TCB（无操作）。

### 8.6 `CNode` radix 上限与 CNode 大小（低）

- **现状**：`cap.rs:184` `CapTable::init` 允许 `bits 1..=20`；`syscall.rs:495-498` retype CNode 限制
  `user_obj_size <= 20`。
- **seL4**：CNode radix 无硬编码 20 上限，由 `userObjSize` 与 `seL4_WordBits` 决定（`cap_cnode_cap_get_capCNodeRadix` 是 6 位字段 → 最大 63；实际 `2^radix` 槽受内存限制）。`root CNode` 的 `CONFIG_ROOT_CNODE_SIZE_BITS=12`。
- **推荐**：可保留 20 作为资源保护上限，但文案/错误码要与 seL4 的 `MaxUntypedBits` 校验区分开；若不保留，删除并改由 `object_size > MAX_UNTYPED_BITS` 统一拒绝。

### 8.7 `IrqHandler` / IRQ 活跃状态（中）

- **现状**：`syscall.rs:1207-1228` `decode_irq_control_invocation`：用
  `object::notification_for_irq(irq)` 判断“已激活”，只看是否绑定了 notification；
  `IRQSetIRQHandler` 绑定 notification（`object/notify.rs:176-195`），但未实现
  `X86_IRQIssueIRQHandlerIOAPIC/MSI`（x86 的 IOAPIC/MSI 路由）。
  `IRQAckIRQ`（`syscall.rs:1250-1254`）只设 `irq_active=false`。
- **seL4**：`src/object/interrupt.c:23-76`：`isIRQActive(irq)` 用全局 `intStateIRQTable[irq]`
  （`IRQSignal`/`IRQTimer`/`IRQInactive`），已发放未绑定也算 active；`invokeIRQControl` 设
  `IRQSignal`；`invokeIRQHandler_AckIRQ` 调 `maskInterrupt(false, irq)` / `deactivateInterrupt`；
  x86 有 `decodeX86IRQControlInvocation` 处理 IOAPIC/MSI。
- **推荐**：加全局 `IRQ_STATE[irq]` 表（`Inactive/Signal/...`），`IRQIssueIRQHandler` 查表，
  `SetIRQHandler` 才绑定到 notification / 写路由；`AckIRQ` 真正 mask/deactivate；
  x86 补 `IRQIssueIRQHandlerIOAPIC`/`MSI`（或明确只支持 level 0-15 并文档化）。

---

## 9. 其它/次要

### 9.1 `tcb_sched_params` / `sc_bind` 关系（低）

- **现状**：`object/tcb.rs:315-340` `sc_bind` 检查 `sc_tcb < 0` 才绑定，`sc_bound_task` 返回 i32；
  `syscall.rs:1016-1024` 调 `object::sc_bind(sc_id, target_tid)`；未绑定返回 -1 ✓。
- **seL4**：`schedcontext.c` 的 `schedContext_bindTCB`：若 sc 已绑定返回失败；若 TCB 已有 SC 则
  `schedContext_unbindTCB` 旧的前先处理（`TCB_SetSchedParams` 用 `thread_control_sched_update_sc`）。
- **推荐**：核对 `TCB_SetSchedParams` 时目标 TCB 已有其他 SC 的替换语义（seL4 允许替换？XML 文档：
  "if this TCB is already bound to a scheduling context that is not this scheduling context, this will also fail"），
  我们现在 `if tcb_sc(tcb_id) != 0 && != sc_id { return SE_ILLEGAL_OPERATION }` ✓ 符合。

### 9.2 `CNode_Copy/Mint` 的 `Rights` 掩码（低）

- **现状**：`cspace.rs:167-176` `mask_cap_rights` 只对 Endpoint/Notification 做 rights 掩码；
  其余 cap 直接返回原 rights。`update_cap_data` 对 Endpoint/Notification 处理 badge，
  对 CNode 处理 guard。
- **seL4**：`src/object/objecttype.c:166-182` `Arch_maskCapRights` 对 frame cap 用
  `maskVMRights` 掩码 `capFVMRights`（`vm_rights` 2 位），`deriveCap` 对非 arch cap 默认保留；
  CNode `Arch_maskCapRights` 走 `cap_cnode_cap` 默认返回 cap（rights 对 CNode 不裁剪？seL4 对 CNode cap
  的 `maskCapRights` 行为需对照 `include/object/objecttype.h`: `maskCapRights` 对 arch cap 调
  `Arch_maskCapRights`，非 arch 中只有 endpoint/notification/cnode?）。
- **推荐**：为 `Frame` cap 的 `capFVMRights` 实现 `mask_cap_rights`（读写权限映射到映射权限，见 6.3/6.2），
  其余 cap 保持。

### 9.3 `Invocation` 解码顺序与错误优先级（低）

- **现状**：各 decoder 的检查顺序与 seL4 略有差异（例如 `decode_untyped_invocation` 先检查
  `new_type` 再检查 length；`decode_tcb_invocation` 先查 `target_tid` 等）。
- **seL4**：`decodeInvocation` 在参数解码前统一 `length`/`extra caps` 检查；各 decoder 内按 XML 定义顺序
  检查（`length < N` → `TruncatedMessage` 优先）。
- **推荐**：对照各 `decode*Invocation` 把 `length`/`extra cap` 数量检查放到类型检查之前，保证错误码顺序
  与 seL4 一致（对用户态错误处理/测试有影响）。

### 9.4 `SchedContextYieldTo`（低）

- **现状**：`syscall.rs:1400-1415`：`wake_task(bound)` + `yield_now()`。
- **seL4**：`src/object/schedcontext.c` `decodeSchedContext_YieldTo`：要求 `scTcb != NULL` 且在运行/
  可调度，把当前线程的 SC 切换/让出给目标 SC 拥有者（`schedContext_donate` 等），语义比“唤醒+yield”复杂。
- **推荐**：按 seL4 `YieldTo` 实现 SC 让出；短期可在文档标注为简化实现。

### 9.5 `SchedContext_UnbindObject` 通知分支（低）

- **现状**：`syscall.rs:1375-1395` 通知分支只检查 `notification_sc(nid) != sc_id` 后 `sc_unbind_ntfn`；
- **seL4**：`schedcontext.c:34-52` `invokeSchedContext_UnbindObject` 对 notification 调
  `schedContext_unbindNtfn`，校验 `sc->scNotification == ntfPtr` ✓ 等价；我们还需确认 `sc_unbind_ntfn`
  清 `ntfn.ntfn_sc`（`object/notify.rs:104-110` 有 `notification_set_sc(nid, 0)`? 查 `sc_bind_ntfn`/`sc_unbind_ntfn`）。
- **推荐**：核对 `tcb.rs` 的 `sc_bind_ntfn`/`sc_unbind_ntfn` 是否双向同步。

### 9.6 `BootInfo` 的 `BI_NODE_ID` / `numNodes` / `initThreadDomain`（低）

- **现状**：`boot_task.rs:329-338`：`nodeID=0`、`numNodes=ncpus`、`initThreadDomain=0` ✓ 与 seL4
  单节点/多核 boot 基本一致（seL4 `numNodes` 是配置的 `CONFIG_MAX_NUM_NODES`，不是实际 online 核数）。
- **推荐**：用 `smp::MAX_CPUS`/配置值代替 `online_cores()`，除非明确要反映实际核数（ktest 只查 `>=1`）。

### 9.7 `BootInfo` 中 `extraLen` / `extraBIPages` 恒 0（中，与 3.1 相关）

- **现状**：`boot_task.rs:328,343-344` 恒写 0；无额外 BootInfo chunk（无 FDT/ACPI RSDP/FRAMEBUFFER 等）。
- **seL4**：x86 会写 `X86_ACPI_RSDP`/`X86_FRAMEBUFFER`/`X86_TSC_FREQ`/FDT chunk 到 extra bootinfo 页；
  `extraLen` 指向 chunk 总长、`extraBIPages` 给 Frame cap。
- **推荐**：把 3.1 的 payload 信息与后续 root task 需要的信息（FDT/ACPI/framebuffer）走 extra BootInfo
  chunk 机制；至少把 payload 移出 `untypedList` 尾部。

### 9.8 `host `easyrt` 层未在本审计范围（记录）

- `easyrt` 的 `ipc_buf_get/set`、`panic-handler`、`no-std-linux` 是 easyrt 内部，与 seL4 内核无关；
  但 `easyrt::bootinfo_untyped_desc` / `boot_payload` 需随 3.1/2.2 更新（`easyrt/src/lib.rs:390-405`）。

---

## 10. 建议的实施顺序（按风险/收益）

1. **P0（真 bug/阻塞服务）**
   - 1.1 fault IPC 改 Call（含 1.6、5.6）
   - 5.1 bound notification 唤醒条件
   - 2.2 子 untyped retype
   - 2.4 boot untyped 区间表
   - 7.1 aarch64/riscv fault 分类 per-arch
2. **P1（ABI 一致性）**
   - 2.1 DebugCapIdentify 编号
   - 3.1 / 9.7 BootInfo extra 机制（去掉 `untypedList` 尾部 word）
   - 3.3 invocation 标签按 VTX/IOMMU 配置
   - 3.2 常量对齐（untyped caps 230、domains、domain schedules、TCB_BITS、RISCV Tera）
3. **P2（语义完整性）**
   - 4.1 MCS budget/refill/timeout、4.2 domain 调度、4.3 优先级重排、4.4 线程状态机
   - 6.1–6.5 Page_Map/Unmap/attr/PageTable
   - 2.5/2.9 deriveCap 与 CNode 语义、5.3 Bind/Unbind 通知、5.4 reply chain、6.7 ASID
   - 8.7 IRQ 状态/IOAPIC
4. **P3（模型收敛/清理）**
   - 2.3 内核对象从 untyped 分配、4.5 Task/TCB 合并
   - 3.4 userImageFrames、3.5 KERNEL_RESERVE、3.6 编译期打印开关
   - 6.6 aarch64 cache 操作、6.8 IOMMU/VTX 完整路径、9.x 次要项

每个改动都必须三架构 ktest 通过（`bash ktest/build.sh x86_64|aarch64|riscv64`），ABI 常量改动
还需同步 `easyrt/tests/abi_check.py` 与 `easy-os-servers` 的 `easy-svc` 常量。

---

# 第二部分：对 `bf8a5495` / `2ff9f94a`（= `58f69987` + cap 派生修复）的复核

复核对象为 `sel4-align` 分支 `2ff9f94a`（内容 = `bf8a5495` 的 P0/P1 批次 + `cspace.rs` 的
“Frame/PageTable/VSpace 派生后清 mapped 状态”11 行）。`sel4-ref-audit` 的 `58f69987` 与该批
修复内容一致（`docs/` 除外）。参考实现仍为 `/tmp/sel4-ref`（`6afa59f`）。

状态图例：✅ 已修复且与 seL4 一致；⚠️ 部分修复 / 修法有偏差；❌ 未修；🆕 本次复核新发现的问题。

## 11. 总览状态表

| 审计项 | 状态 | 说明 |
|---|---|---|
| 1.1 Fault IPC 用 Call | ✅ | `syscall.rs:226` `send_ipc(true,true,..)`；fault handler Reply 路径可达（`ipc.rs:417`）。遗留：无 reply 对象时仍 `ST_SUSPENDED`（见 11.2）。 |
| 1.2 extra caps 无条件解析 | ⚠️ | 无条件解析已做（`syscall.rs:250`），但失败时 `FaultInfo.addr` 写的是 `a.cptr` 而不是失败的 extra CPtr。 |
| 1.3 `SYS_YIELD` 扣 MCS budget | ⚠️ | 调用点有了（`syscall.rs:203`），但 `yield_budget` 实现把剩余预算清零，语义与 seL4 `handleYield` 不同（见 11.3）。 |
| 1.4 `setTLSBase` 立即写硬件 | ❌ | 仍只写 `Task.tls_base`。 |
| 1.5 Debug syscall 语义 | ❌ | `DebugNameThread` / `DebugDumpScheduler` / `DebugSnapshot` 仍为空。 |
| 1.6 Unknown syscall 路径 | ⚠️ | 随 1.1 走 Call；失败处理同 1.1 遗留。 |
| 2.1 `DebugCapIdentify` 编号 | ⚠️ | 主表已对齐；缺 IOPort/IOSpace/EPT/PD/PDPT 标签，aarch64 Vcpu 号错（见 11.4）。 |
| 2.2 子 untyped 可继续 retype | ✅ | `object/untyped.rs:285` 设完整大小 + 新 bitmap + `is_device`。 |
| 2.3 内核对象不从 untyped 构造 | ❌ | 设计差异，仍在对象表/堆中分配。 |
| 2.4 boot untyped 区间表 | ✅ | `pmm.rs` 256 项区间表；`in_any_untyped` 辅助。 |
| 2.5 `deriveCap` 语义 | ⚠️ | 只对 Copy/Mint 生效；未检查未映射 PT/VSpace；Move/Mutate/Rotate 未走 `derive_cap_checked`。 |
| 2.6 retype reset 不可抢占 | ❌ | 仍一次 `write_bytes`。 |
| 2.7 设备 untyped 覆盖 | ❌ | 仍仅 virtio-mmio 窗口，上限 50 页。 |
| 2.8 retype 参数校验细节 | ❌ | CNode `>20`、TCB `>12` 限制仍在（`syscall.rs:497/501`）。 |
| 2.9 CNode/MDB 语义 | ❌ | `CancelBadgedSends` 仍只看 Endpoint；CNode Delete 无 zombie/RevokeFirst。 |
| 2.10 `finaliseCap` 回收 untyped | ❌ | 未回收；实现上只增删 `untyped_children`。 |
| 3.1 BootInfo 尾部扩展 | ⚠️ | 布局已改为 `extraLen`/`extraBIPages` + 额外页；但写了 0 长度终止 chunk 并计入 `extraLen`（见 11.5）；`EASY_BOOTINFO_PAYLOAD=0x1000` 为自定义 ID。 |
| 3.2 常量不一致 | ❌ | `MAX_NUM_BOOTINFO_UNTYPED_CAPS=50`、`NUM_DOMAINS=16`、`NUM_DOMAIN_SCHEDULES=16` 未改。 |
| 3.3 invocation 编号按 VTX 条件 | ❌ | 仍按 VTX=y 无条件编号。 |
| 3.4 `userImageFrames/Paging` 空 | ❌ | 仍为空区间（`boot_task.rs:365`）。 |
| 3.5 `KERNEL_RESERVE_FRAMES=32768` | ❌ | 未改（`boot_task.rs:217`）。 |
| 3.6 编译期打印开关 | ❌ | 未做。 |
| 4.1 MCS budget/refill/timeout | ❌ | `decode_sched_control_invocation`（`syscall.rs:1326`）仍直接收 tick、无 us→ticks、无 MIN_BUDGET/round-robin；`sc_tick`（`sched/task.rs:238`）无 sporadic/Timeout fault。 |
| 4.2 Domain 调度 | ⚠️ | 已实现 configure/set_start/duration 轮转，但有多处语义偏差（见 11.6）。 |
| 4.3 `TCB_SetSchedParams` | ❌ | 未改。 |
| 4.4 线程状态机 | ❌ | 无 `Restart`/`Inactive`/`BlockedOnFault`。 |
| 4.5 任务表模型 | ❌ | 设计差异；#28 后可增长，未合并入 TCB。 |
| 5.1 bound notification 唤醒条件 | ✅ | `sched/ipc.rs:105` 去掉 `blk_obj == ntfn_id` 并可 cancel 任意 BlockedOnReceive。 |
| 5.2 Notification SC donation | ❌ | 未做。 |
| 5.3 Bind/UnbindNotification 校验 | ⚠️ | 校验项已补（`syscall.rs:1117-1124`），但错误码用 `SE_INVALID_CAPABILITY`，seL4 对所有情况（含非通知 cap）均返回 `IllegalOperation`；`notification_bind_tcb` 仍会抢占别的 TCB。 |
| 5.4 Reply 对象与嵌套 Call | ❌ | 仍单 `pending_reply_obj`；`link_caller_for_reply` 死代码未删。 |
| 5.5 `doReplyTransfer` 细节 | ⚠️ | 非重启仍置 `ST_SUSPENDED` 而非 `Inactive`。 |
| 5.6 Call 无 grant 权限 | ❌ | 仍 `ST_SUSPENDED`。 |
| 5.7 Notification 状态转换 | ✅ | 与 seL4 一致。 |
| 6.1 `Page_Map` 地址范围 | ⚠️ | 检查加了（`syscall.rs:1578`），但 `user_top()` 三个架构的值都不对（见 11.7）。 |
| 6.2 同 VA remap / 改权限 | ⚠️ | 同 VA remap 路径有了，但错误码、属性、device 处理不对（见 11.8）。 |
| 6.3 `_attr` / VMAttribute | ⚠️ | 只用了 `VM_ATTR_EXECUTE_NEVER`，常量编号错且 PCD/PWT/PAT 未进 PTE（见 11.1）。 |
| 6.4 `Page_Unmap` 按 cap VA | ✅ | `syscall.rs:1643` 改 `unmap_va(root, cap.mapped_vaddr)`；注意 huge page 基准仍按 4K VA 对齐是正确方向，但 `unmap_va` 对 huge leaf 会拆整个大页（应按 frame size 处理，见 11.8）。 |
| 6.5 `PageTable_Map/Unmap` | ⚠️ | 对齐与 DeleteFirst 加了；Unmap 仍单页 `unmap_va`，不 detach 子树、不清零、无 RevokeFirst（`syscall.rs:1712-1730`）。 |
| 6.6 aarch64 cache 操作 | ❌ | 仍假成功（`syscall.rs:1740`）。 |
| 6.7 ASID pool | ❌ | 仍 `NEXT_POOL` 原子、无 `free_index==0`、无 vspace 未映射检查（`syscall.rs:1496`）。 |
| 6.8 IOMMU/VTX 对象 | ❌ | 未做（见 6.9 与 11.10）。 |
| 7.1 aarch64/riscv fault 分类 | ⚠️ | 分类函数已抽到 `arch::interface::classify_fault`，但 aarch64/riscv 字段编码与 seL4 不一致（见 11.9）。 |
| 7.2 `deliver_user_fault` 后寄存器写回 | ❌ | 入口处仍 `words_apply` 覆盖；无 MCS budget 包装。 |
| 7.3 内核态异常 | ✅ | 保持打印/halt。 |
| 8.1–8.7 TCB/IRQ 细节 | ❌ | 均未改（`arch_flags`、IRQ 全局状态/IOAPIC/MSI 等）。 |
| 9.1–9.8 次要项 | ❌ | 均未改；9.7 的 extra chunk 已随 3.1 部分实现。 |
| 10 建议顺序中的 P3 | ❌ | 未做。 |

## 11. 新发现/复核出的具体问题（按优先级）

### 11.1 🆕 `VM_ATTR_*` 常量与 seL4 位定义不符（P0，ABI）

- **现状**（`abi/src/abi_consts.rs:282-287`）：
  ```rust
  pub const VM_ATTR_EXECUTE_NEVER: u64 = 1 << 0;
  pub const VM_ATTR_CACHEABLE: u64 = 1 << 1;
  pub const VM_ATTR_X86_PAT: u64 = 1 << 2;
  pub const VM_ATTR_X86_PCD: u64 = 1 << 3;
  pub const VM_ATTR_X86_PWT: u64 = 1 << 4;
  ```
- **seL4**（`libsel4/mode_include/64/sel4/shared_types.bf` 的 `vm_attributes` 是 64 位 word 的最低 3 位）：
  - x86：`x86PWTBit=bit0, x86PCDBit=bit1, x86PATBit=bit2`，即
    `WriteThrough=1, CacheDisabled=2, Uncacheable=3, WriteCombining=4`（`libsel4/arch_include/x86/sel4/arch/types.h:31-37`）；
    x86 用户页映射**没有** ExecuteNever 属性，NX 由 `SuperUser`/权限策略决定（`makeUserPTE`，`src/arch/x86/64/kernel/vspace.c:952`）。
  - aarch64：`armPageCacheable=bit0, armParityEnabled=bit1, armExecuteNever=bit2`
    （`PageCacheable=0x1, ParityEnabled=0x2, Default=0x3, ExecuteNever=0x4`）。
  - riscv：`riscvExecuteNever=bit0`（`ExecuteNever=0x1`）。
- **影响**：`attr` 由用户态按 seL4 枚举传入时被错误解释：x86 传 `WriteThrough(1)` 会被当成
  `EXECUTE_NEVER`；x86/aarch64 的 PWT/PCD/PAT/Cacheable 永远不生效。且 `Page_Map` 和
  `protect_va`（`syscall.rs:1590/1604`）没有任何参数把 x86 PCD/PWT/PAT 或 aarch64 cacheable
  写进 PTE，6.3 实际未实现。
- **建议**：按架构分别定义 `VM_ATTR_*`（不要共享 X86/ARM/RISCV 位），`abi` 中增加
  `#[cfg]` 分支；`decode_frame_invocation` 把 `attr` 传给 `arch::map_page_size/map_device_page/
  protect_va`，x86 在 `impl_arch.rs` 里设置 PTE PWT/PCD/PAT 位，aarch64 设置页表属性位。

### 11.2 🆕 extra-cap CapFault 地址错误（P1）

- **现状**：`syscall.rs:250-257` 解析 extra caps 失败时 `FaultInfo.addr = a.cptr`
  （即被调用对象的 CPtr），`lookup_fault` 来自 `lookup_extra_caps`。
- **seL4**（`src/object/tcb.c:386-410`）：`lookupExtraCaps` 失败时
  `current_fault = CapFault_new(cptr /* 出错的 extra CPtr */, false)`；`send_fault` 的
  `CapFault.address` 是失败的 extra cap 地址。
- **建议**：让 `lookup_extra_caps` 在失败时返回失败的 cptr（或写入 `error`），
  `handle_invocation` 用它填 `FaultInfo.addr`。

### 11.3 ⚠️ `yield_budget` 丢弃剩余预算（P1，MCS 语义）

- **现状**（`sched/mod.rs:857`）：
  ```rust
  if t.sc_period != 0 {
      t.sc_remaining = 0;
      if t.sc_period_end == 0 { t.sc_period_end = now + t.sc_period; }
  }
  ```
- **seL4**（`src/api/syscall.c:535-549`）：`consumed = scConsumed + ksConsumed; chargeBudget(head.rAmount, false); scConsumed = consumed;`
  ——只把“已消耗”计入，预算按 refill 规则扣减，**不是**把剩余 budget 清零；round-robin
  （`budget == period`，`isRoundRobin`）时 `chargeBudget` 会把 head/tail refill 合并保持可运行。
- **影响**：yield 后线程在整段 period 内不可运行（甚至可能被永久跳过，因为 `sc_tick` 的
  refill 逻辑只在下一次 tick 轮换），与 seL4 “yield 只让出当前 timeslice”不同。
- **建议**：记录 `sc_consumed`（按实际 tick 数），只在 budget 耗尽时置空；round-robin
  （`period == 0`）应保持 `sc_remaining` 并在 `schedule()` 中排到队尾。

### 11.4 ⚠️ `cap_type_word` 仍不完整/有错（P1，ABI）

- **seL4 5-bit tag 表**（`include/arch/*/arch/64/mode/object/structures.bf` `tagged_union cap capType`）：
  - 通用偶数：`null=0, untyped=2, endpoint=4, notification=6, reply=8, cnode=10, thread=12,
    irq_control=14, irq_handler=16, zombie=18, domain=20, sched_context=22, sched_control=24`（MCS）✓ 已对。
  - x86：`frame=1, page_table=3, page_directory=5, pdpt=7, pml4=9, asid_control=11,
    asid_pool=13, io_space=15, io_page_table=17, io_port=19, vcpu=21,
    ept_pt=23, ept_pd=25, ept_pdpt=27, ept_pml4=29, io_port_control=31`。
  - aarch64：`frame=1, page_table=3, vspace=9, asid_control=11, asid_pool=13,
    vcpu=15`（`CONFIG_ARM_HYPERVISOR_SUPPORT` 时）。
  - riscv：`frame=1, page_table=3, asid_control=11, asid_pool=13`（无独立 vspace cap）。
- **现状**（`syscall.rs:170-196`）：`IoPortControl` / `IoPort` / `IOSpace` / `IoPageTable` /
  所有 EPT 类型落入 `_ => 0`；`ObjType::PageTable` 的 PD/PDPT 都报 3（应为 5/7）；
  aarch64 `Vcpu` 报 21（seL4 是 15）；文档注释里还留着 `irq_control_cap=14?` 的疑问文字。
- **建议**：`ObjKind` 补 arch cap 变体或让 `ObjType::PageTable` 携带 level 以区分 3/5/7，
  按 `#[cfg]` 给 aarch64 Vcpu=15、x86=21；补齐 IO/EPT 标签；删除注释中的 `?`。

### 11.5 ⚠️ BootInfo extra chunk 的 0 长度终止项（P1，ABI）

- **现状**（`boot_task.rs:344-349`）：chunk 之后写 `{id=0, len=0}`，并把
  `extra_len = off + 16` 计入 `BI_EXTRA_LEN`。
- **seL4**（`libsel4/include/sel4/bootinfo_types.h:91-118`、`src/kernel/boot.c:330-366`）：
  `extraLen` 是有效 chunk 总长；x86 写 `ACPI_RSDP/FRAMEBUFFER/MBMMAP/TSC_FREQ` 等，没有
  0 长度终止项。按 `off < extraLen` 遍历的通用解析器遇到 `len=0` 无法前进（`easyrt`/ktest
  靠 `len < 16` 的 break 才没死循环）。
- **建议**：不写终止项/不计入 `extraLen`；若要 padding，用 `SEL4_BOOTINFO_HEADER_PADDING(0)`
  且 `len=16`。`EASY_BOOTINFO_PAYLOAD=0x1000` 需在 ABI 文档标注为 easyos 私有 chunk ID，
  并考虑补 x86 的 ACPI RSDP/FB/TSC chunks。

### 11.6 ⚠️ Domain schedule 的 off-by-one、end-marker 与边界（P1）

- **现状**（`sched/mod.rs:776-840`、`syscall.rs:1227-1250`）：
  1. `domain_schedule_set_start(index)` 把 `DOMAIN_SCHEDULE_IDX = index`，下一次
     `domain_tick` 又 `+1`，**跳过 index**；seL4 设 `ksDomScheduleIdx = len-2` 使下一 tick 落到
     新起点（`src/object/domain.c:120-127`）。
  2. 没有 end-marker 概念：seL4 数组最后一项保持 0，`DomainScheduleConfigure` 校验
     `index >= len-1` → RangeError(0, len-2)、`domain >= numDomains` → RangeError(0, numDomains-1)、
     `duration > DSCHED_MAX_DURATION(56 bit)` → InvalidArgument(2)、`index == start && duration == 0`
     → InvalidArgument(2)；`SetStart` 拒绝指向 end marker（InvalidArgument(0)）。我们现在
     `index >= len`、`duration > 0xffff` 才拒绝、`domain` 错用 `InvalidArgument`、起始项可设 0。
  3. `duration: u16` 会截断 56-bit ticks；`DOMAIN_DURATION` 数组尺寸用 `MAX_DOMAINS` 而非
     `NUM_DOMAIN_SCHEDULES`。
  4. boot/init 从未调用 `set_domain_schedule`，`DOMAIN_SCHEDULE_LEN = 0` → `domain_tick`
     直接 `return false`，多 domain 调度实际不生效；`NUM_DOMAINS=16/NUM_DOMAIN_SCHEDULES=16`
     也与 seL4 默认 1/100 不一致（3.2）。
  5. `strip`：`DomainScheduleConfigure` 成功后的 `task_mut(tid).state = ST_RUNNABLE` 对
     非 current 调用者不必要；错误码优先级未对齐（seL4 先查 index 再查 domain/duration）。
- **建议**：按 `domain.c:62-160` + `thread.c:328-337/694-697` 重写：`dschedule_t` 打包
  domain(高 8)/duration(低 56)，数组长度 `NUM_DOMAIN_SCHEDULES`，boot 初始化 `{0, 1}` 或
  `{0, DSCHED_MAX_DURATION}`，补 ktest。

### 11.7 ⚠️ `user_top()` 与 seL4 `seL4_UserTop` 不一致（P1）

- **现状**（`arch/interface.rs:157-164`）：x86 `0x0000_8000_0000_0000`、aarch64 `2^48`、
  riscv64 `2^39`，并且 `Page_Map` 用 `vaddr + size > user_top`（`syscall.rs:1578`）。
- **seL4**（`libsel4/sel4_arch_include/*/sel4/sel4_arch/constants.h`）：
  - x86_64：`seL4_UserTop = 0x00007ffffffff000`，检查 `vaddr > USER_TOP || vtop > USER_TOP`；
  - riscv64：`0x0000003ffffff000`（Sv39 但 user 只到 38-bit 减一页）；
  - aarch64：`0x00007fffffffffff`（默认 40-bit PA 时 `0x000000ffffffffff`，44-bit 时
    `0x00000fffffffffff`；取决于 `CONFIG_ARM_PA_SIZE_BITS_40/44`）。
- **影响**：目前允许映射到 `seL4_UserTop` 以上的一页/一段，并且 `vaddr == user_top - size`
  边界语义不同（seL4 是 `vtop = vaddr + size` 与 `USER_TOP` 比较，允许最后一个字节 = USER_TOP）。
- **建议**：三个值改成上表对应值，校验写成 `vaddr > USER_TOP || vaddr.checked_add(size).map_or(true, |t| t > USER_TOP + 1)`（与 seL4 `vtop > USER_TOP` 等价，注意 seL4 的 `vtop` 是 first byte after，所以最后一字节地址为 `USER_TOP` 时 `vtop = USER_TOP+1 > USER_TOP` 也会拒绝；直接照抄 `vaddr > USER_TOP || vaddr+size > USER_TOP` 即可）。aarch64 值需按构建配置选。

### 11.8 ⚠️ `Page_Map`/`Page_Unmap`/`PageTable_Unmap` 仍与 seL4 不同（P1）

- **错误码**（`syscall.rs:1598-1601`）：已映射 frame 重映射到不同 VSpace → seL4 返回
  `InvalidCapability(1)`（`vaddr/seL4 arch/x86/kernel/vspace.c:971-977`），不同 VA → `InvalidArgument(0)`；
  我们现在统一 `InvalidCapability(0)`。
- **重映射属性**：`protect_va` 只改 permission 位（`impl_arch.rs:66-74`），会清掉原 PTE 的
  PCD/PWT/PAT/cacheable 位；device frame 的 remap 走 `protect_va` 也会变成普通内存属性。
  seL4 重新走 `createSafeMappingEntries_PTE/PDE` 生成完整 PTE（保留/更新 attr）。另外
  remap 也应在同 VA 上支持 size 一致检查（huge/small 混用）。
- **`Page_Unmap`**（`syscall.rs:1637-1656`）：对 huge frame cap 用 `unmap_va(root, mapped_vaddr)`
  会拆掉**整个** 2 MiB/1 GiB 叶子（`paging.rs:276/287`），若另一个 small frame cap 也映射在该
  大页内会误拆；seL4 按 `capFSize` 拆对应大小的叶。另外 `bump_frame_refs(-1)` 只在 root 存在时
  减，root 消失时 cap 状态清了但引用未减。
- **`PageTable_Unmap`**（`syscall.rs:1712-1730`）：只 `unmap_va` 单条，不 `detach_table`/不
  `clearMemory` 整个表、不检查 final cap 的 `RevokeFirst`；seL4 `unmapPageTable` 把该层表项清掉，
  `clearMemory` 并拒绝仍有派生 cap（`src/arch/x86/kernel/vspace.c:1140-1240` 的 Unmap 分支）。
- **建议**：`Page_Map` 按 `capFSize` 选 `map_page_size`/`map_device_page` 并传 `attr`；
  重映射统一走重新生成 PTE 的路径（或 `protect_va` 增加保存/恢复属性）；`Page_Unmap` 按
  frame size 调 `unmap_va` 或新增 `unmap_page_size`；`PageTable_Unmap` 实现整表拆卸。

### 11.9 ⚠️ fault 分类与 seL4 fault 字段仍有差异（P1）

- **aarch64 `FSR`**：`classify_fault`（`arch/interface.rs:174-181`）返回 `err & 0xff_ffff`，
  只保留 ISS 低 24 位；seL4 `getDFSR()/getIFSR()` 就是完整 `ESR_EL1`（`include/arch/arm/arch/64/
  mode/machine.h:332-334`），`VMFault.FSR` 是 32 位 ESR；我们的 `FaultInfo.fsr` 也应保留完整
  32 位（含 EC/IL）。且 `EC == 0x21/0x25` 是 same-EL abort（内核态），不应归为用户
  `FAULT_VM`；目前 `sched/mod.rs` 入口只对 EL0 调用，但分类函数本身应只接受 `0x20/0x24`
  或明确区分 EL。
- **aarch64 非 abort 异常**：EC 其它值（如 0x26 未定义指令等）按 seL4 走 `handleUserLevelFault`
  → `UserException(number=ESR, code=?)`；我们现在 `number = ec`（低 6 位），`code = err`（完整 ESR），
  seL4 `seL4_Fault_UserException_new(w_a, w_b)` 是 `(number = ESR, code = 0)`（`c_traps.c` 传
  `(esr, 0)` 或 `(irq, error)`）。建议按 `src/arch/arm/64/c_traps.c` 对齐 `number = esr`。
- **riscv `FSR` 编码**：seL4 `handleVMFault` 把 `scause` 归一到 `RISCVLoadAccessFault=5 /
  RISCVStoreAccessFault=7 / RISCVInstructionAccessFault=1`（`src/arch/riscv/kernel/vspace.c:417-440`），
  且把 access fault（1/5/7）也当 VM fault；我们现在 `fsr = 12/13/15`（page fault 原值）且
  `classify_fault` 只认 12/13/15，`trap_handler_rv` 的 `is_user_fault` 也只 `matches!(cause,12|13|15)||2`
  → cause 1/5/7 会走 unexpected trap halt。`instruction_fault` 用 `c == 12` 正确，但 `fsr` 应
  映射到 seL4 的 `RISCV*AccessFault` 编号。
- **x86**：`#PF` 的 `fsr` 用 `error` 正确；`vmm::run()` 的 VM-exit 不走该路径（见 6.9）。
- **建议**：`classify_fault` 返回 `(is_vm, instr, fsr, number)` 时按 seL4 归一化
  （riscv 5/7/1，aarch64 完整 ESR，x86 error code），入口判断也按该表；aarch64 UserException
  `number` 传完整 ESR。

### 11.10 ❌ 6.9 虚拟化 (VTX/EPT) — 机制已在、ABI 入口仍未接通（P2/P3）

本次复核确认：与虚拟化相关的内核机制代码都还在（`src/arch/x86_64/vmm.rs` 约 1100 行、`ept.rs`、
`iommu.rs`；`src/arch/aarch64/vmm.rs` + `stage2.rs`；`src/arch/riscv64/vmm.rs` + `stage2.rs`），
但 ring-3 仍然没有可用的调用路径：

1. **`SYS_VM_ENTER (-32)` 无 handler**：`abi/src/abi_consts.rs:44` 定义常量，但
   `src/syscall.rs` dispatch 落 `handle_unknown_syscall`；无 `ThreadState_RunningVM`/
   `vcpu_update_state_sysvmenter`/`vcpu_sysvmenter_reply_to_user`；`vmm::run()` 全仓无调用者。
   seL4 参照：`src/arch/x86/c_traps.c:99`（slowpath 截获 `SysVMEnter`）、
   `src/arch/x86/object/vcpu.c:1109/1124`。
2. **Vcpu retype 不调 `vmm::create()`**：`object/untyped.rs:177/210` 对 `OT_X86_VCPU`/`OT_ARM_VCPU`
   只建空 `Entry(Vcpu)`（`mmio_base=0`）；`object/table.rs` 的 `create_vcpu()` 全仓无调用者
   → `vcpu_handle()` 返回 0，`VCPU_ReadVMCS/WriteVMCS` 都是空操作。seL4 参照：
   `src/arch/x86/object/objecttype.c:467` `Arch_createObject(seL4_X86_VCPUObject)`，对象大小
   `seL4_X86_VCPUBits` 而非 12。aarch64 的 `OT_ARM_VCPU` 还缺 `CONFIG_ARM_HYPERVISOR_SUPPORT` 条件；
   riscv 没有 VCPU 对象类型（`libsel4/arch_include/riscv/.../objecttype.h` 只有 4K/Mega/PT），
   我们的 riscv `vmm.rs` 属于 easyos 扩展，需在 ABI 声明。
3. **EPT/IOMMU 对象不能 retype**：`object/untyped.rs` 没有 `OT_X86_EPT_PML4/PDPT/PD/PT`、
   `OT_X86_IO_PAGE_TABLE` 的创建分支；`decode_frame_invocation` 无 `X86_PageMapEPT`；
   `decode_tcb_invocation` 的 `INV_TCBSETEPTROOT` 直接 `Err(SE_ILLEGAL_OPERATION)`
   （`syscall.rs:1170`）；`ObjKind::Ept*` 在 `decode_invocation` 直接拒绝（`syscall.rs:440`）。
   seL4 参照：`src/arch/x86/object/objecttype.c:473+`、`src/arch/x86/kernel/ept.c`、
   `src/arch/x86/object/vcpu.c` `decodeSetEPTRoot`。
4. **x86 VCPU invocation 只有 3 个**（`syscall.rs:1763-1795`）：缺 `Enable/DisableIOPort`、
   `WriteRegisters`、`Write/ReadMSR`（需 `CONFIG_X86_64_VTX_64BIT_GUESTS`）；且
   `#[cfg(not(x86_64))]` 直接拒绝，aarch64/riscv 的 VCPU 调用全不可用；`VCPU_SetTCB` 也未在
   `decode_vcpu_invocation` 里校验 `vcpu_set_tcb` 返回值/TCB 绑定冲突。
5. **没有 ktest 覆盖**：`ktest/src/tests/virt.rs` 仍只测 IRQ/Domain/SchedControl；无 VM-entry/exit、
   EPT、VCPU 用例（`ktest/src/harness.rs:93-95` 只有 3 个常量）。
6. **边界**：`VCPUS` 是全局 `[Vcpu; MAX_VCPU=16]`，VMXON 是 per-core；`vmxoff_core()` 会清当前核
   VMX 状态，多 vCPU 并发/迁移需 per-core VMXON + IPI 处理。

> 结论：ring3 的 VMM server 可以并行开发，但不能“只改 ring3”。最小 ring0 闭环为：
> ① VCPU retype→`vmm::create()`（destroy 已接 `lifecycle.rs:111`）；
> ② EPT/IOMMU 对象 retype + `X86_EPTPDPT/PD/PT Map/Unmap` + `X86_PageMapEPT` + `TCBSetEPTRoot`；
> ③ 补 x86/aarch64 VCPU invocations（去掉非 x86 的 `cfg` 拒绝）；
> ④ 实现 `SYS_VM_ENTER`（校验绑定 VCPU → `RunningVM` → `vmm::run()` → 把 exit reason/qual/
>    guest GPR 写回 VMM 的寄存器/IPC buffer，aarch64/riscv 同路径）；
> ⑤ 加 VM-entry/exit ktest。

## 12. 接下来建议的修改顺序（复核后）

1. **P0**：11.1 `VM_ATTR` 常量 + Page_Map 传递 attr/PTE 缓存位；11.2 extra-cap CapFault 地址；
   11.5 BootInfo chunk 终止项；11.7 `user_top()` 值。
2. **P1**：11.3 `yield_budget` 语义；11.4 `cap_type_word` 补全；11.6 Domain schedule 按
   `domain.c` 重写 + boot 初始化；11.8 Page_Map/Unmap/PageTable_Unmap 错误码与整表拆卸；
   11.9 fault 字段归一化；5.3 错误码/抢占；2.5 未映射 PT/VSpace 派生检查；6.6/6.7。
3. **P2**：4.1 MCS（us→ticks、MIN_BUDGET、round-robin、sporadic、Timeout fault、scConsumed）；
   2.8/2.9/2.10 CNode/MDB/untyped 回收；5.2/5.4/5.5/5.6 reply/SC donation/Inactive；
   3.2/3.3 常量与 VTX 条件；8.7 IRQ 全局状态/IOAPIC/MSI；2.6 可抢占 reset。
4. **P3**：2.3/4.5 对象与 Task/TCB 模型收敛；2.7 设备 untyped 全空间；3.4/3.5/3.6；
   6.9 VTX/IOMMU ring0 入口与 ktest；7.2 寄存器写回；1.4/1.5/8.x/9.x。

**测试缺口**：本次新的修复均没有 ktest 覆盖（domain schedule configure/set_start/duration、
bind notification 的负例、同 VA remap 改权限、extra-cap CapFault、Remap 的 RevokeFirst、
bound ntfn 在 EP recv 上被唤醒、yield budget、BootInfo extra chunk 的遍历）。建议每个 P0/P1
修复至少加 1 个 `ktest` 用例，并同步更新 `easyrt/tests/abi_check.py` 与
`easy-os-servers/easy-svc` 的常量（若影响 ABI）。

---

# 第三部分：对第二轮修复（`8dd17e4d` → `05391d75`）的复核

复核对象：`sel4-align` 分支 `05391d75`（依次 `8dd17e4d` 第二轮 P0/P1、`ed1bfae8` P2 批、
`b991adb3` ktest、`b6f47c25` 低优先级批、`90ad6eb8` 设备 untyped/VCPU MSR、`52f4e41f` untyped
记账、`05391d75` SetFlags/Suspend）。参考实现仍为 `/tmp/sel4-ref`（`6afa59f`）。本次**只做审计**，
未改任何内核代码。状态图例同上：✅ 已对齐、⚠️ 部分/有偏差、❌ 未修、🆕 本次新发现。

## 13. 第二部分问题的关闭情况

| 11.x 条目 | 状态 | 复核结论 |
|---|---|---|
| 11.1 `VM_ATTR_*` | ⚠️→基本 ✅ | 已按架构分开（`abi/src/abi_consts.rs` `vm_attr`：x86 PWT=0/PCD=1/PAT=2、aarch64 Cacheable=0/Parity=1/ExecuteNever=2、riscv ExecuteNever=0），`map_page_size/map_device_page/protect_va` 带 `attrs` 并写 PTE/描述符（`impl_arch.rs`、`paging.rs`）。细节：`map_device_page` 忽略 `attrs`（x86 用 `map_mmio_user_rw` 只设 PCD+NX，aarch64/riscv 固定 device 属性；seL4 `makeUserPTE` 用 `vm_attr` 的 PAT/PCD/PWT 位，device 页也接受 attr）——基本对齐，可留意。 |
| 11.2 extra-cap CapFault 地址 | ✅ | `lookup_extra_caps` 返回 `Err((cptr, err))`，`syscall.rs` 用 `bad_cptr` 填 `FaultInfo.addr`。 |
| 11.3 `yield_budget` | ❌ 仍为旧实现 | `sched/mod.rs:918` 仍 `t.sc_remaining = 0`（注释写 round-robin 保留但代码只判断 `sc_period != 0`，round-robin 的 `period==0` 确实不动，但 sporadic 是直接清零而非“按已消耗计费”）。需按 `chargeBudget` 语义改。 |
| 11.4 `cap_type_word` | ✅ | 已按 seL4 5-bit 标签补全（x86 PT/PD/PDPT 3/5/7、EPT 23/25/27/29、IOPort 19、IOPortControl 31、IOSpace 15、IoPageTable 17；aarch64 Vcpu=15）；无 `?` 注释。 |
| 11.5 BootInfo 终止项 | ✅ | 不再写 0 长度终止项，`extraLen` = 有效 chunks 总长；无 payload 时写 `PADDING(0, len=16)`；新增 x86 `ACPI_RSDP(3)`、`TSC_FREQ(5)` 和 arm/riscv `FDT(6)` chunk。注意 `ACPI_RSDP` 写 40 字节、`TSC_FREQ` 写 `u32 mhz + u32 0`（seL4 是 `header + 4 字节`，见 14.5）。 |
| 11.6 Domain schedule | ✅（基本） | `domain.c` 风格重写：`dschedule_t` 56-bit 打包、end-marker、错误优先级/index `< len-1`/`duration>0` 校验、`SetStart` 用 `len-2`、boot `init_domain_schedule()`、`domain_tick` 倒计时。遗留：`NUM_DOMAINS` 仍 16（注释已声明可配置），`domain_schedule_configure` 不加锁（并发 tick 读）——小问题见 14.6。 |
| 11.7 `user_top()` | ✅ | x86 `0x7fff_ffff_f000`、aarch64 `0x7fff_ffff_ffff`（非 hypervisor 默认）、riscv64 `0x3fff_ffff_f000`，与 `seL4_UserTop` 一致；`Page_Map` 检查 `vaddr > USER_TOP || vtop > USER_TOP`。 |
| 11.8 Page_Map/Unmap/PageTable | ⚠️ | 错误码（不同 VSpace `InvalidCapability(1)`、不同 VA `InvalidArgument(0)`）、remap 保留 attr/size、`Page_Unmap` 按 size+PA 校验、`PageTable_Unmap` final-cap `RevokeFirst`+`detach_table`+清零均已实现。细节见 14.7。 |
| 11.9 fault 归一化 | ⚠️ | aarch64 `fsr` 传完整 ESR、非 abort 用 `(fsr=0, number=ESR)`；riscv 归一为 5/7/1。⚠️ riscv 的 `trap_handler_rv` 入口 `is_user_fault` 仍只认 `12|13|15|2`（`arch/riscv64/entry.rs:304`），cause 1/5/7（access fault）依旧落入 unexpected trap halt，和 `classify_fault` 不一致（见 14.8）。 |
| 11.10 VTX 入口 | ⚠️ 机制已通、语义多处未对齐 | 见 14.1–14.4：VCPU/EPT/IOMMU 对象、invocation、`SYS_VM_ENTER` 都已接通并有 ktest，但 `SYS_VM_ENTER` 的 MR 布局/返回码与 seL4 `vmenter.h` 不一致、`VCPU_WriteRegisters` 存进 `Vcpu.guest_*` 后被 `sync_guest_regs` 用错误的 VMCS 字段号写入（覆盖 guest CR/段寄存器！）、`prepare_vmenter` 把 eip 写进 RDI、aarch64 VCPU retype 未调用 `vmm::create()`。 |

其它关闭项：5.2 notify SC donation ✅（`maybe_donate_ntfn_sc`）；5.4/5.5/5.6 reply 链 +
`ST_INACTIVE` + `saved_reply_obj` ✅（仍有简化）；2.8 retype 校验 ✅（去掉 CNode20/TCB12 限制）；
2.9 CancelBadgedSends 四权利 ✅；2.10 untyped revoke/reset 分块 ✅；4.1 MCS us→ticks/
MIN_BUDGET/round-robin/Timeout fault ✅（遗留见 14.9）；4.3 当前线程拒绝/优先级 ✅；
4.4 `ST_RESTART`/`ST_INACTIVE`/`faulting` ⚠️（`ST_RESTART` 只在 `rq_pop_locked` 归一，其它
`== ST_RUNNABLE` 检查未同步，见 14.10）；6.7 ASID pool 分配/未映射校验 ✅（`asid_pool_registered`
是恒 true 桩）；6.8/8.7 IRQ 全局状态/IOAPIC 路由 ✅（`AckIRQ` 用 `route(irq, 0)` 写 vector 0 而非
mask 位，见 14.11）；8.1 arch_flags ✅；8.4 SetFlags FPU ⚠️（只复位当前核 FPU，未保存/释放
线程 FPU 状态，见 14.12）；3.2 常量 ⚠️（untyped caps 改 230 ✅；`NUM_DOMAINS`/`NUM_DOMAIN_SCHEDULES`
仍 16 并加注释；`CONFIG_VTX/IOMMU` 常量已加）；3.4 userImageFrames ✅（见 14.13 的 slot 冲突）；
3.5 保留区 128MiB→32MiB ⚠️（仍非 seL4 模型）；3.6 printing ✅（但 aarch64/riscv `write_str`
绕过开关，见 14.14）；2.3/4.5 untyped 记账 ⚠️（`Entry.frame/mmio_len` 记录 + destroy 释放 bits，
对象仍在侧表/堆）；1.4 TLS ✅（`set_hw_tls_base`）；1.5 DebugNameThread/DumpScheduler ✅（名字在
IPC buffer，seL4 要求非 TCB cap 即 halt，我们静默忽略；ok）。

**仍未修**：1.6 的剩余细节（无 handler → `ST_INACTIVE` ✅ 已改）、7.2（`deliver_user_fault` 后
仍 `words_apply`）、2.6 可抢占 reset 部分（有 `preempt_point`）、2.7 已做全空间 carve ⚠️（见
14.15 的 x86 物理地址与 ktest 依赖）、6.6 aarch64 cache 操作 ✅、9.x 次要项（部分）。
`easyrt/tests/abi_check.py` 只检查 syscall 子集，`INV_X86VCPUWRITEMSRS` 等新标签不在其中；
`easy-os-servers` 的 `easy-abi` 路径依赖会自动跟上（共享 `abi/` 源）。

## 14. 新发现的问题（按优先级）

### 14.1 🆕 x86 `SYS_VM_ENTER` 的返回消息与 seL4 `vmenter.h` 不一致（P0，虚拟化 ABI）

- **seL4**（`libsel4/arch_include/x86/sel4/arch/vmenter.h:10-75`、`src/arch/x86/object/vcpu.c:1285-1325`）：
  - 调用：`MR0 = EIP`、`MR1 = primary processor controls`、`MR2 = entry
    interruption-info`，由 `vcpu_update_state_sysvmenter` 写入 `VMX_GUEST_RIP` /
    `VMX_CONTROL_PRIMARY_PROCESSOR_CONTROLS` / `VMX_CONTROL_ENTRY_INTERRUPTION_INFO`。
  - 返回（fault）：**`msgInfo = SEL4_VMENTER_RESULT_FAULT = 1`**（不是长度 23 的 label 0），
    MR0..MR22 = `EIP(guest RIP), PPC(primary controls), INTERRUPT_INFO(entry int info), REASON,
    QUALIFICATION, INSTRUCTION_LEN, GUEST_PHYSICAL, RFLAGS, GUEST_INTERRUPTABILITY, CR3,
    EAX, EBX, ECX, EDX, ESI, EDI, EBP, R8..R15`（**23 words, 顺序先 3 个 call MR 再 fault 字段**）。
  - 返回（notification）：**`msgInfo = SEL4_VMENTER_RESULT_NOTIF = 0`**，badge 寄存器是
    notification badge，MR0..2 保持调用值；**在进入 guest 之前**若 bound notification 已 Active
    就立即返回（`c_traps.c:103-110`）。
- **现状**（`src/syscall.rs:264-318`）：`handle_vm_enter` 把 `vals = [exit_reason, qual, ilen,
  gpa, rflags, 0, cr3, 15×gpr, guest_rip]` 写进 MR0..22，并用 `mi_new(0,0,0,23)` 设 msgInfo —— 
  **MR0 是 exit_reason 而不是 guest EIP；msgInfo 是 23 而不是 1；EIP 被放到最后而不是 MR0**；
  guest GPR 从 MR10 起（少了 EIP/PPC/INT_INFO 三个位置）。另外它把 `reason == 0` 当退出原因
  （`vmm::run()` 返回 `Some(0x12)` 是 `VM_EXIT_DUE_TO_CPUID`、`Some(0)` 只是 exception/NMI），
  会把每一种 exit 当成 fault 或反之；`Some(VMFAIL)` 也被写成 fault 0 而非 seL4 的
  `reason = -1, qualification = -1`（`vcpu.c:1312/1402`）。
- **影响**：按 libsel4 `seL4_VMEnter()` 写的 VMM（`ml4_vmm`、旧 `vmm_rs`）读到的 exit reason/
  guest RIP 全部错位；`seL4_VMEnter` 用返回值 `fault` 判断“fault(1) / notif(0)”，我们返回 23，
  永远走 fault 分支；notification 分支被 `reason==0` 误触发。
- **建议**：按 `vmenter.h` + `vcpu_sysvmenter_reply_to_user`/`setMRs_vmexit` 重写：
  - 进入前检查 bound notification Active（`c_traps.c:103`），有则先 `completeSignal` 返回 NOTIF；
  - `msgInfo = 1`（fault）或 `0`（notif）；fault 时 MR0..2 = guest RIP / primary controls /
    entry int info（VMCS 回读），MR3..22 = reason/qual/len/gpa/rflags/intstate/cr3/15 GPR；
  - VM-entry fail 用 `reason = u32::MAX, qual = u64::MAX`。

### 14.2 🆕 x86 `VCPU_WriteRegisters` 写进了错误的 VMCS 字段（P0，虚拟化）

- **seL4**（`src/arch/x86/object/vcpu.c:586-594`）：`VCPU_WriteRegisters` 把 15 个 GPR 存进
  `vcpu->gp_registers[]`（由 exit trampoline 保存/恢复，x86 硬件没有 “guest RSP/RIP” 之外的 GPR
  VMCS 字段）；顺序是 `EAX, EBX, ECX, EDX, ESI, EDI, EBP, R8..R15`。注意 `vcpu.h:249-260`
  的 `vcpu_gp_register` 是 **EAX, EBX, ECX, EDX, ESI, EDI, EBP, R8..R15**（`EBX` 是第 2 个，
  不是 `RBX` 与 `RCX` 之间……实际就是 `EAX,EBX,ECX,EDX,ESI,EDI,EBP,R8-R15`；我们的注释写成了
  “seL4 order: rax, rbx, rcx, rdx, rsi, rdi, rbp” ✓ 顺序一致）。
- **现状**（`src/arch/x86_64/vmm.rs:687-714`）：`write_registers` 写进 `Vcpu.guest_rax/rbx/...`，
  `run()` 里 `sync_guest_regs()` 把这些值用 VMCS 字段号写进 VMCS：
  `F_RAX=0x6800, F_RBX=0x6802, ... F_RBP=0x680c, F_R8=0x680e, ... F_R15=0x681c`。
  **这些字段号不是 guest GPR**：按 Intel SDM（以及 seL4 `vcpu.h:130-150`）：
  `0x6800=GUEST_CR0, 0x6802=GUEST_CR3, 0x6804=GUEST_CR4, 0x6806=GUEST_ES_BASE,
  0x6808=GUEST_CS_BASE, 0x680A=GUEST_SS_BASE, 0x680C=GUEST_DS_BASE,
  0x680E=GUEST_FS_BASE, 0x6810=GUEST_GS_BASE, 0x6812=GUEST_LDTR_BASE,
  0x6814=GUEST_TR_BASE, 0x6816=GUEST_GDTR_BASE, 0x6818=GUEST_IDTR_BASE,
  0x681A=GUEST_DR7, 0x681C=GUEST_RSP, 0x681E=GUEST_RIP, 0x6820=GUEST_RFLAGS`。
- **影响**：每次 `run()` 前 `sync_guest_regs` 会把 guest 的 CR0/CR3/CR4、段基址、GDTR/IDTR/
  LDTR/TR 基址、DR7、RSP 用 VCPU 对象里默认 0 的 `guest_*` 覆盖掉 —— **VMM 通过
  `VCPU_WriteVMCS` 设置的任何 CR0/CR3/CR4/段/GDTR/IDTR/RSP 都会在进 guest 前被清零/覆盖**，
  guest 无法启动；`VCPU_WriteRegisters(RAX=...)` 实际把 0 写到 GUEST_CR0。ktest 只测了
  `WriteRegisters` 返回 0，没验证真实 VM-entry，所以没暴露。
- **建议**：删除 `sync_guest_regs` 写 VMCS 的做法；GPR 只保存在 `Vcpu` 的 `guest_*` 字段，由
  `vmx_enter`/`vmx_exit_trampoline` 的汇编装载/保存（入口已经这么做了，见 `vmm.rs:1030-1100`），
  `write_registers` 直接填这些字段即可。同时 `F_*` 常量应改成 SDM 的真实字段号（如需要 guest
  CR/段 访问）。

### 14.3 🆕 `prepare_vmenter` 把 guest EIP 写进 RDI（P0，虚拟化）

- **现状**（`src/arch/x86_64/vmm.rs:631-637`）：
  ```rust
  pub fn prepare_vmenter(id: u64, eip: u64, ppc: u64, int_info: u64) {
      let _ = int_info; let _ = ppc;
      if let Some(v) = vcpu(id) { v.guest_rdi = eip; }
  }
  ```
- **seL4**（`vcpu_update_state_sysvmenter`，`vcpu.c:1109-1124`）：`vmwrite(VMX_GUEST_RIP, arg0);
  vmwrite(VMX_CONTROL_PRIMARY_PROCESSOR_CONTROLS, applyFixedBits(arg1, ...));
  vmwrite(VMX_CONTROL_ENTRY_INTERRUPTION_INFO, arg2)`。
- **影响**：`SYS_VM_ENTER` 传入的 guest 入口点被写进 RDI，`GUEST_RIP` 完全没更新；ppc/int_info
  被丢弃（中断注入 / VMX 控制位失效）。和 14.2 叠加 guest 根本无法从正确 RIP 启动。
- **建议**：`vmwrite(0x681e, eip)`、`vmwrite(0x4002, ppc)`（经 applyFixedBits 校验）、
  `vmwrite(0x4016, int_info)`。

### 14.4 🆕 aarch64 VCPU retype 未调用 `vmm::create()`、riscv 无 VCPU 类型（P1，虚拟化）

- **现状**（`src/object/untyped.rs:259-264`）：`OT_ARM_VCPU` 只 `init_entry(ObjType::Vcpu, base, 0,
  true)`，**没有像 x86 那样 `let h = crate::vmm::create().unwrap_or(0); e.mmio_base = h;`**。
  → aarch64 上 `vcpu_handle()` 返回 `Some(0)`，`vmm::vmread/vmwrite/run` 取 `vcpu(0)`：EL2 不可用
  时 `create()` 返回 None，`vcpu(0)` 也 None → 全部 invocation 失败；EL2 可用时 `VCPU_SetTCB` 等
  也访问不到真正的 Vcpu。aarch64 的 `VCPU_*` failure 全是 `IllegalOperation`，但这是 bug 不是设计。
- 另外 seL4 riscv 没有 `seL4_RISCV_VCPU` 对象类型（`libsel4/arch_include/riscv/.../objecttype.h`
  只有 4K/Mega/PageTable），我们的 riscv `vmm.rs` 与 `VCPU` invocation 是 easyos 扩展，需在 ABI
  显式声明（现在 riscv 的 `decode_vcpu_invocation` 直接拒绝）。
- **建议**：aarch64 加 `let h = crate::vmm::create().unwrap_or(0); e.mmio_base = h;`，与 x86 一致；
  riscv 要么加 `OT_RISCV_VCPU` 并实现 invocation，要么把 riscv `vmm.rs` 标为实验性扩展。

### 14.5 🆕 BootInfo 平台 chunk 格式细节（P1，ABI）

- **现状**（`src/boot_task.rs` 新增）：
  - x86 `ACPI_RSDP(3)`：`len = 16 + 40`，拷贝 40 字节（seL4 `sizeof(acpi_rsdp_t)` 是 **36**
    字节，`include/plat/pc99/plat/machine/acpi.h` `ACPI_V2_SIZE=36`；`X86_ACPI_RSDP` chunk 是
    `header + 36`，不是 40），且当 `rsdp_pa` 是物理地址但内核是否 identity-map 该地址未校验。
  - x86 `TSC_FREQ(5)`：`len = 16 + 8` 写 `u32 mhz + u32 0`；seL4 是 `header + 4`（一个 `uint32_t`
    MHz，`src/arch/x86/kernel/boot.c:220-226`），长度多 4 字节但解析器按 len 跳过通常兼容。
  - 非 x86 `FDT(6)`：写 `min(dtb_sz, 2048)` 并 8 字节对齐；seL4 对整个 DTB 写一个 FDT chunk
    （无截断），我们若 DTB > 2KiB 会被截断（qemu virt 的 DTB 通常 ~1-3KiB，有截断风险）。
- **建议**：RSDP 用 36 字节；TSC 用 4 字节；FDT 不截断（必要时扩展 extra BootInfo 页，
  seL4 用 `calculate_extra_bi_size_bits` 分配多页）。`extraBIPages` 现在只给一页，
  多于 4KiB chunks 会溢出，目前总大小还够用。

### 14.6 ⚠️ Domain schedule 并发/初始化细节（P2）

- `domain_schedule_configure` 直接写 `(*DOMAIN_SCHEDULE.get())[index]`，**不持 `SCHED` 锁**；
  `domain_tick` 持锁读，SMP 上可与写并发（见 `sched/mod.rs:298`）。建议加锁或 `SyncCell` 原子写。
- `set_domain_schedule(entries: &[u64])` 的签名改成打包 u64，`easyrt/ktest` 如调用过需要确认
  （当前只有 `init_domain_schedule` 用）。
- `NUM_DOMAINS` 仍 16（注释声明），与 seL4 默认 1 不同；`DomainScheduleConfigure` 校验用
  `NUM_DOMAINS`，若你希望 1:1 需按 `config.cmake` 改常量并同步 ktest（ktest 现在依赖 16）。
- `domain_schedule_configure` 对 `duration > DSCHED_MAX_DURATION` 的上层校验已做 ✓。

### 14.7 ⚠️ Page_Map/Unmap/PageTable 细节（P1）

- `Page_Unmap` 对 EPT/IOSpace 映射共用 `mapped_asid` 高位标记 `1<<63`（`syscall.rs:2069`）：
  VSpace 的 `mapped_asid = vs_id+1` 理论上可能达到 2^63（实际不会），但 `Page_Map` 的
  `cur.mapped_asid != vs_tag` 判断和 `Page_Unmap` 的 `tag = mapped_asid - 1` 对 IO 映射
  （tag 已是 `(1<<63)|io_id`）**减 1 后高位保留**，工作但很脆弱；建议引入显式 `MapType`
  字段（seL4 `capFMapType`：VSpace/EPT/IOSpace）。
- `X86_PageMapIO` 的参数顺序：seL4 `X86PageMapIO(iospace, rights, ioaddr)`——`ioaddr` 在
  **arg2（MR2）**，`rights` 在 arg1（XML `param dir="in"` 顺序是 iospace(extra cap)、rights(arg1)、
  ioaddr(arg2)，见 `object-api-arch.xml:358-405` 和 `decodeX86IOMapInvocation` 的
  `getSyscallArg(1, buffer)` 是 `io_address`、`getSyscallArg(0)` 是 rights）。我们代码
  `let ioaddr = get_arg(tid, 1); let rights = Rights::from_word(get_arg(tid, 0));` —— 查看
  `decodeX86IOMapInvocation` 源码：`io_address = getSyscallArg(1, buffer) & ~MASK(PAGE_BITS)`，
  `dma_cap_rights_mask = rightsFromWord(getSyscallArg(0, buffer))` —— 和 seL4 一致 ✓（我之前误记）。
  但 seL4 要求 frame cap 的 VMRights 参与掩码（`capFVMRights`，即 `derive_cap` 时 mask 的
  `cap.rights`），我们用了 `cur.rights` ✓ 近似。`Page_Unmap` 对 IO 映射用 `iommu::unmap(root, gpa)`
  ✓。
- `Page_Map` remap 分支：`probe_mapped_size(root, vaddr) != size` 返回 `InvalidArgument`——seL4
  是重新生成 PTE（同 VA 同 size 才覆盖，不同 size 的行为是 `DeleteFirst`/`InvalidArgument` 之一），
  可接受但需 ktest。
- `PageTable_Map` 把 `vaddr & 0xfff` 对齐错误设为 `SE_ALIGNMENT_ERROR` 并 `set_invalid_argument(0)`
  （错误码设置了但报 Alignment，seL4 是 `AlignmentError` ✓）。
- 上面 11.8 的 `PageTable_Unmap` 已用 `vspace_detach_table` + 清零（seL4 `unmapPageTable +
  clearMemory`）✓；但 `PageTable_Map` 仍只支持 `attach_table` 到已有父表（`pt_table_at`），且
  x86 的 PD/PDPT 级映射（`X86PageDirectoryMap/PDPTMap`）仍未实现（见 14.16）。

### 14.8 ⚠️ riscv 入口 fault 判定与 `classify_fault` 不一致（P1）

- **现状**（`src/arch/riscv64/entry.rs:304`）：`let is_user_fault = matches!(cause, 12 | 13 | 15) || cause == 2;`
  而 `classify_fault` 已把 `1/5/7`（instruction/load/store access fault）归类为 VM fault。
  cause 1/5/7 会落入 `unexpected trap ... loop wfi` 死循环（内核挂死），而不是投递 VMFault。
- **seL4**（`src/arch/riscv/c_traps.c:124-139`）：`RISCVInstructionAccessFault/LoadAccessFault/
  StoreAccessFault == 1/5/7` 与页错误一样走 `handleVMFaultEvent`。
- 另 aarch64 `svc_handler`：`ec == 0x21/0x25`（same-EL abort）若出现在 EL0 会被 `classify_fault`
  归为 UserException（`number=ESR`），与 seL4 `handleUserLevelFault(esr, 0)` 一致 ✓；但 EL1 异常不会进
  `svc_handler`（低 EL vector），ok。
- **建议**：`is_user_fault` 改成 `matches!(cause, 1|5|7|12|13|15|2)`（或直接调 `classify_fault`）。

### 14.9 ⚠️ MCS 遗留（P2）

- `decode_sched_control_invocation`：`extra_refills` 参数校验了但**从未用于构建 refill 队列**
  （`sc_configure` 只写 `sc_refill[0]`、`sc_refill_n=1`；`sc_add_refill` 存在但无调用者）。
  seL4 `refill_new(target, extra_refills + MIN_REFILLS, budget, period)` 会创建多个 refill；
  我们只能单个 refill。
- `sc_tick` 对 round-robin（`period == 0`）不扣预算 ✓ 但 `sc_charge_consumed` 仍对 `sc_obj != 0`
  计费（seL4 `chargeBudget` 对 round-robin 也合并 head/tail refill）。
- `Timeout fault`：`timeout_fault_pub` 发送 call 前没检查 `t.faulting`/状态，且 `sc_tick` 里
  `if cap.can_send() && (can_grant || can_grant_reply)` 与 seL4 `validTimeoutHandler` 一致 ✓；
  `FAULT_TIMEOUT` 回复后 `handle_fault_reply` 只 `label == 0` ✓，但 `do_fault_transfer` 的
  `TIMEOUT_CONSUMED` 恒 0（seL4 是 `schedContext_updateConsumed` 值）。
- `TCB_SetSchedParams` 的 `scCap == null` 且目标为 current → seL4 `IllegalOperation`
  （`tcb.c:1410`）；我们的 `decode_tcb_invocation` 只检查 `target_tid == tid` 无条件拒绝，对
  非 MCS `TCBSetPriority/MCPriority` 则 **seL4 没有“当前线程拒绝”**（`decodeSetPriority` 没有
  检查，只有 `TCBSetSchedParams` MCS 的 `cap_null_cap` 分支和 `TCB_Read/WriteRegisters` 拒绝
  当前线程）；我们给 `TCBSetPriority`/`TCBSetMCPriority` 也加了 `target_tid == tid` 拒绝
  （`syscall.rs:1195/1209`），与 seL4 不一致——ktest 依赖这个行为（`ktest/src/tests/tcb.rs`），
  应改为按 seL4 XML 语义并更新测试。
- `TCB_SetSchedParams` 的 `invalid` 顺序：seL4 先 `checkPrio(mcp)`、`checkPrio(prio)`、再
  `cap_get_capType(scCap)` 及 `validFaultHandler(fhCap)`；我们称 “seL4 XML” 的 current-thread
  检查放在最前，错误优先级不同。

### 14.10 ⚠️ `ST_RESTART` 只在一处归一（P1，状态机）

- `ST_RESTART` 新增后，很多地方仍写 `== ST_RUNNABLE`：`set_pref_cpu`（`sched/mod.rs:418`）、
  `suspend_task`/`kill_task` 的 remote_stall 判断（482、952）、`rq_has_runnable_locked`（581）、
  `run()` 初始入队（1163）、`all_user_tasks_done`（1252）、`possible_switch_to` 的
  `switch_to(target, task(cur).state == ST_RUNNABLE)`（1016，若 cur 是 RESTART 会传 false）。
  ktest 跑单核大多路径不会撞到，但 SMP/挂起边界有隐患。
- `handle_invocation` 的错误路径设 `ST_RESTART` 后 `if state == ST_BLOCKED` 才 `schedule()`；
  seL4 `decodeInvocation` 返回错误后由 `handleSyscall` 末尾统一 `schedule()`，RESTART 线程仍
  留在运行队列？我们 `handle_invocation` 结束后没有 `schedule()`（只有原状态 BLOCKED 才调度），
  当前线程保持 `ST_RESTART` 继续跑用户态——下个 tick `rq_pop` 归一。**RESTART 语义实际被绕过**，
  等于是“立刻继续运行”。与 seL4 的 Restart（在 `activateThread` 时设 Running）差异不大但
  对 IPC/故障恢复的差距需实测。
- **建议**：用 `is_runnable_state()` 替换所有 `== ST_RUNNABLE` 判断（至少 rq_has_runnable、
  run()、set_pref_cpu、suspend/kill、possible_switch_to）。

### 14.11 ⚠️ IRQ Ack/路由细节（P1，x86）

- **现状**（`syscall.rs`）：`INV_IRQACKIRQ` 调 `ioapic::route(irq, 0)` —— 写红irection entry
  的 vector = 0（spurious vector），不是 `mask`；seL4 `invokeIRQHandler_AckIRQ` 在 x86 是
  `maskInterrupt(false, irq)` 或 `deactivateInterrupt`（mask bit 0x10000 置位）。vector 0 的
  IOAPIC entry 仍 unmasked，可能触发 vector 0（#DE gate）！
- `SetIRQHandler` 路由 `vec = 0x40 + irq`（irq 0 用 0x20），但 IDT 只填了 `0x40..=0x5f`（32 个）
  与 `0x20`；GSI 0..23 对应 0x40..0x57 ✓ 在范围内；irq 0 路由到 0x20（timer vector）会与
  PIT 冲突（timer 绑定的 notification 被 IRQ 0 的 handler 覆盖）；seL4 用 IOAPIC GSI 0 = timer。
  需把 timer 与 IRQ 0 的 NTfn 处理理清。
- `IRQIssueIRQHandlerIOAPIC/MSI` 仍未实现（`decode_irq_control_invocation` 只认
  `INV_IRQISSUEIRQHANDLER`），seL4 x86 有 `X86IRQIssueIRQHandlerIOAPIC`（GSI/vector/polarity/
  trigger 校验）与 `X86IRQIssueIRQHandlerMSI`；`abi_invocation.rs` 已编号 61/62，调用返回
  `SE_ILLEGAL_OPERATION`。

### 14.12 ⚠️ `TCB_SetFlags` FPU 处理（P1，语义）

- **现状**：`fpu_reset_current()` 仅当 `target_tid == tid` 时执行 `fninit/ldmxcsr`（或 aarch64
  FPCR/FPSR=0），且**没有**把 `Task.fpu` 保存区清零/失效，也没有在 `fpu_disabled` 时阻止
  `switch_context` 的 xsave/xrstor（`sched/mod.rs` 的 `xsave_on()` 分支用 `task.fpu_disabled`
  决定是否保存/恢复 ✓ 部分）。seL4 `fpuRelease` 是释放该线程的 FPU owner 并清状态（并不要求
  当前线程执行 fninit），在 `switch_context` 下次恢复时 lazy restore 默认值。
- 另外 x86 `FNINIT` 会重置 x87/SSE 当前线程的 FPU，我们仅对当前线程做了——对目标线程只是设置
  `fpu_disabled` 标志，下次切到它时 `switch_x86.S` 是否按 `fpu_disabled` 跳过 xrstor？需核对
  `switch_x86.S`（当前只在 flags 里传 bit，不做 lazy init）。

### 14.13 🆕 `userImageFrames` 槽位与 `untyped`/`schedcontrol` 的 CNode 槽冲突（P1，ABI）

- **现状**（`boot_task.rs:495`）：`img_slot = 0x800`（2048）开始放 root image Frame/PageTable caps；
  而 untyped caps 从 `NUM_INITIAL_CAPS=16` 开始顺序分配，最多 230 个 + schedcontrol 8 个 +
  payload 512 页 = **16+230+8+512 = 766** < 2048 ✓ 暂不冲突。但 `extraBIPages` slot、
  device untyped 96 等也在低区，余量 ~1280 个 slot；`ROOT_CNODE_SIZE_BITS=12`（4096）够。
  ktest 中 `bootinfo_user_image_frames` 只检查 `uif_e > uif_s` 和首 cap 类型 1 ✓。但 seL4
  `userImageFrames` 在 `empty.start` 之前的连续 region，我们把它们放到 2048 而 `empty` 从
  `slot`（~800）开始 → **`empty` region 与 image caps 区间重叠**（`BI_EMPTY = [slot, 4096)`，
  而 `userImageFrames = [2048, ...)` 在这个区间内），按 seL4 约定 `empty` 应是空的 slot 区间，
  root task 可能从 `empty.start` 起分配而覆盖 image caps。应把 `slot` 推进到 `img_slot` 之后
  或把 image caps 放在 `slot` 当前位置。
- **建议**：按 seL4 `slot_pos_cur` 顺序分配：untyped/schedcontrol 后紧接 userImageFrames/
  Paging，再 `empty = [slot, 4096)`。

### 14.14 🆕 `PRINTING` 开关在 aarch64/riscv 不完整（P2）

- **现状**：x86 `serial.rs` 的 `write_byte` 检查 `crate::PRINTING`（`write_str/write_u32...`
  都经它）✓；但 **aarch64/riscv 的 `write_str`/`write_u32`/`write_u64`/`write_hex` 直接调
  `putc_raw` / `write_byte` 绕过开关**（`arch/aarch64/serial.rs:15-18`、
  `arch/riscv64/serial.rs:13-14`），只有 `write_byte` 检查；`--cfg easyos_no_printing` 下
  `write_str` 仍会向 UART 写（aarch64/riscv 的 `putc_raw` 未被 `PRINTING` 门控）。
- **建议**：把检查放进 `putc_raw` 或 `write_str`（与 x86 一致）。

### 14.15 ⚠️ 设备 untyped 全空间 carve 的 x86 地址与覆盖（P1，boot）

- **现状**（`x86_64/platform.rs` 的 `device_ranges`）：写死 `0xe000_0000..0x1_0000_0000` 等
  7 段范围；**这些是物理地址**，`boot_task` 将每段切成 4K/2 幂次 device untyped，每段计入
  `MAX_DEV_UNTYPEDS=96` 上限：`0xe000_0000..0x1_0000_0000` 是 512 MiB，按最大对齐切最多
  5-10 个块，但 `virtio-mmio` slot windows 先以 4K/页加入，microvm 的 8 个 slot（各 0x1000）
  占 8 个；总 96 个足够。**问题**：`0x000f_0000..0x0010_0000` 这段在 microvm 里可能是
  acpi/rom，且 `0xe000_0000` 段与真实 RAM（microvm 内存低端通常到 0x8000_0000 或 0x1_0000_0000）
  的关系：若 QEMU `-m 512M` 的 RAM 是 `0..0x2000_0000`，不重叠 ✓；但如果 `-m 2G`（内存到
  0x8000_0000）也不重叠 ✓；`-m 4G` 则 RAM 到 0x1_0000_0000 会与 device_ranges 的
  `0xe000_0000..0x1_0000_0000` **重叠**，把 RAM 也当 device untyped 发放（重复）。应像 seL4
  那样从真实 RAM map 里排除（`pmm::ram_top()` / e820）。
- 另外 `device_ranges` 不含 `0xfec0_0000` 之外的 `0xfed0_0000..` 与 `0xfee0_0000` 重叠（0xfee0
  在 0xfed0+0x10_0000 = 0xfee0_0000 处接续，ok），但 `0xfeb0_0000` 的 virtio-mmio 窗口和
  slot_window 重复→去重逻辑按首地址查 `dev[k].0 == cur` 只对整块起点去重，不同 base 的
  subrange 可能重复（slot window 是 4K 页，device range 切对齐块，若 base 不对齐 4K 切块会重叠）。
  建议在 carve 前先按物理区间做 merge/去重（seL4 `create_untypeds_for_region` 先减 reserved）。

### 14.16 ⚠️ x86 多级页表 invocation 缺失（P2，ABI）

- `INV_X86PDPTMAP/UNMAP`、`INV_X86PAGEDIRECTORYMAP/UNMAP`（编号 39/40、41/42）在
  `decode_invocation` 里没有对应分支（`ObjKind::PageTable` 走 `decode_pagetable_invocation`，
  label 只匹配 `INV_X86PAGETABLEMAP/UNMAP`=43/44），PDPT/PD 的 map/unmap 返回
  `SE_ILLEGAL_OPERATION`。seL4 `decodeX86MMUInvocation` 对 `cap_pdpt_cap`/`cap_page_directory_cap`
  有 `X86PDPTMap/Unmap`、`X86PageDirectoryMap/Unmap`（`src/arch/x86/kernel/vspace.c`）和
  `X86PageDirectoryGetStatusBits`（IA32 only）。并且 `cap_type_word` 把对象模型里的
  `ObjType::PageTable` level 1/2/3 映射为 7/5/3，但 `retype_one` 只有 `OT_X86_PAGE_TABLE`
  建 level 3、`OT_X86_PAGE_DIRECTORY` 建 level 2、`OT_X86_PDPT` 建 level 1，**`OT_X64_PML4`
  建的是 ObjType::VSpace 而不是 PageTable/PML4 cap 类型**（`cap_type_word` 的 VSpace=9 正好
  对 pml4，ok）。但 `X86PDPT/PAGEDIRECTORY` 的 Map/Unmap 入口还缺，需按 `decodeX86MMUInvocation`
  补（或像 3.3 那样从 ABI 移除/标未支持）。

### 14.17 🆕 `easyrt` / `easy-svc` 与 ABI 新标签的同步（P2，ABI）

- `abi/src/abi_invocation.rs` 新增 `INV_X86VCPUREADMSR=76`、`INV_X86VCPUWRITEMSRS=77`（注意
  常量名 `...MSRS` 拼写，seL4 XML 是 `WriteMSR`，建议 `INV_X86VCPUWRITEMSRS` 保留以免破坏，
  但需在 `abi_check.py`/文档注明），并加了 `CONFIG_VTX=true/IOMMU=true/64BIT_GUESTS=true`
  常量；但 `easyrt/tests/abi_check.py` 的 `want` 列表未覆盖新标签，且 `easyrt/src/linux.rs` 的
  `cap_type_word` 仍只映射到 `_ => 0`（不含 EPT/VCpu/IO 标签），`easy-svc` 依赖 `easy-abi`
  可直接用到新常量但 `caps.rs` 没暴露 VCPU/EPT 辅助（后续 VMM server 需要）。
- ktest harness 的 `X86_VCPU_READ_MSR/WRITE_MSR = 76/77` 已与 ABI 一致 ✓。

### 14.18 其它小项

- `object/lifecycle.rs` 的 `destroy`: `EptPdpt/EptPd/EptPt` 释放 `pmm::free_frame(root)` 但
  **未从父表 detach**（`decode_ept_invocation` 的 `INV_X86EPTPDPTUNMAP` 目前是空操作），销毁
  后父 EPT 表里留下悬空指针 → VM 运行时 EPT walk 指向已释放内存。`INV_X86EPTPDPTUNMAP/PD/PT`
  应该从父表清掉 entry（seL4 `unmapEPTPageTable` 调用 `EPTPageTableMapped` 用 `capPTMappedAddress`；
  其 Unmap 会 `*slot = invalid` 并 `clearMemory`）。
- `decode_ept_invocation` 的 `INV_X86EPTPDPTMAP` 里 `cap` 是传值 `Cap`（`decode_invocation` 传入），
  更新后的 `nc` 被丢弃（注释“Store back ... (slot not passed)”），`cap.mapped` 仍是 false →
  第二次 map 同表对象仍返回成功（不报 DeleteFirst），且 `Unmap` 不检查已映射。
- `decode_vcpu_invocation` x86 的 `INV_X86VCPUREADVMCS/WRITEVMCS`：seL4 `decodeReadVMCS/WriteVMCS`
  对 field 有**白名单**（见 `vcpu.c:864-1000`，缺省 `IllegalOperation`）；我们 `vmwrite_allowed`
  允许 `field < 0x7000` 且非 host 字段，包括 0x6000 CR masks、0x4000 pin/primary 控制等
  seL4 允许的也有，但 seL4 对 `VMX_GUEST_CR0` 写要做 `applyFixedBits`、对 `CR0_MASK` 要
  `|= VMX_CR0_KERNEL_OWNED_BITS`，我们直接写。
- `VCPU_WriteRegisters` 的 `length < 15` 检查 ✓（seL4 `CONFIG_X86_64_VTX_64BIT_GUESTS` 15，
  否则 7；我们硬编码 15，如果配置不为 64-bit guests 应改）。
- `vcpu_set_tcb` 返回 bool 但 `decode_vcpu_invocation` 忽略（`let _ =`），VCpu 不存在时仍返回成功。
- `decode_tcb_invocation` 的 `INV_TCBWRITEREGISTERS` 已加 `arch_flags` 检查 ✓，但 `TCB_READREGISTERS`
  的 `length < 2` 后 `get_arg(tid,1)` 与 seL4 `n` 上限（`n <= frameRegs+gpRegs`）用 64 硬编码；
  可接受。
- `Timer`/`clock::us_to_ticks`: `hz` 来自 clock page，若时钟页未映射或 hz=0 退化为 us（tick=us）
  ——在 `SchedControl_ConfigureFlags` 早期调用（boot init 之前）可能错，但 ktest 在 clock 初始化后。

## 15. 建议的下一步（第三轮）

1. **P0（虚拟化可用性，最要紧）**：14.1 `SYS_VM_ENTER` 返回布局/返回码按 seL4 `vmenter.h` 重写；
   14.2 删 `sync_guest_regs` 的假 VMCS 字段并修复 `write_registers`；14.3 `prepare_vmenter` 写
   GUEST_RIP/PRIMARY_CONTROLS/ENTRY_INT_INFO；加一个真实 VM-entry/exit ktest（guest 执行一条
   HLT/CPUID，检查 exit reason/guest RIP 回来）。14.4 aarch64 VCPU retype 调 `vmm::create()`。
2. **P1**：14.13 `userImageFrames` 与 `empty` 槽区间重叠；14.5 BootInfo chunk 长度（RSDP 36、
   TSC 4、FDT 不截断）；14.8 riscv is_user_fault 补 1/5/7；14.10 `ST_RESTART` 全面用
   `is_runnable_state`；14.11 IRQ Ack 用 mask 而非 vector 0；14.15 设备 untyped 与 RAM map 去重
   /范围来源改真实内存表；14.7 mapped_asid 高位标记改显式 MapType；14.18 EPT Unmap/detach。
3. **P2**：14.9 MCS refill 队列/extra_refills/Timeout consumed/SchedParams 当前线程规则；
   14.12 FPU lazy 状态；14.14 aarch64/riscv PRINTING；14.16 PDPT/PD invocations；
   14.17 easyrt/abi_check/easy-svc 同步；14.6 加锁；以及第二部分仍未修的 11.3 `yield_budget`、
   11.9 剩余、7.2 寄存器写回、9.x 次要项。
4. **测试**：虚拟化必须补“真实 VM-entry”ktest（当前 195/175 只覆盖对象/invocation 返回码）；
   `VCPU_WriteRegisters` 应读回确认进入 VMCS 的真实 guest 状态；`VCPU_WriteVMCS(GUEST_CR0/
   CR3/段)` 在 `run()` 后读回不应被覆盖；BootInfo RSDP 长度按 seL4 `sizeof(acpi_rsdp)=36` 检查。

每个改动仍需三架构 ktest 通过（`bash ktest/build.sh x86_64|aarch64|riscv64`），ABI 常量改动同步
`easyrt/tests/abi_check.py` 与 `easy-os-servers`。

---

# 第四部分：对 `d8a757bb` 的复核（`sel4-align` 新增提交）

复核对象：`sel4-align` 分支 `d8a757bb`（相对上一轮复核 `05391d75` 只有 1 个提交、1 个文件：
`src/cspace.rs` 的 `derive_cap_checked` 不再拒绝未映射的 VSpace cap）。参考实现仍为
`/tmp/sel4-ref`（`6afa59f`）。

## 16.1 这次改了什么

```rust
// 旧：PageTable 与 VSpace 都要求 cap.mapped 才能派生
ObjKind::PageTable(_) | ObjKind::VSpace(_) => { if !cap.mapped { return None; } }
// 新：只要求 PageTable
ObjKind::PageTable(_) => { if !cap.mapped { return None; } }
```
提交说明的理由：easyos 的 VSpace 对象在 retype 时就带着根页表页（`mmio_base`），所以 VSpace
cap “等效于已映射”，而 init 要用 `cnode_copy` 把子进程的 VSpace cap 复制进子 CNode（slot 3 /
`SELF_VSPACE`），此前返回 `IllegalOperation`。

## 16.2 ⚠️ 这个豁免与 seL4 `Arch_deriveCap` 不一致，而且是绕开了真正的 bug（P1）

- **seL4**（三个架构的 `Arch_deriveCap`）：
  - x86 `src/arch/x86/object/objecttype.c` / `64/object/objecttype.c`：`cap_pml4_cap` 必须
    `capPML4IsMapped`，否则 `null + IllegalOperation`；`cap_pdpt_cap` 同理。
  - aarch64 `src/arch/arm/64/object/objecttype.c:35-45`：`cap_vspace_cap` 必须 `capVSIsMapped`，
    否则 `IllegalOperation`。
  - riscv `src/arch/riscv/object/objecttype.c:22-32`：`cap_page_table_cap`（兼作 VSpace 根）必须
    `capPTIsMapped`。
  - 即：**“VSpace 是否已映射”就是“是否已经通过 `ASIDPoolAssign` 分配了 ASID”**；未分配 ASID 的
    VSpace 不可派生、不可 `TCB_Configure`/`TCB_SetSpace`（`isValidVTableRoot` 检查 mapped）。
- **现状的根因**（`src/syscall.rs:1830-1868` `decode_asid_pool_invocation`）：
  ```rust
  let mut nc = vcap; nc.mapped = true; nc.mapped_asid = asid;
  // nc 之后从未写回任何槽位！
  ```
  `lookup_extra_caps` 把 extra cap 按值拷进 `CapXfer`（`caps: [Cap; N]`，**没有 SlotRef**），
  所以 `ASIDPoolAssign` 改的是一份临时副本，调用者 CNode 里的 VSpace cap 永远是 `mapped=false`。
  同理 `boot_task.rs` 给 root task 的 `CAP_INIT_THREAD_VSPACE` 手动设了 `vc.mapped = true`，
  但任何新 retype 的 VSpace 都不会被置位。于是 `derive_cap_checked` 的检查对所有用户态 VSpace
  都失败 —— `d8a757bb` 用“豁免 VSpace”来绕过，而不是修 ASID 写回。
- **影响**：
  1. 与 seL4 ABI 语义不一致：seL4 上“未 `ASIDPoolAssign` 的 VSpace cap 不能 copy、不能
     `TCB_Configure`”；我们现在可以 copy 也能装进 TCB（`is_valid_vspace` 只查 kind，
     `syscall.rs:1121/1154`、`cspace.rs:254`），等于 **ASID 分配变成了可选**。
  2. 真正的 `ASIDPoolAssign` 调用仍然是“无效”的：它分配的 ASID 只记在 VSpace 对象的
     `asid_used` 字段和 pool 位图里（`tcb.rs:552-565`），cap 上的 `mapped/mapped_asid` 从不更新，
     root task 之外的 VSpace 的 ASID 语义无法通过 cap 观察到；`vspace_assign_pool` 还是空函数
     （`:565`），`asid_pool_registered` 恒 `true`（`:534`）。
  3. **ASID 泄漏**：`asid_pool_alloc` 只在 pool 位图里置位（`tcb.rs:536-550`），VSpace 销毁
     （`object/lifecycle.rs`）不释放 ASID（没有 seL4 `deleteASID`/清 pool 槽位），也没有给
     `vspace` 分配 ASID 失败后的回收；每个 pool 512 个 ASID，反复 spawn/exit 后会耗尽
     `SE_DELETE_FIRST`。
  4. 该提交没有附带 ktest 覆盖 `cnode_copy` 一个 VSpace cap（`ktest/src/tests/vspace.rs` 第 6 节
     “ASID control / pool” 只 retype 了一个 `OT_PAGE` 就丢弃；`ktest/src/tests/cap.rs` 只测
     Endpoint/CNode/Untyped 的 copy）。
- **建议（两种收敛方式，选一）**：
  - **按 seL4 修（推荐）**：给 `CapXfer` 增加 `slots: [Option<SlotRef>; MAX_XFER_CAPS]`（或让
    `lookup_extra_caps` 返回 `(Cap, SlotRef)`），在 `ASIDPoolAssign` 里把 `nc` 写回该槽位
    （`slot.set(tid, nc)`，和 `Page_Map`/`PageTable_Map` 一样），恢复 `derive_cap_checked` 对
    VSpace 的 `!cap.mapped` 拒绝，并在 `is_valid_vspace` 里检查 `cap.mapped`；同时让
    `init` 对每个子 VSpace 调 `ASIDPoolAssign`（`easy-svc` 也补 helper），VSpace destroy 时
    调用 seL4 `deleteASID` 归还 pool 位。
  - **若保留豁免**：把它写成明确的 easyos 设计差异（文档 + ABI 注释）：`VSpace cap.mapped`
    不表达 ASID 分配（ASID 是对象级、由 `vspace_get_asid` 表达），`TCB_SetSpace`/`Page_Map` 不
    校验 ASID；同时 `ASIDPoolAssign` 删除那段死代码 `let mut nc = vcap; ...`（避免读者误解），
    并为 VSpace 销毁补 ASID 回收。

## 16.3 顺带核对：这一提交没有影响其它能力派生

- `derive_cap` 对 `Frame/PageTable/VSpace` 只保留 mapped 状态、对 Frame 清 mapped；
  `PageTable` 仍要求 `cap.mapped` 才能 copy（与 seL4 `cap_page_table_cap_get_capPTIsMapped` 一致）；
  `Untyped` 带子对象 → `RevokeFirst`；`IrqControl` → `None`（`IrqControl` copy 在 seL4 是
  `null_cap` + `NoError`，我们返回 `None` 后上层报 `IllegalOperation`——这是 2.5 遗留的小差异，
  非本次引入）。`CNode_Copy/Mint` 错误路径、`CNode_Move/Mutate/Rotate` 不使用
  `derive_cap_checked` 的问题仍在（见 §11 / §14）。
- `abi/src/abi_consts.rs`、`abi_invocation.rs` 本次无改动，`easyrt/tests/abi_check.py` 不受影响。

## 16.4 建议的下一步

1. 决定 16.2 的取舍：要么按 seL4 把 `ASIDPoolAssign` 写回 cap + 恢复 `derive_cap_checked`
   对 VSpace 的拒绝 + `init`/`easy-svc` 加 `asid_pool_assign` 调用 + VSpace destroy 归还 ASID；
   要么明确记录 easyos 差异并删除死代码、补 ASID 回收。
2. 为本次改动补 ktest：`make_vspace()` → `cnode_copy` 到新槽应成功；`TCB_Configure` 用一个
   未映射/未分配 ASID 的 VSpace 的行为（按所选语义断言）；`ASIDPoolAssign` 后 cap 的
   `mapped/mapped_asid`（若采用 seL4 语义）及 pool 耗尽/回收。
3. 上一轮 §14 的 P0（`SYS_VM_ENTER` MR 布局、`sync_guest_regs` 假 VMCS 字段、
   `prepare_vmenter` 写 RDI、aarch64 VCPU retype）仍未修，仍是当前最高优先级。
