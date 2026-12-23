# easy-os-kernel vs seL4 内核待对齐清单（open items）

- 被审计对象：本仓库 `src/`（微内核部分，不含 `easyrt/`、`abi/` 用户侧包装）。
- 参考实现：seL4 `17.0.0-dev`（`/tmp/sel4-ref`，commit `6afa59f`）。
- 参考配置：`CONFIG_KERNEL_MCS=y`、`CONFIG_ENABLE_SMP_SUPPORT=y`、`CONFIG_IOMMU=y`、
  `CONFIG_DEBUG_BUILD=y`、`CONFIG_PRINTING=y`、`CONFIG_SET_TLS_BASE_SELF=y`、`CONFIG_VTX=n`、
  `CONFIG_HARDWARE_DEBUG_API=n`、`CONFIG_DANGEROUS_CODE_INJECTION=n`、`CONFIG_ENABLE_BENCHMARKS=n`、
  `CONFIG_NUM_DOMAINS=1`、`CONFIG_NUM_PRIORITIES=256`、`CONFIG_MAX_NUM_BOOTINFO_UNTYPED_CAPS=230`、
  `CONFIG_ROOT_CNODE_SIZE_BITS=12`。
- 本清单**只保留尚未对齐的项**；已在 `bf8a5495` → `d8a757bb` 修复并关闭的审计条目
  （fault Call、extra caps、DebugCapIdentify 编号、子 untyped、boot untyped 区间表、BootInfo
  extra chunk 形态、bound notification 唤醒、通知绑定校验、VM_ATTR 常量、BUG 的 fault 字段、
  Domain schedule、`user_top`、`cap_type_word`、Page_Map/Unmap/PageTable 基础语义、MCS us→ticks/
  round-robin/Timeout、reply 链、IRQ 全局状态、ASID 池分配等）不再重复。
- 当前复核基线：`sel4-align` 分支 `d8a757bb`。
- 每项：**现状**（代码位置）→ **seL4 行为**（参考位置）→ **影响** → **建议**。

---

## 0. 总览（按优先级）

| # | 待对齐项 | 严重度 | 建议动作 |
|---|---|---|---|
| 1 | `SYS_VM_ENTER` 返回 MR 布局 / 返回码与 `vmenter.h` 不符 | 高（虚拟化 ABI） | 按 `setMRs_vmexit`/`vmenter.h` 重写 `handle_vm_enter` |
| 2 | `VCPU_WriteRegisters` 经 `sync_guest_regs` 写错 VMCS 字段（覆盖 guest CR/段/RSP） | 高（虚拟化） | 删除 `sync_guest_regs`，GPR 仅存 `Vcpu.guest_*` |
| 3 | `prepare_vmenter` 把 EIP 写进 RDI，ppc/int_info 丢弃 | 高（虚拟化） | 写 `GUEST_RIP(0x681e)`/`PRIMARY_CTRL(0x4002)`/`ENTRY_INT_INFO(0x4016)` |
| 4 | aarch64 `OT_ARM_VCPU` retype 未调 `vmm::create()` | 高（虚拟化） | 与 x86 一致保存 handle；riscv 扩展需声明 |
| 5 | VSpace 派生豁免是绕开 `ASIDPoolAssign` 不写回 cap 的 bug | 高（ABI） | 让 `ASIDPoolAssign` 写回槽位，恢复 mapped 检查；补 ASID 回收 |
| 6 | `userImageFrames` 槽区与 `empty` 区间重叠 | 中高（boot ABI） | 按 `slot_pos_cur` 顺序紧接分配 |
| 7 | BootInfo 平台 chunk 长度/截断（RSDP 40≠36、TSC 8≠4、FDT 截断） | 中（ABI） | 对齐 seL4 `sizeof`/多页 extra BI |
| 8 | riscv `is_user_fault` 缺 cause 1/5/7 | 中（riscv） | 与 `classify_fault` 统一 |
| 9 | `ST_RESTART` 只在一处归一，多处仍 `== ST_RUNNABLE` | 中 | 全部改用 `is_runnable_state` |
| 10 | `IRQAckIRQ` 写 vector 0 而非 mask；IRQ0 与 timer 冲突；IOAPIC/MSI issue 缺 | 中（x86） | Ack 置 mask；分离 timer；补或移除 label |
| 11 | `mapped_asid` 高位标记 EPT/IO；EPT Unmap 空操作；EPTPDPTMAP 不写回 cap | 中 | 显式 MapType；补 EPT unmap/detach |
| 12 | x86 设备 untyped 范围与 `-m 4G` RAM 重叠、未 merge/去重 | 中 | 从真实内存表排除 RAM |
| 13 | MCS 遗留：`extra_refills` 未用、`TIMEOUT_CONSUMED=0`、SetPriority/MCPriority 自拒与 seL4 不同、SetSchedParams 检查顺序 | 中 | 按 `schedcontrol.c`/`tcb.c` 对齐 |
| 14 | `yield_budget` 仍直接清零 `sc_remaining` | 中 | 按 `chargeBudget`/`handleYield` 语义 |
| 15 | `TCB_SetFlags` FPU 仅复位当前核，目标线程状态未处理 | 中 | 按 `fpuRelease`/lazy restore |
| 16 | `VCPU_Read/WriteVMCS` 缺 seL4 白名单与 `applyFixedBits` | 中 | 按 `vcpu.c:864-1000` 移植白名单 |
| 17 | `X86PDPTMap/Unmap`、`X86PageDirectoryMap/Unmap` 未实现 | 中（ABI） | 按 `decodeX86MMUInvocation` 实现 39–42 |
| 18 | `PRINTING` 在 aarch64/riscv 的 `write_str` 绕过开关 | 低 | 开关放到 `putc_raw`/`write_str` |
| 19 | `domain_schedule_configure` 不加锁 | 低 | 加 `SCHED` 锁 |
| 20 | `deliver_user_fault` 返回后入口仍 `words_apply` | 低 | 直接恢复线程上下文 |
| 21 | `map_device_page` 忽略 `attrs` | 低 | device 页也接受 PAT/PCD/PWT |
| 22 | `finalise_cap` 不回收 untyped 子区域 | 低 | 按 `cteDelete` 回收 |
| 23 | CNode Move/Mutate/Rotate 未走 `derive_cap_checked`；`IrqControl` copy 错误码差 | 低 | 统一走检查版 |
| 24 | 测试缺口：真实 VM-entry/exit、VSpace copy、ASIDPoolAssign | 高（质量） | 补 ktest |
| 25 | 设计差异未收敛：对象侧表/堆、Task/TCB 合并、32MiB 保留、任务表上限 | 设计 | 按 seL4 untyped 内存布局分步收敛 |
| 26 | easyrt/abi_check/easy-svc 与新增 ABI 标签未同步 | 低-中 | 同步常量与 mock |

---

## 1. 虚拟化（P0，当前最高优先级）

### 1.1 `SYS_VM_ENTER` 的返回消息与 seL4 `vmenter.h` 不一致（高，ABI）

- **现状**：`src/syscall.rs:264-318` `handle_vm_enter`：
  - 把 `[exit_reason, qual, ilen, gpa, rflags, 0, cr3, 15×GPR, guest_rip]` 写入 MR0..MR22，
    用 `mi_new(0,0,0,23)` 设 msgInfo；
  - 用 `vmm::run()` 返回值 `reason == 0` 判断“是否 fault”，否则走 notification 分支；
  - `VMFAIL`/`u64::MAX` 被当作 `reason=0` 的普通退出。
- **seL4**（`libsel4/arch_include/x86/sel4/arch/vmenter.h:10-75`、
  `src/arch/x86/object/vcpu.c:1285-1325`、`src/arch/x86/c_traps.c:99-115`）：
  - 调用：`MR0 = EIP`、`MR1 = primary processor controls`、`MR2 = entry interruption-info`，
    由 `vcpu_update_state_sysvmenter` 写 `VMX_GUEST_RIP` / `VMX_CONTROL_PRIMARY_PROCESSOR_CONTROLS`
    / `VMX_CONTROL_ENTRY_INTERRUPTION_INFO`。
  - 返回 fault：**`msgInfo = SEL4_VMENTER_RESULT_FAULT = 1`**；MR0..MR22 =
    `guest RIP, primary controls, entry int info, REASON, QUALIFICATION, INSTRUCTION_LEN,
    GUEST_PHYSICAL, RFLAGS, GUEST_INTERRUPTABILITY, CR3, EAX, EBX, ECX, EDX, ESI, EDI, EBP,
    R8..R15`（23 words，先 3 个 call MR 再 fault 字段）。
  - 返回 notification：**`msgInfo = SEL4_VMENTER_RESULT_NOTIF = 0`**，badge 寄存器为
    notification badge，MR0..2 保持调用值；且**在进入 guest 之前**若 bound notification 已
    Active 就立即返回（`c_traps.c:103-110`）。
  - VM-entry 失败：`reason = -1, qualification = -1`（`vcpu.c:1312/1402`）。
- **影响**：按 libsel4 `seL4_VMEnter()` 实现的 VMM 读到的 exit reason/guest RIP 全部错位；
  `seL4_VMEnter` 以返回值 `fault` 分支（1=fault、0=notif），我们返回 23，永远走 fault；真实
  notification 被 `reason==0` 误触发。
- **建议**：按 `vmenter.h` + `vcpu_sysvmenter_reply_to_user`/`setMRs_vmexit` 重写：
  进入前先检查 bound notification Active（有则 `completeSignal` 返回 NOTIF）；fault 时
  `msgInfo=1` 且 MR0..2 从 VMCS 回读 guest RIP/primary controls/entry int info，MR3..22 放
  reason/qual/len/gpa/rflags/intstate/cr3/15 GPR；VM-entry fail 用 `u32::MAX`/`u64::MAX`。

### 1.2 `VCPU_WriteRegisters` 经 `sync_guest_regs` 写错 VMCS 字段（高）

- **现状**：`src/arch/x86_64/vmm.rs:687-720`：`write_registers()` 写 `Vcpu.guest_rax/...`；
  `run()` 开头 `sync_guest_regs()` 用 `F_RAX=0x6800, F_RBX=0x6802, ..., F_R15=0x681c` 写 VMCS。
- **seL4**（`src/arch/x86/object/vcpu.c:586-594`、`include/arch/x86/arch/object/vcpu.h:130-150`）：
  `VCPU_WriteRegisters` 只写 `vcpu->gp_registers[]`（由 exit trampoline 保存/恢复），不写 VMCS。
  `0x6800/02/04/06/08/0a/0c/0e/10/12/14/16/18/1a/1c` 是
  `GUEST_CR0, CR3, CR4, ES_BASE, CS_BASE, SS_BASE, DS_BASE, FS_BASE, GS_BASE, LDTR_BASE,
  TR_BASE, GDTR_BASE, IDTR_BASE, DR7, RSP`，不是 GPR。
- **影响**：每次 `run()` 前把 VMM 通过 `VCPU_WriteVMCS` 设置的 guest CR0/CR3/CR4、段基址、
  GDTR/IDTR/LDTR/TR、DR7、RSP 用 `Vcpu` 默认 0 覆盖，guest 无法启动；`WriteRegisters(RAX=…)`
  实际写 `GUEST_CR0`。
- **建议**：删除 `sync_guest_regs` 写 VMCS 的做法；GPR 只保存在 `Vcpu.guest_*`，由
  `vmx_enter`/`vmx_exit_trampoline` 汇编装载/保存（已有）。`F_*` 常量若用于字段访问，改回
  SDM 真实字段号。

### 1.3 `prepare_vmenter` 把 guest EIP 写进 RDI（高）

- **现状**：`src/arch/x86_64/vmm.rs:631-637`：`v.guest_rdi = eip;`，`ppc`/`int_info` 丢弃。
- **seL4**（`src/arch/x86/object/vcpu.c:1109-1124`）：`vmwrite(VMX_GUEST_RIP, arg0);
  vmwrite(VMX_CONTROL_PRIMARY_PROCESSOR_CONTROLS, applyFixedBits(arg1, ...));
  vmwrite(VMX_CONTROL_ENTRY_INTERRUPTION_INFO, arg2)`。
- **影响**：`SYS_VM_ENTER` 传入的入口点不更新 `GUEST_RIP`，中断注入/VMX 控制位失效。
- **建议**：`vmwrite(0x681e, eip)`、`vmwrite(0x4002, ppc)`（经 `applyFixedBits` 校验）、
  `vmwrite(0x4016, int_info)`。

### 1.4 aarch64 VCPU retype 未调 `vmm::create()`；riscv 无 VCPU 类型（高/扩展）

- **现状**：`src/object/untyped.rs:259-264`：`OT_ARM_VCPU` 只 `init_entry(ObjType::Vcpu, base, 0,
  true)`，`mmio_base = 0`（x86 分支 `:183` 已调 `vmm::create()`）。→ aarch64 上 `vcpu_handle()`
  恒 `Some(0)`，`vmm::vmread/vmwrite/run` 访问不到真实 Vcpu。
- **seL4**：aarch64 `seL4_ARM_VCPUObject` 在 `CONFIG_ARM_HYPERVISOR_SUPPORT` 下存在并初始化
  VCPU 状态；riscv 无 `seL4_RISCV_VCPU` 对象类型（`libsel4/arch_include/riscv/.../objecttype.h`
  只有 4K/Mega/PageTable）。
- **建议**：aarch64 加 `let h = crate::vmm::create().unwrap_or(0); e.mmio_base = h;`；riscv
  riscv 按 seL4 无 VCPU 对象类型，应移除 riscv `vmm.rs` 的 VCPU 对象/invocation 扩展（ABI 无需
  `OT_RISCV_VCPU`）。

### 1.5 `VCPU_Read/WriteVMCS` 缺白名单与固定位处理（中型）

- **现状**：`src/arch/x86_64/vmm.rs:533-557` `vmwrite_allowed` 允许 `<0x7000` 且非 host 字段；
  `decode_vcpu_invocation`（`src/syscall.rs:2340-2363`）直接 `vcpu_vmread/vmwrite`。
- **seL4**（`src/arch/x86/object/vcpu.c:803-1097`）：Read/WriteVMCS 只接受固定字段集合，
  未列出的返回 `IllegalOperation`；写 `GUEST_CR0` 要 `applyFixedBits(cr0_high, cr0_low)`，
  写 `CR0_MASK` 要 `|= VMX_CR0_KERNEL_OWNED_BITS`，pin/primary/secondary/entry/exit 控制位
  都经 `applyFixedBits`。
- **建议**：移植 seL4 的字段白名单与固定位处理，并拒绝控制字段（0x4000..0x4fff 除白名单外）。
- 其它小项：`VCPU_WriteRegisters` 硬编码 `length < 15`（非 64-bit guests 配置应为 7）；
  `vcpu_set_tcb` 的 bool 返回值被忽略；`VCPU_SetTCB` 未校验 `vcpu_handle`。

---

## 2. 能力 / ASID（高）

### 2.1 VSpace 派生豁免掩盖 `ASIDPoolAssign` 不写回 cap（`d8a757bb`）（高，ABI）

- **现状**：
  - `src/cspace.rs:181-197` `derive_cap_checked` 只对 `PageTable` 要求 `cap.mapped`，
    `VSpace` 不再检查（`d8a757bb` 为让 init 能 `cnode_copy` 子 VSpace 而豁免）。
  - `src/syscall.rs:1830-1868` `decode_asid_pool_invocation` 末尾
    `let mut nc = vcap; nc.mapped = true; nc.mapped_asid = asid;` **从未写回槽位**；
    `lookup_extra_caps`（`src/sched/ipc.rs:217-238`）把 cap 按值拷进 `CapXfer`（无 SlotRef）。
  - `src/cspace.rs:254` `is_valid_vspace` 只看 kind；`syscall.rs:1121/1154` 的
    TCB_Configure/SetSpace 不检查 ASID 分配。
  - `src/object/tcb.rs:534` `asid_pool_registered` 恒 `true`；`:565` `vspace_assign_pool` 空实现。
  - ASID 泄漏：`asid_pool_alloc` 只置 pool 位图（`tcb.rs:536-550`），VSpace `destroy`
    （`object/lifecycle.rs`）不归还 ASID（无 seL4 `deleteASID`）。
- **seL4**（x86 `src/arch/x86/object/objecttype.c` / `64/object/objecttype.c`，aarch64
  `src/arch/arm/64/object/objecttype.c:35-45`，riscv `src/arch/riscv/object/objecttype.c:22-32`）：
  `Arch_deriveCap` 要求 PML4/VSpace/根 PageTable cap `isMapped`（即经 `ASIDPoolAssign` 得到
  ASID），否则 `IllegalOperation`；`isValidVTableRoot` 同样要求 mapped；`performASIDPoolInvocation`
  把 ASID 写回被调用的 VSpace cap 槽位；`deleteASID`/`finaliseCap` 归还 ASID。
- **影响**：未分配 ASID 的 VSpace 可派生、可装进 TCB，与 seL4 语义不一致；`ASIDPoolAssign`
  对用户的 cap 无可观察效果；反复创建/销毁 VSpace 会耗尽 pool 的 512 个 ASID；无 ktest。
- **建议**（按 seL4 对齐）：`CapXfer` 保存每个 extra cap 的 `SlotRef`（如
  `slots: [Option<SlotRef>; MAX_XFER_CAPS]`，`lookup_extra_caps` 一并返回），`ASIDPoolAssign`
  用 `slot.set(tid, nc)` 把 `mapped=true, mapped_asid=asid` 写回该槽；恢复
  `derive_cap_checked` 对 VSpace 的 `!cap.mapped` 拒绝并让 `is_valid_vspace` 检查 mapped
  （与 `Arch_deriveCap`/`isValidVTableRoot` 一致）；`init`/`easy-svc` 为每个子 VSpace 调
  `ASIDPoolAssign` 后再 `cnode_copy`/`TCB_Configure`；`asid_pool_registered` 查真实 ASID 表，
  VSpace destroy 走 seL4 `deleteASID` 归还 pool 位。

---

## 3. Boot / BootInfo（中高）

### 3.1 `userImageFrames` 槽区与 `empty` 区间重叠（中高，ABI）

- **现状**：`src/boot_task.rs:495` `img_slot = 0x800` 起放 root image Frame/PageTable caps，
  而 `BI_EMPTY = [slot, 1<<12)`（`:558-559`）中 `slot` 仍在 ~800 附近 → `empty` 区间包含
  image caps 槽位。
- **seL4**（`src/kernel/boot.c:365-380`）：`slot_pos_cur` 顺序分配，`userImageFrames/Paging`
  与 untyped/schedcontrol 一起在 `empty.start` 之前连续排列。
- **建议**：按 `slot` 顺序把 image caps 放在 untyped/schedcontrol 之后，再令
  `BI_EMPTY = [slot, 4096)`。

### 3.2 BootInfo 平台 chunk 长度与截断（中，ABI）

- **现状**（`src/boot_task.rs:420-476`）：
  - x86 `ACPI_RSDP(3)` 写 40 字节（`len = 16+40`）；seL4 `acpi_rsdp_t` 是 **36** 字节
    （`include/plat/pc99/plat/machine/acpi.h` `ACPI_V2_SIZE=36`）。
  - x86 `TSC_FREQ(5)` 写 `u32 mhz + u32 0`（`len=16+8`）；seL4 是 `header + 4`（一个
    `uint32_t`，`src/arch/x86/kernel/boot.c:220-226`）。
  - 非 x86 `FDT(6)` 截断到 `min(dtb_sz, 2048)`（`:447`）；seL4 写完整 DTB。
  - 只分配一页 extra BootInfo（4 KiB）：x86 chunks（16+40 + 16+8 + 16+24 ≈ 120B）够用，
    FDT 截断即因为 2 KiB 上限。
- **建议**：RSDP 用 36、TSC 用 4；FDT 不截断（按 `calculate_extra_bi_size_bits` 分配多页并
  填 `extraBIPages` 区间）；`ACPI_RSDP` 需确认 `rsdp_pa` 已在内核 identity map 中。

---

## 4. 架构 / 异常 / 状态机（中）

### 4.1 riscv `is_user_fault` 与 `classify_fault` 不一致（中，riscv）

- **现状**：`src/arch/riscv64/entry.rs:304` `matches!(cause, 12|13|15) || cause == 2`；
  `classify_fault`（`src/arch/interface.rs`）已把 `1/5/7` 归为 VM fault。
- **seL4**（`src/arch/riscv/c_traps.c:124-139`）：`RISCVInstructionAccessFault=1 /
  LoadAccessFault=5 / StoreAccessFault=7` 与 page fault 一样走 `handleVMFaultEvent`。
- **影响**：cause 1/5/7 落入 `unexpected trap … loop wfi` 内核挂死。
- **建议**：`is_user_fault` 改为 `matches!(cause, 1|5|7|12|13|15|2)`（或调 `classify_fault`）。

### 4.2 `ST_RESTART` 只在 `rq_pop_locked` 归一（中）

- **现状**：`src/sched/mod.rs` 中仍是 `== ST_RUNNABLE` 的位置：`:418` `set_pref_cpu`、`:482`
  `suspend_task`、`:581` `rq_has_runnable_locked`、`:952` `kill_task`、`:1016`
  `possible_switch_to`（`switch_to(target, task(cur).state == ST_RUNNABLE)`）、`:1163`
  `run()` 初始入队、`:1252` `all_user_tasks_done`。
- **seL4**：`ThreadState_Restart` 与 Running 同属可调度态（`isRunnable`/`isSchedulable`）。
- **建议**：全部改用 `is_runnable_state()`，并审查 `handle_invocation` 的 RESTART 返回路径
  （当前只有原 BLOCKED 才 `schedule()`，RESTART 等下一 tick 才被归一）。

### 4.3 `deliver_user_fault` 后入口仍 `words_apply`（低）

- **现状**：`src/arch/x86_64/idt.rs:310/420/445` 在 `deliver_user_fault(...)` 后执行
  `words_apply(f, &task_ref(cur_tid()).regs)`（`arch/aarch64/entry.rs`、`arch/riscv64/entry.rs`
  同构）。
- **seL4**：fault 投递后由 `activateThread`/恢复路径使用线程上下文，handler 对 regs 的修改在
  Reply 路径生效，不在 trap 入口用旧 trap words 覆盖。
- **建议**：fault 投递后直接恢复 `faulting` 线程上下文（或确保 `words_apply` 之前线程已被
  切走且不会回写），避免覆盖 handler 已改写的寄存器。

---

## 5. IRQ / 调度（中）

### 5.1 `IRQAckIRQ` 用 vector 0 而非 mask；IRQ0 与 timer 冲突；缺 IOAPIC/MSI issue（中，x86）

- **现状**：`src/syscall.rs:1545-1552` `INV_IRQACKIRQ` → `ioapic::route(irq, 0)`（把
  redirection entry 的 vector 写成 0 而不是屏蔽）；`:1572` `IRQSetIRQHandler` 用
  `vec = if irq == 0 { 0x20 } else { 0x40 + irq }`（IRQ0 写入 timer vector 0x20）；
  `decode_irq_control_invocation` 只认 `INV_IRQISSUEIRQHANDLER`，
  `INV_X86IRQISSUEIRQHANDLERIOAPIC`(61)/`MSI`(62) 返回 `IllegalOperation`。
- **seL4**：`invokeIRQHandler_AckIRQ`（x86）屏蔽/去激活该中断（`maskInterrupt`/
  `deactivateInterrupt`）；`decodeX86IRQControlInvocation` 支持 IOAPIC（GSI/polarity/trigger）
  与 MSI；timer 用独立 GSI，不与 IRQ0 handler 共用向量。
- **影响**：Ack 后 vector=0 的未屏蔽 entry 可能触发 #DE gate；IRQ0 的 notification 与 PIT
  timer 冲突；`IRQIssueIRQHandlerIOAPIC/MSI` 用户态无法使用。
- **建议**：Ack 按 seL4 `invokeIRQHandler_AckIRQ` 屏蔽/去激活（IOAPIC redirection entry 置
  mask 位 `0x10000`，不是写 vector 0）；timer 与 IRQ0 handler 分离（timer 不用可被 issue 的
  IRQ0/vector 0x20）；按 `decodeX86IRQControlInvocation` 实现 `X86IRQIssueIRQHandlerIOAPIC`
  （GSI/polarity/trigger/vector 校验）与 `MSI`。

### 5.2 `yield_budget` 直接清零剩余预算（中，MCS）

- **现状**：`src/sched/mod.rs:918-925`：`if t.sc_period != 0 { t.sc_remaining = 0; ... }`。
- **seL4**（`src/api/syscall.c:535-549`）：`consumed = scConsumed + ksConsumed;
  chargeBudget(head.rAmount, false); scConsumed = consumed;` —— 只计已消耗部分，预算按 refill
  规则扣减；round-robin（`budget == period`，`period == 0`）在 `chargeBudget` 合并 head/tail
  refill 保持可运行。
- **建议**：记录 `sc_consumed`（按实际 tick），预算耗尽才置空；round-robin 保持
  `sc_remaining` 并移动到队尾。

### 5.3 MCS 其余遗留（中）

- `decode_sched_control_invocation`（`src/syscall.rs:1590-1660`）：`extra_refills` 校验了但
  **从未用于 refill 队列**（`sc_configure` 只写 `sc_refill[0]`、`sc_refill_n=1`；`sc_add_refill`
  `src/object/tcb.rs:283` 无调用者）；seL4 `invokeSchedControl_ConfigureFlags` 用
  `extra_refills + MIN_REFILLS` 建多 refill，并区分 active/inactive（`refill_update` vs
  `refill_new`）。
- `TIMEOUT_CONSUMED` 恒 0（`src/sched/ipc.rs:372`）；seL4 用 `schedContext_updateConsumed` 值。
- `TCB_SetPriority`/`TCB_SetMCPriority`（`src/syscall.rs:1193-1220`）无条件拒绝
  `target_tid == tid`；seL4 `decodeSetPriority`/`decodeSetMCPriority`（`src/object/tcb.c:1222-1308`）
  没有该检查（只有 MCS `TCBSetSchedParams` 的 null-SC 分支与 Read/WriteRegisters 拒绝当前线程）；
  ktest `tcb.rs` 依赖当前行为，需同步改测试。
- `TCB_SetSchedParams` 检查顺序：seL4 先 `checkPrio(mcp)`、`checkPrio(prio)`、再 scCap 类型/
  绑定/blocked/sc 可调度、最后 `validFaultHandler(fhCap)`（`tcb.c:1358-1445`）；我们把
  current-thread 检查放最前。
- `decode_sched_control_invocation` 的 `budget==period` 处理正确；但 `sc_refill` 只有一个条目，
  `sc_tick`（`src/sched/task.rs`）的多 refill 轮转实际只覆盖 `n>1` 的旧数据，单 refill 下
  `extra_refills` 永远无效。

### 5.4 `domain_schedule_configure` 不加锁（低）

- **现状**：`src/sched/mod.rs:312-316` 直接写 `DOMAIN_SCHEDULE[index]`；`domain_tick` 持锁读。
- **建议**：与 `domain_schedule_set_start` 一样持 `SCHED` 锁（或原子写）。

### 5.5 `TCB_SetFlags` FPU 处理（中）

- **现状**：`src/syscall.rs:1355-1363`：`fpu_disabled` 置位时若 `target_tid == tid` 调
  `arch::fpu_reset_current()`（`src/arch/interface.rs:132`：x86 `fninit`+`ldmxcsr`；
  aarch64 `FPCR/FPSR=0`）。目标线程（非当前）的 `Task.fpu` 状态未清除，也未在下次调度时按
  `fpu_disabled` 做 lazy 初始化；riscv 无实现。
- **seL4**（`src/object/tcb.c:800-826` `invokeSetFlags`）：`fpuDisabled` 置位 →
  `fpuRelease(thread)`（释放 FPU owner 并清状态）；否则若 `thread == cur` → `lazyFPURestore`。
- **建议**：在 `switch_context` 中当 `target.fpu_disabled` 时初始化架构默认 FPU 状态（而非
  xrstor 旧值），并在 SetFlags 时清理目标 `Task.fpu` 区域；补 riscv 实现。

---

## 6. VSpace / EPT / IOMMU（中）

### 6.1 `mapped_asid` 高位标记 EPT/IO 映射（中）

- **现状**：`src/syscall.rs:2069` `vs_tag = (1u64 << 63) | io_id`；`Page_Unmap`（`:2087-2095`）
  用 `mapped_asid.checked_sub(1)` 区分 VSpace/EPT/IO（EPTP/IO 标记与 VSpace 的
  `vs_id+1` 共用一个字段）。`Page_Map`/`Page_Unmap` 已能用，但脆弱。
- **seL4**：cap 有显式 `capFMapType`（`X86_MappingVSpace` / `MappingEPT` / `MappingIOSpace` /
  `MappingNone`）。
- **建议**：`Cap` 增加 `map_type: u8`，三个路径分别设置/检查；`Page_Unmap` 按类型分派。

### 6.2 EPT 表对象 Map/Unmap 与 PCM 细节（中）

- **现状**：`src/syscall.rs:2500-2566` `decode_ept_invocation`：
  - `INV_X86EPTPDPTMAP/PDMAP/PTMAP` 里 `let mut nc = cap; nc.mapped = true; ... let _ = nc;`
    → **更新后的 cap 不写回槽位**，二次 map 同一对象不报 `DeleteFirst`，`Unmap` 也不看
    `cap.mapped`；
  - `INV_X86EPTPDPTUNMAP/PDUNMAP/PTUNMAP` 分支只检查 `table_pa` 非 0，**不清父表项**；
  - `object/lifecycle.rs:126-130` 销毁 EPT PDPT/PD/PT 时直接 `pmm::free_frame(root)`，
    **未从父 EPT 表 detach** → 父表留下悬空指针；seL4 `unmapEPTPageTable`/`finaliseCap`
    会清 entry 并 `clearMemory`。
- **建议**：`decode_ept_invocation` 接收 `slot` 并写回 `nc`；实现 Unmap 从父表 detach +
  零表页；destroy 时先走 unmap；参照 `src/arch/x86/kernel/ept.c` `EPTPageTableMapped`。

### 6.3 `X86PDPTMap/Unmap`、`X86PageDirectoryMap/Unmap` 未实现（中，ABI）

- **现状**：`abi/src/abi_invocation.rs:48-51` 有 `INV_X86PDPTMAP/UNMAP`(39/40)、
  `INV_X86PAGEDIRECTORYMAP/UNMAP`(41/42)，但 `decode_pagetable_invocation`
  （`src/syscall.rs:2204+`）只匹配 `INV_X86PAGETABLEMAP/UNMAP`(43/44)；PDPT/PD 的 map/unmap
  返回 `IllegalOperation`。`cap_type_word` 已把 level 1/2/3 映射为 7/5/3，对象模型有 PD/PDPT，
  但 invocation 入口缺。
- **seL4**：`src/arch/x86/kernel/vspace.c` `decodeX86MMUInvocation` 对 `cap_pdpt_cap`/
  `cap_page_directory_cap` 分别处理 `X86PDPTMap/Unmap`、`X86PageDirectoryMap/Unmap`（及
  IA32-only `GetStatusBits`）。
- **建议**：`decode_pagetable_invocation` 按 `pagetable_level` 分派 39/40（PDPT，对齐 1 GiB）与
  41/42（PD，对齐 2 MiB），语义照 `decodeX86MMUInvocation`（`X86PageDirectoryGetStatusBits`
  仅 IA32，x86_64 返回 IllegalOperation）。

### 6.4 `map_device_page` 忽略 `attrs`（低）

- **现状**：`src/arch/x86_64/impl_arch.rs:42`、`aarch64/impl_arch.rs:31`、
  `riscv64/impl_arch.rs:26` 的 `map_device_page(..., _attrs)` 丢弃 `attrs`（x86
  `map_mmio_user_rw` 固定 PCD+NX，arm/riscv 固定 device 属性）。
- **seL4**（`makeUserPTE`，`src/arch/x86/64/kernel/vspace.c:952`）：device 页同样使用
  `vmAttr` 的 PAT/PCD/PWT 位（`makeUserPTE` 不区分 device/normal，由 VMM 传 attr 决定）。
- **建议**：device 页把 `attrs` 的 PWT/PCD/PAT 合并进 PTE（至少保留 KVM 要求 PCD=1 的默认），
  允许 VMM 选择 WriteCombining/Uncached。

### 6.5 `finalise_cap` 不回收 untyped 子区域（低）

- **现状**：`src/syscall.rs:967-978`：`Untyped` 直接跳过；删除带子对象的 cap 时由
  `revoke_cap_subtree` + 调用方处理，`destroy` 只 `clear_untyped_bits_for`。`CNode_Revoke` 对
  untyped 调 `untyped_revoke` + 重置 `free_index`，但直接 `CNode_Delete` 一个 untyped cap
  时不回收子对象/untyped 位。
- **seL4**：`finaliseSlot`→`finaliseCap`→`Arch_finaliseCap` 与 `cteDelete` 会 revoke 全部
  派生 cap 并回收 untyped 区域。
- **建议**：`finalise_cap` 对 `Untyped` 且 `!any_cap_to` 时调用
  `untyped_revoke`/清位。

---

## 7. 设备 untyped / Boot（中）

### 7.1 x86 设备 untyped 范围写死且可能与 RAM 重叠（中）

- **现状**：`src/arch/x86_64/platform.rs` `device_ranges` 写死 7 段（含
  `0xe000_0000..0x1_0000_0000`）；`src/boot_task.rs` 先按 slot window 4K 页加入，再按对齐
  切块，统一 `MAX_DEV_UNTYPEDS=96`，只在切块起点做 `dev[k].0 == cur` 去重。
- **seL4**（`src/kernel/boot.c:787-850`）：以真实内存表（e820/multiboot mmap）为准，把
  `reserved[]` 之外、RAM 之外的物理空间切成 device untyped，不写死范围。
- **影响**：QEMU `-m 4G` 时 RAM 到 `0x1_0000_0000`，与 `0xe000_0000..0x1_0000_0000` 段重叠 →
  同一物理地址既作 RAM untyped 又作 device untyped；slot window 与写死范围重叠时可能重复
  发放。
- **建议**：从真实 RAM map 排除 RAM（`pmm::ram_top()` / e820）；carve 前按物理区间
  merge/reserve 去重；`MAX_DEV_UNTYPEDS` 与 `MAX_NUM_BOOTINFO_UNTYPED_CAPS=230` 统一预算。

---

## 8. CNode / 能力细节（低）

### 8.1 `CNode_Move/Mutate/Rotate` 未走 `derive_cap_checked`（低）

- **现状**：`src/syscall.rs:859-866`：`Move` 直接 `new_cap = src_cap`、`Mutate` 用
  `update_cap_data`；seL4 的 Move/Mutate 不调 `deriveCap`（只有 Copy/Mint 调），这点本身一致，
  但 `Rotate` 也不检查；且 `CNode_Copy/Mint` 对 `IrqControl` 返回 `IllegalOperation`，seL4
  `deriveCap` 对 `irq_control_cap` 返回 `null_cap` + `NoError`，随后
  `cap_get_capType(newCap) == cap_null_cap` → `IllegalOperation`，结果一致。
- **残留**：`derive_cap_checked` 对 `Untyped` 带子对象返回 `None`，上层 `set_revoke_first(0)`
  填的 `revoke_first_cap` 恒 0（seL4 `RevokeFirst` 无 payload 也可接受）；`CNode_Delete` 对
  当前线程自身 TCB/root CNode 的 zombie 逻辑（`would_delete_self` + `delete_slot` 特殊分支）
  与 seL4 `slotCapLongRunningDelete`/`reduceZombie` 不同（我们直接清槽、对象留到 task teardown，
  不建立 zombie cap），`CNode_Delete` 之后再 `Revoke` 同一对象语义会有差异。
- **建议**：按 seL4 `finaliseSlot`/`reduceZombie` 实现 zombie cap（删除当前线程自身 TCB/root
  CNode 时先换成 zombie cap 占位，待线程切换后再完成 finalise），不再直接清槽。

---

## 9. 构建 / 杂项（低）

### 9.1 `PRINTING` 在 aarch64/riscv 的 `write_str` 绕过开关（低）

- **现状**：x86 `src/arch/x86_64/serial.rs:36/43` 经 `write_byte` 检查 `crate::PRINTING`；
  aarch64 `src/arch/aarch64/serial.rs:15-18`、riscv `src/arch/riscv64/serial.rs:13-14` 的
  `write_str` 直接 `putc_raw`，`--cfg easyos_no_printing` 下仍输出。
- **建议**：`putc_raw` 入口检查 `PRINTING`（或全部走 `write_byte`）。

### 9.2 测试缺口（高，质量）

- 没有真实 VM-entry/VM-exit 的 ktest（现有 `ktest/src/tests/virt.rs` 只验证对象/retype/
  invocation 返回码）→ §1.1–1.3 的 MR 布局与 VMCS 字段 bug 未被发现。
- 没有 `CNode_Copy` 一个 VSpace cap、`ASIDPoolAssign` 后 cap `mapped/mapped_asid`、ASID 耗尽/
  回收的 ktest。
- 没有 `Page_Map`/`PageTable_Map` remap 属性（PWT/PCD/PAT）的实际 PTE 断言、EPT table
  Map/Unmap detach 断言、riscv access fault (1/5/7) ktest。
- `easyrt/tests/abi_check.py` 未覆盖新增的 `INV_X86VCPUREADMSR/WRITEMSRS`、`CONFIG_VTX/
  IOMMU` 常量；`easyrt/src/linux.rs` mock 的 `cap_type_word` 仍不含 EPT/VCPU/IO 标签；
  `easy-os-servers/easy-svc` 未暴露 VCPU/EPT/ASID helper（后续 VMM server 需要）。

### 9.3 设计差异（记录，逐步收敛）

- 内核对象（Endpoint/Notification/Reply/SchedContext/TCB）仍在侧表/堆中分配（`52f4e41f` 只记录
  了 `Entry.frame/mmio_len` 并在 destroy 时释放 untyped bits；`Task` 仍单独 PMM 分配，
  `TASK_TABLE_HARD_LIMIT=65536`）。
- `KERNEL_RESERVE_FRAMES = 8192`（32 MiB）仍不交给 root task（`src/boot_task.rs:302`）。
- seL4 riscv 无 VCPU 对象类型，easyos riscv `vmm.rs` 属扩展，需在 ABI 文档声明。
- `NUM_DOMAINS`/`NUM_DOMAIN_SCHEDULES` 仍 16（注释已声明可配置；seL4 默认 1/100）；
  ktest 依赖 16。
- `TCB_BindNotification` 对非通知 cap 返回 `IllegalOperation` 已对齐；`notification_bind_tcb`
  不再抢占绑定 已对齐。

---

## 10. 建议的实施顺序

1. **P0（虚拟化）**：§1.1–1.4 + 真实 VM-entry/exit ktest（用 HLT/CPUID guest，断言 exit
   reason 与 guest RIP 回来）；§1.5 白名单。
2. **P1（ABI）**：§2.1 VSpace 派生/ASID 写回与回收（含 init/easy-svc 调用与 ktest）；
   §3.1 image/empty 槽区间；§3.2 chunk 长度/FDT；§4.1 riscv fault；§4.2 `ST_RESTART`；
   §5.1 IRQ Ack/timer；§5.2 `yield_budget`；§5.3 MCS 遗留。
3. **P2（语义）**：§5.5 FPU；§6.1 `MapType`；§6.2 EPT unmap/detach；§6.3 PDPT/PD
   invocations；§7.1 设备 untyped 与 RAM 表；§8.1 CNode zombie/差异声明。
4. **P3（清理）**：§6.4 attrs、§6.5 finalise untyped、§9.1 PRINTING、§9.2 ABI 同步、§9.3
   设计收敛。

所有条目一律以 seL4 为唯一基准修正（不保留 easyos 私有语义）；每个改动需三架构 ktest 通过
（`bash ktest/build.sh x86_64|aarch64|riscv64`），ABI 常量改动同步
`easyrt/tests/abi_check.py` 与 `easy-os-servers/easy-svc`。
