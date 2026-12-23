# seL4 未实现、easyos 需要补充且不脱离 seL4 语义的能力

- 被审计/规划对象：本仓库 `sel4-align` 分支（当前基线 `8e7ee785`）。
- 参考实现：seL4 `17.0.0-dev`（`/tmp/sel4-ref`，commit `6afa59f`）。
- 筛选标准（三者都满足才列入）：
  1. **seL4 当前没有实现**（或只覆盖部分架构/部分平台/部分硬件特性）；
  2. **easyos 需要它**（作为 1:1 微内核 / Type-1 hypervisor 平台，跑多架构虚拟机、
     跑用户态服务、对接现代硬件）；
  3. **补充后不脱离 seL4 语义**：沿用 seL4 的对象模型（object / cap / invocation /
     BootInfo / fault / VSpace / IPC），只是把同一套语义**扩展到 seL4 未覆盖的架构或硬件**；
     不新增 seL4 语义之外的“简化/私有”机制（如绑定到 task 的私有 syscall、绕过能力检查的
     快捷路径、无对象的裸内存操作）。

> 与 `docs/sel4-kernel-audit.md` 的分工：那份是“easyos 偏离 seL4 的地方，按 seL4 对齐”；
> 本文件是“seL4 缺失的能力，按 seL4 的同一套语义在 easyos 上补出来”。
> 与“easyos 自创、偏离 seL4 语义的扩展”（如 `SYS_INVOKE` 通用分发、`SYS_SLEEP`、
> `SYS_EXIT`、`SharedPage/SharedRegion` 对象、`UNTPED_M_SPLIT` 等，见
> `docs/sel4-vs-easyos-comparison.md`）**不是一回事**：那些应删/改回 seL4 语义，不在本清单。

---

## 0. 总览

| # | 能力 | seL4 现状（17.0.0-dev） | easyos 现状 | 补充方式（保持 seL4 语义） | 优先级 |
|---|---|---|---|---|---|
| 1 | RISC-V 硬件虚拟化（H 扩展：VCPU / VS-mode / G-stage） | 手册明说仅 arm 和 x86；riscv 无 `VCPU` 对象类型、无 VCPU invocation、无 `hgatp`/H 扩展配置 | `src/arch/riscv64/vmm.rs` + `stage2.rs` 有 VCPU/VS-mode/hgatp 机制；但 ABI 已按 seL4 拒绝 riscv VCPU，riscv 路径目前不可从 ring3 使用 | **按 seL4 x86/aarch64 VCPU 语义**扩展 riscv：新增 arch 对象类型 `OT_RISCV_VCPU`、arch cap type、`VCPU_*` invocation（替换伪 VMCS 字段为 H 扩展寄存器）、G-stage 对象（对齐 EPT/stage-2 语义）、`SYS_VM_ENTER`（M 模式 `mret` 到 VS-mode）；**必须重启旧 `vmm.rs` 的 VCPU cap/invocation 并接入** | 高 |
| 2 | ARM SMMU（aarch64 DMA 隔离 / SMMUv2） | 只有 `CONFIG_ARM_SMMU`（仅 TX2 平台）与 `TK1_SMMU`（仅 Tegra TK1，SMMUv2 类）；SID/CB cap 与 invocation；默认平台（QEMU virt）不支持 | `src/arch/aarch64/iommu.rs` 自建 SMMUv3-ste 风格域，`Iommu` 能力模型不是 seL4 的 SID/CB | **按 seL4 aarch64 语义**在 aarch64 全平台实现 SMMU：`sid_control_cap`/`sid_cap`/`cb_control_cap`/`cb_cap` 对象与 `ARMSID*/ARMCB*` invocation（`SIDIssueSIDManager/GetFault/ClearFault/BindCB/UnbindCB`、`CBIssueCBManager/AssignVspace/UnassignVspace/TLBInvalidate/BindVspace/GetFault/ClearFault`），对象/能力/错误码全照 `src/arch/arm/object/smmu.c` 与 `objecttype.c` | 高 |
| 3 | RISC-V IOMMU（DMA 隔离） | riscv 无 IOMMU 对象/接口（seL4 只有 x86 VT-d、arm SMMU） | `src/arch/riscv64/iommu.rs` + `stage2.rs` Sv39x4 G-stage 风格 DMA 域 | **按 seL4 x86 IOMMU 语义**（`iospace_cap`/`io_page_table_cap` 或等价 `IOSpace`/`IoPageTable` 对象、`X86_IOPageTableMap/Unmap` 同形的 `RISCV_IOPageTableMap/Unmap`、`Page_MapIO`）定义 riscv 的 IOSpace 对象，错误码/权限语义照 `src/arch/x86/object/iospace.c`；硬件编程走平台层 | 中 |
| 4 | RISC-V AIA（APLIC/IMSIC）中断控制器 | seL4 riscv 只有 PLIC（`sifive,plic`）+ CLINT，无 AIA | easyos `src/arch/riscv64/plic.rs` 同样只有 PLIC；QEMU virt 默认 PLIC | 按 seL4 IRQ 对象语义（`IRQControl/IRQHandler`、trigger、`IRQSetIRQHandler`/`IOP` 同形）补 APLIC/IMSIC 平台驱动；**不改 ABI**，只是 `platform` 层枚举与 `arch/riscv64` 中断分发；invocation 数量/语义照 seL4 `RISCVIssueIRQHandlerTrigger` 的 trigger 字段 | 中 |
| 5 | RISC-V Sv48（4 级页表）/ Tera page | `KernelPTLevels` 有 4 级选项但 `include/arch/riscv/arch/64/mode/hardware.h` 只实现 `PT_LEVELS==3`（`#error Only PT_LEVELS == 3 is supported`）；`seL4_RISCV_Tera_Page`（bits 39）作为对象类型在 XML 有条件但未启用 | riscv64 只有 Sv39 3 级 | 按 seL4 的 `PT_LEVELS` 配置语义补 `PT_LEVELS=4` 路径（4 级页表 + `OT_RISCV_TERA_PAGE` 39-bit、对象大小/invocation 同 `src/arch/riscv/object/objecttype.c:185/315`），ABI 条件化与 `SEL4_RISCV_Tera_Page` 一致 | 中 |
| 6 | RISC-V 硬件调试 API（HW debug） | `src/arch/riscv/config.cmake:93` `KernelHardwareDebugAPIUnsupported ON`，riscv 没有硬件断点/单步的 `TCB_*Breakpoint`/`ConfigureSingleStepping` 与 debug fault | `abi` 已编号 `TCB_SETBREAKPOINT` 等但 riscv 无实现；`CAP_SMC` 未用 | 按 seL4 x86/arm 硬件调试语义（debug fault、4 个 `TCB_{Set,Get,Unset}Breakpoint`、`ConfigureSingleStepping`、`DebugException` fault、`SYS_DEBUG_*`）在 riscv 补 CSR（`tselect/tdata*`/`mcontrol`）机制；ABI 只在 `HARDWARE_DEBUG_API` 条件打开，invocation 编号用 seL4 条件生成方式 | 低 |
| 7 | x86 AMD-V（SVM/VMCB）虚拟化 | 只有 Intel VT-x（`CONFIG_VTX`），无 AMD-V（SVM）分支；手册/vcpu.c 都只有 VMX | 无 | 按 seL4 x86 的 VCPU 语义补 AMD-V：同样 `VCPU` cap/invocation 族（`SetTCB/ReadVMCS/WriteVMCS/...` 的 AMD 对应 `ReadVMCB/WriteVMCB`，或按 seL4 的“cap 字段 + 架构分派”模式加 `CONFIG_SVM`），EPT 语义换成 NPT；**对象模型、cap 类型、错误码、`SYS_VM_ENTER` 返回布局照 seL4 x86 VTX 的 vmenter 模型**（AMD 用 `VMRUN`/`#VMEXIT`），不要回退到私有 syscall | 低 |
| 8 | ARM SMMUv3（现代 ARM 平台的 System MMU） | 只有 SMMUv2 类（`plat_smmu_*` 在 TX2；TK1 SMMUv2）；无 SMMUv3（STE/stream table 模型） | `src/arch/aarch64/iommu.rs` 是自创的 STE 风格，不是 seL4 接口 | 按 seL4 aarch64 SMMU 对象语义（SID/CB 能力、`ARMSID*/ARMCB*` invocation）实现 SMMUv3 后端，平台层负责 SMMUv3 编程；**不让 ring-3 直接碰寄存器**（与 seL4 一致） | 中 |
| 9 | ARM VHE（E2H）/ nested virtualization | `vcpu.h` 明确“seL4 implements the Armv8.0 non-VHE hyp extensions”，无 `E2H`、无 nested virt 支持 | aarch64 `vmm.rs` 默认 `HCR_EL2.E2H|RW|TWI|TWE|TID3` | 若需要 host Linux/guest 跑 VHE 或 nested，按 seL4 的 VCPU/fault 语义补 VHE 模式（`VTCR_EL2`/`VTTBR_EL2`、`HCR_EL2.E2H` 控制），**复用同一个 VCPU 对象/cap/invocation**；nested 仅是用户态 VMM 策略，不进内核 | 低 |
| 10 | RISC-V SMC / SBI 能力化（`CAP_SMC`） | aarch64 有 `CONFIG_ALLOW_SMC_CALLS` + `smc_cap` + `ARMSMCCall`；riscv 无对应（SBI 走 M-mode 固件） | riscv 无 `ARMSMCCall` 等价；`abi` 有 `CAP_SMC` 槽但无对象 | 若 easyos 把 riscv 跑在 S-mode（OpenSBI）并需要 guest/用户态发 SBI 调用，可按 seL4 aarch64 `smc_cap` 语义补 riscv `SMC`/SBI 调用能力对象（`cap_smc` 同构、`SBI*Call` invocation），`ALLOW_SMC_CALLS` 同条件；**不引入裸 ecall 直通** | 低 |
| 11 | RISC-V cache 维护 invocation（`ICache`/`DCache` 范围操作） | riscv 的 `object-api-arch.xml` 无 `RISCV*Clean/Invalidate`（x86/aarch64 有）；riscv 用 `fence.i` 做 I-cache 同步（内核在用户态写代码后 `fence.i`） | easyos riscv 在 `user.rs` 内置 `fence.i`，无 `CLEAN/INVALIDATE` invocation | 若需要 seL4 的 `Page_Clean_Data` 等价（例如自修改代码、DMA 一致性），按 seL4 aarch64 `ARMVSpace*/ARMPage*` invocation 的语义补 `RISCVPage*Clean/Invalidate`（`fence.i`/`fence`）并在 `abi_invocation.rs` 条件编号；**需与 seL4 的 `riscv` 对齐时先在 seL4 侧加**，否则作为有文档的 arch 扩展 | 低 |
| 12 | seL4 未支持的其它平台/设备（ACPI/FDT 之外的信息） | BootInfo extra chunk 只有 x86 VBE/MBMMAP/ACPI_RSDP/FB/TSC_FREQ 和 FDT；riscv/arm 无 ACPI（DT only）；x86 无完整 e820 多段（只有 MBMMAP） | easyos 已发 ACPI RSDP/TSC/FDT chunk；riscv/arm 走 DT | 按 seL4 BootInfo extra-chunk 机制（`SEL4_BOOTINFO_HEADER_*` 全局命名空间 + `extraLen`/`extraBIPages`）补平台信息：x86 的完整内存 map（e820）与 IOMMU DMAR 表副本、arm/riscv 的 `/reserved-memory`/PCI ranges，**只新增 platform chunk ID（按 seL4 全局 ID 注册表约定），不改基础 BootInfo 布局** | 低 |

> 注：表中“低”也包括“等 seL4 上游有对应实现后再反向同步”的项；easyos 不应先行定义
> 与 seL4 冲突的 ABI 编号。

---

## 1. RISC-V 硬件虚拟化（最典型的“seL4 没做但我们要补”）

### 1.1 seL4 现状（17.0.0-dev）

- `manual/parts/threads.tex:706`：虚拟化章节明确“Hardware execution virtualisation is
  supported on specific **arm and x86** platforms”，其下只有 `\subsection{Arm}` 与 `\subsection{x86}`。
- `libsel4/arch_include/riscv/sel4/arch/objecttype.h` / `sel4_arch_include/riscv64/.../objecttype.h`：
  对象类型只有 `4K_Page / Mega_Page / PageTable`（+ `Giga_Page` / 可选 `Tera_Page`），**无
  `seL4_RISCV_VCPU`**。
- `libsel4/arch_include/riscv/interfaces/object-api-arch.xml`：只有 `RISCVPageTableMap/Unmap`、
  `RISCVPageMap/Unmap/GetAddress`、`RISCVASIDControlMakePool`、`RISCVASIDPoolAssign`、
  `RISCVIRQIssueIRQHandlerTrigger`，**无 `RISCVVCPU*`**。
- `src/arch/riscv/`：无 `hgatp/hstatus/hvip/VS-mode/stage-2` 任何代码；`src/arch/riscv/config.cmake`
  无 `KernelRiscvHypervisorSupport` 选项；`include/arch/riscv/arch/machine.h` 仅有“v1.9 H 扩展
  SIP/SIE 位在重构后移除”的注释。

结论：这是 **seL4 未实现**，不是 RISC-V 不支持（H 扩展是标准扩展，QEMU virt 默认
`misa.H=1`，easyos 的 M-mode 内核已经能直接用 `hgatp`/`mstatus.MPV`/`mret` 进 VS-mode）。

### 1.2 easyos 已有机制

- `src/arch/riscv64/vmm.rs`：`init/create/destroy/vmwrite_field/vmread_field/run/inject_irq/...`
  （`Vcpu` 含 `x[32]/pc/pstate/hstatus/mstatus_tmpl/hgatp` 等；`run()` 用内联 `.word` 写
  `hgatp`、`hfence.gvma`、`vcpu_run_asm` 的 `mret` 进入 VS-mode；`mcause=10`（VS 的 ecall）
  返回并推进 PC 4）。
- `src/arch/riscv64/stage2.rs`：Sv39x4 G-stage 表（16 KiB 根、4 级表/2 MiB/1 GiB、`hgatp`
  MODE=8 编码）。
- `src/arch/riscv64/iommu.rs`：基于同一 `stage2` 的 DMA 域。
- 当前 `sel4-align` 为对齐 seL4 ABI，已在 `cap_type_word`/`decode_vcpu_invocation` 里
  **拒绝 riscv 的 VCPU cap/invocation**（`syscall.rs` 的 `#[cfg(target_arch = "riscv64")]` 分支
  返回 `SE_ILLEGAL_OPERATION`），且 `abi_consts.rs` 无 `OT_RISCV_VCPU`。

### 1.3 按 seL4 语义补齐（不是新语义）

目标不是另起一套接口，而是**把 seL4 在 x86/aarch64 上定义的 VCPU 语义原样复制到 riscv**：

1. **对象类型与 cap**：在 `abi_consts.rs` 的 riscv 段增加 `OT_RISCV_VCPU`（seL4 以后上游若有
   同名编号，采用其值；easyos 当前先占位并文档化，避免与其它对象冲突）；`cap_type_word` 的
   `ObjKind::Vcpu(_)` 返回 riscv 的 cap type 编号（seL4 的 arch cap 为奇数 5-bit tag，按
   `structures.bf` 的 `tagged_union cap` 约定给一个 riscv 专属编号）。
2. **对象创建**：`object/untyped.rs` 的 riscv `retype_one` 分支增加 `OT_RISCV_VCPU` →
   `crate::vmm::create()`，存入 `Entry.mmio_base`（与 x86 `OT_X86_VCPU`、aarch64 `OT_ARM_VCPU`
   完全同构）；`lifecycle::destroy` 已有 `ObjType::Vcpu` → `vmm::destroy`。
3. **VCPU invocation**：在 `decode_vcpu_invocation` 增加 riscv 分支，采用 **seL4 aarch64 的
   VCPU 语义**（不是 x86 的 VMCS 字段语义）：
   - `VCPU_SetTCB`（`VCPUSetTCB`）：绑定/解绑 TCB（`tcb_set_vcpu`/`vcpu_set_tcb`，覆盖旧绑定）；
   - `VCPU_InjectIRQ`（aarch64 `ARMVCPUInjectIRQ` 同形：`virq`+priority → 注入到 guest 的
     虚拟中断，对应 riscv H 扩展的 `hvip.VSEIP`/VS 级中断源，优先级由 VMM 策略处理）；
   - `VCPU_ReadReg` / `VCPU_WriteReg`：读/写 guest 寄存器，寄存器编号需照 seL4 aarch64
     `seL4_VCPUReg_*` 枚举的模式定义 riscv 等价物（`seL4_RISCV_VCPUReg_*`：PC、PSTATE/VSSTATUS、
     X0..X31、HSTATUS、VSATP、HGEIP/HGEIE 等），语义为“设置/读取 guest 状态”，
     而不是 easyos 现有的 x86 风格伪 VMCS 字段号 `0x4000/0x4100...`；
   - `VCPU_AckVPPI`（`ARMVCPUAckVPPI` 同形）：确认/清除 guest 的虚拟中断（riscv 对应
     `hvip` 位清除），保持“VMM 在退出后答复“的语义；
   - 这组 invocation 的 label 在 `abi_invocation.rs` riscv 段按 seL4 条件生成方式追加；
     **不要**保留 `prepare_vmenter/vmread_field(0x4000)` 这类伪 VMCS ABI。
4. **G-stage 对象**：把现 `stage2.rs` 的 Sv39x4 表对象化为 seL4 x86 `EPTPML4/PDPT/PD/PT`
   等价的 arch 对象（`OT_RISCV_GPML4` 或复用 `OT_RISCV_PAGE_TABLE` 的层级语义），提供
   `Map/Unmap`（`X86_EPTPDPT/PAGE_MAPEPT` 同形的 `RISCV_GSTAGE_*`），由
   `TCB_SetEPTRoot` 同形的 `TCB_SetGStageRoot`/`VCPU_SetGStage` 安装到 `hgatp`（M-mode 的
   `hgatp` 只能内核写，与 seL4 “kernel owns EPTP”一致）。
5. **`SYS_VM_ENTER`**：riscv 可用与 x86 相同的 syscall 号 `-32`（seL4 的 `SYS_VM_ENTER` 在
   `syscall.xml` 里受 `CONFIG_VTX` 条件，riscv 对应加 `RISCV_HYPERVISOR_SUPPORT`），返回布局
   采用 `vmenter.h` 的**语义**（`msgInfo = FAULT/NOTIF`，MR 依次为 guest PC/原因/资格/长度/
   GPA/GPR……），具体字序按 riscv 定义独立头文件，但保持“返回 1=fault / 0=notif、MR 内是退出
   信息”的 seL4 约定。
6. **内核运行模式**：easyos riscv 当前 `-bios none` 在 **M-mode**，因此可直接操作 `mstatus.MPV`/
   `hgatp`/`mret` 进 VS-mode；若改跑 S-mode（OpenSBI），需要 HS-mode（S 的虚拟化扩展）才能用
   H 扩展，否则只能退回 TCG/软件模拟——这与 seL4 在 S-mode 无 H 扩展代码的现状一致，属于
   **平台启动配置**而非 ABI 变化。

> 交付判据：riscv 上能用 seL4 语义的 VCPU cap（retype → SetTCB → 设 guest PC → `SYS_VM_ENTER`
> → 收到 `msgInfo=1` 的 fault 并读回 guest PC/原因）跑通一个 VS-mode guest（`ecall`/`wfi` 退出），
> 并有 ktest 覆盖；x86/aarch64 的既有测试不受影响。

---

## 2. ARM SMMU（aarch64 全平台，含 SMMUv3）

- **seL4 现状**：`src/arch/arm/object/smmu.c`、`include/arch/arm/arch/object/smmu.h`、
  `libsel4/arch_include/arm/interfaces/object-api-arch.xml` 的 `ARMSID*`/`ARMCB*` invocation；
  但 `CONFIG_ARM_SMMU` 仅 `DEPENDS "KernelPlatformTx2"`（默认 ON），`CONFIG_TK1_SMMU` 仅
  `KernelPlatformTK1`（默认 OFF）；QEMU virt 等平台无 SMMU 支持。SMMU 是 SMMUv2 风格
  （`plat_smmu_*`、StreamID/ContextBank 位图、`smmuStateSIDNode/CBNode`）。
- **easyos 现状**：`src/arch/aarch64/iommu.rs` 自建了 SMMUv3 STE 风格域，接口是
  `Iommu::create/map/unmap/attach_device`，**没有 seL4 的 SID/CB 能力和 invocation**；
  `boot_task` 仅在 x86 有 `CAP_IO_SPACE`/`create_iospace`，aarch64/riscv 无 IOMMU cap。
- **按 seL4 语义补齐**：
  1. 在 `abi_consts.rs`/`abi_invocation.rs` 打开 aarch64 的条件块（seL4 XML 已用
     `CONFIG_ARM_SMMU` / `CONFIG_TK1_SMMU`）：`OT_ARM_SID_CONTROL`（`sid_control_cap`）、
     `OT_ARM_SID`（`sid_cap`）、`OT_ARM_CB_CONTROL`（`cb_control_cap`）、`OT_ARM_CB`（`cb_cap`），
     cap 编号按 `include/arch/arm/arch/64/mode/object/structures.bf` 的 tag 表（SID/CB 是
     arch cap：seL4 给 `sid_control_cap=17`、`sid_cap=19`、`cb_control_cap=21`、`cb_cap=23`
     当 `CONFIG_ARM_SMMU`，见该 bf 文件）；
  2. `decodeARMSIDControlInvocation`/`decodeARMSIDInvocation`/
     `decodeARMCBControlInvocation`/`decodeARMCBInvocation` 全量移植
     `src/arch/arm/object/smmu.c`：`ARMSIDIssueSIDManager`、`ARMSIDGetFault`、
     `ARMSIDClearFault`、`ARMSIDBindCB`、`ARMSIDUnbindCB`、`ARMCBIssueCBManager`、
     `ARMCBTLBInvalidateAll`、`ARMCBAssignVspace`、`ARMCBUnassignVspace`、
     `ARMCBTLBInvalidate`、`ARMCBGetFault`、`ARMCBClearFault`；错误码/权限/对象状态全照 c 文件；
  3. BootInfo 的 `CAP_SMMU_SID_CONTROL`（slot 12）/`CAP_SMMU_CB_CONTROL`（slot 13）已定义在
     `abi_consts.rs`，在 `boot_task.rs` 按 `CONFIG_ARM_SMMU` 发放（seL4 `src/arch/arm/kernel/boot.c:161-162`）；
  4. 平台层：QEMU virt 无 SMMU 时可返回 `IllegalOperation`（与 seL4 平台不支持时一致），
     有 SMMU（TX2/自研平台）时由 `platform` 提供 `plat_smmu_*`；
  5. SMMUv3 作为**同一 SID/CB 对象模型**的后端实现（stream table 代替 SMMUv2 的 SMR/S2CR），
     不新增 ring-3 可见的第二种接口；VMM/驱动只看到 seL4 的 SID/CB capability。

---

## 3. RISC-V IOMMU

- **seL4 现状**：riscv 无任何 IOMMU 对象/invocation（只有 x86 `CONFIG_IOMMU`/VT-d，及 arm SMMU）。
- **easyos 现状**：`src/arch/riscv64/iommu.rs` 用 `stage2.rs` 的 Sv39x4 G-stage 格式做 DMA 域
  （context table per deviceid），接口只有内核内部 `create/map/unmap/attach_device/context_entry/
  platform_attach_at`，无 ABI 对象。
- **按 seL4 x86 IOMMU 语义补齐**：
  - 在 riscv ABI 增加 `IOSpace`/`IOPageTable` 等价对象（命名按 `riscv` 前缀，比如
  `OT_RISCV_IO_SPACE`/`OT_RISCV_IO_PAGE_TABLE`；`cap_type_word` 给 arch 奇数 tag）与
  `RISCV_PageMapIO`、`RISCV_IOPageTableMap/Unmap` 等 invocation，参数/权限/错误码照
  `src/arch/x86/object/iospace.c`（`decodeX86IOMapInvocation`：校验 frame 是 SmallPage、
  rights 掩码、已在映射则 `DeleteFirst`、无读写权限 `InvalidArgument`、未在映射 `FailedLookup`）；
  - 设备请求 ID 通过平台层从 DTB `riscv,iommu` 节点发现（easyos `acpi/riscv64.rs` 已有该名字），
    分配 IOSpace cap 给 VMM/驱动；
  - 内核只做页表与 context 表，硬件寄存器由平台层写（与 seL4 “hardware root/context entries
    programmed by platform layer” 一致）。

---

## 4. RISC-V AIA（APLIC/IMSIC）

- **seL4 现状**：riscv 中断控制器只有 PLIC（`sifive,plic`）+ CLINT（`sbi_*`），没有 AIA
  （APLIC/IMSIC）支持；`RISCVIRQIssueIRQHandlerTrigger` 的 `trigger` 字段已存在。
- **easyos 现状**：`src/arch/riscv64/plic.rs`（PLIC claim/complete/threshold）同样只支持 PLIC。
- **补齐方式**：平台层新增 AIA 驱动（`src/arch/riscv64/aia.rs` 或 platform），把 APLIC 的
  source→hart 路由和 IMSIC 的中断注入接入现有 `IRQHandler`/Notification 路径；**不新增对象类型、
  不改 invocation 语义**，`RISCVIRQIssueIRQHandlerTrigger` 的 edge/level 语义照 seL4 保留。
  这属于“seL4 没做过的平台支持”，不偏离语义。

---

## 5. RISC-V Sv48 / Tera page

- **seL4 现状**：`src/arch/riscv/config.cmake:8` 有 `KernelPTLevels`（2/3/4），
  `libsel4/sel4_arch_include/riscv64/.../objecttype.h` 有 `seL4_RISCV_Tera_Page`（bits 39，
  `CONFIG_PT_LEVELS>3` 时），`src/arch/riscv/object/objecttype.c:180-186/314-317` 有对应分支；
  但 `include/arch/riscv/arch/64/mode/hardware.h:110` 目前 `#error Only PT_LEVELS == 3 is
  supported`，即 4 级/Sv48 未实现。
- **easyos 现状**：riscv64 只有 Sv39 3 级（`src/arch/riscv64/paging.rs`）。
- **补齐方式**：若需要在 Sv48（4 级、56-bit VA/PADDR）或 1 TiB Tera page 上跑，按 seL4 的
  `PT_LEVELS` 配置语义把 `paging.rs` 的层级代码参数化，并在 `abi_consts.rs` 增加
  `OT_RISCV_TERA_PAGE`（条件 `PT_LEVELS > 3`）、`object/untyped.rs` 的 `object_size_bits`/
  `retype_one` 对应分支，大小/对齐照 `seL4_TeraPageBits=39` 与
  `src/arch/riscv/object/objecttype.c`；默认仍可 `PT_LEVELS=3`，ABI 条件生成方式与 seL4 一致。

---

## 6. RISC-V 硬件调试 API

- **seL4 现状**：`src/arch/riscv/config.cmake:93` `KernelHardwareDebugAPIUnsupported ON`，
  riscv 无 `CONFIG_HARDWARE_DEBUG_API`、无 `TCB_SetBreakpoint/GetBreakpoint/UnsetBreakpoint/
  ConfigureSingleStepping`、无 `DebugException` fault（对应 ARM/x86 的 `machine/debug.c`）。
- **easyos 现状**：`abi_invocation.rs` 已按“HARDWARE_DEBUG_API 开”的编号却无实现；riscv
  无断点/单步机制。
- **补齐方式**：按 seL4 的硬件调试语义（`DebugException` fault、`TCB_{Set,Get,Unset}Breakpoint`、
  `TCB_ConfigureSingleStepping`、重启后行为、错误码）在 riscv 用 debug trigger CSR
  （`tselect/tdata1/tdata2/tdata3`、`mcontrol` 的 `execute/store/load`/`action=breakpoint`）实现
  4 个断点 + 单步；`abi_invocation.rs` 的 debug label 按 seL4 条件生成（`CONFIG_HARDWARE_DEBUG_API`）
  纳入编号，与 x86/arm 同一语义，不引入私有接口。

---

## 7. x86 AMD-V（SVM/VMCB）

- **seL4 现状**：x86 虚拟化只有 Intel VT-x（`CONFIG_VTX`、`src/arch/x86/object/vcpu.c` 的
  VMX 实现）；无 AMD-V/SVM 支持（`src/arch/x86` 中无 `VMCB`/`vmrun` 代码，只有 CPU vendor 识别）。
- **easyos 现状**：`src/arch/x86_64/vmm.rs` 同样只有 VMX。
- **补齐方式**（若需在 AMD 主机上加速）：在**同一 VCPU 对象模型**下增加 `CONFIG_SVM` 后端：
  `VCPU_SetTCB`、寄存器读写（`VMCB` 字段/`VCPU_WriteRegisters` 等价）、`SYS_VM_ENTER`（`VMRUN`，
  `#VMEXIT` 退出后返回与 `vmenter.h` 同语义的 fault/notif 布局，退出原因映射到 SVM exit code）、
  NPT（嵌套页表）对象对齐 EPT 对象语义（`EPTPML4/PDPT/PD/PT` 对 NPT 页表复用，或按
  `CONFIG_SVM` 提供 `NPT*` 对象但拒绝“EPTP”命名），I/O bitmap/MSR bitmap 屏蔽、中断注入
  VMCB `int_ctl`。关键点：**ABI 语义（1=fault/0=notif、MR 布局、cap/invocation 类型）与
  Intel 分支一致**，仅后端指令不同；不引入私有 syscall。

---

## 8. ARM VHE / nested virtualization

- **seL4 现状**：`include/arch/arm/armv/armv8-a/64/armv/vcpu.h` 注明“seL4 implements the
  Armv8.0 non-VHE hyp extensions”，`HCR_EL2.E2H` 固定为 0；不支持 VHE，也不支持 nested
  virtualization（NV/NV1/NV2 置 0）。
- **easyos 现状**：`src/arch/aarch64/vmm.rs` 初始化 `HCR_EL2` 时默认带 `E2H(34)|RW(31)`。
- **补齐方式**：如需在 easyos 上跑 VHE 内核态（例如 guest Linux 使用 KVM/VHE）：
  - VHE 仍使用同一个 `VCPU` cap/invocation 族，`HCR_EL2.E2H` 作为 VCPU 状态的一部分由 VMM 经
    `VCPU_WriteReg`（或 seL4 的 VCPU 控制接口）配置；内核 `vmm.rs` 支持 `E2H=1` 的 host/guest
    切换（`VTCR_EL2`、`VTTBR_EL2`、EL2 寄存器重定向），语义上仍遵循 seL4 “kernel owns host
    state，guest 状态经 VCPU cap 操作”的分工；
  - nested virtualization 只是用户态 VMM 把 L2 的 VMX/SVM/H 扩展指令模拟给 L1，不要求内核
    新增对象；内核只需保证 `VCPU` 对象与 guest 异常/`hvc`/`smc` 退出语义可被 VMM 完整观察到。

---

## 9. RISC-V SMC / SBI 能力化

- **seL4 现状**：aarch64 有 `CONFIG_ALLOW_SMC_CALLS`、`smc_cap`、`ARMSMCCall`（
  `object-api-sel4-arch.xml:229`，`src/arch/arm/64/object/objecttype.c:95/120/303/524`）；
  riscv 完全没有对应物（riscv 无 SMC 指令；后台 SBI 通过 M-mode `ecall` 完成，seL4 riscv 跑在
  S-mode + OpenSBI，runs `sbi_*` 由内核自己调）。
- **easyos 现状**：riscv 在 M-mode 直接管 CLINT（`sbi.rs` 只是探测固件），没有用户态 SBI 能力。
- **补齐方式**：若以后 easyos riscv 改为 S-mode 启动（OpenSBI 提供 M-mode 服务）并需要把
  部分 SBI 调用授权给 guest/用户态 VMM：按 seL4 aarch64 `smc_cap` 的语义（一个可授予、可带
  badge 的能力，invocation `SMCCall` 传参 x0..x7 返回 x0..x7）增加 riscv `SBICall` 能力对象；
  **不提供无能力检查的裸 `ecall` 透传**。

---

## 10. RISC-V cache 维护 invocation

- **seL4 现状**：x86/aarch64 都有 `Page_*Clean/Invalidate/Unify`、`VSpace_*` cache 维护
  invocation；riscv `object-api-arch.xml` 无任何 cache 维护 invocation（riscv 只有 `fence`/
  `fence.i`，内核在用户态写入代码后用 `fence.i` 同步）。
- **easyos 现状**：`src/arch/riscv64/user.rs` 在 ELF 加载后执行 `fence.i`；无 `CLEAN/INVALIDATE`
  类 invocation，`decode_vspace_invocation` 对 riscv 返回 `IllegalOperation`。
- **补齐方式**：如需要 seL4 等价的 cache 维护能力（支持自修改代码 / DMA 一致性）：按 seL4
  aarch64 `ARMVSpaceClean_Data / Invalidate_Data / CleanInvalidate_Data / Unify_Instruction`
  以及 `ARMPage*` 的语义补 `RISCV*Clean/Invalidate` invocation（底层用 `fence`/`fence.i`，
  范围校验照 aarch64 的 `end<=start`/`end>USER_TOP` 错误码），并在 `abi_invocation.rs` 的
  riscv 段条件编号。由于 seL4 目前 riscv 没有这些 label，**要么先在上游 seL4 增加同名
  label 再同步**（首选），要么在 easyos 文档标注为“arch 扩展、不改变既有退出/错误语义”。

---

## 11. BootInfo 平台信息 chunk（seL4 未覆盖的平台数据）

- **seL4 现状**：`libsel4/include/sel4/bootinfo_types.h` 的 `seL4_BootInfoID` 只有
  `PADDING/X86_VBE/X86_MBMMAP/X86_ACPI_RSDP/X86_FRAMEBUFFER/X86_TSC_FREQ/FDT`；riscv/arm
  的 `FDT` 已覆盖，但 x86 的完整 e820 内存图（多段）与 DMAR 表副本没有独立 chunk；平台注册
  chunk 的机制是“全局 ID 命名空间 + `extraLen`/`extraBIPages`”。
- **easyos 现状**：x86 已写 `ACPI_RSDP(3)` + `TSC_FREQ(5)` + 自定义 `EASY_BOOTINFO_PAYLOAD
  (0x1000)`；arm/riscv 写 `FDT(6)`（`a4086b7b` 已改为多页 extra BI + 完整 FDT）。
- **补齐方式**：按 seL4 的机制补平台级信息（例如把 `pmm` 的可用物理内存区间表以 `X86_MBMMAP`
  或新平台 ID 发给 root task；把 ACPI DMAR/IOMMU topology 作为平台 chunk 发给 VMM），
  **只增加平台 chunk ID，不改 `seL4_BootInfo` 基础布局与 `untypedList` 末尾约定**；
  ID 选择按 seL4 全局命名空间约定（新 ID 在 `seL4_BootInfoID` 末尾或平台段编号，避免与
  上游冲突）。

---

## 12. 不应列入本清单的“easyos 私有扩展”

对照 `docs/sel4-vs-easyos-comparison.md`，以下虽然也是 seL4 没有的东西，但它们**改变/绕过了
seL4 语义**，不属于本清单，应按审计文档改回 seL4：

- `SYS_INVOKE`（单入口 `a0 = slot | method<<32`）→ 应使用 seL4 的 seL4 生成的分类型 syscall；
- `SYS_SLEEP`、`SYS_EXIT`、`SYS_WAIT`、`SYS_SELF`、`SYS_LOG`、`SYS_CONSOLE_PUT` → seL4 用
  timer/notification、TCB 生命周期、DebugPutChar，应移除或映射到 seL4 机制；
- `SharedPage`/`SharedRegion`/`Device` 对象、`UNTYPED_M_SPLIT`、`CNODE_SET_SIZE/GUARD` 等
  easyos 自定义对象/方法 → 应使用 seL4 的 Frame/Untyped/CNode invocation；
- 旧 `vmm_rs` 的 `VCPU_CREATE/VCPU_RUN/VCPU_EXITINFO/VCPU_CAPMSR/...` invoke 接口（旧 easyrt）→
  riscv/x86 统一到 seL4 `VCPU_*` cap invocation + `SYS_VM_ENTER`。

---

## 13. 实施顺序（只列 seL4 缺失项）

1. **P0**：§1 riscv 虚拟化（VCPU 对象/cap/invocation + G-stage 对象 + `SYS_VM_ENTER`）——当前
   `vmm.rs/stage2.rs` 有机制但 ABI 不可用，是“机制闲置”状态；补完后加 VS-mode guest ktest。
2. **P1**：§2 ARM SMMU（SID/CB 对象与 invocation，QEMU virt 返回 IllegalOperation、真实平台
   走 SMMUv2/v3）；§3 riscv IOMMU（IOSpace/IoPageTable + `PageMapIO`）。
3. **P2**：§5 riscv Sv48/Tera；§4 riscv AIA；§8 ARM VHE；§11 BootInfo 平台 chunk。
4. **P3**：§6 riscv hardware debug API；§7 AMD-V；§9 riscv SMC/SBI cap；§10 riscv cache
   维护 invocation。

每个补充项：对象/能力/错误码/退出语义必须与 seL4 同名对象一致；ABI 编号采用 seL4 条件生成
方式（或在 seL4 上游先加同 label 再同步）；三架构 ktest 不回归；并在
`docs/sel4-vs-easyos-comparison.md` 把它们标注为“seL4 缺失→easyos 按 seL4 语义补充”而不是
“easyos 私有扩展”。
