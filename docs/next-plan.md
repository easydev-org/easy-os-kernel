# 后续计划（seL4 对齐之后的工程化与 ABI 收敛）

本文档是 `docs/sel4-align.md` 之后的后续计划：机制/授权模型对齐已基本完成
（x86_64 ktest 956 PASS / aarch64 822-867 PASS / riscv64 865 PASS），接下来的
重点是**代码质量、结构、ABI 语义补齐与跨仓库收尾**。

> 约定：每个阶段都有可验证的验收标准（`ktest` / CI / 文档检查），
> 内核改动只在内核仓库，easyrt 在 easyrt 仓库，server 在 servers 仓库。

---

## 0. 当前基线（2026-12-22）

| 项 | 状态 |
|---|---|
| kernel 分支 `sel4-align` | HEAD `118a245`，40 个特性提交，ktest 全绿 |
| easyrt 分支 `sel4-align` | HEAD `e9e12a7`，CI run 51088063206 绿 |
| servers | 未适配（见 issue #27 与第 5 节） |
| 规模 | `src` 约 27,300 行；`syscall.rs` 3,948 行（`op()` 2,978 行/175 臂） |
| 告警 | 596 条（272 unnecessary unsafe / 49 fn-item cast / 21 static_mut_refs） |
| 全局状态 | 150 处 `static mut`；`unsafe` 1,019 处 |
| 文档 | `docs/KERNEL-ABI.md` 仍含 `0xffff_ffff`/`UNTYPED_CREATE` 等 7 处旧内容；`docs/sel4-align.md` Remaining 段有过期项 |

---

## 阶段 1：清理与一致性（低风险，1-2 天）

目标：消除死代码、编号碰撞和文档漂移，为后续重构打底。

- [ ] **死代码清理**
  - 删除 `src/syscall.rs` 中无引用的 `INVOKE_ROOT`（保留 ktest 里本地常量用于
    “魔法槽被拒”测试）；
  - 删除 `UNTYPED_M_CREATE` 常量、`OP_UNTYPED_CREATE` 分支及 `object::create_untyped`
    的不可达路径（保留 `untyped_split`/`retype`）；
  - 删除 `TCB_M_CONFIGURE` 的重复匹配臂（`syscall.rs:816-817`）。
- [ ] **Root / Tcb-cap 方法号去碰撞**
  - 当前 16..25 共 10 个编号在 Root 方法（`TCB_M_THREAD_CREATE` 等）与
    Tcb-cap 方法（`TCB_M_CAP_KILL` 等）间复用；
  - 方案：Root 方法号统一移到 100+ 段（或引入 `ROOT_M_*` 命名空间常量），
    同步 `easyrt` 常量、`tests/abi_check.py`、`ktest`、`docs/KERNEL-ABI.md`。
- [ ] **文档同步**
  - `docs/KERNEL-ABI.md`：Root 槽 1、bootinfo 布局、删除 `0xffff_ffff` /
    `UNTYPED_CREATE`、更新 Root 方法表编号（61/62/63/…）、补
    `SCHED_DOMAIN_SCHEDULE`/`SET_DOMAIN`/`GET_DOMAIN`/`SET_MCP`/`GET_MCP`/
    `IRQ_GET`/`VCPU_SET_EPT`/`VCPU_GET_EPT`/`IOMMU_*`/`PT_*`/`VSPACE_M_PT_*`；
  - `docs/sel4-align.md`：删除 Remaining 段中已完成项，只保留真实剩余
    （ACPI IORT 硬件验证、平台 IOMMU 实机、easyrt/server 迁移）。
- [ ] **告警收敛第一批**
  - 修 `unnecessary unsafe`、函数项转整数、`unreachable pattern`；
  - 在 `src/main.rs` 加 `#![deny(static_mut_refs)]` 前先列出 21 处清单，
    分批改 `&raw const`/`&raw mut` 或 `UnsafeCell` 包装。
- 验收：`ktest` 三架构仍全绿；`cargo build`（rustc）告警降到 <100；
  `docs/KERNEL-ABI.md` 中无 `0xffff_ffff`/`UNTYPED_CREATE`。

---

## 阶段 2：结构化错误码（ABI 收敛，已完成）

目标：从“所有失败都是 `u64::MAX`”升级为可区分的错误模型，同时保持 ABI 简单。

- [x] 设计：失败返回值为带标签的错误字：高 32 位 `ERR_TAG = 0xE000_0000`，
  低 32 位为错误码；成功返回值无标签。旧 `u64::MAX` 失败语义与
  `SYS_CALL_STATUS` 一并删除（`u64::MAX` 仅保留为输入哨兵：可选 cap、
  “任意 id”、“清除绑定”）。
- [x] 错误枚举（`src/error.rs`，对齐 seL4）：`ERR_INVALID_ARGUMENT`、
  `ERR_INVALID_CAPABILITY`、`ERR_MISSING_CAPABILITY`、`ERR_FAILED_LOOKUP`、
  `ERR_RANGE_ERROR`、`ERR_ALIGNMENT_ERROR`、`ERR_OUT_OF_MEMORY`、
  `ERR_TRUNCATED`、`ERR_NOT_SUPPORTED`、`ERR_REVOKED`、`ERR_TIMEOUT`、
  `ERR_PEER_DIED`、`ERR_INVALID_STATE`、`ERR_DELETE_FIRST`。
- [x] 内核在 `syscall.rs`/`sched` 的失败路径返回对应错误；Call 超时/对端死亡
  直接返回 `ERR_TIMEOUT` / `ERR_PEER_DIED`；`SYS_WAIT` 等直接透传错误字。
- [x] easyrt 增加 `error` 模块（`is_err`、`last_error()`、`err_code()` 及
  全部 `ERR_*`/`EC_*` 常量），base-linux 后端同步；`abi_check.py` 校验错误常量。
- [x] ktest：新增 `errno_*` 断言（无效 cap / 缺权限 / 失败查找 / 范围 / 对齐 /
  OOM 槽占用 / 非法状态 / 撤销）；`tests/errno_abi.rs` 覆盖 easyrt 侧。
- 验收：三架构 ktest 通过（x86_64 973、aarch64 839、riscv64 882），
  easyrt base-linux 9/9 + ABI 检查通过。

---

## 阶段 3：模块化重构（结构性，1-2 周）

目标：把巨型单文件分发拆成可维护的对象模块，贴近 seL4 的“薄 API 层 + 每对象
invocation”。

- [x] **拆分 `src/syscall.rs`**
  - 保留 `dispatch()`（核心 syscall 分派）与 `invoke()`（`(kind, method)` 路由）；
  - 将 `op()` 的 175 个臂按对象移到 `src/invoke/{ipc,cap,cnode,tcb,vspace,
    frame,untyped,sched,irq,vcpu,ept,iommu,pagetable,device,region}.rs`；
  - 每个模块只暴露 `pub fn dispatch(tid, slot, a1..a4) -> u64`。
- [x] **拆分 `src/object.rs`**（3,129 行）
  - `object/table.rs`（Entry/OBJS/ubits/rframes/epq 等表管理）
  - `object/untyped.rs`（retype/split/revoke）
  - `object/frame.rs` / `object/vspace.rs` / `object/tcb.rs` / `object/irq.rs`
    / `object/notify.rs` / `object/cnode.rs` / `object/virt.rs`（Vcpu/Ept/Iommu/PageTable）
- [x] **拆分 `src/sched.rs` + `src/sched/ipc_block.rs`**
  - 调度器（runqueue/domain/switch/shootdown）与 IPC（endpoint/notification/reply）分离，
    每块不超过 ~1,000 行。
- [x] **架构层收敛（第一轮）**
  - 抽公共启动骨架（`arch/aarch64/main.rs` 与 `riscv64/main.rs` 约 537 行重复 diff）；
  - 把共享核心里的 36 处 `cfg(target_arch)` 与 x86 专属调用
    （`paging::read_cr3/flush_current_tlb/map_mmio_user_rw`、`cpu::PCID_ENABLED/XSAVE_ENABLED`）
    收进 `Arch` trait 或 `arch/interface.rs`。
- [x] **ktest 拆分**：把 4,604 行单文件拆为 `ktest/src/tests/*.rs`（按对象/子系统），
  保持输出格式与现有 1,031 个 check 不变。
- 验收：三架构 ktest 通过数不下降；`syscall.rs` < 600 行；`op()` 巨型函数消失；
  `cargo build` 告警清零（或 <20）。

---

## 阶段 4：并发/一致性增强（3-5 天）

- [x] **domain 调度 per-core**：`SCHED_DOMAIN` 与 `DOMAIN_SCHEDULE_IDX` 改为每核数组，
  每个核心在自己的 timer tick 推进共享 schedule；`set_domain_schedule` 初始化全部核心。
- [x] **revoke 性能**：`revoke_cap_subtree` 改为单次扫描建 parent->child 边表 + BFS，
  不再做全表不动点重复扫描。
- [x] **`OP_CAP_FIND` 覆盖全部 kind**（0..=18：endpoint/sharedpage/frame/region/notif/device/
  untyped/tcb/sc/vspace/vcpu/reply/cnode/irq/ept/iommu/pagetable/root/clockpage），ktest 覆盖新增 kind。
- [x] **静态状态治理**：把 `static mut` 收敛到 `SyncCell<T>`/`UnsafeCell`/原子类型，
  136 处声明全部清除（0 处）。各 cell 标注锁/中断假设：BKL（对象表/能力/IOMMU）、
  SCHED（任务表/运行队列/域调度）、PMM LOCK（位图/内核池）、HEAP_LOCK（堆）、
  VSPACE_LOCK（TLB 代/PCID）、EXIT_LOCK（退出记录）、per-core 归属（CUR_BY_CORE/
  IDLE_*/RQ/DOMAIN_*）或“初始化后只读”（RAM_TOP/CLOCK_*/BOOT_UNTYPED_*/拓扑缓存）。
- [ ] 验收：新增 SMP domain / revoke 性能 / cap_find kind 覆盖 ktest。

---

## 阶段 5：seL4 语义缺口补齐（按用户态影响排序）

1. [x] **每线程 CSpace root**：CNode 支持 guard/depth（`CNODE_M_SET_GUARD`）并可设为任务的
   CSpace root；`TCB_SetSpace` 同时设置 VSpace 与 CSpace（a3 = CNode cap slot，`u64::MAX`
   保持、0 清回内联表）；带 guard 的 CNode 作为 CSpace root 时按 32 位槽字解码
   （`CapTable::decode_slot`/`sched::cs_slot`）。`CNode_Mint/Copy` 已有目标 CNode+slot。
2. [x] **Notification badge**：Notification 对象累加发送方 cap 的 badge（`NOTIFY` 用
   `notify_bits_badged`，`WAIT_NOTIFY` 通过 a1 非零 badge out 指针交付并清零）；
   easyrt 暴露 `wait_notify_badge`，base-linux 同步实现。
3. [x] **Root 能力细分**：Root 方法按 rights 检查（只读查询需 READ，其余需 WRITE；只读派生
   Root cap 只能查询），`may_control` 的 parentage 旁路改为显式兼容开关
   （Root 方法 `TCB_M_PARENT_COMPAT` = 79，默认开启；easyrt `set_parent_compat`）。
4. [x] **Untyped_Retype 目标**：新增 `UNTYPED_M_RETYPE_INTO`（14），用户指针 u64[6]:
   `[offset, type, fsize, count, dst_cnode_cap_slot, dst_offset]`，支持目标 CNode、
   显式目标槽、连续空槽预留、占用槽返回 `ERR_DELETE_FIRST`、未对齐 offset 返回
   `ERR_ALIGNMENT_ERROR`。
5. [x] **aarch64/riscv64 隔离**：aarch64 在 FEAT_PAN CPU 上开启 `SCTLR_EL1.PAN` + `SPAN=0`
   （`entry.rs` `mmu_on_root`）；riscv64 S-mode/PMP/SBI 边界写入
   `docs/sel4-align.md` Stage 5 段。
6. [x] 验收：新增 ktest `cspace_*`/`retype_into_*`/`notif_badge_*`/`root_ro_*`/
   `parent_compat_*`；easyrt `stage5` base-linux 回归 + `abi_check.py` 同步；文档更新。

---

## 阶段 6：跨仓库收尾（依赖外部仓库，跟踪 issue #27）

- [ ] kernel `sel4-align` 合并到 main；easyrt `sel4-align` 合并到 main，
  去掉 CI 中 `ref: sel4-align`。
- [ ] easyrt 后续补齐：EPT/IOMMU/PageTable/vcpu_set_ept 封装、
  `create_task_in_vspace` 授 untyped、base-linux kind 映射（Clock/Root/Untyped）。
- [ ] `easy-os-servers` 适配：`init_rs` 槽位与 untyped 内存、`vmm_rs`/
  `easyemu_vmm_rs` EPT 对象迁移、`zonemgr_rs` untyped 化。
- [ ] `easy-os-cube` / `unixulator` / `easy-os-userland` 依赖升级与回归。
- [ ] issue #22 linuxserver 复测并关闭；issue #27 逐项勾选关闭。

---

## 里程碑与顺序

```
阶段1 清理/文档/警告  ──> 阶段2 错误码 ──> 阶段3 模块化重构 ──> 阶段4 并发增强
                                                        │
                                                        └──> 阶段5 seL4 语义补齐
阶段6 跨仓库收尾（与阶段1-5 并行，独立仓库）
```

| 里程碑 | 内容 | 验收 |
|---|---|---|
| M1 | 阶段1 完成 | ktest 全绿，告警 <100，文档无旧 ABI |
| M2 | 阶段2 完成 | errno_* ktest 通过，easyrt `last_error()` |
| M3 | 阶段3 完成 | `syscall.rs` <600 行，ktest 拆模块，三架构全绿 |
| M4 | 阶段4 完成 | SMP domain/revoke/cap_find 测试通过 |
| M5 | 阶段5 完成 | 每线程 CSpace、notification badge、Root 细分等 ktest 通过 |
| M6 | 阶段6 完成 | servers/cube/unixulator 回归通过，issue #22/#27 关闭 |

## 风险与注意事项

- 阶段 1 的方法号重排是 **ABI 破坏性改动**：必须与 easyrt/ktest/servers 同步，
  建议在 `sel4-align` 合并 main 之前一次完成。
- 阶段 3 的拆分只移动代码不改语义，必须保持 ktest 的 check 名字与数量不变，
  便于回归对比。
- 阶段 5 的 Root 细分会影响 `easyrt::inv_root` 与所有 root 调用点，需要与
  easyrt 仓库协同（easyrt 目前从 bootinfo `[5]` 读 Root 槽位）。
- 硬件相关项（SMMUv3 实机、ACPI IORT、aarch64 PAN）在 QEMU 上只能部分验证，
  需在文档中标注验证边界。
