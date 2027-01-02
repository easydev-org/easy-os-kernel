//! ktest harness: seL4 ABI constants, syscall wrappers, helpers and test state.

#![allow(dead_code)]

// ---- seL4 error codes (seL4_Error) ----
pub(crate) const SE_NO_ERROR: u64 = 0;
pub(crate) const SE_INVALID_ARGUMENT: u64 = 1;
pub(crate) const SE_INVALID_CAPABILITY: u64 = 2;
pub(crate) const SE_ILLEGAL_OPERATION: u64 = 3;
pub(crate) const SE_RANGE_ERROR: u64 = 4;
pub(crate) const SE_ALIGNMENT_ERROR: u64 = 5;
pub(crate) const SE_FAILED_LOOKUP: u64 = 6;
pub(crate) const SE_TRUNCATED_MESSAGE: u64 = 7;
pub(crate) const SE_DELETE_FIRST: u64 = 8;
pub(crate) const SE_REVOKE_FIRST: u64 = 9;
pub(crate) const SE_NOT_ENOUGH_MEMORY: u64 = 10;

// ---- seL4 syscall numbers (MCS API, negative) ----
pub(crate) const SYS_CALL: i64 = -1;
pub(crate) const SYS_REPLY_RECV: i64 = -2;
pub(crate) const SYS_NBSEND_RECV: i64 = -3;
pub(crate) const SYS_NBSEND_WAIT: i64 = -4;
pub(crate) const SYS_SEND: i64 = -5;
pub(crate) const SYS_NBSEND: i64 = -6;
pub(crate) const SYS_RECV: i64 = -7;
pub(crate) const SYS_NB_RECV: i64 = -8;
pub(crate) const SYS_WAIT: i64 = -9;
pub(crate) const SYS_NB_WAIT: i64 = -10;
pub(crate) const SYS_YIELD: i64 = -11;
pub(crate) const SYS_DEBUG_PUT_CHAR: i64 = -12;
pub(crate) const SYS_DEBUG_HALT: i64 = -14;
pub(crate) const SYS_DEBUG_CAP_IDENTIFY: i64 = -15;
pub(crate) const SYS_DEBUG_GET_THREAD_AFFINITY: i64 = -19;
pub(crate) const SYS_DEBUG_DUMP_SCHEDULER: i64 = -13;
pub(crate) const SYS_DEBUG_SNAPSHOT: i64 = -16;
pub(crate) const SYS_DEBUG_NAME_THREAD: i64 = -17;
pub(crate) const SYS_SET_TLS_BASE: i64 = -33;
pub(crate) const SYS_BENCHMARK_FLUSH_CACHES: i64 = -21;
pub(crate) const SYS_BENCHMARK_RESET_LOG: i64 = -22;
pub(crate) const SYS_BENCHMARK_FINALIZE_LOG: i64 = -23;
pub(crate) const SYS_BENCHMARK_SET_LOG_BUFFER: i64 = -24;
pub(crate) const SYS_BENCHMARK_NULL_SYSCALL: i64 = -25;

// ---- invocation labels (seL4 XML, MCS/SMP/VTX/IOMMU) ----
pub(crate) const TCB_FLAG_FPU_DISABLED: u64 = 0x1;
pub(crate) const INV_INVALID: u32 = 0;
pub(crate) const INV_UNTYPEDRETYPE: u32 = 1;
pub(crate) const INV_TCBREADREGISTERS: u32 = 2;
pub(crate) const INV_TCBWRITEREGISTERS: u32 = 3;
pub(crate) const INV_TCBCOPYREGISTERS: u32 = 4;
pub(crate) const INV_TCBCONFIGURE: u32 = 5;
pub(crate) const INV_TCBSETPRIORITY: u32 = 6;
pub(crate) const INV_TCBSETMCPRIORITY: u32 = 7;
pub(crate) const INV_TCBSETSCHEDPARAMS: u32 = 8;
pub(crate) const INV_TCBSETTIMEOUTENDPOINT: u32 = 9;
pub(crate) const INV_TCBSETIPCBUFFER: u32 = 10;
pub(crate) const INV_TCBSETSPACE: u32 = 11;
pub(crate) const INV_TCBSUSPEND: u32 = 12;
pub(crate) const INV_TCBRESUME: u32 = 13;
pub(crate) const INV_TCBBINDNOTIFICATION: u32 = 14;
pub(crate) const INV_TCBUNBINDNOTIFICATION: u32 = 15;
pub(crate) const INV_TCBSETTLSBASE: u32 = 16;
pub(crate) const INV_TCBSETFLAGS: u32 = 17;
pub(crate) const INV_CNODEREVOKE: u32 = 18;
pub(crate) const INV_CNODEDELETE: u32 = 19;
pub(crate) const INV_CNODECANCELBADGEDSENDS: u32 = 20;
pub(crate) const INV_CNODECOPY: u32 = 21;
pub(crate) const INV_CNODEMINT: u32 = 22;
pub(crate) const INV_CNODEMOVE: u32 = 23;
pub(crate) const INV_CNODEMUTATE: u32 = 24;
pub(crate) const INV_CNODEROTATE: u32 = 25;
pub(crate) const INV_IRQISSUEIRQHANDLER: u32 = 26;
pub(crate) const INV_IRQACKIRQ: u32 = 27;
pub(crate) const INV_IRQSETIRQHANDLER: u32 = 28;
pub(crate) const INV_IRQCLEARIRQHANDLER: u32 = 29;
pub(crate) const INV_DOMAINSETSET: u32 = 30;
pub(crate) const INV_DOMAINSCHEDULECONFIGURE: u32 = 31;
pub(crate) const INV_DOMAINSCHEDULESETSTART: u32 = 32;
pub(crate) const INV_SCHEDCONTROLCONFIGUREFLAGS: u32 = 33;
pub(crate) const INV_SCHEDCONTEXTBIND: u32 = 34;
pub(crate) const INV_SCHEDCONTEXTUNBIND: u32 = 35;
pub(crate) const INV_SCHEDCONTEXTUNBINDOBJECT: u32 = 36;
pub(crate) const INV_SCHEDCONTEXTCONSUMED: u32 = 37;
pub(crate) const INV_SCHEDCONTEXTYIELDTO: u32 = 38;

#[cfg(target_arch = "x86_64")]
pub(crate) mod al {
    pub const X86_PDPT_MAP: u32 = 39;
    pub const X86_PDPT_UNMAP: u32 = 40;
    pub const X86_VCPU_READ_MSR: u32 = 41;
    pub const X86_VCPU_WRITE_MSR: u32 = 42;
    pub const X86_PAGE_DIRECTORY_MAP: u32 = 43;
    pub const X86_PAGE_DIRECTORY_UNMAP: u32 = 44;
    pub const X86_PAGE_TABLE_MAP: u32 = 45;
    pub const X86_PAGE_TABLE_UNMAP: u32 = 46;
    pub const X86_IOPAGETABLE_MAP: u32 = 47;
    pub const X86_IOPAGETABLE_UNMAP: u32 = 48;
    pub const X86_PAGE_MAP: u32 = 49;
    pub const X86_PAGE_UNMAP: u32 = 50;
    pub const X86_PAGE_MAP_IO: u32 = 51;
    pub const X86_PAGE_GET_ADDRESS: u32 = 52;
    pub const X86_PAGE_MAP_EPT: u32 = 53;
    pub const X86_ASID_CONTROL_MAKE_POOL: u32 = 54;
    pub const X86_ASID_POOL_ASSIGN: u32 = 55;
    pub const ASID_POOL_ASSIGN: u32 = X86_ASID_POOL_ASSIGN;
    pub const X86_IOPORT_CONTROL_ISSUE: u32 = 56;
    pub const X86_IOPORT_IN8: u32 = 57;
    pub const X86_IOPORT_OUT8: u32 = 60;
    pub const X86_TCB_SET_EPT_ROOT: u32 = 65;
    pub const X86_VCPU_SET_TCB: u32 = 66;
    pub const X86_VCPU_READ_VMCS: u32 = 67;
    pub const X86_VCPU_WRITE_VMCS: u32 = 68;
    pub const X86_VCPU_ENABLE_IOPORT: u32 = 69;
    pub const X86_VCPU_DISABLE_IOPORT: u32 = 70;
    pub const X86_VCPU_WRITE_REGISTERS: u32 = 71;
    pub const X86_EPTPDPT_MAP: u32 = 72;
    pub const X86_EPTPDPT_UNMAP: u32 = 73;
    pub const X86_EPTPD_MAP: u32 = 74;
    pub const X86_EPTPD_UNMAP: u32 = 75;
    pub const X86_EPTPT_MAP: u32 = 76;
    pub const X86_EPTPT_UNMAP: u32 = 77;
}
#[cfg(target_arch = "aarch64")]
pub(crate) mod al {
    pub const ARM_VSPACE_CLEAN_DATA: u32 = 39;
    pub const ARM_PAGE_TABLE_MAP: u32 = 44;
    pub const ARM_PAGE_TABLE_UNMAP: u32 = 45;
    pub const ARM_PAGE_MAP: u32 = 46;
    pub const ARM_PAGE_UNMAP: u32 = 47;
    pub const ARM_VSPACE_INVALIDATE_DATA: u32 = 40;
    pub const ARM_PAGE_CLEAN_DATA: u32 = 48;
    pub const ARM_PAGE_GET_ADDRESS: u32 = 52;
    pub const ARM_ASID_CONTROL_MAKE_POOL: u32 = 53;
    pub const ARM_ASID_POOL_ASSIGN: u32 = 54;
    pub const ARM_VCPU_SET_TCB: u32 = 55;
    pub const ARM_VCPU_INJECT_IRQ: u32 = 56;
    pub const ARM_VCPU_READ_REG: u32 = 57;
    pub const ARM_VCPU_WRITE_REG: u32 = 58;
    pub const ARM_VCPU_ACK_VPPI: u32 = 59;
    pub const ARM_IRQ_ISSUE_TRIGGER: u32 = 60;
    pub const ARM_IRQ_ISSUE_TRIGGER_CORE: u32 = 61;
    /// easyos aarch64 extension: bind a stage-2 root (OT_ARM_STAGE2 cap) to
    /// the TCB's VCPU (x86_64 seL4 has the same label for the EPT PML4).
    pub const ARM_TCB_SET_EPT_ROOT: u32 = 65;
    pub const ASID_POOL_ASSIGN: u32 = ARM_ASID_POOL_ASSIGN;
    pub const ARM_VCPU: u64 = 12;
    pub const ARM_PAGE_TABLE: u64 = 11;
    pub const ARM_SMALL_PAGE: u64 = 9;
    /// easyos aarch64 stage-2 root object type (the EPT PML4 analogue).
    pub const ARM_STAGE2: u64 = 13;
}
#[cfg(target_arch = "riscv64")]
pub(crate) mod al {
    pub const RISCV_PAGE_TABLE_MAP: u32 = 39;
    pub const RISCV_PAGE_TABLE_UNMAP: u32 = 40;
    pub const RISCV_PAGE_MAP: u32 = 41;
    pub const RISCV_PAGE_UNMAP: u32 = 42;
    pub const RISCV_PAGE_GET_ADDRESS: u32 = 43;
    pub const RISCV_ASID_CONTROL_MAKE_POOL: u32 = 44;
    pub const RISCV_ASID_POOL_ASSIGN: u32 = 45;
    pub const RISCV_IRQ_ISSUE_TRIGGER: u32 = 46;
    pub const ASID_POOL_ASSIGN: u32 = RISCV_ASID_POOL_ASSIGN;
}

// ---- object types ----
pub(crate) const OT_UNTYPED: u64 = 0;
pub(crate) const OT_TCB: u64 = 1;
pub(crate) const OT_ENDPOINT: u64 = 2;
pub(crate) const OT_NOTIFICATION: u64 = 3;
pub(crate) const OT_CAP_TABLE: u64 = 4;
pub(crate) const OT_SCHED_CONTEXT: u64 = 5;
pub(crate) const OT_REPLY: u64 = 6;
#[cfg(target_arch = "x86_64")]
pub(crate) const OT_PAGE: u64 = 10;
#[cfg(target_arch = "x86_64")]
pub(crate) const OT_X86_PDPT: u64 = 7;
#[cfg(target_arch = "x86_64")]
pub(crate) const OT_LARGE_PAGE: u64 = 11;
#[cfg(target_arch = "x86_64")]
pub(crate) const OT_PAGE_TABLE: u64 = 12;
#[cfg(target_arch = "x86_64")]
pub(crate) const OT_PAGE_DIRECTORY: u64 = 13;
#[cfg(target_arch = "x86_64")]
pub(crate) const OT_HUGE_PAGE: u64 = 9;
#[cfg(target_arch = "x86_64")]
pub(crate) const OT_VSPACE: u64 = 8;
#[cfg(target_arch = "x86_64")]
pub(crate) const OT_X86_VCPU: u64 = 15;
#[cfg(target_arch = "x86_64")]
pub(crate) const OT_X86_EPT_PML4: u64 = 16;
#[cfg(target_arch = "x86_64")]
pub(crate) const OT_X86_IO_PAGE_TABLE: u64 = 14;
#[cfg(target_arch = "x86_64")]
pub(crate) const OT_X86_EPT_PDPT: u64 = 17;
#[cfg(target_arch = "x86_64")]
pub(crate) const OT_X86_EPT_PD: u64 = 18;
#[cfg(target_arch = "x86_64")]
pub(crate) const OT_X86_EPT_PT: u64 = 19;
#[cfg(target_arch = "aarch64")]
pub(crate) const OT_PAGE: u64 = 9;
#[cfg(target_arch = "aarch64")]
pub(crate) const OT_LARGE_PAGE: u64 = 10;
#[cfg(target_arch = "aarch64")]
pub(crate) const OT_PAGE_TABLE: u64 = 11;
#[cfg(target_arch = "aarch64")]
pub(crate) const OT_HUGE_PAGE: u64 = 7;
#[cfg(target_arch = "aarch64")]
pub(crate) const OT_VSPACE: u64 = 8;
#[cfg(target_arch = "riscv64")]
pub(crate) const OT_PAGE: u64 = 8;
#[cfg(target_arch = "riscv64")]
pub(crate) const OT_LARGE_PAGE: u64 = 9;
#[cfg(target_arch = "riscv64")]
pub(crate) const OT_PAGE_TABLE: u64 = 10;
#[cfg(target_arch = "riscv64")]
pub(crate) const OT_HUGE_PAGE: u64 = 7;
#[cfg(target_arch = "riscv64")]
pub(crate) const OT_VSPACE: u64 = 10;

// ---- capability rights (seL4_CapRights bits) ----
pub(crate) const R_WRITE: u64 = 1 << 0;
pub(crate) const R_READ: u64 = 1 << 1;
pub(crate) const R_GRANT: u64 = 1 << 2;
pub(crate) const R_GRANT_REPLY: u64 = 1 << 3;
pub(crate) const R_SEND: u64 = R_WRITE;
pub(crate) const R_RECV: u64 = R_READ;
pub(crate) const R_READWRITE: u64 = R_READ | R_WRITE;
pub(crate) const ALL_RIGHTS: u64 = 0b1111;

pub(crate) const FRAME_SIZE_4K: u64 = 4096;
pub(crate) const FRAME_SIZE_2M: u64 = 0x20_0000;

// ---- initial CSpace slots (seL4_RootCNodeCapSlots) ----
pub(crate) const CAP_NULL: u64 = 0;
pub(crate) const CAP_INIT_THREAD_TCB: u64 = 1;
pub(crate) const CAP_INIT_THREAD_CNODE: u64 = 2;
pub(crate) const CAP_INIT_THREAD_VSPACE: u64 = 3;
pub(crate) const CAP_IRQ_CONTROL: u64 = 4;
pub(crate) const CAP_ASID_CONTROL: u64 = 5;
pub(crate) const CAP_INIT_THREAD_ASID_POOL: u64 = 6;
pub(crate) const CAP_IO_PORT_CONTROL: u64 = 7;
pub(crate) const CAP_IO_SPACE: u64 = 8;
pub(crate) const CAP_BOOTINFO_FRAME: u64 = 9;
pub(crate) const CAP_INIT_THREAD_IPCBUFFER: u64 = 10;
pub(crate) const CAP_DOMAIN: u64 = 11;
pub(crate) const CAP_SMMU_SID_CONTROL: u64 = 12;
pub(crate) const CAP_SMMU_CB_CONTROL: u64 = 13;
pub(crate) const CAP_INIT_THREAD_SC: u64 = 14;
pub(crate) const CAP_SMC: u64 = 15;
pub(crate) const NUM_INITIAL_CAPS: u64 = 16;

pub(crate) const SELF_TCB: u64 = CAP_INIT_THREAD_TCB;
pub(crate) const SELF_CNODE: u64 = CAP_INIT_THREAD_CNODE;
pub(crate) const SELF_VSPACE: u64 = CAP_INIT_THREAD_VSPACE;
pub(crate) const IRQCONTROL_SLOT: u64 = CAP_IRQ_CONTROL;
pub(crate) const DOMAIN_SLOT: u64 = CAP_DOMAIN;
pub(crate) const ASID_CONTROL_SLOT: u64 = CAP_ASID_CONTROL;
pub(crate) const ASID_POOL_SLOT: u64 = CAP_INIT_THREAD_ASID_POOL;
pub(crate) const SELF_SC: u64 = CAP_INIT_THREAD_SC;
pub(crate) const BOOTINFO_FRAME_SLOT: u64 = CAP_BOOTINFO_FRAME;
pub(crate) const IPCBUFFER_SLOT: u64 = CAP_INIT_THREAD_IPCBUFFER;

// ---- BootInfo word indices ----
pub(crate) const BI_EXTRA_LEN: usize = 0;
pub(crate) const BI_NODE_ID: usize = 1;
pub(crate) const BI_NUM_NODES: usize = 2;
pub(crate) const BI_NUM_IOPT_LEVELS: usize = 3;
pub(crate) const BI_IPC_BUFFER: usize = 4;
pub(crate) const BI_EMPTY: usize = 5;
pub(crate) const BI_SHARED_FRAMES: usize = 7;
pub(crate) const BI_USER_IMAGE_FRAMES: usize = 9;
pub(crate) const BI_USER_IMAGE_PAGING: usize = 11;
pub(crate) const BI_IO_SPACE_CAPS: usize = 13;
pub(crate) const BI_EXTRA_BI_PAGES: usize = 15;
pub(crate) const BI_INIT_THREAD_CNODE_SIZE_BITS: usize = 17;
pub(crate) const BI_INIT_THREAD_DOMAIN: usize = 18;
pub(crate) const BI_SCHEDCONTROL: usize = 19;
pub(crate) const BI_UNTYPED: usize = 21;
pub(crate) const BI_UNTYPED_LIST: usize = 23;
pub(crate) const BI_EXTRA_OFFSET: usize = 4096;

pub(crate) const TASK_UNUSED: u64 = 0;
pub(crate) const TASK_RUNNABLE: u64 = 1;
pub(crate) const TASK_BLOCKED: u64 = 2;
pub(crate) const TASK_DEAD: u64 = 3;
pub(crate) const TASK_FAULTED: u64 = 4;
pub(crate) const TASK_SUSPENDED: u64 = 5;

#[cfg(target_arch = "x86_64")]
pub(crate) mod arch {
    pub const CLOCK_VA: u64 = 0x80_2000_0000;
    pub const TF_PC: usize = 17;
    pub const TEST_VA: u64 = 0x80_4000_0000;
    pub const UNMAPPED_VA: u64 = 0x80_6000_0000;
    pub const CODE_VA: u64 = 0x80_1000_0000;
    pub const STACK_TOP: u64 = 0x80_0020_0000;
    pub const DATA_VA: u64 = 0x80_5000_0000;
    pub const STARTUP_VA: u64 = 0x86_0000_0000;
    pub const FRESH_HUGE_VA: u64 = 0x7000_0000_0000;
}
#[cfg(target_arch = "aarch64")]
pub(crate) mod arch {
    pub const CLOCK_VA: u64 = 0x80_2000_0000;
    pub const TF_PC: usize = 31;
    pub const TEST_VA: u64 = 0x80_4000_0000;
    pub const UNMAPPED_VA: u64 = 0x80_6000_0000;
    pub const CODE_VA: u64 = 0x80_1000_0000;
    pub const STACK_TOP: u64 = 0x80_0020_0000;
    pub const DATA_VA: u64 = 0x80_5000_0000;
    pub const STARTUP_VA: u64 = 0x86_0000_0000;
    pub const FRESH_HUGE_VA: u64 = 0x7000_0000_0000;
}
#[cfg(target_arch = "riscv64")]
pub(crate) mod arch {
    pub const CLOCK_VA: u64 = 0x23_0000_0000;
    pub const TF_PC: usize = 31;
    pub const TEST_VA: u64 = 0x20_4000_0000;
    pub const UNMAPPED_VA: u64 = 0x20_6000_0000;
    pub const CODE_VA: u64 = 0x20_1000_0000;
    pub const STACK_TOP: u64 = 0x20_0020_0000;
    pub const DATA_VA: u64 = 0x20_5000_0000;
    pub const STARTUP_VA: u64 = 0x2C_0000_0000;
    pub const FRESH_HUGE_VA: u64 = 0x20_1000_0000;
}

/// seL4 MessageInfo helpers.
#[inline]
pub(crate) const fn mi_new(label: u64, caps_unwrapped: u64, extra_caps: u64, length: u64) -> u64 {
    ((label & 0xf_ffff_ffff_ffff) << 12)
        | ((caps_unwrapped & 0x7) << 9)
        | ((extra_caps & 0x3) << 7)
        | (length & 0x7f)
}
#[inline]
pub(crate) const fn mi_label(mi: u64) -> u64 { (mi >> 12) & 0xf_ffff_ffff_ffff }
#[inline]
pub(crate) const fn mi_length(mi: u64) -> u64 { mi & 0x7f }
#[inline]
pub(crate) const fn mi_extra_caps(mi: u64) -> u64 { (mi >> 7) & 0x3 }

#[inline]
pub(crate) const fn inv(slot: u64, label: u32) -> u64 {
    (slot & 0xffff_ffff) | ((label as u64) << 32)
}

/// Raw seL4 syscall: the calling thread's register context is loaded from its
/// IPC buffer (`tag` + MRs) and registers, then the kernel is entered.
///
/// The ktest root task keeps its IPC buffer at `IPC_BUF_VA`; its address is
/// the bootinfo `ipcBuffer` field. All message data (MR0..MR3 in registers,
/// MR4.. in the IPC buffer) is marshalled here so the test code can think in
/// terms of a single IPC buffer.
#[cfg(target_arch = "riscv64")]
pub(crate) const IPC_BUF_VA: u64 = 0x23_1000_0000;
#[cfg(not(target_arch = "riscv64"))]
pub(crate) const IPC_BUF_VA: u64 = 0x80_3000_0000;
pub(crate) const IPC_W_TAG: usize = 0;
pub(crate) const IPC_W_MSG: usize = 1;
pub(crate) const IPC_W_CAPS: usize = 122;
pub(crate) const IPC_W_RECV_CNODE: usize = 125;
pub(crate) const IPC_W_RECV_INDEX: usize = 126;
pub(crate) const IPC_W_RECV_DEPTH: usize = 127;

#[inline]
pub(crate) unsafe fn ipc_buf() -> u64 { IPC_BUF_VA }
#[inline]
pub(crate) unsafe fn ipc_set_msg(label: u64, words: &[u64], caps: &[u64]) {
    let p = ipc_buf() as *mut u64;
    *p.add(IPC_W_TAG) = mi_new(label, 0, caps.len() as u64, words.len() as u64);
    for (i, &w) in words.iter().enumerate().take(120) { *p.add(IPC_W_MSG + i) = w; }
    for (i, &c) in caps.iter().enumerate().take(3) { *p.add(IPC_W_CAPS + i) = c; }
}
#[inline]
pub(crate) unsafe fn ipc_tag() -> u64 { *((ipc_buf()) as *const u64).add(IPC_W_TAG) }
#[inline]
pub(crate) unsafe fn ipc_mr(i: usize) -> u64 { *((ipc_buf()) as *const u64).add(IPC_W_MSG + i) }
#[inline]
pub(crate) unsafe fn ipc_badge() -> u64 { *((ipc_buf()) as *const u64).add(IPC_W_CAPS) }
#[inline]
pub(crate) unsafe fn ipc_set_recv_slot(cnode: u64, index: u64, depth: u64) {
    let p = ipc_buf() as *mut u64;
    *p.add(IPC_W_RECV_CNODE) = cnode;
    *p.add(IPC_W_RECV_INDEX) = index;
    *p.add(IPC_W_RECV_DEPTH) = depth;
}

/// Scheduler probe: read a TCB's saved registers (count 20 = full frame + gp).
pub(crate) unsafe fn tcb_read_regs(tcb: u64, out: &mut [u64]) -> u64 {
    let r = invoke_caps(tcb, INV_TCBREADREGISTERS, &[0, out.len() as u64], &[]);
    if is_err(r) { return r; }
    for i in 0..out.len() { out[i] = cur_mr(i); }
    0
}

/// Issue a seL4 syscall. `scno`, `cap`, `msg_info`, MR0..3 in registers, reply
/// cptr, nbsend-recv dest; returns the kernel's output registers.
#[derive(Clone, Copy)]
pub(crate) struct SysOut {
    pub cap: u64,
    pub info: u64,
    pub mr: [u64; 4],
}

#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn syscall_raw(scno: i64, cap: u64, info: u64, mr: [u64; 4], reply: u64, nbsend_dest: u64) -> SysOut {
    let mut out_cap = cap;
    let mut out_info = info;
    let mut m0 = mr[0]; let mut m1 = mr[1]; let mut m2 = mr[2]; let mut m3 = mr[3];
    // x86_64 seL4 ABI: RDX=scno, RDI=cap, RSI=msgInfo, R12=reply, R13=nbsendRecvDest,
    // R10/R8/R9/R15 = MR0..3; on return RDI=badge, RSI=msgInfo, MRs updated.
    core::arch::asm!(
        "syscall",
        inlateout("rdi") out_cap,
        inlateout("rsi") out_info,
        in("rdx") scno,
        inlateout("r10") m0,
        inlateout("r8") m1,
        inlateout("r9") m2,
        inlateout("r15") m3,
        in("r12") reply,
        in("r13") nbsend_dest,
        lateout("rcx") _, lateout("r11") _,
        options(nostack),
    );
    SysOut { cap: out_cap, info: out_info, mr: [m0, m1, m2, m3] }
}

#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn syscall_raw(scno: i64, cap: u64, info: u64, mr: [u64; 4], reply: u64, nbsend_dest: u64) -> SysOut {
    let mut x0 = cap;
    let mut x1 = info;
    let mut x2 = mr[0]; let mut x3 = mr[1]; let mut x4 = mr[2]; let mut x5 = mr[3];
    // aarch64 seL4 ABI: x0=cap/badge, x1=msgInfo, x2..x5=MR0..3, x6=reply, x7=scno, x8=nbsendRecvDest.
    core::arch::asm!(
        "svc #0",
        inout("x0") x0,
        inout("x1") x1,
        inout("x2") x2, inout("x3") x3, inout("x4") x4, inout("x5") x5,
        in("x6") reply,
        in("x7") scno,
        in("x8") nbsend_dest,
        options(nostack),
    );
    SysOut { cap: x0, info: x1, mr: [x2, x3, x4, x5] }
}

/// Arch monotonic cycle counter (x86 rdtsc, aarch64 cntvct_el0, riscv rdtime).
/// Used by the benchmark suite to measure cycles/op on the same clock seL4's
/// sel4bench reads on the host.
#[inline]
pub(crate) unsafe fn arch_counter() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        let lo: u32; let hi: u32;
        core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nostack));
        ((hi as u64) << 32) | lo as u64
    }
    #[cfg(target_arch = "aarch64")]
    {
        let v: u64;
        core::arch::asm!("mrs {}, cntvct_el0", out(reg) v, options(nostack));
        v
    }
    #[cfg(target_arch = "riscv64")]
    {
        let v: u64;
        core::arch::asm!("rdtime {}", out(reg) v, options(nostack));
        v
    }
}

/// Hardware counter frequency (Hz), read from the platform (D: no kernel
/// clock page). x86_64: BootInfo extra chunk id 5 (X86_TSC_FREQ, u32 MHz;
/// seL4 SEL4_BOOTINFO_HEADER_X86_TSC_FREQ); aarch64: CNTFRQ_EL0;
/// riscv64: the 10 MHz QEMU virt timebase.
#[inline]
pub(crate) unsafe fn arch_counter_hz() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        let extra_len = bi(BI_EXTRA_LEN) as usize;
        let base = (arch::STARTUP_VA + BI_EXTRA_OFFSET as u64) as *const u8;
        let mut off = 0usize;
        while off + 16 <= extra_len {
            let id = core::ptr::read_volatile(base.add(off) as *const u64);
            let len = core::ptr::read_volatile(base.add(off + 8) as *const u64) as usize;
            if len < 16 || off + len > extra_len { break; }
            if id == 5 && len >= 16 + 4 {
                let mhz = core::ptr::read_volatile(base.add(off + 16) as *const u32);
                return (mhz as u64) * 1_000_000;
            }
            off += len;
        }
        0
    }
    #[cfg(target_arch = "aarch64")]
    {
        let v: u64;
        core::arch::asm!("mrs {}, cntfrq_el0", out(reg) v, options(nostack));
        v
    }
    #[cfg(target_arch = "riscv64")]
    { 10_000_000 }
}

/// Monotonic nanoseconds from the hardware counter (D: user-space time).
#[inline]
pub(crate) unsafe fn arch_now_ns() -> u64 {
    let hz = arch_counter_hz();
    if hz == 0 { return 0; }
    ((arch_counter() as u128 * 1_000_000_000u128) / hz as u128) as u64
}

#[cfg(target_arch = "riscv64")]
pub(crate) unsafe fn syscall_raw(scno: i64, cap: u64, info: u64, mr: [u64; 4], reply: u64, nbsend_dest: u64) -> SysOut {
    let mut a0 = cap;
    let mut a1 = info;
    let mut a2 = mr[0]; let mut a3 = mr[1]; let mut a4 = mr[2]; let mut a5 = mr[3];
    // riscv64 seL4 ABI: a0=cap/badge, a1=msgInfo, a2..a5=MR0..3, a6=reply, a7=scno, t0=nbsendRecvDest.
    core::arch::asm!(
        "ecall",
        inout("a0") a0,
        inout("a1") a1,
        inout("a2") a2, inout("a3") a3, inout("a4") a4, inout("a5") a5,
        in("a6") reply,
        in("a7") scno,
        in("t0") nbsend_dest,
        options(nostack),
    );
    SysOut { cap: a0, info: a1, mr: [a2, a3, a4, a5] }
}

/// Read the current message registers (tag + MRs) from the IPC buffer, since
/// the kernel writes MR0..3 into the register context (not the buffer) on
/// replies. Our ktest tracks them in `LAST_MR`.
pub(crate) static mut LAST_MR: [u64; 4] = [0; 4];
pub(crate) static mut LAST_CAP: u64 = 0;
pub(crate) static mut LAST_TAG: u64 = 0;

#[inline]
pub(crate) unsafe fn note_out(o: SysOut) {
    LAST_CAP = o.cap;
    LAST_TAG = o.info;
    LAST_MR = o.mr;
}
#[inline]
pub(crate) unsafe fn cur_mr(i: usize) -> u64 {
    if i < 4 { LAST_MR[i] } else { ipc_mr(i) }
}

/// seL4 Invoke: send an invocation message (label + MRs + extra caps) via
/// `Call` on capability `cap`. Returns the error code (MessageInfo label).
pub(crate) unsafe fn invoke(cap: u64, label: u32, args: &[u64], caps: &[u64]) -> u64 {
    ipc_set_msg(label as u64, args, caps);
    let mut mr = [0u64; 4];
    for i in 0..4 { mr[i] = if i < args.len() { args[i] } else { 0 }; }
    let o = syscall_raw(SYS_CALL, cap, mi_new(label as u64, 0, caps.len() as u64, args.len() as u64), mr, 0, 0);
    note_out(o);
    // Store reply MRs (out registers) back into the IPC buffer.
    let p = ipc_buf() as *mut u64;
    for i in 0..4 { *p.add(IPC_W_MSG + i) = o.mr[i]; }
    *p.add(IPC_W_TAG) = o.info;
    mi_label(o.info)
}

pub(crate) unsafe fn invoke0(cap: u64, label: u32) -> u64 { invoke(cap, label, &[], &[]) }
pub(crate) unsafe fn invoke1(cap: u64, label: u32, a0: u64) -> u64 { invoke(cap, label, &[a0], &[]) }
pub(crate) unsafe fn invoke2(cap: u64, label: u32, a0: u64, a1: u64) -> u64 { invoke(cap, label, &[a0, a1], &[]) }
pub(crate) unsafe fn invoke3(cap: u64, label: u32, a0: u64, a1: u64, a2: u64) -> u64 { invoke(cap, label, &[a0, a1, a2], &[]) }
pub(crate) unsafe fn invoke4(cap: u64, label: u32, a0: u64, a1: u64, a2: u64, a3: u64) -> u64 { invoke(cap, label, &[a0, a1, a2, a3], &[]) }
pub(crate) unsafe fn invoke5(cap: u64, label: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> u64 { invoke(cap, label, &[a0, a1, a2, a3, a4], &[]) }
pub(crate) unsafe fn invoke6(cap: u64, label: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> u64 { invoke(cap, label, &[a0, a1, a2, a3, a4, a5], &[]) }
pub(crate) unsafe fn invoke_caps(cap: u64, label: u32, args: &[u64], caps: &[u64]) -> u64 { invoke(cap, label, args, caps) }

#[inline]
pub(crate) fn is_err(v: u64) -> bool { v != 0 && v <= SE_NOT_ENOUGH_MEMORY }

/// Send a message on endpoint CPtr `ep` (seL4 Send).
pub(crate) unsafe fn send_msg(ep: u64, label: u64, words: &[u64], caps: &[u64]) -> u64 {
    ipc_set_msg(label, words, caps);
    let mut mr = [0u64; 4];
    for i in 0..4 { mr[i] = if i < words.len() { words[i] } else { 0 }; }
    let o = syscall_raw(SYS_SEND, ep, mi_new(label, 0, caps.len() as u64, words.len() as u64), mr, 0, 0);
    note_out(o);
    let p = ipc_buf() as *mut u64;
    for i in 0..4 { *p.add(IPC_W_MSG + i) = o.mr[i]; }
    *p.add(IPC_W_TAG) = o.info;
    0
}
/// Call on endpoint CPtr `ep`; returns the reply's MessageInfo (label in high
/// bits) and MR0 in `cur_mr(0)`.
pub(crate) unsafe fn call_msg(ep: u64, label: u64, words: &[u64], caps: &[u64]) -> u64 {
    ipc_set_msg(label, words, caps);
    let mut mr = [0u64; 4];
    for i in 0..4 { mr[i] = if i < words.len() { words[i] } else { 0 }; }
    let o = syscall_raw(SYS_CALL, ep, mi_new(label, 0, caps.len() as u64, words.len() as u64), mr, 0, 0);
    note_out(o);
    let p = ipc_buf() as *mut u64;
    for i in 0..4 { *p.add(IPC_W_MSG + i) = o.mr[i]; }
    *p.add(IPC_W_TAG) = o.info;
    o.info
}
/// Non-blocking send (seL4 NBSend).
pub(crate) unsafe fn nbsend_msg(ep: u64, label: u64, words: &[u64], caps: &[u64]) -> u64 {
    ipc_set_msg(label, words, caps);
    let mut mr = [0u64; 4];
    for i in 0..4 { mr[i] = if i < words.len() { words[i] } else { 0 }; }
    let o = syscall_raw(SYS_NBSEND, ep, mi_new(label, 0, caps.len() as u64, words.len() as u64), mr, 0, 0);
    note_out(o);
    0
}
/// Blocking receive on `ep` (seL4 Wait, no reply object): returns MessageInfo.
pub(crate) unsafe fn recv_msg(ep: u64) -> u64 {
    let o = syscall_raw(SYS_WAIT, ep, 0, [0; 4], 0, 0);
    note_out(o);
    let p = ipc_buf() as *mut u64;
    for i in 0..4 { *p.add(IPC_W_MSG + i) = o.mr[i]; }
    *p.add(IPC_W_TAG) = o.info;
    o.info
}
/// Non-blocking receive (seL4 NBWait).
pub(crate) unsafe fn nb_recv_msg(ep: u64) -> u64 {
    let o = syscall_raw(SYS_NB_WAIT, ep, 0, [0; 4], 0, 0);
    note_out(o);
    let p = ipc_buf() as *mut u64;
    for i in 0..4 { *p.add(IPC_W_MSG + i) = o.mr[i]; }
    *p.add(IPC_W_TAG) = o.info;
    o.info
}
/// seL4 Recv with a reply object capability in the reply register.
pub(crate) unsafe fn recv_reply_obj(ep: u64, reply_obj: u64) -> u64 {
    let o = syscall_raw(SYS_RECV, ep, 0, [0; 4], reply_obj, 0);
    note_out(o);
    let p = ipc_buf() as *mut u64;
    for i in 0..4 { *p.add(IPC_W_MSG + i) = o.mr[i]; }
    *p.add(IPC_W_TAG) = o.info;
    o.info
}
/// seL4 ReplyRecv: reply via `reply_obj`, then receive on `src`.
pub(crate) unsafe fn reply_recv(src: u64, reply_obj: u64, label: u64, words: &[u64], caps: &[u64]) -> u64 {
    ipc_set_msg(label, words, caps);
    let mut mr = [0u64; 4];
    for i in 0..4 { mr[i] = if i < words.len() { words[i] } else { 0 }; }
    let o = syscall_raw(SYS_REPLY_RECV, src, mi_new(label, 0, caps.len() as u64, words.len() as u64), mr, reply_obj, 0);
    note_out(o);
    let p = ipc_buf() as *mut u64;
    for i in 0..4 { *p.add(IPC_W_MSG + i) = o.mr[i]; }
    *p.add(IPC_W_TAG) = o.info;
    o.info
}
/// seL4 Yield.
pub(crate) unsafe fn sys_yield() { let _ = syscall_raw(SYS_YIELD, 0, 0, [0; 4], 0, 0); }

/// Helpers used by the tests.
pub(crate) unsafe fn send1(ep: u64, word: u64) -> u64 { send_msg(ep, 0, &[word], &[]); 0 }
pub(crate) unsafe fn recv1(ep: u64) -> u64 { let _ = recv_msg(ep); cur_mr(0) }
pub(crate) unsafe fn call1(ep: u64, word: u64) -> u64 { let _ = call_msg(ep, 0, &[word], &[]); cur_mr(0) }

pub(crate) unsafe fn put_str(s: &str) {
    for &b in s.as_bytes() {
        let _ = syscall_raw(SYS_DEBUG_PUT_CHAR, b as u64, 0, [0; 4], 0, 0);
    }
}
pub(crate) unsafe fn put_hex(mut v: u64) {
    put_str("0x");
    let mut started = false;
    let mut shift = 60i32;
    while shift >= 0 {
        let nib = ((v >> shift) & 0xf) as u8;
        if nib != 0 { started = true; }
        if started || shift == 0 {
            let c = if nib < 10 { b'0' + nib } else { b'a' + nib - 10 };
            let _ = syscall_raw(SYS_DEBUG_PUT_CHAR, c as u64, 0, [0; 4], 0, 0);
        }
        shift -= 4;
    }
}
/// Print an unsigned decimal value (used by timing diagnostics).
pub(crate) unsafe fn put_dec(mut v: u64) {
    let mut buf = [0u8; 20];
    let mut n = 0usize;
    if v == 0 {
        let _ = syscall_raw(SYS_DEBUG_PUT_CHAR, b'0' as u64, 0, [0; 4], 0, 0);
        return;
    }
    while v > 0 && n < buf.len() {
        buf[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        let _ = syscall_raw(SYS_DEBUG_PUT_CHAR, buf[n] as u64, 0, [0; 4], 0, 0);
    }
}
/// End the ktest run: halt the machine via DebugHalt.
pub(crate) unsafe fn exit(_code: u64) -> ! {
    let _ = syscall_raw(SYS_DEBUG_HALT, 0, 0, [0; 4], 0, 0);
    loop {}
}

pub(crate) static mut FAILED: usize = 0;
pub(crate) static mut CHECKS: usize = 0;

pub(crate) unsafe fn check(cond: bool, name: &str) {
    CHECKS += 1;
    if cond {
        put_str("KTEST PASS "); put_str(name); put_str("\n");
    } else {
        put_str("KTEST FAIL "); put_str(name); put_str("\n");
        FAILED += 1;
    }
}

pub(crate) static mut SHARED_WORD: u64 = 0;
pub(crate) static mut SHARED_BUF: [u64; 16] = [0; 16];
pub(crate) static mut CAP_SLOTS: [u64; 16] = [0; 16];
pub(crate) static mut REG_BUF: [u64; 64] = [0; 64];

/// CNode index/depth helper: a CPtr in the root CNode has depth = 12 (the root
/// CNode radix) since the root CNode's guard is 0.
pub(crate) const ROOT_DEPTH: u64 = 64;
#[inline]
pub(crate) const fn cptr(index: u64, depth: u32) -> u64 { index | ((depth as u64) << 32) }

/// Read bootinfo words.
#[inline]
pub(crate) unsafe fn bi(idx: usize) -> u64 { *((arch::STARTUP_VA as *const u64).add(idx)) }

pub(crate) static mut SLOT_USED: [u64; 64] = [0; 64];
#[inline]
pub(crate) unsafe fn mark_slot(s: u64) { SLOT_USED[(s / 64) as usize] |= 1 << (s % 64); }

/// Choose a free slot in the root CNode using a simple probe: attempt a CNode
/// Delete (always succeeds) then test occupancy via a Copy into it.
pub(crate) unsafe fn free_slot_from(start: u64) -> u64 {
    // seL4: slots below bi->empty.start are occupied by boot-granted caps
    // (extraBI pages, payload, untyped, schedcontrol, user image frames/paging).
    let empty_start = bi(BI_EMPTY);
    let mut s = if start < empty_start { empty_start } else { start };
    while s < 4000 {
        if (SLOT_USED[(s / 64) as usize] & (1 << (s % 64))) == 0 { return s; }
        s += 1;
    }
    s
}

/// Retype `count` objects of `ty` from `ut` into the root CNode at a free
/// range, returning the first slot (or SE_* error encoded as a negative-ish
/// large value). Uses the kernel's Untyped_Retype.
pub(crate) unsafe fn retype(ut: u64, ty: u64, size_bits: u64, count: u64) -> u64 {
    let slot = free_slot_from(64);
    let r = invoke_caps(ut, INV_UNTYPEDRETYPE,
        &[ty, size_bits, 0, 0, slot, count], &[SELF_CNODE]);
    if is_err(r) { return r; }
    for i in 0..count { mark_slot(slot + i); }
    slot
}

pub(crate) unsafe fn retype_at(ut: u64, ty: u64, size_bits: u64, dest: u64, count: u64) -> u64 {
    let r = invoke_caps(ut, INV_UNTYPEDRETYPE,
        &[ty, size_bits, 0, 0, dest, count], &[SELF_CNODE]);
    if is_err(r) { return r; }
    for i in 0..count { mark_slot(dest + i); }
    dest
}

/// Untyped cap slot to allocate from: the largest non-device untyped listed in
/// BootInfo (cached).
pub(crate) unsafe fn boot_untyped() -> u64 {
    static mut CHOSEN: u64 = 0;
    if CHOSEN != 0 { return CHOSEN; }
    let start = bi(BI_UNTYPED);
    let end = bi(BI_UNTYPED + 1);
    let bi_ptr = arch::STARTUP_VA as *const u64;
    let mut best_slot = start;
    let mut best_bits = 0u64;
    let n = (end - start).min(50) as usize;
    for i in 0..n {
        let desc = *bi_ptr.add(BI_UNTYPED_LIST + i * 2 + 1);
        let bits = desc & 0xff;
        let is_dev = (desc >> 8) & 1;
        if is_dev == 0 && bits > best_bits { best_bits = bits; best_slot = start + i as u64; }
    }
    CHOSEN = best_slot;
    best_slot
}

/// Create a 4 KiB frame from a scratch untyped pool (allocated lazily).
pub(crate) unsafe fn obj_create(ty: u64, rights: u64) -> u64 {
    let _ = rights;
    let ut = boot_untyped();
    if is_err(ut) { return SE_FAILED_LOOKUP; }
    retype(ut, ty, 12, 1)
}

/// CNode_Mint a capability within the caller's root CNode.
pub(crate) unsafe fn cap_mint(src: u64, rights: u64, badge: u64) -> u64 {
    let dest = free_slot_from(64);
    let r = invoke_caps(SELF_CNODE, INV_CNODEMINT,
        &[dest, ROOT_DEPTH, src, ROOT_DEPTH, rights, badge], &[SELF_CNODE]);
    if is_err(r) { r } else { mark_slot(dest); dest }
}
pub(crate) unsafe fn cap_copy(src: u64, rights: u64) -> u64 { cap_mint(src, rights, 0) }
pub(crate) unsafe fn cap_delete(slot: u64) -> u64 {
    invoke_caps(SELF_CNODE, INV_CNODEDELETE, &[slot, ROOT_DEPTH], &[])
}
pub(crate) unsafe fn cap_revoke(slot: u64) -> u64 {
    invoke_caps(SELF_CNODE, INV_CNODEREVOKE, &[slot, ROOT_DEPTH], &[])
}

/// Thread creation via seL4 primitives: retype TCB + SC, configure, bind SC,
/// and write the initial register context (entry/stack). The new TCB object
/// is returned by its cap slot.
pub(crate) static mut THREAD_STACKS: [[u8; 8192]; 8] = [[0; 8192]; 8];
pub(crate) static mut THREAD_STACK_NEXT: usize = 0;
/// Frame cap currently mapped at each thread IPC-buffer VA (so a reused slot
/// unmaps the previous mapping first: seL4 riscv Page_Map returns DeleteFirst
/// if the VA is still mapped).
pub(crate) unsafe fn new_thread(entry: u64) -> u64 {
    let ut = boot_untyped();
    let tcb = retype(ut, OT_TCB, 0, 1);
    if is_err(tcb) { put_str("dbg new_thread tcb="); put_hex(tcb); put_str("\n"); return tcb; }
    let sc = retype(ut, OT_SCHED_CONTEXT, 7, 1);
    if is_err(sc) { return sc; }
    let idx = THREAD_STACK_NEXT & 7;
    THREAD_STACK_NEXT += 1;
    let base = (&raw mut THREAD_STACKS) as u64 + (idx as u64) * 8192;
    let top = (base + 8192 - 16) & !15u64;
    // Each thread gets its own IPC buffer frame mapped at IPC_BUF_VA + idx*0x1000.
    let ipcbuf_frame = make_frame();
    if is_err(ipcbuf_frame) { return ipcbuf_frame; }
    let mut buf_va = IPC_BUF_VA + ((idx as u64) + 1) * 0x1000;
    SHARED_BUF[14] = buf_va;
    let mut r = map_frame(SELF_VSPACE, ipcbuf_frame, buf_va, R_READWRITE, 0);
    if r == SE_DELETE_FIRST {
        // A previous thread that owned this slot's IPC buffer was not
        // finalised (its Frame cap was not deleted), so the VA is still
        // mapped (seL4 riscv Page_Map rejects an already-mapped VA). Fall back
        // to a fresh VA in a disjoint private window; tests that compute the
        // thread IPC buffer VA themselves (ext.rs) use slots that are free on
        // their first allocation and never take this path.
        buf_va = IPC_BUF_VA + 0x0100_0000 + (idx as u64 + 1) * 0x1000;
        r = map_frame(SELF_VSPACE, ipcbuf_frame, buf_va, R_READWRITE, 0);
    }
    if is_err(r) { return r; }
    let r = invoke_caps(tcb, INV_TCBCONFIGURE,
        &[0, 0, buf_va], &[SELF_CNODE, SELF_VSPACE, ipcbuf_frame]);
    if is_err(r) { return r; }
    // seL4: an SC must be configured (SchedControl_ConfigureFlags) before a
    // thread bound to it is schedulable (sc_active). Use a 10 ms x 10 ms
    // round-robin slice for the test threads.
    let sc_ctrl = bi(BI_SCHEDCONTROL);
    let _ = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS,
        &[10_000, 10_000, 0, 0, 0], &[sc]);
    let r = invoke_caps(tcb, INV_TCBSETSCHEDPARAMS, &[255, 255], &[SELF_TCB, sc, 0]);
    if is_err(r) { return r; }
    // Write initial registers: entry + stack top.
    write_thread_entry(tcb, entry, top);
    tcb
}

/// Create the explicit seL4 PageTable objects (retyped from the boot untyped)
/// and map them into `vspace` so the leaf page table for `va` exists. seL4
/// Page_Map never allocates intermediate tables; ring 3 must build the paging
/// structure itself with PageTableMap. Existing tables at a level yield
/// DeleteFirst, which means that level is already present.
pub(crate) unsafe fn ensure_leaf_tables(vspace: u64, va: u64) {
    let ut = boot_untyped();
    #[cfg(target_arch = "x86_64")]
    {
        let pdpt = retype(ut, OT_X86_PDPT, 12, 1);
        if !is_err(pdpt) {
            let r = invoke_caps(pdpt, al::X86_PDPT_MAP, &[va, 0], &[vspace]);
            if is_err(r) { let _ = cap_delete(pdpt); }
        }
        let pd = retype(ut, OT_PAGE_DIRECTORY, 12, 1);
        if !is_err(pd) {
            let r = invoke_caps(pd, al::X86_PAGE_DIRECTORY_MAP, &[va, 0], &[vspace]);
            if is_err(r) { let _ = cap_delete(pd); }
        }
        let pt = retype(ut, OT_PAGE_TABLE, 12, 1);
        if !is_err(pt) {
            let r = invoke_caps(pt, al::X86_PAGE_TABLE_MAP, &[va, 0], &[vspace]);
            if is_err(r) { let _ = cap_delete(pt); }
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        for _ in 0..3 {
            let pt = retype(ut, OT_PAGE_TABLE, 12, 1);
            if !is_err(pt) {
                let r = invoke_caps(pt, al::ARM_PAGE_TABLE_MAP, &[va, 0], &[vspace]);
                if is_err(r) { let _ = cap_delete(pt); }
            }
        }
    }
    #[cfg(target_arch = "riscv64")]
    {
        for _ in 0..2 {
            let pt = retype(ut, OT_PAGE_TABLE, 12, 1);
            if !is_err(pt) {
                let r = invoke_caps(pt, al::RISCV_PAGE_TABLE_MAP, &[va, 0], &[vspace]);
                if is_err(r) { let _ = cap_delete(pt); }
            }
        }
    }
    let _ = ut;
}

/// Map a Frame into `vspace` at `va` after creating any missing explicit
/// PageTable objects (seL4 Page_Map requires the leaf table to exist).
pub(crate) unsafe fn map_frame(vspace: u64, frame: u64, va: u64, rights: u64, attrs: u64) -> u64 {
    ensure_leaf_tables(vspace, va);
    invoke_caps(frame, page_map_label(), &[va, rights, attrs], &[vspace])
}

pub(crate) unsafe fn write_thread_entry(tcb: u64, entry: u64, stack: u64) {
    // TCBWriteRegisters: flags, count, regs[0..count].
    // seL4 UserContext order differs per arch:
    //   x86_64:  [FaultIP(pc), RSP, RFLAGS]  (frameRegs 0,1,2)
    //   aarch64: [pc, SP_EL0, SPSR]          (frameRegs 0,1,2)
    //   riscv64: [pc, ra, sp, gp, s0..s11]   (frameRegs 0,1,2,3,...)
    let mut regs = [0u64; 20];
    #[cfg(target_arch = "riscv64")]
    {
        regs[0] = entry;   // FaultIP (mepc)
        regs[1] = 0;       // ra
        regs[2] = stack;   // sp
        regs[3] = 0;       // gp
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        regs[0] = entry;   // FaultIP/PC
        regs[1] = stack;   // SP
        #[cfg(target_arch = "x86_64")]
        { regs[2] = 0x202; } // rflags
        #[cfg(target_arch = "aarch64")]
        { regs[2] = 0; }     // spsr
    }
    let n = 4u64;
    let mut args = [0u64; 24];
    args[0] = 0; // resume_target = 0
    args[1] = n;
    for i in 0..n as usize { args[2 + i] = regs[i]; }
    let _ = invoke(tcb, INV_TCBWRITEREGISTERS, &args[..2 + n as usize], &[]);
}

pub(crate) unsafe fn thread_resume(tcb: u64) -> u64 { invoke0(tcb, INV_TCBRESUME) }
pub(crate) unsafe fn thread_suspend(tcb: u64) -> u64 { invoke0(tcb, INV_TCBSUSPEND) }

pub(crate) unsafe fn thread_state(tcb: u64) -> u64 {
    let r = invoke_caps(tcb, INV_TCBREADREGISTERS, &[0, 1], &[]);
    if is_err(r) { return TASK_UNUSED; }
    let pc = cur_mr(0);
    if pc == 0 { TASK_SUSPENDED } else { TASK_RUNNABLE }
}
pub(crate) unsafe fn wait_blocked(tcb: u64) -> bool {
    let mut tries = 0u64;
    while tries < 5000 {
        let r = invoke_caps(tcb, INV_TCBREADREGISTERS, &[0, 1], &[]);
        if is_err(r) { return true; }
        sys_yield();
        tries += 1;
    }
    false
}

#[cfg(target_arch = "x86_64")]
pub(crate) const fn page_map_label() -> u32 { al::X86_PAGE_MAP }
#[cfg(target_arch = "aarch64")]
pub(crate) const fn page_map_label() -> u32 { al::ARM_PAGE_MAP }
#[cfg(target_arch = "riscv64")]
pub(crate) const fn page_map_label() -> u32 { al::RISCV_PAGE_MAP }
#[cfg(target_arch = "x86_64")]
pub(crate) const fn page_unmap_label() -> u32 { al::X86_PAGE_UNMAP }
#[cfg(target_arch = "aarch64")]
pub(crate) const fn page_unmap_label() -> u32 { al::ARM_PAGE_UNMAP }
#[cfg(target_arch = "riscv64")]
pub(crate) const fn page_unmap_label() -> u32 { al::RISCV_PAGE_UNMAP }

/// Endpoint creation helper.
pub(crate) unsafe fn make_endpoint() -> u64 {
    let ut = boot_untyped();
    retype(ut, OT_ENDPOINT, 4, 1)
}
pub(crate) unsafe fn make_notification() -> u64 {
    let ut = boot_untyped();
    retype(ut, OT_NOTIFICATION, 6, 1)
}
pub(crate) unsafe fn make_frame() -> u64 {
    let ut = boot_untyped();
    retype(ut, OT_PAGE, 12, 1)
}
/// Assign an ASID from the initial ASID pool to the VSpace root cap `vs`.
pub(crate) unsafe fn asid_pool_assign(vs: u64) -> u64 {
    invoke_caps(ASID_POOL_SLOT, al::ASID_POOL_ASSIGN, &[], &[vs])
}
/// Create a VSpace root and assign it an ASID (seL4 requires ASIDPoolAssign
/// before the root cap is usable/derivable).
pub(crate) unsafe fn make_vspace() -> u64 {
    let ut = boot_untyped();
    // riscv64 has no distinct VSpace object type: the page-table root is
    // retyped from Untyped as a PageTable with size_bits 0 (seL4 model).
    #[cfg(target_arch = "riscv64")]
    let vs = retype(ut, OT_VSPACE, 0, 1);
    #[cfg(not(target_arch = "riscv64"))]
    let vs = retype(ut, OT_VSPACE, 12, 1);
    let _ = asid_pool_assign(vs);
    vs
}
pub(crate) unsafe fn make_pagetable() -> u64 {
    let ut = boot_untyped();
    retype(ut, OT_PAGE_TABLE, 12, 1)
}
pub(crate) unsafe fn make_cnode(bits: u64) -> u64 {
    let ut = boot_untyped();
    retype(ut, OT_CAP_TABLE, bits, 1)
}
pub(crate) unsafe fn make_sched_context(size_bits: u64) -> u64 {
    let ut = boot_untyped();
    retype(ut, OT_SCHED_CONTEXT, size_bits, 1)
}
pub(crate) unsafe fn make_tcb() -> u64 {
    let ut = boot_untyped();
    retype(ut, OT_TCB, 0, 1)
}
