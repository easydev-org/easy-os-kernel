// Invocation labels generated from seL4 XML (MCS + SMP + VTX + IOMMU config).

pub const INV_INVALID: u32 = 0;
pub const INV_UNTYPEDRETYPE: u32 = 1;
pub const INV_TCBREADREGISTERS: u32 = 2;
pub const INV_TCBWRITEREGISTERS: u32 = 3;
pub const INV_TCBCOPYREGISTERS: u32 = 4;
pub const INV_TCBCONFIGURE: u32 = 5;
pub const INV_TCBSETPRIORITY: u32 = 6;
pub const INV_TCBSETMCPRIORITY: u32 = 7;
pub const INV_TCBSETSCHEDPARAMS: u32 = 8;
pub const INV_TCBSETTIMEOUTENDPOINT: u32 = 9;
pub const INV_TCBSETIPCBUFFER: u32 = 10;
pub const INV_TCBSETSPACE: u32 = 11;
pub const INV_TCBSUSPEND: u32 = 12;
pub const INV_TCBRESUME: u32 = 13;
pub const INV_TCBBINDNOTIFICATION: u32 = 14;
pub const INV_TCBUNBINDNOTIFICATION: u32 = 15;
pub const INV_TCBSETTLSBASE: u32 = 16;
pub const INV_TCBSETFLAGS: u32 = 17;
pub const INV_CNODEREVOKE: u32 = 18;
pub const INV_CNODEDELETE: u32 = 19;
pub const INV_CNODECANCELBADGEDSENDS: u32 = 20;
pub const INV_CNODECOPY: u32 = 21;
pub const INV_CNODEMINT: u32 = 22;
pub const INV_CNODEMOVE: u32 = 23;
pub const INV_CNODEMUTATE: u32 = 24;
pub const INV_CNODEROTATE: u32 = 25;
pub const INV_IRQISSUEIRQHANDLER: u32 = 26;
pub const INV_IRQACKIRQ: u32 = 27;
pub const INV_IRQSETIRQHANDLER: u32 = 28;
pub const INV_IRQCLEARIRQHANDLER: u32 = 29;
pub const INV_DOMAINSETSET: u32 = 30;
pub const INV_DOMAINSCHEDULECONFIGURE: u32 = 31;
pub const INV_DOMAINSCHEDULESETSTART: u32 = 32;
pub const INV_SCHEDCONTROLCONFIGUREFLAGS: u32 = 33;
pub const INV_SCHEDCONTEXTBIND: u32 = 34;
pub const INV_SCHEDCONTEXTUNBIND: u32 = 35;
pub const INV_SCHEDCONTEXTUNBINDOBJECT: u32 = 36;
pub const INV_SCHEDCONTEXTCONSUMED: u32 = 37;
pub const INV_SCHEDCONTEXTYIELDTO: u32 = 38;
pub const N_INVOCATION_LABELS: u32 = 39;

#[cfg(target_arch = "x86_64")]
pub mod arch_labels {
    // seL4 XML ordering: sel4_arch labels (object-api-sel4-arch.xml) come
    // first, then arch labels (object-api-arch.xml):
    //   39 X86PDPTMap, 40 X86PDPTUnmap, 41 X86VCPUReadMSR, 42 X86VCPUWriteMSR
    //   43..77 arch segment as listed below.
    pub const INV_X86PDPTMAP: u32 = 39;
    pub const INV_X86PDPTUNMAP: u32 = 40;
    pub const INV_X86VCPUREADMSR: u32 = 41;
    pub const INV_X86VCPUWRITEMSRS: u32 = 42;
    pub const INV_X86PAGEDIRECTORYMAP: u32 = 43;
    pub const INV_X86PAGEDIRECTORYUNMAP: u32 = 44;
    pub const INV_X86PAGETABLEMAP: u32 = 45;
    pub const INV_X86PAGETABLEUNMAP: u32 = 46;
    pub const INV_X86IOPAGETABLEMAP: u32 = 47;
    pub const INV_X86IOPAGETABLEUNMAP: u32 = 48;
    pub const INV_X86PAGEMAP: u32 = 49;
    pub const INV_X86PAGEUNMAP: u32 = 50;
    pub const INV_X86PAGEMAPIO: u32 = 51;
    pub const INV_X86PAGEGETADDRESS: u32 = 52;
    pub const INV_X86PAGEMAPEPT: u32 = 53;
    pub const INV_X86ASIDCONTROLMAKEPOOL: u32 = 54;
    pub const INV_X86ASIDPOOLASSIGN: u32 = 55;
    pub const INV_X86IOPORTCONTROLISSUE: u32 = 56;
    pub const INV_X86IOPORTIN8: u32 = 57;
    pub const INV_X86IOPORTIN16: u32 = 58;
    pub const INV_X86IOPORTIN32: u32 = 59;
    pub const INV_X86IOPORTOUT8: u32 = 60;
    pub const INV_X86IOPORTOUT16: u32 = 61;
    pub const INV_X86IOPORTOUT32: u32 = 62;
    pub const INV_X86IRQISSUEIRQHANDLERIOAPIC: u32 = 63;
    pub const INV_X86IRQISSUEIRQHANDLERMSI: u32 = 64;
    pub const INV_TCBSETEPTROOT: u32 = 65;
    pub const INV_X86VCPUSETTCB: u32 = 66;
    pub const INV_X86VCPUREADVMCS: u32 = 67;
    pub const INV_X86VCPUWRITEVMCS: u32 = 68;
    pub const INV_X86VCPUENABLEIOPORT: u32 = 69;
    pub const INV_X86VCPUDISABLEIOPORT: u32 = 70;
    pub const INV_X86VCPUWRITEREGISTERS: u32 = 71;
    pub const INV_X86EPTPDPTMAP: u32 = 72;
    pub const INV_X86EPTPDPTUNMAP: u32 = 73;
    pub const INV_X86EPTPDMAP: u32 = 74;
    pub const INV_X86EPTPDUNMAP: u32 = 75;
    pub const INV_X86EPTPTMAP: u32 = 76;
    pub const INV_X86EPTPTUNMAP: u32 = 77;
    pub const ARCH_LABELS_END: u32 = 77;
}

#[cfg(target_arch = "aarch64")]
pub mod arch_labels {
    pub const INV_ARMVSPACECLEAN_DATA: u32 = 39;
    pub const INV_ARMVSPACEINVALIDATE_DATA: u32 = 40;
    pub const INV_ARMVSPACECLEANINVALIDATE_DATA: u32 = 41;
    pub const INV_ARMVSPACEUNIFY_INSTRUCTION: u32 = 42;
    pub const INV_ARMSMCCALL: u32 = 43;
    pub const INV_ARMPAGETABLEMAP: u32 = 44;
    pub const INV_ARMPAGETABLEUNMAP: u32 = 45;
    pub const INV_ARMPAGEMAP: u32 = 46;
    pub const INV_ARMPAGEUNMAP: u32 = 47;
    pub const INV_ARMPAGECLEAN_DATA: u32 = 48;
    pub const INV_ARMPAGEINVALIDATE_DATA: u32 = 49;
    pub const INV_ARMPAGECLEANINVALIDATE_DATA: u32 = 50;
    pub const INV_ARMPAGEUNIFY_INSTRUCTION: u32 = 51;
    pub const INV_ARMPAGEGETADDRESS: u32 = 52;
    pub const INV_ARMASIDCONTROLMAKEPOOL: u32 = 53;
    pub const INV_ARMASIDPOOLASSIGN: u32 = 54;
    pub const INV_ARMVCPUSETTCB: u32 = 55;
    pub const INV_ARMVCPUINJECTIRQ: u32 = 56;
    pub const INV_ARMVCPUREADREG: u32 = 57;
    pub const INV_ARMVCPUWRITEREG: u32 = 58;
    pub const INV_ARMVCPUACKVPPI: u32 = 59;
    pub const INV_ARMIRQISSUEIRQHANDLERTRIGGER: u32 = 60;
    pub const INV_ARMIRQISSUEIRQHANDLERTRIGGERCORE: u32 = 61;
    /// easyos aarch64 extension (x86_64 seL4 has INV_TCBSETEPTROOT=65; aarch64
    /// seL4 uses the VSpace as the stage-2 root so it needs no label): bind a
    /// stage-2 root (an OT_ARM_VSPACE object) to a TCB's VCPU.
    pub const INV_TCBSETEPTROOT: u32 = 65;
    pub const ARCH_LABELS_END: u32 = 65;
}

#[cfg(target_arch = "riscv64")]
pub mod arch_labels {
    pub const INV_RISCVPAGETABLEMAP: u32 = 39;
    pub const INV_RISCVPAGETABLEUNMAP: u32 = 40;
    pub const INV_RISCVPAGEMAP: u32 = 41;
    pub const INV_RISCVPAGEUNMAP: u32 = 42;
    pub const INV_RISCVPAGEGETADDRESS: u32 = 43;
    pub const INV_RISCVASIDCONTROLMAKEPOOL: u32 = 44;
    pub const INV_RISCVASIDPOOLASSIGN: u32 = 45;
    pub const INV_RISCVIRQISSUEIRQHANDLERTRIGGER: u32 = 46;
    pub const ARCH_LABELS_END: u32 = 46;
}
