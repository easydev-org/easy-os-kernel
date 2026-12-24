//! aarch64 preemptive multitasking — WORKING config (EL3->secure EL1, group0 GICv2,
//! CNTP/CNTV timer). Two tasks with their own stacks, switched by the timer IRQ.
//!
//! aarch64-specific subtlety: an EL1h task's stack is SP_EL1, and SP_EL1 can only be
//! written with a `mov sp, X` (never loaded directly). The trap frame therefore saves
//! the interrupted SP as an extra slot, and the restore path stages the target SP in
//! x18 (the platform register, which AAPCS lets the kernel reserve) so it survives the
//! GPR restore, then does `mov sp, x18` right before `eret`.
//!
//! Marker: SCHED_OK.

#![no_std]
#![no_main]
use core::panic::PanicInfo;
use core::ptr;

/// Minimal interior-mutable cell for this standalone mini-kernel (it does not
/// link the full kernel's sync module). Access is serialized by the timer IRQ
/// masking in the boot/scheduler loop.
struct SyncCell<T>(core::cell::UnsafeCell<T>);
unsafe impl<T> Sync for SyncCell<T> {}
impl<T> SyncCell<T> {
    const fn new(v: T) -> Self { SyncCell(core::cell::UnsafeCell::new(v)) }
    fn get(&self) -> *mut T { self.0.get() }
}

core::arch::global_asm!(r#"
.section .text.boot, "ax"
.global _start
_start:
    msr daifset, #0xf
    mov x0, #0x430          // SCR_EL3: NS=0 (secure), RW=1
    msr scr_el3, x0
    mov x0, #0x3c5          // SPSR_EL3: EL1h, DAIF masked
    msr spsr_el3, x0
    ldr x0, =el1_entry
    msr elr_el3, x0
    eret

el1_entry:
    mov x0, #(3 << 20)
    msr cpacr_el1, x0
    isb
    ldr x1, =_stack_top
    mov sp, x1
    ldr x1, =_vectors
    msr vbar_el1, x1
    isb
    bl kmain
1:  wfe
    b 1b
    .balign 2048
_vectors:
    .balign 0x80
    b irq_stub
    .balign 0x80
    b irq_stub
    .balign 0x80
    b irq_stub
    .balign 0x80
    b irq_stub
    .balign 0x80
    b sync_stub
    .balign 0x80
    b irq_stub
    .balign 0x80
    b irq_stub
    .balign 0x80
    b irq_stub
    .balign 0x80
    b sync_stub
    .balign 0x80
    b irq_stub
    .balign 0x80
    b irq_stub
    .balign 0x80
    b irq_stub
    .balign 0x80
    b sync_stub
    .balign 0x80
    b irq_stub
    .balign 0x80
    b irq_stub
    .balign 0x80
    b irq_stub

// Frame: 35 slots (280 bytes). [0..30]=x0..x30, [31]=elr, [32]=spsr,
// [33]=sp_el0, [34]=SP (SP_EL1 at trap time).
.balign 4
irq_stub:
    sub sp, sp, #(35*8)
    stp x0,x1,[sp,#16*0]
    stp x2,x3,[sp,#16*1]
    stp x4,x5,[sp,#16*2]
    stp x6,x7,[sp,#16*3]
    stp x8,x9,[sp,#16*4]
    stp x10,x11,[sp,#16*5]
    stp x12,x13,[sp,#16*6]
    stp x14,x15,[sp,#16*7]
    stp x16,x17,[sp,#16*8]
    // skip x18 (platform reg) when saving — we use it as scratch in restore.
    stp x20,x21,[sp,#16*10]
    stp x22,x23,[sp,#16*11]
    stp x24,x25,[sp,#16*12]
    stp x26,x27,[sp,#16*13]
    stp x28,x29,[sp,#16*14]
    mrs x21, elr_el1
    mrs x22, spsr_el1
    mrs x23, sp_el0
    stp x30,x21,[sp,#16*15]     // [30]=x30 [31]=elr
    stp x22,x23,[sp,#16*16]     // [32]=spsr [33]=sp_el0
    add x24, sp, #(35*8)        // original SP (SP_EL1)
    str x24, [sp,#16*17]        // [34]=sp
    mov x0, sp
    bl irq_handler              // returns frame ptr to resume (x0)
    mov sp, x0
    ldr x18, [sp,#16*17]        // target SP_EL1 (stash in x18)
    ldp x22,x23,[sp,#16*16]
    ldp x30,x21,[sp,#16*15]
    msr elr_el1, x21
    msr spsr_el1, x22
    msr sp_el0, x23
    ldp x28,x29,[sp,#16*14]
    ldp x26,x27,[sp,#16*13]
    ldp x24,x25,[sp,#16*12]
    ldp x22,x23,[sp,#16*11]
    ldp x20,x21,[sp,#16*10]
    ldp x16,x17,[sp,#16*8]
    ldp x14,x15,[sp,#16*7]
    ldp x12,x13,[sp,#16*6]
    ldp x10,x11,[sp,#16*5]
    ldp x8,x9,[sp,#16*4]
    ldp x6,x7,[sp,#16*3]
    ldp x4,x5,[sp,#16*2]
    ldp x2,x3,[sp,#16*1]
    ldp x0,x1,[sp,#16*0]
    mov sp, x18                // restore SP_EL1 to the target task's stack
    eret

.balign 4
sync_stub:
    mrs x0, esr_el1
    mrs x1, elr_el1
    bl sync_handler
1:  wfe
    b 1b

// Task stubs (EL1h): print a letter forever.
.global task_a
task_a:
1:  mov x0, #65
    bl task_putc
    b 1b
.global task_b
task_b:
1:  mov x0, #66
    bl task_putc
    b 1b
"#);

extern "C" { static _stack_top: u8; }
const UART0: usize = 0x0900_0000;
const GICD: usize = 0x0800_0000;
const GICC: usize = 0x0801_0000;
const PPI_CNTP: u32 = 30;
const PPI_CNTV: u32 = 27;

unsafe fn putc(c:u8){let fr=(UART0+0x18) as *const u32;while(ptr::read_volatile(fr)&(1<<5))!=0{}ptr::write_volatile(UART0 as *mut u32,c as u32);}
unsafe fn puts(s:&str){for&b in s.as_bytes(){if b==b'\n'{putc(b'\r');}putc(b);}}
unsafe fn hex(mut v:u64){puts("0x");let mut b=[0u8;16];let mut i=0;if v==0{putc(b'0');return;}while v>0{let d=(v&0xf)as u8;b[i]=if d<10{b'0'+d}else{b'a'+d-10};i+=1;v>>=4;}while i>0{i-=1;putc(b[i]);}}
unsafe fn dsb(){core::arch::asm!("dsb sy","isb");}

#[repr(C, align(4096))] struct Table([u64;512]);
/// Stage-1 identity map table; written once in `mmu_init`, read-only after.
static L1: SyncCell<Table> = SyncCell::new(Table([0;512]));
const MAIR: u64 = 0x00FF;                 // attr0=device, attr1=normal WB
const TCR: u64 = 32 | (1<<8) | (1<<10) | (3<<12) | (2u64<<32);
unsafe fn mmu_init() {
    // attr block bits: valid|AF|attr<<2|SH for normal.
    let dev  = 1u64 | (1<<10) | (0<<2);
    let norm = 1u64 | (1<<10) | (3<<8) | (1<<2);
    let mut i=0usize; let mut pa=0u64;
    while i<512 {
        // VA i*1GiB: index1 = 0x4000_0000 (RAM) normal; else device (GIC/UART).
        let d = if i==1 { norm } else { dev };
        (*L1.get()).0[i] = pa | d; pa += 0x4000_0000; i+=1;
    }
    core::arch::asm!(
        "msr mair_el1, {m}", "msr tcr_el1, {t}",
        "msr ttbr0_el1, {l}", "dsb sy", "isb",
        "ic iallu", "tlbi vmalle1", "dsb sy", "isb",
        "mrs x0, sctlr_el1", "bic x0, x0, #4", "bic x0, x0, #0x1000",
        "orr x0, x0, #1", "msr sctlr_el1, x0", "isb",
        m=in(reg) MAIR, t=in(reg) TCR, l=in(reg)(L1.get() as u64),
    );
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TrapFrame {
    pub x: [u64; 31],  // x0..x30
    pub elr: u64,
    pub spsr: u64,
    pub sp_el0: u64,
    pub sp: u64,
}
const ZERO_FRAME: TrapFrame = TrapFrame { x: [0;31], elr:0, spsr:0, sp_el0:0, sp:0 };

/// Per-task stacks; each task owns its stack, initialised once at boot.
static STACK_A: SyncCell<[u8; 16*1024]> = SyncCell::new([0; 16*1024]);
static STACK_B: SyncCell<[u8; 16*1024]> = SyncCell::new([0; 16*1024]);
/// Saved trap frames, only touched from the IRQ handler with interrupts masked
/// on this single-core mini-kernel.
static TASKS: SyncCell<[TrapFrame; 2]> = SyncCell::new([ZERO_FRAME; 2]);
/// Current task index, only touched from the IRQ handler (interrupts masked).
static CUR: SyncCell<usize> = SyncCell::new(0);
static SWITCHES: SyncCell<u64> = SyncCell::new(0);
static THROTTLE: SyncCell<u64> = SyncCell::new(0);

extern "C" { fn task_a(); fn task_b(); }

#[no_mangle]
pub extern "C" fn task_putc(c: u64) {
    unsafe {
        let th = &mut *THROTTLE.get();
        *th += 1;
        if *th % 3_000_000 == 0 { putc(c as u8); }
    }
}

#[no_mangle]
pub extern "C" fn irq_handler(f: &mut TrapFrame) -> *mut TrapFrame {
    unsafe {
        let iar = ptr::read_volatile((GICC+0x00C) as *const u32);
        let id = iar & 0x3ff;
        if id == PPI_CNTP || id == PPI_CNTV {
            core::arch::asm!("msr cntp_tval_el0, {}", in(reg) 62_500_000u64/50);
            core::arch::asm!("msr cntv_tval_el0, {}", in(reg) 62_500_000u64/50);
            // Save current frame, switch to the other.
            let tasks = &mut *TASKS.get();
            let cur = *CUR.get();
            tasks[cur] = *f;
            let next = cur ^ 1;
            *CUR.get() = next;
            let sw = &mut *SWITCHES.get();
            *sw += 1;
            if *sw == 8 {
                if tasks[0].elr != 0 && tasks[1].elr != 0 {
                    puts("\nSCHED_OK tasks=2 switches="); hex(*sw); puts("\n");
                }
            }
        }
        if id != 1023 { ptr::write_volatile((GICC+0x010) as *mut u32, iar); }
        dsb();
        &raw mut (*TASKS.get())[*CUR.get()]
    }
}

#[no_mangle]
pub extern "C" fn sync_handler(esr:u64, elr:u64)->!{unsafe{puts("[sync] esr=");hex(esr);puts(" elr=");hex(elr);puts("\n");}loop{core::hint::spin_loop();}}

#[no_mangle]
pub extern "C" fn kmain(_x0: usize) -> ! {
    unsafe {
        puts("[easyos/aarch64] preemptive multitasking (EL1, GICv2 group0)\n");
        if let Some(b) = dtb_uart_base(0x4800_0000) {
            puts("[easyos/aarch64] uart base="); hex(b); puts("\n");
        }
        mmu_init();
        puts("MMU_ON\n");
        // GIC init
        ptr::write_volatile((GICD+0x000) as *mut u32, 0); dsb();
        ptr::write_volatile((GICD+0x080) as *mut u32, 0);
        ptr::write_volatile((GICD+0x400+PPI_CNTP as usize) as *mut u8, 0);
        ptr::write_volatile((GICD+0x400+PPI_CNTV as usize) as *mut u8, 0);
        ptr::write_volatile((GICD+0x0C04) as *mut u32, 0);
        ptr::write_volatile((GICD+0x100) as *mut u32, (1<<PPI_CNTP)|(1<<PPI_CNTV));
        ptr::write_volatile((GICD+0x000) as *mut u32, 1);
        dsb();
        ptr::write_volatile((GICC+0x004) as *mut u32, 0xff);
        ptr::write_volatile((GICC+0x008) as *mut u32, 0);
        ptr::write_volatile((GICC+0x000) as *mut u32, 1);
        dsb();

        // Seed two task frames: entry + private stack + EL1h SPSR.
        let sa = (STACK_A.get() as *const u8 as usize + 16*1024 - 16) as u64;
        let sb = (STACK_B.get() as *const u8 as usize + 16*1024 - 16) as u64;
        // SPSR for EL1h: M[3:0]=0101, DAIF masked (will be unmasked by task's own IRQ? no)
        let tasks = &mut *TASKS.get();
        tasks[0].elr = task_a as *const () as u64; tasks[0].spsr = 0x5; tasks[0].sp = sa;
        tasks[1].elr = task_b as *const () as u64; tasks[1].spsr = 0x5; tasks[1].sp = sb;

        // arm timers
        core::arch::asm!("msr cntp_ctl_el0, {}", in(reg) 1u64);
        core::arch::asm!("msr cntp_tval_el0, {}", in(reg) 62_500_000u64/50);
        core::arch::asm!("msr cntv_ctl_el0, {}", in(reg) 1u64);
        core::arch::asm!("msr cntv_tval_el0, {}", in(reg) 62_500_000u64/50);
        dsb();

        puts("KERNEL_BOOT_OK\n");

        // Bootstrap into task A by loading its frame and entering the restore path.
        // Since we're already EL1h with a valid sp, do: sp = &TASKS[0], restore, eret.
        let pa = &raw const (*TASKS.get())[0];
        core::arch::asm!(
            "mov sp, {p}",
            "ldr x18, [sp, #(34*8)]",   // target SP
            "ldp x22,x23,[sp,#16*16]",
            "msr spsr_el1, x22",
            "msr sp_el0, x23",
            "ldp x30,x21,[sp,#16*15]",
            "msr elr_el1, x21",
            "ldp x28,x29,[sp,#16*14]",
            "ldp x26,x27,[sp,#16*13]",
            "ldp x24,x25,[sp,#16*12]",
            "ldp x22,x23,[sp,#16*11]",
            "ldp x20,x21,[sp,#16*10]",
            "ldp x16,x17,[sp,#16*8]",
            "ldp x14,x15,[sp,#16*7]",
            "ldp x12,x13,[sp,#16*6]",
            "ldp x10,x11,[sp,#16*5]",
            "ldp x8,x9,[sp,#16*4]",
            "ldp x6,x7,[sp,#16*3]",
            "ldp x4,x5,[sp,#16*2]",
            "ldp x2,x3,[sp,#16*1]",
            "ldp x0,x1,[sp,#16*0]",
            "mov sp, x18",
            "eret",
            p = in(reg) pa,
        );
        loop { core::hint::spin_loop(); }
    }
}
#[panic_handler] fn panic(_:&PanicInfo)->!{loop{core::hint::spin_loop();}}

fn dtb_uart_base(dtb: usize) -> Option<u64> {
    if dtb == 0 { return None; }
    unsafe {
        let base = dtb as *const u8;
        let be32 = |p: *const u8| u32::from_be_bytes([*p, *p.add(1), *p.add(2), *p.add(3)]);
        if be32(base) != 0xd00d_feed { return None; }
        let total = be32(base.add(4)) as usize;
        let off_rsv = be32(base.add(16)) as usize;
        let off_struct = dtb + off_rsv;
        let off_strings = dtb + be32(base.add(12)) as usize;
        let end = dtb + total;
        let mut p = off_struct as *const u8;
        let mut nb: Option<u64> = None; let mut m = false;
        while (p as usize) < end {
            let tok = be32(p); p = p.add(4);
            match tok {
                1 => { let mut l=0; while *p.add(l)!=0 {l+=1;} p=p.add((l+1+3)&!3); nb=None; m=false; }
                2 => { if m { if let Some(b)=nb { return Some(b); } } m=false; }
                3 => { let len=be32(p) as usize; let no=be32(p.add(4)) as usize; p=p.add(8);
                    let nm=(off_strings+no) as *const u8; let val=p; p=p.add((len+3)&!3);
                    let mut nl=0; while *nm.add(nl)!=0 {nl+=1;}
                    let n=core::slice::from_raw_parts(nm,nl);
                    if n==b"compatible" { let cs=core::slice::from_raw_parts(val,len);
                        if has(cs,b"arm,pl011") { m=true; } }
                    else if n==b"reg" && len>=16 {
                        let hi=be32(val) as u64; let lo=be32(val.add(4)) as u64; nb=Some((hi<<32)|lo); } }
                4 => {} 9 => break, _ => {}
            }
        }
        None
    }
}
fn has(cs:&[u8],w:&[u8])->bool{let mut i=0;while i<cs.len(){let s=i;while i<cs.len()&&cs[i]!=0{i+=1;}if &cs[s..i]==w{return true;}i+=1;}false}
