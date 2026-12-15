//! aarch64 timer interrupts, done right: QEMU `-machine virt,secure=on` starts in
//! EL3. We drop to SECURE EL1 (SCR_EL3 keeps secure world, ERET to EL1h), install
//! the vector table in VBAR_EL1, configure the GICv2 (all group0) and the physical
//! timer (PPI 30). Interrupts then arrive at the EL1 vector and are acked/EOI'd.
//! Marker: TIMER_OK.
//!
//! Why EL3 first: verified CurrentEL=3 under secure=on (and 1 without it). The
//! vector table and GIC group0 both only work from EL1, so dropping is required.

#![no_std]
#![no_main]
use core::panic::PanicInfo;
use core::ptr;

core::arch::global_asm!(r#"
.section .text.boot, "ax"
.global _start
_start:
    // We are in EL3 (secure=on). Configure and drop to secure EL1h.
    msr daifset, #0xf
    // SCR_EL3: keep secure (NS=0), allow EL1/EL0, set RW=1 for 64-bit lower ELs.
    mov x0, #0x430        // RW(bit10)=1, HCE? ; NS(bit0)=0, IRQ/FIQ bits keep
    msr scr_el3, x0
    // SPSR_EL3: target EL1h, all interrupts masked on entry (we unmask in EL1).
    mov x0, #0x3c5        // M[3:0]=0101 (EL1h), DAIF masked
    msr spsr_el3, x0
    // ELR_EL3 = el1_entry
    ldr x0, =el1_entry
    msr elr_el3, x0
    eret

el1_entry:
    // Now in secure EL1h. Set up stack + vector table.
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
    b irq_stub          // EL1h IRQ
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
.balign 4
irq_stub:
    sub sp, sp, #(34*8)
    stp x0,x1,[sp,#16*0]
    stp x2,x3,[sp,#16*1]
    stp x4,x5,[sp,#16*2]
    stp x6,x7,[sp,#16*3]
    stp x8,x9,[sp,#16*4]
    stp x10,x11,[sp,#16*5]
    stp x12,x13,[sp,#16*6]
    stp x14,x15,[sp,#16*7]
    stp x16,x17,[sp,#16*8]
    stp x18,x19,[sp,#16*9]
    stp x20,x21,[sp,#16*10]
    stp x22,x23,[sp,#16*11]
    stp x24,x25,[sp,#16*12]
    stp x26,x27,[sp,#16*13]
    stp x28,x29,[sp,#16*14]
    mrs x21, elr_el1
    mrs x22, spsr_el1
    mrs x23, sp_el0
    stp x30,x21,[sp,#16*15]
    stp x22,x23,[sp,#16*16]
    mov x0, sp
    bl irq_handler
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
    ldp x18,x19,[sp,#16*9]
    ldp x16,x17,[sp,#16*8]
    ldp x14,x15,[sp,#16*7]
    ldp x12,x13,[sp,#16*6]
    ldp x10,x11,[sp,#16*5]
    ldp x8,x9,[sp,#16*4]
    ldp x6,x7,[sp,#16*3]
    ldp x4,x5,[sp,#16*2]
    ldp x2,x3,[sp,#16*1]
    ldp x0,x1,[sp,#16*0]
    add sp, sp, #(34*8)
    eret
.balign 4
sync_stub:
    mrs x0, esr_el1
    mrs x1, elr_el1
    bl sync_handler
1:  wfe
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

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TrapFrame { pub x:[u64;31], pub elr:u64, pub spsr:u64, pub sp_el0:u64 }

static mut TICKS: u64 = 0;

#[no_mangle]
pub extern "C" fn irq_handler(_f:&mut TrapFrame) {
    unsafe {
        let iar = ptr::read_volatile((GICC+0x00C) as *const u32);
        let id = iar & 0x3ff;
        if id == PPI_CNTP || id == PPI_CNTV {
            TICKS += 1;
            core::arch::asm!("msr cntp_tval_el0, {}", in(reg) 62_500_000u64/20);
            core::arch::asm!("msr cntv_tval_el0, {}", in(reg) 62_500_000u64/20);
            if TICKS <= 3 { puts("TICK\n"); }
        }
        if id != 1023 { ptr::write_volatile((GICC+0x010) as *mut u32, iar); }
        dsb();
    }
}

#[no_mangle]
pub extern "C" fn sync_handler(esr:u64, elr:u64)->!{unsafe{puts("[sync] esr=");hex(esr);puts(" elr=");hex(elr);puts("\n");}loop{core::hint::spin_loop();}}



#[no_mangle]
pub extern "C" fn kmain(_x0: usize) -> ! {
    unsafe {
        let cur: u64; core::arch::asm!("mrs {}, CurrentEL", out(reg) cur);
        puts("[easyos/aarch64] EL3->EL1 timer interrupts. EL now="); hex((cur>>2)&3); puts("\n");
        if let Some(b) = dtb_uart_base(0x4800_0000) {
            puts("[easyos/aarch64] uart base="); hex(b); puts("\n");
        }
        // GIC all group0, enable CNTP PPI30 + CNTV PPI27.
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
        core::arch::asm!("msr cntp_ctl_el0, {}", in(reg) 1u64);
        core::arch::asm!("msr cntp_tval_el0, {}", in(reg) 62_500_000u64/20);
        core::arch::asm!("msr cntv_ctl_el0, {}", in(reg) 1u64);
        core::arch::asm!("msr cntv_tval_el0, {}", in(reg) 62_500_000u64/20);
        dsb();
        puts("KERNEL_BOOT_OK\n");
        core::arch::asm!("msr daifclr, #0xf");
        let mut spin=0u64;
        while TICKS < 3 && spin < 300_000_000 { core::arch::asm!("isb"); spin+=1; }
        puts("TICKS="); hex(TICKS); puts("\n");
        if TICKS>=1 { puts("TIMER_OK\n"); } else { puts("TIMER_FAIL\n"); }
        loop { core::arch::asm!("wfe"); }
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
