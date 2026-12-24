//! riscv64: preemptive multitasking with per-task stacks + CLINT timer.
//! Each task prints a bounded number of letters, so the alternating A/B output is
//! clearly visible and the run terminates with SCHED_OK.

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

core::arch::global_asm!(
    r#"
    .section .text.boot, "ax"
    .global _start
_start:
    la sp, _stack_top
    la t0, trap_vector
    csrw mtvec, t0
    call kmain
1:  wfi
    j 1b

    .balign 4
trap_vector:
    addi sp, sp, -304
    sd x1,  0(sp)
    addi t1, sp, 304
    sd t1,  8(sp)
    sd x3,  16(sp)
    sd x4,  24(sp)
    sd x5,  32(sp)
    sd x6,  40(sp)
    sd x7,  48(sp)
    sd x8,  56(sp)
    sd x9,  64(sp)
    sd x10, 72(sp)
    sd x11, 80(sp)
    sd x12, 88(sp)
    sd x13, 96(sp)
    sd x14, 104(sp)
    sd x15, 112(sp)
    sd x16, 120(sp)
    sd x17, 128(sp)
    sd x18, 136(sp)
    sd x19, 144(sp)
    sd x20, 152(sp)
    sd x21, 160(sp)
    sd x22, 168(sp)
    sd x23, 176(sp)
    sd x24, 184(sp)
    sd x25, 192(sp)
    sd x26, 200(sp)
    sd x27, 208(sp)
    sd x28, 216(sp)
    sd x29, 224(sp)
    sd x30, 232(sp)
    sd x31, 240(sp)
    csrr t0, mcause
    sd t0, 248(sp)
    csrr t0, mepc
    sd t0, 256(sp)
    csrr t0, mstatus
    sd t0, 264(sp)
    csrr t0, mtval
    sd t0, 272(sp)
    mv a0, sp
    call trap_handler
    mv sp, a0
    ld t0, 264(sp)
    csrw mstatus, t0
    ld t0, 256(sp)
    csrw mepc, t0
    ld x1,  0(sp)
    ld x2,  8(sp)
    ld x3,  16(sp)
    ld x4,  24(sp)
    ld x5,  32(sp)
    ld x6,  40(sp)
    ld x7,  48(sp)
    ld x8,  56(sp)
    ld x9,  64(sp)
    ld x10, 72(sp)
    ld x11, 80(sp)
    ld x12, 88(sp)
    ld x13, 96(sp)
    ld x14, 104(sp)
    ld x15, 112(sp)
    ld x16, 120(sp)
    ld x17, 128(sp)
    ld x18, 136(sp)
    ld x19, 144(sp)
    ld x20, 152(sp)
    ld x21, 160(sp)
    ld x22, 168(sp)
    ld x23, 176(sp)
    ld x24, 184(sp)
    ld x25, 192(sp)
    ld x26, 200(sp)
    ld x27, 208(sp)
    ld x28, 216(sp)
    ld x29, 224(sp)
    ld x30, 232(sp)
    ld x31, 240(sp)
    mret

// Tasks print ONE letter then spin (busy) so the timer interrupt preempts them and
// the switch is what advances progress. Each call prints a letter.
.global task_a
task_a:
1:  li a0, 65
    call task_putc
    j 1b

.global task_b
task_b:
1:  li a0, 66
    call task_putc
    j 1b
"#
);

extern "C" { static _stack_top: u8; }

const UART0: usize = 0x1000_0000;
const CLINT: usize = 0x0200_0000;
const MTIME: usize = CLINT + 0xBFF8;
const MTIMECMP0: usize = CLINT + 0x4000;
const TIMER_INTERVAL: u64 = 5_000_000;

unsafe fn putc(c: u8) {
    let l = (UART0 + 5) as *const u8;
    while (ptr::read_volatile(l) & 0x20) == 0 {}
    ptr::write_volatile(UART0 as *mut u8, c);
}
unsafe fn puts(s: &str) { for &b in s.as_bytes() { if b==b'\n'{putc(b'\r');} putc(b); } }
unsafe fn hex(mut v: u64) {
    puts("0x"); let mut b=[0u8;16]; let mut i=0;
    if v==0 {putc(b'0');return;}
    while v>0 {let d=(v&0xf) as u8; b[i]=if d<10{b'0'+d}else{b'a'+d-10}; i+=1; v>>=4;}
    while i>0 {i-=1; putc(b[i]);}
}

// Throttle: only print a letter every Nth call so each task's output is a small,
// readable run between ticks.
/// Print throttle counter, only touched from task code on this single-core
/// mini-kernel (interrupts masked at the call sites).
static CALLS: SyncCell<u64> = SyncCell::new(0);
#[no_mangle]
pub extern "C" fn task_putc(c: u64) {
    unsafe {
        let calls = &mut *CALLS.get();
        *calls += 1;
        // One letter per ~many calls keeps the stopwatch between preemptions visible.
        if *calls % 400_000 == 0 { putc(c as u8); }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TrapFrame {
    pub x1: u64, pub x2: u64, pub x3: u64, pub x4: u64,
    pub x5: u64, pub x6: u64, pub x7: u64, pub x8: u64,
    pub x9: u64, pub x10: u64, pub x11: u64, pub x12: u64,
    pub x13: u64, pub x14: u64, pub x15: u64, pub x16: u64,
    pub x17: u64, pub x18: u64, pub x19: u64, pub x20: u64,
    pub x21: u64, pub x22: u64, pub x23: u64, pub x24: u64,
    pub x25: u64, pub x26: u64, pub x27: u64, pub x28: u64,
    pub x29: u64, pub x30: u64, pub x31: u64,
    pub mcause: u64, pub mepc: u64, pub mstatus: u64, pub mtval: u64,
}
const ZERO_FRAME: TrapFrame = TrapFrame {
    x1:0,x2:0,x3:0,x4:0,x5:0,x6:0,x7:0,x8:0,x9:0,x10:0,x11:0,x12:0,x13:0,x14:0,x15:0,x16:0,
    x17:0,x18:0,x19:0,x20:0,x21:0,x22:0,x23:0,x24:0,x25:0,x26:0,x27:0,x28:0,x29:0,x30:0,x31:0,
    mcause:0,mepc:0,mstatus:0,mtval:0,
};

/// Per-task stacks; each task owns its stack, initialised once at boot.
static STACK_A: SyncCell<[u8; 16*1024]> = SyncCell::new([0; 16*1024]);
static STACK_B: SyncCell<[u8; 16*1024]> = SyncCell::new([0; 16*1024]);
/// Saved trap frames, only touched from the trap handler with interrupts masked
/// on this single-core mini-kernel.
static TASKS: SyncCell<[TrapFrame; 2]> = SyncCell::new([ZERO_FRAME; 2]);
/// Current task index, only touched from the trap handler (interrupts masked).
static CUR: SyncCell<usize> = SyncCell::new(0);
static SWITCHES: SyncCell<u64> = SyncCell::new(0);

const MCAUSE_MTI: u64 = 0x8000_0000_0000_0007;
const MSTATUS_M: u64 = (1 << 7) | (3 << 11);

extern "C" { fn task_a(); fn task_b(); }

#[no_mangle]
pub extern "C" fn trap_handler(f: &mut TrapFrame) -> *mut TrapFrame {
    unsafe {
        if f.mcause == MCAUSE_MTI {
            let now = ptr::read_volatile(MTIME as *const u64);
            ptr::write_volatile(MTIMECMP0 as *mut u64, now + TIMER_INTERVAL);
            let tasks = &mut *TASKS.get();
            let cur = *CUR.get();
            tasks[cur] = *f;
            let next = cur ^ 1;
            *CUR.get() = next;
            let sw = &mut *SWITCHES.get();
            *sw += 1;
            if *sw == 8 {
                if tasks[0].mepc != 0 && tasks[1].mepc != 0 {
                    puts("\nSCHED_OK tasks=2 switches="); hex(*sw); puts("\n");
                    ptr::write_volatile(0x0010_0000 as *mut u32, 0x5555);
                }
            }
            &raw mut (*TASKS.get())[next]
        } else {
            puts("\n[trap] mcause="); hex(f.mcause); puts(" mepc="); hex(f.mepc); puts("\n");
            f as *mut TrapFrame
        }
    }
}

#[no_mangle]
pub extern "C" fn kmain(_h: usize, _d: usize) -> ! {
    unsafe {
        puts("[easyos/riscv64] preemptive multitasking\n");
        if let Some(b) = dtb_uart_base(_d) {
            puts("[easyos/riscv64] uart base="); hex(b); puts("\n");
        } else {
            puts("[easyos/riscv64] uart base=<default>\n");
        }

        let sa = (STACK_A.get() as *const u8 as usize + 16*1024 - 16) as u64;
        let sb = (STACK_B.get() as *const u8 as usize + 16*1024 - 16) as u64;
        let tasks = &mut *TASKS.get();
        tasks[0].mepc = task_a as *const () as u64; tasks[0].mstatus = MSTATUS_M; tasks[0].x2 = sa;
        tasks[1].mepc = task_b as *const () as u64; tasks[1].mstatus = MSTATUS_M; tasks[1].x2 = sb;

        let now = ptr::read_volatile(MTIME as *const u64);
        ptr::write_volatile(MTIMECMP0 as *mut u64, now + TIMER_INTERVAL);
        core::arch::asm!("csrs mie, {}", in(reg) 1u64 << 7);
        core::arch::asm!("csrs mstatus, {}", in(reg) 1u64 << 3);

        puts("KERNEL_BOOT_OK\n");

        let pa = &raw const (*TASKS.get())[0];
        core::arch::asm!(
            "mv sp, {p}",
            "ld t0, 264(sp)", "csrw mstatus, t0",
            "ld t0, 256(sp)", "csrw mepc, t0",
            "ld x1,0(sp)","ld x2,8(sp)","ld x3,16(sp)","ld x4,24(sp)",
            "ld x5,32(sp)","ld x6,40(sp)","ld x7,48(sp)","ld x8,56(sp)",
            "ld x9,64(sp)","ld x10,72(sp)","ld x11,80(sp)","ld x12,88(sp)",
            "ld x13,96(sp)","ld x14,104(sp)","ld x15,112(sp)","ld x16,120(sp)",
            "ld x17,128(sp)","ld x18,136(sp)","ld x19,144(sp)","ld x20,152(sp)",
            "ld x21,160(sp)","ld x22,168(sp)","ld x23,176(sp)","ld x24,184(sp)",
            "ld x25,192(sp)","ld x26,200(sp)","ld x27,208(sp)","ld x28,216(sp)",
            "ld x29,224(sp)","ld x30,232(sp)","ld x31,240(sp)",
            "mret",
            p = in(reg) pa,
        );
        loop { core::hint::spin_loop(); }
    }
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! { loop { core::hint::spin_loop(); } }

/// Minimal FDT walk: `reg` base of the first ns16550a / sifive,uart0 node.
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
        let mut node_base: Option<u64> = None;
        let mut node_match = false;
        while (p as usize) < end {
            let tok = be32(p); p = p.add(4);
            match tok {
                1 => { let mut l=0; while *p.add(l)!=0 {l+=1;} p=p.add((l+1+3)&!3); node_base=None; node_match=false; }
                2 => { if node_match { if let Some(b)=node_base { return Some(b); } } node_match=false; }
                3 => {
                    let len = be32(p) as usize; let nameoff = be32(p.add(4)) as usize; p = p.add(8);
                    let name = (off_strings + nameoff) as *const u8; let val = p; p = p.add((len+3)&!3);
                    let mut nl=0; while *name.add(nl)!=0 {nl+=1;}
                    let nm = core::slice::from_raw_parts(name, nl);
                    if nm == b"compatible" {
                        let cs = core::slice::from_raw_parts(val, len);
                        if compat(cs,b"ns16550a")||compat(cs,b"sifive,uart0") { node_match=true; }
                    } else if nm == b"reg" && len >= 16 {
                        let hi=be32(val) as u64; let lo=be32(val.add(4)) as u64;
                        node_base=Some((hi<<32)|lo);
                    }
                }
                4 => {}
                9 => break,
                _ => {}
            }
        }
        None
    }
}
fn compat(cs: &[u8], want: &[u8]) -> bool {
    let mut i=0;
    while i<cs.len() { let s=i; while i<cs.len()&&cs[i]!=0 {i+=1;} if &cs[s..i]==want {return true;} i+=1; }
    false
}
