//! safe_stage2 — easyrt::safe stage 2 (CNode/SchedContext/Tcb/ProcessBuilder,
//! Mmio, Dma, IrqHandler) over the seL4 ABI mock on base-linux.
#![no_std]
#![no_main]
#![deny(unsafe_code)]
use easyrt as e;
use easyrt::safe::{
    CNode, Dma, Endpoint, Frame, IrqControl, Mmio, Notification, ProcessBuilder, Rights,
    SchedContext, Tcb, Untyped, VSpace,
};

const PASS: u64 = 0xA0_0006;
const FAIL: u64 = 0xA0_00FF;
fn fail(b: u64) -> ! { e::log(FAIL | (b << 16)); e::exit(1) }

pub extern "C" fn child_idle(_arg: u64) -> ! {
    loop { easyrt::safe::yield_now(); }
}

fn main() -> ! {
    // The boot untyped (base-linux mock BootInfo) and its slot.
    let ut_slot = easyrt::safe::boot_untyped_slot();
    if ut_slot == 0 { fail(1) }
    let ut = match Untyped::from_slot(ut_slot) { Ok(u) => u, Err(_) => fail(2) };

    // 1) CNode retype + guarded mint view.
    let cnode = match ut.retype_cnode(8) { Ok(c) => c, Err(_) => fail(3) };
    if cnode.radix_bits() != 8 { fail(4) }
    let guard = cnode.root_guard_data();
    if guard != 56 { fail(5) }
    let view = match cnode.mint_view(Rights::ALL, guard) { Ok(v) => v, Err(_) => fail(6) };
    if view.radix_bits() != 8 { fail(7) }

    // 2) SchedContext + SchedControl from BootInfo.
    let sc = match ut.retype_sched_context(7) { Ok(s) => s, Err(_) => fail(8) };
    let ctrl = match easyrt::safe::SchedControl::from_bootinfo() { Ok(c) => c, Err(_) => fail(9) };
    if sc.configure_round_robin(&ctrl, 100_000, 100_000).is_err() { fail(10) }

    // 3) TCB configure + schedule params + entry registers.
    let tcb = match ut.retype_tcb() { Ok(t) => t, Err(_) => fail(11) };
    let ipc = match ut.retype_frame() { Ok(f) => f, Err(_) => fail(12) };
    let root = VSpace::root();
    let ipc_va: u64 = 0x7000_0000_1000;
    let ipc_map = match ipc.map(&root, ipc_va, Rights::READ_WRITE, &ut) { Ok(m) => m, Err(_) => fail(13) };
    if ipc_map.va() != ipc_va { fail(14) }
    let view2 = match cnode.mint_view(Rights::ALL, guard) { Ok(v) => v, Err(_) => fail(15) };
    if tcb.configure(&view2, 0, &root, ipc_va, ipc_frame_ref(&ipc_map)).is_err() { fail(16) }
    let auth = Tcb::self_tcb();
    if tcb.set_sched_params(&auth, 100, 100, &sc).is_err() { fail(17) }
    if tcb.set_entry(child_idle as *const () as usize as u64, 0x7000_0000_3000).is_err() { fail(18) }
    if tcb.suspend().is_err() { fail(19) }

    // 4) ProcessBuilder: full child process from a child untyped.
    let put = match ut.retype_child(18) { Ok(u) => u, Err(_) => fail(20) };
    let proc = match ProcessBuilder::new(&put, child_idle as *const () as usize as u64)
        .ipc_buffer_va(0x7000_0000_5000)
        .stack(0x7000_0000_6000, 2)
        .priority(100)
        .build()
    {
        Ok(p) => p, Err(_) => fail(21),
    };
    if proc.ipc_va() != 0x7000_0000_5000 { fail(22) }
    if proc.stack_top() != 0x7000_0000_8000 - 16 { fail(23) }
    if proc.start().is_err() { fail(24) }
    if proc.suspend().is_err() { fail(25) }
    if proc.tcb().suspend().is_err() { fail(26) }
    drop(proc);
    drop(put);

    // 5) MMIO window: volatile register access with bounds/alignment checks.
    let f = match ut.retype_frame() { Ok(f) => f, Err(_) => fail(27) };
    let mmio_va: u64 = 0x7000_0000_9000;
    let mmio = match Mmio::map(f, mmio_va, Rights::READ_WRITE, &ut) { Ok(m) => m, Err(_) => fail(28) };
    if mmio.len() != 4096 { fail(29) }
    if mmio.write32(0x10, 0xDEAD_BEEF).is_err() { fail(30) }
    if mmio.read32(0x10) != Ok(0xDEAD_BEEF) { fail(31) }
    if mmio.write64(0x40, 0x0123_4567_89AB_CDEF).is_err() { fail(32) }
    if mmio.read64(0x40) != Ok(0x0123_4567_89AB_CDEF) { fail(33) }
    if mmio.write16(0x20, 0xCAFE).is_err() || mmio.read16(0x20) != Ok(0xCAFE) { fail(34) }
    if mmio.write8(0x30, 0x5A).is_err() || mmio.read8(0x30) != Ok(0x5A) { fail(35) }
    if mmio.read32(0x1000).is_ok() { fail(36) }
    if mmio.read32(0x11).is_ok() { fail(37) }
    drop(mmio);

    // 6) DMA buffer: physical address + safe slices.
    let f = match ut.retype_frame() { Ok(f) => f, Err(_) => fail(38) };
    let dma_va: u64 = 0x7000_0000_A000;
    let mut dma = match Dma::new(f, dma_va, Rights::READ_WRITE, &ut) { Ok(d) => d, Err(_) => fail(39) };
    if dma.len() != 4096 || dma.va() != dma_va { fail(40) }
    if dma.phys() == 0 { fail(41) }
    if dma.phys_at(0x100) != Ok(dma.phys() + 0x100) { fail(42) }
    if dma.phys_at(4096).is_ok() { fail(43) }
    dma.as_mut_slice()[0] = 0xAB;
    dma.as_mut_slice()[4095] = 0xCD;
    if dma.as_slice()[0] != 0xAB || dma.as_slice()[4095] != 0xCD { fail(44) }
    drop(dma);

    // 7) IRQ control -> handler -> notification binding -> ack/clear.
    let irqctl = IrqControl::new();
    let mut handler = None;
    #[cfg(target_arch = "x86_64")]
    {
        if let Ok(h) = irqctl.issue_ioapic(0, 5, 1, 0, 4) { handler = Some(h); }
    }
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    {
        if let Ok(h) = irqctl.issue_trigger(50, false) { handler = Some(h); }
    }
    let handler = match handler { Some(h) => h, None => fail(45) };
    let n = match ut.retype_notification() { Ok(n) => n, Err(_) => fail(46) };
    if handler.bind_notification(&n).is_err() { fail(47) }
    if handler.clear().is_err() { fail(48) }
    if handler.ack().is_err() { fail(49) }

    // 8) Interop primitives (kernel #37): raw slot access, borrowed caps,
    // into_raw, batched retype into explicit slots.
    let ep2 = match ut.retype_endpoint() { Ok(ep) => ep, Err(_) => fail(50) };
    if ep2.slot() == 0 { fail(60) }
    let ep2_raw = ep2.slot();
    let ep2_borrowed = match Endpoint::borrow_slot(ep2_raw) { Ok(e) => e, Err(_) => fail(61) };
    if ep2_borrowed.slot() != ep2_raw { fail(62) }
    // into_raw: keeps the cap alive and releases safe tracking; then the slot
    // can be adopted again with from_slot.
    let ep2_slot = ep2.into_raw();
    if ep2_slot != ep2_raw { fail(65) }
    if easyrt::safe::cap_identify(ep2_slot) != 4 { fail(66) }
    let ep2_owned_again = match Endpoint::from_slot(ep2_slot) { Ok(e) => e, Err(_) => fail(63) };
    if ep2_owned_again.slot() != ep2_raw { fail(64) }
    drop(ep2_owned_again);
    // A borrowed Frame can be mapped without consuming the cap.
    let f3 = match ut.retype_frame() { Ok(f) => f, Err(_) => fail(67) };
    let f3_slot = f3.slot();
    let f3_ref = match Frame::from_slot_borrowed(f3_slot) { Ok(f) => f, Err(_) => fail(68) };
    let mref_va: u64 = 0x7000_0000_B000;
    let mut mref = match f3_ref.map_ref(&root, mref_va, Rights::READ_WRITE, &ut) { Ok(m) => m, Err(_) => fail(69) };
    if mref.len() != 4096 { fail(70) }
    mref.bytes_mut()[0] = 0x77;
    if mref.bytes()[0] != 0x77 { fail(71) }
    drop(mref);
    if easyrt::safe::cap_identify(f3_slot) != 1 { fail(72) }
    drop(f3_ref);
    if easyrt::safe::cap_identify(f3_slot) != 1 { fail(73) }
    drop(f3);
    // Batched retype into explicit slots: 4 contiguous Frames at 0x2000.
    let base: u64 = 0x300;
    if ut.retype_frames_at(base, 4).is_err() { fail(74) }
    for i in 0..4u64 {
        if easyrt::safe::cap_identify(base + i) != 1 { fail(75) }
        let fb = match Frame::from_slot_borrowed(base + i) { Ok(f) => f, Err(_) => fail(76) };
        drop(fb);
    }
    for i in 0..4u64 { let _ = easyrt::safe::delete_slot(base + i); }

    // 9) Fault delegation + full register context (issue #38).
    {
        let ep = match ut.retype_endpoint() { Ok(e) => e, Err(_) => fail(80) };
        let tcb3 = match ut.retype_tcb() { Ok(t) => t, Err(_) => fail(81) };
        let ipc3 = match ut.retype_frame() { Ok(f) => f, Err(_) => fail(82) };
        let ipc3_va: u64 = 0x7000_0000_C000;
        let ipc3_map = match ipc3.map(&root, ipc3_va, Rights::READ_WRITE, &ut) { Ok(m) => m, Err(_) => fail(83) };
        let v3 = match cnode.mint_view(Rights::ALL, guard) { Ok(v) => v, Err(_) => fail(84) };
        if tcb3.configure_with_fault(&v3, 0, &root, ipc3_va, ipc_frame_ref(&ipc3_map), Some(&ep)).is_err() { fail(85) }
        if tcb3.set_space_with_fault(&v3, 0, &root, None).is_err() { fail(86) }
        let mut regs_in = [0u64; 20];
        regs_in[0] = 0x1111_2222_3333_4444;
        regs_in[18] = 0x5555_6666_7777_8888;
        regs_in[19] = 0x9999_AAAA_BBBB_CCCC;
        if tcb3.write_registers(&regs_in, false).is_err() { fail(87) }
        let mut regs_out = [0u64; 20];
        let n = match tcb3.read_registers(&mut regs_out) { Ok(n) => n, Err(_) => fail(88) };
        if n != 20 { fail(89) }
        if regs_out[0] != regs_in[0] || regs_out[18] != regs_in[18] || regs_out[19] != regs_in[19] { fail(90) }
        let n2 = match tcb3.read_registers_suspend(&mut regs_out) { Ok(n) => n, Err(_) => fail(91) };
        if n2 != 20 { fail(92) }
        let sc3 = match ut.retype_sched_context(7) { Ok(s) => s, Err(_) => fail(93) };
        if sc3.configure_round_robin(&ctrl, 100_000, 100_000).is_err() { fail(94) }
        if tcb3.set_sched_params_with_fault(&auth, 100, 100, &sc3, Some(&ep)).is_err() { fail(95) }
        if tcb3.set_fault_endpoint(&auth, &sc3, 100, 100, None).is_err() { fail(96) }
    }
    // 9b) CNode copy_into / mint_into into a child CSpace.
    {
        let cn3 = match ut.retype_cnode(8) { Ok(c) => c, Err(_) => fail(100) };
        let ep3 = match ut.retype_endpoint() { Ok(e) => e, Err(_) => fail(101) };
        if cn3.copy_into(16, ep3.slot(), Rights::READ_WRITE).is_err() { fail(102) }
        if cn3.mint_into(17, ep3.slot(), Rights::READ_WRITE, 0x77).is_err() { fail(103) }
        // copying into an occupied slot is DeleteFirst
        match cn3.copy_into(16, ep3.slot(), Rights::READ_WRITE) {
            Err(e::Error::DeleteFirst) => {}
            _ => fail(104),
        }
    }
    // 9c) ProcessBuilder grant + startup page + kill/wait.
    {
        let put2 = match ut.retype_child(18) { Ok(u) => u, Err(_) => fail(110) };
        let epg = match ut.retype_endpoint() { Ok(e) => e, Err(_) => fail(111) };
        let spf = match ut.retype_frame() { Ok(f) => f, Err(_) => fail(112) };
        let fep = match ut.retype_endpoint() { Ok(e) => e, Err(_) => fail(113) };
        let proc2 = match ProcessBuilder::new(&put2, child_idle as *const () as usize as u64)
            .ipc_buffer_va(0x7000_0000_D000)
            .stack(0x7000_0000_E000, 2)
            .priority(100)
            .fault_endpoint(&fep)
            .grant(16, epg.slot(), Rights::READ_WRITE)
            .grant_badged(17, epg.slot(), Rights::READ_WRITE, 0x55)
            .startup_page(spf, 0x7000_0001_0000, &[b"child", b"--flag"], &[b"K=V"], &[16, 17])
            .build()
        {
            Ok(p) => p, Err(_) => fail(114),
        };
        if proc2.start().is_err() { fail(115) }
        if !proc2.is_running() { fail(116) }
        if proc2.kill().is_err() { fail(117) }
        if proc2.wait() != Ok(0) { fail(118) }
        if proc2.is_running() { fail(119) }
        drop(proc2);
        drop(put2);
    }
    // 10) Typed endpoints/notifications still construct cleanly.
    let _ep = match ut.retype_endpoint() { Ok(ep) => ep, Err(_) => fail(50) };
    let _ep2 = match Endpoint::from_slot(0) { Ok(_) => fail(51), Err(_) => () };
    let _ = Frame::from_slot(0).is_err();
    let _ = Notification::from_slot(0).is_err();
    let _ = SchedContext::from_slot(0).is_err();
    let _ = CNode::from_slot(0, 8).is_err();

    e::log(PASS);
    e::exit(0);
}

/// Borrow the IPC-buffer Frame capability out of its mapping (the mapping owns
/// the cap; the TCB takes a derived copy, so the frame must stay alive).
fn ipc_frame_ref(m: &easyrt::safe::MappedFrame) -> &Frame {
    m.frame_cap()
}

e::easy_entry!(main);
