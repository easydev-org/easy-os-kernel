//! base-linux IPC microbenchmark: Call+ReplyRecv round-trip ns/op.
//!
//! Build/run (same flags as base_linux_regress.sh):
//!   rustc --edition 2021 --target x86_64-unknown-linux-gnu -O -C panic=abort \
//!     -C link-arg=-nostdlib -C link-arg=-static -C link-arg=-no-pie \
//!     -L dependency=build/base-linux --extern easyrt=build/base-linux/libeasyrt.rlib \
//!     --extern easy_abi=build/base-linux/libeasy_abi.rlib \
//!     easyrt/tests/bench_ipc.rs -o build/base-linux/bench_ipc
//!   build/base-linux/bench_ipc
//! Compare against a native Linux AF_UNIX SOCK_SEQPACKET ping-pong (~10-11 us/op).
#![no_std]
#![no_main]
use easyrt as e;

const N: u64 = 200_000;
const WARM: u64 = 2000;

fn put_u64(v: u64) {
    let mut b = [0u8; 20];
    let mut n = 0usize;
    let mut x = v;
    if x == 0 { b[0] = b'0'; n = 1; }
    while x > 0 { b[n] = b'0' + (x % 10) as u8; n += 1; x /= 10; }
    let mut out = [0u8; 20];
    for i in 0..n { out[i] = b[n - 1 - i]; }
    e::console_write(&out[..n]);
}

fn main() -> ! {
    unsafe {
        let ut = e::bi(e::BI_UNTYPED);
        if e::untyped_retype(ut, e::OT_ENDPOINT, 4, e::SELF_CNODE, 0, 0, 100, 1).is_err() { e::exit(1) }
        if e::untyped_retype(ut, e::OT_REPLY, 5, e::SELF_CNODE, 0, 0, 102, 1).is_err() { e::exit(2) }
        if e::untyped_retype(ut, e::OT_NOTIFICATION, 6, e::SELF_CNODE, 0, 0, 104, 1).is_err() { e::exit(7) }
        // Notification signal + wait (same-thread eventfd round trip).
        {
            let n = e::Notification(104);
            for _ in 0..WARM { n.signal(0); let _ = n.wait(); }
            let t0 = e::linux::mono_ns();
            for _ in 0..N { n.signal(0); let _ = n.wait(); }
            let t1 = e::linux::mono_ns();
            e::console_write(b"notify_roundtrip_ns_per_op=");
            put_u64((t1 - t0) / N);
            e::console_write(b"\n");
        }
        if !e::linux::endpoint_alias(100, 110) { e::exit(3) }
        let pid = match e::linux::fork() { None => e::exit(4), Some(p) => p };
        if pid == 0 {
            let mut info = e::recv(110, 102);
            loop {
                let msg = e::Message::from_ipc(info);
                let w = msg.get(0);
                let mut rep = e::Message::new(0);
                if w == 0xFFFF {
                    rep.push(0);
                    e::reply_send(102, rep.info, &rep.words[..1], &[]);
                    e::exit(0);
                }
                rep.push(w.wrapping_add(1));
                info = e::reply_recv(110, 102, rep.info, &rep.words[..1], &[]);
            }
        }
        let mut m = e::Message::new(0);
        m.push(41);
        for _ in 0..WARM {
            let r = e::Endpoint(100).call(&m);
            if r.get(0) != 42 { e::exit(5) }
        }
        let t0 = e::linux::mono_ns();
        for _ in 0..N {
            let r = e::Endpoint(100).call(&m);
            if r.get(0) != 42 { e::exit(6) }
        }
        let t1 = e::linux::mono_ns();
        e::console_write(b"call_roundtrip_ns_per_op=");
        put_u64((t1 - t0) / N);
        e::console_write(b"\n");
        let mut stop = e::Message::new(0);
        stop.push(0xFFFF);
        let _ = e::Endpoint(100).call(&stop);
        let _ = e::linux::wait_child(pid);
        e::exit(0);
    }
}
e::easy_entry!(main);
