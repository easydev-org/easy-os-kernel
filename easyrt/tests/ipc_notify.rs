//! ipc_notify — Endpoint Call/ReplyRecv with a reply object + Notification
//! badge delivery (seL4 model) over base-linux primitives.
#![no_std]
#![no_main]
use easyrt as e;
const PASS: u64 = 0xA0_0003;
const FAIL: u64 = 0xA0_00FF;
fn fail(b: u64) -> ! { e::log(FAIL | (b << 16)); e::exit(1) }
fn main() -> ! {
    unsafe {
        let ut = e::bi(e::BI_UNTYPED);
        // Endpoint + Notification + Reply + badged notification cap.
        if e::untyped_retype(ut, e::OT_ENDPOINT, 4, e::SELF_CNODE, 0, 0, 100, 1).is_err() { fail(1) }
        if e::untyped_retype(ut, e::OT_NOTIFICATION, 6, e::SELF_CNODE, 0, 0, 101, 1).is_err() { fail(2) }
        if e::untyped_retype(ut, e::OT_REPLY, 5, e::SELF_CNODE, 0, 0, 102, 1).is_err() { fail(3) }
        if e::cnode_mint(103, 64, e::SELF_CNODE, 101, 64, e::CAP_SEND | e::CAP_RECV, 0xCAFE, e::SELF_CNODE).is_err() { fail(4) }
        // Notification: signal with badge, wait returns badge.
        let n = e::Notification(103);
        n.signal(0);
        let b = n.wait();
        if b != 0xCAFE { fail(5) }
        // Endpoint Call/ReplyRecv across fork: child = server, parent = client.
        // Two cap slots: 100 uses the socket's first fd, 110 its peer.
        if !e::linux::endpoint_alias(100, 110) { fail(6) }
        let pid = match e::linux::fork() { None => fail(7), Some(p) => p };
        if pid == 0 {
            // child server: recv on 110 with reply object 102, then reply +1.
            let info = e::recv(110, 102);
            if e::mi_length(info) != 1 { e::exit(1) }
            let msg = e::Message::from_ipc(info);
            let mut rep = e::Message::new(0);
            rep.push(msg.get(0).wrapping_add(1));
            let info2 = e::reply_recv(110, 102, rep.info, &rep.words[..1], &[]);
            // serve the second request then exit (reply via the Reply cap)
            let m2 = e::Message::from_ipc(info2);
            let mut r2 = e::Message::new(0);
            r2.push(m2.get(0).wrapping_add(1));
            e::reply_send(102, r2.info, &r2.words[..1], &[]);
            e::exit(0);
        }
        // parent client: two Calls on 100.
        let mut m = e::Message::new(0);
        m.push(41);
        let r = e::Endpoint(100).call(&m);
        if r.get(0) != 42 { fail(8) }
        let mut m2 = e::Message::new(0);
        m2.push(100);
        let r2 = e::Endpoint(100).call(&m2);
        if r2.get(0) != 101 { fail(9) }
        if e::linux::wait_child(pid) != 0 { fail(10) }
    }
    e::log(PASS);
    e::exit(0);
}
e::easy_entry!(main);
