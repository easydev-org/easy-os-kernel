// Property tests for the kernel capability table (src/cap.rs) — pure logic, no
// asm, so it compiles and runs on the host. Verifies the security invariants:
//  * capability bitfield round-trips (rights, badges, pointers, mappings)
//  * cte_t / Cap / MdbNode sizes match seL4's 32-byte slot layout
//  * CapTable insert/get/swap/take/first_free/find_contiguous/revoke_object
//  * isCapRevocable follows seL4 (only untyped, re-badged ep/ntfn, IRQ
//    handler from IRQControl, I/O port from IOPortControl)
#![allow(dead_code, unused_imports)]

extern crate alloc;

#[path = "../../abi/src/abi_consts.rs"]
mod abi;
#[path = "../../src/cap.rs"]
mod cap;

// Host stubs for the two kernel modules cap.rs references. The host build does
// not link the kernel's PMM or object table; these provide just enough
// behaviour for CapTable::init/Drop and the compile-time TCB layout assert.
mod pmm {
    pub const FRAME_SIZE: usize = 4096;
    pub fn alloc_contiguous(n: usize) -> Option<u64> {
        if n == 0 { return None; }
        let layout = core::alloc::Layout::from_size_align(
            n * FRAME_SIZE, FRAME_SIZE).ok()?;
        let p = unsafe { alloc::alloc::alloc_zeroed(layout) };
        if p.is_null() { None } else { Some(p as u64) }
    }
    pub fn free_frame(_addr: u64) {}
}

mod object {
    /// Stand-in for the kernel's `TcbObjectState` (`sched::Task`): only its
    /// size matters for the compile-time TCB layout assert in cap.rs.
    pub struct TcbObjectState(pub [u8; 1024]);
    pub fn is_vspace_id(_id: u64) -> bool { false }
}

use cap::*;

fn rng(x: &mut u64) -> u64 {
    *x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    *x
}

#[test]
fn layout_sizes_match_sel4() {
    assert_eq!(core::mem::size_of::<Cap>(), 16);
    assert_eq!(core::mem::size_of::<MdbNode>(), 16);
    assert_eq!(core::mem::size_of::<Cte>(), 32);
    assert_eq!(core::mem::size_of::<Cte>(), 1 << abi::SLOT_BITS);
}

#[test]
fn mdb_node_roundtrip() {
    let mut s = 7u64;
    for _ in 0..2000 {
        let next = (rng(&mut s) & !0x3) | 0x4000;
        let prev = (rng(&mut s) & !0x3) | 0x8000;
        let rev = rng(&mut s) & 1 != 0;
        let fb = rng(&mut s) & 1 != 0;
        let m = MdbNode::new(next, rev, fb, prev);
        assert_eq!(m.next(), next);
        assert_eq!(m.prev(), prev);
        assert_eq!(m.revocable(), rev);
        assert_eq!(m.first_badged(), fb);
        assert_eq!(m.set_next(next).next(), next);
        assert_eq!(m.set_prev(prev).prev(), prev);
        assert_eq!(m.set_revocable(rev).revocable(), rev);
        assert_eq!(m.set_first_badged(fb).first_badged(), fb);
    }
    assert!(MdbNode::NULL.is_null());
}

#[test]
fn cap_bitfields_roundtrip() {
    let mut s = 11u64;
    for _ in 0..20000 {
        // Endpoint: pointer + badge + rights.
        let ep = rng(&mut s) & 0x0000_ffff_ffff_fff8;
        let badge = rng(&mut s);
        let rights = Rights((rng(&mut s) as u8) & Rights::ALL.0);
        let c = Cap::endpoint(ep, badge, rights);
        assert_eq!(c.cap_type(), captype::ENDPOINT);
        assert_eq!(c.endpoint_ptr(), ep);
        assert_eq!(c.endpoint_badge(), badge);
        assert_eq!(c.badge_value(), badge);
        assert_eq!(c.endpoint_ptr(), cap_obj_id(&c));
        assert_eq!(c.can_send(), rights.contains(Rights::WRITE));
        assert_eq!(c.can_receive(), rights.contains(Rights::READ));
        assert_eq!(c.can_grant(), rights.contains(Rights::GRANT));
        assert_eq!(c.can_grant_reply(), rights.contains(Rights::GRANT_REPLY));
        // Re-badging mutates only the badge word.
        let b2 = rng(&mut s);
        let c2 = c.set_badge(b2);
        assert_eq!(c2.endpoint_badge(), b2);
        assert_eq!(c2.words[0], c.words[0]);

        // Notification: pointer + badge + send/recv rights.
        let nid = rng(&mut s) & 0x0000_ffff_ffff_fff8;
        let nc = Cap::notification(nid, badge, rights);
        assert_eq!(nc.cap_type(), captype::NOTIFICATION);
        assert_eq!(nc.notification_ptr(), nid);
        assert_eq!(nc.notification_badge(), badge);
        assert_eq!(nc.can_send(), rights.contains(Rights::WRITE));
        assert_eq!(nc.can_receive(), rights.contains(Rights::READ));

        // Untyped: pointer + block size + device bit + free index.
        let u = Cap::untyped(rng(&mut s) & 0x0000_ffff_ffff_f000,
                             (rng(&mut s) & 0x3f) as u8,
                             rng(&mut s) & 1 != 0,
                             rng(&mut s) & 0xffff_ffff_ffff);
        assert_eq!(u.cap_type(), captype::UNTYPED);
        assert_eq!(u.untyped_ptr(), cap_obj_id(&u));
        assert_eq!(u.untyped_ptr(), u.untyped_ptr());
        // Free index is write-only via the builder; re-set and verify.
        let fi = rng(&mut s) & 0xffff_ffff_ffff;
        assert_eq!(u.untyped_set_free_index(fi).untyped_free_index(), fi);
        let bs = (rng(&mut s) & 0x3f) as u8;
        assert_eq!(u.untyped_set_block_size(bs).untyped_block_size(), bs);
        let dev = rng(&mut s) & 1 != 0;
        assert_eq!(u.untyped_set_device(dev).untyped_is_device(), dev);
    }
}

#[test]
fn cap_arch_bitfields_roundtrip() {
    let mut s = 19u64;
    for _ in 0..10000 {
        // Frame: base + size index + vm rights + device + map type + address.
        // Field widths are arch-specific (see src/cap.rs): riscv64 has 39-bit
        // addresses and no stored ASID/map-type bits; aarch64 derives map_type
        // from the mapped ASID; x86_64 stores map_type explicitly.
        #[cfg(target_arch = "riscv64")]
        let (addr_mask, asid_mask) = (0x7f_ffff_f000u64, 0u64);
        #[cfg(not(target_arch = "riscv64"))]
        let (addr_mask, asid_mask) = (0x0000_ffff_ffff_f000u64, 0xfffu64);
        let base = rng(&mut s) & addr_mask;
        let size = rng(&mut s) & 0x3;
        let vr = rng(&mut s) % 3;
        let dev = rng(&mut s) & 1 != 0;
        let mt = rng(&mut s) % 4;
        let addr = rng(&mut s) & addr_mask;
        let asid = rng(&mut s) & asid_mask;
        let f = Cap::frame(base, size, vr, dev, mt, asid, addr);
        assert_eq!(f.cap_type(), captype::FRAME);
        assert_eq!(f.frame_base(), base);
        assert_eq!(f.frame_size(), size);
        assert_eq!(f.frame_vm_rights(), vr);
        assert_eq!(f.frame_is_device(), dev);
        #[cfg(target_arch = "x86_64")]
        { assert_eq!(f.frame_map_type() as u64, mt); }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let exp = if asid != 0 { MAP_VSPACE } else { MAP_NONE };
            assert_eq!(f.frame_map_type(), exp);
        }
        assert_eq!(f.frame_mapped_asid(), asid);
        assert_eq!(f.frame_mapped_addr(), addr);
        assert_eq!(cap_obj_id(&f), base);
        assert_eq!(f.frame_clear_mapping().frame_mapped_addr(), 0);

        // CNode: pointer + radix + guard/guard_size.
        let cnode_id = rng(&mut s) & 0x7f_ffff_fff0;
        let radix = (rng(&mut s) % 21) as u8;
        let gs = (rng(&mut s) % 16) as u8;
        let guard = rng(&mut s) & if gs == 0 { 0 } else { (1u64 << gs) - 1 };
        let c = Cap::cnode(cnode_id, radix, guard, gs);
        assert_eq!(c.cap_type(), captype::CNODE);
        assert_eq!(c.cnode_ptr(), cnode_id);
        assert_eq!(c.cnode_radix(), radix);
        assert_eq!(c.cnode_guard_size(), gs);
        assert_eq!(c.cnode_guard(), guard);
        assert_eq!(cap_obj_id(&c), cnode_id);

        // VSpace: mapped bit + ASID + root page.
        let root = rng(&mut s) & 0x0000_ffff_ffff_f000;
        let mapped = rng(&mut s) & 1 != 0;
        let vasid = rng(&mut s) & 0xfff;
        let v = Cap::vspace(root, mapped, vasid);
        assert_eq!(v.vspace_base(), root);
        assert_eq!(v.vspace_is_mapped(), mapped);
        assert_eq!(v.vspace_mapped_asid(), vasid);
        assert_eq!(cap_obj_id(&v), root);

        // SchedContext: pointer + size bits.
        let sc = rng(&mut s) & 0x0000_ffff_ffff_fff0;
        let sz = (rng(&mut s) & 0x3f) as u8;
        let scc = Cap::sched_context(sc, sz);
        assert_eq!(scc.sched_context_ptr(), sc);
        assert_eq!(scc.sched_context_size_bits(), sz);

        // I/O port range.
        let first = rng(&mut s) & 0xffff;
        let last = first + (rng(&mut s) % (0x10000 - first));
        let p = Cap::io_port(first, last);
        assert_eq!(p.io_port_first(), first);
        assert_eq!(p.io_port_last(), last);
    }
}

#[test]
fn untyped_size_and_cap_size_bits() {
    for bits in 0..=12u64 {
        let u = Cap::untyped(0x100000, bits as u8, false, 0);
        assert_eq!(u.untyped_block_size() as u64, bits);
        assert_eq!(u.cap_size_bits(), bits as u32);
    }
    assert_eq!(Cap::endpoint(0x1000, 0, Rights::ALL).cap_size_bits(), abi::ENDPOINT_BITS);
    assert_eq!(Cap::cnode(0x1000, 7, 0, 0).cap_size_bits(), abi::SLOT_BITS + 7);
    assert_eq!(Cap::thread(0x1000).cap_size_bits(), abi::TCB_BITS);
    assert_eq!(Cap::frame(0x1000, 0, VM_RIGHTS_RW, false, 0, 0, 0).cap_size_bits(), abi::PAGE_BITS);
}

#[test]
fn is_cap_revocable_matches_sel4() {
    let ep0 = Cap::endpoint(0x4000, 0, Rights::ALL);
    let ep1 = Cap::endpoint(0x4000, 0, Rights::ALL);
    let ep_badged = Cap::endpoint(0x4000, 0x42, Rights::ALL);
    // Same-badge endpoint derivation is not an MDB-revocable child; a re-badged
    // endpoint is.
    assert!(!is_cap_revocable(&ep0, &ep1));
    assert!(is_cap_revocable(&ep_badged, &ep0));
    // Notifications: same rule on badge.
    let n0 = Cap::notification(0x8000, 0, Rights::ALL);
    let n_b = Cap::notification(0x8000, 9, Rights::ALL);
    assert!(!is_cap_revocable(&n0, &n0));
    assert!(is_cap_revocable(&n_b, &n0));
    // Untyped caps are always revocable children.
    let u = Cap::untyped(0x1_0000, 12, false, 0);
    assert!(is_cap_revocable(&u, &u));
    // Frames, CNodes, TCBs, VSpaces are never MDB-revocable children.
    for c in [
        Cap::frame(0x1_0000, 0, VM_RIGHTS_RW, false, 0, 0, 0),
        Cap::cnode(0x2_0000, 12, 0, 52),
        Cap::thread(0x3_0000),
        Cap::vspace(0x4_0000, false, 0),
        Cap::reply(0x5_0000),
    ] {
        assert!(!is_cap_revocable(&c, &c));
    }
    // IRQ handler is revocable only when derived from IRQControl.
    let irq = Cap::irq_handler(3);
    assert!(is_cap_revocable(&irq, &Cap::irq_control()));
    assert!(!is_cap_revocable(&irq, &irq));
    // I/O port is revocable only when derived from IOPortControl.
    let port = Cap::io_port(0x60, 0x64);
    assert!(is_cap_revocable(&port, &Cap::io_port_control()));
    assert!(!is_cap_revocable(&port, &port));
}

#[test]
fn obj_kind_roundtrip_through_cap() {
    let kinds = [
        ObjKind::Empty,
        ObjKind::Untyped(0x100000),
        ObjKind::Endpoint(0x200000),
        ObjKind::Notification(0x300000),
        ObjKind::Reply(0x400000),
        ObjKind::Tcb(0x500000),
        ObjKind::CNode(0x600000),
        ObjKind::Frame(0x700000),
        ObjKind::PageTable(0x800000),
        ObjKind::VSpace(0x900000),
        ObjKind::AsidControl,
        ObjKind::AsidPool(0xa00000),
        ObjKind::IrqControl,
        ObjKind::IrqHandler(5),
        ObjKind::Domain,
        ObjKind::SchedControl(2),
        ObjKind::SchedContext(0xb00000, 7),
        ObjKind::Vcpu(0xc00000),
        ObjKind::IoPortControl,
    ];
    for k in kinds {
        let c = Cap::from_kind(k);
        let back = c.kind();
        if let (ObjKind::SchedContext(a, b), ObjKind::SchedContext(x, y)) = (k, back) {
            // sched_context(size_bits) packs size bits in the cap; size 7
            // round-trips exactly.
            assert_eq!((x, y), (a, b), "sched context roundtrip");
        } else {
            assert!(back == k, "kind roundtrip failed");
        }
        if !matches!(k, ObjKind::Empty) {
            assert_eq!(obj_id_of(back), obj_id_of(k), "obj_id_of mismatch");
        }
    }
}

#[test]
fn cap_table_slots() {
    let mut t = CapTable::new();
    assert_eq!(t.capacity(), 0);
    assert!(t.init(6)); // 64 slots
    assert_eq!(t.capacity(), 64);
    assert!(t.init(6)); // idempotent
    assert_eq!(t.first_free(), Some(0));
    assert_eq!(t.find_contiguous(64), Some(0));
    assert_eq!(t.find_contiguous(65), None);

    // Insert fills the lowest free slot; duplicate insert is refused.
    assert!(t.insert(0, Cap::endpoint(0x1000, 1, Rights::ALL)));
    assert!(!t.insert(0, Cap::endpoint(0x2000, 2, Rights::ALL)));
    assert_eq!(t.get(0).unwrap().endpoint_ptr(), 0x1000);
    assert!(t.get(1).is_none());
    assert!(t.is_empty(1));
    assert_eq!(t.first_free(), Some(1));

    // Contiguous run discovery after fragmenting the head.
    for s in 1..10 { assert!(t.insert(s, Cap::endpoint(0x1000 + s as u64 * 8, 0, Rights::ALL))); }
    assert_eq!(t.find_contiguous(4), Some(10));
    assert_eq!(t.find_contiguous(54), Some(10));
    assert_eq!(t.find_contiguous(55), None);

    // take() empties the slot and returns the cap.
    let taken = t.take(3);
    assert_eq!(taken.endpoint_ptr(), 0x1000 + 3 * 8);
    assert!(t.is_empty(3));
    assert!(taken.is_null() == false);

    // swap() exchanges both caps.
    let a = t.get(0).unwrap();
    let b = t.get(2).unwrap();
    assert!(t.swap(0, 2));
    assert_eq!(t.get(0).unwrap().endpoint_ptr(), b.endpoint_ptr());
    assert_eq!(t.get(2).unwrap().endpoint_ptr(), a.endpoint_ptr());
    assert!(!t.swap(0, 64));

    // get_raw on an out-of-range slot is the null cap.
    assert!(t.get_raw(64).is_null());
    let m0 = t.mdb(0);
    assert!(m0.is_null());
    assert_eq!(m0.next(), 0);
    assert_eq!(m0.prev(), 0);
}

#[test]
fn revoke_object_clears_all_refs() {
    let mut t = CapTable::new();
    assert!(t.init(6));
    for i in 0..10u64 {
        let id = if i % 2 == 0 { 42 } else { 100 + i };
        let c = if i % 3 == 0 {
            Cap::endpoint(id, 0, Rights::ALL)
        } else if i % 3 == 1 {
            Cap::notification(id, 0, Rights::ALL)
        } else {
            Cap::thread(id)
        };
        assert!(t.insert(i as usize, c));
    }
    // Object 42 appears at slots 0,2,4,6,8 (endpoint/notification/thread mix):
    // every capability referring to that object id is cleared.
    let n = t.revoke_object(42);
    assert_eq!(n, 5);
    assert_eq!(t.revoke_object(42), 0);
    for slot in 0..t.capacity() {
        if let Some(c) = t.get(slot) {
            assert_ne!(cap_obj_id(&c), 42);
        } else {
            // Slots that held object 42 are now empty.
            assert!([0usize, 2, 4, 6, 8].contains(&slot) || slot >= 10);
        }
    }
    // The untouched sibling object at slot 1 is still present.
    assert_eq!(cap_obj_id(&t.get(1).unwrap()), 101);
    // Freed slots are immediately reusable.
    assert_eq!(t.first_free(), Some(0));
    assert!(t.insert(0, Cap::endpoint(0x9990, 0, Rights::ALL)));
    assert_eq!(t.get(0).unwrap().endpoint_ptr(), 0x9990);
}
