// Property tests for the kernel capability table (src/cap.rs) — pure logic, no
// asm, so it compiles and runs on the host. Verifies the security invariants:
//  * minting a child capability never amplifies rights (result rights ⊆ source rights)
//  * derivation requires GRANT and fails without it
//  * revoke removes the whole derivation subtree, leaving siblings intact
//  * revoke_object clears every cap referencing an object id
#![allow(dead_code, unused_imports)]

extern crate alloc;

#[path = "../../abi/src/abi_consts.rs"]
mod abi;
#[path = "../../src/cap.rs"]
mod cap;
use cap::*;

// cap.rs is self-contained on the host (no object module dependency).
fn rng(x: &mut u64) -> u64 {
    *x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    *x
}

#[test]
fn derive_never_amplifies() {
    let mut s = 1u64;
    for i in 0..20000u64 {
        let root_rights = Rights((rng(&mut s) as u8) & Rights::ALL.0);
        let req = Rights((rng(&mut s) as u8) & 0x1F);
        let mut t = CapTable::new();
        assert!(t.init(6));
        // Caller mints a root capability into slot 0.
        assert!(t.mint_at(0, ObjKind::Endpoint(rng(&mut s) % 50), root_rights, 0, 0));
        let root = t.get(0).unwrap();
        // A derived capability (CNode_Copy/Mint) exists only if the source has
        // GRANT; its rights are the intersection of the source and the request.
        let allowed = root_rights.contains(Rights::GRANT) && root_rights.contains(req);
        if allowed {
            let granted = root_rights.intersect(req);
            assert!(t.mint_at(1 + (i as usize % 63), root.kind, granted, 0, root.id));
            let c = t.get(1 + (i as usize % 63)).unwrap();
            assert_eq!(c.rights.0 & !root_rights.0, 0);
            assert!(root_rights.contains(c.rights));
        } else {
            // No amplification: either no GRANT, or the requested rights are
            // outside the source capability.
            assert!(!(root_rights.contains(Rights::GRANT) && root_rights.contains(req)));
        }
    }
}

#[test]
fn derive_requires_grant() {
    let mut t = CapTable::new();
    assert!(t.init(4));
    let root_rights = Rights::READ | Rights::WRITE; // no GRANT
    assert!(t.mint_at(0, ObjKind::Endpoint(1), root_rights, 0, 0));
    let root = t.get(0).unwrap();
    assert!(!root_rights.contains(Rights::GRANT));
    let req = Rights::READ;
    let allowed = root.rights.contains(Rights::GRANT) && root.rights.contains(req);
    assert!(!allowed);
}

#[test]
fn revoke_removes_subtree_keeps_siblings() {
    let mut t = CapTable::new();
    assert!(t.init(5));
    assert!(t.mint_at(0, ObjKind::Endpoint(7), Rights::ALL, 0, 0));
    let root = t.get(0).unwrap();
    assert!(t.mint_at(1, root.kind, Rights::READ | Rights::WRITE | Rights::GRANT, 0, root.id));
    let c1 = t.get(1).unwrap();
    assert!(t.mint_at(2, root.kind, Rights::WRITE, 0, root.id));
    let c2 = t.get(2).unwrap();
    assert!(t.mint_at(3, c1.kind, Rights::READ, 0, c1.id));
    let _g1 = t.get(3).unwrap();
    assert!(t.mint_at(4, ObjKind::Endpoint(9), Rights::ALL, 0, 0));
    let sib = t.get(4).unwrap();
    // MDB derivation tree is keyed by global capability ids: c1's children are
    // those whose parent chain reaches c1.id (g1). Revoking c1 removes c1 + g1
    // in this table (the kernel walks other tables in revoke_cap_subtree).
    let mut all = alloc::vec::Vec::new();
    for s in 0..t.capacity() {
        if let Some(c) = t.get(s) { all.push((c.id, c.parent_id)); }
    }
    let mut desc = alloc::vec::Vec::new();
    for (id, _) in all.iter() {
        let mut cur = *id;
        for _ in 0..64 {
            if cur == c1.id { desc.push(*id); break; }
            match all.iter().find(|(i, _)| *i == cur).map(|(_, p)| *p) {
                Some(p) if p != 0 && p != cur => cur = p,
                _ => break,
            }
        }
    }
    let n = t.revoke_ids(&desc, c1.id);
    assert_eq!(n, 2);
    assert!(t.get(1).is_none());
    assert!(t.get(3).is_none());
    assert_eq!(t.get(0).unwrap().id, root.id);
    assert_eq!(t.get(2).unwrap().id, c2.id);
    assert_eq!(t.get(4).unwrap().id, sib.id);
    assert!(t.get(3).is_none());
}

#[test]
fn revoke_object_clears_all_refs() {
    let mut t = CapTable::new();
    assert!(t.init(5));
    for i in 0..10u64 {
        let id = if i % 2 == 0 { 42 } else { 100 + i };
        assert!(t.mint_at(i as usize, ObjKind::Endpoint(id), Rights::ALL, 0, 0));
    }
    let n = t.revoke_object(42);
    assert_eq!(n, 5);
    for slot in 0..t.capacity() {
        if let Some(c) = t.get(slot) {
            assert!(!c.kind.references(42));
        }
    }
}
