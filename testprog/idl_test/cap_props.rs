// Property tests for the kernel capability table (src/cap.rs) — pure logic, no
// asm, so it compiles and runs on the host. Verifies the security invariants:
//  * derive never amplifies rights (result rights ⊆ source rights)
//  * derive requires GRANT and fails without it
//  * revoke removes the entire derivation subtree, leaving siblings intact
//  * revoke_object clears every cap referencing an object id
#![allow(dead_code, unused_imports)]

extern crate alloc;

#[path = "../../src/cap.rs"]
mod cap;
use cap::*;

// cap.rs is self-contained on the host (endpoint index is inline; no object
// module dependency).

fn rng(x: &mut u64) -> u64 {
    *x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    *x
}

#[test]
fn derive_never_amplifies() {
    let mut s = 1u64;
    for _ in 0..20000 {
        let root_rights = Rights((rng(&mut s) as u8) & Rights::ALL.0);
        let req = Rights((rng(&mut s) as u8) & 0x1F);
        let mut t = CapTable::new();
        let slot = t.mint(ObjKind::Endpoint(rng(&mut s) % 50), root_rights, 0).unwrap();
        match t.derive(slot, req) {
            Some(d) => {
                let c = t.get(d).unwrap();
                // No amplification: derived rights ⊆ source rights.
                assert_eq!(c.rights.0 & !root_rights.0, 0);
                assert!(root_rights.contains(c.rights));
            }
            None => {
                // Fails iff no GRANT or requested > source.
                assert!(!(root_rights.contains(Rights::GRANT) && root_rights.contains(req)));
            }
        }
    }
}

#[test]
fn derive_requires_grant() {
    let mut t = CapTable::new();
    let slot = t.mint(ObjKind::Endpoint(1), Rights::READ | Rights::WRITE, 0).unwrap();
    assert!(t.derive(slot, Rights::READ).is_none());
}

#[test]
fn revoke_removes_subtree_keeps_siblings() {
    let mut t = CapTable::new();
    let root = t.mint(ObjKind::Endpoint(7), Rights::ALL, 0).unwrap();
    let c1 = t.derive(root, Rights::READ | Rights::SEND | Rights::GRANT).unwrap();
    let c2 = t.derive(root, Rights::WRITE).unwrap();
    let g1 = t.derive(c1, Rights::READ).unwrap();
    let sib = t.mint(ObjKind::Endpoint(9), Rights::ALL, 0).unwrap();
    // MDB derivation tree is keyed by global capability ids: c1's children are
    // those whose parent_id chain reaches c1.id (g1 here). Revoking c1 removes
    // c1 + g1 in this table (the kernel walks other tables in revoke_cap_subtree).
    let c1_id = t.cap_id_of(c1);
    // Precompute the set of ids in c1's subtree (parent chain reaches c1_id).
    let mut ids = alloc::vec::Vec::new();
    for s in 0..t.capacity() {
        if let Some(c) = t.get(s) { ids.push((c.id, c.parent_id)); }
    }
    let in_sub = |id: u64| {
        let mut cur = id;
        for _ in 0..64 {
            if cur == c1_id { return true; }
            match ids.iter().find(|(i, _)| *i == cur).map(|(_, p)| *p) {
                Some(p) if p != 0 && p != cur => cur = p,
                _ => return false,
            }
        }
        false
    };
    let n = t.revoke_descendants(c1_id, &in_sub);
    assert_eq!(n, 2);
    assert!(t.get(c1).is_none());
    assert!(t.get(g1).is_none());
    assert!(t.get(root).is_some());
    assert!(t.get(c2).is_some());
    assert!(t.get(sib).is_some());
}

#[test]
fn revoke_object_clears_all_refs() {
    let mut t = CapTable::new();
    for i in 0..10 {
        let id = if i % 2 == 0 { 42 } else { 100 + i };
        t.mint(ObjKind::Endpoint(id), Rights::ALL, 0).unwrap();
    }
    let n = t.revoke_object(42);
    assert_eq!(n, 5);
    for slot in 0..MAX_SLOTS {
        if let Some(c) = t.get(slot) {
            assert!(!c.kind.references(42));
        }
    }
}