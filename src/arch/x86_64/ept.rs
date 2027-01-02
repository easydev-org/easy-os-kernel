//! Intel EPT (Extended Page Tables) — seL4-style kernel-managed EPT objects.
//!
//! An EPT maps guest-physical addresses (GPA) to host-physical addresses (HPA)
//! for a VMX guest. seL4 exposes the EPT as kernel objects (EPT page tables
//! plus a VCPU pointer to the EPT root); ring-3 never writes the EPTP itself
//! and never builds EPT page tables by hand. This module is the mechanism:
//!
//!   * `create_root`  — allocate a zeroed 4-level EPT root (PML4) frame.
//!   * `destroy_root` — free the root and every lower table reachable from it.
//!   * `map`          — map a 4 KiB or 2 MiB GPA range with R/W/X permissions,
//!                      allocating intermediate tables on demand.
//!   * `unmap`        — clear a GPA mapping (4 KiB or 2 MiB leaf).
//!   * `translate`    — walk the EPT for a GPA, returning HPA | leaf perms.
//!
//! EPT entry layout (Intel SDM 28.2): bits 2:0 = R/W/X, bit 7 = PS (2 MiB leaf
//! in a PDPT/PD entry), bits 51:12 = HPA. Non-leaf entries are present-ignored
//! by hardware but must be readable (R|W|X set, as KVM does).
#![allow(dead_code)]

use crate::pmm;

pub const EPT_R: u64 = 1 << 0;
pub const EPT_W: u64 = 1 << 1;
pub const EPT_X: u64 = 1 << 2;
pub const EPT_PS: u64 = 1 << 7;
const EPT_ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;
const EPT_PERM_MASK: u64 = 0x7;

#[inline]
fn ept_idx(va: u64, level: u32) -> usize {
    ((va >> (12 + 9 * level)) & 0x1ff) as usize
}

fn alloc_table() -> Option<u64> {
    let f = pmm::alloc_frame()?;
    unsafe { core::ptr::write_bytes(crate::arch::pa_to_va(f) as *mut u8, 0, pmm::FRAME_SIZE) };
    Some(f)
}

/// Invalidate cached EPT translations for `root` on the current core
/// (INVEPT single-context; seL4 uses INVEPT after EPT changes). Safe when VMX
/// is not active: CR4.VMXE is checked first (INVEPT would #UD otherwise).
pub fn invept(root: u64) {
    if root == 0 { return; }
    // check CR4.VMXE (bit 13)
    let cr4: u64;
    unsafe { core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nostack)) };
    if cr4 & (1 << 13) == 0 { return; }
    // seL4 `invept(ept_pml4e_t *ept_pml4)`: the descriptor EPTP is the EPT
    // root's PHYSICAL address (`pptr_to_paddr`), walk length 3 (4 levels),
    // memory type 6 (WB). `root` is a kernel pointer (object pptr).
    let root_pa = crate::arch::va_to_pa(root);
    #[repr(C, align(16))]
    struct InveptDesc { eptp: u64, reserved: u64 }
    let d = InveptDesc { eptp: (root_pa & 0x000f_ffff_ffff_f000) | (3 << 3) | 6, reserved: 0 };
    let _: u64;
    unsafe {
        core::arch::asm!(
            "invept {kind}, [{desc}]",
            "setna {ok}",
            kind = in(reg) 1u64, // 1 = single-context
            desc = in(reg) &d,
            ok = out(reg_byte) _,
            options(nostack),
        );
    }
}

/// Allocate a zeroed EPT root (PML4) frame. Returns its physical address.
pub fn create_root() -> Option<u64> { alloc_table().map(crate::arch::pa_to_va) }

/// True if `pa` is the backing page of a live explicit EPT table object
/// (EptPdpt/EptPd/EptPt). Such pages are owned and finalised by their own
/// capability/object, not by the EPT PML4's finalise.
fn table_owned_by_object(pa: u64) -> bool {
    crate::object::ept_table_is_object(pa)
}

/// Free every lower EPT table reachable from `root` that was implicitly
/// allocated by the kernel, leaving `root` itself intact (its page belongs to
/// the EPT PML4 kernel object). Tables owned by explicit capability objects
/// are left for their own finalise, but their implicitly allocated children
/// are still released.
pub fn destroy_root_children(root: u64) {
    if root == 0 { return; }
    for i in 0..512usize {
        let e = unsafe { core::ptr::read_volatile((root as *mut u64).add(i)) };
        if e & EPT_R == 0 { continue; }
        let pa = e & EPT_ADDR_MASK;
        if pa == 0 { continue; }
        release_level(pa, 2);
    }
}

fn release_level(table: u64, level: u32) {
    if table == 0 { return; }
    if level > 0 {
        for i in 0..512usize {
            let e = unsafe { core::ptr::read_volatile((crate::arch::pa_to_va(table) as *mut u64).add(i)) };
            if e & EPT_R == 0 || e & EPT_PS != 0 { continue; }
            let pa = e & EPT_ADDR_MASK;
            if pa != 0 { release_level(pa, level - 1); }
        }
    }
    if !table_owned_by_object(table) {
        pmm::free_frame(table);
    }
}

/// Free every EPT table reachable from `root`, including `root` itself.
pub fn destroy_root(root: u64) {
    if root == 0 { return; }
    destroy_root_children(root);
    pmm::free_frame(crate::arch::va_to_pa(root));
}

fn free_level(table: u64, level: u32) {
    if table == 0 { return; }
    if level > 0 {
        for i in 0..512usize {
            let e = unsafe { core::ptr::read_volatile((crate::arch::pa_to_va(table) as *mut u64).add(i)) };
            if e & EPT_R == 0 || e & EPT_PS != 0 { continue; }
            let pa = e & EPT_ADDR_MASK;
            if pa != 0 { free_level(pa, level - 1); }
        }
    }
    pmm::free_frame(table);
}

/// Ensure the next-level table exists for `entry`.
fn ensure_child(table: u64, idx: usize) -> Option<u64> {
    // `table` is a kernel pointer (root pptr or entry-derived pptr).
    let e = unsafe { core::ptr::read_volatile((table as *mut u64).add(idx)) };
    if e & EPT_R != 0 {
        // An existing 2 MiB / 1 GiB leaf (PS set) blocks the walk: never
        // descend into it as a table nor overwrite it with a new table.
        if e & EPT_PS != 0 { return None; }
        let pa = e & EPT_ADDR_MASK;
        if pa != 0 { return Some(crate::arch::pa_to_va(pa)); }
    }
    let child = alloc_table()?;
    unsafe { core::ptr::write_volatile((table as *mut u64).add(idx), child | EPT_R | EPT_W | EPT_X) };
    Some(crate::arch::pa_to_va(child))
}

/// Map `[gpa, gpa+size)` to `[hpa, hpa+size)` with permission bits `perms`
/// (ept::R / W / X). `size` must be 4096 or 0x20_0000 and both addresses must
/// be aligned to `size`. Existing mappings in the range are replaced only if
/// they are not present (returns false on conflict, like seL4 EPT_Map).
pub fn map(root: u64, gpa: u64, hpa: u64, size: u64, perms: u64) -> bool {
    map_attr(root, gpa, hpa, size, perms, 6)
}

/// seL4 `eptCacheFromVmAttr`: EPT memory type (0=UC, 1=WC, 4=WT, 6=WB; other
/// values default to WB).
pub fn ept_cache_from_attr(attr: u64) -> u64 {
    match attr & 0x7 {
        0 | 1 | 4 | 6 => attr & 0x7,
        _ => 6,
    }
}

/// Map with an explicit EPT memory type in bits 9:11 (seL4 makeEPTPTE type).
pub fn map_attr(root: u64, gpa: u64, hpa: u64, size: u64, perms: u64, mem_type: u64) -> bool {
    if root == 0 || (size != 0x1000 && size != 0x20_0000 && size != 0x4000_0000) { return false; }
    if gpa & (size - 1) != 0 || hpa & (size - 1) != 0 { return false; }
    // seL4 makeEPTPTE / makeEPTPDELargePage: a leaf is always readable and
    // executable when vm_rights != VMKernelOnly; VMKernelOnly has no guest
    // access (callers pass perms == 0, and the invalid leaf is not installed).
    let p = (perms & EPT_PERM_MASK) | ((mem_type & 0x7) << 9);
    let i4 = ept_idx(gpa, 3);
    let i3 = ept_idx(gpa, 2);
    let i2 = ept_idx(gpa, 1);
    let i1 = ept_idx(gpa, 0);
    let pdpt = match ensure_child(root, i4) { Some(t) => t, None => return false };
    if size == 0x4000_0000 {
        // 1 GiB leaf lives in the PDPT (seL4 EPT large page / PDPTE 1G).
        let e = unsafe { core::ptr::read_volatile((pdpt as *mut u64).add(i3)) };
        if e & EPT_R != 0 { return false; }
        unsafe { core::ptr::write_volatile((pdpt as *mut u64).add(i3), (hpa & 0x000f_ffff_c000_0000) | p | EPT_PS) };
        invept(root);
        return true;
    }
    let pd = match ensure_child(pdpt, i3) { Some(t) => t, None => return false };
    if size == 0x20_0000 {
        let e = unsafe { core::ptr::read_volatile((pd as *mut u64).add(i2)) };
        if e & EPT_R != 0 { return false; }
        unsafe { core::ptr::write_volatile((pd as *mut u64).add(i2), (hpa & EPT_ADDR_MASK) | p | EPT_PS) };
        invept(root);
        return true;
    }
    let pt = match ensure_child(pd, i2) { Some(t) => t, None => return false };
    let e = unsafe { core::ptr::read_volatile((pt as *mut u64).add(i1)) };
    if e & EPT_R != 0 { return false; }
    unsafe { core::ptr::write_volatile((pt as *mut u64).add(i1), (hpa & EPT_ADDR_MASK) | p) };
    invept(root);
    true
}

/// Unmap the mapping covering `gpa` (4 KiB or 2 MiB leaf). Returns true if a
/// mapping was removed.
pub fn unmap(root: u64, gpa: u64) -> bool {
    if root == 0 { return false; }
    let i4 = ept_idx(gpa, 3);
    let i3 = ept_idx(gpa, 2);
    let i2 = ept_idx(gpa, 1);
    let i1 = ept_idx(gpa, 0);
    let e4 = unsafe { core::ptr::read_volatile((root as *mut u64).add(i4)) };
    if e4 & EPT_R == 0 { return false; }
    let pdpt = e4 & EPT_ADDR_MASK;
    let e3 = unsafe { core::ptr::read_volatile((crate::arch::pa_to_va(pdpt) as *mut u64).add(i3)) };
    if e3 & EPT_R == 0 { return false; }
    if e3 & EPT_PS != 0 {
        // 1 GiB leaf in the PDPT.
        unsafe { core::ptr::write_volatile((crate::arch::pa_to_va(pdpt) as *mut u64).add(i3), 0) };
        invept(root);
        return true;
    }
    let pd = e3 & EPT_ADDR_MASK;
    let e2 = unsafe { core::ptr::read_volatile((crate::arch::pa_to_va(pd) as *mut u64).add(i2)) };
    if e2 & EPT_R == 0 { return false; }
    if e2 & EPT_PS != 0 {
        unsafe { core::ptr::write_volatile((crate::arch::pa_to_va(pd) as *mut u64).add(i2), 0) };
        invept(root);
        return true;
    }
    let pt = e2 & EPT_ADDR_MASK;
    let e1 = unsafe { core::ptr::read_volatile((crate::arch::pa_to_va(pt) as *mut u64).add(i1)) };
    if e1 & EPT_R == 0 { return false; }
    unsafe { core::ptr::write_volatile((crate::arch::pa_to_va(pt) as *mut u64).add(i1), 0) };
    invept(root);
    true
}

/// Walk the EPT for `gpa`. Returns `(hpa, perms)` for the covering leaf, or
/// None when unmapped.
pub fn translate(root: u64, gpa: u64) -> Option<(u64, u64)> {
    if root == 0 { return None; }
    let i4 = ept_idx(gpa, 3);
    let e4 = unsafe { core::ptr::read_volatile((root as *mut u64).add(i4)) };
    if e4 & EPT_R == 0 { return None; }
    let pdpt = e4 & EPT_ADDR_MASK;
    let i3 = ept_idx(gpa, 2);
    let e3 = unsafe { core::ptr::read_volatile((crate::arch::pa_to_va(pdpt) as *mut u64).add(i3)) };
    if e3 & EPT_R == 0 { return None; }
    if e3 & EPT_PS != 0 {
        let base = e3 & 0x000f_ffff_c000_0000;
        return Some((base | (gpa & 0x3fff_ffff), e3 & EPT_PERM_MASK));
    }
    let pd = e3 & EPT_ADDR_MASK;
    let i2 = ept_idx(gpa, 1);
    let e2 = unsafe { core::ptr::read_volatile((crate::arch::pa_to_va(pd) as *mut u64).add(i2)) };
    if e2 & EPT_R == 0 { return None; }
    if e2 & EPT_PS != 0 {
        let base = e2 & 0x000f_ffff_ffe0_0000;
        return Some((base | (gpa & 0x1f_ffff), e2 & EPT_PERM_MASK));
    }
    let pt = e2 & EPT_ADDR_MASK;
    let i1 = ept_idx(gpa, 0);
    let e1 = unsafe { core::ptr::read_volatile((crate::arch::pa_to_va(pt) as *mut u64).add(i1)) };
    if e1 & EPT_R == 0 { return None; }
    Some(((e1 & EPT_ADDR_MASK) | (gpa & 0xfff), e1 & EPT_PERM_MASK))
}

/// Physical address of the table entry at `level` (1=PDPT,2=PD,3=PT) covering
/// `gpa`, or None when the parent tables are not present.
pub fn table_at(root: u64, level: u32, gpa: u64) -> Option<u64> {
    if root == 0 { return None; }
    let i4 = ept_idx(gpa, 3);
    let e4 = unsafe { core::ptr::read_volatile((root as *const u64).add(i4)) };
    if e4 & EPT_R == 0 { return None; }
    let pdpt = e4 & EPT_ADDR_MASK;
    if level == 1 { return Some(pdpt); }
    let i3 = ept_idx(gpa, 2);
    let e3 = unsafe { core::ptr::read_volatile((crate::arch::pa_to_va(pdpt) as *const u64).add(i3)) };
    if e3 & EPT_R == 0 || e3 & EPT_PS != 0 { return None; }
    let pd = e3 & EPT_ADDR_MASK;
    if level == 2 { return Some(pd); }
    let i2 = ept_idx(gpa, 1);
    let e2 = unsafe { core::ptr::read_volatile((crate::arch::pa_to_va(pd) as *const u64).add(i2)) };
    if e2 & EPT_R == 0 || e2 & EPT_PS != 0 { return None; }
    Some(e2 & EPT_ADDR_MASK)
}

/// Attach a pre-existing lower EPT table at `gpa` (seL4 X86EPTPDPT/PD/PT Map).
pub fn attach_table(root: u64, level: u32, gpa: u64, child_pa: u64) -> bool {
    if root == 0 || child_pa == 0 { return false; }
    let i4 = ept_idx(gpa, 3);
    let i3 = ept_idx(gpa, 2);
    let i2 = ept_idx(gpa, 1);
    let i1 = ept_idx(gpa, 0);
    unsafe {
        if level == 1 {
            // Attach the PDPT under the PML4 at i4. EPT PML4E format: bits 2:0
            // R/W/X, bits 51:12 address (no present bit; hardware treats 0 as
            // not-present). Non-leaf entries use R|W|X.
            let e = (root as *mut u64).add(i4);
            if *e & EPT_ADDR_MASK != 0 { return false; }
            *e = (child_pa & EPT_ADDR_MASK) | EPT_R | EPT_W | EPT_X;
            invept(root);
            return true;
        }
        let e4 = core::ptr::read_volatile((root as *const u64).add(i4));
        if e4 & EPT_R == 0 { return false; }
        let pdpt = e4 & EPT_ADDR_MASK;
        if level == 2 {
            let e = (crate::arch::pa_to_va(pdpt) as *mut u64).add(i3);
            if *e & EPT_ADDR_MASK != 0 { return false; }
            *e = (child_pa & EPT_ADDR_MASK) | EPT_R | EPT_W | EPT_X;
            invept(root);
            return true;
        }
        let e3 = core::ptr::read_volatile((crate::arch::pa_to_va(pdpt) as *const u64).add(i3));
        if e3 & EPT_R == 0 || e3 & EPT_PS != 0 { return false; }
        let pd = e3 & EPT_ADDR_MASK;
        if level == 3 {
            let e = (crate::arch::pa_to_va(pd) as *mut u64).add(i2);
            if *e & EPT_ADDR_MASK != 0 { return false; }
            *e = (child_pa & EPT_ADDR_MASK) | EPT_R | EPT_W | EPT_X;
            invept(root);
            return true;
        }
        let _ = i1;
        false
    }
}

/// Detach a lower EPT table at `gpa` if the parent points to `child_pa`.
pub fn detach_table(root: u64, level: u32, gpa: u64, child_pa: u64) -> bool {
    if root == 0 || child_pa == 0 { return false; }
    let i4 = ept_idx(gpa, 3);
    let i3 = ept_idx(gpa, 2);
    let i2 = ept_idx(gpa, 1);
    unsafe {
        if level == 1 {
            let e = (root as *mut u64).add(i4);
            if *e & EPT_R == 0 || (*e & EPT_ADDR_MASK) != child_pa { return false; }
            *e = 0; invept(root); return true;
        }
        let e4 = core::ptr::read_volatile((root as *const u64).add(i4));
        if e4 & EPT_R == 0 { return false; }
        let pdpt = e4 & EPT_ADDR_MASK;
        if level == 2 {
            let e = (crate::arch::pa_to_va(pdpt) as *mut u64).add(i3);
            if *e & EPT_R == 0 || (*e & EPT_ADDR_MASK) != child_pa { return false; }
            *e = 0; invept(root); return true;
        }
        let e3 = core::ptr::read_volatile((crate::arch::pa_to_va(pdpt) as *const u64).add(i3));
        if e3 & EPT_R == 0 || e3 & EPT_PS != 0 { return false; }
        let pd = e3 & EPT_ADDR_MASK;
        if level == 3 {
            let e = (crate::arch::pa_to_va(pd) as *mut u64).add(i2);
            if *e & EPT_R == 0 || (*e & EPT_ADDR_MASK) != child_pa { return false; }
            *e = 0; invept(root); return true;
        }
        false
    }
}
