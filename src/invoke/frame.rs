//! `op()` arms for the frame subsystem (moved verbatim from syscall.rs).

use crate::sched;
use crate::syscall::*;
use crate::error::{ERR_FAILED_LOOKUP, ERR_INVALID_CAPABILITY, ERR_INVALID_STATE, ERR_MISSING_CAPABILITY, ERR_OUT_OF_MEMORY};

pub(crate) fn dispatch(tid: usize, code: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> Option<u64> {
    let _ = a4;
    let _ = a3;
    Some(match code {
        OP_SHARED_MAP => {
            // rdi = cap slot. If that cap references a shared-page object, map its
            // physical frame into the caller's address space; return the user VA.
            let slot = a0 as usize;            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::SharedPage(id) => {
                        // Rights enforcement: the cap must grant READ to map, and
                        // WRITE to be mapped writable (a READ-only cap is mapped
                        // read-only — no privilege escalation via mapping).
                        if !c.rights.contains(crate::cap::Rights::READ) {
                            ERR_MISSING_CAPABILITY
                        } else {
                            match sched::map_shared_with_rights(tid, id, c.rights) {
                                Some(va) => va,
                                None => ERR_OUT_OF_MEMORY,
                            }
                        }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_SHARED_PHYS => {
            // rdi = SharedPage cap slot. Returns the physical address of the
            // page (identity-mapped, so a ring-3 driver can put it in DMA rings).
            let slot = a0 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::SharedPage(id) => {
                        crate::object::shared_frame(id).unwrap_or(ERR_FAILED_LOOKUP)
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_REGION_CREATE => {
            // rdi = pages, rsi = untyped cap slot (u64::MAX = kernel-chosen allocation).
            // rdx = byte offset into the untyped (0 for kernel-chosen).
            // Preferred form carves the region from caller-owned untyped memory
            // (seL4-style); the kernel-chosen form is used by scatter regions (guest RAM).
            let pages = a0 as usize;
            let uslot = a1;
            let off = a2;
            let carved = if uslot == u64::MAX {
                // kernel-chosen allocation; if a contiguous run isn't
                // available, fall back to a non-contiguous (scatter) region so a
                // large guest RAM does not require one physically contiguous run.
                crate::object::create_region(pages)
                    .or_else(|| crate::object::create_region_scatter(pages))
            } else {
                match  { sched::task_mut_ref(tid).caps.get(uslot as usize) } {
                    Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                        crate::cap::ObjKind::Untyped(uid) => {
                            crate::object::untyped_retype_region(uid, off, pages)
                        }
                        _ => return Some(ERR_INVALID_CAPABILITY),
                    },
                    _ => return Some(ERR_MISSING_CAPABILITY),
                }
            };
            match carved {
                Some(id) => match  { sched::task_mut_ref(tid).caps.mint(crate::cap::ObjKind::SharedRegion(id), crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT, 0) } {
                    Some(slot) => slot as u64,
                    None => { let _ = crate::object::destroy(id); ERR_OUT_OF_MEMORY }
                },
                None => ERR_OUT_OF_MEMORY,
            }
        }
        OP_REGION_MAP => {
            let slot = a0 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::SharedRegion(id) => {
                        if c.rights.contains(crate::cap::Rights::READ) {
                            sched::map_region_with_rights(tid, id, c.rights).unwrap_or(ERR_OUT_OF_MEMORY)
                        } else {
                            ERR_MISSING_CAPABILITY
                        }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                None => ERR_INVALID_CAPABILITY,
            }
        }
        OP_REGION_PHYS => {
            let slot = a0 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::SharedRegion(id) => sched::region_phys(id).unwrap_or(ERR_FAILED_LOOKUP),
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_REGION_FRAME => {
            // rdi = region cap slot, rsi = page index -> host-physical address of
            // that page (uniform for contiguous and scatter regions).
            let slot = a0 as usize;
            let p = a1 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::SharedRegion(id) => {
                        crate::object::region_frame(id, p).unwrap_or(ERR_FAILED_LOOKUP)
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_REGION_PAGES => {
            // rdi = region cap slot -> number of 4 KiB pages in the region.
            let slot = a0 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::SharedRegion(id) => {
                        match crate::object::region_pages(id) {
                            Some(n) => n as u64,
                            None => ERR_FAILED_LOOKUP,
                        }
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_DEVICE_MAP => {
            // rdi = Device cap slot. Maps the device's MMIO window into the
            // caller's address space (user-accessible, cache disabled). Returns
            // the virtual address of the window (= physical, identity-mapped).
            let slot = a0 as usize;
            // Rights enforcement: a device cap must grant READ or WRITE to map,
            // and the mapping is writable only if the cap carries WRITE (seL4
            // Page_Map: no rights amplification from a read-only Device cap).
            let dev = match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ)
                    || c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Device(id) => Some((id, c.rights.contains(crate::cap::Rights::WRITE))),
                    _ => None,
                },
                _ => None,
            };
            let (dev_id, dev_write) = match dev {
                Some(v) => v,
                None => return Some(ERR_INVALID_CAPABILITY),
            };
            match crate::object::device_mmio(dev_id) {
                Some((base, len)) => {
                    let cr3 =  { sched::task_mut_ref(tid).cr3 };
                    if cr3 == 0 {
                        ERR_INVALID_STATE
                    } else {
                        // Map the device MMIO window at a high user VA
                        // (PML4[1]) so every page-table level can be U/S=1
                        // without exposing the kernel's low identity map.
                        let va_base = crate::user::DEVICE_VA_BASE + (base & 0xffff);
                        let mut off = 0u64;
                        let end = (len + 0xfff) & !0xfff;
                        while off < end {
                            crate::paging::map_mmio_user_rw(cr3, va_base + off, base + off, dev_write);
                            off += 0x1000;
                        }
                        va_base
                    }
                }
                None => ERR_FAILED_LOOKUP,
            }
        }
        OP_DEVICE_IRQ => {
            // a0 = Device cap slot (READ) -> platform IRQ line, or ERR_*.
            let slot = a0 as usize;
            match  { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::Device(id) => {
                        crate::object::device_irq(id).map(|i| i as u64).unwrap_or(ERR_FAILED_LOOKUP)
                    }
                    _ => ERR_INVALID_CAPABILITY,
                },
                _ => ERR_INVALID_CAPABILITY,
            }
        }
        OP_PLATFORM_DEVICE => {
            // rdi = virtio-mmio slot index. Mints a Device capability covering
            // that slot's MMIO window into the caller's table. Returns the cap
            // slot, or ERR_*.
            let slot_idx = a0;
            match crate::platform::slot_window(slot_idx) {
                Some((base, len)) => {
                    match crate::object::create_full(crate::object::ObjType::Device, base, len) {
                        Some(id) => {
                            if let Some(irq) = crate::platform::slot_irq(slot_idx) {
                                if irq < 255 {
                                    crate::object::set_device_irq(id, irq as u8);
                                }
                            }
                            let kind = crate::cap::ObjKind::Device(id);
                            match  { sched::task_mut_ref(tid).caps.mint(kind, crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT, 0) } {
                                Some(slot) => slot as u64,
                                None => ERR_OUT_OF_MEMORY,
                            }
                        }
                        None => ERR_OUT_OF_MEMORY,
                    }
                }
                None => ERR_FAILED_LOOKUP,
            }
        }
        _ => return None,
    })
}
