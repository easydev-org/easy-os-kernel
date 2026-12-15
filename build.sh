#!/usr/bin/env bash
# Build the M2 Rust microkernel and (optionally) boot it on qemu -machine microvm.
set -euo pipefail

cd "$(dirname "$0")"
export PATH=/root/.cargo/bin:$PATH

OUT=build
mkdir -p "$OUT"

# User-space runtime lives in a SEPARATE repository (easy-os-userland), not vendored
# here. Point USERLAND at it (default: sibling checkout ../easy-os-userland; override
# with the USERLAND env var, e.g. in CI where it is cloned alongside this repo).
USERLAND="${USERLAND:-$PWD/../easy-os-userland}"
if [ ! -f "$USERLAND/build.sh" ]; then
  echo "[build] ERROR: userland repo not found at $USERLAND" >&2
  echo "[build]        clone easy-os-userland next to this repo, or set USERLAND=/path/to/easy-os-userland" >&2
  exit 1
fi
UL="$USERLAND/build"

echo "[build] wrapping bzImage"
ld -r -b binary -o "$OUT/bzImage_bin.o" testprog/bzImage.bin
ld -r -b binary -o "$OUT/vmlinux_bin.o" testprog/vmlinux.bin
ld -r -b binary -o "$OUT/initramfs_bin.o" testprog/initramfs.cpio
ld -r -b binary -o "$OUT/fc_vmlinux_bin.o" testprog/fc_vmlinux.bin
ld -r -b binary -o "$OUT/unikraft_bin.o" testprog/unikraft.bin
ld -r -b binary -o "$OUT/netbsd_bin.o" testprog/netbsd.bin
ld -r -b binary -o "$OUT/freebsd_bin.o" testprog/freebsd.bin
ld -r -b binary -o "$OUT/rootfs_img.o" testprog/rootfs.img

echo "[build] building embedded test server ELF"
./testprog/build.sh >/dev/null
( cd "$USERLAND" && ./build.sh >/dev/null )
cp testprog/build/hello_elf.o "$OUT/hello_elf.o"
cp "$UL/virtio_input_rs_elf.o" "$OUT/virtio_input_rs_elf.o" 2>/dev/null || true
cp "$UL/virtio_blk_rs_elf.o" "$OUT/virtio_blk_rs_elf.o"
cp "$UL/virtio_gpu_rs_elf.o" "$OUT/virtio_gpu_rs_elf.o" 2>/dev/null || true
cp "$UL/wayland_compositor_rs_elf.o" "$OUT/wayland_compositor_rs_elf.o" 2>/dev/null || true
cp "$UL/wayland_client_rs_elf.o" "$OUT/wayland_client_rs_elf.o" 2>/dev/null || true
cp "$UL/sqfs_rs_elf.o" "$OUT/sqfs_rs_elf.o"
cp "$UL/vmm_rs_elf.o" "$OUT/vmm_rs_elf.o" 2>/dev/null || true
cp "$UL/hello_rs_elf.o" "$OUT/hello_rs_elf.o" 2>/dev/null || true
cp "$UL/calcserver_rs_elf.o" "$OUT/calcserver_rs_elf.o"
cp "$UL/calcclient_rs_elf.o" "$OUT/calcclient_rs_elf.o"
cp "$UL/init_rs_elf.o" "$OUT/init_rs_elf.o"
cp testprog/build/dynprog_elf.o "$OUT/dynprog_elf.o"
cp testprog/build/user_elf.o "$OUT/user_elf.o"
cp testprog/build/sender_elf.o "$OUT/sender_elf.o"
cp testprog/build/receiver_elf.o "$OUT/receiver_elf.o"
cp testprog/build/spinner_elf.o "$OUT/spinner_elf.o"
cp testprog/build/clockclient_elf.o "$OUT/clockclient_elf.o"
cp testprog/build/randomsrv_elf.o "$OUT/randomsrv_elf.o"
cp testprog/build/randomcli_elf.o "$OUT/randomcli_elf.o"
cp testprog/build/objectdemo_elf.o "$OUT/objectdemo_elf.o"
cp testprog/build/topoclient_elf.o "$OUT/topoclient_elf.o"
cp testprog/build/shmwriter_elf.o "$OUT/shmwriter_elf.o"
cp testprog/build/shmreader_elf.o "$OUT/shmreader_elf.o"
cp testprog/build/fsserver_elf.o "$OUT/fsserver_elf.o"
cp testprog/build/fsclient_elf.o "$OUT/fsclient_elf.o"
cp testprog/build/shell_elf.o "$OUT/shell_elf.o"
cp testprog/build/blkclient_elf.o "$OUT/blkclient_elf.o"
cp testprog/build/fsdisk_elf.o "$OUT/fsdisk_elf.o"
cp testprog/build/fsdiskclient_elf.o "$OUT/fsdiskclient_elf.o"
cp testprog/build/memfs_elf.o "$OUT/memfs_elf.o"
cp testprog/build/mountdemo_elf.o "$OUT/mountdemo_elf.o"
cp testprog/build/mountsrv_elf.o "$OUT/mountsrv_elf.o"
cp testprog/build/mountclient_elf.o "$OUT/mountclient_elf.o"
cp testprog/build/blkwrite_elf.o "$OUT/blkwrite_elf.o"
cp testprog/build/fswrite_elf.o "$OUT/fswrite_elf.o"
cp testprog/build/fswriteclient_elf.o "$OUT/fswriteclient_elf.o"
cp testprog/build/shell2_elf.o "$OUT/shell2_elf.o"
cp testprog/build/netclient_elf.o "$OUT/netclient_elf.o"
cp testprog/build/p1child_elf.o "$OUT/p1child_elf.o"
cp testprog/build/p1init_elf.o "$OUT/p1init_elf.o"
cp testprog/build/p2notif_elf.o "$OUT/p2notif_elf.o"
cp testprog/build/p4cap_elf.o "$OUT/p4cap_elf.o"
cp testprog/build/p3loader_elf.o "$OUT/p3loader_elf.o"
cp testprog/build/p3child_elf.o "$OUT/p3child_elf.o"
cp testprog/build/apworker_elf.o "$OUT/apworker_elf.o"
cp testprog/build/fputest_elf.o "$OUT/fputest_elf.o"
for x in ipcsendA ipcsendB ipcsendC ipcqueue ipcbench ipcbench_srv callbench callbench_srv syscallbench syscallbench_srv switchbench switchbench_peer pingfast replyrecvbench replyrecvbench_srv mcbench sysbench yieldbench yieldbench_peer membench posixserver posixbench consoleserver consoleclient timerserver timerclient soakinit badtask init svc; do cp testprog/build/${x}_elf.o "$OUT/${x}_elf.o"; done
cp testprog/build/blkdrvclient_elf.o "$OUT/blkdrvclient_elf.o"

echo "[build] assembling (embedded via global_asm!)"

echo "[build] compiling + linking kernel (no_std, x86_64-unknown-none)"
link_kernel() {
  local CFGFLAG="$1"; local OUTNAME="$2"; local OUT=build
rustc \
  --edition 2021 \
  --target x86_64-unknown-none \
  -C opt-level=3 \
  -C panic=abort \
  -C relocation-model=static \
  -C link-arg=-Tlink.ld \
  -C link-arg=-nostdlib \
  -C link-arg="-zmax-page-size=0x1000" \
  -C link-arg="$OUT/bzImage_bin.o" \
  -C link-arg="$OUT/vmlinux_bin.o" \
  -C link-arg="$OUT/initramfs_bin.o" \
  -C link-arg="$OUT/fc_vmlinux_bin.o" \
  -C link-arg="$OUT/unikraft_bin.o" \
  -C link-arg="$OUT/netbsd_bin.o" \
  -C link-arg="$OUT/freebsd_bin.o" \
  -C link-arg="$OUT/rootfs_img.o" \
  $(for f in "$OUT"/*_elf.o; do [ -f "$f" ] && printf ' -C link-arg=%s ' "$f"; done) \
  -o "$OUT/$OUTNAME" \
  $CFGFLAG src/main.rs
}

echo "[build] linking kernel (product, no self-tests)"
link_kernel "" "kernel.elf"

# kernel_debug = the SAME kernel with --cfg selftest: it links the HISTORICAL
# in-kernel self-test cascade (VMX/SMP/ELF-loader/IPC/cap demos, the old
# desktop_boot, and embedded test ELFs + guest images). That path is SUPERSEDED by
# the product design (root-task boot + declarative init + userspace fs/desktop) and
# is kept only as a historical mechanism snapshot for reference. It is NOT built by
# default (it is ~36MB and irrelevant to normal use); build it only when needed with
# `./build.sh debug`.
if [[ "${1:-}" == "debug" ]]; then
  # The in-kernel self-test cascade is a HISTORICAL snapshot superseded by the
  # product design (root-task boot + declarative init + userspace fs). It predates
  # the endpoint-object migration (endpoints are now Endpoint objects discovered by
  # capability, with NO numeric endpoint ids) and is NOT maintained against the
  # current service binaries. Building/running it is intentionally unsupported:
  # validation is done by the product regressions (tests/fs_regress.sh, net_regress,
  # minix_write, simplefetch_regress) against the real boot chain.
  echo "[build] NOTE: kernel self-test (debug) target is archived and NOT maintained."
  echo "[build]       Use the product kernel + userspace regressions instead."
fi

echo "[build] done: $OUT/kernel.elf"
ls -l "$OUT/kernel.elf"
file "$OUT/kernel.elf" 2>/dev/null || true

if [[ "${1:-}" == "run" ]]; then
  # KVM + socket-netdev ARP peer so virtio-net RX is verified deterministically.
  exec ./testprog/run_kvm.sh
fi
