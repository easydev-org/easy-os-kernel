#!/usr/bin/env bash
# Build the easyos microkernel (product image).
#
# The product kernel is SELF-CONTAINED: it embeds NO user programs and NO guest
# images. It boots a bootstrap (init) from a PVH boot module (`qemu -initrd`), and
# that init loads all services from the rootfs — the Linux/Genode/seL4 model. The
# old in-kernel self-test cascade (embedded test ELFs / guest images / desktop_boot)
# was removed; validation now lives in the userspace QEMU regressions
# (easy-os-servers/tests), which run the REAL boot chain.
#
# Requires: rustc + x86_64-unknown-none target. Binutils (ld) only if you use `run`.
set -euo pipefail

cd "$(dirname "$0")"
if [ -d /root/.cargo/bin ]; then
  export PATH=/root/.cargo/bin:$PATH
elif [ -d /disks/work/rust/bin ]; then
  export PATH=/disks/work/rust/bin:$PATH
fi

OUT=build
mkdir -p "$OUT"

echo "[build] compiling + linking kernel (no_std, x86_64-unknown-none)"
rustc \
  --edition 2021 \
  --target x86_64-unknown-none \
  -C opt-level=3 \
  -C panic=abort \
  -C relocation-model=static \
  -C link-arg=-Tlink.ld \
  -C link-arg=-nostdlib \
  -C link-arg="-zmax-page-size=0x1000" \
  -o "$OUT/kernel.elf" \
  src/main.rs

echo "[build] done: $OUT/kernel.elf"
ls -l "$OUT/kernel.elf"
file "$OUT/kernel.elf" 2>/dev/null || true

if [[ "${1:-}" == "run" ]]; then
  # KVM + socket-netdev ARP peer so virtio-net RX is verified deterministically.
  exec ./testprog/run_kvm.sh
fi
