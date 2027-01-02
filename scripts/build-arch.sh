#!/usr/bin/env bash
# Build an architecture's standalone mini-kernel ELF (aarch64 or riscv64).
# The x86_64 product kernel is built by ./build.sh; the arm/riscv kernels are
# separate entry points (no PVH/int-0x80) so they are built standalone here.
#
# Usage: scripts/build-arch.sh <aarch64|riscv64> [out.elf]
set -euo pipefail
cd "$(dirname "$0")/.."
ARCH="${1:?usage: build-arch.sh <aarch64|riscv64> [out.elf]}"
OUT="${2:-build/kernel-$ARCH.elf}"
export PATH="${HOME}/.cargo/bin:${PATH}"

mkdir -p build
case "$ARCH" in
  aarch64)
    rustc --edition 2021 --target aarch64-unknown-none \
      -C opt-level=2 -C panic=abort -C relocation-model=static \
      -C link-arg=-Tsrc/arch/aarch64/mini.ld -C link-arg=-nostdlib \
      -o "$OUT" src/arch/aarch64/main.rs
    ;;
  riscv64)
    rustc --edition 2021 --target riscv64gc-unknown-none-elf \
      -C opt-level=2 -C panic=abort -C relocation-model=static \
      -C link-arg=-Tsrc/arch/riscv64/mini-rv.ld -C link-arg=-nostdlib \
      -o "$OUT" src/arch/riscv64/main.rs
    ;;
  *) echo "unknown arch: $ARCH" >&2; exit 2 ;;
esac
echo "[build-arch] $ARCH -> $OUT"
ls -l "$OUT"
