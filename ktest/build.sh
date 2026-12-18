#!/usr/bin/env bash
# ktest — self-contained kernel regression (no easyrt / userland / servers).
#
# Builds the tiny freestanding ktest root task (ktest/src/main.rs, depends only
# on `core` + raw syscall asm) and boots it directly with the product kernel
# under QEMU KVM, then checks the KTEST_* lines.
#
# Usage:  bash ktest/build.sh [x86_64]
# Env:    EASY_KERNEL  kernel repo root (default: the repo root of this script)
#         KTEST_TIMEOUT seconds to wait (default 40)
set -euo pipefail
cd "$(dirname "$0")/.."   # kernel repo root

ARCH="${1:-x86_64}"
: "${EASY_KERNEL:=$(pwd)}"
export PATH="$HOME/.cargo/bin:$PATH"
OUT=build/ktest
mkdir -p "$OUT"

if [ "$ARCH" != "x86_64" ]; then
  echo "ktest: $ARCH is not wired yet (x86_64 KVM only); ktest/src/main.rs is arch-portable" >&2
  exit 2
fi

rustc --edition 2021 --target x86_64-unknown-none \
  -C panic=abort -C opt-level=2 -C relocation-model=pic \
  -C link-arg=-nostdlib -C link-arg=-static -C link-arg=-no-pie \
  -C link-arg=--image-base=0x8000000000 -C link-arg=--build-id=none \
  -o "$OUT/ktest-x86_64.elf" ktest/src/main.rs

bash "$EASY_KERNEL/build.sh" >/dev/null
KERNEL="$EASY_KERNEL/build/kernel.elf"
if [[ ! -r /dev/kvm ]] || [[ ! -w /dev/kvm ]]; then
  echo "ktest: /dev/kvm not accessible; easyos requires KVM (no TCG)" >&2
  exit 1
fi
pkill -9 qemu-system-x86_64 2>/dev/null || true
LOG="$OUT/serial-x86_64.log"
: > "$LOG"
timeout "${KTEST_TIMEOUT:-40}" qemu-system-x86_64 \
  -machine microvm,accel=kvm -cpu host -smp 2 -m 512M \
  -nographic -no-reboot -global virtio-mmio.force-legacy=false \
  -initrd "$OUT/ktest-x86_64.elf" -kernel "$KERNEL" \
  > "$LOG" 2>&1 || true
pkill -9 qemu-system-x86_64 2>/dev/null || true

python3 - "$LOG" <<'PY'
import sys, re
d = open(sys.argv[1], "rb").read().decode("latin1")
passes = re.findall(r"KTEST PASS (.+)", d)
fails = re.findall(r"KTEST FAIL (.+)", d)
all_ok = "KTEST_ALL_PASS" in d
print(f"ktest: {len(passes)} passed, {len(fails)} failed")
for f in fails:
    print("  FAIL:", f.strip())
if all_ok and not fails:
    print("KTEST_SUITE_PASS")
    sys.exit(0)
print("KTEST_SUITE_FAIL")
if "KTEST PANIC" in d:
    print("  (KTEST PANIC in serial log)")
sys.exit(1)
PY
