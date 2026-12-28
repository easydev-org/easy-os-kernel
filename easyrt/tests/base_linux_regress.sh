#!/usr/bin/env bash
# base_linux_regress.sh — build easyrt for the linux target and run the
# seL4-ABI regression programs natively on Linux (base-linux mock of the seL4
# kernel ABI). Run from the kernel repo root:  bash easyrt/tests/base_linux_regress.sh
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
KERNEL="$(cd "$HERE/../.." && pwd)"
OUT="${EASY_BASELINUX_OUT:-$KERNEL/build/base-linux}"
mkdir -p "$OUT"
ABILIB="$OUT/libeasy_abi.rlib"
LIB="$OUT/libeasyrt.rlib"
# Build the shared ABI crate, then easyrt (seL4 ABI), directly with rustc so the
# no_std freestanding test programs can link against a single rlib.
rustc --edition 2021 --target x86_64-unknown-linux-gnu --crate-type rlib --crate-name easy_abi \
  -C panic=abort -O "$KERNEL/abi/src/lib.rs" -o "$ABILIB"
rustc --edition 2021 --target x86_64-unknown-linux-gnu --crate-type rlib --crate-name easyrt \
  --cfg 'feature="panic-handler"' --cfg 'feature="no-std-linux"' \
  -C panic=abort -O --extern easy_abi="$ABILIB" "$KERNEL/easyrt/src/lib.rs" -o "$LIB"

build() { local src="$1" out="$2"; shift 2
  rustc --edition 2021 --target x86_64-unknown-linux-gnu -O \
    -C panic=abort -C link-arg=-nostdlib -C link-arg=-static -C link-arg=-no-pie \
    -L dependency="$OUT" --extern easyrt="$LIB" --extern easy_abi="$ABILIB" "$@" -o "$out" "$src"
}

fail=0
run() { # <name> <src.rs> <pass-tag-decimal>
  local name="$1" src="$2" want="$3" bin="$OUT/$1"
  echo -n "[base-linux] $name: building... "
  if ! build "$src" "$bin" 2>"$OUT/$name.build.log"; then
    echo "BUILD FAIL"; sed -n '1,25p' "$OUT/$name.build.log"; fail=1; return
  fi
  echo -n "running... "
  set +e; timeout 20 "$bin" >"$OUT/$name.out" 2>&1; local rc=$?; set -e
  if grep -qaE "rdi=$want\b" "$OUT/$name.out" && [ "$rc" -eq 0 ]; then
    echo "PASS ($(basename "$src"))"
  else
    echo "FAIL (rc=$rc, want rdi=$want)"; sed -n '1,25p' "$OUT/$name.out"; fail=1
  fi
}

run hello       "$HERE/hello.rs"        10485762
run bootabi     "$HERE/boot_abi.rs"     10485770
run ipcnotify   "$HERE/ipc_notify.rs"   10485763
run framevspace "$HERE/frame_vspace.rs" 10485765
run safestage2  "$HERE/safe_stage2.rs"  10485766
run archwrap    "$HERE/arch_wrappers.rs" 10485772

if [ "$fail" -eq 0 ]; then echo "BASELINUX_ALL_PASS"; else echo "BASELINUX_FAIL"; exit 1; fi
