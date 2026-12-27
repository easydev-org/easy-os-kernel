#!/usr/bin/env bash
# Four-layer IPC benchmark: native Linux vs easyrt base-linux vs seL4 vs easyos.
#
# Layers / metrics (see bench/README.md for the full caveats):
#   1. native Linux   : AF_UNIX SOCK_SEQPACKET Call+ReplyRecv round-trip and
#                       eventfd signal+wait, ns/op (bench/linux_native_ipc.c).
#   2. easyrt base-linux: the same two round-trips through the seL4 ABI mock
#                       (easyrt/tests/bench_ipc.rs), ns/op.
#   3. seL4           : single-core sel4bench IPC (Call+ReplyRecv cycles/op) and
#                       the SMP4 big-lock benchmark (per-pair cycles/op for
#                       1/2/3 concurrent pinned pairs, bench/sel4smp/).
#   4. easyos         : ktest mcbench (--cfg mcbench, standalone root task
#                       booted via -initrd): per-pair cycles/op for 1/2/3
#                       concurrent pinned pairs (same topology and metric as
#                       the seL4-SMP benchmark).
#
# IMPORTANT: pin qemu to distinct physical cores (default "-c 0,2,4,6").
# Without pinning two guest vCPUs can land on two SMT threads of one physical
# core (or straddle NUMA), halving throughput nondeterministically.
set -u
cd "$(dirname "$0")/.."
ROOT=$(pwd)
CPUS=${BENCH_CPUS:-0,2,4,6}
ROUNDS=${BENCH_ROUNDS:-3}
SEL4_K=bench/sel4/kernel-x86_64-pc99
SEL4_I=bench/sel4/sel4benchapp-image-x86_64-pc99
SEL4_MCS_K=bench/sel4mcs/kernel-x86_64-pc99
SEL4_MCS_I=bench/sel4mcs/sel4benchapp-image-x86_64-pc99
SEL4_SMP_K=bench/sel4smp/kernel-smp4-x86_64-pc99
SEL4_SMP_I=bench/sel4smp/sel4benchapp-image-x86_64-pc99

mkdir -p build
say() { printf '%s\n' "$*"; }
median() { printf '%s\n' "$@" | tr ' ' '\n' | grep -E '^[0-9]+$' | sort -n | awk '{a[NR]=$1} END{if(NR==0)print "NA"; else print a[int((NR+1)/2)]}'; }

# ---- 1. native Linux -------------------------------------------------------
say "== [1/4] native Linux (socketpair Call+ReplyRecv / eventfd notify) =="
gcc -O2 -o build/linux_native_ipc bench/linux_native_ipc.c || { say "gcc failed"; exit 1; }
taskset -c "$CPUS" build/linux_native_ipc 2>/dev/null || build/linux_native_ipc

# ---- 2. easyrt base-linux --------------------------------------------------
say ""
say "== [2/4] easyrt base-linux (seL4 ABI over socketpair / eventfd) =="
OUT=build/base-linux
mkdir -p "$OUT"
rustc --edition 2021 --target x86_64-unknown-linux-gnu --crate-type rlib --crate-name easy_abi \
  -C panic=abort -O abi/src/lib.rs -o "$OUT/libeasy_abi.rlib"
rustc --edition 2021 --target x86_64-unknown-linux-gnu --crate-type rlib --crate-name easyrt \
  --cfg 'feature="panic-handler"' --cfg 'feature="no-std-linux"' \
  -C panic=abort -O --extern easy_abi="$OUT/libeasy_abi.rlib" easyrt/src/lib.rs -o "$OUT/libeasyrt.rlib"
rustc --edition 2021 --target x86_64-unknown-linux-gnu -O \
  -C panic=abort -C link-arg=-nostdlib -C link-arg=-static -C link-arg=-no-pie \
  -L dependency="$OUT" --extern easyrt="$OUT/libeasyrt.rlib" --extern easy_abi="$OUT/libeasy_abi.rlib" \
  easyrt/tests/bench_ipc.rs -o "$OUT/bench_ipc"
taskset -c "$CPUS" "$OUT/bench_ipc" 2>/dev/null || "$OUT/bench_ipc"

# ---- 3a. seL4 single-core IPC (sel4bench JSON) -----------------------------
say ""
say "== [3/4] seL4 single-core IPC (sel4bench) =="
if [ -f "$SEL4_K" ] && [ -f "$SEL4_I" ]; then
  blob=$(timeout 120 taskset -c "$CPUS" qemu-system-x86_64 \
           -machine q35,accel=kvm -cpu host -smp 1 -m 2G -nographic -no-reboot \
           -kernel "$SEL4_K" -initrd "$SEL4_I" 2>/dev/null \
           | tr -d '\n' | grep -aoE 'JSON OUTPUT.*END JSON' || true)
  printf '%s' "$blob" | python3 bench/parse_sel4_json.py single | while IFS=$'\t' read -r fn same mean; do
    say "  seL4 $fn (same_vspace=$same): Mean=$mean cycles/op"
  done
else
  say "  (bench/sel4 prebuilt not present; skipping)"
fi

# ---- 3a'. seL4 single-core IPC (MCS kernel, semantically == easyos) ----------
say ""
say "== [3/4] seL4 single-core IPC (MCS kernel, sel4bench) =="
if [ -f "$SEL4_MCS_K" ] && [ -f "$SEL4_MCS_I" ]; then
  blob=$(timeout 120 taskset -c "$CPUS" qemu-system-x86_64 \
           -machine q35,accel=kvm -cpu host -smp 1 -m 2G -nographic -no-reboot \
           -kernel "$SEL4_MCS_K" -initrd "$SEL4_MCS_I" 2>/dev/null \
           | tr -d '\n' | grep -aoE 'JSON OUTPUT.*END JSON' || true)
  printf '%s' "$blob" | python3 bench/parse_sel4_json.py single | while IFS=$'\t' read -r fn same mean; do
    say "  seL4-MCS $fn (same_vspace=$same): Mean=$mean cycles/op"
  done
else
  say "  (bench/sel4mcs prebuilt not present; skipping)"
fi

# ---- 4. easyos mcbench (ktest --cfg mcbench) -------------------------------
say ""
say "== [4/4] easyos mcbench (pinned -c $CPUS, per-pair cycles/op) =="
./build.sh >/dev/null 2>&1 || { say "BUILD FAILED"; exit 1; }
rustc --edition 2021 --target x86_64-unknown-none -C panic=abort -C opt-level=2 \
  -C relocation-model=pic -C link-arg=-nostdlib -C link-arg=-static -C link-arg=-no-pie \
  -C link-arg=--image-base=0x8000000000 -C link-arg=--build-id=none -C link-arg=-s \
  --cfg mcbench -o build/mcbench-x86_64.elf ktest/src/main.rs || { say "mcbench build failed"; exit 1; }

declare -A EO_ALL
for r in $(seq 1 "$ROUNDS"); do
  pkill -9 qemu-system-x86_64 2>/dev/null; sleep 1
  out=$(timeout 90 taskset -c "$CPUS" qemu-system-x86_64 \
          -machine microvm,accel=kvm -cpu host -smp 4 -m 512M -nographic -no-reboot \
          -global virtio-mmio.force-legacy=false \
          -initrd build/mcbench-x86_64.elf -kernel build/kernel.elf 2>/dev/null \
        | tr -d '\r' | grep -aE 'MCBENCH pairs=')
  for np in 1 2 3; do
    vals=$(printf '%s\n' "$out" | grep -a "pairs=$np " | grep -aoE 'cycles/op=[0-9]+' | grep -oE '[0-9]+')
    # per-pair median of the reported cores in this round
    m=$(median $vals)
    say "  round $r: pairs=$np per-pair cycles/op=$m"
    [ "$m" != "NA" ] && EO_ALL[$np]="${EO_ALL[$np]:-} $m"
  done
done
EO_MED1=$(median ${EO_ALL[1]:-})
EO_MED2=$(median ${EO_ALL[2]:-})
EO_MED3=$(median ${EO_ALL[3]:-})
say "  easyos median: 1 pair=$EO_MED1  2 pairs=$EO_MED2  3 pairs=$EO_MED3 cycles/op"

# ---- 3b. seL4 SMP (big lock, patched TSC benchmark) ------------------------
say ""
say "== [3/4] seL4-SMP4 (big lock, patched TSC benchmark) =="
declare -A S4_ALL
if [ -f "$SEL4_SMP_K" ] && [ -f "$SEL4_SMP_I" ]; then
  for r in $(seq 1 "$ROUNDS"); do
    pkill -9 qemu-system-x86_64 2>/dev/null; sleep 1
    blob=$(timeout 120 taskset -c "$CPUS" qemu-system-x86_64 \
             -machine q35,accel=kvm -cpu host -smp 4 -m 2G -nographic \
             -kernel "$SEL4_SMP_K" -initrd "$SEL4_SMP_I" 2>/dev/null \
             | tr -d '\n' | grep -aoE 'JSON OUTPUT.*END JSON' || true)
    line=$(printf '%s' "$blob" | python3 bench/parse_sel4_json.py smp 2>/dev/null)
    say "  round $r: $line"
    for kv in $line; do
      c=${kv%%:*}; v=${kv##*:}
      S4_ALL[$c]="${S4_ALL[$c]:-} $v"
    done
  done
  S4_MED1=$(median ${S4_ALL[1]:-})
  S4_MED2=$(median ${S4_ALL[2]:-})
  S4_MED3=$(median ${S4_ALL[3]:-})
  say "  seL4-SMP median: 1 pair=$S4_MED1  2 pairs=$S4_MED2  3 pairs=$S4_MED3 cycles/op"
else
  say "  (bench/sel4smp prebuilt not present; skipping)"
  S4_MED1=NA; S4_MED2=NA; S4_MED3=NA
fi

# ---- summary ---------------------------------------------------------------
say ""
say "== SUMMARY: seL4 vs easyos (per-pair cycles/op, same host, pinned) =="
say "  concurrent pairs | seL4-SMP | easyos"
say "  1 pair           | $S4_MED1 | $EO_MED1"
say "  2 pairs          | $S4_MED2 | $EO_MED2"
say "  3 pairs          | $S4_MED3 | $EO_MED3"
if [ "$EO_MED3" != "NA" ] && [ "$S4_MED3" != "NA" ] && [ "$EO_MED3" != "0" ]; then
  python3 -c "e=$EO_MED3; s=$S4_MED3; print(f'  easyos is {s/e:.2f}x the throughput of seL4-SMP at 3 pairs ({e} vs {s} cycles/op)')"
fi
say ""
say "Native Linux / base-linux rows above are ns/op (different primitive and"
say "clock); compare them with each other, and seL4/easyos cycles/op with each"
say "other. See bench/README.md for the metric definitions."
