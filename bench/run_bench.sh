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
# IMPORTANT: pin qemu to distinct physical cores via BENCH_CPUS (for example
# "-c 0,2,4,6"). Without pinning two guest vCPUs can land on two SMT threads of
# one physical core (or straddle NUMA), halving throughput nondeterministically.
# When BENCH_CPUS is unset, use the CPUs in this process's affinity mask (CI
# runners have a small, fixed set; the dev host can pass explicit cores).
set -u
export PATH="${HOME}/.cargo/bin:/root/.cargo/bin:${PATH}"
cd "$(dirname "$0")/.."
ROOT=$(pwd)
if [ -z "${BENCH_CPUS:-}" ]; then
  CPUS=$(python3 -c 'import os; print(",".join(str(x) for x in sorted(os.sched_getaffinity(0))))')
else
  CPUS=${BENCH_CPUS}
fi
ROUNDS=${BENCH_ROUNDS:-3}
SEL4_K=bench/sel4/kernel-x86_64-pc99
SEL4_I=bench/sel4/sel4benchapp-image-x86_64-pc99
SEL4_MCS_K=bench/sel4mcs/kernel-x86_64-pc99
SEL4_MCS_I=bench/sel4mcs/sel4benchapp-image-x86_64-pc99
SEL4_SMP_K=bench/sel4smp/kernel-smp4-x86_64-pc99
SEL4_SMP_I=bench/sel4smp/sel4benchapp-image-x86_64-pc99
SEL4_OP_K=bench/sel4-opbench/kernel-x86_64-pc99
SEL4_OP_I=bench/sel4-opbench/sel4benchapp-image-x86_64-pc99

mkdir -p build
say() { printf '%s\n' "$*"; }
median() { printf '%s\n' "$@" | tr ' ' '\n' | grep -E '^[0-9]+$' | sort -n | awk '{a[NR]=$1} END{if(NR==0)print "NA"; else print a[int((NR+1)/2)]}'; }
# Machine-readable result line consumed by .github/workflows/benchmark.yml.
bench_line() { printf 'BENCH %s\n' "$*"; }
run_pinned() {
  if command -v taskset >/dev/null 2>&1; then taskset -c "$CPUS" "$@"; else "$@"; fi
}
say "== host: cpus=$CPUS rounds=$ROUNDS =="

# ---- 1. native Linux -------------------------------------------------------
say "== [1/4] native Linux (socketpair Call+ReplyRecv / eventfd notify) =="
gcc -O2 -o build/linux_native_ipc bench/linux_native_ipc.c || { say "gcc failed"; exit 1; }
NATIVE_OUT=$(run_pinned build/linux_native_ipc 2>/dev/null)
say "$NATIVE_OUT"
N_CALL=$(printf '%s\n' "$NATIVE_OUT" | grep -aoE 'call_roundtrip_ns_per_op=[0-9]+' | cut -d= -f2 | tail -1)
N_NOTIFY=$(printf '%s\n' "$NATIVE_OUT" | grep -aoE 'notify_roundtrip_ns_per_op=[0-9]+' | cut -d= -f2 | tail -1)
bench_line "native call_roundtrip_ns_per_op=${N_CALL:-NA} notify_roundtrip_ns_per_op=${N_NOTIFY:-NA}"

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
BASELINUX_OUT=$(run_pinned "$OUT/bench_ipc" 2>/dev/null)
say "$BASELINUX_OUT"
B_CALL=$(printf '%s\n' "$BASELINUX_OUT" | grep -aoE 'call_roundtrip_ns_per_op=[0-9]+' | cut -d= -f2 | tail -1)
B_NOTIFY=$(printf '%s\n' "$BASELINUX_OUT" | grep -aoE 'notify_roundtrip_ns_per_op=[0-9]+' | cut -d= -f2 | tail -1)
bench_line "base-linux call_roundtrip_ns_per_op=${B_CALL:-NA} notify_roundtrip_ns_per_op=${B_NOTIFY:-NA}"

# ---- 3a. seL4 single-core IPC (sel4bench JSON) -----------------------------
say ""
say "== [3/4] seL4 single-core IPC (sel4bench) =="
SEL4_CALL=NA; SEL4_RR=NA
if [ -f "$SEL4_K" ] && [ -f "$SEL4_I" ]; then
  blob=$(run_pinned timeout 120 qemu-system-x86_64 \
           -machine q35,accel=kvm -cpu host -smp 1 -m 2G -nographic -no-reboot \
           -kernel "$SEL4_K" -initrd "$SEL4_I" 2>/dev/null \
           | tr -d '\n' | grep -aoE 'JSON OUTPUT.*END JSON' || true)
  parsed=$(printf '%s' "$blob" | python3 bench/parse_sel4_json.py single)
  while IFS=$'\t' read -r fn same mean; do
    [ -n "${fn:-}" ] || continue
    say "  seL4 $fn (same_vspace=$same): Mean=$mean cycles/op"
    if [ "$same" = "True" ] && [ "$fn" = "seL4_Call" ] && [ "$SEL4_CALL" = "NA" ]; then SEL4_CALL=$mean; fi
    if [ "$same" = "True" ] && [ "$fn" = "seL4_ReplyRecv" ] && [ "$SEL4_RR" = "NA" ]; then SEL4_RR=$mean; fi
  done <<< "$parsed"
else
  say "  (bench/sel4 prebuilt not present; skipping)"
fi
bench_line "sel4 call=${SEL4_CALL} rr=${SEL4_RR} units=cycles/op"

# ---- 3a'. seL4 single-core IPC (MCS kernel, semantically == easyos) ----------
say ""
say "== [3/4] seL4 single-core IPC (MCS kernel, sel4bench) =="
SEL4MCS_CALL=NA; SEL4MCS_RR=NA
if [ -f "$SEL4_MCS_K" ] && [ -f "$SEL4_MCS_I" ]; then
  blob=$(run_pinned timeout 120 qemu-system-x86_64 \
           -machine q35,accel=kvm -cpu host -smp 1 -m 2G -nographic -no-reboot \
           -kernel "$SEL4_MCS_K" -initrd "$SEL4_MCS_I" 2>/dev/null \
           | tr -d '\n' | grep -aoE 'JSON OUTPUT.*END JSON' || true)
  parsed=$(printf '%s' "$blob" | python3 bench/parse_sel4_json.py single)
  while IFS=$'\t' read -r fn same mean; do
    [ -n "${fn:-}" ] || continue
    say "  seL4-MCS $fn (same_vspace=$same): Mean=$mean cycles/op"
    if [ "$same" = "True" ] && [ "$fn" = "seL4_Call" ] && [ "$SEL4MCS_CALL" = "NA" ]; then SEL4MCS_CALL=$mean; fi
    if [ "$same" = "True" ] && [ "$fn" = "seL4_ReplyRecv" ] && [ "$SEL4MCS_RR" = "NA" ]; then SEL4MCS_RR=$mean; fi
  done <<< "$parsed"
else
  say "  (bench/sel4mcs prebuilt not present; skipping)"
fi
bench_line "sel4-mcs call=${SEL4MCS_CALL} rr=${SEL4MCS_RR} units=cycles/op"

# ---- 4. easyos mcbench (ktest --cfg mcbench) -------------------------------
say ""
say "== [4/4] easyos mcbench (pinned -c $CPUS, per-pair cycles/op) =="
./build.sh >/dev/null 2>&1 || { say "BUILD FAILED"; exit 1; }
# UP (single-core) kernel for the same-caliber single-core measurement: the
# seL4-MCS reference is a UP build (KernelMaxNumNodes=1, no swapgs).
EASYOS_UP=1 EASYOS_OUT=build/kernel-up.elf ./build.sh >/dev/null 2>&1 || { say "UP BUILD FAILED"; exit 1; }
rustc --edition 2021 --target x86_64-unknown-none -C panic=abort -C opt-level=2 \
  -C relocation-model=pic -C link-arg=-nostdlib -C link-arg=-static -C link-arg=-no-pie \
  -C link-arg=--image-base=0x8000000000 -C link-arg=--build-id=none -C link-arg=-s \
  --cfg mcbench -o build/mcbench-x86_64.elf ktest/src/main.rs || { say "mcbench build failed"; exit 1; }

declare -A EO_ALL
EO_ALL[call]=""; EO_ALL[rr]=""
declare -A EO_MISC
for r in $(seq 1 "$ROUNDS"); do
  # Multi-pair throughput: SMP kernel, 4 vCPUs (pairs on cores 1..3).
  out=$(run_pinned timeout 90 qemu-system-x86_64 \
          -machine microvm,accel=kvm -cpu host -smp 4 -m 512M -nographic -no-reboot \
          -global virtio-mmio.force-legacy=false \
          -initrd build/mcbench-x86_64.elf -kernel build/kernel.elf 2>/dev/null \
        | tr -d '\r' | grep -aE 'MCBENCH pairs=' || true)
  for np in 1 2 3; do
    vals=$(printf '%s\n' "$out" | grep -a "pairs=$np " | grep -aoE 'cycles/op=[0-9]+' | grep -oE '[0-9]+')
    # per-pair median of the reported cores in this round
    m=$(median $vals)
    say "  round $r: pairs=$np per-pair cycles/op=$m"
    [ "$m" != "NA" ] && EO_ALL[$np]="${EO_ALL[$np]:-} $m"
  done
  # Same-caliber single-core halves: UP kernel, 1 vCPU (matches seL4-MCS UP).
  uout=$(run_pinned timeout 90 qemu-system-x86_64 \
          -machine microvm,accel=kvm -cpu host -smp 1 -m 512M -nographic -no-reboot \
          -global virtio-mmio.force-legacy=false \
          -initrd build/mcbench-x86_64.elf -kernel build/kernel-up.elf 2>/dev/null \
        | tr -d '\r' | grep -aE 'MCBENCH (sel4bench|ntfn-signal)' || true)
  sline=$(printf '%s\n' "$uout" | grep -a 'MCBENCH sel4bench ' | head -1)
  if [ -n "$sline" ]; then
    say "  round $r: $sline"
    c=$(printf '%s\n' "$sline" | grep -aoE 'call_rt=[0-9]+' | cut -d= -f2)
    rr=$(printf '%s\n' "$sline" | grep -aoE 'rr_rt=[0-9]+' | cut -d= -f2)
    [ -n "$c" ] && EO_ALL[call]="${EO_ALL[call]:-} $c"
    [ -n "$rr" ] && EO_ALL[rr]="${EO_ALL[rr]:-} $rr"
  fi
  # Cross-VSpace pair (seL4 same_vspace=False): client and server in two
  # different VSpaces (two page-table roots, CR3/PCID switch per IPC).
  cline=$(printf '%s\n' "$uout" | grep -a 'MCBENCH sel4bench-cross' | head -1)
  if [ -n "$cline" ]; then
    say "  round $r: $cline"
    cc=$(printf '%s\n' "$cline" | grep -aoE 'call_rt=[0-9]+' | cut -d= -f2)
    crr=$(printf '%s\n' "$cline" | grep -aoE 'rr_rt=[0-9]+' | cut -d= -f2)
    [ -n "$cc" ] && EO_ALL[callx]="${EO_ALL[callx]:-} $cc"
    [ -n "$crr" ] && EO_ALL[rrx]="${EO_ALL[rrx]:-} $crr"
  fi
  # Notification signal (seL4 CONFIG_SIGNAL_FASTPATH / fastpath_signal):
  # single-thread Send on a notification cap (Idle -> Active, then Active OR).
  nline=$(printf '%s\n' "$uout" | grep -a 'MCBENCH ntfn-signal' | head -1)
  if [ -n "$nline" ]; then
    say "  round $r: $nline"
    ns=$(printf '%s\n' "$nline" | grep -aoE 'send_cycles=[0-9]+' | cut -d= -f2)
    [ -n "$ns" ] && EO_ALL[ntfn]="${EO_ALL[ntfn]:-} $ns"
  fi
  # Misc kernel operations: object/cap lifecycle, finalise, VSpace teardown,
  # generic invocation decode (one "MCBENCH misc" line per round).
  mline=$(printf '%s\n' "$uout" | grep -a 'MCBENCH misc ' | head -1)
  if [ -n "$mline" ]; then
    say "  round $r: $mline"
    for tok in $(printf '%s\n' "$mline" | grep -aoE '[a-z0-9_]+=[0-9]+'); do
      mk=${tok%%=*}; mv=${tok##*=}
      EO_MISC[$mk]="${EO_MISC[$mk]:-} $mv"
    done
  fi
done
EO_MED1=$(median ${EO_ALL[1]:-})
EO_MED2=$(median ${EO_ALL[2]:-})
EO_MED3=$(median ${EO_ALL[3]:-})
EO_CALL=$(median ${EO_ALL[call]:-})
EO_RR=$(median ${EO_ALL[rr]:-})
EO_CALLX=$(median ${EO_ALL[callx]:-})
EO_RRX=$(median ${EO_ALL[rrx]:-})
EO_NTFN=$(median ${EO_ALL[ntfn]:-})
say "  easyos median: 1 pair=$EO_MED1  2 pairs=$EO_MED2  3 pairs=$EO_MED3 cycles/op"
say "  easyos sel4bench-caliber: call_rt=$EO_CALL rr_rt=$EO_RR cycles/op (same vspace)"
say "  easyos sel4bench-caliber: cross call_rt=$EO_CALLX rr_rt=$EO_RRX cycles/op (different vspaces)"
say "  easyos notification Send (fastpath_signal): send_cycles=$EO_NTFN cycles/op"
bench_line "easyos pairs1=${EO_MED1} pairs2=${EO_MED2} pairs3=${EO_MED3} units=cycles/op"
bench_line "easyos single call_rt=${EO_CALL} rr_rt=${EO_RR} cross_call_rt=${EO_CALLX} cross_rr_rt=${EO_RRX} ntfn_send=${EO_NTFN} units=cycles/op"
if [ "${#EO_MISC[@]}" -gt 0 ]; then
  mvals=""
  for mk in $(printf '%s\n' "${!EO_MISC[@]}" | sort); do
    mv=$(median ${EO_MISC[$mk]})
    mvals="$mvals $mk=$mv"
  done
  bench_line "easyos misc$mvals units=cycles/op"
fi

# ---- 3b. seL4 SMP (big lock, patched TSC benchmark) ------------------------
say ""
say "== [3/4] seL4-SMP4 (big lock, patched TSC benchmark) =="
declare -A S4_ALL
if [ -f "$SEL4_SMP_K" ] && [ -f "$SEL4_SMP_I" ]; then
  for r in $(seq 1 "$ROUNDS"); do
    blob=$(run_pinned timeout 120 qemu-system-x86_64 \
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
bench_line "sel4-smp pairs1=${S4_MED1} pairs2=${S4_MED2} pairs3=${S4_MED3} units=cycles/op"

# ---- 3c. seL4 opbench (kernel-operation microbenchmarks, mcbench misc parity) ----
say ""
say "== [3/4] seL4 opbench (MCS, all sel4bench modules + opbench) =="
declare -A SO_ALL
if [ -f "$SEL4_OP_K" ] && [ -f "$SEL4_OP_I" ]; then
  for r in $(seq 1 "$ROUNDS"); do
    opout=$(run_pinned timeout 180 qemu-system-x86_64 \
              -machine q35,accel=kvm -cpu host -smp 1 -m 2G -nographic -no-reboot \
              -kernel "$SEL4_OP_K" -initrd "$SEL4_OP_I" 2>/dev/null || true)
    opline=$(printf '%s\n' "$opout" | python3 bench/parse_sel4_json.py opbench 2>/dev/null || true)
    say "  round $r: $(printf '%s' "$opline" | tr '\n' ' ')"
    for kv in $opline; do
      k=${kv%%=*}; v=${kv##*=}
      SO_ALL[$k]="${SO_ALL[$k]:-} $v"
    done
  done
  SO_VALS=""
  for k in $(printf '%s\n' "${!SO_ALL[@]}" | sort); do
    mv=$(median ${SO_ALL[$k]})
    SO_VALS="$SO_VALS $k=$mv"
  done
  bench_line "sel4-opbench$SO_VALS units=cycles/op"
else
  say "  (bench/sel4-opbench prebuilt not present; skipping)"
fi

# ---- summary ---------------------------------------------------------------
say ""
say "== SUMMARY: seL4 vs easyos (per-pair cycles/op, same host, pinned) =="
say "  concurrent pairs | seL4-SMP | easyos"
say "  1 pair           | $S4_MED1 | $EO_MED1"
say "  2 pairs          | $S4_MED2 | $EO_MED2"
say "  3 pairs          | $S4_MED3 | $EO_MED3"
if [ "$EO_MED3" != "NA" ] && [ "$S4_MED3" != "NA" ] && [ "$EO_MED3" != "0" ]; then
  ratio=$(python3 -c "e=$EO_MED3; s=$S4_MED3; print(f'{s/e:.2f}')")
  say "  easyos is $ratio x the throughput of seL4-SMP at 3 pairs ($EO_MED3 vs $S4_MED3 cycles/op)"
  bench_line "compare-3pair ratio=${ratio} easyos=${EO_MED3} sel4_smp=${S4_MED3}"
fi
if [ "$EO_CALL" != "NA" ] && [ "$EO_RR" != "NA" ] && [ "$SEL4MCS_CALL" != "NA" ] && [ "$SEL4MCS_RR" != "NA" ]; then
  say "  single-core same caliber: easyos call_rt=$EO_CALL rr_rt=$EO_RR vs seL4-MCS call=$SEL4MCS_CALL rr=$SEL4MCS_RR cycles/op"
  bench_line "compare-single easyos_call=${EO_CALL} easyos_rr=${EO_RR} sel4_mcs_call=${SEL4MCS_CALL} sel4_mcs_rr=${SEL4MCS_RR}"
fi
say ""
say "Native Linux / base-linux rows above are ns/op (different primitive and"
say "clock); compare them with each other, and seL4/easyos cycles/op with each"
say "other. See bench/README.md for the metric definitions."
