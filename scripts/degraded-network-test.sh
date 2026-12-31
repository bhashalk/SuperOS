#!/usr/bin/env bash
# M21 degraded-network boot: the e1000 is attached to a QEMU
# socket netdev whose UDP peer never answers, so ARP/DHCP all
# time out. The kernel must take its static-fallback path,
# report networking degraded, and still boot to SUPEROS_BOOT_OK
# and power off via ACPI S5 (QEMU exit code 0).
#
# Usage: degraded-network-test.sh <image.img> <serial-log>
set -u

IMG="${1:-artifacts/super-os-uefi.img}"
LOG="${2:-degraded-net.log}"

find_first() {
  for p in "$@"; do
    if [ -f "$p" ]; then printf '%s' "$p"; return 0; fi
  done
  return 1
}

OVMF_CODE="${OVMF_CODE:-$(find_first \
  /usr/share/OVMF/OVMF_CODE.fd \
  /usr/share/OVMF/OVMF_CODE_4M.fd \
  /usr/share/qemu/OVMF.fd \
  /usr/share/ovmf/OVMF.fd 2>/dev/null || true)}"
OVMF_VARS="${OVMF_VARS:-$(find_first \
  /usr/share/OVMF/OVMF_VARS.fd \
  /usr/share/OVMF/OVMF_VARS_4M.fd \
  /usr/share/qemu/OVMF_VARS.fd 2>/dev/null || true)}"

[ -f "$IMG" ] || { echo "image not found: $IMG" >&2; exit 2; }
[ -n "$OVMF_CODE" ] && [ -n "$OVMF_VARS" ] || {
  echo "OVMF firmware not found; set OVMF_CODE and OVMF_VARS" >&2; exit 2; }

vars_copy="$(mktemp)"
cp "$OVMF_VARS" "$vars_copy"

mon_dir="$(mktemp -d /tmp/superos-mon.XXXXXX)"
mon_sock="$mon_dir/mon"
# 210 s (was 180 s through M42): the bounded give-up chain
# across the M34/M38/M41/M43 server apps needs the headroom
# on shared CI runners.
timeout --signal=KILL 210 qemu-system-x86_64 \
  -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE" \
  -drive if=pflash,format=raw,file="$vars_copy" \
  -drive file="$IMG",format=raw,if=ide,index=0 \
  -serial "file:$LOG" \
  -display none \
  -no-reboot \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
  -smp 4 \
  -m 256M \
  -netdev socket,id=net0,udp=127.0.0.1:19001,localaddr=127.0.0.1:19000 \
  -device e1000,netdev=net0,mac=52:54:00:12:34:56 \
  -audio none \
  -device AC97 \
  -monitor "unix:$mon_sock,server,nowait" &
qpid=$!
# M28: type `poweroff` into the guest Terminal via the
# monitor once the interactive session reports ready.
sendkeys="$(cd "$(dirname "$0")" && pwd)/sendkeys.py"
(
  for _ in $(seq 1 75); do
    grep -q "M28: session poweroff received" "$LOG" 2>/dev/null && break
    if grep -q "M28: interactive session ready" "$LOG" 2>/dev/null; then
      python3 "$sendkeys" "$mon_sock" p o w e r o f f ret >/dev/null 2>&1 || true
    fi
    sleep 2
  done
) &
spid=$!
wait "$qpid"
rc=$?
kill "$spid" 2>/dev/null || true
wait "$spid" 2>/dev/null || true
rm -rf "$mon_dir"
rm -f "$vars_copy"
echo "qemu exited with code $rc (0 = ACPI S5 power-off)"

fail() { echo "DEGRADED-NET TEST FAIL: $1" >&2; cat "$LOG" >&2; exit 1; }
grep -q "DHCP timed out - static fallback" "$LOG" || fail "DHCP-fail static fallback missing"
grep -q "M21: degraded networking (continuing boot)" "$LOG" || fail "degraded networking marker missing"
grep -q "SUPEROS_BOOT_OK" "$LOG" || fail "boot-ok marker missing"
grep -q "M28: live session.*ok=true" "$LOG" || fail "M28 live session missing"
grep -q "M29: ring-3 write app.*ok=true" "$LOG" || fail "M29 ring-3 file write missing"
[ "$rc" -eq 0 ] || fail "QEMU did not power off via S5 (rc=$rc)"
echo "DEGRADED-NET PASS: DHCP timeout -> static fallback -> degraded boot -> S5 power-off"
