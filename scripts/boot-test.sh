#!/usr/bin/env bash
# Boot SuperOS in QEMU with OVMF (UEFI) firmware and check the serial log
# for the kernel's boot-success markers.
#
# Usage: scripts/boot-test.sh <image.img> <serial-log> [target.img]
#
# Without a target image this is the single-boot gate (M08..M18).
# With a target image path the M17 installer/recovery flow runs:
#   run A -- kernel finds the blank target disk on the primary
#            slave channel, installs SuperOS onto it (GPT + FAT32 +
#            ESP payload copied from the source image), then proves
#            primary-GPT recovery from the backup GPT. Gates:
#            M08..M16 markers + M17 installer/recovery + ACPI S5 rc=0.
#   verify -- tools/verify_install.py byte-compares the installed
#            files against the source ESP, host-side.
#   run B -- boot the installed disk as the primary drive through
#            the full M08..M16 gate chain (proves it boots).
#
# Exit status: 0 = all gates passed, 1 = boot/verify failed,
# 2 = environment problem (missing QEMU/OVMF/image).
set -u

IMG="${1:-}"
LOG="${2:-}"
TARGET="${3:-}"
if [ -z "$IMG" ] || [ -z "$LOG" ]; then
  echo "usage: $0 <image.img> <serial-log> [target.img]" >&2
  exit 2
fi
[ -f "$IMG" ] || { echo "image not found: $IMG" >&2; exit 2; }
command -v qemu-system-x86_64 >/dev/null 2>&1 || {
  echo "qemu-system-x86_64 not found (install qemu-system-x86)" >&2
  exit 2
}

# M34: the guest TCP server (port 10009 via SLIRP hostfwd) is
# proven against a real host client that connects, sends the
# probe, and verifies the echo -- once per boot (install run
# and installed-disk run). The client retries until killed.
SCRIPT_DIR_MAIN="$(cd "$(dirname "$0")" && pwd)"
M34HOST_LOG="${LOG}.m34host"
rm -f "$M34HOST_LOG"
python3 "$SCRIPT_DIR_MAIN/m34_host_client.py" "$M34HOST_LOG" &
M34HOST_PID=$!
M38HOST_LOG="${LOG}.m38host"
rm -f "$M38HOST_LOG"
python3 "$SCRIPT_DIR_MAIN/m38_http_client.py" "$M38HOST_LOG" &
M38HOST_PID=$!
python3 "$SCRIPT_DIR_MAIN/m41_http_server.py" >"${LOG}.m41srv" 2>&1 &
M41SRV_PID=$!
M43HOST_LOG="${LOG}.m43host"
rm -f "$M43HOST_LOG"
python3 "$SCRIPT_DIR_MAIN/m43_host_client.py" "$M43HOST_LOG" &
M43HOST_PID=$!
trap 'kill "$M34HOST_PID" "$M38HOST_PID" "$M41SRV_PID" "$M43HOST_PID" 2>/dev/null' EXIT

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

if [ -z "$OVMF_CODE" ] || [ -z "$OVMF_VARS" ]; then
  echo "OVMF firmware not found; set OVMF_CODE and OVMF_VARS" >&2
  exit 2
fi

# Run QEMU once: $1 = boot image, $2 = serial log, rest = extra
# QEMU args (e.g. the M17 target drive). Sets global QEMU_RC.
# A fresh copy of the OVMF variables flash is used per run so the
# installed-disk boot starts from pristine firmware state.
run_qemu() {
  local img="$1" log="$2"
  shift 2
  local qlog="${log}.qemu.log"
  local vars_copy
  vars_copy="$(mktemp)"
  cp "$OVMF_VARS" "$vars_copy"
  local mon_dir mon_sock
  mon_dir="$(mktemp -d /tmp/superos-mon.XXXXXX)"
  mon_sock="$mon_dir/mon"
  echo "booting $img (code=$OVMF_CODE vars=$OVMF_VARS) log=$log qemu_log=$qlog $*"
  # 180 s (was 30 s through M19, 120 s through M27): TCG boot
  # plus the M28 interactive shutdown handshake needs the
  # headroom on shared CI runners. QEMU runs in the background
  # so the sender subshell can type `poweroff` into the guest
  # Terminal through the monitor socket once the desktop
  # session reports ready (scripts/sendkeys.py).
  timeout --signal=KILL 180 qemu-system-x86_64 \
    -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE" \
    -drive if=pflash,format=raw,file="$vars_copy" \
    -drive file="$img",format=raw,if=ide,index=0 \
    "$@" \
    -serial "file:$log" \
    -display none \
    -no-reboot \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -d int,cpu_reset -D "$qlog" \
    -smp 4 \
    -m 256M \
    -netdev user,id=net0,hostfwd=tcp::10009-:10009,hostfwd=tcp::10010-:10010,hostfwd=udp::10012-:10012 \
    -device e1000,netdev=net0,mac=52:54:00:12:34:56 \
    -audio none \
    -device AC97 \
    -monitor "unix:$mon_sock,server,nowait" &
  local qpid=$!
  local sendkeys
  sendkeys="$(cd "$(dirname "$0")" && pwd)/sendkeys.py"
  (
    for _ in $(seq 1 75); do
      grep -q "M28: session poweroff received" "$log" 2>/dev/null && break
      if grep -q "M28: interactive session ready" "$log" 2>/dev/null; then
        python3 "$sendkeys" "$mon_sock" p o w e r o f f ret >/dev/null 2>&1 || true
      fi
      sleep 2
    done
  ) &
  local spid=$!
  wait "$qpid"
  QEMU_RC=$?
  kill "$spid" 2>/dev/null || true
  wait "$spid" 2>/dev/null || true
  rm -f "$vars_copy"
  rm -rf "$mon_dir"
  echo "qemu exited with code $QEMU_RC (0 = ACPI S5 power-off, 33 = isa-debug-exit 0x10, 124 = timeout)"
}

# Gate a serial log: SUPEROS_BOOT_OK + M08..M16 verified markers +
# ACPI S5 power-off (QEMU rc=0). $3 = 1 also requires the M17
# installer/recovery markers.
gate_log() {
  local log="$1" label="$2" require_m17="$3"
  gate_fail() {
    echo "BOOT TEST FAIL [$label]: $1" >&2
    cat "$log" >&2
    local qlog="${log}.qemu.log"
    if [ -f "$qlog" ]; then
      echo "--- qemu interrupt log (exceptions) ---" >&2
      grep -E "v=[0-9a-f]+|Triple fault|check_exception" "$qlog" >&2 | head -n 60
    fi
    exit 1
  }
  [ -f "$log" ] || gate_fail "serial log $log missing"
  grep -q "SUPEROS_BOOT_OK" "$log" || gate_fail "marker SUPEROS_BOOT_OK missing"
  grep -q "M08: storage+vfs verified ok=true" "$log" || gate_fail "M08 storage/VFS verification missing"
  grep -q "M09: isolation verified ok=true" "$log" || gate_fail "M09 isolation verification missing"
  grep -q "M10: networking verified ok=true" "$log" || gate_fail "M10 networking verification missing"
  grep -q "M11: graphics verified ok=true" "$log" || gate_fail "M11 graphics verification missing"
  grep -q "M12: windows verified ok=true" "$log" || gate_fail "M12 windows verification missing"
  grep -q "M13: desktop verified ok=true" "$log" || gate_fail "M13 desktop verification missing"
  grep -q "M14: applications verified ok=true" "$log" || gate_fail "M14 applications verification missing"
  grep -q "M15: audio verified ok=true" "$log" || gate_fail "M15 audio verification missing"
  grep -q "M16: power verified ok=true" "$log" || gate_fail "M16 power verification missing"
  grep -q "M18: integration verified ok=true" "$log" || gate_fail "M18 integration verification missing"
  grep -q "M19: release verified ok=true" "$log" || gate_fail "M19 release verification missing"
  grep -q "M20: beta verified ok=true" "$log" || gate_fail "M20 beta verification missing"
  grep -q "M21: release-candidate verified ok=true" "$log" || gate_fail "M21 release-candidate verification missing"
  grep -q "M22: stable verified ok=true" "$log" || gate_fail "M22 stable verification missing"
  grep -q "M23: vfs dirs verified ok=true" "$log" || gate_fail "M23 vfs dirs verification missing"
  grep -q "M24: settings verified ok=true" "$log" || gate_fail "M24 settings verification missing"
  grep -q "M25: profiles verified ok=true" "$log" || gate_fail "M25 profiles verification missing"
  grep -q "M26: ring-3 file syscall verified ok=true" "$log" || gate_fail "M26 ring-3 file syscall verification missing"
  grep -q "M27: stable verified ok=true" "$log" || gate_fail "M27 stable verification missing"
  grep -q "M28: live session" "$log" || gate_fail "M28 live session verification missing"
  grep -q "M28: live session.*ok=true" "$log" || gate_fail "M28 live session did not confirm poweroff"
  grep -q "M29: ring-3 write app.*ok=true" "$log" || gate_fail "M29 ring-3 file write verification missing"
  grep -q "M30: ring-3 net app.*ok=true" "$log" || gate_fail "M30 ring-3 networking verification missing"
  grep -q "M32: ring-3 tcp app.*ok=true" "$log" || gate_fail "M32 ring-3 tcp verification missing"
  grep -q "M34: ring-3 tcp server app.*ok=true" "$log" || gate_fail "M34 ring-3 tcp server verification missing"
  grep -q "M35: ring-3 ping app.*ok=true" "$log" || gate_fail "M35 ring-3 ping verification missing"
  grep -q "M37: ring-3 dns app.*ok=true" "$log" || gate_fail "M37 ring-3 dns verification missing"
  grep -q "M38: ring-3 http app.*ok=true" "$log" || gate_fail "M38 ring-3 http verification missing"
  grep -q "M39: desktop net indicator.*ok=true" "$log" || gate_fail "M39 desktop network indicator missing"
  grep -q "M41: ring-3 http client app.*ok=true" "$log" || gate_fail "M41 ring-3 http client verification missing"
  grep -q "M42: desktop system monitor.*ok=true" "$log" || gate_fail "M42 desktop system monitor verification missing"
  grep -q "M43: ring-3 udp server app.*ok=true" "$log" || gate_fail "M43 ring-3 udp server verification missing"
  grep -q "M45: ring-3 file append app.*ok=true" "$log" || gate_fail "M45 ring-3 file append verification missing"
  grep -q "M46: ring-3 list dir app.*ok=true" "$log" || gate_fail "M46 ring-3 list dir verification missing"
  grep -q "M47: desktop task monitor.*ok=true" "$log" || gate_fail "M47 desktop task monitor verification missing"
  grep -q "M49: ring-3 file stat app.*ok=true" "$log" || gate_fail "M49 ring-3 file stat verification missing"
  grep -q "M50: ring-3 file rename app.*ok=true" "$log" || gate_fail "M50 ring-3 file rename verification missing"
  grep -q "M51: ring-3 mkdir app.*ok=true" "$log" || gate_fail "M51 ring-3 mkdir verification missing"
  grep -q "M53: ring-3 file delete app.*ok=true" "$log" || gate_fail "M53 ring-3 file delete verification missing"
  grep -q "M54: ring-3 detailed list app.*ok=true" "$log" || gate_fail "M54 ring-3 detailed list verification missing"
  grep -q "M55: ring-3 cwd app.*ok=true" "$log" || gate_fail "M55 ring-3 cwd verification missing"
  grep -q "M31: stable verified ok=true" "$log" || gate_fail "M31 stable verification missing"
  grep -q "M33: stable verified ok=true" "$log" || gate_fail "M33 stable verification missing"
  grep -q "M36: stable verified ok=true" "$log" || gate_fail "M36 stable verification missing"
  grep -q "M40: stable verified ok=true" "$log" || gate_fail "M40 stable verification missing"
  grep -q "M44: stable verified ok=true" "$log" || gate_fail "M44 stable verification missing"
  grep -q "M48: stable verified ok=true" "$log" || gate_fail "M48 stable verification missing"
  grep -q "M52: stable verified ok=true" "$log" || gate_fail "M52 stable verification missing"
  grep -q "M56: stable verified ok=true" "$log" || gate_fail "M56 stable verification missing"
  [ "$QEMU_RC" -eq 0 ] || gate_fail "ACPI S5 did not power off QEMU (rc=$QEMU_RC, expected 0)"
  if [ "$require_m17" = "1" ]; then
    grep -q "M17: installer ok=true" "$log" || gate_fail "M17 installer verification missing"
    grep -q "M17: recovery ok=true" "$log" || gate_fail "M17 recovery verification missing"
  fi
  echo "gate [$label] PASS"
}

if [ -n "$TARGET" ]; then
  echo "=== M17 run A: install onto blank target $TARGET ==="
  truncate -s 64M "$TARGET"
  run_qemu "$IMG" "$LOG" -drive "file=$TARGET,format=raw,if=ide,index=1"
  gate_log "$LOG" "install" 1
  echo "--- M17 serial lines (run A) ---"
  grep "M17:" "$LOG" || true
  echo "=== M17 host-side verification of the installed image ==="
  SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
  if ! python3 "$SCRIPT_DIR/../tools/verify_install.py" "$TARGET" "$IMG"; then
    echo "BOOT TEST FAIL [install]: host-side image verification failed" >&2
    exit 1
  fi
  echo "=== M17 run B: boot the installed disk ==="
  run_qemu "$TARGET" "${LOG}.installed"
  gate_log "${LOG}.installed" "installed-boot" 0
  M34_ECHOES=$(grep -c "M34HOST: echo verified" "$M34HOST_LOG" 2>/dev/null || true)
  [ "${M34_ECHOES:-0}" -ge 2 ] || { echo "BOOT TEST FAIL [m34-host]: expected 2 verified echoes, got ${M34_ECHOES:-0}" >&2; cat "$M34HOST_LOG" >&2; exit 1; }
  M38_RESPONSES=$(grep -c "M38HOST: http verified" "$M38HOST_LOG" 2>/dev/null || true)
  [ "${M38_RESPONSES:-0}" -ge 2 ] || { echo "BOOT TEST FAIL [m38-host]: expected 2 verified responses, got ${M38_RESPONSES:-0}" >&2; cat "$M38HOST_LOG" >&2; exit 1; }
  M43_ECHOES=$(grep -c "M43HOST: udp echo verified" "$M43HOST_LOG" 2>/dev/null || true)
  [ "${M43_ECHOES:-0}" -ge 2 ] || { echo "BOOT TEST FAIL [m43-host]: expected 2 verified echoes, got ${M43_ECHOES:-0}" >&2; cat "$M43HOST_LOG" >&2; exit 1; }
  echo "BOOT TEST PASS: M08..M55 gate chain, M17 install+recovery, host-side verify, and installed-disk boot all verified (ACPI S5 power-off)"
  exit 0
fi

run_qemu "$IMG" "$LOG"
gate_log "$LOG" "boot" 0
M34_ECHOES=$(grep -c "M34HOST: echo verified" "$M34HOST_LOG" 2>/dev/null || true)
[ "${M34_ECHOES:-0}" -ge 1 ] || { echo "BOOT TEST FAIL [m34-host]: expected 1 verified echo, got ${M34_ECHOES:-0}" >&2; cat "$M34HOST_LOG" >&2; exit 1; }
M38_RESPONSES=$(grep -c "M38HOST: http verified" "$M38HOST_LOG" 2>/dev/null || true)
[ "${M38_RESPONSES:-0}" -ge 1 ] || { echo "BOOT TEST FAIL [m38-host]: expected 1 verified response, got ${M38_RESPONSES:-0}" >&2; cat "$M38HOST_LOG" >&2; exit 1; }
M43_ECHOES=$(grep -c "M43HOST: udp echo verified" "$M43HOST_LOG" 2>/dev/null || true)
[ "${M43_ECHOES:-0}" -ge 1 ] || { echo "BOOT TEST FAIL [m43-host]: expected 1 verified echo, got ${M43_ECHOES:-0}" >&2; cat "$M43HOST_LOG" >&2; exit 1; }
echo "BOOT TEST PASS: marker SUPEROS_BOOT_OK and M08..M55 verifications found in serial log (ACPI S5 power-off)"
