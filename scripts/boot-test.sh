#!/usr/bin/env bash
# Boot SuperOS in QEMU with OVMF (UEFI) firmware and check the serial log
# for the kernel's boot-success marker.
#
# Usage: scripts/boot-test.sh <image.img> <serial-log>
#
# Exit status: 0 = boot marker found, 1 = boot failed, 2 = environment
# problem (missing QEMU/OVMF/image).
set -u

IMG="${1:-}"
LOG="${2:-}"
if [ -z "$IMG" ] || [ -z "$LOG" ]; then
  echo "usage: $0 <image.img> <serial-log>" >&2
  exit 2
fi
[ -f "$IMG" ] || { echo "image not found: $IMG" >&2; exit 2; }
command -v qemu-system-x86_64 >/dev/null 2>&1 || {
  echo "qemu-system-x86_64 not found (install qemu-system-x86)" >&2
  exit 2
}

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

# OVMF variables are writable flash; boot from a private copy.
VARS_COPY="$(mktemp)"
cp "$OVMF_VARS" "$VARS_COPY"
trap 'rm -f "$VARS_COPY"' EXIT

QLOG="${LOG}.qemu.log"
echo "booting $IMG (code=$OVMF_CODE vars=$OVMF_VARS) log=$LOG qemu_log=$QLOG"
timeout --signal=KILL 30 qemu-system-x86_64 \
  -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE" \
  -drive if=pflash,format=raw,file="$VARS_COPY" \
  -drive file="$IMG",format=raw,if=ide,index=0 \
  -serial "file:$LOG" \
  -display none \
  -no-reboot \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
  -d int,cpu_reset -D "$QLOG" \
  -smp 4 \
  -m 256M \
  -netdev user,id=net0 \
  -device e1000,netdev=net0,mac=52:54:00:12:34:56 \
  -audio none \
  -device AC97
rc=$?
echo "qemu exited with code $rc (0 = ACPI S5 power-off, 33 = isa-debug-exit 0x10, 124 = timeout)"

if grep -q "SUPEROS_BOOT_OK" "$LOG"; then
  # M08+ gate: the boot marker alone is not enough — the ATA/GPT/
  # FAT32/VFS self-test must also have verified against the ESP.
  if grep -q "M08: storage+vfs verified ok=true" "$LOG"; then
    # M09+ gate: per-process isolation must verify too.
    if grep -q "M09: isolation verified ok=true" "$LOG"; then
      # M10+ gate: the networking stack (DHCP/static IPv4, ARP,
      # ICMP, TCP echo round-trip over the e1000) must verify.
      if grep -q "M10: networking verified ok=true" "$LOG"; then
        # M11+ gate: the graphics engine must render + flush.
        if grep -q "M11: graphics verified ok=true" "$LOG"; then
          # M12+ gate: window manager/compositor must verify.
          if grep -q "M12: windows verified ok=true" "$LOG"; then
            # M13+ gate: the desktop shell (icons, start menu,
            # taskbar, click routing) must verify.
            if grep -q "M13: desktop verified ok=true" "$LOG"; then
              # M14+ gate: the system applications (terminal
              # commands, Files navigation, pointer drag, live
              # input) must verify.
              if grep -q "M14: applications verified ok=true" "$LOG"; then
                # M15+ gate: audio (PC speaker jingle + AC97
                # codec/DMA playback) must verify.
                if grep -q "M15: audio verified ok=true" "$LOG"; then
                  # M16+ gate: ACPI power management must verify
                  # AND the kernel must have powered the VM off
                  # via ACPI S5 (QEMU exit code 0, not the
                  # isa-debug-exit fallback 33).
                  if grep -q "M16: power verified ok=true" "$LOG"; then
                    if [ "$rc" -eq 0 ]; then
                      echo "BOOT TEST PASS: marker SUPEROS_BOOT_OK and M08/M09/M10/M11/M12/M13/M14/M15/M16 verifications found in serial log (ACPI S5 power-off)"
                      exit 0
                    fi
                    echo "BOOT TEST FAIL: M16 power verified but ACPI S5 did not power off QEMU (rc=$rc, expected 0)" >&2
                    cat "$LOG" >&2
                    exit 1
                  fi
                  echo "BOOT TEST FAIL: M08-M15 verified but M16 power verification missing" >&2
                  cat "$LOG" >&2
                  exit 1
                fi
                echo "BOOT TEST FAIL: M08-M14 verified but M15 audio verification missing" >&2
                cat "$LOG" >&2
                exit 1
              fi
              echo "BOOT TEST FAIL: M08-M13 verified but M14 applications verification missing" >&2
              cat "$LOG" >&2
              exit 1
            fi
            echo "BOOT TEST FAIL: M08-M12 verified but M13 desktop verification missing" >&2
            cat "$LOG" >&2
            exit 1
          fi
          echo "BOOT TEST FAIL: M08-M11 verified but M12 windows verification missing" >&2
          cat "$LOG" >&2
          exit 1
        fi
        echo "BOOT TEST FAIL: M08/M09/M10 verified but M11 graphics verification missing" >&2
        cat "$LOG" >&2
        exit 1
      fi
      echo "BOOT TEST FAIL: M08/M09 verified but M10 networking verification missing" >&2
      cat "$LOG" >&2
      exit 1
    fi
    echo "BOOT TEST FAIL: M08 verified but M09 isolation verification missing" >&2
    cat "$LOG" >&2
    exit 1
  fi
  echo "BOOT TEST FAIL: SUPEROS_BOOT_OK found but M08 storage/VFS verification missing" >&2
  cat "$LOG" >&2
  exit 1
fi

echo "BOOT TEST FAIL: marker not found; serial log follows" >&2
cat "$LOG" >&2
if [ -f "$QLOG" ]; then
  echo "--- qemu interrupt log: all exception/interrupt events ---" >&2
  grep -E "v=[0-9a-f]+|Triple fault|check_exception" "$QLOG" >&2 | head -n 60
  echo "--- qemu interrupt log (tail 40) ---" >&2
  tail -n 40 "$QLOG" >&2
fi
exit 1
