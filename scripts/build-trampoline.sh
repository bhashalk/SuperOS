#!/usr/bin/env bash
# Regenerate boot/ap_trampoline.bin from boot/ap_trampoline.s.
# Offsets baked into main.rs (CR3_IMM_OFFSET / ENTRY_IMM_OFFSET) come
# from the cr3_slot / entry_slot symbols — re-check them after edits.
set -euo pipefail
cd "$(dirname "$0")/.."
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
as --32 -o "$TMP/ap.o" boot/ap_trampoline.s
ld -m elf_i386 -Ttext=0x8000 -e ap_start16 -o "$TMP/ap.elf" "$TMP/ap.o"
objcopy -O binary "$TMP/ap.elf" boot/ap_trampoline.bin
echo "wrote boot/ap_trampoline.bin ($(wc -c < boot/ap_trampoline.bin) bytes)"
echo "patch slots (VMA, add base 0x8000):"
nm "$TMP/ap.elf" | grep -E " (cr3_slot|entry_slot)$"
