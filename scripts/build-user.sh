#!/usr/bin/env bash
# Regenerate user/m05_user.bin from user/m05_user.s.
set -euo pipefail
cd "$(dirname "$0")/.."
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
as -o "$TMP/m05.o" user/m05_user.s
ld -m elf_x86_64 -Ttext=0x400000 -e _start -o "$TMP/m05.elf" "$TMP/m05.o"
objcopy -O binary "$TMP/m05.elf" user/m05_user.bin
echo "wrote user/m05_user.bin ($(wc -c < user/m05_user.bin) bytes)"
