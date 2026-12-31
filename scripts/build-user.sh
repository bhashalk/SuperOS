#!/usr/bin/env bash
# Regenerate the ring-3 test programs (user/*.bin) from assembly.
# m05_user.bin is the historical M05 handshake program; the two
# m09 programs are the M09 isolation boot-test pair; m18_app is
# the M18 ring-3 service application. All link at
# 0x400000 (USER_CODE_VADDR).
set -euo pipefail
cd "$(dirname "$0")/.."
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

build_one() {
  local src="$1" out="$2" name
  name="$(basename "$src" .s)"
  as -o "$TMP/$name.o" "$src"
  ld -m elf_x86_64 -Ttext=0x400000 -e _start -o "$TMP/$name.elf" "$TMP/$name.o"
  objcopy -O binary "$TMP/$name.elf" "$out"
  echo "wrote $out ($(wc -c < "$out") bytes)"
}

build_one user/m05_user.s user/m05_user.bin
build_one user/m09_generic.s user/m09_generic.bin
build_one user/m09_attacker.s user/m09_attacker.bin
build_one user/m18_app.s user/m18_app.bin
build_one user/m26_app.s user/m26_app.bin
build_one user/m29_app.s user/m29_app.bin
build_one user/m30_app.s user/m30_app.bin
build_one user/m32_app.s user/m32_app.bin
build_one user/m34_app.s user/m34_app.bin
build_one user/m35_app.s user/m35_app.bin
build_one user/m37_app.s user/m37_app.bin
build_one user/m38_app.s user/m38_app.bin
build_one user/m41_app.s user/m41_app.bin
build_one user/m43_app.s user/m43_app.bin
build_one user/m45_app.s user/m45_app.bin
build_one user/m46_app.s user/m46_app.bin
build_one user/m49_app.s user/m49_app.bin
build_one user/m50_app.s user/m50_app.bin
build_one user/m51_app.s user/m51_app.bin
build_one user/m53_app.s user/m53_app.bin
build_one user/m54_app.s user/m54_app.bin
build_one user/m55_app.s user/m55_app.bin
