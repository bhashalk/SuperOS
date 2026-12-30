#!/usr/bin/env bash
# Build the kernel (release, UEFI target) and wrap it into a bootable
# disk image at artifacts/super-os-uefi.img.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --release --target x86_64-unknown-uefi -p superos-kernel

EFI="$(find target/x86_64-unknown-uefi/release -maxdepth 1 -name '*.efi' | sort | head -n 1)"
if [ -z "$EFI" ]; then
  echo "error: no .efi binary produced under target/x86_64-unknown-uefi/release" >&2
  exit 1
fi
echo "kernel binary: $EFI"

mkdir -p artifacts
python3 tools/build_image.py "$EFI" artifacts/super-os-uefi.img
echo "image ready: artifacts/super-os-uefi.img"
