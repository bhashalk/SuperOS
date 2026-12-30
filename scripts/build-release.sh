#!/usr/bin/env bash
# Build the versioned SuperOS release artifact: a copy of the
# just-built boot image under its release name
# (artifacts/super-os-<version>-<codename>.img), SHA256SUMS for
# both files, and a host-side structural verification
# (tools/verify_install.py) proving the release image's ESP
# payload is byte-identical to the tested boot image.
# Version/codename are parsed from the sources of truth
# (kernel/Cargo.toml `version`, lib SUPEROS_CODENAME) so the
# artifact name can never drift from the kernel's identity.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="$(grep -m1 '^version' kernel/Cargo.toml | sed -E 's/.*"([^"]+)".*/\1/')"
CODENAME="$(grep -o 'SUPEROS_CODENAME: &str = "[^"]*"' kernel/src/lib.rs | sed -E 's/.*"([^"]+)"/\1/' | tr '[:upper:]' '[:lower:]')"
if [ -z "$VERSION" ] || [ -z "$CODENAME" ]; then
  echo "error: could not parse version/codename (VERSION='$VERSION' CODENAME='$CODENAME')" >&2
  exit 1
fi

# build-image.sh builds the release EFI and the boot image.
./scripts/build-image.sh

RELEASE_IMG="artifacts/super-os-${VERSION}-${CODENAME}.img"
cp artifacts/super-os-uefi.img "$RELEASE_IMG"

# The release copy must be structurally valid and carry the
# exact payload of the image the boot tests exercised.
python3 tools/verify_install.py "$RELEASE_IMG" artifacts/super-os-uefi.img

(
  cd artifacts
  sha256sum "super-os-${VERSION}-${CODENAME}.img" super-os-uefi.img > SHA256SUMS.txt
)
echo "release image: $RELEASE_IMG"
cat artifacts/SHA256SUMS.txt
