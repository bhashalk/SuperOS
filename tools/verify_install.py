#!/usr/bin/env python3
"""Host-side verification of a SuperOS M17 installed target disk.

Usage: tools/verify_install.py <target.img> <source.img>

Parses the target image's GPT from scratch (protective MBR,
primary + backup headers and entry arrays, CRC32s), locates
the ESP, walks its FAT32 volume (BPB-driven, like the
kernel's VFS reader), and byte-compares the installed files
(/EFI/BOOT/BOOTX64.EFI, /SUPEROS.TXT, /FONT.PSF) against the
source image's ESP. Exit 0 only if everything checks out.
No third-party modules; struct/zlib only.
"""

import struct
import sys
import uuid
import zlib

SECTOR = 512
ESP_TYPE_GUID = uuid.UUID("C12A7328-F81F-11D2-BA4B-00A0C93EC93B").bytes_le
EOC_MIN = 0x0FFFFFF8


def fail(msg):
    print(f"VERIFY FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


class Gpt:
    def __init__(self, f):
        f.seek(0)
        mbr = f.read(SECTOR)
        if len(mbr) < SECTOR or mbr[510:512] != b"\x55\xaa":
            fail("protective MBR signature missing")
        if mbr[446 + 4] != 0xEE:
            fail("protective MBR has no 0xEE partition entry")
        self.primary = self._check_header(f, 1)
        backup_lba = self.primary["backup_lba"]
        self.backup = self._check_header(f, backup_lba)
        if self.backup["current_lba"] != backup_lba:
            fail("backup header current_lba mismatch")
        if self.backup["entries_crc"] != self.primary["entries_crc"]:
            fail("primary/backup entries CRC mismatch")
        self.esp = self._find_esp(f)
        print(
            f"gpt ok: total_sectors={self.primary['last_usable'] + 34} "
            f"esp_lba={self.esp[0]}..{self.esp[1]} "
            f"entries={self.primary['num_entries']}x{self.primary['entry_size']}"
        )

    def _check_header(self, f, lba):
        f.seek(lba * SECTOR)
        hdr = f.read(SECTOR)
        if len(hdr) < 92 or hdr[0:8] != b"EFI PART":
            fail(f"GPT header at LBA {lba} missing/bad signature")
        header_size = struct.unpack_from("<I", hdr, 12)[0]
        stored_crc = struct.unpack_from("<I", hdr, 16)[0]
        body = bytearray(hdr[:header_size])
        body[16:20] = b"\x00\x00\x00\x00"
        if zlib.crc32(bytes(body)) & 0xFFFFFFFF != stored_crc:
            fail(f"GPT header CRC mismatch at LBA {lba}")
        info = {
            "current_lba": struct.unpack_from("<Q", hdr, 24)[0],
            "backup_lba": struct.unpack_from("<Q", hdr, 32)[0],
            "first_usable": struct.unpack_from("<Q", hdr, 40)[0],
            "last_usable": struct.unpack_from("<Q", hdr, 48)[0],
            "entries_lba": struct.unpack_from("<Q", hdr, 72)[0],
            "num_entries": struct.unpack_from("<I", hdr, 80)[0],
            "entry_size": struct.unpack_from("<I", hdr, 84)[0],
            "entries_crc": struct.unpack_from("<I", hdr, 88)[0],
        }
        if info["current_lba"] != lba:
            fail(f"GPT header at LBA {lba} claims current_lba={info['current_lba']}")
        raw = self._read_entries(f, info)
        if zlib.crc32(raw) & 0xFFFFFFFF != info["entries_crc"]:
            fail(f"GPT entries CRC mismatch at LBA {lba}")
        return info

    @staticmethod
    def _read_entries(f, info):
        f.seek(info["entries_lba"] * SECTOR)
        return f.read(info["num_entries"] * info["entry_size"])

    def _find_esp(self, f):
        info = self.primary
        raw = self._read_entries(f, info)
        size = info["entry_size"]
        for i in range(info["num_entries"]):
            ent = raw[i * size : (i + 1) * size]
            if ent[0:16] == ESP_TYPE_GUID:
                first = struct.unpack_from("<Q", ent, 32)[0]
                last = struct.unpack_from("<Q", ent, 40)[0]
                return first, last
        fail("no ESP partition entry found")


class Fat32:
    def __init__(self, f, part_lba):
        self.f = f
        self.base = part_lba * SECTOR
        f.seek(self.base)
        bs = f.read(SECTOR)
        if len(bs) < SECTOR or bs[510:512] != b"\x55\xaa":
            fail("FAT boot sector signature missing")
        self.bps = struct.unpack_from("<H", bs, 11)[0]
        self.spc = bs[13]
        self.reserved = struct.unpack_from("<H", bs, 14)[0]
        self.nfats = bs[16]
        self.fatsz = struct.unpack_from("<I", bs, 36)[0]
        self.root_cluster = struct.unpack_from("<I", bs, 44)[0]
        if self.bps != SECTOR or self.spc == 0 or self.fatsz == 0:
            fail(
                f"implausible BPB bps={self.bps} spc={self.spc} fatsz={self.fatsz}"
            )
        self.fat_base = self.base + self.reserved * SECTOR
        self.data_base = self.fat_base + self.nfats * self.fatsz * SECTOR
        print(
            f"fat32 ok: spc={self.spc} reserved={self.reserved} "
            f"nfats={self.nfats} fatsz={self.fatsz} root_cluster={self.root_cluster}"
        )

    def _fat_entry(self, cluster):
        self.f.seek(self.fat_base + cluster * 4)
        raw = self.f.read(4)
        if len(raw) < 4:
            fail("short read on FAT")
        return struct.unpack("<I", raw)[0] & 0x0FFFFFFF

    def chain_bytes(self, first_cluster):
        out = bytearray()
        cluster = first_cluster
        guard = 0
        while 2 <= cluster < EOC_MIN:
            self.f.seek(self.data_base + (cluster - 2) * self.spc * SECTOR)
            chunk = self.f.read(self.spc * SECTOR)
            if len(chunk) < self.spc * SECTOR:
                fail("short read on data cluster")
            out += chunk
            cluster = self._fat_entry(cluster)
            guard += 1
            if guard > 1_000_000:
                fail("FAT chain does not terminate")
        return bytes(out)

    def list_dir(self, first_cluster):
        """Return {raw 11-byte name: (attr, first_cluster, size)}."""
        data = self.chain_bytes(first_cluster)
        entries = {}
        for off in range(0, len(data) - 31, 32):
            ent = data[off : off + 32]
            if ent[0] == 0x00:
                break
            if ent[0] == 0xE5:
                continue
            attr = ent[11]
            if attr == 0x0F or attr & 0x08:  # LFN or volume label
                continue
            first = (struct.unpack_from("<H", ent, 20)[0] << 16) | struct.unpack_from(
                "<H", ent, 26
            )[0]
            size = struct.unpack_from("<I", ent, 28)[0]
            entries[ent[0:11]] = (attr, first, size)
        return entries

    def read_file(self, dir_cluster, name11):
        entries = self.list_dir(dir_cluster)
        if name11 not in entries:
            fail(f"file {name11!r} not found in directory")
        _attr, first, size = entries[name11]
        return self.chain_bytes(first)[:size]


def name11(text):
    """'EFI/BOOTX64.EFI' component -> raw 11-byte 8.3 name."""
    if "." in text:
        base, ext = text.split(".", 1)
    else:
        base, ext = text, ""
    return (base.ljust(8)[:8] + ext.ljust(3)[:3]).encode("ascii")


def extract_payload(path):
    with open(path, "rb") as f:
        gpt = Gpt(f)
        vol = Fat32(f, gpt.esp[0])
        root = vol.list_dir(vol.root_cluster)
        payload = {}
        for key in (b"SUPEROS TXT", b"FONT    PSF"):
            if key not in root:
                fail(f"{path}: {key!r} missing from ESP root")
            payload[key] = vol.read_file(vol.root_cluster, key)
        efi_dir = name11("EFI")
        if efi_dir not in root:
            fail(f"{path}: EFI directory missing")
        boot_dir = name11("BOOT")
        efi_entries = vol.list_dir(root[efi_dir][1])
        if boot_dir not in efi_entries:
            fail(f"{path}: EFI/BOOT directory missing")
        boot = name11("BOOTX64.EFI")
        payload[boot] = vol.read_file(efi_entries[boot_dir][1], boot)
        return payload


def main():
    if len(sys.argv) != 3:
        print("usage: verify_install.py <target.img> <source.img>", file=sys.stderr)
        return 2
    target_path, source_path = sys.argv[1], sys.argv[2]
    print(f"verifying installed target {target_path} against source {source_path}")
    target = extract_payload(target_path)
    source = extract_payload(source_path)
    for key in sorted(source):
        t, s = target[key], source[key]
        print(
            f"file {key.decode('ascii')!r}: target {len(t)}B "
            f"crc32=0x{zlib.crc32(t) & 0xFFFFFFFF:08x} | "
            f"source {len(s)}B crc32=0x{zlib.crc32(s) & 0xFFFFFFFF:08x} | "
            f"{'MATCH' if t == s else 'MISMATCH'}"
        )
        if t != s:
            fail(f"installed file {key!r} differs from source")
    print("VERIFY PASS: installed image is valid and byte-identical to the source ESP")
    return 0


if __name__ == "__main__":
    sys.exit(main())
