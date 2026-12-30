#!/usr/bin/env python3
"""Build a bootable SuperOS UEFI disk image.

Creates a GPT disk image whose single partition is a FAT32 EFI System
Partition containing ``EFI/BOOT/BOOTX64.EFI``. Implemented with the
standard library only (no parted/mtools/mkfs.fat), so builds are
reproducible everywhere and CI needs nothing but Python 3.

Disk layout (512-byte sectors)::

    LBA 0                 protective MBR (0xEE)
    LBA 1                 GPT header (primary)
    LBA 2..33             GPT entry array (128 entries x 128 bytes)
    LBA 2048..end-34      FAT32 ESP (the SuperOS filesystem)
    LBA end-33..end-2     backup GPT entries
    LBA end-1             GPT header (backup)

The FAT32 volume uses 512-byte clusters so that even the default
64 MiB image has >65,525 clusters and is unambiguously FAT32 for
firmware filesystem drivers. The builder re-reads the image it wrote
and verifies GPT CRCs plus the payload byte-for-byte before reporting
success.

Usage:
    python3 tools/build_image.py <BOOTX64.EFI> <output.img> [--size-mib N]
    python3 tools/build_image.py --check-only <BOOTX64.EFI> <existing.img>
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import math
import struct
import sys
import uuid
import zlib
from pathlib import Path

SECTOR = 512
EOC = 0x0FFF_FFFF
FIXED_TIME = datetime.datetime(2026, 1, 1, 0, 0, 0)
ESP_TYPE_GUID = uuid.UUID("C12A7328-F81F-11D2-BA4B-00A0C93EC93B")
DISK_GUID = uuid.uuid5(uuid.NAMESPACE_URL, "https://superos.dev/disk/v1")
PART_GUID = uuid.uuid5(uuid.NAMESPACE_URL, "https://superos.dev/esp/v1")
VOLUME_ID = 0x5355_5052  # "SUPR"
# M08 kernel self-test file at the volume root: 32 repetitions of
# a 44-byte phrase (1408 bytes, three 512-byte clusters). The
# kernel recomputes the same pattern and compares byte-for-byte.
SUPEROS_TXT = b"SuperOS M08 storage and VFS self-test file.\n" * 32
SUPEROS_CFG = b"user=builder\nusers=builder,alice,guest\naccent=0\n"


def _font_psf() -> bytes:
    # M11: wrap the committed built-in glyph table in a PSF2
    # header so the ESP carries the same font the kernel falls
    # back to (single source of truth: assets/font16x20.bin).
    glyphs = (Path(__file__).resolve().parent.parent / "assets" / "font16x20.bin").read_bytes()
    if len(glyphs) != 95 * 40:
        raise ValueError(f"font16x20.bin: expected 3800 bytes, got {len(glyphs)}")
    header = struct.pack("<IIIIIIII", 0x864AB572, 0, 32, 0, 95, 40, 20, 16)
    return header + glyphs


FONT_PSF = _font_psf()


def dos_datetime(dt: datetime.datetime) -> tuple[int, int]:
    date = ((dt.year - 1980) << 9) | (dt.month << 5) | dt.day
    time = (dt.hour << 11) | (dt.minute << 5) | (dt.second // 2)
    return date, time


def name83(name: str, ext: str = "") -> bytes:
    return (name.upper().ljust(8)[:8] + ext.upper().ljust(3)[:3]).encode("ascii")


def dir_entry(name11: bytes, attr: int, cluster: int, size: int) -> bytes:
    entry = bytearray(32)
    entry[0:11] = name11
    entry[11] = attr
    date, time = dos_datetime(FIXED_TIME)
    struct.pack_into("<H", entry, 14, time)  # creation time
    struct.pack_into("<H", entry, 16, date)  # creation date
    struct.pack_into("<H", entry, 18, date)  # last access date
    struct.pack_into("<H", entry, 20, (cluster >> 16) & 0xFFFF)  # cluster high
    struct.pack_into("<H", entry, 22, time)  # write time
    struct.pack_into("<H", entry, 24, date)  # write date
    struct.pack_into("<H", entry, 26, cluster & 0xFFFF)  # cluster low
    struct.pack_into("<I", entry, 28, size)
    return bytes(entry)


class Fat32Volume:
    """Minimal FAT32 formatter: root dir + nested dirs + file payload."""

    def __init__(self, total_sectors: int) -> None:
        self.total_sectors = total_sectors
        self.sectors_per_cluster = 1
        self.reserved_sectors = 32
        self.num_fats = 2
        fat_sectors = 1
        for _ in range(16):
            data_sectors = (
                total_sectors - self.reserved_sectors - self.num_fats * fat_sectors
            )
            clusters = data_sectors // self.sectors_per_cluster
            needed = math.ceil((clusters + 2) * 4 / SECTOR)
            if needed == fat_sectors:
                break
            fat_sectors = needed
        self.fat_sectors = fat_sectors
        self.cluster_count = (
            total_sectors - self.reserved_sectors - self.num_fats * fat_sectors
        ) // self.sectors_per_cluster
        if self.cluster_count < 65525:
            raise ValueError(
                "volume too small to be valid FAT32 "
                f"({self.cluster_count} clusters, need >= 65525)"
            )
        self.fat = bytearray(fat_sectors * SECTOR)
        self.data = bytearray(self.cluster_count * self.sectors_per_cluster * SECTOR)
        self._set_fat(0, 0x0FFFFF00 | 0xF8)
        self._set_fat(1, 0x0FFFFFFF)
        self.next_free_cluster = 2

    def _set_fat(self, cluster: int, value: int) -> None:
        struct.pack_into("<I", self.fat, cluster * 4, value)

    def _get_fat(self, cluster: int) -> int:
        return struct.unpack_from("<I", self.fat, cluster * 4)[0]

    def _cluster_offset(self, cluster: int) -> int:
        return (cluster - 2) * self.sectors_per_cluster * SECTOR

    def alloc_chain(self, nbytes: int) -> int:
        per_cluster = self.sectors_per_cluster * SECTOR
        count = max(1, math.ceil(nbytes / per_cluster))
        first = self.next_free_cluster
        for i in range(count):
            cluster = first + i
            self._set_fat(cluster, EOC if i == count - 1 else cluster + 1)
        self.next_free_cluster = first + count
        return first

    def write_chain(self, first_cluster: int, blob: bytes) -> None:
        per_cluster = self.sectors_per_cluster * SECTOR
        offset = 0
        cluster = first_cluster
        while offset < len(blob):
            chunk = blob[offset : offset + per_cluster].ljust(per_cluster, b"\x00")
            start = self._cluster_offset(cluster)
            self.data[start : start + per_cluster] = chunk
            offset += per_cluster
            nxt = self._get_fat(cluster)
            if nxt >= 0x0FFFFF8:
                break
            cluster = nxt

    def free_cluster_count(self) -> int:
        return self.cluster_count - (self.next_free_cluster - 2)

    def boot_sector(self, hidden_sectors: int) -> bytes:
        bs = bytearray(SECTOR)
        bs[0:3] = b"\xeb\x58\x90"
        bs[3:11] = b"SUPEROS "
        struct.pack_into("<H", bs, 11, SECTOR)  # bytes per sector
        bs[13] = self.sectors_per_cluster
        struct.pack_into("<H", bs, 14, self.reserved_sectors)
        bs[16] = self.num_fats
        struct.pack_into("<H", bs, 17, 0)  # root entry count (FAT32: 0)
        struct.pack_into("<H", bs, 19, 0)  # total sectors 16 (unused)
        bs[21] = 0xF8  # media descriptor
        struct.pack_into("<H", bs, 22, 0)  # FAT size 16 (unused)
        struct.pack_into("<H", bs, 24, 63)  # sectors per track
        struct.pack_into("<H", bs, 26, 255)  # heads
        struct.pack_into("<I", bs, 28, hidden_sectors)
        struct.pack_into("<I", bs, 32, self.total_sectors)
        struct.pack_into("<I", bs, 36, self.fat_sectors)
        struct.pack_into("<H", bs, 40, 0)  # ext flags
        struct.pack_into("<H", bs, 42, 0)  # fs version
        struct.pack_into("<I", bs, 44, 2)  # root cluster
        struct.pack_into("<H", bs, 48, 1)  # FSInfo sector
        struct.pack_into("<H", bs, 50, 6)  # backup boot sector
        bs[64] = 0x80  # drive number
        bs[66] = 0x29  # extended boot signature
        struct.pack_into("<I", bs, 67, VOLUME_ID)
        bs[71:82] = b"SUPEROS    "
        bs[82:90] = b"FAT32   "
        bs[510:512] = b"\x55\xaa"
        return bytes(bs)

    def fsinfo_sector(self) -> bytes:
        s = bytearray(SECTOR)
        struct.pack_into("<I", s, 0, 0x41615252)
        struct.pack_into("<I", s, 484, 0x61417272)
        struct.pack_into("<I", s, 488, self.free_cluster_count())
        struct.pack_into("<I", s, 492, self.next_free_cluster)
        struct.pack_into("<I", s, 508, 0xAA550000)
        return bytes(s)

    def build(self, efi_payload: bytes, hidden_sectors: int) -> bytes:
        root_cluster = self.alloc_chain(SECTOR)
        efi_cluster = self.alloc_chain(SECTOR)
        boot_cluster = self.alloc_chain(SECTOR)
        file_cluster = self.alloc_chain(len(efi_payload))
        txt_cluster = self.alloc_chain(len(SUPEROS_TXT))
        font_cluster = self.alloc_chain(len(FONT_PSF))
        cfg_cluster = self.alloc_chain(len(SUPEROS_CFG))
        assert root_cluster == 2

        root = b"".join(
            [
                dir_entry(b"SUPEROS    ", 0x08, 0, 0),  # volume label
                dir_entry(name83("SUPEROS", "TXT"), 0x20, txt_cluster, len(SUPEROS_TXT)),
                dir_entry(name83("FONT", "PSF"), 0x20, font_cluster, len(FONT_PSF)),
                dir_entry(name83("SUPEROS", "CFG"), 0x20, cfg_cluster, len(SUPEROS_CFG)),
                dir_entry(name83("EFI"), 0x10, efi_cluster, 0),
            ]
        )
        self.write_chain(root_cluster, root)

        efi_dir = b"".join(
            [
                dir_entry(name83("."), 0x10, efi_cluster, 0),
                dir_entry(name83(".."), 0x10, 0, 0),
                dir_entry(name83("BOOT"), 0x10, boot_cluster, 0),
            ]
        )
        self.write_chain(efi_cluster, efi_dir)

        boot_dir = b"".join(
            [
                dir_entry(name83("."), 0x10, boot_cluster, 0),
                dir_entry(name83(".."), 0x10, efi_cluster, 0),
                dir_entry(name83("BOOTX64", "EFI"), 0x20, file_cluster, len(efi_payload)),
            ]
        )
        self.write_chain(boot_cluster, boot_dir)
        self.write_chain(file_cluster, efi_payload)
        self.write_chain(txt_cluster, SUPEROS_TXT)
        self.write_chain(font_cluster, FONT_PSF)
        self.write_chain(cfg_cluster, SUPEROS_CFG)

        volume = bytearray(self.total_sectors * SECTOR)
        bs = self.boot_sector(hidden_sectors)
        fsinfo = self.fsinfo_sector()
        volume[0:SECTOR] = bs
        volume[SECTOR : 2 * SECTOR] = fsinfo
        volume[6 * SECTOR : 7 * SECTOR] = bs  # backup boot sector
        volume[7 * SECTOR : 8 * SECTOR] = fsinfo  # backup FSInfo
        fat1_start = self.reserved_sectors * SECTOR
        volume[fat1_start : fat1_start + len(self.fat)] = self.fat
        fat2_start = fat1_start + self.fat_sectors * SECTOR
        volume[fat2_start : fat2_start + len(self.fat)] = self.fat
        data_start = fat2_start + self.fat_sectors * SECTOR
        volume[data_start : data_start + len(self.data)] = self.data
        return bytes(volume)


def build_image(efi_payload: bytes, size_mib: int = 64) -> bytes:
    total_sectors = size_mib * 2048  # 2048 sectors per MiB at 512 B/sector
    first_lba = 2048  # 1 MiB alignment
    last_lba = total_sectors - 34
    part_sectors = last_lba - first_lba + 1
    volume = Fat32Volume(part_sectors).build(efi_payload, hidden_sectors=first_lba)

    image = bytearray(total_sectors * SECTOR)

    # Protective MBR.
    mbr = bytearray(SECTOR)
    mbr[446] = 0x00
    mbr[447:450] = b"\x00\x02\x00"
    mbr[450] = 0xEE
    mbr[451:454] = b"\xff\xff\xff"
    struct.pack_into("<I", mbr, 454, 1)
    struct.pack_into("<I", mbr, 458, min(total_sectors - 1, 0xFFFFFFFF))
    mbr[510:512] = b"\x55\xaa"
    image[0:SECTOR] = mbr

    # Single ESP entry (rest of the array stays zeroed).
    entries = bytearray(128 * 128)
    entry = bytearray(128)
    entry[0:16] = ESP_TYPE_GUID.bytes_le
    entry[16:32] = PART_GUID.bytes_le
    struct.pack_into("<Q", entry, 32, first_lba)
    struct.pack_into("<Q", entry, 40, last_lba)
    struct.pack_into("<Q", entry, 48, 0)  # attributes
    name = "SuperOS ESP".encode("utf-16-le")
    entry[56 : 56 + len(name)] = name
    entries[0:128] = entry
    entries_crc = zlib.crc32(bytes(entries)) & 0xFFFFFFFF

    def header(my_lba: int, alt_lba: int, entries_lba: int) -> bytes:
        h = bytearray(92)
        h[0:8] = b"EFI PART"
        struct.pack_into("<I", h, 8, 0x00010000)  # revision 1.0
        struct.pack_into("<I", h, 12, 92)  # header size
        struct.pack_into("<I", h, 16, 0)  # CRC placeholder
        struct.pack_into("<Q", h, 24, my_lba)
        struct.pack_into("<Q", h, 32, alt_lba)
        struct.pack_into("<Q", h, 40, 34)  # first usable LBA
        struct.pack_into("<Q", h, 48, last_lba)  # last usable LBA
        h[56:72] = DISK_GUID.bytes_le
        struct.pack_into("<Q", h, 72, entries_lba)
        struct.pack_into("<I", h, 80, 128)  # entry count
        struct.pack_into("<I", h, 84, 128)  # entry size
        struct.pack_into("<I", h, 88, entries_crc)
        crc = zlib.crc32(bytes(h)) & 0xFFFFFFFF
        struct.pack_into("<I", h, 16, crc)
        return bytes(h)

    primary = header(1, total_sectors - 1, 2)
    image[SECTOR : SECTOR + len(primary)] = primary
    image[2 * SECTOR : 2 * SECTOR + len(entries)] = entries

    image[first_lba * SECTOR : first_lba * SECTOR + len(volume)] = volume

    backup_entries_lba = total_sectors - 33
    backup = header(total_sectors - 1, 1, backup_entries_lba)
    image[backup_entries_lba * SECTOR : backup_entries_lba * SECTOR + len(entries)] = entries
    start = (total_sectors - 1) * SECTOR
    image[start : start + len(backup)] = backup
    return bytes(image)


def verify_image(image: bytes, expected_payload: bytes) -> str:
    """Re-read a built image; return sha256 of the recovered payload.

    Raises ValueError with a human-readable message on any inconsistency.
    """
    if image[510:512] != b"\x55\xaa":
        raise ValueError("bad protective MBR signature")
    hdr = bytearray(image[SECTOR : SECTOR + 92])
    if bytes(hdr[0:8]) != b"EFI PART":
        raise ValueError("bad GPT header signature")
    stored_crc = struct.unpack_from("<I", hdr, 16)[0]
    struct.pack_into("<I", hdr, 16, 0)
    if (zlib.crc32(bytes(hdr)) & 0xFFFFFFFF) != stored_crc:
        raise ValueError("bad GPT header CRC")
    entries_lba = struct.unpack_from("<Q", image, SECTOR + 72)[0]
    num_entries, entry_size = struct.unpack_from("<II", image, SECTOR + 80)
    entries_off = entries_lba * SECTOR
    entries = image[entries_off : entries_off + num_entries * entry_size]
    stored_entries_crc = struct.unpack_from("<I", image, SECTOR + 88)[0]
    if (zlib.crc32(entries) & 0xFFFFFFFF) != stored_entries_crc:
        raise ValueError("bad GPT entries CRC")

    esp = None
    for i in range(num_entries):
        e = entries[i * entry_size : (i + 1) * entry_size]
        if e[0:16] == ESP_TYPE_GUID.bytes_le:
            esp = (
                struct.unpack_from("<Q", e, 32)[0],
                struct.unpack_from("<Q", e, 40)[0],
            )
            break
    if esp is None:
        raise ValueError("no EFI System Partition found")
    first_lba, last_lba = esp
    part = image[first_lba * SECTOR : (last_lba + 1) * SECTOR]

    bytes_per_sector = struct.unpack_from("<H", part, 11)[0]
    sectors_per_cluster = part[13]
    reserved = struct.unpack_from("<H", part, 14)[0]
    num_fats = part[16]
    fat_sectors = struct.unpack_from("<I", part, 36)[0]
    root_cluster = struct.unpack_from("<I", part, 44)[0]
    data_start = (reserved + num_fats * fat_sectors) * bytes_per_sector
    cluster_bytes_len = sectors_per_cluster * bytes_per_sector

    def fat_entry(cluster: int) -> int:
        return struct.unpack_from("<I", part, reserved * bytes_per_sector + cluster * 4)[0]

    def cluster_blob(cluster: int) -> bytes:
        off = data_start + (cluster - 2) * cluster_bytes_len
        return part[off : off + cluster_bytes_len]

    def chain(cluster: int) -> bytes:
        out = bytearray()
        while 2 <= cluster < 0x0FFFFF8:
            out += cluster_blob(cluster)
            cluster = fat_entry(cluster)
        return bytes(out)

    def find(dir_cluster: int, want: bytes) -> tuple[int, int]:
        blob = chain(dir_cluster)
        for off in range(0, len(blob), 32):
            ent = blob[off : off + 32]
            if len(ent) == 32 and ent[0:11] == want:
                cluster = (struct.unpack_from("<H", ent, 20)[0] << 16) | struct.unpack_from(
                    "<H", ent, 26
                )[0]
                size = struct.unpack_from("<I", ent, 28)[0]
                return cluster, size
        raise ValueError(f"directory entry {want!r} not found")

    efi_cluster, _ = find(root_cluster, name83("EFI"))
    boot_cluster, _ = find(efi_cluster, name83("BOOT"))
    file_cluster, file_size = find(boot_cluster, name83("BOOTX64", "EFI"))
    recovered = chain(file_cluster)[:file_size]
    if recovered != expected_payload:
        raise ValueError("recovered BOOTX64.EFI does not match the source payload")
    txt_cluster, txt_size = find(root_cluster, name83("SUPEROS", "TXT"))
    recovered_txt = chain(txt_cluster)[:txt_size]
    if recovered_txt != SUPEROS_TXT:
        raise ValueError("recovered SUPEROS.TXT does not match the expected content")
    font_cluster, font_size = find(root_cluster, name83("FONT", "PSF"))
    if chain(font_cluster)[:font_size] != FONT_PSF:
        raise ValueError("recovered FONT.PSF does not match the expected content")
    return hashlib.sha256(recovered).hexdigest()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("efi", help="path to the BOOTX64.EFI payload")
    ap.add_argument("image", help="path to the disk image to write (or check)")
    ap.add_argument("--size-mib", type=int, default=64, help="image size (default 64)")
    ap.add_argument(
        "--check-only",
        action="store_true",
        help="verify an existing image instead of rebuilding it",
    )
    args = ap.parse_args(argv)

    payload = Path(args.efi).read_bytes()
    if not args.check_only:
        image = build_image(payload, args.size_mib)
        Path(args.image).write_bytes(image)
        digest = hashlib.sha256(image).hexdigest()
        print(f"wrote {args.image} ({len(image)} bytes, sha256 {digest})")
    image_bytes = Path(args.image).read_bytes()
    try:
        payload_digest = verify_image(image_bytes, payload)
    except ValueError as exc:
        print(f"VERIFY FAILED: {exc}", file=sys.stderr)
        return 1
    print(f"verify OK: EFI/BOOT/BOOTX64.EFI recovered, sha256 {payload_digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
