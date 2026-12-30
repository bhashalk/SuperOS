#!/usr/bin/env python3
"""Regenerate assets/font16x20.bin (the built-in M11 font).

Glyphs for codepoints 32..126 are rasterised from DejaVu Sans
Mono at 16px with PIL, thresholded, and packed MSB-first into
16x20 cells (2 bytes/row, 40 bytes/glyph, 3800 bytes total).
The committed binary is the single source of truth: both the
kernel's include_bytes! table and the ESP PSF2 file
(tools/build_image.py) derive from it. With --check, verify
the committed file matches a fresh rasterisation instead of
overwriting it.
"""
import pathlib
import sys

from PIL import Image, ImageDraw, ImageFont

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "assets" / "font16x20.bin"
TTF = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
W, H = 16, 20


def rasterize() -> bytes:
    font = ImageFont.truetype(TTF, 16)
    data = bytearray()
    for cp in range(32, 127):
        img = Image.new("L", (W, H), 0)
        ImageDraw.Draw(img).text((0, 0), chr(cp), font=font, fill=255)
        px = img.load()
        for y in range(H):
            for half in range(2):
                byte = 0
                for bit in range(8):
                    if px[half * 8 + bit, y] > 80:
                        byte |= 1 << (7 - bit)
                data.append(byte)
    return bytes(data)


def main() -> int:
    fresh = rasterize()
    if "--check" in sys.argv:
        committed = OUT.read_bytes()
        if committed == fresh:
            print(f"OK {OUT}: matches fresh rasterisation ({len(fresh)} bytes)")
            return 0
        print(f"MISMATCH {OUT}: committed {len(committed)} bytes vs fresh {len(fresh)}")
        return 1
    OUT.write_bytes(fresh)
    print(f"wrote {OUT} ({len(fresh)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
