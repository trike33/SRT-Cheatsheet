#!/usr/bin/env python3
"""Convert an `xwd` dump (32-bit TrueColor) to PNG without ImageMagick.

usage: xwd2png.py in.xwd out.png
"""
import struct
import sys

from PIL import Image

if len(sys.argv) != 3:
    sys.exit(__doc__)

d = open(sys.argv[1], "rb").read()
h = struct.unpack(">25I", d[:100])
header_size, width, height = h[0], h[4], h[5]
byte_order, bits_per_pixel, bytes_per_line, ncolors = h[7], h[11], h[12], h[19]
raw = d[header_size + ncolors * 12:][: bytes_per_line * height]
mode = "BGRX" if byte_order == 0 else "XRGB"
im = Image.frombuffer("RGB", (width, height), raw, "raw",
                      mode if bits_per_pixel == 32 else "BGR", bytes_per_line, 1)
im.save(sys.argv[2])
print(im.size)
