"""Builds the Safety Checker icons (concept A, "Green shield") into assets/.

Usage:  pip install cairocffi pillow   then   python packaging/icon/build_icons.py

Each size is drawn as vectors (not shrunk from one big picture), so even the 16 px
version stays sharp. To change the drawing, edit icon_art.py.
"""

import io
import os
import sys

from PIL import Image

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from icon_art import concept_a, render  # noqa: E402

OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "assets")
os.makedirs(OUT, exist_ok=True)


def pil(size: int) -> Image.Image:
    buf = io.BytesIO()
    render(concept_a, size).write_to_png(buf)
    return Image.open(io.BytesIO(buf.getvalue())).convert("RGBA")


big = pil(1024)
big.save(os.path.join(OUT, "icon.png"))                       # Linux, README
pil(256).save(os.path.join(OUT, "icon-256.png"))              # window icon

ico_sizes = [16, 24, 32, 48, 64, 128, 256]
ico_imgs = [pil(s) for s in ico_sizes]
ico_imgs[-1].save(os.path.join(OUT, "icon.ico"), sizes=[(s, s) for s in ico_sizes],
                  append_images=ico_imgs[:-1])                 # Windows

big.save(os.path.join(OUT, "icon.icns"),
         append_images=[pil(s) for s in (16, 32, 64, 128, 256, 512)])   # macOS

for name in sorted(os.listdir(OUT)):
    print(f"{name:14} {os.path.getsize(os.path.join(OUT, name)):>8} bytes")
