"""Pictures: checks that the image is real, looks for code hidden in its
metadata or after its end, and warns when a photo reveals a location.
Uses Pillow, and ExifTool when it is installed."""

from __future__ import annotations

import json
import re
import subprocess
import warnings

from ..report import Level
from .tools import find_tool, hidden_window_flags, tool_command

SRC = "Image check"
CODE_IN_META = re.compile(
    rb"(<\?php|<script|eval\s*\(|base64_decode|powershell|cmd\.exe|/bin/sh|"
    rb"document\.write|WScript\.Shell|system\s*\()", re.I)


def _trailing_bytes(data: bytes, family: str) -> int:
    if family == "jpeg":
        end = data.rfind(b"\xff\xd9")
        return len(data) - (end + 2) if end != -1 else 0
    if family == "png":
        end = data.rfind(b"IEND")
        return len(data) - (end + 8) if end != -1 else 0
    return 0


def _exiftool_meta(path: str) -> dict | None:
    exe = find_tool("exiftool")
    if not exe:
        return None
    try:
        out = subprocess.run([*tool_command(exe), "-j", "-n", "-G", path], capture_output=True, timeout=60,
                             **hidden_window_flags())
        return json.loads(out.stdout.decode("utf-8", "replace"))[0]
    except Exception:
        return None


def scan(ctx) -> None:
    data = ctx.data
    gps = None
    meta_used = "Pillow"

    meta = _exiftool_meta(ctx.path)
    if meta is not None:
        meta_used = "ExifTool"
        lat = next((v for k, v in meta.items() if k.endswith("GPSLatitude")), None)
        lon = next((v for k, v in meta.items() if k.endswith("GPSLongitude")), None)
        if lat is not None and lon is not None:
            gps = (lat, lon)
        blob = json.dumps(meta).encode()
        if CODE_IN_META.search(blob):
            ctx.add(Level.WARNING, "The picture hides computer code in its information",
                    "Text that looks like computer code was found in the picture's hidden "
                    "details (metadata). A normal photo does not contain this.", "ExifTool")

    if ctx.family != "heic":
        try:
            from PIL import Image
            with warnings.catch_warnings():
                warnings.simplefilter("error", Image.DecompressionBombWarning)
                with Image.open(ctx.path) as img:
                    img.verify()
                with Image.open(ctx.path) as img:
                    exif = img.getexif()
                    if gps is None:
                        g = exif.get_ifd(0x8825) if exif else {}
                        if g and 2 in g and 4 in g:
                            gps = ("present", "present")
        except (Image.DecompressionBombError, Image.DecompressionBombWarning):
            ctx.add(Level.WARNING, "The picture is abnormally huge",
                    "This picture claims to be extremely large, a trick used to freeze or "
                    "crash the program that opens it.", SRC)
        except Exception as e:
            ctx.add(Level.NOTICE, "The picture seems damaged",
                    "This picture could not be read correctly. It may be broken, or it may "
                    "not be a real picture.", SRC, str(e)[:300])

    trailing = _trailing_bytes(data, ctx.family)
    if trailing > 256:
        ctx.add(Level.NOTICE, "Extra data is hidden after the picture",
                f"About {trailing} bytes were added after the end of the image. Some cameras "
                "and apps do this harmlessly, but it can also be used to hide things.", SRC,
                f"{trailing} trailing bytes")

    if meta is None and CODE_IN_META.search(data[:256 * 1024]):
        ctx.add(Level.WARNING, "The picture hides computer code",
                "Text that looks like computer code was found inside this picture. "
                "A normal photo does not contain this.", SRC)

    if gps:
        where = f" (latitude {gps[0]}, longitude {gps[1]})" if gps[0] != "present" else ""
        ctx.add(Level.NOTICE, "The photo contains the place where it was taken",
                "This is not dangerous to open, but the photo stores GPS coordinates"
                f"{where}. If you share it online, others could see where it was taken, "
                "for example your home.", f"{SRC} ({meta_used})")
