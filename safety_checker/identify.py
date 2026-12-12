"""Works out what a file *really* is from its content (magic numbers),
independently of its name - like the Unix `file` command."""

from __future__ import annotations

import io
import zipfile
from dataclasses import dataclass


@dataclass(frozen=True)
class FileType:
    family: str        # routing key for scanners
    description: str   # shown to the user


# Families that can run code on the computer when opened
EXECUTABLE_FAMILIES = {"exe_pe", "exe_elf", "exe_macho", "java", "apk", "shortcut_lnk"}

# extension -> families that are acceptable for that extension
EXPECTED: dict[str, set[str]] = {
    # documents
    "pdf": {"pdf"},
    "doc": {"ole", "rtf", "html", "xml"}, "dot": {"ole", "rtf"},
    "xls": {"ole", "html", "xml", "text"}, "ppt": {"ole"}, "msg": {"ole"},
    "docx": {"ooxml"}, "xlsx": {"ooxml"}, "pptx": {"ooxml"},
    "docm": {"ooxml"}, "xlsm": {"ooxml"}, "pptm": {"ooxml"}, "dotm": {"ooxml"},
    "odt": {"odf"}, "ods": {"odf"}, "odp": {"odf"},
    "rtf": {"rtf"},
    # images
    "jpg": {"jpeg"}, "jpeg": {"jpeg"}, "png": {"png"}, "gif": {"gif"},
    "bmp": {"bmp"}, "tif": {"tiff"}, "tiff": {"tiff"}, "webp": {"webp"},
    "ico": {"ico"}, "heic": {"heic"}, "heif": {"heic"}, "svg": {"svg", "xml"},
    # text / web
    "txt": {"text", "empty"}, "csv": {"text", "empty"}, "log": {"text", "empty"},
    "md": {"text", "empty"}, "json": {"text", "empty"}, "xml": {"xml", "text"},
    "html": {"html", "text", "xml"}, "htm": {"html", "text", "xml"},
    "eml": {"email", "text"},
    # archives
    "zip": {"zip", "ooxml", "odf", "java", "apk"}, "gz": {"gzip"}, "tgz": {"gzip"},
    "tar": {"tar"}, "7z": {"7z"}, "rar": {"rar"}, "bz2": {"bzip2"}, "xz": {"xz"},
    "iso": {"iso"}, "img": {"iso", "unknown"}, "dmg": {"dmg", "unknown"},
    # media
    "mp3": {"mp3"}, "wav": {"riff"}, "avi": {"riff"}, "mp4": {"mp4"},
    "m4a": {"mp4"}, "mov": {"mp4"}, "ogg": {"ogg"}, "flac": {"flac"},
    # programs (expected to be programs)
    "exe": {"exe_pe"}, "dll": {"exe_pe"}, "scr": {"exe_pe"}, "msi": {"ole"},
    "jar": {"java", "zip"}, "apk": {"apk", "zip"}, "lnk": {"shortcut_lnk"},
}

# Families that look like "normal documents" to a non-technical user
DOCUMENT_EXTENSIONS = {
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp", "rtf",
    "txt", "csv", "jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "webp", "heic",
    "mp3", "mp4", "mov", "wav", "avi", "m4a",
}


def _is_text(sample: bytes) -> bool:
    if not sample:
        return False
    if sample.startswith((b"\xff\xfe", b"\xfe\xff", b"\xef\xbb\xbf")):
        return True
    if b"\x00" in sample[:4096]:
        return False
    try:
        sample.decode("utf-8")
        return True
    except UnicodeDecodeError as e:
        # a multi-byte character cut at the end of the sample is fine
        if e.start >= len(sample) - 3:
            return True
    printable = sum(1 for b in sample if b in b"\t\r\n" or 32 <= b < 127 or b >= 160)
    return printable / len(sample) > 0.92


def _zip_family(data: bytes) -> FileType:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            names = set(z.namelist())
    except Exception:
        return FileType("zip", "ZIP archive (damaged)")
    if "[Content_Types].xml" in names:
        if any(n.startswith("word/") for n in names):
            return FileType("ooxml", "Microsoft Word document")
        if any(n.startswith("xl/") for n in names):
            return FileType("ooxml", "Microsoft Excel spreadsheet")
        if any(n.startswith("ppt/") for n in names):
            return FileType("ooxml", "Microsoft PowerPoint presentation")
        return FileType("ooxml", "Microsoft Office document")
    if "mimetype" in names and any(n == "content.xml" for n in names):
        return FileType("odf", "OpenDocument (LibreOffice) document")
    if "AndroidManifest.xml" in names:
        return FileType("apk", "Android app (APK)")
    if "META-INF/MANIFEST.MF" in names and any(n.endswith(".class") for n in names):
        return FileType("java", "Java program (JAR)")
    return FileType("zip", "ZIP archive")


def identify(data: bytes, size: int) -> FileType:
    """`data` is the beginning of the file (ideally the whole file)."""
    head = data[:4096]
    if size == 0:
        return FileType("empty", "Empty file")

    if head.startswith(b"MZ"):
        return FileType("exe_pe", "Windows program")
    if head.startswith(b"\x7fELF"):
        return FileType("exe_elf", "Linux program")
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
                    b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        if head[:4] == b"\xca\xfe\xba\xbe" and int.from_bytes(head[4:8], "big") > 40:
            return FileType("java", "Java class file")
        return FileType("exe_macho", "Mac program")
    if b"%PDF" in head[:1024]:
        return FileType("pdf", "PDF document")
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        return _zip_family(data)
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return FileType("ole", "Microsoft Office document (older format)")
    if head.startswith(b"{\\rt"):
        return FileType("rtf", "Rich Text document (RTF)")
    if head.startswith(b"\x4c\x00\x00\x00\x01\x14\x02\x00"):
        return FileType("shortcut_lnk", "Windows shortcut")
    if head.startswith(b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d"):
        return FileType("onenote", "Microsoft OneNote notebook")
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return FileType("png", "PNG image")
    if head.startswith(b"\xff\xd8\xff"):
        return FileType("jpeg", "JPEG photo")
    if head.startswith((b"GIF87a", b"GIF89a")):
        return FileType("gif", "GIF image")
    if head.startswith(b"BM") and len(head) > 26:
        return FileType("bmp", "BMP image")
    if head.startswith((b"II*\x00", b"MM\x00*")):
        return FileType("tiff", "TIFF image")
    if head.startswith(b"\x00\x00\x01\x00"):
        return FileType("ico", "Icon image")
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return FileType("webp", "WebP image")
    if head[:4] == b"RIFF":
        return FileType("riff", "Audio/video file (RIFF)")
    if head[4:8] == b"ftyp":
        brand = head[8:12]
        if brand in (b"heic", b"heix", b"mif1", b"msf1", b"hevc"):
            return FileType("heic", "HEIC photo")
        return FileType("mp4", "Video/audio file (MP4/MOV)")
    if head.startswith(b"ID3") or head[:2] in (b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"):
        return FileType("mp3", "MP3 audio")
    if head.startswith(b"OggS"):
        return FileType("ogg", "Ogg audio/video")
    if head.startswith(b"fLaC"):
        return FileType("flac", "FLAC audio")
    if head.startswith(b"\x1f\x8b"):
        return FileType("gzip", "GZIP compressed file")
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return FileType("7z", "7-Zip archive")
    if head.startswith(b"Rar!\x1a\x07"):
        return FileType("rar", "RAR archive")
    if head.startswith(b"BZh"):
        return FileType("bzip2", "BZIP2 compressed file")
    if head.startswith(b"\xfd7zXZ\x00"):
        return FileType("xz", "XZ compressed file")
    if len(data) > 262 and data[257:262] == b"ustar":
        return FileType("tar", "TAR archive")
    if len(data) > 0x8006 and data[0x8001:0x8006] == b"CD001":
        return FileType("iso", "Disk image (ISO)")
    if b"koly" in data[-512:]:
        return FileType("dmg", "Mac disk image (DMG)")

    if _is_text(head):
        low = head.lstrip(b"\xef\xbb\xbf \t\r\n").lower()
        sample = head.lower()
        if low.startswith(b"<svg") or (b"<svg" in sample and low.startswith(b"<?xml")):
            return FileType("svg", "SVG image (drawing)")
        if low.startswith((b"<!doctype html", b"<html")) or b"<html" in sample[:1024]:
            return FileType("html", "Web page (HTML)")
        if low.startswith(b"<?xml"):
            return FileType("xml", "XML data file")
        header_hits = sum(1 for h in (b"\nfrom:", b"\nsubject:", b"\nto:", b"\ndate:",
                                      b"\nmime-version:", b"\nreceived:", b"\nmessage-id:")
                          if h in b"\n" + sample)
        if header_hits >= 3:
            return FileType("email", "Email message")
        return FileType("text", "Text file")
    return FileType("unknown", "Unknown file type")
