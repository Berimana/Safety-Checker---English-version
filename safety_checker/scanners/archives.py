"""Archives (ZIP, TAR, GZIP, 7-Zip, RAR): every file inside is checked too."""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import os
import subprocess
import tarfile
import zipfile

from ..report import Level
from .common import ATTACK_EXT, PROGRAM_EXT
from .tools import find_tool, hidden_window_flags

SRC = "Archive check"
MAX_MEMBERS = 300
MAX_MEMBER_BYTES = 48 * 1024 * 1024
MAX_TOTAL_BYTES = 300 * 1024 * 1024


def _ext(name: str) -> str:
    base = os.path.basename(name).lower().rstrip(". ")
    return base.rsplit(".", 1)[-1] if "." in base else ""


def _flag_program_names(ctx, names: list[str], why: str) -> None:
    risky = [n for n in names if _ext(n) in ATTACK_EXT or _ext(n) in PROGRAM_EXT]
    if risky:
        ctx.add(Level.DANGER, f"{why} archive containing a program",
                "This archive contains a program or script, and its contents cannot be "
                "checked. Sending a program inside a locked archive is a classic way to get "
                "viruses past email filters.", SRC, "Inside: " + ", ".join(risky[:15]))


def scan(ctx) -> None:
    fam = ctx.family
    if fam == "zip":
        _zip(ctx)
    elif fam == "tar":
        _tar(ctx, tarfile.open(fileobj=io.BytesIO(ctx.data), mode="r:"))
    elif fam in ("gzip", "bzip2", "xz"):
        _compressed(ctx)
    elif fam in ("7z", "rar"):
        _seven_zip(ctx)


def _zip(ctx) -> None:
    try:
        z = zipfile.ZipFile(io.BytesIO(ctx.data))
    except zipfile.BadZipFile as e:
        ctx.add(Level.NOTICE, "The archive is damaged",
                "This archive could not be opened, so its contents were not checked.", SRC, str(e))
        return
    with z:
        infos = [i for i in z.infolist() if not i.is_dir()]
        total = sum(i.file_size for i in infos)
        packed = sum(i.compress_size for i in infos) or 1
        if total > 4 * 1024 ** 3 or (total > 200 * 1024 ** 2 and total / packed > 200):
            ctx.add(Level.DANGER, "This archive is a \"zip bomb\"",
                    "This small archive would unpack to an enormous size to fill up and "
                    "freeze your computer.", SRC, f"{total} bytes unpacked from {packed}")
            return
        encrypted = [i.filename for i in infos if i.flag_bits & 0x1]
        if encrypted:
            ctx.add(Level.WARNING, "The archive is locked with a password",
                    "Its contents cannot be checked. Criminals lock archives so that "
                    "antivirus programs cannot see inside. Be very careful if the password "
                    "was written in the same email or message.", SRC)
            _flag_program_names(ctx, encrypted, "A password-protected")
        if len(infos) > MAX_MEMBERS:
            ctx.add(Level.INFO, "Only part of the archive was checked",
                    f"The archive contains {len(infos)} files; the first {MAX_MEMBERS} were checked.", SRC)
        read = 0
        for info in infos[:MAX_MEMBERS]:
            if info.flag_bits & 0x1 or info.file_size > MAX_MEMBER_BYTES:
                continue
            if read + info.file_size > MAX_TOTAL_BYTES:
                break
            try:
                data = z.read(info)
            except Exception:
                continue
            read += len(data)
            ctx.engine.scan_embedded(ctx, info.filename, data, "Inside the archive")


def _tar(ctx, tf: tarfile.TarFile) -> None:
    read = 0
    with tf:
        for i, member in enumerate(tf):
            if i >= MAX_MEMBERS:
                break
            if member.issym() or member.islnk():
                continue
            if not member.isfile() or member.size > MAX_MEMBER_BYTES:
                continue
            if read + member.size > MAX_TOTAL_BYTES:
                break
            fh = tf.extractfile(member)
            if fh is None:
                continue
            data = fh.read()
            read += len(data)
            ctx.engine.scan_embedded(ctx, member.name, data, "Inside the archive")


def _compressed(ctx) -> None:
    opener = {"gzip": gzip.GzipFile, "bzip2": bz2.BZ2File, "xz": lzma.LZMAFile}[ctx.family]
    try:
        with opener(fileobj=io.BytesIO(ctx.data)) as fh:
            inner = fh.read(MAX_MEMBER_BYTES + 1)
    except Exception as e:
        ctx.add(Level.NOTICE, "The compressed file is damaged",
                "It could not be unpacked, so its contents were not checked.", SRC, str(e))
        return
    if len(inner) > 262 and inner[257:262] == b"ustar":
        _tar(ctx, tarfile.open(fileobj=io.BytesIO(inner), mode="r:"))
        return
    inner_name = ctx.name.rsplit(".", 1)[0] if "." in ctx.name else ctx.name + ".unpacked"
    ctx.engine.scan_embedded(ctx, inner_name, inner[:MAX_MEMBER_BYTES], "Inside the compressed file")


def _seven_zip(ctx) -> None:
    exe = find_tool("7z") or find_tool("7zz") or find_tool("7za")
    if not exe:
        ctx.add(Level.NOTICE, "The inside of this archive could not be checked",
                f"Safety Checker needs the free 7-Zip program to look inside "
                f"{ctx.ftype.description}s. Install 7-Zip for a complete check.", SRC)
        return
    try:
        out = subprocess.run([exe, "l", "-slt", "-p-", ctx.path], capture_output=True,
                             timeout=120, **hidden_window_flags()).stdout.decode("utf-8", "replace")
    except Exception as e:
        ctx.add(Level.NOTICE, "The inside of this archive could not be checked", str(e), SRC)
        return
    names = [line[7:].strip() for line in out.splitlines() if line.startswith("Path = ")][1:]
    encrypted = "Encrypted = +" in out
    if encrypted:
        ctx.add(Level.WARNING, "The archive is locked with a password",
                "Its contents cannot be checked. Criminals lock archives so that antivirus "
                "programs cannot see inside.", SRC)
        _flag_program_names(ctx, names, "A password-protected")
    else:
        risky = [n for n in names if _ext(n) in ATTACK_EXT]
        programs = [n for n in names if _ext(n) in PROGRAM_EXT]
        if risky:
            ctx.add(Level.DANGER, "The archive contains a dangerous script",
                    "This archive contains script files that run commands as soon as they "
                    "are opened.", SRC, ", ".join(risky[:15]))
        elif programs:
            ctx.add(Level.WARNING, "The archive contains programs",
                    "Only run programs from it if you deliberately downloaded it from a "
                    "trusted source.", SRC, ", ".join(programs[:15]))
