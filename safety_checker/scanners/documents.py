"""Microsoft Office, LibreOffice and RTF documents, using oletools
(olevba, oleid, msodde, rtfobj) plus checks for remote templates."""

from __future__ import annotations

import io
import logging
import re
import zipfile

from ..report import Level
from . import textual

SRC = "Office check (oletools)"

RISKY_EMBED = re.compile(
    rb"[\w\- ]{1,64}\.(exe|scr|pif|bat|cmd|vbs|vbe|js|jse|wsf|hta|lnk|ps1|msi|dll|cpl|jar)\b", re.I)
DANGEROUS_VBA = re.compile(
    r"(shell|wscript|powershell|createobject|urldownloadtofile|xmlhttp|winhttp|adodb\.stream|"
    r"savetofile|run|exec|callbyname|environ|kill|regwrite|virtualalloc|rtlmovememory)", re.I)

logging.getLogger("olevba").setLevel(logging.CRITICAL)
logging.getLogger("msodde").setLevel(logging.CRITICAL)
logging.getLogger("oleid").setLevel(logging.CRITICAL)
logging.getLogger("rtfobj").setLevel(logging.CRITICAL)


def scan(ctx) -> None:
    fam = ctx.family
    if fam in ("ole", "ooxml"):
        _macros(ctx)
        _oleid(ctx)
        _dde(ctx)
    if fam == "ooxml":
        _ooxml_relationships(ctx)
    elif fam == "odf":
        _odf(ctx)
    elif fam == "rtf":
        _rtf(ctx)


def _macros(ctx) -> None:
    from oletools.olevba import VBA_Parser

    vp = VBA_Parser(ctx.path, data=ctx.data if not ctx.truncated else None)
    try:
        has_vba = vp.detect_vba_macros()
        has_xlm = False
        try:
            has_xlm = bool(vp.detect_xlm_macros())
        except Exception:
            pass
        if not (has_vba or has_xlm):
            return
        results = vp.analyze_macros() or []
        auto = sorted({kw for t, kw, _ in results if t == "AutoExec"})
        susp = sorted({kw for t, kw, _ in results if t == "Suspicious"})
        iocs = sorted({kw for t, kw, _ in results if t == "IOC"})
        tech = (f"AutoExec: {', '.join(auto) or '-'}\nSuspicious: {', '.join(susp) or '-'}\n"
                f"IOCs: {', '.join(iocs[:20]) or '-'}\nExcel 4 (XLM) macros: {has_xlm}")
        dangerous = [k for k in susp if DANGEROUS_VBA.search(k)]
        if has_xlm or (auto and dangerous):
            ctx.add(Level.DANGER, "The document contains a dangerous macro",
                    "This document contains a macro (a small program) that starts by itself "
                    "and can download or run other programs. This is one of the most common "
                    "ways viruses arrive by email. If it asks you to \"Enable content\", don't.",
                    SRC, tech)
        elif auto or dangerous:
            ctx.add(Level.WARNING, "The document contains a suspicious macro",
                    "This document contains a macro (a small program) with risky features. "
                    "Never click \"Enable content\" or \"Enable macros\" unless you know "
                    "exactly why the document needs it.", SRC, tech)
        else:
            ctx.add(Level.WARNING, "The document contains a macro",
                    "Macros are small programs inside documents. They are rarely needed for "
                    "documents you receive. Do not click \"Enable content\".", SRC, tech)
        if iocs:
            textual.check_urls(ctx, [i for i in iocs if i.lower().startswith("http")], "",
                               SRC, "used by the macro")
    finally:
        vp.close()


def _oleid(ctx) -> None:
    from oletools.oleid import OleID

    try:
        indicators = OleID(ctx.path).check()
    except Exception:
        return
    by_id = {i.id: i for i in indicators}
    enc = by_id.get("encrypted")
    if enc is not None and enc.value is True:
        ctx.add(Level.NOTICE, "The document is password-protected",
                "Because it is encrypted, its contents could only be checked partly. "
                "Attackers sometimes encrypt documents to hide macros: be careful if the "
                "password was given in the same email.", SRC)
    flash = by_id.get("flash")
    if flash is not None and isinstance(flash.value, int) and flash.value > 0:
        ctx.add(Level.WARNING, "The document contains Flash content",
                "Flash objects inside documents were widely used in attacks.", SRC)


def _dde(ctx) -> None:
    from oletools import msodde

    try:
        links = msodde.process_maybe_encrypted(ctx.path, field_filter_mode=msodde.FIELD_FILTER_BLACKLIST)
    except Exception:
        return
    if links and links.strip():
        ctx.add(Level.DANGER, "The document can run commands automatically (DDE)",
                "This document contains a hidden instruction (DDE field) that can start "
                "programs on your computer. Normal documents do not use this.", SRC,
                links.strip()[:500])


def _ooxml_relationships(ctx) -> None:
    try:
        z = zipfile.ZipFile(io.BytesIO(ctx.data))
    except zipfile.BadZipFile:
        return
    remote, links, risky_embeds, embeds = [], [], [], []
    with z:
        for info in z.infolist():
            n = info.filename
            if n.endswith(".rels") and info.file_size < 5_000_000:
                xml = z.read(n).decode("utf-8", "replace")
                for rel in re.finditer(r"<Relationship\b[^>]*>", xml):
                    tag = rel.group(0)
                    if 'TargetMode="External"' not in tag:
                        continue
                    target = re.search(r'Target="([^"]*)"', tag)
                    kind = re.search(r'Type="[^"]*/([^"/]+)"', tag)
                    target = target.group(1) if target else ""
                    kind = kind.group(1) if kind else ""
                    if kind in ("attachedTemplate", "oleObject", "frame", "subDocument", "package"):
                        remote.append(f"{kind}: {target}")
                    elif kind == "hyperlink":
                        links.append(target)
            elif "/embeddings/" in n and info.file_size < 50_000_000:
                blob = z.read(n)
                embeds.append(n)
                if b"This program cannot be run" in blob or RISKY_EMBED.search(blob):
                    risky_embeds.append(n)
    if remote:
        ctx.add(Level.DANGER, "The document downloads content from the internet when opened",
                "When opened, this document fetches a template or object from the internet. "
                "This trick (\"template injection\") is used to download viruses without any "
                "visible macro.", SRC, "\n".join(remote[:10]))
    if risky_embeds:
        ctx.add(Level.DANGER, "The document hides a program inside it",
                "A program or script is packed inside this document as an icon or object. "
                "Double-clicking it would run it.", SRC, "\n".join(risky_embeds[:10]))
    elif embeds:
        ctx.add(Level.NOTICE, "The document contains embedded objects",
                "Other files are packed inside this document (for example a chart or a "
                "spreadsheet). This is usually harmless; do not open embedded icons you "
                "do not recognise.", SRC, "\n".join(embeds[:10]))
    if links:
        textual.check_urls(ctx, links, "", SRC, "in the document")


def _odf(ctx) -> None:
    try:
        z = zipfile.ZipFile(io.BytesIO(ctx.data))
    except zipfile.BadZipFile:
        return
    with z:
        names = z.namelist()
        macro_files = [n for n in names if n.startswith(("Basic/", "Scripts/")) and not n.endswith("/")]
        code = ""
        for n in macro_files[:50]:
            code += z.read(n).decode("utf-8", "replace")
        events = ""
        if "content.xml" in names:
            content = z.read("content.xml").decode("utf-8", "replace")
            events = " ".join(re.findall(r"script:event-listener[^>]*", content))
    if not macro_files or not re.search(r"(sub |function |macro:)", code + events, re.I):
        return
    if re.search(r"(shell\s*\(|createobject|wscript|powershell|http)", code, re.I):
        ctx.add(Level.DANGER, "The document contains a dangerous macro",
                "This LibreOffice document contains a macro that can run programs or "
                "connect to the internet. Do not allow macros to run.", SRC, code[:500])
    else:
        ctx.add(Level.WARNING, "The document contains a macro",
                "This LibreOffice document contains macros (small programs). Do not allow "
                "them to run unless you know why they are needed.", SRC)


def _rtf(ctx) -> None:
    from oletools.rtfobj import RtfObjParser

    parser = RtfObjParser(ctx.data)
    parser.parse()
    autoupdate = b"\\objupdate" in ctx.data
    found = []
    for obj in parser.objects:
        if not getattr(obj, "is_ole", False):
            continue
        cls = (obj.class_name or b"").decode("latin-1", "replace")
        name = getattr(obj, "filename", None) or ""
        if isinstance(name, bytes):
            name = name.decode("latin-1", "replace")
        found.append(f"class={cls} file={name}")
        if cls.lower().startswith("equation"):
            ctx.add(Level.DANGER, "The document attacks an old Office weakness",
                    "This RTF document contains an \"Equation Editor\" object, the method used "
                    "by many viruses to take control of computers with older Microsoft Office.",
                    SRC, f"OLE class: {cls}")
        elif getattr(obj, "is_package", False) and re.search(
                r"\.(exe|scr|bat|cmd|vbs|js|jse|wsf|hta|lnk|ps1|dll|cpl|jar)$", name, re.I):
            ctx.add(Level.DANGER, "The document hides a program inside it",
                    f"A program called \"{name}\" is packed inside this document.", SRC)
    if found and not any(f.level == Level.DANGER for f in ctx.report.findings):
        level = Level.WARNING if autoupdate else Level.NOTICE
        ctx.add(level, "The document contains embedded objects",
                "Other files or objects are packed inside this RTF document"
                + (" and set to load automatically." if autoupdate else ".")
                + " Do not open icons inside it that you do not recognise.", SRC,
                "\n".join(found[:10]))
