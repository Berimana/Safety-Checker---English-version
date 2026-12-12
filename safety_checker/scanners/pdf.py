"""PDF checks, built on Didier Stevens' pdfid plus a look inside compressed
streams (where attackers like to hide JavaScript)."""

from __future__ import annotations

import re
import zlib

from ..report import Level
from . import textual

SRC = "PDF check (pdfid)"

RISKY_NAME = re.compile(
    rb"/(?:UF|F)\s*\(([^)]{1,200}\.(?:exe|scr|bat|cmd|vbs|js|jse|hta|lnk|ps1|msi|dll|jar|"
    rb"docm|xlsm|pptm|zip|iso|img|wsf|cpl))\)", re.I)
STREAM_RE = re.compile(rb"stream\r?\n(.*?)endstream", re.S)
URI_RE = re.compile(rb"/URI\s*\(([^)]{4,2000})\)")
MAX_INFLATE = 40 * 1024 * 1024


def _pdfid_counts(path: str) -> tuple[dict[str, tuple[int, int]], dict[str, str]]:
    from pdfid.pdfid import PDFiD  # Didier Stevens' pdfid (packaged on PyPI)

    xml = PDFiD(path, allNames=False, extraData=False, disarm=False, force=True)
    root = xml.documentElement
    attrs = {k: root.getAttribute(k) for k in
             ("IsPDF", "ErrorOccured", "ErrorMessage", "CountEOF", "CountCharsAfterLastEOF")}
    counts = {}
    for node in root.getElementsByTagName("Keyword"):
        counts[node.getAttribute("Name")] = (int(node.getAttribute("Count") or 0),
                                             int(node.getAttribute("HexcodeCount") or 0))
    return counts, attrs


def _inflate_streams(data: bytes) -> list[bytes]:
    out, total = [], 0
    for m in STREAM_RE.finditer(data):
        raw = m.group(1)
        try:
            d = zlib.decompressobj()
            res = d.decompress(raw, 10 * 1024 * 1024)
        except zlib.error:
            continue
        if res:
            out.append(res)
            total += len(res)
            if total > MAX_INFLATE:
                break
    return out


def scan(ctx) -> None:
    try:
        counts, attrs = _pdfid_counts(ctx.path)
    except Exception as e:  # damaged PDF
        counts, attrs = {}, {"ErrorOccured": "True", "ErrorMessage": str(e)}

    data = ctx.data
    inflated = _inflate_streams(data)
    blob = data + b"\n".join(inflated)

    def n(key: str) -> int:
        # pdfid count, plus occurrences hidden inside compressed streams
        hidden = sum(len(re.findall(re.escape(key.encode()) + rb"(?![A-Za-z])", s))
                     for s in inflated)
        return counts.get(key, (0, 0))[0] + hidden

    hex_obfuscated = [k for k, (_, h) in counts.items() if h > 0]
    tech = ", ".join(f"{k}={v[0]}" for k, v in counts.items() if v[0]) or "no keywords"
    tech = f"pdfid keyword counts: {tech}"

    js = n("/JS") + n("/JavaScript")
    auto = n("/OpenAction") + n("/AA")

    if attrs.get("ErrorOccured") == "True" and not counts:
        ctx.add(Level.NOTICE, "The PDF could not be fully read",
                "This PDF seems damaged or unusual, so it could only be checked partly. "
                "Damaged PDFs are usually harmless but can hide things.", SRC,
                attrs.get("ErrorMessage", ""))

    if hex_obfuscated:
        ctx.add(Level.DANGER, "The PDF hides its contents on purpose",
                "Some of the PDF's internal instructions are written in a disguised way. "
                "Normal PDFs never do this; it is used to slip attacks past antivirus "
                "programs.", SRC, "Obfuscated names: " + ", ".join(hex_obfuscated))

    if js and auto:
        ctx.add(Level.DANGER, "The PDF runs a program as soon as it is opened",
                "This PDF contains JavaScript code set to start automatically when you "
                "open it. This is the most common way PDF viruses work.", SRC, tech)
    elif js:
        ctx.add(Level.WARNING, "The PDF contains program code (JavaScript)",
                "Some forms use JavaScript legitimately, but it is also used in attacks. "
                "Be careful if you were not expecting this PDF.", SRC, tech)

    if n("/Launch"):
        ctx.add(Level.DANGER, "The PDF tries to start other programs",
                "This PDF contains an instruction to launch a program or command on your "
                "computer. Normal documents do not need this.", SRC, tech)

    risky_names = sorted({m.group(1).decode("latin-1") for m in RISKY_NAME.finditer(blob)})
    embedded_programs = [s for s in inflated if s[:2] == b"MZ" and b"This program" in s[:400]]
    if risky_names or embedded_programs:
        ctx.add(Level.DANGER, "The PDF carries a hidden program",
                "A program or script file is attached inside this PDF. Opening the "
                "attachment could install a virus.", SRC,
                "Attached names: " + (", ".join(risky_names) or "(program data found)"))
    elif n("/EmbeddedFile"):
        ctx.add(Level.WARNING, "The PDF has files attached inside it",
                "This PDF contains other files. Do not open attachments inside a PDF "
                "unless you know what they are.", SRC, tech)

    if n("/RichMedia"):
        ctx.add(Level.WARNING, "The PDF contains Flash or multimedia content",
                "Embedded multimedia in PDFs has been used in attacks in the past.", SRC, tech)
    if n("/XFA"):
        ctx.add(Level.NOTICE, "The PDF uses an interactive form",
                "This PDF has a special kind of interactive form (XFA). It is usually "
                "harmless.", SRC, tech)
    if n("/SubmitForm"):
        ctx.add(Level.NOTICE, "The PDF can send what you type to a website",
                "This PDF contains a form that sends its contents over the internet. "
                "Never type passwords or bank details into a PDF.", SRC, tech)
    if n("/Encrypt"):
        ctx.add(Level.NOTICE, "The PDF is encrypted",
                "This PDF is protected or encrypted, so some of its contents could not "
                "be checked.", SRC, tech)

    after_eof = attrs.get("CountCharsAfterLastEOF") or "0"
    if after_eof.isdigit() and int(after_eof) > 2048:
        ctx.add(Level.NOTICE, "Extra data was added after the end of the PDF",
                "Something was attached after the end of this document. It is often "
                "harmless (for example after editing), but can be used to hide things.",
                SRC, f"{after_eof} bytes after last %%EOF")

    # Links inside the PDF: phishing PDFs often contain one big "View document" link
    urls = [u.decode("latin-1", "ignore").strip() for u in URI_RE.findall(blob)]
    if urls:
        textual.check_urls(ctx, urls, context_text="", source=SRC, where="in this PDF")
