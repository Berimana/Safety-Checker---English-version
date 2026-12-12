"""Real antivirus engines, when available:
- ClamAV (free, all systems, installed by the Safety Checker installer).
  Loading its virus list takes 10 to 30 seconds, so ClamAV runs ONCE for all the
  files of a check (clamd is used if it is running).
- Microsoft Defender (built into Windows) - on-demand scan of one file.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import time

from ..report import Level
from .tools import find_tool, hidden_window_flags

DATABASE_MAX_AGE_DAYS = 7


def clamav_status() -> tuple[str, str]:
    """(state, date of the virus list) for the start screen.

    states: 'ok', 'old-database', 'no-database', 'missing'
    """
    exe = find_tool("clamscan")
    if not exe:
        return "missing", ""
    try:
        out = subprocess.run([exe, "--version"], capture_output=True, timeout=60,
                             **hidden_window_flags()).stdout.decode("utf-8", "replace").strip()
    except Exception:
        return "missing", ""
    # "ClamAV 1.5.4/27850/Mon Dec  8 08:24:01 2026": the 3rd part is the virus-list date
    parts = out.split("/")
    if len(parts) < 3:
        return "no-database", ""
    try:
        stamp = time.strptime(" ".join(parts[2].split()), "%a %b %d %H:%M:%S %Y")
    except ValueError:
        return "ok", ""
    date = time.strftime("%d %b %Y", stamp)
    age_days = (time.time() - time.mktime(stamp)) / 86400
    return ("old-database" if age_days > DATABASE_MAX_AGE_DAYS else "ok"), date


def _report_virus(ctx, engine: str, name: str) -> None:
    ctx.add(Level.DANGER, f"Virus found by {engine}",
            f"The {engine} antivirus recognised this file as malicious software "
            f"(\"{name}\"). Do not open it; delete it.", engine, f"Signature: {name}")


def _parse_clamav_output(out: str) -> dict[str, str]:
    found = {}
    for line in out.splitlines():
        m = re.match(r"(.*):\s+(\S.*?)\s+FOUND$", line.strip())
        if m:
            found[os.path.normcase(os.path.abspath(m.group(1)))] = m.group(2)
    return found


def clamav_batch(paths: list[str]) -> dict | None:
    """Scan all files in one go.

    Returns {"scanned": set(paths), "found": {path: signature}} or None if ClamAV
    cannot be used (missing, no virus list...).
    """
    files = [p for p in paths if os.path.isfile(p)]
    if not files:
        return None
    tmp = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8")
    try:
        tmp.write("\n".join(files))
        tmp.close()
        for tool, args in (("clamdscan", ["--no-summary", "--fdpass", "--stdout"]),
                           ("clamscan", ["--no-summary", "--stdout"])):
            exe = find_tool(tool)
            if not exe:
                continue
            try:
                res = subprocess.run([exe, *args, f"--file-list={tmp.name}"], capture_output=True,
                                     timeout=1800, **hidden_window_flags())
            except Exception:
                continue
            if res.returncode in (0, 1):
                return {"scanned": {os.path.normcase(os.path.abspath(f)) for f in files},
                        "found": _parse_clamav_output(res.stdout.decode("utf-8", "replace"))}
            # 2 = error (clamd not running, missing virus list...): try the next tool
        return None
    finally:
        try:
            os.unlink(tmp.name)
        except OSError:
            pass


def scan_clamav(ctx):
    cache = getattr(ctx.engine, "clamav_results", None)
    key = os.path.normcase(os.path.abspath(ctx.path))
    if cache is not None and key in cache["scanned"]:
        if key in cache["found"]:
            _report_virus(ctx, "ClamAV", cache["found"][key])
        return True
    if cache is not None or getattr(ctx.engine, "clamav_unavailable", False):
        return False  # the grouped scan failed: no point retrying file by file
    result = clamav_batch([ctx.path])
    if result is None:
        return False
    if key in result["found"]:
        _report_virus(ctx, "ClamAV", result["found"][key])
    return True


def scan_defender(ctx):
    if not sys.platform.startswith("win"):
        return False
    exe = find_tool("MpCmdRun")
    if not exe:
        return False
    try:
        res = subprocess.run([exe, "-Scan", "-ScanType", "3", "-File", ctx.path,
                              "-DisableRemediation"], capture_output=True, timeout=600,
                             **hidden_window_flags())
    except Exception:
        return False
    out = res.stdout.decode("utf-8", "replace")
    if res.returncode == 2:
        m = re.search(r"Threat\s*:\s*(.+)", out)
        _report_virus(ctx, "Microsoft Defender", m.group(1).strip() if m else "threat detected")
        return True
    return res.returncode == 0
