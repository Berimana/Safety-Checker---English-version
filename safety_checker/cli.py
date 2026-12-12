"""Text output for the terminal (also handy for helpers and scripts).

Exit code: 0 = safe or notes only, 1 = caution, 2 = danger.
"""

from __future__ import annotations

import os
import sys
import textwrap

from .engine import Engine
from .report import LEVEL_WORD, Level, Verdict, human_size

COLORS = {
    Verdict.DANGER: "\033[1;97;41m",              # white on red
    Verdict.WARNING: "\033[1;30;48;5;208m",        # black on orange
    Verdict.NOTICE: "\033[1;30;43m",               # black on yellow
    Verdict.SAFE: "\033[1;97;42m",                 # white on green
}
LEVEL_COLORS = {Level.DANGER: "\033[91m", Level.WARNING: "\033[38;5;208m",
                Level.NOTICE: "\033[93m", Level.INFO: "\033[90m"}
RESET = "\033[0m"


def _wrap(text: str, indent: str) -> str:
    return textwrap.fill(text, width=88, initial_indent=indent, subsequent_indent=indent)


def run(paths: list[str], use_color: bool | None = None, verbose: bool = False) -> int:
    if use_color is None:
        use_color = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
        if use_color and sys.platform.startswith("win"):
            os.system("")  # enables ANSI colours in the Windows console
    c = (lambda s: s) if use_color else (lambda s: "")

    engine = Engine(progress=lambda m: print(m, file=sys.stderr) if verbose else None)
    reports = engine.scan_paths(paths)
    worst = 0
    for r in reports:
        t = r.text
        print()
        print(f"{c(COLORS[r.verdict])} {t.label}: {t.headline} {c(RESET)}")
        print(f"  {r.name}  -  {r.kind}, {human_size(r.size)}")
        print(_wrap(t.summary, "  "))
        print(_wrap("What should I do? " + t.advice, "  "))
        for f in r.sorted_findings():
            if f.level == Level.INFO and not verbose:
                continue
            print(f"  {c(LEVEL_COLORS[f.level])}[{LEVEL_WORD[f.level]}]{c(RESET)} {f.title}")
            if f.location:
                print(_wrap("Found in: " + f.location, "      "))
            print(_wrap(f.explanation, "      "))
            if verbose and f.technical:
                print(_wrap("Technical: " + f.technical.replace("\n", " | "), "      "))
        print(f"  {c(LEVEL_COLORS[Level.INFO])}Checked by: {', '.join(r.checks)}{c(RESET)}")
        worst = max(worst, {Verdict.DANGER: 2, Verdict.WARNING: 1}.get(r.verdict, 0))
    if not reports:
        print("No files to check.")
    return worst
