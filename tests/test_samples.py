"""Run with:  python -m pytest tests/   (or simply: python tests/test_samples.py)"""

from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from safety_checker.engine import Engine  # noqa: E402
from tests.make_samples import build  # noqa: E402


def scan_all():
    samples = build()
    out = []
    with tempfile.TemporaryDirectory() as d:
        engine = Engine(use_external_tools=False)
        for name, (content, expected) in samples.items():
            p = os.path.join(d, name)
            with open(p, "wb") as fh:
                fh.write(content)
            out.append((name, expected, engine.scan_file(p)))
    return out


def test_expected_colours():
    wrong = [(n, e, r.verdict.value) for n, e, r in scan_all() if r.verdict.value != e]
    assert not wrong, f"unexpected colours: {wrong}"


if __name__ == "__main__":
    bad = 0
    for name, expected, r in scan_all():
        ok = r.verdict.value == expected
        bad += not ok
        print(f"{'OK  ' if ok else 'FAIL'} {name:30} expected {expected:6} got {r.verdict.value:6}")
        if not ok or "-v" in sys.argv:
            for f in r.sorted_findings():
                print(f"       [{f.level.name}] {f.title}  ({f.source})")
                if f.level.name == "INFO" and "could not finish" in f.title:
                    print("         " + f.technical.replace("\n", "\n         "))
    print(f"\n{bad} mismatch(es)")
    sys.exit(1 if bad else 0)
