"""Safety Checker - a friendly file scanner for everyone.

Checks files *before* they are opened and explains the result in plain
language with a colour: red (dangerous), orange (risky), yellow (notes)
and green (safe to open).
"""

__version__ = "1.1.0"
APP_NAME = "Safety Checker"
MENU_LABEL = "Scan with Safety Checker"


def asset_path(name: str) -> str | None:
    """Path of a file in the "assets" folder (icons), in the packaged app or the source folder."""
    import os
    import sys
    bases = []
    if getattr(sys, "_MEIPASS", None):                 # packaged app
        bases.append(os.path.join(sys._MEIPASS, "assets"))
    bases.append(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "assets"))
    for base in bases:
        path = os.path.abspath(os.path.join(base, name))
        if os.path.isfile(path):
            return path
    return None
