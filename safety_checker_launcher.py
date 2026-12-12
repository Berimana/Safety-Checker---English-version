"""Starts Safety Checker. Used by PyInstaller and by the right-click menu
when running from the source folder."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from safety_checker.__main__ import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
