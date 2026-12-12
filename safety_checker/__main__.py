"""Entry point.

  Safety Checker                       open the window (choose files there)
  Safety Checker FILE [FILE...]        check files and show the results window
  Safety Checker --cli FILE...         check files and print the result
  Safety Checker --install-menu        add "Scan with Safety Checker" to the right-click menu
  Safety Checker --uninstall-menu      remove it again
"""

from __future__ import annotations

import argparse
import os
import sys

from . import APP_NAME, __version__


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    argv = [a for a in argv if not a.startswith("-psn_")]  # macOS Finder adds this

    parser = argparse.ArgumentParser(prog="safety-checker", description=f"{APP_NAME}: check files before opening them.")
    parser.add_argument("files", nargs="*", help="files or folders to check")
    parser.add_argument("--cli", action="store_true", help="print results in the terminal instead of a window")
    parser.add_argument("-v", "--verbose", action="store_true", help="show technical details (with --cli)")
    parser.add_argument("--no-color", action="store_true", help="plain text output (with --cli)")
    parser.add_argument("--install-menu", action="store_true", help="add the right-click menu entry")
    parser.add_argument("--uninstall-menu", action="store_true", help="remove the right-click menu entry")
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
    args = parser.parse_args(argv)

    if args.install_menu or args.uninstall_menu:
        from .integration import install_menu, uninstall_menu
        ok, message = install_menu() if args.install_menu else uninstall_menu()
        print(message)
        return 0 if ok else 1

    files = [os.path.abspath(f) for f in args.files]
    if args.cli:
        from . import cli
        if not files:
            parser.error("give at least one file to check")
        try:
            return cli.run(files, use_color=False if args.no_color else None, verbose=args.verbose)
        except BrokenPipeError:  # output piped into a command that stopped reading
            sys.stderr.close()
            return 0

    from . import gui
    return gui.run(files)


if __name__ == "__main__":
    sys.exit(main())
