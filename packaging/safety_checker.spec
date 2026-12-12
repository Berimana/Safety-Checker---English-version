# PyInstaller build recipe for Safety Checker (Windows, macOS, Linux).
#   pyinstaller packaging/safety_checker.spec --noconfirm
# Output: dist/SafetyChecker/ (Windows), dist/Safety Checker.app (macOS),
#         dist/safety-checker/ (Linux)
import os
import sys

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

ROOT = os.path.abspath(os.path.join(SPECPATH, ".."))
sys.path.insert(0, ROOT)
from safety_checker import __version__  # noqa: E402

NUMERIC_VERSION = __version__.split("-")[0]  # macOS needs a numeric version (1.0.0)

hidden = collect_submodules("oletools") + collect_submodules("pdfid") + \
    collect_submodules("safety_checker") + ["send2trash"]
ASSETS = os.path.join(ROOT, "assets")
datas = [(os.path.join(ROOT, "rules"), "rules"),
         (os.path.join(ASSETS, "icon.png"), "assets"),        # icon (Linux, menus)
         (os.path.join(ASSETS, "icon-256.png"), "assets")]    # window icon
datas += collect_data_files("oletools")

# Bundled outside tools (ExifTool, 7-Zip...) prepared by "python packaging/fetch_tools.py"
PLATFORM_DIR = {"win32": "windows", "darwin": "macos"}.get(sys.platform)
THIRD_PARTY_TOOLS = os.path.join(ROOT, "third_party", PLATFORM_DIR or "-", "tools")
if PLATFORM_DIR and not os.path.isdir(THIRD_PARTY_TOOLS):
    raise SystemExit('Outside tools missing: first run "python packaging/fetch_tools.py '
                     f'{PLATFORM_DIR}".')
if os.path.isdir(THIRD_PARTY_TOOLS):
    datas.append((THIRD_PARTY_TOOLS, "tools"))

a = Analysis(
    [os.path.join(ROOT, "safety_checker_launcher.py")],
    pathex=[ROOT],
    datas=datas,
    hiddenimports=hidden,
    excludes=["matplotlib", "numpy", "pandas", "PyQt5", "PyQt6", "PySide6", "IPython"],
)
pyz = PYZ(a.pure)

if sys.platform == "darwin":
    exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="Safety Checker",
              console=False, argv_emulation=False, icon=os.path.join(ASSETS, "icon.icns"))  # files arrive via Tk's OpenDocument event
    coll = COLLECT(exe, a.binaries, a.datas, name="Safety Checker")
    app = BUNDLE(
        coll,
        name="Safety Checker.app",
        icon=os.path.join(ASSETS, "icon.icns"),
        bundle_identifier="org.safetychecker.app",
        version=NUMERIC_VERSION,
        info_plist={
            "CFBundleShortVersionString": NUMERIC_VERSION,
            "NSHighResolutionCapable": True,
            # always light mode: our colours stay readable when macOS is in dark mode
            "NSRequiresAquaSystemAppearance": True,
            "CFBundleDevelopmentRegion": "en",
            # lets users right-click > Open With > Safety Checker on any file
            "CFBundleDocumentTypes": [{
                "CFBundleTypeName": "Any file",
                "CFBundleTypeRole": "Viewer",
                "LSHandlerRank": "Alternate",
                "LSItemContentTypes": ["public.item", "public.data", "public.content"],
            }],
        },
    )
else:
    name = "SafetyChecker" if sys.platform.startswith("win") else "safety-checker"
    exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name=name,
              console=not sys.platform.startswith("win"),
              icon=os.path.join(ASSETS, "icon.ico") if sys.platform.startswith("win") else None)
    coll = COLLECT(exe, a.binaries, a.datas, name=name)
