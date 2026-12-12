"""Prepares the outside tools bundled into the Safety Checker installers.

Run BEFORE PyInstaller, on the build machine (or in GitHub Actions):

    python packaging/fetch_tools.py windows      # or: macos

What it does, using only the official websites:
  - ExifTool  (exiftool.org)   : latest version, checked against the published SHA-256 sums
  - 7-Zip     (7-zip.org)      : latest version
  - ClamAV    (GitHub Cisco-Talos/clamav) : latest stable version. ClamAV is NOT bundled
    (about 200 MB): only its address and SHA-256 fingerprint are written into the
    installer, which downloads it during installation and checks the fingerprint.

Output in third_party/<system>/:
  tools/              tools copied into the app (ExifTool; 7zz on macOS)
  7zip-setup.exe      7-Zip installer (Windows, run silently)
  clamav.iss          #define lines for Inno Setup (Windows)
  clamav.env          variables for the postinstall script (macOS)
  versions.json       versions and fingerprints, for the record
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tarfile
import urllib.request
import zipfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
UA = "SafetyChecker-build/1.0 (+https://github.com)"
CACHE = os.path.join(ROOT, "third_party", ".cache")


# --------------------------------------------------------------------------- network

def http_get(url: str) -> bytes:
    headers = {"User-Agent": UA}
    if "api.github.com" in url:
        headers["Accept"] = "application/vnd.github+json"
        token = os.environ.get("GITHUB_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=120) as resp:
        return resp.read()


def download(url: str, dest: str) -> str:
    """Download `url` to `dest` and return its SHA-256 fingerprint."""
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    h = hashlib.sha256()
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=600) as resp, open(dest, "wb") as out:
        while True:
            block = resp.read(1024 * 1024)
            if not block:
                break
            h.update(block)
            out.write(block)
    return h.hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


# --------------------------------------------------------------------------- ClamAV

def _version_tuple(text: str) -> tuple[int, ...]:
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", text)
    return tuple(int(x) for x in m.groups()) if m else (0,)


def clamav_release(platform: str) -> dict:
    """Latest stable ClamAV release that provides the wanted package."""
    releases = json.loads(http_get("https://api.github.com/repos/Cisco-Talos/clamav/releases?per_page=40"))
    suffix = ".win.x64.msi" if platform == "windows" else ".macos.universal.pkg"
    best = None
    for rel in releases:
        if rel.get("draft") or rel.get("prerelease"):
            continue
        tag = rel.get("tag_name", "")
        if re.search(r"(rc|beta|alpha)", tag, re.I):
            continue
        for asset in rel.get("assets", []):
            name = asset["name"]
            if name.startswith("clamav-") and name.endswith(suffix):
                version = _version_tuple(name)
                if best is None or version > best["version_tuple"]:
                    best = {"version_tuple": version, "version": ".".join(map(str, version)),
                            "name": name, "url": asset["browser_download_url"],
                            "digest": asset.get("digest") or ""}
    if not best:
        raise SystemExit(f"No ClamAV package \"*{suffix}\" found on GitHub.")
    if best["digest"].startswith("sha256:"):
        best["sha256"] = best["digest"].split(":", 1)[1]
    else:
        # GitHub gives no fingerprint: download once to compute it
        print(f"  computing the fingerprint of {best['name']} (downloading)...")
        best["sha256"] = download(best["url"], os.path.join(CACHE, best["name"]))
    del best["version_tuple"], best["digest"]
    return best


# --------------------------------------------------------------------------- 7-Zip

def sevenzip_version() -> str:
    """4-digit code of the latest version (e.g. "2603" for 26.03)."""
    html = http_get("https://www.7-zip.org/download.html").decode("utf-8", "replace")
    m = re.search(r"a/7z(\d{4})-x64\.exe", html)
    if not m:
        raise SystemExit("7-Zip version not found on 7-zip.org.")
    return m.group(1)


# --------------------------------------------------------------------------- ExifTool

def parse_exiftool_checksums(text: str) -> dict[str, str]:
    """Read exiftool.org/checksums.txt (lines "SHA256(file)= fingerprint")."""
    return {m.group(1).strip(): m.group(2).lower()
            for m in re.finditer(r"SHA2?-?256\s*\(([^)]+)\)\s*=\s*([0-9a-fA-F]{64})", text)}


def exiftool_download(name: str, checksums: dict[str, str]) -> str:
    dest = os.path.join(CACHE, name)
    expected = checksums.get(name)
    if not expected:
        raise SystemExit(f"No official fingerprint for {name}: download refused.")
    for url in (f"https://exiftool.org/{name}",
                f"https://sourceforge.net/projects/exiftool/files/{name}/download"):
        try:
            got = download(url, dest)
        except Exception as e:
            print(f"  {url} : {e}")
            continue
        if got == expected:
            return dest
        print(f"  wrong fingerprint from {url}: {got}")
    raise SystemExit(f"Could not get {name} with the official fingerprint {expected}.")


# --------------------------------------------------------------------------- preparation

def extract_exiftool_windows(zip_path: str, dest_dir: str) -> None:
    """The Windows ZIP holds "exiftool(-k).exe" + "exiftool_files/": keep both and
    rename the program to exiftool.exe (command-line use)."""
    with zipfile.ZipFile(zip_path) as z:
        exe = next(n for n in z.namelist() if n.endswith("exiftool(-k).exe"))
        base = exe[: -len("exiftool(-k).exe")]
        for info in z.infolist():
            if not info.filename.startswith(base) or info.is_dir():
                continue
            rel = info.filename[len(base):]
            if rel == "exiftool(-k).exe":
                rel = "exiftool.exe"
            target = os.path.join(dest_dir, *rel.split("/"))
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with z.open(info) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)


def extract_exiftool_perl(tar_path: str, dest_dir: str) -> None:
    """Perl version (macOS): keep the "exiftool" script and its "lib" folder."""
    with tarfile.open(tar_path, "r:gz") as tf:
        for member in tf.getmembers():
            parts = member.name.split("/", 1)
            if len(parts) < 2 or not (parts[1] == "exiftool" or parts[1].startswith("lib/")):
                continue
            if not (member.isfile() or member.isdir()):
                continue
            target = os.path.join(dest_dir, *parts[1].split("/"))
            if member.isdir():
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with tf.extractfile(member) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)
    os.chmod(os.path.join(dest_dir, "exiftool"), 0o755)


def extract_7zz_macos(tar_path: str, dest: str) -> None:
    with tarfile.open(tar_path, "r:xz") as tf:
        member = next(m for m in tf.getmembers() if os.path.basename(m.name) == "7zz" and m.isfile())
        with tf.extractfile(member) as src, open(dest, "wb") as out:
            shutil.copyfileobj(src, out)
        lic = next((m for m in tf.getmembers() if os.path.basename(m.name).lower() == "license.txt"), None)
        if lic:
            with tf.extractfile(lic) as src, open(os.path.join(os.path.dirname(dest), "7-Zip-License.txt"), "wb") as out:
                shutil.copyfileobj(src, out)
    os.chmod(dest, os.stat(dest).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def main(platform: str) -> None:
    if platform not in ("windows", "macos"):
        raise SystemExit("Usage: python packaging/fetch_tools.py windows|macos")
    out = os.path.join(ROOT, "third_party", platform)
    shutil.rmtree(out, ignore_errors=True)
    tools = os.path.join(out, "tools")
    os.makedirs(tools)
    versions: dict[str, dict] = {}

    print("ExifTool...")
    ver = http_get("https://exiftool.org/ver.txt").decode().strip()
    checksums = parse_exiftool_checksums(http_get("https://exiftool.org/checksums.txt").decode("utf-8", "replace"))
    if platform == "windows":
        name = f"exiftool-{ver}_64.zip"
        extract_exiftool_windows(exiftool_download(name, checksums), os.path.join(tools, "exiftool"))
    else:
        name = f"Image-ExifTool-{ver}.tar.gz"
        extract_exiftool_perl(exiftool_download(name, checksums), os.path.join(tools, "exiftool"))
    versions["exiftool"] = {"version": ver, "file": name, "sha256": checksums[name]}

    print("7-Zip...")
    code = sevenzip_version()
    if platform == "windows":
        name = f"7z{code}-x64.exe"
        digest = download(f"https://www.7-zip.org/a/{name}", os.path.join(out, "7zip-setup.exe"))
    else:
        name = f"7z{code}-mac.tar.xz"
        cached = os.path.join(CACHE, name)
        digest = download(f"https://www.7-zip.org/a/{name}", cached)
        extract_7zz_macos(cached, os.path.join(tools, "7zz"))
    versions["7-zip"] = {"version": f"{code[:2]}.{code[2:]}", "file": name, "sha256": digest}

    print("ClamAV...")
    clam = clamav_release(platform)
    versions["clamav"] = clam
    if platform == "windows":
        with open(os.path.join(out, "clamav.iss"), "w", encoding="utf-8") as fh:
            fh.write(f'#define ClamAVVersion "{clam["version"]}"\n'
                     f'#define ClamAVUrl "{clam["url"]}"\n'
                     f'#define ClamAVSha256 "{clam["sha256"]}"\n')
    else:
        with open(os.path.join(out, "clamav.env"), "w", encoding="utf-8") as fh:
            fh.write(f'CLAMAV_VERSION="{clam["version"]}"\nCLAMAV_URL="{clam["url"]}"\n'
                     f'CLAMAV_SHA256="{clam["sha256"]}"\n')

    with open(os.path.join(out, "versions.json"), "w", encoding="utf-8") as fh:
        json.dump(versions, fh, indent=2)
    print(json.dumps(versions, indent=2))
    print(f"\nReady: {out}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "")
