"""Tests packaging/fetch_tools.py against SIMULATED official sites (no network access)."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import sys
import tarfile
import zipfile

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("fetch_tools", os.path.join(HERE, "..", "packaging", "fetch_tools.py"))
ft = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ft)


def _zip_windows() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("exiftool-13.60_64/exiftool(-k).exe", b"MZfake")
        z.writestr("exiftool-13.60_64/exiftool_files/perl.exe", b"MZperl")
        z.writestr("exiftool-13.60_64/exiftool_files/lib/Image/ExifTool.pm", b"1;")
    return buf.getvalue()


def _tar_gz_perl() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in (("Image-ExifTool-13.60/exiftool", b"#!/usr/bin/perl\n"),
                           ("Image-ExifTool-13.60/lib/Image/ExifTool.pm", b"1;"),
                           ("Image-ExifTool-13.60/html/index.html", b"<html>")):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _tar_xz_7zz() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:xz") as tf:
        for name, data in (("7zz", b"\xcf\xfa\xed\xfefake"), ("License.txt", b"LGPL")):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


FILES = {
    "exiftool-13.60_64.zip": _zip_windows(),
    "Image-ExifTool-13.60.tar.gz": _tar_gz_perl(),
    "7z2603-x64.exe": b"MZ7zip-installer",
    "7z2603-mac.tar.xz": _tar_xz_7zz(),
    "clamav-1.5.4.macos.universal.pkg": b"xar!fake-pkg",
}
SHA = {k: hashlib.sha256(v).hexdigest() for k, v in FILES.items()}

RELEASES = [
    {"tag_name": "clamav-1.6.0-rc", "prerelease": True, "assets": [
        {"name": "clamav-1.6.0-rc.win.x64.msi", "browser_download_url": "https://github.com/x/rc.msi"}]},
    {"tag_name": "clamav-1.4.6", "assets": [
        {"name": "clamav-1.4.6.win.x64.msi", "browser_download_url": "https://github.com/x/1.4.6.msi",
         "digest": "sha256:" + "1" * 64}]},
    {"tag_name": "clamav-1.5.4", "assets": [
        {"name": "clamav-1.5.4.win.x64.msi", "browser_download_url": "https://github.com/x/1.5.4.msi",
         "digest": "sha256:" + "a" * 64},
        {"name": "clamav-1.5.4.macos.universal.pkg", "browser_download_url": "https://github.com/x/1.5.4.pkg"}]},
]


def fake_http_get(url: str) -> bytes:
    if "api.github.com" in url:
        return json.dumps(RELEASES).encode()
    if url.endswith("download.html"):
        return b'<a href="a/7z2603-x64.exe">Download</a> <a href="a/7z2603-mac.tar.xz">'
    if url.endswith("ver.txt"):
        return b"13.60\n"
    if url.endswith("checksums.txt"):
        return "\n".join(f"SHA256({k})= {v}" for k, v in SHA.items() if "xif" in k).encode()
    raise AssertionError(url)


def fake_download(url: str, dest: str) -> str:
    name = next(k for k in FILES if k in url or url.endswith(".pkg") and k.endswith(".pkg"))
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with open(dest, "wb") as fh:
        fh.write(FILES[name])
    return SHA[name]


@pytest.fixture()
def fake_net(tmp_path, monkeypatch):
    monkeypatch.setattr(ft, "ROOT", str(tmp_path))
    monkeypatch.setattr(ft, "CACHE", str(tmp_path / "cache"))
    monkeypatch.setattr(ft, "http_get", fake_http_get)
    monkeypatch.setattr(ft, "download", fake_download)
    return tmp_path


def test_windows(fake_net):
    ft.main("windows")
    out = fake_net / "third_party" / "windows"
    assert (out / "tools" / "exiftool" / "exiftool.exe").read_bytes() == b"MZfake"
    assert (out / "tools" / "exiftool" / "exiftool_files" / "perl.exe").exists()
    assert (out / "7zip-setup.exe").exists()
    iss = (out / "clamav.iss").read_text()
    assert '"1.5.4"' in iss and "a" * 64 in iss and "1.5.4.msi" in iss   # newest stable, not rc / LTS
    assert json.loads((out / "versions.json").read_text())["7-zip"]["version"] == "26.03"


def test_macos(fake_net):
    ft.main("macos")
    out = fake_net / "third_party" / "macos"
    assert os.access(out / "tools" / "7zz", os.X_OK)
    assert os.access(out / "tools" / "exiftool" / "exiftool", os.X_OK)
    assert (out / "tools" / "exiftool" / "lib" / "Image" / "ExifTool.pm").exists()
    assert not (out / "tools" / "exiftool" / "html").exists()
    env = (out / "clamav.env").read_text()
    assert SHA["clamav-1.5.4.macos.universal.pkg"] in env   # no GitHub digest: computed by download


def test_checksum_mismatch_is_refused(fake_net, monkeypatch):
    def bad_download(url, dest):
        fake_download(url, dest)
        return "0" * 64
    monkeypatch.setattr(ft, "download", bad_download)
    with pytest.raises(SystemExit):
        ft.main("windows")


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
