<img src="assets/icon.png" alt="Safety Checker icon" width="96">

# Safety Checker

**Check a file before you open it.** Right-click any file, choose
**"Scan with Safety Checker"**, and get a clear answer in plain words with a colour:

| Colour | Label | Meaning |
|---|---|---|
| 🔴 Red | **DANGER** | Virus, hidden program, attack or scam found. Do not open. |
| 🟠 Orange | **CAUTION** | Risky features (a program, macros, a suspicious link…). Only open if expected. |
| 🟡 Yellow | **NOTE** | Nothing dangerous, but worth knowing (e.g. a photo reveals where it was taken). |
| 🟢 Green | **SAFE** | Nothing harmful found. |

Every result also says **"What should I do?"** in simple language. The colour is never the
only signal (each card also shows a word), so it works for colour-blind users too. Technical details
are hidden behind a button for whoever helps the user. There's also a **Copy report** button
for sending the result to a family member, and a **Move to Trash** button for risky files.

Safety Checker is free, runs **fully offline**, and brings together well-known security
tools behind one simple window.

---

## What it checks

| File type | Checks | Tools used |
|---|---|---|
| **Any file** | Real type vs. name (a program renamed `.pdf`), `invoice.pdf.exe` double extensions, hidden right-to-left characters, risky types (`.js`, `.vbs`, `.hta`, `.scr`…), programs hidden inside other files | built-in (like `file` and `binwalk`) |
| **Any file** | Known malware patterns: PowerShell download commands, Windows tool abuse (mshta, certutil…), `curl … \| bash`, web shells, ransom notes, crypto "seed phrase" requests, EICAR test file | **YARA** (rules in `rules/`) |
| **Any file** | Known viruses | **ClamAV** (if installed), **Windows Defender** (on Windows) |
| **PDF** | JavaScript that runs on opening, launch actions, attached programs, disguised keywords, JavaScript hidden in compressed streams, phishing links | **pdfid** (Didier Stevens) + stream decompression |
| **Word / Excel / PowerPoint / RTF / LibreOffice** | Macros (auto-start + dangerous commands), Excel 4 macros, DDE commands, remote template injection, embedded programs, Equation Editor exploits, encryption | **oletools** (olevba, oleid, msodde, rtfobj) |
| **Pictures** | Fake or damaged images, code hidden in metadata, data appended after the image, oversized "image bombs", GPS location (privacy note) | **Pillow**, **ExifTool** (if installed) |
| **Web pages / SVG** | Fake login pages, card-number forms, HTML smuggling, scrambled code, automatic redirects, invisible frames, links whose text lies about where they go, SVG with scripts | built-in HTML analysis |
| **Emails (.eml)** | Sender pretending to be a brand, failed SPF/DKIM/DMARC, different reply address, scam wording, dangerous links; **every attachment is scanned too** | built-in |
| **Text / messages** | Scam wording in **English and French** (fake parcels, fake tax/Ameli refunds, "Coucou maman, nouveau numéro", gift cards/PCS/Transcash, tech-support, blackmail), "paste this command" (ClickFix) instructions, look-alike links (`paypa1.com`, `laposte-livraison.xyz`), link shorteners, raw IP links | built-in |
| **Archives** | Every file inside ZIP/TAR/GZ is checked (nested up to 3 levels), password-protected archives hiding programs, zip bombs; 7z/RAR contents listed | built-in, **7-Zip** (if installed) |
| **Programs & shortcuts** | Windows/Mac/Linux programs, digital signature presence, shortcuts (`.lnk`) that start PowerShell, ISO/IMG disk images containing programs, OneNote files with hidden attachments, Android APKs | built-in |

---

## Installing (for end users)

**The installer takes care of everything.** It asks for the computer's administrator
password once, then installs and sets up in the background:

| Tool | What it does | How it is installed |
|---|---|---|
| **Safety Checker** | the app and the right-click entry | copied by the installer |
| **ClamAV** | free antivirus with millions of virus signatures | downloaded during installation from the official site (GitHub Cisco-Talos), **SHA-256 fingerprint checked**, installed silently and configured |
| **ClamAV virus list** | recognises recent viruses | downloaded right after installation, then **updated automatically** (Windows: daily and at every start-up; macOS: every 6 hours; Linux: the system's update service) |
| **7-Zip** | looks inside 7z and RAR archives | Windows: installed silently · macOS: built into the app · Linux: package manager |
| **ExifTool** | reads hidden information in photos | built into the app (Windows, macOS) · Linux: package manager |
| oletools, pdfid, YARA, Pillow | document, PDF, pattern and picture checks | built into the app |

An internet connection is needed during installation for ClamAV and its virus list
(about 220 MB + 250 MB). Without one, Safety Checker still installs and uses its other
protections; just run the installer again later to add ClamAV. The Safety Checker start
screen shows the state of every protection and the date of the virus list.

### Windows
1. Run `SafetyChecker-Setup-1.1.0.exe` and accept the permission prompt
   ("Do you want to allow this app to make changes to your device?" → **Yes**).
2. If Windows shows *"Windows protected your PC"*, click **More info → Run anyway**.
   This appears because the installer isn't code-signed (signing certificates cost money).
3. Leave the ClamAV and 7-Zip boxes ticked and click **Next** until the end.
4. Right-click any file → **Scan with Safety Checker** (on Windows 11: under
   **Show more options**). The entry is added for every account on the computer.

Microsoft Defender, already part of Windows, is also used automatically.
ClamAV and 7-Zip stay installed if Safety Checker is uninstalled; they can be removed
in **Settings → Apps**.

### macOS
1. Double-click `SafetyChecker-1.1.0-macOS.pkg`. The first time, macOS may block it
   because it isn't signed by Apple: **right-click → Open → Open**, or
   **System Settings → Privacy & Security → Open Anyway**.
2. Follow the installer and type the Mac's password when asked.
3. That's it: right-click a file in Finder → **Quick Actions → Scan with Safety Checker**
   (or **Open With → Safety Checker**).

Installation log: `/Library/Logs/SafetyChecker-install.log`.

### Linux
```bash
tar xzf SafetyChecker-1.1.0-linux-x86_64.tar.gz
./safety-checker/install.sh               # asks for the password to install ClamAV, 7-Zip, ExifTool
./safety-checker/install.sh --no-tools    # the app only
./safety-checker/install.sh --uninstall   # remove
```
Works with apt (Debian, Ubuntu, Mint), dnf (Fedora), pacman (Arch) and zypper (openSUSE).
The entry is added to the right-click menu of Files (GNOME, under **Scripts**), Nemo,
Caja, Dolphin and Thunar.

---

## Building the installers yourself

All builds use [PyInstaller](https://pyinstaller.org). Each script creates its own
virtual environment, runs the tests, **downloads the outside tools from their official
sites** (`packaging/fetch_tools.py`), then builds the installer.

| System | Command (from the project folder) | Result |
|---|---|---|
| Windows | `powershell -ExecutionPolicy Bypass -File packaging\build_windows.ps1` | `dist\SafetyChecker-Setup-1.1.0.exe` (needs [Inno Setup 6.3+](https://jrsoftware.org/isinfo.php)) |
| macOS | `bash packaging/build_macos.sh` | `dist/SafetyChecker-1.1.0-macOS.pkg` |
| Linux | `bash packaging/build_linux.sh` | `dist/SafetyChecker-1.1.0-linux-x86_64.tar.gz` |

**What `fetch_tools.py` does** (Windows and macOS):
- **ExifTool**: latest version from exiftool.org, checked against the SHA-256
  fingerprints published by its author; refused if they don't match.
- **7-Zip**: latest version from 7-zip.org.
- **ClamAV**: latest stable version from GitHub (Cisco-Talos). Only its address and
  SHA-256 fingerprint are written into the installer (it's too big to bundle); the
  installer downloads it on the user's computer and **refuses to install it if the
  fingerprint doesn't match**.
- The versions and fingerprints used are recorded in `third_party/<system>/versions.json`
  (copied into the app as `outside-tools.json` on Windows).

Every new build automatically picks up the latest versions of the tools.

PyInstaller can't cross-compile, so each installer has to be built on its own system.
The easiest way to get all three is **GitHub Actions**: push this folder to a GitHub
repository, and `.github/workflows/build.yml` builds all three on GitHub's machines.
Download them from **Actions → (latest run) → Artifacts**. Pushing a tag such as
`v1.1.0` also publishes a Release. Make sure the hidden `.github` folder is included
when you copy the project (on a Mac, Finder hides it: press **Cmd + Shift + .**).

**Python needs Tkinter.** On macOS use the python.org installer, or
`brew install python-tk@3.12`. On Debian/Ubuntu: `sudo apt install python3-tk`.

**To remove the security warnings** ("Windows protected your PC", "unidentified
developer" on Mac), the installers must be signed: a code-signing certificate for
Windows, and an Apple Developer account ($99/year) with notarization for macOS.

## Running from source

```bash
python3 -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python safety_checker_launcher.py                         # open the window
python safety_checker_launcher.py suspicious.pdf          # check a file in the window
python safety_checker_launcher.py --cli -v Downloads/     # terminal output with technical details
python safety_checker_launcher.py --install-menu          # add the right-click entry
```
The packaged Windows app has no console window, so use the source version for `--cli` on Windows.
In `--cli` mode the exit code is `0` for safe/notes, `1` for caution and `2` for danger, so it
can be used in scripts.

## Testing

```bash
python tests/make_samples.py samples/     # creates 25 HARMLESS imitation attack files
python tests/test_samples.py              # checks each one gets the expected colour
python -m pytest tests                    # all tests, including fetch_tools.py against simulated sites
```
The samples imitate real techniques (fake PDF that is a program, auto-running PDF JavaScript,
remote template `.docx`, Equation Editor RTF, phishing HTML, French parcel scam email,
ClickFix page, SVG with script, password-protected ZIP hiding an `.exe`, photo with a hidden ZIP…).
None of them can do anything harmful.

## Adding your own detection rules

Drop a `.yar` file into `rules/`. Each rule can carry the plain-language text that users see:

```yara
rule My_Rule
{
    meta:
        severity    = "danger"          // danger | warning | notice | info
        title       = "Short headline for the user"
        explanation = "One or two simple sentences explaining the risk."
    strings:
        $a = "something suspicious" nocase
    condition:
        $a
}
```

## Project layout

```
safety_checker/
  __main__.py        command line: window, --cli, --install-menu
  engine.py          reads the file, runs every checker, scans files inside files
  identify.py        real file type from content (magic numbers)
  report.py          colours, verdict texts, findings
  gui.py             the window (Tkinter)
  cli.py             terminal output
  integration.py     right-click menu for Windows / macOS / Linux
  scanners/
    common.py        names, extensions, disguises
    pdf.py           pdfid + compressed streams
    documents.py     oletools: macros, DDE, RTF objects, remote templates
    images.py        Pillow / ExifTool
    textual.py       web pages, SVG, emails, scam wording, links (EN + FR)
    archives.py      ZIP / TAR / GZ / 7z / RAR
    executables.py   programs, shortcuts, disk images, OneNote
    embedded.py      hidden programs / archives inside files
    yara_rules.py    YARA engine
    antivirus.py     ClamAV, Windows Defender
assets/              icons: icon.icns (macOS), icon.ico (Windows), icon.png (Linux, window)
rules/               YARA rules (plain-language metadata)
packaging/           PyInstaller spec, fetch_tools.py, build scripts, installers for
                     Windows (Inno Setup), macOS (.pkg + macos/postinstall) and Linux
packaging/icon/      icon drawing (cairo): python packaging/icon/build_icons.py
tests/               harmless samples + expected colours
```

## Limits

- Safety Checker checks files **on demand**. It doesn't replace the real-time protection of
  Windows Defender or macOS. It's a second opinion before opening something.
- The scam and phishing checks look for warning signs, so they can occasionally flag an honest
  file (a false alarm) or miss a new trick. Without ClamAV or Defender, brand-new viruses that don't use
  any of the known techniques may not be recognised. In that case the advice stays the same:
  *if you weren't expecting it, ask before opening.*
- Only the first 64 MB of a very large file get the detailed content checks. Antivirus engines still
  scan the whole file.

## Licences of the tools used
- Built into the app: oletools (BSD), pdfid (public domain / MIT packaging),
  yara-python (Apache 2.0), Pillow (MIT-CMU), Send2Trash (BSD), **ExifTool** (same terms
  as Perl: Artistic License or GPL) and, on macOS, the **7-Zip** command-line tool
  (GNU LGPL, licence included in `tools/7-Zip-License.txt`).
- Installed alongside by the installer, using their own official installers:
  **ClamAV** (GPL v2, downloaded from GitHub Cisco-Talos) and, on Windows, **7-Zip** (GNU LGPL).
- On Linux, ClamAV, 7-Zip and ExifTool come from the distribution's official packages.
