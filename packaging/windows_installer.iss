; Inno Setup script - builds SafetyChecker-Setup-<version>.exe
;
; One administrator prompt, then everything happens in the background:
;   - installs Safety Checker (with ExifTool built in)
;   - installs 7-Zip silently
;   - downloads the ClamAV antivirus from its official site (GitHub Cisco-Talos), checks
;     its SHA-256 fingerprint, installs it silently and configures it
;   - schedules automatic virus-list updates (at start-up + every day)
;   - adds "Scan with Safety Checker" to the right-click menu for all users
;
; Needs: "python packaging\fetch_tools.py windows", then PyInstaller.
;   iscc packaging\windows_installer.iss

#define AppName "Safety Checker"
#define AppVersion "1.1.0"
#define AppExe "SafetyChecker.exe"
#define MenuLabel "Scan with Safety Checker"
#define TaskDaily "Safety Checker\Antivirus update"
#define TaskBoot "Safety Checker\Antivirus update at start-up"
#include "..\third_party\windows\clamav.iss"

[Setup]
AppId={{8E2B9C51-6E2F-4B7A-9C55-3A1D2E4F7B10}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher=Safety Checker
DefaultDirName={autopf}\Safety Checker
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=SafetyChecker-Setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\{#AppExe}
SetupIconFile=..\assets\icon.ico
ChangesAssociations=yes

[Tasks]
Name: "clamav"; Description: "Install the free ClamAV antivirus {#ClamAVVersion} (about 220 MB download, recommended)"
Name: "sevenzip"; Description: "Install 7-Zip, to check inside 7z and RAR archives (recommended)"
Name: "desktopicon"; Description: "Put a Safety Checker icon on the desktop"

[Files]
Source: "..\dist\SafetyChecker\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion
Source: "..\third_party\windows\7zip-setup.exe"; DestDir: "{tmp}"; Flags: deleteafterinstall; Tasks: sevenzip
Source: "..\third_party\windows\versions.json"; DestDir: "{app}"; DestName: "outside-tools.json"; Flags: ignoreversion

[Icons]
Name: "{commonprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{commondesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Registry]
; right-click on any file, for all users
Root: HKLM; Subkey: "Software\Classes\*\shell\SafetyChecker"; ValueType: string; ValueName: ""; ValueData: "{#MenuLabel}"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\Classes\*\shell\SafetyChecker"; ValueType: string; ValueName: "MUIVerb"; ValueData: "{#MenuLabel}"
Root: HKLM; Subkey: "Software\Classes\*\shell\SafetyChecker"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\{#AppExe}"
Root: HKLM; Subkey: "Software\Classes\*\shell\SafetyChecker\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExe}"" ""%1"""
; right-click on a folder
Root: HKLM; Subkey: "Software\Classes\Directory\shell\SafetyChecker"; ValueType: string; ValueName: ""; ValueData: "{#MenuLabel}"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\Classes\Directory\shell\SafetyChecker"; ValueType: string; ValueName: "MUIVerb"; ValueData: "{#MenuLabel}"
Root: HKLM; Subkey: "Software\Classes\Directory\shell\SafetyChecker"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\{#AppExe}"
Root: HKLM; Subkey: "Software\Classes\Directory\shell\SafetyChecker\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExe}"" ""%1"""

[Run]
Filename: "{app}\{#AppExe}"; Description: "Open Safety Checker now"; Flags: postinstall nowait skipifsilent

[UninstallRun]
; ClamAV and 7-Zip stay installed (they are useful programs in their own right and can
; be removed from "Settings > Apps"); only our scheduled tasks are removed.
Filename: "schtasks.exe"; Parameters: "/Delete /F /TN ""{#TaskDaily}"""; Flags: runhidden; RunOnceId: "DelTaskDaily"
Filename: "schtasks.exe"; Parameters: "/Delete /F /TN ""{#TaskBoot}"""; Flags: runhidden; RunOnceId: "DelTaskBoot"

[Code]
var
  DownloadPage: TDownloadWizardPage;
  ClamAVDownloaded: Boolean;

function OnDownloadProgress(const Url, FileName: String; const Progress, ProgressMax: Int64): Boolean;
begin
  Result := True;
end;

procedure InitializeWizard;
begin
  DownloadPage := CreateDownloadPage('Downloading the ClamAV antivirus',
    'Safety Checker is downloading the free ClamAV antivirus from its official site. ' +
    'This can take a few minutes.', @OnDownloadProgress);
end;

{ Download before installing, with SHA-256 fingerprint check }
function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if (CurPageID = wpReady) and WizardIsTaskSelected('clamav') then begin
    DownloadPage.Clear;
    DownloadPage.Add('{#ClamAVUrl}', 'clamav.msi', '{#ClamAVSha256}');
    DownloadPage.Show;
    try
      try
        DownloadPage.Download;
        ClamAVDownloaded := True;
      except
        ClamAVDownloaded := False;
        if not DownloadPage.AbortedByUser then
          SuppressibleMsgBox('The ClamAV antivirus could not be downloaded (no internet ' +
            'connection?). Safety Checker will still be installed and will use its other ' +
            'protections. You can run this installer again later to add ClamAV.',
            mbInformation, MB_OK, IDOK);
      end;
    finally
      DownloadPage.Hide;
    end;
  end;
end;

procedure SetStatus(const Text: String);
begin
  WizardForm.StatusLabel.Caption := Text;
  WizardForm.Refresh;
end;

function RunHidden(const FileName, Params: String): Integer;
var
  Code: Integer;
begin
  if not Exec(FileName, Params, '', SW_HIDE, ewWaitUntilTerminated, Code) then
    Code := -1;
  Result := Code;
end;

{ Turn on freshclam.conf from the supplied example (the "Example" line is commented out) }
procedure ConfigureClamAV(const Dir: String);
var
  Lines: TArrayOfString;
  I: Integer;
begin
  ForceDirectories(Dir + '\database');
  if FileExists(Dir + '\freshclam.conf') then
    Exit;
  if LoadStringsFromFile(Dir + '\conf_examples\freshclam.conf.sample', Lines) then begin
    for I := 0 to GetArrayLength(Lines) - 1 do
      if Copy(Trim(Lines[I]), 1, 7) = 'Example' then
        Lines[I] := '#' + Lines[I];
    SaveStringsToFile(Dir + '\freshclam.conf', Lines, False);
  end;
end;

procedure ScheduleUpdates(const FreshClam: String);
var
  Tr: String;
begin
  Tr := ' /TR "\"' + FreshClam + '\""';
  RunHidden('schtasks.exe', '/Create /F /RU SYSTEM /SC DAILY /ST 11:00 /TN "{#TaskDaily}"' + Tr);
  RunHidden('schtasks.exe', '/Create /F /RU SYSTEM /SC ONSTART /DELAY 0005:00 /TN "{#TaskBoot}"' + Tr);
  { first virus-list download right away, in the background }
  RunHidden('schtasks.exe', '/Run /TN "{#TaskDaily}"');
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ClamDir: String;
begin
  if CurStep <> ssPostInstall then
    Exit;

  if WizardIsTaskSelected('sevenzip') then begin
    SetStatus('Installing 7-Zip...');
    RunHidden(ExpandConstant('{tmp}\7zip-setup.exe'), '/S');
  end;

  if WizardIsTaskSelected('clamav') and ClamAVDownloaded then begin
    SetStatus('Installing the ClamAV antivirus...');
    RunHidden(ExpandConstant('{sys}\msiexec.exe'),
      '/i "' + ExpandConstant('{tmp}\clamav.msi') + '" /qn /norestart');
    ClamDir := ExpandConstant('{commonpf64}\ClamAV');
    if FileExists(ClamDir + '\freshclam.exe') then begin
      SetStatus('Setting up automatic virus-list updates...');
      ConfigureClamAV(ClamDir);
      ScheduleUpdates(ClamDir + '\freshclam.exe');
    end;
  end;
end;
