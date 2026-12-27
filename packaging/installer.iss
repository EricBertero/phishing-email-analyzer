; Code Created by: Eric Bertero
;
; [2026-12-27]
; * installer.iss
; * Makes the Windows installer with Inno Setup. It installs for one user, so no admin needed.
; * Build the program with windows.spec first, then run: iscc /DVersion=0.1.0 packaging\installer.iss

#ifndef Version
  #define Version "0.0.0"
#endif
#define Name "Phishing Email Analyzer"

[Setup]
; This id tells Windows that a newer version replaces the old one. Never change it.
AppId={{7B0C8F4E-5D1B-4C0E-9B63-2F1D7A9E6C52}
AppName={#Name}
AppVersion={#Version}
AppPublisher=Eric Bertero
; Install in the user's own folder, so no admin password is needed
PrivilegesRequired=lowest
DefaultDirName={localappdata}\Programs\{#Name}
DisableDirPage=yes
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=PhishingEmailAnalyzer-Setup-{#Version}
SetupIconFile=..\build\windows\app.ico
UninstallDisplayIcon={app}\{#Name}.exe
WizardStyle=modern
Compression=lzma2
SolidCompression=yes
; Closed by the code at the bottom, because the app has no window that Windows could close
CloseApplications=no

[Tasks]
Name: startup; Description: "Start when I sign in to Windows, so new email gets checked"
Name: desktopicon; Description: "Put an icon on the desktop"; Flags: unchecked

[Files]
Source: "..\dist\{#Name}\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[InstallDelete]
; Remove the old program files first, so nothing from an older version stays behind
Type: filesandordirs; Name: "{app}\_internal"
; Setup puts this one back if the start-up box is ticked
Type: files; Name: "{userstartup}\{#Name}.lnk"

[Icons]
Name: "{autoprograms}\{#Name}"; Filename: "{app}\{#Name}.exe"
Name: "{autoprograms}\{#Name} (example data)"; Filename: "{app}\{#Name}.exe"; Parameters: "--demo"
Name: "{autodesktop}\{#Name}"; Filename: "{app}\{#Name}.exe"; Tasks: desktopicon
Name: "{userstartup}\{#Name}"; Filename: "{app}\{#Name}.exe"; Parameters: "--background"; Tasks: startup

[Run]
Filename: "{app}\{#Name}.exe"; Description: "Start {#Name}"; Flags: nowait postinstall skipifsilent

[Code]
// Stop a running copy, otherwise its files can't be replaced or removed
procedure StopApp();
var
  Code: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM "{#Name}.exe"', '', SW_HIDE,
    ewWaitUntilTerminated, Code);
  Sleep(1000);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopApp();
  Result := '';
end;

procedure CurUninstallStepChanged(Step: TUninstallStep);
var
  Data: String;
begin
  if Step = usUninstall then
    StopApp();
  if Step = usPostUninstall then
  begin
    // Results and sign-ins stay unless the user says yes. A silent uninstall keeps them.
    Data := ExpandConstant('{localappdata}\{#Name}');
    if DirExists(Data) and not UninstallSilent() then
      if MsgBox('Also delete your settings, results and saved sign-ins?', mbConfirmation,
        MB_YESNO or MB_DEFBUTTON2) = IDYES then
        DelTree(Data, True, True, True);
  end;
end;
