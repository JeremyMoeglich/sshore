[Setup]
AppId=sshore
AppName=sshore
AppVersion={#Version}
AppPublisher=sshore contributors
AppPublisherURL=https://github.com/JeremyMoeglich/sshore
DefaultDirName={localappdata}\Programs\sshore
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
SetupIconFile=..\crates\sshore\assets\app\sshore.ico
UninstallDisplayIcon={app}\sshore.exe
OutputDir=..\dist
OutputBaseFilename=sshore-{#Version}-windows-x64-setup
Compression=lzma2
SolidCompression=yes
ChangesEnvironment=yes
WizardStyle=modern

[Tasks]
Name: "addpath"; Description: "Add sshore to my PATH for command-line use"; Flags: unchecked

[Files]
Source: "..\target\package-sshore\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs

[Icons]
Name: "{autoprograms}\sshore"; Filename: "{app}\sshore.exe"; WorkingDir: "{%USERPROFILE}"; Flags: runminimized

[Code]
const
  StateKey = 'Software\sshore\Installer';

procedure CurStepChanged(Step: TSetupStep);
var
  Dir, Paths: String;
begin
  if (Step <> ssPostInstall) then exit;
  if WizardIsTaskSelected('addpath') then begin
    Dir := ExpandConstant('{app}');
    Paths := '';
    if RegValueExists(HKCU, 'Environment', 'Path') and
       not RegQueryStringValue(HKCU, 'Environment', 'Path', Paths) then exit;
    if Pos(';' + Lowercase(Dir) + ';', ';' + Lowercase(Paths) + ';') = 0 then begin
      if Paths <> '' then Paths := Paths + ';';
      if RegWriteExpandStringValue(HKCU, 'Environment', 'Path', Paths + Dir) then
        RegWriteStringValue(HKCU, StateKey, 'AddedPath', Dir);
    end;
  end;
  if (not WizardSilent) and (FileSearch('ssh.exe', GetEnv('PATH')) = '') then
    MsgBox('Install the OpenSSH Client optional feature in Windows Settings before connecting.', mbInformation, MB_OK);
end;

procedure CurUninstallStepChanged(Step: TUninstallStep);
var
  Dir, Paths: String;
  I: Integer;
begin
  if (Step <> usPostUninstall) or (not RegQueryStringValue(HKCU, StateKey, 'AddedPath', Dir)) then exit;
  if (Dir = ExpandConstant('{app}')) and RegQueryStringValue(HKCU, 'Environment', 'Path', Paths) then begin
    Paths := ';' + Paths + ';';
    I := Pos(';' + Dir + ';', Paths);
    if I <> 0 then begin
      Delete(Paths, I, Length(Dir) + 1);
      RegWriteExpandStringValue(HKCU, 'Environment', 'Path', Copy(Paths, 2, Length(Paths) - 2));
    end;
  end;
  RegDeleteValue(HKCU, StateKey, 'AddedPath');
  RegDeleteKeyIfEmpty(HKCU, StateKey);
end;
