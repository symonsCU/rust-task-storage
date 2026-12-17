#ifndef MyAppVersion
  #define MyAppVersion "0.3.0"
#endif

[Setup]
AppId={{8F3B9E2A-4C1D-4E7A-9B5E-2D6F1A8C3E90}
AppName=rust-task-storage
AppVersion={#MyAppVersion}
AppPublisher=symonsCU
AppPublisherURL=https://github.com/symonsCU/rust-task-storage
AppSupportURL=https://github.com/symonsCU/rust-task-storage/issues
AppUpdatesURL=https://github.com/symonsCU/rust-task-storage/releases
DefaultDirName={autopf}\rust-task-storage
DefaultGroupName=rust-task-storage
SetupIconFile=..\..\assets\app.ico
UninstallDisplayIcon={app}\rust-task-storage.exe
OutputDir=..\..\dist
OutputBaseFilename=rust-task-storage-v{#MyAppVersion}-x86_64-setup
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequiredOverridesAllowed=dialog
ChangesEnvironment=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "addtopath"; Description: "Add installation directory to user PATH (enables rts-cli in terminals)"; GroupDescription: "System Integration:"; Flags: unchecked

[Files]
Source: "..\..\target\release\rust-task-storage.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\target\release\rts-cli.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\rust-task-storage"; Filename: "{app}\rust-task-storage.exe"
Name: "{group}\Uninstall rust-task-storage"; Filename: "{uninstallexe}"
Name: "{autodesktop}\rust-task-storage"; Filename: "{app}\rust-task-storage.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; Tasks: addtopath; Check: NeedsAddPath(ExpandConstant('{app}'))

[Run]
Filename: "{app}\rust-task-storage.exe"; Description: "{cm:LaunchProgram,rust-task-storage}"; Flags: nowait postinstall skipifsilent

[Code]
function NeedsAddPath(Param: string): boolean;
var
  OrigPath: string;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', OrigPath) then
  begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + UpperCase(Param) + ';', ';' + UpperCase(OrigPath) + ';') = 0;
end;
