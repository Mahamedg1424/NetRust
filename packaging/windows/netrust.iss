#ifndef AppVersion
  #error AppVersion must be defined via /DAppVersion=<version>
#endif

#ifndef NumericVersion
  #define NumericVersion AppVersion
#endif

#ifndef SourceDir
  #define SourceDir "..\..\staging"
#endif

#ifndef OutputDir
  #define OutputDir "..\..\dist\windows"
#endif

#define AppName "NetRust"
#define AppPublisher "NetRust"
#define AppExeName "netrust.exe"
#define AppId "{{F071AB2C-BB24-4F84-AC1F-221A0D578DF7}"

[Setup]
AppId={#AppId}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#OutputDir}
OutputBaseFilename=netrust-{#AppVersion}-desktop-windows-x86_64-setup
SetupIconFile=netrust.ico
UninstallDisplayIcon={app}\{#AppExeName}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
UsePreviousTasks=yes
; PE fixed version metadata is numeric; AppVersion keeps the full pre-release
; string for filenames, display names, and Add/Remove Programs.
VersionInfoVersion={#NumericVersion}.0
VersionInfoProductVersion={#NumericVersion}
VersionInfoProductName={#AppName}
VersionInfoCompany={#AppPublisher}
VersionInfoDescription={#AppName} Setup

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked
Name: "autostart"; Description: "Launch NetRust automatically when Windows starts"; GroupDescription: "Startup:"; Flags: unchecked

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExeName}"; WorkingDir: "{app}"; IconFilename: "{app}\{#AppExeName}"
Name: "{group}\Uninstall {#AppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}.lnk"; Filename: "{app}\{#AppExeName}"; WorkingDir: "{app}"; IconFilename: "{app}\{#AppExeName}"; Tasks: desktopicon

[Run]
Filename: "{sys}\schtasks.exe"; Parameters: "/Create /TN ""{#AppName}"" /TR ""\""{app}\{#AppExeName}\"""" /SC ONLOGON /RL HIGHEST /F"; Flags: runhidden waituntilterminated; StatusMsg: "Registering NetRust autostart task..."; Tasks: autostart

[UninstallRun]
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""{#AppName}"" /F"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveNetRustAutostart"; Tasks: autostart
