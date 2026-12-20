; Inno Setup template for Kanso Windows installer (powered by Xo).
#define MyAppName "Kanso"
#define MyAppPublisher "Kanso"
#define MyAppExeName "kanso_app.exe"

[Setup]
AppName={#MyAppName}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
OutputBaseFilename=Kanso-Setup-x64
Compression=lzma2
SolidCompression=yes

[Files]
Source: "..\..\apps\kanso_app\build\windows\x64\runner\Release\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\..\target\release\xo-helper.exe"; DestDir: "{app}"; Flags: ignoreversion

[Run]
Filename: "{app}\xo-helper.exe"; Parameters: "--install"; Flags: runhidden waituntilterminated; StatusMsg: "Installing XoHelperService..."

[UninstallRun]
Filename: "{app}\xo-helper.exe"; Parameters: "--uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "UninstallXoHelper"
