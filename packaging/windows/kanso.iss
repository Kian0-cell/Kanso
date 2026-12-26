; Modern Inno Setup installer script for Kanso (powered by Xo pure-Rust kernel).
; Supports both interactive graphical setup and silent in-app auto-updates:
;   Kanso-Windows-x64-Setup.exe /SILENT /CLOSEAPPLICATIONS /RESTARTAPPLICATIONS

#ifndef MyAppVersion
  #define MyAppVersion "0.1.27"
#endif

#define MyAppName "Kanso"
#define MyAppPublisher "Kanso Project"
#define MyAppURL "https://kian0-cell.github.io/Kanso/"
#define MyAppExeName "kanso_app.exe"

[Setup]
AppId={{8F6D3C12-9B4E-4A77-B9C2-5E11A4D801F3}}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL=https://github.com/Kian0-cell/Kanso/issues
AppUpdatesURL=https://github.com/Kian0-cell/Kanso/releases
DefaultDirName={localappdata}\Programs\{#MyAppName}
DefaultGroupName={#MyAppName}
UsePreviousAppDir=yes
AllowNoIcons=yes
LicenseFile=..\..\LICENSE
OutputDir=..\..\dist
OutputBaseFilename=Kanso-Windows-x64-Setup
SetupIconFile=..\..\apps\kanso_app\windows\runner\resources\app_icon.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2/max
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
WizardStyle=modern
WizardResizable=no
DisableWelcomePage=no
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
CloseApplications=force
RestartApplications=yes
ChangesEnvironment=no
UsePreviousLanguage=no
LanguageDetectionMethod=uilanguage
ShowLanguageDialog=no

[Languages]
; First entry is fallback for non-Chinese Windows locales; zh-CN/zh-SG auto-selects
; chinesesimp ($0804), zh-TW/zh-HK/zh-MO auto-selects chinesetrad ($0404).
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "chinesesimp"; MessagesFile: "languages\ChineseSimplified.isl"
Name: "chinesetrad"; MessagesFile: "languages\ChineseTraditional.isl"

[CustomMessages]
english.ShortcutsGroup=Additional shortcuts:
english.DesktopIcon=Create a &desktop shortcut
english.StartupGroup=Startup:
english.StartupIcon=Launch Kanso automatically at Windows startup
english.LaunchApp=Launch {#MyAppName}

chinesesimp.ShortcutsGroup=附加快捷方式：
chinesesimp.DesktopIcon=创建桌面快捷方式(&D)
chinesesimp.StartupGroup=开机启动：
chinesesimp.StartupIcon=Windows 启动时自动运行 Kanso
chinesesimp.LaunchApp=启动 {#MyAppName}

chinesetrad.ShortcutsGroup=其他捷徑：
chinesetrad.DesktopIcon=建立桌面捷徑(&D)
chinesetrad.StartupGroup=開機啟動：
chinesetrad.StartupIcon=Windows 啟動時自動執行 Kanso
chinesetrad.LaunchApp=啟動 {#MyAppName}

[Tasks]
Name: "desktopicon"; Description: "{cm:DesktopIcon}"; GroupDescription: "{cm:ShortcutsGroup}"
Name: "startupicon"; Description: "{cm:StartupIcon}"; GroupDescription: "{cm:StartupGroup}"; Flags: unchecked

[Files]
Source: "..\..\apps\kanso_app\build\windows\x64\runner\Release\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\..\target\release\xo-helper.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\target\release\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon
Name: "{userstartup}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Parameters: "--minimized"; Tasks: startupicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchApp}"; Flags: nowait postinstall skipifsilent
Filename: "{app}\{#MyAppExeName}"; Flags: nowait skipifnotsilent

[UninstallRun]
Filename: "{app}\xo-helper.exe"; Parameters: "--uninstall"; Flags: runhidden waituntilterminated skipifdoesntexist; RunOnceId: "UninstallXoHelper"
