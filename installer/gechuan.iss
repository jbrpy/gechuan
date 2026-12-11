; 隔川 IPv6 转发工具 - Inno Setup 安装脚本
#define MyAppName "隔川 IPv6 转发工具"
#define MyAppVersion "1.4.2"
#define MyAppPublisher "jbrpy"
#define MyAppExe "GeChuan.exe"

[Setup]
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
MinVersion=10.0.17763
SetupIconFile=..\assets\app.ico
DefaultDirName={autopf}\GeChuan
DefaultGroupName={#MyAppName}
PrivilegesRequired=admin
OutputDir=..\installer_output
OutputBaseFilename=GeChuan-Setup-1.4.2-win10
Compression=lzma2
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\{#MyAppExe}

[Files]
Source: "..\dist\GeChuan\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式"; GroupDescription: "附加选项:";

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExe}"
Name: "{group}\卸载 {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExe}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExe}"; Description: "安装后立即启动"; Flags: nowait postinstall skipifsilent
