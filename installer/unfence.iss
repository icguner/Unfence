; Build with installer\build.ps1, or directly:
;   ISCC /DAppVersion=2.0.0 /DBuildDir=<folder with unfence.exe> unfence.iss
; Saved as UTF-8 with BOM so the Turkish text survives.

#ifndef AppVersion
  #define AppVersion "2.0.0"
#endif
#ifndef BuildDir
  #define BuildDir "..\target\release"
#endif

[Setup]
AppId={{8F3C2A64-5B1D-4E7A-9C0F-2D6A71B4E935}
AppName=Unfence
AppVersion={#AppVersion}
AppPublisher=icguner
AppPublisherURL=https://github.com/icguner/Unfence
AppSupportURL=https://github.com/icguner/Unfence/issues
; The engine runs as a SYSTEM service and loads a kernel driver, and the service
; is only registered from a folder a standard user cannot write to. So the
; default is Program Files; "just me" (%LOCALAPPDATA%\Programs) is still offered
; but then runs without the service (UAC on every start).
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=dialog
DefaultDirName={autopf}\Unfence
DisableProgramGroupPage=yes
; Not x64compatible: ARM64 Windows cannot load the x64 driver.
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
; Held by the tray process; Setup/uninstall ask the user to quit it first.
AppMutex=Local\Unfence-Tray,Local\SplitHello-Tray
WizardStyle=modern
ShowLanguageDialog=auto
SetupIconFile=..\assets\unfence.ico
WizardImageFile=gen\wizard-100.bmp,gen\wizard-200.bmp
WizardSmallImageFile=gen\small-100.bmp,gen\small-200.bmp
UninstallDisplayIcon={app}\unfence.exe
Compression=lzma2/ultra
SolidCompression=yes
OutputDir=..\dist
OutputBaseFilename=Unfence-Setup-{#AppVersion}

[Languages]
Name: "turkish"; MessagesFile: "compiler:Languages\Turkish.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
english.StartWithWindows=Start Unfence when Windows starts
turkish.StartWithWindows=Windows ile birlikte başlat
english.RemoveData=Also delete your Unfence settings and history?%n%nThis includes the saved Worker secret.
turkish.RemoveData=Unfence ayarlarını ve geçmişini de silmek istiyor musunuz?%n%nKayıtlı Worker anahtarı da silinir.

english.NoService=The Unfence service could not be installed, so Unfence will not start with Windows and will ask for administrator rights each time.%n%nTo avoid this, install it for all users in Program Files.
turkish.NoService=Unfence hizmeti kurulamadı. Unfence Windows ile birlikte başlamayacak ve her açılışta yönetici izni isteyecek.%n%nBunu önlemek için tüm kullanıcılar için, Program Files klasörüne kurun.

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "startup"; Description: "{cm:StartWithWindows}"; GroupDescription: "{cm:AdditionalIcons}"; Check: IsAdminInstallMode

[InstallDelete]
; Left behind by versions released as SplitHello.
Type: files; Name: "{app}\splithello.exe"
Type: files; Name: "{autoprograms}\SplitHello.lnk"
Type: files; Name: "{autodesktop}\SplitHello.lnk"

[Files]
Source: "{#BuildDir}\unfence.exe"; DestDir: "{app}"; Flags: ignoreversion
; The exe loads WinDivert.dll, which loads the driver from the same folder.
Source: "{#BuildDir}\WinDivert.dll"; DestDir: "{app}"; Flags: ignoreversion
; Windows keeps the driver loaded until a restart, so its file may be locked: the
; same version is left alone, another one is replaced at the next restart. Every 2.x
; driver says 2.0.0.0: add replacesameversion when shipping another one.
Source: "{#BuildDir}\WinDivert64.sys"; DestDir: "{app}"; Flags: restartreplace uninsrestartdelete
; Last file: the service can be registered now, before the [Run] entries need it.
Source: "{#BuildDir}\WinDivert-LICENSE.txt"; DestDir: "{app}"; Flags: ignoreversion; AfterInstall: InstallService

[Icons]
Name: "{autoprograms}\Unfence"; Filename: "{app}\unfence.exe"; WorkingDir: "{app}"
Name: "{autodesktop}\Unfence"; Filename: "{app}\unfence.exe"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
; The relay's redirected SYNs arrive as inbound traffic for this exe, so a Block rule
; (Windows adds one when its first-listen prompt is dismissed) silently kills every
; HTTPS connection. Drop any rule for this path, then allow it explicitly.
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=all program=""{app}\unfence.exe"""; Flags: runhidden
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=all program=""{app}\splithello.exe"""; Flags: runhidden
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall add rule name=""Unfence"" dir=in action=allow program=""{app}\unfence.exe"" profile=any"; Flags: runhidden
; Also after a silent upgrade, which does not open the tray.
Filename: "{sys}\sc.exe"; Parameters: "start SplitHello"; Flags: runhidden
; Shows the tray icon at logon, for the user who runs Setup and not for the
; administrator whose password was asked.
Filename: "{app}\unfence.exe"; Parameters: "--enable-startup"; WorkingDir: "{app}"; Flags: runhidden runasoriginaluser; Tasks: startup
; The exe elevates itself (UAC), so start it as the original user.
Filename: "{app}\unfence.exe"; WorkingDir: "{app}"; Description: "{cm:LaunchProgram,Unfence}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{app}\unfence.exe"; Parameters: "--uninstall-service"; Flags: runhidden; RunOnceId: "UninstallService"
; The tray's "Windows ile başlat" task; absent if it was never enabled (error ignored).
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""\SplitHello"" /F"; Flags: runhidden; RunOnceId: "DeleteStartupTask"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=all program=""{app}\unfence.exe"""; Flags: runhidden; RunOnceId: "DeleteFirewallRule"

[Code]
// An upgrade must replace unfence.exe, which the running service keeps open.
// Unlike "sc stop", "net stop" returns once the service has stopped.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Exec(ExpandConstant('{sys}\net.exe'), 'stop SplitHello', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := '';
end;

// Registers the SYSTEM service that runs the engine: the only elevation Unfence
// needs. The tray and panel then run as the user, without UAC prompts.
procedure InstallService;
var
  ResultCode: Integer;
begin
  if not Exec(ExpandConstant('{app}\unfence.exe'), '--install-service', ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, ResultCode)
    or (ResultCode <> 0) then
    SuppressibleMsgBox(CustomMessage('NoService'), mbError, MB_OK, IDOK);
end;

// Settings, history and the DPAPI-protected Worker secret live in %APPDATA%\splithello (legacy folder names, kept for upgrades);
// keep them unless the user says otherwise (default button is "No").
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if (CurUninstallStep = usPostUninstall) and not UninstallSilent then
    if MsgBox(CustomMessage('RemoveData'), mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
    begin
      DelTree(ExpandConstant('{userappdata}\splithello'), True, True, True);
      DelTree(ExpandConstant('{commonappdata}\SplitHello'), True, True, True);
    end;
end;
