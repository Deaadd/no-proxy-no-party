#ifndef PayloadDir
  #error "Supply validated portable payload via /DPayloadDir=<folder>"
#endif
#ifndef AppVer
  #define AppVer "1.0.1"
#endif
#ifdef QA
  #define PmName "No Proxy, No Party QA"
  #define PmDir "Proxy Manager QA"
  #define PmId "{{7F82D3A6-B58A-4185-885A-6E2E64F7A69D}"
  #define PmOut "No Proxy No Party QA Setup"
#else
  #define PmName "No Proxy, No Party"
  #define PmDir "Proxy Manager"
  #define PmId "{{8C3ECA73-C717-4143-B90B-3C2DA9781C39}"
  #define PmOut "No Proxy No Party Setup 1.0.1"
#endif
[Setup]
AppId={#PmId}
AppName={#PmName}
AppVersion={#AppVer}
VersionInfoVersion={#AppVer}.0
VersionInfoProductVersion={#AppVer}.0
AppPublisher=No Proxy, No Party
DefaultDirName={localappdata}\Programs\{#PmDir}
DefaultGroupName={#PmName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
WizardStyle=modern
SetupIconFile=..\assets\proxy-manager.ico
UninstallDisplayIcon={app}\Proxy Manager.exe
OutputBaseFilename={#PmOut}
OutputDir=..\dist\installer
Compression=lzma2/fast
SolidCompression=yes
CloseApplications=no
RestartApplications=no
DisableReadyMemo=no
#ifndef QA
AppMutex=local.proxymanager.desktop-sim
#endif
[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"
[CustomMessages]
russian.DesktopShortcut=Создать ярлык «{#PmName}» на рабочем столе
english.DesktopShortcut=Create a desktop shortcut for {#PmName}
russian.RuntimeRequired=Требуется Microsoft Edge WebView2 Evergreen Runtime. Установите его с https://developer.microsoft.com/microsoft-edge/webview2/ и повторите запуск. Установщик не загружает WebView2 автоматически.
english.RuntimeRequired=Microsoft Edge WebView2 Evergreen Runtime is required. Install it from https://developer.microsoft.com/microsoft-edge/webview2/ and run setup again. Setup does not download WebView2 automatically.
russian.CloseManager=Закройте менеджер через «Выход» в меню трея и повторите удаление. Другие приложения не будут закрыты автоматически.
english.CloseManager=Choose Exit from the manager’s tray menu and try uninstalling again. Other applications will not be closed automatically.
russian.ConfirmRemoval=Удалить менеджер, его правила защиты и запись автозапуска? После снятия правил защищённые приложения могут подключаться напрямую, если другая защита не активна. Сначала закройте управляемые приложения. Сохранённые профили и данные Chrome Proxy останутся. Прежний ProxyGateway и обычный Chrome не изменятся.
english.ConfirmRemoval=Uninstall the manager and remove its protection rules and startup entry? Once its rules are removed, protected apps may connect directly unless another protection is active. Close the managed apps first. Saved profiles and Chrome Proxy data will be kept. The previous ProxyGateway and regular Chrome will not be changed.
russian.CleanupStartFailed=Не удалось запустить снятие защиты. Удаление отменено.
english.CleanupStartFailed=Protection cleanup could not start. Uninstallation was canceled.
russian.CleanupIncomplete=Не удалось подтвердить удаление всех правил менеджера и его записи автозапуска. Некоторые шаги могли завершиться. Удаление программы отменено. Закройте приложения, подтвердите запрос Windows при необходимости и повторите.
english.CleanupIncomplete=The manager could not confirm removal of all its rules and its startup entry. Some steps may have completed. Uninstallation was canceled. Close the managed apps, approve the Windows prompt if needed, and try again.
#ifndef QA
[Tasks]
Name: "desktopicon"; Description: "{cm:DesktopShortcut}"; Flags: unchecked
[Icons]
Name: "{autoprograms}\{#PmName}"; Filename: "{app}\Proxy Manager.exe"; WorkingDir: "{app}"
Name: "{autodesktop}\{#PmName}"; Filename: "{app}\Proxy Manager.exe"; WorkingDir: "{app}"; Tasks: desktopicon
#endif
[Files]
Source: "{#PayloadDir}\Proxy Manager.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PayloadDir}\WebView2Loader.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PayloadDir}\docs\screenshots\main.png"; DestDir: "{app}\docs\screenshots"; Flags: ignoreversion
Source: "{#PayloadDir}\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PayloadDir}\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PayloadDir}\SHA256SUMS.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PayloadDir}\runtime\xray.exe"; DestDir: "{app}\runtime"; Flags: ignoreversion
Source: "{#PayloadDir}\runtime\LICENSE-Xray.txt"; DestDir: "{app}\runtime"; Flags: ignoreversion
Source: "{#PayloadDir}\runtime\README-Xray.md"; DestDir: "{app}\runtime"; Flags: ignoreversion
Source: "{#PayloadDir}\third-party\*"; DestDir: "{app}\third-party"; Flags: ignoreversion recursesubdirs createallsubdirs
[Code]
const
  RuntimeKey = 'Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';
function HasRuntime(): Boolean;
var V: String;
begin
  Result := False;
  if RegQueryStringValue(HKLM32, RuntimeKey, 'pv', V) then
    if (V <> '') and (V <> '0.0.0.0') then Result := True;
  if RegQueryStringValue(HKCU, RuntimeKey, 'pv', V) then
    if (V <> '') and (V <> '0.0.0.0') then Result := True;
  if RegQueryStringValue(HKCU32, RuntimeKey, 'pv', V) then
    if (V <> '') and (V <> '0.0.0.0') then Result := True;
end;
function InitializeSetup(): Boolean;
begin
  Result := HasRuntime();
  if not Result then
    MsgBox(CustomMessage('RuntimeRequired'), mbError, MB_OK);
end;
#ifndef QA
procedure RetireOldShortcut(const Folder: String);
var
  Shell, Link: Variant;
  OldPath, NewPath, Target: String;
begin
  OldPath := Folder + '\Proxy Manager.lnk';
  NewPath := Folder + '\{#PmName}.lnk';
  Target := ExpandConstant('{app}\Proxy Manager.exe');
  if not FileExists(OldPath) or not FileExists(NewPath) then exit;
  try
    Shell := CreateOleObject('WScript.Shell');
    Link := Shell.CreateShortcut(NewPath);
    if CompareText(Link.TargetPath, Target) <> 0 then exit;
    Link := Shell.CreateShortcut(OldPath);
    if (CompareText(Link.TargetPath, Target) = 0) and (Link.Arguments = '') then
      if not DeleteFile(OldPath) then Log('Previous shortcut retained.');
  except
    Log('Could not verify shortcut ownership. Previous shortcut retained.');
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then begin
    RetireOldShortcut(ExpandConstant('{autoprograms}'));
    if WizardIsTaskSelected('desktopicon') then
      RetireOldShortcut(ExpandConstant('{autodesktop}'));
  end;
end;

function InitializeUninstall(): Boolean;
var R: Integer;
begin
  Result := False;
  if CheckForMutexes('local.proxymanager.desktop-sim') then begin
    MsgBox(CustomMessage('CloseManager'), mbError, MB_OK);
    exit;
  end;
  if UninstallSilent then exit;
  if MsgBox(CustomMessage('ConfirmRemoval'), mbConfirmation, MB_YESNO) <> IDYES then exit;
  if not Exec(ExpandConstant('{app}\Proxy Manager.exe'), '--remove-own-protection', ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, R) then begin
    MsgBox(CustomMessage('CleanupStartFailed'), mbError, MB_OK);
    exit;
  end;
  if R <> 0 then begin
    MsgBox(CustomMessage('CleanupIncomplete'), mbError, MB_OK);
    exit;
  end;
  Result := True;
end;
#endif
