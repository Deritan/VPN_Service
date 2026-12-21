#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif

[Setup]
AppId={{1BE13C86-F6E4-4E64-B42E-038940327B11}
AppName=VPN Proxy Router
AppVersion={#AppVersion}
DefaultDirName={autopf64}\VpnProxy
UsePreviousAppDir=yes
DisableDirPage=no
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
OutputDir=..\dist
OutputBaseFilename=VpnProxy-Setup-x64
Compression=lzma2
SolidCompression=yes
CloseApplications=no
RestartApplications=no

[Dirs]
Name: "{app}"; Permissions: system-full admins-full users-readexec
Name: "{app}\mihomo"; Permissions: system-full admins-full users-readexec; Flags: uninsneveruninstall

[Files]
Source: "{code:PreviousSource}\config.toml"; DestDir: "{app}"; Flags: external skipifsourcedoesntexist onlyifdoesntexist uninsneveruninstall; Check: IsMigration
Source: "{code:PreviousSource}\mihomo\*"; DestDir: "{app}\mihomo"; Flags: external skipifsourcedoesntexist recursesubdirs createallsubdirs onlyifdoesntexist uninsneveruninstall; Check: IsMigration
Source: "..\target\release\proxy-service.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\proxy-tray.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\config.example.toml"; DestDir: "{app}"; DestName: "config.toml"; Flags: onlyifdoesntexist uninsneveruninstall
Source: "..\mihomo.example.yaml"; DestDir: "{app}\mihomo"; DestName: "config.yaml"; Flags: onlyifdoesntexist uninsneveruninstall
Source: "..\config.example.toml"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\mihomo.example.yaml"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Icons]
Name: "{autoprograms}\VPN Proxy Router"; Filename: "{app}\proxy-tray.exe"
Name: "{autodesktop}\VPN Proxy Router"; Filename: "{app}\proxy-tray.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\proxy-tray.exe"; Description: "Launch VPN Proxy Router"; Flags: postinstall nowait skipifsilent runasoriginaluser

[Code]
const
  SC_MANAGER_CONNECT = 1;
  SERVICE_QUERY_STATUS = 4;
  SERVICE_STOPPED = 1;
  SERVICE_RUNNING = 4;
  ERROR_SERVICE_DOES_NOT_EXIST = 1060;

type
  TServiceStatus = record
    ServiceType: Cardinal;
    CurrentState: Cardinal;
    ControlsAccepted: Cardinal;
    Win32ExitCode: Cardinal;
    ServiceSpecificExitCode: Cardinal;
    CheckPoint: Cardinal;
    WaitHint: Cardinal;
  end;

function OpenSCManager(MachineName, DatabaseName: LongWord; DesiredAccess: Cardinal): THandle;
  external 'OpenSCManagerW@advapi32.dll stdcall';
function OpenService(Manager: THandle; ServiceName: String; DesiredAccess: Cardinal): THandle;
  external 'OpenServiceW@advapi32.dll stdcall';
function QueryServiceStatus(Service: THandle; var Status: TServiceStatus): Boolean;
  external 'QueryServiceStatus@advapi32.dll stdcall';
function CloseServiceHandle(Handle: THandle): Boolean;
  external 'CloseServiceHandle@advapi32.dll stdcall';
function GetLastError(): Cardinal;
  external 'GetLastError@kernel32.dll stdcall';

var
  ServiceExisted: Boolean;
  ServiceWasRunning: Boolean;
  ServiceStoppedForUpgrade: Boolean;
  ServiceConfigured: Boolean;
  PreviousDir: String;
  PreviousBinPath: String;

function ServiceState(): Cardinal;
var
  Manager, Service: THandle;
  Status: TServiceStatus;
  ErrorCode: Cardinal;
begin
  Result := 0;
  Manager := OpenSCManager(0, 0, SC_MANAGER_CONNECT);
  if Manager = 0 then
    RaiseException('Could not connect to the Service Control Manager.');
  try
    Service := OpenService(Manager, 'VpnProxyRouter', SERVICE_QUERY_STATUS);
    if Service = 0 then begin
      ErrorCode := GetLastError();
      if ErrorCode <> ERROR_SERVICE_DOES_NOT_EXIST then
        RaiseException('Could not open VpnProxyRouter (error ' + IntToStr(ErrorCode) + ').');
      exit;
    end;
    try
      if not QueryServiceStatus(Service, Status) then
        RaiseException('Could not query VpnProxyRouter.');
      Result := Status.CurrentState;
    finally
      CloseServiceHandle(Service);
    end;
  finally
    CloseServiceHandle(Manager);
  end;
end;

function RunCommand(const Filename, Parameters: String): Boolean;
var
  ExitCode: Integer;
begin
  Result := Exec(Filename, Parameters, '', SW_HIDE, ewWaitUntilTerminated, ExitCode) and (ExitCode = 0);
end;

function IsMigration(): Boolean;
begin
  Result := (PreviousDir <> '') and
    (CompareText(RemoveBackslashUnlessRoot(PreviousDir), RemoveBackslashUnlessRoot(ExpandConstant('{app}'))) <> 0);
end;

function PreviousSource(Param: String): String;
begin
  Result := PreviousDir;
  if (Result = '') or (CompareText(RemoveBackslashUnlessRoot(Result), RemoveBackslashUnlessRoot(ExpandConstant('{app}'))) = 0) then
    Result := ExpandConstant('{app}');
end;

function Sc(const Command: String): Boolean;
begin
  Result := RunCommand(ExpandConstant('{sys}\sc.exe'), Command);
end;

function WaitForService(Target: Cardinal): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to 300 do begin
    if ServiceState() = Target then begin
      Result := True;
      exit;
    end;
    Sleep(100);
  end;
end;

function StopInstalledService(): Boolean;
begin
  Result := True;
  if ServiceState() = SERVICE_STOPPED then exit;
  Sc('stop VpnProxyRouter');
  Result := WaitForService(SERVICE_STOPPED);
end;

function StartInstalledService(): Boolean;
begin
  if ServiceState() = SERVICE_RUNNING then begin
    Result := True;
    exit;
  end;
  Sc('start VpnProxyRouter');
  Result := WaitForService(SERVICE_RUNNING);
end;

function QuotePowerShell(const Value: String): String;
begin
  Result := Value;
  StringChangeEx(Result, '''', '''''', True);
  Result := '''' + Result + '''';
end;

function QuoteCommandArgument(const Value: String): String;
begin
  Result := Value;
  StringChangeEx(Result, '"', '\"', True);
  Result := '"' + Result + '"';
end;

function CloseAppProcesses(const Directory: String): Boolean;
var
  Script, TrayPath, ServicePath, MihomoPath: String;
begin
  Result := True;
  if Directory = '' then exit;
  TrayPath := AddBackslash(Directory) + 'proxy-tray.exe';
  ServicePath := AddBackslash(Directory) + 'proxy-service.exe';
  MihomoPath := AddBackslash(Directory) + 'mihomo\mihomo.exe';
  Script := '$ErrorActionPreference=''Stop''; $paths=@(' + QuotePowerShell(TrayPath) + ',' +
    QuotePowerShell(ServicePath) + ',' + QuotePowerShell(MihomoPath) + '); ' +
    '$deadline=[DateTime]::UtcNow.AddSeconds(30); do { ' +
    '$updaters=@(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -eq ' + QuotePowerShell(ServicePath) +
    ' -and $_.CommandLine -match ''(?:^|\s|\x22)--update-app(?:\s|\x22|$)'' }); ' +
    'if($updaters.Count -eq 0){break}; if([DateTime]::UtcNow -ge $deadline){throw ''Updater did not exit in time''}; Start-Sleep -Milliseconds 200 ' +
    '} while($true); $p=@(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $paths -contains $_.ExecutablePath }); ' +
    'foreach($x in $p){$q=Get-Process -Id $x.ProcessId -ErrorAction SilentlyContinue; if($q){[void]$q.CloseMainWindow()}}; ' +
    'Start-Sleep -Milliseconds 500; foreach($x in $p){$q=Get-CimInstance Win32_Process -Filter (''ProcessId='' + $x.ProcessId); ' +
    'if($q -and $q.ExecutablePath -and $paths -contains $q.ExecutablePath){' +
    'if($q.ExecutablePath -eq ' + QuotePowerShell(ServicePath) + ' -and $q.CommandLine -match ''(?:^|\s|\x22)--update-app(?:\s|\x22|$)''){throw ''Updater started during shutdown''}; ' +
    'Stop-Process -Id $x.ProcessId -Force -ErrorAction Stop; ' +
    'Wait-Process -Id $x.ProcessId -Timeout 30 -ErrorAction Stop}}';
  Result := RunCommand(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' + Script + '"');
end;

function InitializeSetup(): Boolean;
begin
  PreviousDir := GetPreviousData('InstallDir', '');
  Result := True;
end;

procedure RegisterPreviousData(PreviousDataKey: Integer);
begin
  SetPreviousData(PreviousDataKey, 'InstallDir', ExpandConstant('{app}'));
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  State: Cardinal;
begin
  Result := '';
  State := ServiceState();
  ServiceExisted := State <> 0;
  if ServiceExisted then begin
    if (State <> SERVICE_STOPPED) and (State <> SERVICE_RUNNING) then begin
      Result := 'VpnProxyRouter is changing state. Wait for it to finish and retry setup.';
      exit;
    end;
    if not RegQueryStringValue(HKLM, 'SYSTEM\CurrentControlSet\Services\VpnProxyRouter', 'ImagePath', PreviousBinPath) then begin
      Result := 'Could not read the existing service configuration.';
      exit;
    end;
    ServiceWasRunning := State = SERVICE_RUNNING;
    if ServiceWasRunning then begin
      ServiceStoppedForUpgrade := True;
      if not StopInstalledService() then begin
        Result := 'Could not stop VpnProxyRouter. Installation has been cancelled.';
        exit;
      end;
    end;
  end;
  if not CloseAppProcesses(PreviousDir) or not CloseAppProcesses(ExpandConstant('{app}')) then
    Result := 'Could not close the existing application processes.';
end;

function RestartTrayRequested(): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to ParamCount do
    if CompareText(ParamStr(I), '/RESTARTTRAY') = 0 then begin
      Result := True;
      exit;
    end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Arguments: String;
  ExitCode: Integer;
begin
  if CurStep = ssPostInstall then begin
    if ServiceExisted then begin
      Arguments := 'config VpnProxyRouter binPath= "\"' + ExpandConstant('{app}\proxy-service.exe') +
        '\" --config \"' + ExpandConstant('{app}\config.toml') + '\""';
      if not Sc(Arguments) then
        RaiseException('Could not update VpnProxyRouter.');
      ServiceConfigured := True;
      if ServiceWasRunning and not StartInstalledService() then
        RaiseException('Could not start VpnProxyRouter. Check the service configuration and Windows event log.');
      ServiceStoppedForUpgrade := False;
    end;
    if WizardSilent and RestartTrayRequested() then
      if not ExecAsOriginalUser(ExpandConstant('{app}\proxy-tray.exe'), '', '', SW_SHOWNORMAL,
          ewNoWait, ExitCode) then
        Log('Could not start the tray application as the original user.');
  end;
end;

procedure DeinitializeSetup();
begin
  if ServiceStoppedForUpgrade then begin
    if ServiceConfigured and (PreviousBinPath <> '') then
      if not Sc('config VpnProxyRouter binPath= ' + QuoteCommandArgument(PreviousBinPath)) then
        Log('Could not restore the previous service executable path.');
    if not StartInstalledService() then
      MsgBox('Setup could not restart VpnProxyRouter. Start it manually after resolving the error.', mbError, MB_OK);
  end;
end;

function InitializeUninstall(): Boolean;
begin
  Result := True;
  if ServiceState() <> 0 then begin
    if not StopInstalledService() or not Sc('delete VpnProxyRouter') then begin
      MsgBox('Could not stop and remove VpnProxyRouter. Uninstallation has been cancelled.', mbError, MB_OK);
      Result := False;
      exit;
    end;
  end;
  if not CloseAppProcesses(ExpandConstant('{app}')) then begin
    MsgBox('Could not close the application processes. Uninstallation has been cancelled.', mbError, MB_OK);
    Result := False;
  end;
end;
