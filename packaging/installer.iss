; Instalador de Sylred Antivirus (Inno Setup 6.3+)
#define AppName "Sylred Antivirus"
; build.ps1 pasa la versión real con /DAppVersion=x.y.z (fuente: src/sylredav/__init__.py)
#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#define AppPublisher "Sylred Computers"
#define AppURL "https://sylredcomputers.com"
#define GuiExe "SylredAV.exe"
#define SvcExe "SylredAVService.exe"

[Setup]
AppId={{8F3C2A51-6B7E-4D1A-9C55-5A1E2B7D9F10}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL={#AppURL}
AppSupportURL={#AppURL}
DefaultDirName={autopf}\Sylred Antivirus
DefaultGroupName=Sylred Antivirus
DisableProgramGroupPage=yes
OutputDir=..\dist\installer
OutputBaseFilename=SylredAntivirus-{#AppVersion}-x64-setup
SetupIconFile=..\assets\sylredav.ico
UninstallDisplayIcon={app}\{#GuiExe}
UninstallDisplayName={#AppName}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Windows 10 1809 o superior (y Windows 11)
MinVersion=10.0.17763
PrivilegesRequired=admin
CloseApplications=yes
RestartApplications=no
VersionInfoVersion={#AppVersion}
VersionInfoCompany={#AppPublisher}

[Languages]
Name: "es"; MessagesFile: "compiler:Languages\Spanish.isl"

[Tasks]
Name: "desktopicon"; Description: "Crear un acceso directo en el escritorio"
Name: "trayautostart"; Description: "Mostrar el icono de protección al iniciar sesión (recomendado)"

[Dirs]
Name: "{commonappdata}\SylredAV"

[Files]
Source: "..\dist\SylredAV\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
; Firmas incluidas (solo si se compiló con -BundleSignatures); no sobrescribe firmas más nuevas
Source: "..\build\db\*.cvd"; DestDir: "{commonappdata}\SylredAV\db"; Flags: onlyifdoesntexist skipifsourcedoesntexist
Source: "..\build\db\*.cld"; DestDir: "{commonappdata}\SylredAV\db"; Flags: onlyifdoesntexist skipifsourcedoesntexist

[Icons]
Name: "{group}\Sylred Antivirus"; Filename: "{app}\{#GuiExe}"
Name: "{group}\Desinstalar Sylred Antivirus"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Sylred Antivirus"; Filename: "{app}\{#GuiExe}"; Tasks: desktopicon

[Registry]
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; \
  ValueName: "SylredAV"; ValueData: """{app}\{#GuiExe}"" --tray"; Flags: uninsdeletevalue; Tasks: trayautostart

[Run]
Filename: "{app}\{#SvcExe}"; Parameters: "--init"; Flags: runhidden waituntilterminated; \
  StatusMsg: "Creando carpetas protegidas y configuración de ClamAV..."
Filename: "{app}\{#SvcExe}"; Parameters: "--install"; Flags: runhidden waituntilterminated; \
  StatusMsg: "Registrando el servicio de protección..."
Filename: "{app}\{#SvcExe}"; Parameters: "--start"; Flags: runhidden waituntilterminated; \
  StatusMsg: "Iniciando el servicio de protección..."
Filename: "{app}\{#GuiExe}"; Description: "Abrir Sylred Antivirus"; \
  Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{app}\{#SvcExe}"; Parameters: "--remove"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveService"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM {#GuiExe}"; Flags: runhidden; RunOnceId: "KillGui"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Svc: String;
  Rc: Integer;
begin
  Result := '';
  // Actualización: detener el servicio (y clamd) antes de reemplazar archivos
  Svc := AddBackslash(WizardDirValue) + '{#SvcExe}';
  if FileExists(Svc) then
    Exec(Svc, '--stop', '', SW_HIDE, ewWaitUntilTerminated, Rc);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM {#GuiExe}', '', SW_HIDE, ewWaitUntilTerminated, Rc);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if (CurUninstallStep = usPostUninstall) and (not UninstallSilent) then
  begin
    if MsgBox('¿Desea eliminar también la cuarentena, el historial, los registros y las firmas descargadas?' + #13#10 +
              '(Si va a reinstalar, puede conservarlos.)', mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      DelTree(ExpandConstant('{commonappdata}\SylredAV'), True, True, True);
  end;
end;
