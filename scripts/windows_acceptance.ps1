<#
.SYNOPSIS
  Pruebas de aceptación en un Windows real con Sylred Antivirus INSTALADO.
  Ejecutar en PowerShell COMO ADMINISTRADOR.

  Comprueba: servicio, arranque automático, recuperación, clamd, tubería IPC,
  permisos de ProgramData, firmas y (opcional) detección EICAR de extremo a extremo.

.PARAMETER Eicar
  Crea un archivo EICAR en una carpeta de prueba. Windows Defender lo eliminaría
  antes que Sylred, así que se añade una EXCLUSIÓN TEMPORAL de Defender SOLO para
  esa carpeta, tras pedir confirmación, y se quita al terminar.
#>
param([switch]$Eicar)
$ErrorActionPreference = "Stop"
$ok = 0; $fail = 0
function Check($name, [scriptblock]$test) {
    try { if (& $test) { Write-Host "[OK]   $name" -ForegroundColor Green; $script:ok++ }
          else { Write-Host "[FALLO] $name" -ForegroundColor Red; $script:fail++ } }
    catch { Write-Host "[FALLO] $name : $_" -ForegroundColor Red; $script:fail++ }
}
$app  = "${env:ProgramFiles}\Sylred Antivirus"
$data = "${env:ProgramData}\SylredAV"

Check "Servicio SylredAV instalado y en ejecución" { (Get-Service SylredAV).Status -eq "Running" }
Check "Inicio automático" { (Get-Service SylredAV).StartType -eq "Automatic" }
Check "Acciones de recuperación configuradas" { (sc.exe qfailure SylredAV) -match "RESTART" }
Check "clamd.exe en ejecución desde la instalación" {
    Get-Process clamd -ErrorAction Stop | Where-Object { $_.Path -like "$app\clamav\*" } }
Check "clamd escucha solo en 127.0.0.1" {
    $c = Get-NetTCPConnection -State Listen -OwningProcess (Get-Process clamd).Id
    ($c | Where-Object { $_.LocalAddress -ne "127.0.0.1" }).Count -eq 0 }
Check "Tubería IPC \\.\pipe\SylredAV" { Test-Path "\\.\pipe\SylredAV" }
Check "Firmas main/daily instaladas" {
    (Get-ChildItem "$data\db" -Include main.c*d,daily.c*d -Recurse).Count -ge 2 }
Check "ProgramData\SylredAV sin acceso para Usuarios" {
    -not ((Get-Acl $data).Access | Where-Object { $_.IdentityReference -match "Users|Usuarios" }) }
Check "Cuarentena solo SYSTEM/Administradores" {
    $ids = (Get-Acl "$data\quarantine").Access.IdentityReference.Value
    -not ($ids | Where-Object { $_ -notmatch "SYSTEM|Administra" }) }
Check "Windows Defender sigue activo" { (Get-MpComputerStatus).RealTimeProtectionEnabled }

Write-Host "`nRecuperación ante fallos: se termina clamd y se espera a que el servicio lo reinicie..."
Check "clamd se reinicia automáticamente" {
    $old = (Get-Process clamd).Id; Stop-Process -Id $old -Force
    $deadline = (Get-Date).AddMinutes(3)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep 5
        $p = Get-Process clamd -ErrorAction SilentlyContinue
        if ($p -and $p.Id -ne $old) { return $true }
    }
    $false }

if ($Eicar) {
    $dir = "C:\SylredAV-PruebaEICAR"
    $answer = Read-Host "Se añadirá una exclusión TEMPORAL de Windows Defender para $dir. ¿Continuar? (s/N)"
    if ($answer -eq "s") {
        New-Item -ItemType Directory -Force $dir | Out-Null
        Add-MpPreference -ExclusionPath $dir
        try {
            $e = -join ('*H+H$!ELIF-TSET-SURIVITNA-DRADNATS-RACIE$}7)CC7)^P(45XZP\4[PA@%P!O5X').ToCharArray()[-1..-68]
            Set-Content -Path "$dir\eicar.com" -Value $e -NoNewline -Encoding ASCII
            $out = & "$app\clamav\clamdscan.exe" --config-file="$data\conf\clamd.conf" --stream "$dir\eicar.com" 2>&1
            Check "ClamAV detecta EICAR (clamdscan --stream)" { "$out" -match "FOUND" }
            Write-Host "Abra Sylred Antivirus > Análisis > Personalizado > $dir y compruebe la detección y la cuarentena."
            Read-Host "Pulse Intro cuando termine para limpiar"
        } finally {
            Remove-MpPreference -ExclusionPath $dir
            Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
            Write-Host "Exclusión de Defender eliminada."
        }
    }
}
Write-Host "`nResultado: $ok correctas, $fail fallidas" -ForegroundColor $(if ($fail) { "Red" } else { "Green" })
Write-Host "Reinicie Windows y vuelva a ejecutar este script para validar el arranque automático."
