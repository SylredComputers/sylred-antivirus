<#
.SYNOPSIS
  Descarga el paquete oficial de ClamAV para Windows x64 indicado en
  packaging\clamav.json, verifica su SHA-256 (obligatorio) y su firma GPG (si hay
  GnuPG) y lo extrae en .\clamav con solo los archivos necesarios.

.NOTES
  Para actualizar ClamAV: cambie "version" y "sha256" en packaging\clamav.json.
  El hash se obtiene del ZIP publicado en https://github.com/Cisco-Talos/clamav/releases
#>
$ErrorActionPreference = "Stop"
$Root  = Split-Path -Parent $PSScriptRoot
$Spec  = Get-Content (Join-Path $Root "packaging\clamav.json") -Raw | ConvertFrom-Json
$Version = $Spec.version
$Sha256  = $Spec.sha256
$Cache = Join-Path $Root "build\downloads"
$Dest  = Join-Path $Root "clamav"
New-Item -ItemType Directory -Force -Path $Cache | Out-Null

$name = "clamav-$Version.win.x64.zip"
$base = "https://github.com/Cisco-Talos/clamav/releases/download/clamav-$Version"
$zip  = Join-Path $Cache $name

if (-not (Test-Path $zip)) {
    Write-Host "Descargando $name ..."
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $ProgressPreference = "SilentlyContinue"   # acelera mucho Invoke-WebRequest
    Invoke-WebRequest -Uri "$base/$name" -OutFile $zip -UseBasicParsing
    Invoke-WebRequest -Uri "$base/$name.sig" -OutFile "$zip.sig" -UseBasicParsing
}

$actual = (Get-FileHash -Algorithm SHA256 $zip).Hash.ToLower()
if ($actual -ne $Sha256.ToLower()) {
    Remove-Item $zip -Force
    throw "SHA-256 incorrecto para $name (esperado $Sha256, obtenido $actual). Descarga descartada."
}
Write-Host "SHA-256 verificado."

$gpg = Get-Command gpg -ErrorAction SilentlyContinue
if ($gpg -and (Test-Path "$zip.sig")) {
    & gpg --verify "$zip.sig" $zip 2>&1 | Write-Host
    if ($LASTEXITCODE -ne 0) { Write-Warning "No se pudo verificar la firma GPG (¿clave de Talos no importada?)." }
}

$tmp = Join-Path $Cache "extract"
if (Test-Path $tmp) { Remove-Item $tmp -Recurse -Force }
Expand-Archive -Path $zip -DestinationPath $tmp
$src = Join-Path $tmp "clamav-$Version.win.x64"

if (Test-Path $Dest) { Remove-Item $Dest -Recurse -Force }
New-Item -ItemType Directory -Force -Path $Dest | Out-Null
$exes = "clamd.exe","freshclam.exe","clamscan.exe","clamdscan.exe","sigtool.exe","clamconf.exe"
foreach ($e in $exes) { Copy-Item (Join-Path $src $e) $Dest }
Copy-Item (Join-Path $src "*.dll") $Dest
Copy-Item (Join-Path $src "certs") (Join-Path $Dest "certs") -Recurse
Copy-Item (Join-Path $src "COPYING") (Join-Path $Dest "COPYING") -Recurse
Copy-Item (Join-Path $src "COPYING.txt") $Dest
Copy-Item (Join-Path $src "README.md") (Join-Path $Dest "README-ClamAV.md")
Set-Content -Path (Join-Path $Dest "VERSION.txt") -Value $Version -Encoding ASCII
Remove-Item $tmp -Recurse -Force

& (Join-Path $Dest "clamscan.exe") --version
Write-Host "ClamAV $Version preparado en $Dest"
