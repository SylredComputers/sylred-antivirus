<#
.SYNOPSIS
  Compila Sylred Antivirus: entorno, ClamAV, pruebas, ejecutables e instalador.

.EXAMPLE
  # PowerShell normal (no requiere administrador), en la carpeta del proyecto:
  powershell -ExecutionPolicy Bypass -File .\build.ps1
  powershell -ExecutionPolicy Bypass -File .\build.ps1 -BundleSignatures   # incluye firmas (~250 MB)
#>
param(
    [switch]$SkipTests,
    [switch]$BundleSignatures,
    [string]$Python = "py -3.12"
)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

function Step($t) { Write-Host "`n=== $t ===" -ForegroundColor Cyan }

# Versión del programa: única fuente en src\sylredav\__init__.py
$AppVersion = ([regex]::Match((Get-Content "src\sylredav\__init__.py" -Raw),
               '__version__\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"')).Groups[1].Value
if (-not $AppVersion) { throw "No se encuentra __version__ en src\sylredav\__init__.py" }
$ClamSpec = Get-Content "packaging\clamav.json" -Raw | ConvertFrom-Json
Write-Host "Sylred Antivirus $AppVersion con ClamAV $($ClamSpec.version)"

Step "1/6 Entorno virtual (dependencias fijadas y verificadas por hash)"
$lockHash = (Get-FileHash "requirements-dev.lock" -Algorithm SHA256).Hash
$stamp = ".venv\lock.sha256"
if ((Test-Path $stamp) -and (Get-Content $stamp) -ne $lockHash) {
    Write-Host "Las dependencias han cambiado: se recrea el entorno virtual"
    Remove-Item ".venv" -Recurse -Force
    Start-Sleep -Seconds 2
}
if (-not (Test-Path ".venv\Scripts\python.exe")) {
    # En dos pasos: más fiable en Windows con antivirus que bloquean ensurepip al vuelo
    Invoke-Expression "$Python -m venv --without-pip .venv"
    if ($LASTEXITCODE -ne 0) { throw "No se pudo crear el entorno virtual" }
}
$py = (Resolve-Path ".venv\Scripts\python.exe").Path
if (-not (Test-Path $stamp)) {
    # Se comprueba por la carpeta y no ejecutando "pip --version": en PowerShell 5.1 con
    # $ErrorActionPreference = "Stop", la salida de error de un programa externo aborta el script
    if (-not (Test-Path ".venv\Lib\site-packages\pip")) {
        & $py -m ensurepip --upgrade --default-pip
        # ensurepip puede terminar con error solo al borrar su carpeta temporal (WinError 32:
        # el antivirus está analizando el .whl). Lo que importa es si pip quedó instalado.
        if (-not (Test-Path ".venv\Lib\site-packages\pip")) {
            throw "No se pudo instalar pip en el entorno virtual"
        }
    }
    & $py -m pip install --require-hashes --no-deps -r requirements-dev.lock
    if ($LASTEXITCODE -ne 0) { throw "Error instalando dependencias" }
    Set-Content -Path $stamp -Value $lockHash -Encoding ASCII
}

Step "2/6 ClamAV oficial $($ClamSpec.version)"
$installed = if (Test-Path "clamav\VERSION.txt") { (Get-Content "clamav\VERSION.txt").Trim() } else { "" }
if ($installed -ne $ClamSpec.version) {
    if ($installed) { Write-Host "ClamAV $installed -> $($ClamSpec.version)" }
    & .\scripts\fetch_clamav.ps1
}

Step "3/6 Pruebas"
if (-not $SkipTests) {
    & $py -m pyflakes src tests scripts
    if ($LASTEXITCODE -ne 0) { throw "pyflakes encontró errores" }
    # Sin EICAR: compatibles con Windows Defender activo.
    & $py -m pytest -q -p no:cacheprovider --basetemp="$PSScriptRoot\build\pytest" tests\test_unit.py tests\test_quarantine.py tests\test_versions.py
    if ($LASTEXITCODE -ne 0) { throw "Fallan las pruebas" }
    Write-Host "Pruebas de integración (EICAR, clamd real): ver docs\PRUEBAS.md"
}

Step "4/6 PyInstaller"
New-Item -ItemType Directory -Force -Path build | Out-Null
$parts = ($AppVersion.Split(".") + "0") -join ", "
$vi = (Get-Content "packaging\version_info.template.txt" -Raw -Encoding UTF8).Replace("{VERSION_TUPLE}", $parts).Replace("{VERSION}", $AppVersion)
[IO.File]::WriteAllText((Join-Path $PSScriptRoot "build\version_info.txt"), $vi, (New-Object Text.UTF8Encoding $false))
# Borrar la compilación anterior (reintentos: el antivirus puede estar analizando las DLL)
if (Test-Path "dist\SylredAV") {
    for ($i = 0; $i -lt 6 -and (Test-Path "dist\SylredAV"); $i++) {
        try { Remove-Item "dist\SylredAV" -Recurse -Force -ErrorAction Stop }
        catch { Start-Sleep -Seconds 5 }
    }
    if (Test-Path "dist\SylredAV") {
        $using = Get-Process | Where-Object { $_.Path -like "$PSScriptRoot\dist\*" } |
                 ForEach-Object { "$($_.ProcessName) (PID $($_.Id))" }
        throw "dist\SylredAV está en uso. Procesos desde esa carpeta: $($using -join ', '). Ciérrelos y repita."
    }
}
& $py -m PyInstaller packaging\sylredav.spec --noconfirm --clean --distpath dist --workpath build\pyi
if ($LASTEXITCODE -ne 0) { throw "PyInstaller falló" }
Copy-Item clamav "dist\SylredAV\clamav" -Recurse -Force
Copy-Item THIRD_PARTY_NOTICES.txt, LICENSE "dist\SylredAV\" -Force

Step "5/6 Firmas iniciales (opcional)"
$db = "build\db"
if ($BundleSignatures) {
    New-Item -ItemType Directory -Force -Path $db | Out-Null
    $conf = "build\freshclam-bundle.conf"
    @"
DatabaseDirectory "$((Resolve-Path $db).Path)"
CVDCertsDirectory "$((Resolve-Path 'clamav\certs').Path)"
DatabaseMirror database.clamav.net
"@ | Set-Content -Encoding ASCII $conf
    & clamav\freshclam.exe "--config-file=$conf" --stdout
    if ($LASTEXITCODE -gt 1) { throw "No se pudieron descargar las firmas" }
} elseif (Test-Path $db) {
    Remove-Item $db -Recurse -Force
}

Step "6/6 Instalador (Inno Setup 6)"
$iscc = @("${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe", "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
          "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) { throw "Instale Inno Setup 6: winget install JRSoftware.InnoSetup" }
& $iscc "/DAppVersion=$AppVersion" packaging\installer.iss
if ($LASTEXITCODE -ne 0) { throw "Inno Setup falló" }
Write-Host "`nInstalador generado: dist\installer\SylredAntivirus-$AppVersion-x64-setup.exe" -ForegroundColor Green
