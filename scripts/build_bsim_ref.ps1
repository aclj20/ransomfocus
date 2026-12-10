
param(
    [Parameter(Mandatory = $true)] [string]$RefDir,
    [string]$Nombre = "libref",
    [string]$Plantilla = "medium_nosize"
)
$ErrorActionPreference = "Stop"
$raiz = Split-Path -Parent $PSScriptRoot

$cfg = Join-Path $raiz "config\config.toml"
$ghidraHome = (Select-String -Path $cfg -Pattern '^\s*home\s*=\s*"(.+)"').Matches[0].Groups[1].Value
if (-not $ghidraHome) { throw "No se pudo leer [ghidra].home de $cfg" }
$analyze = Join-Path $ghidraHome "support\analyzeHeadless.bat"
$bsim    = Join-Path $ghidraHome "support\bsim.bat"
foreach ($t in @($analyze, $bsim)) {
    if (-not (Test-Path $t)) { throw "No se encontró $t" }
}
if (-not (Test-Path $RefDir)) { throw "No existe la carpeta de referencia: $RefDir" }

$salidaDir = Join-Path $raiz "data\bsim"
New-Item -ItemType Directory -Force -Path $salidaDir | Out-Null
$dbPath  = Join-Path $salidaDir $Nombre
$dbUrl   = "file:/" + ($dbPath -replace '\\', '/')
$proyDir = Join-Path $salidaDir "_proj_ref"
$projName = "bsim_ref"

if (Test-Path ($dbPath + ".mv.db")) {
    throw "Ya existe la base $dbPath.mv.db. Bórrela para reconstruir."
}

Write-Host "[1/3] Creando base H2 vacía ($Plantilla) ..."
& $bsim createdatabase $dbUrl $Plantilla

Write-Host "[2/3] Analizando binarios de referencia con Ghidra headless ..."
New-Item -ItemType Directory -Force -Path $proyDir | Out-Null
$bins = Get-ChildItem -Path $RefDir -File | Where-Object { $_.Extension -in @(".exe", ".dll") }
if ($bins.Count -eq 0) { throw "No hay binarios (.exe/.dll) en $RefDir" }
foreach ($b in $bins) {
    Write-Host "    importando $($b.Name)"
    & $analyze $proyDir $projName -import $b.FullName
}

Write-Host "[3/3] Generando y comprometiendo firmas BSim ..."
$sigDir = Join-Path $salidaDir "_sigs"
New-Item -ItemType Directory -Force -Path $sigDir | Out-Null

& $bsim generatesigs ("ghidra:/" + ($proyDir -replace '\\', '/') + "/" + $projName) $sigDir --bsim $dbUrl --commit

Write-Host ""
Write-Host "Listo. Base BSim en: $dbPath.mv.db"
Write-Host "Ponga en config.toml:  [bsim] db = `"$($dbPath -replace '\\','/')`""
Write-Host "Luego:  rf bsim <binario>   y   rf run --detector bsim --bsim <salida.json>"
