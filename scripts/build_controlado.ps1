
$ErrorActionPreference = "Stop"
$raiz = Split-Path -Parent $PSScriptRoot
$fuente = Join-Path $raiz "tests\fixtures\mock\sample_tool.c"
$build  = Join-Path $raiz "data\_mock"

$vsRoot = "C:\Program Files\Microsoft Visual Studio\2022"
$vc = Get-ChildItem -Path $vsRoot -Recurse -Filter vcvars64.bat -ErrorAction SilentlyContinue |
      Select-Object -First 1
if (-not $vc) { throw "No se encontró vcvars64.bat bajo $vsRoot" }

New-Item -ItemType Directory -Force -Path $build | Out-Null
foreach ($f in @("sample_tool.exe","sample_tool.obj","sample_tool.map","sample_tool.pdb","sample_tool.ilk")) {
    $p = Join-Path $build $f
    if (Test-Path $p) { Remove-Item $p -Force }
}

Write-Host "Compilando con MSVC (sin PDB, enlace no incremental)..."
cmd /c "call `"$($vc.FullName)`" && cd /d `"$build`" && cl /nologo /Od /Gy `"$fuente`" /link /MAP:sample_tool.map /INCREMENTAL:NO advapi32.lib"

Write-Host "Extrayendo con Ghidra..."
Push-Location $raiz
try {
    & ".\.venv\Scripts\rf.exe" extract (Join-Path $build "sample_tool.exe")
}
finally { Pop-Location }

Write-Host "Listo. Ejecute el experimento con:  .\.venv\Scripts\rf.exe experimento"
