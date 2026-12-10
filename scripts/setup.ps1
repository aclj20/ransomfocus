
$ErrorActionPreference = "Stop"
$raiz = Split-Path -Parent $PSScriptRoot

Push-Location $raiz
try {
    if (-not (Test-Path ".venv")) {
        Write-Host "Creando entorno virtual (.venv)..."
        py -3 -m venv .venv
    }
    Write-Host "Instalando ransomfocus con extras [dev,gui,resultados]..."
    & ".\.venv\Scripts\python.exe" -m pip install --upgrade pip
    & ".\.venv\Scripts\python.exe" -m pip install -e ".[dev,gui,resultados]"
    Write-Host ""
    Write-Host "Listo. Ejecute los tests con:"
    Write-Host "    .\.venv\Scripts\python.exe -m pytest"
    Write-Host "Recuerde fijar la ruta de Ghidra en config\config.toml."
}
finally {
    Pop-Location
}
