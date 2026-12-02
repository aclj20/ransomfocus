"""Etapa 1 - extracción.

Conduce Ghidra en modo no interactivo (analyzeHeadless) sobre un binario y
devuelve la ruta del JSON de características producido por export_features.py.
"""
from __future__ import annotations

import hashlib
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).parent / "ghidra_scripts"
SCRIPT_NAME = "export_features.py"


class GhidraNoEncontrado(RuntimeError):
    pass


def _analyze_headless(ghidra_home: str | Path) -> Path:
    home = Path(ghidra_home)
    bat = home / "support" / "analyzeHeadless.bat"
    if not bat.exists():
        raise GhidraNoEncontrado(f"No se encontró analyzeHeadless en {bat}")
    return bat


def sha256(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def extraer(
    binario: str | Path,
    ghidra_home: str | Path,
    salida_dir: str | Path,
    timeout_min: int = 30,
    nombre_salida: str | None = None,
) -> Path:
    """Analiza *binario* con Ghidra headless y escribe el JSON en *salida_dir*.

    Devuelve la ruta del JSON. El proyecto Ghidra se crea en una carpeta temporal
    y se borra al terminar (-deleteProject).
    """
    binario = Path(binario).resolve()
    if not binario.exists():
        raise FileNotFoundError(binario)
    salida_dir = Path(salida_dir)
    salida_dir.mkdir(parents=True, exist_ok=True)

    stem = nombre_salida or binario.stem
    out_json = (salida_dir / f"{stem}.json").resolve()

    bat = _analyze_headless(ghidra_home)

    with tempfile.TemporaryDirectory(prefix="rf_ghidra_") as proj_dir:
        cmd = [
            str(bat),
            proj_dir,
            "rf_proj",
            "-import", str(binario),
            "-scriptPath", str(SCRIPT_DIR),
            "-postScript", SCRIPT_NAME, str(out_json),
            "-deleteProject",
        ]
        timeout = timeout_min * 60 if timeout_min and timeout_min > 0 else None
        print(f"[extraccion] analizando {binario.name} ...", file=sys.stderr)
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if proc.returncode != 0:
            sys.stderr.write(proc.stdout[-4000:] + "\n" + proc.stderr[-4000:] + "\n")
            raise RuntimeError(
                f"analyzeHeadless terminó con código {proc.returncode}"
            )

    if not out_json.exists():
        sys.stderr.write(proc.stdout[-4000:] + "\n")
        raise RuntimeError(
            "El guion de extracción no produjo salida. Revisa el log de Ghidra arriba."
        )
    return out_json
