"""Integración con BSim (Ghidra Behavioral Similarity) como detector de
funciones de librería alternativo al de Ghidra (Function ID / FLIRT).

BSim identifica funciones de librería por **emparejamiento difuso**: compara la
firma de cada función del binario contra una base de datos de firmas construida a
partir de binarios de librería de **referencia**. Las funciones cuya mejor
coincidencia supera un umbral de similitud se consideran librería (ruido de la
Etapa 2).

Flujo (dos pasos, como ``capa``):

  1. *Consulta* (requiere Ghidra): ``consultar`` corre ``analyzeHeadless`` con el
     guion ``bsim_query.py`` como ``postScript``; produce un JSON
     ``{fid -> {similarity, significance, ...}}`` con la mejor coincidencia por
     función del binario.
  2. *Mapeo* (Python puro, testeable): ``mapear_a_ruido`` aplica los umbrales y
     devuelve el conjunto de ids marcados como librería.

**Dependencia externa (análoga a ``capa.exe``):** la base de datos BSim debe
construirse a partir de binarios de librería de referencia EXTERNOS (por ejemplo,
una compilación por separado del CRT de MSVC y de las librerías estáticas usadas),
NUNCA del propio binario analizado ni de su CRT embebido: hacerlo sería circular.
La construcción de la base se automatiza en ``scripts/build_bsim_ref.ps1``. Su
ruta se configura en ``config.toml`` bajo ``[bsim] db``.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).parent.parent / "extract" / "ghidra_scripts"
SCRIPT_NAME = "bsim_query.py"


class BaseBSimNoEncontrada(RuntimeError):
    pass


def url_h2(db: str | Path) -> str:
    """Devuelve la URL BSim para una base de datos H2 basada en archivo.

    BSim nombra la base sin la extensión ``.mv.db``; la forma de URL es
    ``file:/<ruta-absoluta>`` con barras hacia adelante.
    """
    ruta = str(Path(db).resolve()).replace("\\", "/")
    for ext in (".mv.db", ".h2.db"):
        if ruta.endswith(ext):
            ruta = ruta[: -len(ext)]
    return "file:/" + ruta.lstrip("/")


def _db_existe(db: str | Path) -> bool:
    base = Path(str(Path(db)).removesuffix(".mv.db"))
    return base.with_suffix(".mv.db").exists() or Path(db).exists()


def consultar(
    binario: str | Path,
    ghidra_home: str | Path,
    db: str | Path,
    salida: str | Path,
    umbral_sim: float = 0.7,
    umbral_sig: float = 0.0,
    max_coincidencias: int = 10,
    timeout_min: int = 30,
) -> Path:
    """Consulta las funciones de *binario* contra la base BSim *db*.

    Importa y analiza *binario* con Ghidra headless y ejecuta ``bsim_query.py``,
    que escribe en *salida* el JSON ``{fid -> {similarity, significance, ...}}``.
    Devuelve la ruta del JSON.
    """
    from ..extract.ghidra_runner import _analyze_headless

    binario = Path(binario).resolve()
    if not binario.exists():
        raise FileNotFoundError(binario)
    if not _db_existe(db):
        raise BaseBSimNoEncontrada(
            f"No se encontró la base BSim en {db}. Constrúyala con "
            f"scripts/build_bsim_ref.ps1 a partir de binarios de referencia."
        )
    salida = Path(salida).resolve()
    salida.parent.mkdir(parents=True, exist_ok=True)

    bat = _analyze_headless(ghidra_home)
    with tempfile.TemporaryDirectory(prefix="rf_bsim_") as proj_dir:
        cmd = [
            str(bat), proj_dir, "rf_bsim",
            "-import", str(binario),
            "-scriptPath", str(SCRIPT_DIR),
            "-postScript", SCRIPT_NAME,
            str(salida), url_h2(db),
            str(umbral_sim), str(umbral_sig), str(max_coincidencias),
            "-deleteProject",
        ]
        timeout = timeout_min * 60 if timeout_min and timeout_min > 0 else None
        print(f"[bsim] consultando {binario.name} contra {Path(db).name} ...",
              file=sys.stderr)
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        if proc.returncode != 0:
            sys.stderr.write(proc.stdout[-4000:] + "\n" + proc.stderr[-4000:] + "\n")
            raise RuntimeError(f"analyzeHeadless (bsim) terminó con código {proc.returncode}")

    if not salida.exists():
        sys.stderr.write(proc.stdout[-4000:] + "\n")
        raise RuntimeError(
            "El guion de consulta BSim no produjo salida. Revisa el log de Ghidra arriba."
        )
    return salida


def cargar_json(path: str | Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def mapear_a_ruido(
    matches: dict,
    ids_funciones: set[str],
    umbral_sim: float = 0.7,
    umbral_sig: float = 0.0,
) -> set[str]:
    """Devuelve el conjunto de ids de función que BSim identifica como librería.

    Una función es librería si su mejor coincidencia tiene ``similarity`` >=
    *umbral_sim* y ``significance`` >= *umbral_sig*. Solo se consideran funciones
    conocidas (presentes en *ids_funciones*). Tolera tanto ``fid -> dict`` (mejor
    coincidencia) como ``fid -> [dict, ...]`` (varias coincidencias ordenadas).
    """
    def _a_int(x):
        try:
            return int(str(x), 16)
        except (TypeError, ValueError):
            return None

    por_int = {}
    for fid in ids_funciones:
        k = _a_int(fid)
        if k is not None:
            por_int[k] = fid

    ruido: set[str] = set()
    for fid, m in matches.items():
        k = _a_int(fid)
        if k is None or k not in por_int:
            continue
        mejor = m[0] if isinstance(m, list) and m else m
        if not isinstance(mejor, dict):
            continue
        sim = mejor.get("similarity", 0.0)
        sig = mejor.get("significance", 0.0)
        try:
            sim = float(sim)
            sig = float(sig)
        except (TypeError, ValueError):
            continue
        if sim >= umbral_sim and sig >= umbral_sig:
            ruido.add(por_int[k])
    return ruido
