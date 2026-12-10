"""Integración con capa (Mandiant) como detector independiente de comportamiento.

capa identifica capacidades en un binario a partir de sus propias reglas, de forma
independiente al catálogo del método. Se usa como modalidad adicional y de
contraste para la detección de funciones semilla (Etapa 3): las funciones a las
que capa asocia una capacidad se añaden a las semillas con la etiqueta ``capa:<regla>``.

Requiere el binario oficial ``capa.exe``; su ruta se configura en
``config.toml`` bajo ``[capa] exe``. No se distribuye con la herramienta.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path


class CapaNoEncontrado(RuntimeError):
    pass


def ejecutar(binario: str | Path, capa_exe: str | Path,
             salida: str | Path | None = None, timeout_s: int = 300) -> dict:
    """Ejecuta ``capa -j`` sobre *binario* y devuelve el JSON parseado.

    Si se da *salida*, guarda ahí la salida cruda de capa.
    """
    exe = Path(capa_exe)
    if not exe.exists():
        raise CapaNoEncontrado(f"No se encontró capa.exe en {exe}")
    binario = Path(binario).resolve()
    if not binario.exists():
        raise FileNotFoundError(binario)

    cmd = [str(exe), "-j", str(binario)]
    print(f"[capa] analizando {binario.name} ...", file=sys.stderr)
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
    if proc.returncode != 0:
        sys.stderr.write((proc.stderr or "")[-4000:] + "\n")
        raise RuntimeError(f"capa terminó con código {proc.returncode}")

    data = json.loads(proc.stdout)
    if salida:
        salida = Path(salida)
        salida.parent.mkdir(parents=True, exist_ok=True)
        salida.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    return data


def cargar_json(path: str | Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _direcciones_absolutas(obj, acc: set[int]) -> None:
    """Recoge recursivamente los enteros de los nodos de dirección absoluta de capa
    (``{"type": "absolute", "value": N}``). Tolerante a cambios de versión."""
    if isinstance(obj, dict):
        if obj.get("type") == "absolute" and isinstance(obj.get("value"), int):
            acc.add(obj["value"])
        for v in obj.values():
            _direcciones_absolutas(v, acc)
    elif isinstance(obj, list):
        for v in obj:
            _direcciones_absolutas(v, acc)


def mapear_a_funciones(capa_json: dict, ids_funciones: set[str]) -> dict[str, list[str]]:
    """Devuelve ``{fid -> [reglas]}`` para las funciones del binario que capa
    asocia a alguna capacidad.

    Solo conserva direcciones que coinciden con la entrada de una función conocida
    (``ids_funciones``), de modo que no depende de la semántica de ámbito interna de
    capa. Acepta también un archivo ya mapeado (``fid -> [reglas]``).
    """
    reglas = capa_json.get("rules")
    salida: dict[str, list[str]] = {}

    if not isinstance(reglas, dict):
        for fid, rs in capa_json.items():
            if fid in ids_funciones and isinstance(rs, list):
                salida[fid] = list(rs)
        return salida

    for clave, regla in reglas.items():
        if not isinstance(regla, dict):
            continue
        meta = regla.get("meta", {})
        nombre = meta.get("name", clave) if isinstance(meta, dict) else clave
        dirs: set[int] = set()
        _direcciones_absolutas(regla.get("matches", []), dirs)
        for d in dirs:
            fid = "0x%x" % d
            if fid in ids_funciones:
                salida.setdefault(fid, [])
                if nombre not in salida[fid]:
                    salida[fid].append(nombre)
    return salida
