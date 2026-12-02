"""Etapa 2 - filtrado del ruido estructural.

Marca como ruido las funciones de librería, del entorno de ejecución del
lenguaje, generadas por el compilador y los thunks. En esta primera versión la
señal principal es la identificación de Ghidra (Function ID / FLIRT): si Ghidra
dio a la función un nombre real con origen de análisis o importación, se trata de
código conocido y no del autor del binario. Se complementa con heurísticas sobre
nombres del CRT y espacios de nombres. BSim queda como señal futura.
"""
from __future__ import annotations

from ..model import Categoria, Extraccion, Funcion

# Prefijos y patrones típicos del entorno de ejecución de C/C++ y del compilador.
_RUNTIME_PREFIJOS = (
    "_scrt", "__scrt", "_rtc", "__rtc", "__security", "_security",
    "__acrt", "_acrt", "__crt", "_crt", "mainCRTStartup", "_mainCRTStartup",
    "WinMainCRTStartup", "__tmainCRTStartup", "_initterm", "__initterm",
    "_onexit", "atexit", "__report_gsfailure", "_except_handler",
    "__CxxFrameHandler", "_CxxThrowException", "std::", "operator",
)
_COMPILADOR_PATRONES = ("__stdio_common", "__vcrt", "_guard_", "__guard_",
                        "_chkstk", "__chkstk", "__alloca_probe")


def _es_runtime(f: Funcion) -> bool:
    n = f.name
    if n.startswith(_RUNTIME_PREFIJOS):
        return True
    ns = f.namespace.lower()
    return ns in ("std", "msvcrt", "crt", "ucrt")


def _es_compilador(f: Funcion) -> bool:
    return any(p in f.name for p in _COMPILADOR_PATRONES)


def _identificada_por_ghidra(f: Funcion) -> bool:
    # Ghidra la nombró (no FUN_xxxx) con origen de análisis o importación:
    # coincidencia de Function ID / FLIRT con una función de librería conocida.
    return f.nombrada and f.source_type in ("ANALYSIS", "IMPORTED", "LIBRARY")


def clasificar(ext: Extraccion) -> set[str]:
    """Clasifica las funciones y devuelve el conjunto de ids marcados como ruido."""
    ruido: set[str] = set()
    for fid, f in ext.funciones.items():
        if f.is_thunk:
            f.categoria = Categoria.THUNK
            f.motivo = "thunk / salto a importación"
            ruido.add(fid)
        elif f.is_external:
            f.categoria = Categoria.LIBRERIA
            f.motivo = "símbolo externo"
            ruido.add(fid)
        elif _es_compilador(f):
            f.categoria = Categoria.COMPILADOR
            f.motivo = "patrón de código generado por el compilador"
            ruido.add(fid)
        elif _es_runtime(f):
            f.categoria = Categoria.RUNTIME
            f.motivo = "entorno de ejecución del lenguaje (CRT)"
            ruido.add(fid)
        elif _identificada_por_ghidra(f):
            f.categoria = Categoria.LIBRERIA
            f.motivo = "identificada por Ghidra (Function ID / FLIRT)"
            ruido.add(fid)
    return ruido
