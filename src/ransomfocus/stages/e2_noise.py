"""Etapa 2 - filtrado del ruido estructural.

Marca como ruido las funciones de librería, del entorno de ejecución del
lenguaje, generadas por el compilador y los thunks.

El detector de funciones de librería es seleccionable (parámetro ``detector``),
para poder compararlos en el experimento E1 del informe:

  - ``"ghidra"``  (por defecto): identificación de Ghidra (Function ID / FLIRT) a
    través de ``source_type``, complementada con heurísticas sobre nombres del CRT,
    espacios de nombres y patrones del compilador.
  - ``"ninguno"``: ablación. Desactiva la identificación de librería/runtime/
    compilador y conserva solo los hechos estructurales (thunks y símbolos
    externos). Sirve de línea base para cuantificar cuánto aporta el detector.

  - ``"bsim"``: emparejamiento difuso de Ghidra (Behavioral Similarity). En vez de
    las heurísticas de nombres, identifica como librería las funciones cuya firma
    coincide con una de una base de datos BSim construida a partir de binarios de
    referencia externos. Las coincidencias se calculan aparte (``detect.bsim_runner``
    + guion ``bsim_query.py``) y se pasan a ``clasificar`` en ``bsim_ruido``; sin
    ese conjunto, seleccionar ``"bsim"`` es un error (no hay señal que aplicar).
"""
from __future__ import annotations

from ..model import Categoria, Extraccion, Funcion

DETECTORES = ("ghidra", "ninguno", "bsim")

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
    return f.nombrada and f.source_type in ("ANALYSIS", "IMPORTED", "LIBRARY")


def _marca_ruido(f: Funcion, detector: str, bsim_ruido: set[str]):
    """Devuelve ``(Categoria, motivo)`` si la función es ruido estructural según
    el detector elegido; ``None`` si debe conservarse."""
    if f.is_thunk:
        return Categoria.THUNK, "thunk / salto a importación"
    if f.is_external:
        return Categoria.LIBRERIA, "símbolo externo"
    if detector == "ninguno":
        return None
    if detector == "bsim":
        if f.id in bsim_ruido:
            return Categoria.LIBRERIA, "identificada por BSim (emparejamiento difuso)"
        return None
    if _es_compilador(f):
        return Categoria.COMPILADOR, "patrón de código generado por el compilador"
    if _es_runtime(f):
        return Categoria.RUNTIME, "entorno de ejecución del lenguaje (CRT)"
    if _identificada_por_ghidra(f):
        return Categoria.LIBRERIA, "identificada por Ghidra (Function ID / FLIRT)"
    return None


def clasificar(ext: Extraccion, detector: str = "ghidra",
               bsim_ruido: set[str] | None = None) -> set[str]:
    """Clasifica las funciones y devuelve el conjunto de ids marcados como ruido.

    ``detector`` elige la estrategia de identificación de librería (ver DETECTORES).
    Para ``detector="bsim"`` hay que pasar ``bsim_ruido``: el conjunto de ids que
    BSim identificó como librería (ver ``detect.bsim_runner.mapear_a_ruido``).
    """
    if detector not in DETECTORES:
        raise ValueError(
            "detector de librería desconocido: %r (opciones: %s)"
            % (detector, ", ".join(DETECTORES)))
    if detector == "bsim" and bsim_ruido is None:
        raise ValueError(
            "el detector 'bsim' requiere el conjunto de coincidencias (bsim_ruido); "
            "genérelo con 'rf bsim <binario>' y páselo a la tubería.")
    bsim_ruido = bsim_ruido or set()
    ruido: set[str] = set()
    for fid, f in ext.funciones.items():
        marca = _marca_ruido(f, detector, bsim_ruido)
        if marca is not None:
            f.categoria, f.motivo = marca
            ruido.add(fid)
    return ruido
