"""Orquestación del método completo sobre una extracción.

Encadena las etapas 2, 3 y 4 y calcula las métricas. La etapa 0 y la extracción
(etapa 1) se ejecutan aparte, porque operan sobre el binario, no sobre el JSON.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path

from .metrics.metrics import Metricas, calcular
from .model import Categoria, Extraccion
from .stages import e0_analyzability, e2_noise, e3_seeds, e4_prune


@dataclass
class Resultado:
    ext: Extraccion
    ruido: set[str]
    semillas: set[str]
    conservadas: set[str]
    metricas: Metricas
    tiempos: dict[str, float] = field(default_factory=dict)


def _semillas_capa(ext: Extraccion, capa_json: str | Path) -> set[str]:
    """Añade como semillas las funciones a las que capa asocia una capacidad
    (modalidad de detección independiente del catálogo)."""
    from .detect import capa_runner

    capmap = capa_runner.mapear_a_funciones(
        capa_runner.cargar_json(capa_json), set(ext.funciones))
    nuevas: set[str] = set()
    for fid, reglas in capmap.items():
        f = ext.funciones[fid]
        f.categoria = Categoria.SEMILLA
        for r in reglas:
            etiqueta = "capa:" + r
            if etiqueta not in f.comportamientos:
                f.comportamientos.append(etiqueta)
        if not f.motivo:
            f.motivo = "capacidad detectada por capa"
        nuevas.add(fid)
    return nuevas


def ejecutar(
    extraccion_json: str | Path,
    catalogo_path: str | Path,
    k_descendientes: int = 2,
    usar_centralidad: bool = False,
    centralidad_top: float = 0.02,
    relevantes_verdaderas: set[str] | None = None,
    ruido_verdadero: set[str] | None = None,
    capa_json: str | Path | None = None,
    detector_libreria: str = "ghidra",
    bsim_json: str | Path | None = None,
    bsim_umbral_sim: float = 0.7,
    bsim_umbral_sig: float = 0.0,
    imports_min: int = 10,
) -> Resultado:
    ext = Extraccion.desde_json(extraccion_json)

    analiz = e0_analyzability.evaluar_extraccion(ext, imports_min=imports_min)
    if not analiz.analizable:
        total = ext.total_funciones()
        metricas = Metricas(
            total=total, conservadas=total, ruido=0, semillas=0,
            rr=0.0, nrr=0.0, bloques_conservados=0, cobertura_comportamiento=0.0,
            analizable=False, motivo_analizabilidad=analiz.motivo,
        )
        return Resultado(ext, set(), set(), set(), metricas,
                         tiempos={"e2_ruido": 0.0, "e3_semillas": 0.0,
                                  "e4_poda": 0.0, "metricas": 0.0, "total": 0.0})

    catalogo = e3_seeds.Catalogo.cargar(catalogo_path)

    tiempos: dict[str, float] = {}

    bsim_ruido: set[str] | None = None
    if detector_libreria == "bsim" and bsim_json:
        from .detect import bsim_runner
        matches = bsim_runner.cargar_json(bsim_json)
        bsim_ruido = bsim_runner.mapear_a_ruido(
            matches, set(ext.funciones), bsim_umbral_sim, bsim_umbral_sig)

    t0 = time.perf_counter()
    ruido = e2_noise.clasificar(ext, detector=detector_libreria, bsim_ruido=bsim_ruido)
    tiempos["e2_ruido"] = time.perf_counter() - t0

    t0 = time.perf_counter()
    semillas = e3_seeds.detectar(ext, catalogo)
    if capa_json:
        semillas |= _semillas_capa(ext, capa_json)
    tiempos["e3_semillas"] = time.perf_counter() - t0

    t0 = time.perf_counter()
    conservadas = e4_prune.podar(
        ext, ruido, semillas,
        k_descendientes=k_descendientes,
        usar_centralidad=usar_centralidad,
        centralidad_top=centralidad_top,
    )
    tiempos["e4_poda"] = time.perf_counter() - t0

    t0 = time.perf_counter()
    metricas = calcular(
        ext, ruido, semillas, conservadas,
        comportamientos_catalogo=catalogo.ids_comportamientos(),
        relevantes_verdaderas=relevantes_verdaderas,
        ruido_verdadero=ruido_verdadero,
    )
    tiempos["metricas"] = time.perf_counter() - t0

    metricas.analizable = True
    metricas.motivo_analizabilidad = analiz.motivo

    tiempos = {k: round(v, 6) for k, v in tiempos.items()}
    tiempos["total"] = round(sum(tiempos.values()), 6)

    return Resultado(ext, ruido, semillas, conservadas, metricas, tiempos=tiempos)
