"""Orquestación del método completo sobre una extracción.

Encadena las etapas 2, 3 y 4 y calcula las métricas. La etapa 0 y la extracción
(etapa 1) se ejecutan aparte, porque operan sobre el binario, no sobre el JSON.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .metrics.metrics import Metricas, calcular
from .model import Extraccion
from .stages import e2_noise, e3_seeds, e4_prune


@dataclass
class Resultado:
    ext: Extraccion
    ruido: set[str]
    semillas: set[str]
    conservadas: set[str]
    metricas: Metricas


def ejecutar(
    extraccion_json: str | Path,
    catalogo_path: str | Path,
    k_descendientes: int = 2,
    usar_centralidad: bool = False,
    centralidad_top: float = 0.02,
    relevantes_verdaderas: set[str] | None = None,
    ruido_verdadero: set[str] | None = None,
) -> Resultado:
    ext = Extraccion.desde_json(extraccion_json)
    catalogo = e3_seeds.Catalogo.cargar(catalogo_path)

    ruido = e2_noise.clasificar(ext)
    semillas = e3_seeds.detectar(ext, catalogo)
    conservadas = e4_prune.podar(
        ext, ruido, semillas,
        k_descendientes=k_descendientes,
        usar_centralidad=usar_centralidad,
        centralidad_top=centralidad_top,
    )
    metricas = calcular(
        ext, ruido, semillas, conservadas,
        comportamientos_catalogo=catalogo.ids_comportamientos(),
        relevantes_verdaderas=relevantes_verdaderas,
        ruido_verdadero=ruido_verdadero,
    )
    return Resultado(ext, ruido, semillas, conservadas, metricas)
