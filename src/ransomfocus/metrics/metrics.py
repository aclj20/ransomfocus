"""Métricas de la evaluación.

Calcula las medidas del informe a partir del resultado del pipeline. Las que
dependen del conjunto de referencia etiquetado (RFR, RFL) solo se calculan si se
entrega el conjunto R de funciones relevantes verdaderas; en su ausencia se
marcan como None.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass

from ..model import Extraccion


@dataclass
class Metricas:
    total: int                     # funciones totales del binario
    conservadas: int               # |F_red|: funciones a revisar
    ruido: int                     # funciones marcadas como ruido (Etapa 2)
    semillas: int                  # funciones semilla (Etapa 3)
    rr: float                      # tasa de reducción = 1 - |F_red|/|total|
    nrr: float                     # tasa de eliminación de ruido = |ruido|/|total|
    bloques_conservados: int       # suma de bloques básicos en F_red
    cobertura_comportamiento: float  # fracción de comportamientos con semilla conservada
    rfr: float | None = None       # cobertura de funciones relevantes (requiere R)
    rfl: float | None = None       # pérdida de funciones relevantes (requiere R)
    relevantes_totales: int | None = None     # |R| en la verdad de terreno
    relevantes_recuperadas: int | None = None  # |R| recuperadas por Ghidra
    nrr_real: float | None = None  # ruido verdadero eliminado / ruido verdadero

    def como_dict(self) -> dict:
        return asdict(self)


def calcular(
    ext: Extraccion,
    ruido: set[str],
    semillas: set[str],
    conservadas: set[str],
    comportamientos_catalogo: set[str],
    relevantes_verdaderas: set[str] | None = None,
    ruido_verdadero: set[str] | None = None,
) -> Metricas:
    total = ext.total_funciones()
    n_cons = len(conservadas)

    rr = 1.0 - (n_cons / total) if total else 0.0
    nrr = len(ruido) / total if total else 0.0

    bloques = sum(
        max(ext.funciones[f].block_count, 0)
        for f in conservadas
        if f in ext.funciones
    )

    # comportamientos efectivamente representados entre las funciones conservadas
    comp_presentes: set[str] = set()
    for f in conservadas:
        if f in ext.funciones:
            comp_presentes |= set(ext.funciones[f].comportamientos)
    cobertura = (
        len(comp_presentes & comportamientos_catalogo) / len(comportamientos_catalogo)
        if comportamientos_catalogo else 0.0
    )

    rfr = rfl = None
    rel_tot = rel_rec = None
    presentes = set(ext.funciones)
    if relevantes_verdaderas:
        R_all = set(relevantes_verdaderas)
        R = R_all & presentes            # solo las que Ghidra recuperó
        rel_tot = len(R_all)
        rel_rec = len(R)
        if R:
            rfr = len(conservadas & R) / len(R)
            rfl = 1.0 - rfr

    nrr_real = None
    if ruido_verdadero:
        N = set(ruido_verdadero) & presentes
        if N:
            eliminado = len(N - conservadas)
            nrr_real = eliminado / len(N)

    return Metricas(
        total=total,
        conservadas=n_cons,
        ruido=len(ruido),
        semillas=len(semillas),
        rr=round(rr, 4),
        nrr=round(nrr, 4),
        bloques_conservados=bloques,
        cobertura_comportamiento=round(cobertura, 4),
        rfr=round(rfr, 4) if rfr is not None else None,
        rfl=round(rfl, 4) if rfl is not None else None,
        relevantes_totales=rel_tot,
        relevantes_recuperadas=rel_rec,
        nrr_real=round(nrr_real, 4) if nrr_real is not None else None,
    )
