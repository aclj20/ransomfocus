"""Métricas de la evaluación.

Calcula las medidas del informe a partir del resultado del pipeline. Las que
dependen del conjunto de referencia etiquetado (RFR, RFL) solo se calculan si se
entrega el conjunto R de funciones relevantes verdaderas; en su ausencia se
marcan como None.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass

from ..model import Extraccion


def _fragmentacion_grafo(ext: Extraccion) -> float:
    """Fracción de funciones que no son alcanzables desde un punto de entrada
    siguiendo las aristas de llamada recuperadas (funciones «huérfanas»).

    Mide la calidad del grafo: como la herramienta no recupera las aristas de las
    llamadas indirectas ni virtuales, un grafo muy fragmentado hace que los
    criterios de poda basados en alcanzabilidad fallen sin emitir señal de error.
    """
    funcs = set(ext.funciones)
    if not funcs:
        return 0.0
    ady: dict[str, list[str]] = {}
    con_llamador: set[str] = set()
    for a, b in ext.edges:
        if a in funcs and b in funcs:
            ady.setdefault(a, []).append(b)
            con_llamador.add(b)
    entry = ext.binario.entry_point
    if entry in funcs:
        raices = [entry]
    else:
        raices = [f for f in funcs if f not in con_llamador]
    alcanzables: set[str] = set()
    pila = list(raices)
    while pila:
        n = pila.pop()
        if n in alcanzables:
            continue
        alcanzables.add(n)
        for s in ady.get(n, ()):
            if s not in alcanzables:
                pila.append(s)
    return (len(funcs) - len(alcanzables)) / len(funcs)


@dataclass
class Metricas:
    total: int
    conservadas: int
    ruido: int
    semillas: int
    rr: float
    nrr: float
    bloques_conservados: int
    cobertura_comportamiento: float
    fragmentacion_grafo: float = 0.0
    rfr: float | None = None
    rfl: float | None = None
    relevantes_totales: int | None = None
    relevantes_recuperadas: int | None = None
    nrr_real: float | None = None
    analizable: bool = True
    motivo_analizabilidad: str = ""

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
        R = R_all & presentes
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
        fragmentacion_grafo=round(_fragmentacion_grafo(ext), 4),
        rfr=round(rfr, 4) if rfr is not None else None,
        rfl=round(rfl, 4) if rfl is not None else None,
        relevantes_totales=rel_tot,
        relevantes_recuperadas=rel_rec,
        nrr_real=round(nrr_real, 4) if nrr_real is not None else None,
    )
