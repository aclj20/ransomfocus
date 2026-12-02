"""Etapa 4 - poda del grafo de llamadas.

Parte del grafo sin el ruido estructural (Etapa 2) y conserva el contexto de
invocación alrededor de las funciones semilla (Etapa 3). Criterios:

  P1  ancestros de cada semilla (quién llega hasta ella).
  P2  descendientes de cada semilla hasta k niveles (qué usa para actuar).
  P3  caminos desde el punto de entrada hasta cada semilla.
  P4  clausura: las semillas mismas siempre se conservan.
  P5  (opcional) funciones de alta intermediación en el grafo podado.

El resultado es el conjunto de funciones que el analista debe revisar.
"""
from __future__ import annotations

import networkx as nx

from ..model import Categoria, Extraccion


def _descendientes_hasta(g: nx.DiGraph, origen: str, k: int) -> set[str]:
    vistos: set[str] = set()
    frontera = {origen}
    for _ in range(max(0, k)):
        siguiente: set[str] = set()
        for n in frontera:
            for s in g.successors(n):
                if s not in vistos:
                    siguiente.add(s)
        vistos |= siguiente
        frontera = siguiente
        if not frontera:
            break
    return vistos


def podar(
    ext: Extraccion,
    ruido: set[str],
    semillas: set[str],
    k_descendientes: int = 2,
    usar_centralidad: bool = False,
    centralidad_top: float = 0.02,
) -> set[str]:
    """Devuelve el conjunto de funciones conservadas (las que se deben revisar)."""
    g = ext.grafo()
    # Etapa 2: quitar el ruido estructural del grafo.
    g.remove_nodes_from([n for n in ruido if n in g])

    semillas_g = {s for s in semillas if s in g}
    conservadas: set[str] = set(semillas_g)   # P4

    entry = ext.binario.entry_point if ext.binario.entry_point in g else None

    for s in semillas_g:
        conservadas |= nx.ancestors(g, s)                       # P1
        conservadas |= _descendientes_hasta(g, s, k_descendientes)  # P2
        if entry is not None:                                   # P3
            try:
                conservadas |= set(nx.shortest_path(g, entry, s))
            except nx.NetworkXNoPath:
                pass

    if usar_centralidad and g.number_of_nodes() > 0:            # P5
        bc = nx.betweenness_centrality(g)
        orden = sorted(bc, key=bc.get, reverse=True)
        corte = max(1, int(len(orden) * centralidad_top))
        conservadas |= set(orden[:corte])

    conservadas &= set(g.nodes)   # nunca conservar ruido

    # anotar categoría para trazabilidad
    for fid in conservadas:
        f = ext.funciones[fid]
        if f.categoria != Categoria.SEMILLA:
            f.categoria = Categoria.RELEVANTE
            if not f.motivo:
                f.motivo = "contexto de invocación de una semilla"
    return conservadas
