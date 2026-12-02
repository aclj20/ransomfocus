"""Construcción de los elementos del grafo para Cytoscape.

Traduce las categorías del método a tres clases visuales:

  malicioso (rojo)   -> funciones semilla, con comportamiento de ransomware.
  incierto  (amarillo) -> relevantes conservadas por contexto y no clasificadas.
  benigno   (verde)  -> ruido estructural (librería, runtime, compilador, thunk).

Las aristas toman la clase del extremo más severo, de modo que los flujos hacia
las semillas resaltan en rojo.
"""
from __future__ import annotations

from ..model import Categoria
from ..pipeline import Resultado

CLASE_MALICIOSO = "malicioso"
CLASE_INCIERTO = "incierto"
CLASE_BENIGNO = "benigno"

SEVERIDAD = {CLASE_BENIGNO: 1, CLASE_INCIERTO: 2, CLASE_MALICIOSO: 3}
COLORES = {
    CLASE_MALICIOSO: "#d7263d",   # rojo
    CLASE_INCIERTO: "#f4a71d",    # amarillo
    CLASE_BENIGNO: "#2a9d8f",     # verde azulado
}


def clase_de(cat: Categoria) -> str:
    if cat == Categoria.SEMILLA:
        return CLASE_MALICIOSO
    if cat in (Categoria.RELEVANTE, Categoria.DESCONOCIDA):
        return CLASE_INCIERTO
    return CLASE_BENIGNO


def construir_elementos(res: Resultado, incluir_ruido: bool = False) -> list[dict]:
    ext = res.ext
    incluidos = set(res.conservadas)
    if incluir_ruido:
        incluidos = set(ext.funciones)

    nodes = []
    for fid in incluidos:
        f = ext.funciones[fid]
        clase = clase_de(f.categoria)
        nodes.append({"data": {
            "id": fid,
            "label": f.name if f.nombrada else fid,
            "clase": clase,
            "categoria": f.categoria.value,
            "comportamientos": ", ".join(f.comportamientos),
            "motivo": f.motivo,
            "bloques": f.block_count,
            "instr": f.instr_count,
            "es_semilla": f.categoria == Categoria.SEMILLA,
        }})

    edges = []
    for a, b in ext.edges:
        if a in incluidos and b in incluidos:
            ca = clase_de(ext.funciones[a].categoria)
            cb = clase_de(ext.funciones[b].categoria)
            clase = ca if SEVERIDAD[ca] >= SEVERIDAD[cb] else cb
            edges.append({"data": {
                "id": "%s->%s" % (a, b),
                "source": a, "target": b, "clase": clase,
            }})
    return nodes + edges


def lista_revision(res: Resultado) -> list[dict]:
    """Funciones que el analista debe revisar, ordenadas: semillas primero,
    luego por tamaño (bloques básicos)."""
    items = []
    for fid in res.conservadas:
        f = res.ext.funciones[fid]
        items.append({
            "id": fid,
            "nombre": f.name if f.nombrada else fid,
            "clase": clase_de(f.categoria),
            "es_semilla": f.categoria == Categoria.SEMILLA,
            "comportamientos": f.comportamientos,
            "motivo": f.motivo,
            "bloques": f.block_count,
        })
    items.sort(key=lambda x: (not x["es_semilla"], -x["bloques"]))
    return items
