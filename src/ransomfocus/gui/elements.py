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
    CLASE_MALICIOSO: "#d7263d",
    CLASE_INCIERTO: "#f4a71d",
    CLASE_BENIGNO: "#2a9d8f",
}


def clase_de(cat: Categoria) -> str:
    if cat == Categoria.SEMILLA:
        return CLASE_MALICIOSO
    if cat in (Categoria.RELEVANTE, Categoria.DESCONOCIDA):
        return CLASE_INCIERTO
    return CLASE_BENIGNO


def _etiqueta(f, nombres: dict[str, str] | None) -> str:
    """Nombre a mostrar. Ghidra manda si ya la nombró; si no, se usa el símbolo
    conocido del .map (conjunto controlado); en último caso, la dirección.

    En malware real no hay .map, así que las no nombradas quedan como dirección,
    que es lo que ve el analista en Ghidra.
    """
    if f.nombrada:
        return f.name
    if nombres and f.id in nombres:
        return nombres[f.id]
    return f.id


def construir_elementos(
    res: Resultado,
    incluir_ruido: bool = False,
    nombres: dict[str, str] | None = None,
) -> list[dict]:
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
            "label": _etiqueta(f, nombres),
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


def raices(
    res: Resultado,
    incluir_ruido: bool = False,
    preferidos: set[str] | None = None,
) -> list[str]:
    """Nodos desde los que arranca la vista (estilo Ghidra: se abre en 'main').

    Preferencia:
      1. El punto de entrada del binario, si quedó en el conjunto mostrado.
      2. Las funciones del conjunto mostrado sin llamador dentro de él
         (típicamente ``wmain``/``main`` una vez retirado el runtime del CRT).
      3. Las semillas, si todo el subgrafo tuviera ciclos sin raíz clara.
    """
    ext = res.ext
    incluidos = set(ext.funciones) if incluir_ruido else set(res.conservadas)

    entry = ext.binario.entry_point
    if entry in incluidos:
        return [entry]

    sucesores: dict[str, list[str]] = {}
    con_llamador = set()
    for a, b in ext.edges:
        if a in incluidos and b in incluidos:
            sucesores.setdefault(a, []).append(b)
            con_llamador.add(b)
    sin_llamador = [fid for fid in incluidos if fid not in con_llamador]
    if sin_llamador:
        def _alcance(origen: str) -> int:
            vistos, pila = set(), [origen]
            while pila:
                n = pila.pop()
                for s in sucesores.get(n, ()):
                    if s not in vistos:
                        vistos.add(s)
                        pila.append(s)
            return len(vistos)
        pref = preferidos or set()
        return sorted(sin_llamador,
                      key=lambda f: (f in pref, _alcance(f)), reverse=True)

    semillas = [fid for fid in incluidos
                if ext.funciones[fid].categoria == Categoria.SEMILLA]
    if semillas:
        return semillas
    return sorted(incluidos)[:1]


def _api_simple(entrada: str) -> str:
    return entrada.split("::")[-1].strip().lower()


def detalle_funcion(res: Resultado, fid: str, catalogo, nombres=None) -> dict:
    """Vista de "análisis" de una función: su desensamblado por bloque (CFG),
    con las instrucciones de llamada anotadas con el comportamiento del catálogo
    que delatan, y sus llamadas (a quién llama y quién la llama).

    Es lo que alimenta la vista estilo IDA al hacer clic en una función.
    """
    ext = res.ext
    f = ext.funciones.get(fid)
    if f is None:
        return {"error": "función no encontrada: " + fid}

    api_idx = getattr(catalogo, "_api_idx", {}) if catalogo else {}
    dyn_idx = getattr(catalogo, "_dyn_idx", {}) if catalogo else {}

    clase_por_id = {fid: clase_de(g.categoria) for fid, g in ext.funciones.items()}
    clase_por_nombre: dict[str, str] = {}
    for g in ext.funciones.values():
        clase_por_nombre.setdefault(g.name, clase_de(g.categoria))

    def _clase_llamada(call: str | None) -> str:
        if not call or "::" in call:
            return CLASE_BENIGNO
        if call.startswith("FUN_"):
            fid = "0x" + call[4:].lower()
            if fid in clase_por_id:
                return clase_por_id[fid]
        return clase_por_nombre.get(call, CLASE_BENIGNO)

    por_sev = {1: CLASE_BENIGNO, 2: CLASE_INCIERTO, 3: CLASE_MALICIOSO}

    def nodo_ref(x: str) -> dict:
        g = ext.funciones[x]
        return {"id": x, "nombre": _etiqueta(g, nombres), "clase": clase_de(g.categoria)}

    def dedup(xs: list[dict]) -> list[dict]:
        vistos, out = set(), []
        for x in xs:
            if x["id"] not in vistos:
                vistos.add(x["id"])
                out.append(x)
        return out

    callees = dedup([nodo_ref(b) for (a, b) in ext.edges
                     if a == fid and b in ext.funciones])
    callers = dedup([nodo_ref(a) for (a, b) in ext.edges
                     if b == fid and a in ext.funciones])

    bloques = []
    for b in f.bloques:
        instr = []
        sev = 1
        for ins in b.get("instr", []):
            call = ins.get("call")
            comp = None
            if call:
                api = _api_simple(call)
                comp = api_idx.get(api) or dyn_idx.get(api)
            if comp:
                sev = max(sev, 3)
            elif call:
                sev = max(sev, SEVERIDAD[_clase_llamada(call)])
            instr.append({"a": ins.get("a"), "t": ins.get("t"),
                          "call": call, "comportamiento": comp})
        bloques.append({"id": b.get("id"), "instr": instr,
                        "flows": b.get("flows", []), "clase": por_sev[sev]})

    return {
        "id": fid,
        "nombre": _etiqueta(f, nombres),
        "clase": clase_de(f.categoria),
        "categoria": f.categoria.value,
        "comportamientos": f.comportamientos,
        "motivo": f.motivo,
        "bloques": bloques,
        "disponible": bool(f.bloques),
        "llamadas": {"a": callees, "por": callers},
    }


def lista_revision(res: Resultado, nombres: dict[str, str] | None = None) -> list[dict]:
    """Funciones que el analista debe revisar, ordenadas: semillas primero,
    luego por tamaño (bloques básicos)."""
    items = []
    for fid in res.conservadas:
        f = res.ext.funciones[fid]
        items.append({
            "id": fid,
            "nombre": _etiqueta(f, nombres),
            "clase": clase_de(f.categoria),
            "es_semilla": f.categoria == Categoria.SEMILLA,
            "comportamientos": f.comportamientos,
            "motivo": f.motivo,
            "bloques": f.block_count,
        })
    items.sort(key=lambda x: (not x["es_semilla"], -x["bloques"]))
    return items
