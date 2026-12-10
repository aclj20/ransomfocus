"""Construcción de elementos del grafo para la GUI."""
from ransomfocus import pipeline
from ransomfocus.gui import elements
from ransomfocus.model import Categoria, Funcion


def _resultado(sintetico, catalogo_path):
    return pipeline.ejecutar(sintetico, catalogo_path=catalogo_path, k_descendientes=2)


def test_clase_de_cubre_tres_clases():
    assert elements.clase_de(Categoria.SEMILLA) == elements.CLASE_MALICIOSO
    assert elements.clase_de(Categoria.RELEVANTE) == elements.CLASE_INCIERTO
    assert elements.clase_de(Categoria.DESCONOCIDA) == elements.CLASE_INCIERTO
    assert elements.clase_de(Categoria.LIBRERIA) == elements.CLASE_BENIGNO
    assert elements.clase_de(Categoria.THUNK) == elements.CLASE_BENIGNO


def test_construir_elementos_solo_conservadas(sintetico, catalogo_path):
    res = _resultado(sintetico, catalogo_path)
    els = elements.construir_elementos(res, incluir_ruido=False)
    nodos = [e for e in els if "source" not in e["data"]]
    assert len(nodos) == len(res.conservadas)
    cripto = next(n for n in nodos if n["data"]["id"] == "0x401100")
    assert cripto["data"]["clase"] == elements.CLASE_MALICIOSO
    assert cripto["data"]["es_semilla"] is True


def test_incluir_ruido_muestra_todo(sintetico, catalogo_path):
    res = _resultado(sintetico, catalogo_path)
    els = elements.construir_elementos(res, incluir_ruido=True)
    nodos = [e for e in els if "source" not in e["data"]]
    assert len(nodos) == res.ext.total_funciones()


def test_etiqueta_inyecta_nombre_del_map():
    f = Funcion(id="0x401000", name="FUN_00401000", entry="0x401000",
                size=0, instr_count=0, block_count=0)
    assert elements._etiqueta(f, None) == "0x401000"
    assert elements._etiqueta(f, {"0x401000": "wmain"}) == "wmain"
    g = Funcion(id="0x1", name="memcpy", entry="0x1", size=0,
                instr_count=0, block_count=0)
    assert elements._etiqueta(g, {"0x1": "otro"}) == "memcpy"


def test_raices_prefiere_entry(sintetico, catalogo_path):
    res = _resultado(sintetico, catalogo_path)
    raices = elements.raices(res, incluir_ruido=False)
    assert raices[0] == "0x401000"


def test_lista_revision_semillas_primero(sintetico, catalogo_path):
    res = _resultado(sintetico, catalogo_path)
    items = elements.lista_revision(res)
    assert len(items) == len(res.conservadas)
    assert items[0]["es_semilla"] is True
    clases = [it["es_semilla"] for it in items]
    assert clases == sorted(clases, reverse=True)
