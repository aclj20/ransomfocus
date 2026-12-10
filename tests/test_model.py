"""Modelo de datos: carga del JSON y grafo de llamadas."""
from ransomfocus.model import Extraccion


def test_carga_sintetico(sintetico):
    ext = Extraccion.desde_json(sintetico)
    assert ext.total_funciones() == 8
    assert ext.binario.name == "sintetico.exe"
    assert ext.binario.entry_point == "0x401000"
    f = ext.funciones["0x401100"]
    assert "ADVAPI32.dll::CryptEncrypt" in f.imported_calls


def test_grafo_dirigido(sintetico):
    ext = Extraccion.desde_json(sintetico)
    g = ext.grafo()
    assert g.number_of_nodes() == 8
    assert g.number_of_edges() == len(ext.edges)
    assert g.is_directed()


def test_propiedad_nombrada(sintetico):
    ext = Extraccion.desde_json(sintetico)
    assert ext.funciones["0x401000"].nombrada is False
    assert ext.funciones["0x402100"].nombrada is True
