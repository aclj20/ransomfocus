"""Integración con capa como detector independiente de comportamiento."""
from ransomfocus import pipeline
from ransomfocus.detect import capa_runner
from ransomfocus.model import Categoria, Extraccion

CAPA = "tests/fixtures/capa_sample.json"


def _capa_json():
    return capa_runner.cargar_json(CAPA)


def test_mapea_solo_direcciones_de_funciones(sintetico):
    ext = Extraccion.desde_json(sintetico)
    capmap = capa_runner.mapear_a_funciones(_capa_json(), set(ext.funciones))
    assert set(capmap) == {"0x401000", "0x401300"}
    assert "encrypt data" in capmap["0x401000"]


def test_acepta_archivo_ya_mapeado(sintetico):
    ext = Extraccion.desde_json(sintetico)
    premapeado = {"0x401100": ["regla X"], "0xdeadbeef": ["no existe"]}
    capmap = capa_runner.mapear_a_funciones(premapeado, set(ext.funciones))
    assert capmap == {"0x401100": ["regla X"]}


def test_pipeline_suma_capa_como_semilla(sintetico, catalogo_path):
    base = pipeline.ejecutar(sintetico, catalogo_path=catalogo_path, k_descendientes=2)
    assert "0x401000" not in base.semillas

    res = pipeline.ejecutar(sintetico, catalogo_path=catalogo_path,
                            k_descendientes=2, capa_json=CAPA)
    assert "0x401000" in res.semillas
    f = res.ext.funciones["0x401000"]
    assert f.categoria == Categoria.SEMILLA
    assert any(c.startswith("capa:") for c in f.comportamientos)
