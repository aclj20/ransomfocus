"""Métrica de calidad del grafo, tiempos por etapa y ablación del detector (E1)."""
import pytest

from ransomfocus import pipeline
from ransomfocus.model import Extraccion
from ransomfocus.stages import e2_noise


def _res(sintetico, catalogo_path, **kw):
    return pipeline.ejecutar(sintetico, catalogo_path=catalogo_path, k_descendientes=2, **kw)


def test_fragmentacion_grafo_cuenta_huerfanas(sintetico, catalogo_path):
    res = _res(sintetico, catalogo_path)
    assert res.metricas.fragmentacion_grafo == pytest.approx(0.125)


def test_tiempos_por_etapa_presentes(sintetico, catalogo_path):
    res = _res(sintetico, catalogo_path)
    for etapa in ("e2_ruido", "e3_semillas", "e4_poda", "metricas", "total"):
        assert etapa in res.tiempos
        assert res.tiempos[etapa] >= 0.0
    suma = sum(v for k, v in res.tiempos.items() if k != "total")
    assert res.tiempos["total"] == pytest.approx(suma, abs=1e-6)


def test_detector_ninguno_marca_menos_que_ghidra(sintetico, catalogo_path):
    ext_g = Extraccion.desde_json(sintetico)
    ruido_g = e2_noise.clasificar(ext_g, detector="ghidra")
    ext_n = Extraccion.desde_json(sintetico)
    ruido_n = e2_noise.clasificar(ext_n, detector="ninguno")
    assert ruido_n == {"0x403000"}
    assert ruido_g > ruido_n
    assert "0x402000" in ruido_g
    assert "0x402100" in ruido_g


def test_detector_desconocido_falla(sintetico):
    ext = Extraccion.desde_json(sintetico)
    with pytest.raises(ValueError):
        e2_noise.clasificar(ext, detector="inexistente")


def test_detector_bsim_requiere_coincidencias(sintetico):
    ext = Extraccion.desde_json(sintetico)
    with pytest.raises(ValueError):
        e2_noise.clasificar(ext, detector="bsim")


def test_detector_bsim_marca_las_coincidencias(sintetico):
    ext = Extraccion.desde_json(sintetico)
    bsim_ruido = {"0x402100"}
    ruido = e2_noise.clasificar(ext, detector="bsim", bsim_ruido=bsim_ruido)
    assert "0x402100" in ruido
    assert "0x403000" in ruido
    assert "0x402000" not in ruido
    f = ext.funciones["0x402100"]
    assert f.categoria.value == "libreria"
    assert "BSim" in f.motivo


def test_bsim_mapear_a_ruido_aplica_umbrales():
    from ransomfocus.detect import bsim_runner
    ids = {"0x401000", "0x401100", "0x401200"}
    matches = {
        "0x401000": {"similarity": 0.95, "significance": 50.0},
        "0x401100": {"similarity": 0.60, "significance": 50.0},
        "0x401200": [{"similarity": 0.80, "significance": 5.0}],
        "0x409999": {"similarity": 0.99, "significance": 99.0},
    }
    r = bsim_runner.mapear_a_ruido(matches, ids, umbral_sim=0.7, umbral_sig=10.0)
    assert r == {"0x401000"}
    r2 = bsim_runner.mapear_a_ruido(matches, ids, umbral_sim=0.7, umbral_sig=0.0)
    assert r2 == {"0x401000", "0x401200"}
