"""Pipeline completo y métricas sobre la fixture sintética."""
from ransomfocus import pipeline
from ransomfocus.metrics.metrics import calcular
from ransomfocus.model import Extraccion
from ransomfocus.stages import e2_noise, e3_seeds, e4_prune


def test_pipeline_valores_deterministas(sintetico, catalogo_path):
    res = pipeline.ejecutar(sintetico, catalogo_path=catalogo_path, k_descendientes=2)
    assert res.metricas.total == 8
    assert res.metricas.conservadas == 5
    assert res.metricas.ruido == 3
    assert res.metricas.semillas == 4
    assert res.metricas.rr == 0.375
    assert res.metricas.nrr == 0.375
    assert res.metricas.rfr is None
    assert res.metricas.nrr_real is None


def test_metricas_con_verdad_de_terreno(sintetico, catalogo_path):
    ext = Extraccion.desde_json(sintetico)
    cat = e3_seeds.Catalogo.cargar(catalogo_path)
    ruido = e2_noise.clasificar(ext)
    semillas = e3_seeds.detectar(ext, cat)
    conservadas = e4_prune.podar(ext, ruido, semillas, k_descendientes=2)

    relevantes = {"0x401000", "0x401100", "0x401200", "0x401300", "0x401400"}
    ruido_v = set(ext.funciones) - relevantes

    m = calcular(ext, ruido, semillas, conservadas,
                 comportamientos_catalogo=cat.ids_comportamientos(),
                 relevantes_verdaderas=relevantes, ruido_verdadero=ruido_v)
    assert m.rfr == 1.0
    assert m.rfl == 0.0
    assert m.relevantes_totales == 5
    assert m.relevantes_recuperadas == 5
    assert m.nrr_real == 1.0


def test_rfr_penaliza_relevante_perdida(sintetico, catalogo_path):
    ext = Extraccion.desde_json(sintetico)
    cat = e3_seeds.Catalogo.cargar(catalogo_path)
    ruido = e2_noise.clasificar(ext)
    semillas = e3_seeds.detectar(ext, cat)
    conservadas = e4_prune.podar(ext, ruido, semillas, k_descendientes=2)

    relevantes = {"0x401100", "0x402100"}
    m = calcular(ext, ruido, semillas, conservadas,
                 comportamientos_catalogo=cat.ids_comportamientos(),
                 relevantes_verdaderas=relevantes)
    assert m.rfr == 0.5
    assert m.rfl == 0.5
