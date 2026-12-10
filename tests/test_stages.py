"""Etapas 2 (ruido), 3 (semillas) y 4 (poda) sobre la fixture sintética."""
from ransomfocus.model import Categoria, Extraccion
from ransomfocus.stages import e2_noise, e3_seeds, e4_prune


def _cargar(sintetico, catalogo_path):
    ext = Extraccion.desde_json(sintetico)
    cat = e3_seeds.Catalogo.cargar(catalogo_path)
    return ext, cat


def test_e2_marca_ruido_estructural(sintetico, catalogo_path):
    ext, _ = _cargar(sintetico, catalogo_path)
    ruido = e2_noise.clasificar(ext)
    assert {"0x402000", "0x402100", "0x403000"} <= ruido
    assert "0x401100" not in ruido


def test_e3_detecta_semillas(sintetico, catalogo_path):
    ext, cat = _cargar(sintetico, catalogo_path)
    semillas = e3_seeds.detectar(ext, cat)
    assert semillas == {"0x401100", "0x401200", "0x401300", "0x401400"}
    assert "cifrado_sistema" in ext.funciones["0x401100"].comportamientos
    assert "borrado_instantaneas" in ext.funciones["0x401300"].comportamientos


def test_e4_poda_conserva_semillas_y_contexto(sintetico, catalogo_path):
    ext, cat = _cargar(sintetico, catalogo_path)
    ruido = e2_noise.clasificar(ext)
    semillas = e3_seeds.detectar(ext, cat)
    conservadas = e4_prune.podar(ext, ruido, semillas, k_descendientes=2)
    assert semillas <= conservadas
    assert "0x401000" in conservadas
    assert not (conservadas & ruido)
    assert ext.funciones["0x401000"].categoria == Categoria.RELEVANTE
