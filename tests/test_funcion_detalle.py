"""Vista de análisis de una función (CFG + desensamblado estilo IDA)."""
from ransomfocus import pipeline
from ransomfocus.gui import elements
from ransomfocus.stages import e3_seeds


def _resultado(sintetico, catalogo_path):
    return pipeline.ejecutar(sintetico, catalogo_path=catalogo_path, k_descendientes=2)


def test_detalle_incluye_bloques_y_cfg(sintetico, catalogo_path):
    res = _resultado(sintetico, catalogo_path)
    cat = e3_seeds.Catalogo.cargar(catalogo_path)
    det = elements.detalle_funcion(res, "0x401100", cat)
    assert det["disponible"] is True
    assert [b["id"] for b in det["bloques"]] == ["0x401100", "0x401106", "0x401140"]
    tipos = {f["type"] for b in det["bloques"] for f in b["flows"]}
    assert "CONDITIONAL_JUMP" in tipos and "FALL_THROUGH" in tipos


def test_detalle_anota_comportamiento_en_la_llamada(sintetico, catalogo_path):
    res = _resultado(sintetico, catalogo_path)
    cat = e3_seeds.Catalogo.cargar(catalogo_path)
    det = elements.detalle_funcion(res, "0x401100", cat)
    anotadas = [ins for b in det["bloques"] for ins in b["instr"] if ins["comportamiento"]]
    assert len(anotadas) == 1
    assert anotadas[0]["call"] == "ADVAPI32.dll::CryptEncrypt"
    assert anotadas[0]["comportamiento"]


def test_detalle_colorea_bloques_por_triaje(sintetico, catalogo_path):
    res = _resultado(sintetico, catalogo_path)
    cat = e3_seeds.Catalogo.cargar(catalogo_path)
    det = elements.detalle_funcion(res, "0x401100", cat)
    por_id = {b["id"]: b["clase"] for b in det["bloques"]}
    assert por_id["0x401106"] == elements.CLASE_MALICIOSO
    assert por_id["0x401100"] == elements.CLASE_BENIGNO
    assert por_id["0x401140"] == elements.CLASE_BENIGNO


def test_detalle_lista_llamadas(sintetico, catalogo_path):
    res = _resultado(sintetico, catalogo_path)
    cat = e3_seeds.Catalogo.cargar(catalogo_path)
    det = elements.detalle_funcion(res, "0x401100", cat)
    assert "0x401000" in [x["id"] for x in det["llamadas"]["por"]]
    assert "0x401400" in [x["id"] for x in det["llamadas"]["a"]]


def test_detalle_funcion_inexistente(sintetico, catalogo_path):
    res = _resultado(sintetico, catalogo_path)
    cat = e3_seeds.Catalogo.cargar(catalogo_path)
    det = elements.detalle_funcion(res, "0xdeadbeef", cat)
    assert "error" in det


def test_detalle_sin_desensamblado_marca_no_disponible(sintetico, catalogo_path):
    res = _resultado(sintetico, catalogo_path)
    cat = e3_seeds.Catalogo.cargar(catalogo_path)
    det = elements.detalle_funcion(res, "0x401200", cat)
    assert det["disponible"] is False
    assert det["bloques"] == []
