"""Asistente de etiquetado del conjunto realista (humano en el bucle)."""
from ransomfocus.model import Extraccion
from ransomfocus.refset import asistente


def test_indicadores_normaliza_api(indicadores_path):
    ind = asistente.Indicadores.cargar(indicadores_path)
    assert asistente._norm_api("KERNEL32.DLL::FindFirstFileExW") == "findfirstfileex"
    assert "cryptencrypt" in ind.por_api


def test_preparar_cola_separa_candidatas_y_ruido(sintetico, indicadores_path):
    ext = Extraccion.desde_json(sintetico)
    ind = asistente.Indicadores.cargar(indicadores_path)
    cola = asistente.preparar_cola(ext, indicadores=ind)
    assert cola["meta"]["en_cola"] == 4
    assert cola["meta"]["auto_ruido"] == 4
    ids = {e["id"] for e in cola["funciones"]}
    assert ids == {"0x401100", "0x401200", "0x401300", "0x401400"}
    cripto = next(e for e in cola["funciones"] if e["id"] == "0x401100")
    assert any("cifrado" in h for h in cripto["indicadores_externos"])
    assert cripto["decision"] == ""


def test_reporte_externo_marca_relevante(sintetico):
    ext = Extraccion.desde_json(sintetico)
    cola = asistente.preparar_cola(ext, reporte={"0x401200"})
    e = next(e for e in cola["funciones"] if e["id"] == "0x401200")
    assert e["en_reporte"] is True
    assert e["sugerencia"] == "relevante"


def test_consolidar_y_cargar_etiquetas(sintetico, tmp_path):
    ext = Extraccion.desde_json(sintetico)
    cola = asistente.preparar_cola(ext)
    for e in cola["funciones"]:
        e["decision"] = "relevante" if e["id"] == "0x401100" else "ruido"

    et = asistente.consolidar(cola, ext)
    assert et.relevantes == {"0x401100"}
    assert "0x401100" not in et.ruido
    assert et.total() == ext.total_funciones()

    destino = tmp_path / "etq.json"
    asistente.guardar_etiquetas(et, ext.binario.name, destino)
    rel, rui = asistente.cargar_etiquetas(destino)
    assert rel == {"0x401100"}
    assert rui == et.ruido


def test_consolidar_sin_decidir_cuenta_como_ruido(sintetico):
    ext = Extraccion.desde_json(sintetico)
    cola = asistente.preparar_cola(ext)
    et = asistente.consolidar(cola, ext)
    assert et.relevantes == set()
    assert et.ruido == set(ext.funciones)
    assert et.sin_decidir == cola["meta"]["en_cola"]
