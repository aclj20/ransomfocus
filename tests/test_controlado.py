"""Conjunto de referencia controlado: nombres de fuente y parseo del .map."""
from ransomfocus.refset import controlado


def test_nombres_funciones_fuente(mock_c):
    nombres = controlado.nombres_funciones_fuente([mock_c])
    assert nombres == {"to_hex", "hash_file", "process_file",
                       "read_config_registry", "write_index",
                       "scan_directory", "wmain"}


def test_parsear_map_por_funcion_fuente(mini_map):
    et = controlado.parsear_map(mini_map, nombres_autor={"scan_directory", "hash_file"})
    assert et.relevantes == {"0x140001000", "0x140001200"}
    assert "0x140001400" in et.ruido
    assert "0x140002000" in et.ruido
    assert et.nombres["0x140001000"] == "scan_directory"


def test_parsear_map_por_objeto(mini_map):
    et = controlado.parsear_map(mini_map)
    assert et.relevantes == {"0x140001000", "0x140001200", "0x140001400"}
    assert "0x140002100" not in et.relevantes
    assert "0x140002100" not in et.ruido
    assert "0x140002200" not in et.ruido
