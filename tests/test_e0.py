"""Etapa 0: cálculo de entropía (base del detector de empaquetado)."""
import math

from ransomfocus.stages.e0_analyzability import _entropia


def test_entropia_maxima_con_todos_los_bytes():
    datos = bytes(range(256))
    assert math.isclose(_entropia(datos), 8.0, abs_tol=1e-9)


def test_entropia_nula_con_bytes_constantes():
    assert _entropia(b"\x00" * 1000) == 0.0


def test_entropia_vacia():
    assert _entropia(b"") == 0.0


def test_seccion_cifrada_supera_umbral_por_defecto():
    datos = bytes(range(256)) * 16
    assert _entropia(datos) > 7.2
