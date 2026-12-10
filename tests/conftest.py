"""Fixtures compartidas: rutas a la raíz del repo y a los recursos de prueba."""
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "fixtures"


@pytest.fixture
def raiz() -> Path:
    return RAIZ


@pytest.fixture
def catalogo_path() -> Path:
    return RAIZ / "config" / "catalogo.yaml"


@pytest.fixture
def indicadores_path() -> Path:
    return RAIZ / "config" / "indicadores_externos.yaml"


@pytest.fixture
def sintetico() -> Path:
    return FIXTURES / "sintetico.json"


@pytest.fixture
def mini_map() -> Path:
    return FIXTURES / "mini.map"


@pytest.fixture
def mock_c() -> Path:
    return FIXTURES / "mock" / "sample_tool.c"
