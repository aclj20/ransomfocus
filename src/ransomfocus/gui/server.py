"""Servidor de la GUI web (FastAPI).

Sirve la interfaz de Cytoscape y expone el pipeline por una API local. El grafo
se calcula bajo demanda a partir de un JSON de extracción ya existente.
"""
from __future__ import annotations

import tomllib
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from .. import pipeline
from . import elements

RAIZ = Path(__file__).resolve().parents[3]
CONFIG = RAIZ / "config" / "config.toml"
CATALOGO = RAIZ / "config" / "catalogo.yaml"
STATIC = Path(__file__).parent / "static"


def _cfg() -> dict:
    return tomllib.loads(CONFIG.read_text(encoding="utf-8"))


def _dir_extracciones() -> Path:
    return RAIZ / _cfg()["extraccion"]["salida"]


app = FastAPI(title="ransomfocus")


@app.get("/api/samples")
def samples():
    d = _dir_extracciones()
    nombres = sorted(p.stem for p in d.glob("*.json")) if d.exists() else []
    return {"samples": nombres}


@app.get("/api/analyze")
def analyze(sample: str, k: int = 2, ruido: bool = False, centralidad: bool = False):
    d = _dir_extracciones()
    ruta = d / (sample + ".json")
    if not ruta.exists():
        return JSONResponse({"error": "muestra no encontrada: " + sample}, status_code=404)
    res = pipeline.ejecutar(
        ruta,
        catalogo_path=CATALOGO,
        k_descendientes=k,
        usar_centralidad=centralidad,
    )
    return {
        "binario": res.ext.binario.name,
        "elements": elements.construir_elementos(res, incluir_ruido=ruido),
        "revision": elements.lista_revision(res),
        "metricas": res.metricas.como_dict(),
        "colores": elements.COLORES,
    }


# la interfaz estática se monta al final para no tapar /api
app.mount("/", StaticFiles(directory=str(STATIC), html=True), name="static")


def lanzar(host: str = "127.0.0.1", port: int = 8000):
    import uvicorn
    uvicorn.run(app, host=host, port=port)
