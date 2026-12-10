"""Servidor de la GUI web (FastAPI).

Sirve la interfaz de Cytoscape y expone el pipeline por una API local. El grafo
se calcula bajo demanda a partir de un JSON de extracción ya existente.
"""
from __future__ import annotations

import tomllib
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from .. import pipeline
from . import elements

RAIZ = Path(__file__).resolve().parents[3]
CONFIG = RAIZ / "config" / "config.toml"
CATALOGO = RAIZ / "config" / "catalogo.yaml"
MANIFEST = RAIZ / "config" / "corpus_demo.toml"
STATIC = Path(__file__).parent / "static"


def _cfg() -> dict:
    return tomllib.loads(CONFIG.read_text(encoding="utf-8"))


def _refset(sample: str) -> dict:
    """Verdad de terreno y nombres del .map para una muestra, si el manifiesto
    la describe como conjunto controlado. Vacío para muestras reales (sin .map)."""
    vacio = {"relevantes": None, "ruido": None, "nombres": {}}
    if not MANIFEST.exists():
        return vacio
    from ..refset import controlado
    data = tomllib.loads(MANIFEST.read_text(encoding="utf-8"))
    for m in data.get("muestra", []):
        if m.get("nombre") != sample or "map" not in m:
            continue
        fuentes = [RAIZ / f for f in m.get("fuentes", [])]
        nombres_autor = controlado.nombres_funciones_fuente(fuentes) if fuentes else None
        et = controlado.parsear_map(RAIZ / m["map"], nombres_autor=nombres_autor)
        nombres = {fid: et.nombres[fid] for fid in et.relevantes if fid in et.nombres}
        return {"relevantes": et.relevantes, "ruido": et.ruido, "nombres": nombres}
    return vacio


def _dir_extracciones() -> Path:
    return RAIZ / _cfg()["extraccion"]["salida"]


app = FastAPI(title="ransomfocus")


@app.middleware("http")
async def sin_cache(request: Request, call_next):
    """Evita que el navegador sirva una versión antigua de la interfaz."""
    resp = await call_next(request)
    resp.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    return resp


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
    try:
        rs = _refset(sample)
        res = pipeline.ejecutar(
            ruta,
            catalogo_path=CATALOGO,
            k_descendientes=k,
            usar_centralidad=centralidad,
            relevantes_verdaderas=rs["relevantes"],
            ruido_verdadero=rs["ruido"],
        )
    except Exception as e:
        return JSONResponse(
            {"error": "fallo al analizar %s: %s" % (sample, e)}, status_code=500)
    nombres = rs["nombres"]
    return {
        "binario": res.ext.binario.name,
        "entry": res.ext.binario.entry_point,
        "elements": elements.construir_elementos(res, incluir_ruido=ruido, nombres=nombres),
        "raices": elements.raices(res, incluir_ruido=ruido, preferidos=rs["relevantes"]),
        "revision": elements.lista_revision(res, nombres=nombres),
        "metricas": res.metricas.como_dict(),
        "colores": elements.COLORES,
    }


@app.get("/api/funcion")
def funcion(sample: str, id: str, k: int = 2, centralidad: bool = False):
    """Vista de análisis de una función: desensamblado (CFG estilo IDA),
    comportamientos anotados y sus llamadas. Se pide al hacer clic en el grafo."""
    d = _dir_extracciones()
    ruta = d / (sample + ".json")
    if not ruta.exists():
        return JSONResponse({"error": "muestra no encontrada: " + sample}, status_code=404)
    try:
        rs = _refset(sample)
        res = pipeline.ejecutar(
            ruta,
            catalogo_path=CATALOGO,
            k_descendientes=k,
            usar_centralidad=centralidad,
            relevantes_verdaderas=rs["relevantes"],
            ruido_verdadero=rs["ruido"],
        )
        from ..stages import e3_seeds
        cat = e3_seeds.Catalogo.cargar(CATALOGO)
    except Exception as e:
        return JSONResponse(
            {"error": "fallo al analizar %s: %s" % (sample, e)}, status_code=500)
    det = elements.detalle_funcion(res, id, cat, nombres=rs["nombres"])
    if "error" in det:
        return JSONResponse(det, status_code=404)
    return det


app.mount("/", StaticFiles(directory=str(STATIC), html=True), name="static")


def lanzar(host: str = "127.0.0.1", port: int = 8010):
    import uvicorn
    uvicorn.run(app, host=host, port=port)
