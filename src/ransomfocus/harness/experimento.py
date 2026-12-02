"""Harness de experimentos.

Corre el pipeline sobre un corpus de binarios y un conjunto de configuraciones
(los puntos de operación del método), y produce:

  - una tabla (CSV) con una fila por muestra y configuración,
  - un resumen agregado por configuración (media de las métricas),
  - la curva reducción-conservación (RR frente a RFR) para elegir el punto de
    operación.

El corpus se describe en un manifiesto TOML. Cada muestra referencia su JSON de
extracción y, si existe conjunto de referencia, su .map y sus archivos fuente
(para fijar la verdad de terreno por función fuente).
"""
from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path

import pandas as pd

from .. import pipeline
from ..refset import controlado


@dataclass
class Config:
    nombre: str
    k_descendientes: int
    usar_centralidad: bool = False
    centralidad_top: float = 0.02


# Puntos de operación: de más agresivo (poca poda de contexto) a más conservador.
CONFIGS_POR_DEFECTO = [
    Config("E0 contexto mínimo", k_descendientes=0),
    Config("E1 contexto k=1", k_descendientes=1),
    Config("E2 contexto k=2", k_descendientes=2),
    Config("E3 k=2 + centralidad", k_descendientes=2, usar_centralidad=True),
]


def cargar_corpus(manifest: str | Path, raiz: Path) -> list[dict]:
    data = tomllib.loads(Path(manifest).read_text(encoding="utf-8"))
    corpus = []
    for m in data.get("muestra", []):
        entrada = {
            "nombre": m["nombre"],
            "extraccion": raiz / m["extraccion"],
            "relevantes": None,
            "ruido": None,
        }
        if "map" in m:
            fuentes = [raiz / f for f in m.get("fuentes", [])]
            nombres = controlado.nombres_funciones_fuente(fuentes) if fuentes else None
            et = controlado.parsear_map(raiz / m["map"], nombres_autor=nombres)
            entrada["relevantes"] = et.relevantes
            entrada["ruido"] = et.ruido
        corpus.append(entrada)
    return corpus


def correr(
    corpus: list[dict],
    catalogo_path: str | Path,
    configs: list[Config] | None = None,
) -> pd.DataFrame:
    configs = configs or CONFIGS_POR_DEFECTO
    filas = []
    for m in corpus:
        for cfg in configs:
            res = pipeline.ejecutar(
                m["extraccion"],
                catalogo_path=catalogo_path,
                k_descendientes=cfg.k_descendientes,
                usar_centralidad=cfg.usar_centralidad,
                centralidad_top=cfg.centralidad_top,
                relevantes_verdaderas=m["relevantes"],
                ruido_verdadero=m["ruido"],
            )
            d = res.metricas.como_dict()
            d["muestra"] = m["nombre"]
            d["config"] = cfg.nombre
            filas.append(d)
    cols = ["muestra", "config", "total", "conservadas", "semillas",
            "rr", "nrr", "nrr_real", "rfr", "rfl",
            "cobertura_comportamiento", "relevantes_totales",
            "relevantes_recuperadas", "bloques_conservados"]
    df = pd.DataFrame(filas)
    return df[[c for c in cols if c in df.columns]]


def agregado(df: pd.DataFrame) -> pd.DataFrame:
    num = ["rr", "nrr", "nrr_real", "rfr", "rfl", "cobertura_comportamiento"]
    num = [c for c in num if c in df.columns]
    return df.groupby("config", sort=False)[num].mean().reset_index()


def curva_png(agg: pd.DataFrame, salida: str | Path) -> Path | None:
    """Dibuja la curva reducción (RR) frente a conservación (RFR)."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception:
        return None
    if "rfr" not in agg.columns or agg["rfr"].isna().all():
        return None
    fig, ax = plt.subplots(figsize=(6, 4.2))
    ax.plot(agg["rr"], agg["rfr"], "o-", color="#1f77b4")
    for _, r in agg.iterrows():
        ax.annotate(r["config"], (r["rr"], r["rfr"]),
                    textcoords="offset points", xytext=(6, 6), fontsize=8)
    ax.set_xlabel("Tasa de reducción (RR)")
    ax.set_ylabel("Cobertura de relevantes (RFR)")
    ax.set_title("Curva reducción-conservación")
    ax.grid(True, alpha=0.3)
    fig.tight_layout()
    salida = Path(salida)
    salida.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(salida, dpi=150)
    plt.close(fig)
    return salida
