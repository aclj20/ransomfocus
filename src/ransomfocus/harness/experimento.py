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
    detector_libreria: str = "ghidra"
    bsim_umbral_sim: float = 0.7
    bsim_umbral_sig: float = 0.0


CONFIGS_POR_DEFECTO = [
    Config("E3 clausura k=0", k_descendientes=0),
    Config("E3 clausura k=1", k_descendientes=1),
    Config("E3 clausura k=2", k_descendientes=2),
    Config("E3 clausura k=3", k_descendientes=3),
    Config("E3 clausura k=2 + P5", k_descendientes=2, usar_centralidad=True),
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
            "bsim_json": raiz / m["bsim"] if "bsim" in m else None,
        }
        if "map" in m:
            fuentes = [raiz / f for f in m.get("fuentes", [])]
            nombres = controlado.nombres_funciones_fuente(fuentes) if fuentes else None
            objeto = m.get("objeto")
            if not objeto and m.get("fuentes"):
                objeto = Path(m["fuentes"][0]).stem + ".obj"
            kwargs = {"nombres_autor": nombres}
            if objeto:
                kwargs["objeto_autor"] = objeto
            et = controlado.parsear_map(raiz / m["map"], **kwargs)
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
                detector_libreria=cfg.detector_libreria,
                bsim_json=m.get("bsim_json"),
                bsim_umbral_sim=cfg.bsim_umbral_sim,
                bsim_umbral_sig=cfg.bsim_umbral_sig,
            )
            d = res.metricas.como_dict()
            d["muestra"] = m["nombre"]
            d["config"] = cfg.nombre
            for etapa, seg in res.tiempos.items():
                d["t_" + etapa] = seg
            filas.append(d)
    cols = ["muestra", "config", "total", "conservadas", "semillas",
            "rr", "nrr", "nrr_real", "rfr", "rfl",
            "cobertura_comportamiento", "relevantes_totales",
            "relevantes_recuperadas", "bloques_conservados",
            "fragmentacion_grafo",
            "t_e2_ruido", "t_e3_semillas", "t_e4_poda", "t_metricas", "t_total"]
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
