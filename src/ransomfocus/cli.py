"""Interfaz de línea de comandos.

Comandos:
  rf extract  <binario>         -> extrae características con Ghidra (Etapa 1)
  rf analyze  <binario>         -> filtro de analizabilidad estática (Etapa 0)
  rf run      <extraccion.json> -> pipeline (Etapas 2-4) + métricas
  rf full     <binario>         -> extract + run en una sola llamada
"""
from __future__ import annotations

import json
import sys
import tomllib
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from . import pipeline
from .extract import ghidra_runner
from .stages import e0_analyzability

app = typer.Typer(add_completion=False, help="ransomfocus - reducción de funciones a revisar")
console = Console()

RAIZ = Path(__file__).resolve().parents[2]       # carpeta del repo
CONFIG = RAIZ / "config" / "config.toml"
CATALOGO = RAIZ / "config" / "catalogo.yaml"


def _cfg() -> dict:
    return tomllib.loads(CONFIG.read_text(encoding="utf-8"))


def _tabla_metricas(m) -> Table:
    t = Table(title="Métricas", show_header=True, header_style="bold")
    t.add_column("Medida")
    t.add_column("Valor", justify="right")
    d = m.como_dict()
    etiquetas = {
        "total": "Funciones totales",
        "conservadas": "Funciones a revisar (F_red)",
        "ruido": "Ruido estructural eliminado",
        "semillas": "Funciones semilla",
        "rr": "Tasa de reducción (RR)",
        "nrr": "Tasa de eliminación de ruido (NRR)",
        "nrr_real": "NRR real (vs verdad de terreno)",
        "bloques_conservados": "Bloques básicos conservados",
        "cobertura_comportamiento": "Cobertura de comportamiento",
        "rfr": "Cobertura de relevantes (RFR)",
        "rfl": "Pérdida de relevantes (RFL)",
        "relevantes_totales": "Relevantes (verdad de terreno)",
        "relevantes_recuperadas": "Relevantes recuperadas por Ghidra",
    }
    for k, etiqueta in etiquetas.items():
        v = d[k]
        t.add_row(etiqueta, "n/d" if v is None else str(v))
    return t


@app.command()
def analyze(binario: str):
    """Etapa 0: ¿el binario admite análisis estático?"""
    cfg = _cfg()
    r = e0_analyzability.evaluar(
        binario,
        entropia_seccion_max=cfg["etapa0"]["entropia_seccion_max"],
        imports_min=cfg["etapa0"]["imports_min"],
    )
    estado = "[green]ANALIZABLE[/green]" if r.analizable else "[red]NO ANALIZABLE[/red]"
    console.print(f"{estado}  entropía_max={r.entropia_max}  imports={r.n_imports}")
    console.print(f"  {r.motivo}")


@app.command()
def extract(binario: str, salida: str = ""):
    """Etapa 1: extrae características con Ghidra headless."""
    cfg = _cfg()
    salida_dir = salida or (RAIZ / cfg["extraccion"]["salida"])
    out = ghidra_runner.extraer(
        binario,
        ghidra_home=cfg["ghidra"]["home"],
        salida_dir=salida_dir,
        timeout_min=cfg["ghidra"]["timeout_min"],
    )
    console.print(f"[green]Extracción escrita en[/green] {out}")


@app.command()
def run(extraccion_json: str, mostrar_funciones: int = 15, map: str = ""):
    """Etapas 2-4 + métricas sobre un JSON de extracción.

    Con --map <archivo.map> usa la verdad de terreno del conjunto controlado
    (código fuente compilado) para calcular RFR, RFL y NRR real.
    """
    cfg = _cfg()
    relevantes = ruido = None
    if map:
        from .refset import controlado
        et = controlado.parsear_map(map)
        relevantes, ruido = et.relevantes, et.ruido
    res = pipeline.ejecutar(
        extraccion_json,
        catalogo_path=CATALOGO,
        k_descendientes=cfg["etapa4"]["k_descendientes"],
        usar_centralidad=cfg["etapa4"]["usar_centralidad"],
        centralidad_top=cfg["etapa4"]["centralidad_top"],
        relevantes_verdaderas=relevantes,
        ruido_verdadero=ruido,
    )
    console.print(_tabla_metricas(res.metricas))
    if mostrar_funciones:
        t = Table(title="Funciones semilla (muestra)", header_style="bold")
        t.add_column("Dirección"); t.add_column("Nombre"); t.add_column("Comportamientos")
        for fid in list(res.semillas)[:mostrar_funciones]:
            f = res.ext.funciones[fid]
            t.add_row(fid, f.name, ", ".join(f.comportamientos))
        console.print(t)


@app.command()
def experimento(manifest: str = "", salida: str = ""):
    """Corre el pipeline sobre un corpus y varias configuraciones.

    Produce CSV, resumen agregado por configuración y la curva
    reducción-conservación. Sin --manifest usa config/corpus_demo.toml.
    """
    from .harness import experimento as exp

    man = Path(manifest) if manifest else (RAIZ / "config" / "corpus_demo.toml")
    out = Path(salida) if salida else (RAIZ / "data" / "resultados")
    out.mkdir(parents=True, exist_ok=True)

    corpus = exp.cargar_corpus(man, RAIZ)
    df = exp.correr(corpus, catalogo_path=CATALOGO)
    agg = exp.agregado(df)

    df.to_csv(out / "experimento.csv", index=False)
    agg.to_csv(out / "experimento_agregado.csv", index=False)
    png = exp.curva_png(agg, out / "curva_reduccion_conservacion.png")

    t = Table(title="Resumen por configuración (media)", header_style="bold")
    for c in agg.columns:
        t.add_column(c, justify="left" if c == "config" else "right")
    for _, r in agg.iterrows():
        t.add_row(*[r["config"] if c == "config" else f"{r[c]:.4f}"
                    for c in agg.columns])
    console.print(t)
    console.print(f"[green]CSV:[/green] {out / 'experimento.csv'}")
    if png:
        console.print(f"[green]Curva:[/green] {png}")


@app.command()
def gui(port: int = 8000, host: str = "127.0.0.1"):
    """Lanza la interfaz web (grafo interactivo + métricas)."""
    from .gui.server import lanzar
    console.print(f"[green]GUI en[/green] http://{host}:{port}  (Ctrl+C para salir)")
    lanzar(host=host, port=port)


@app.command()
def full(binario: str):
    """Etapa 1 + Etapas 2-4 + métricas en una sola llamada."""
    cfg = _cfg()
    salida_dir = RAIZ / cfg["extraccion"]["salida"]
    out = ghidra_runner.extraer(
        binario, ghidra_home=cfg["ghidra"]["home"],
        salida_dir=salida_dir, timeout_min=cfg["ghidra"]["timeout_min"],
    )
    run(str(out))


def main():
    app()


if __name__ == "__main__":
    main()
