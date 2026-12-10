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

RAIZ = Path(__file__).resolve().parents[2]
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


def _evaluar_analizabilidad(binario: str, cfg: dict):
    """Etapa 0 sobre un binario; imprime el veredicto y lo devuelve."""
    r = e0_analyzability.evaluar(
        binario,
        entropia_seccion_max=cfg["etapa0"]["entropia_seccion_max"],
        imports_min=cfg["etapa0"]["imports_min"],
    )
    estado = "[green]ANALIZABLE[/green]" if r.analizable else "[red]NO ANALIZABLE[/red]"
    console.print(f"{estado}  entropía_max={r.entropia_max}  imports={r.n_imports}")
    console.print(f"  {r.motivo}")
    return r


def _compuerta_etapa0(binario: str, cfg: dict, forzar: bool) -> None:
    """Detiene el flujo si la Etapa 0 marca el binario como no analizable,
    salvo que se pase --forzar."""
    r = _evaluar_analizabilidad(binario, cfg)
    if not r.analizable and not forzar:
        console.print("[red]Se detiene:[/red] el binario no admite análisis "
                      "estático fiable (Etapa 0). Use --forzar para continuar igual.")
        raise typer.Exit(code=2)


@app.command()
def analyze(binario: str):
    """Etapa 0: ¿el binario admite análisis estático?"""
    _evaluar_analizabilidad(binario, _cfg())


@app.command()
def extract(binario: str, salida: str = "", forzar: bool = False):
    """Etapa 1: extrae características con Ghidra headless (precede la Etapa 0)."""
    cfg = _cfg()
    _compuerta_etapa0(binario, cfg, forzar)
    salida_dir = salida or (RAIZ / cfg["extraccion"]["salida"])
    out = ghidra_runner.extraer(
        binario,
        ghidra_home=cfg["ghidra"]["home"],
        salida_dir=salida_dir,
        timeout_min=cfg["ghidra"]["timeout_min"],
    )
    console.print(f"[green]Extracción escrita en[/green] {out}")


@app.command()
def run(extraccion_json: str, mostrar_funciones: int = 15, map: str = "",
        etiquetas: str = "", capa: str = "", detector: str = "ghidra",
        bsim: str = ""):
    """Etapas 2-4 + métricas sobre un JSON de extracción.

    Con --map <archivo.map> usa la verdad de terreno del conjunto controlado
    (código fuente compilado). Con --etiquetas <archivo.json> usa la verdad de
    terreno del conjunto realista (etiquetado por el asistente). Con
    --capa <capa.json> suma las capacidades de capa como semillas. Con
    --detector <ghidra|ninguno|bsim> elige el detector de librería (Etapa 2);
    para 'bsim' pase también --bsim <coincidencias.json> (salida de 'rf bsim').
    """
    cfg = _cfg()
    relevantes = ruido = None
    if map:
        from .refset import controlado
        et = controlado.parsear_map(map)
        relevantes, ruido = et.relevantes, et.ruido
    elif etiquetas:
        from .refset import asistente
        relevantes, ruido = asistente.cargar_etiquetas(etiquetas)
    bcfg = cfg.get("bsim", {})
    res = pipeline.ejecutar(
        extraccion_json,
        catalogo_path=CATALOGO,
        k_descendientes=cfg["etapa4"]["k_descendientes"],
        usar_centralidad=cfg["etapa4"]["usar_centralidad"],
        centralidad_top=cfg["etapa4"]["centralidad_top"],
        relevantes_verdaderas=relevantes,
        ruido_verdadero=ruido,
        capa_json=capa or None,
        detector_libreria=detector,
        bsim_json=bsim or None,
        bsim_umbral_sim=bcfg.get("umbral_similitud", 0.7),
        bsim_umbral_sig=bcfg.get("umbral_significancia", 0.0),
        imports_min=cfg.get("etapa0", {}).get("imports_min", 10),
    )
    if not res.metricas.analizable:
        console.print(
            "[bold red]Etapa 0: NO ANALIZABLE[/bold red] — "
            + res.metricas.motivo_analizabilidad
            + " [dim](no se aplican las etapas 2-4)[/dim]")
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


etiquetar_app = typer.Typer(add_completion=False,
                            help="Etiquetado del conjunto realista (humano en el bucle)")
app.add_typer(etiquetar_app, name="etiquetar")


def _leer_reporte(path: str) -> set[str]:
    """Lee un reporte externo: un nombre o dirección de función por línea
    (líneas vacías y que empiezan con # se ignoran)."""
    if not path:
        return set()
    out: set[str] = set()
    for linea in Path(path).read_text(encoding="utf-8", errors="ignore").splitlines():
        s = linea.strip()
        if s and not s.startswith("#"):
            out.add(s)
    return out


@etiquetar_app.command("preparar")
def etiquetar_preparar(extraccion_json: str, salida: str = "",
                       reporte: str = "", indicadores: str = ""):
    """Genera la cola de revisión a partir de una extracción (muestra real)."""
    from .model import Extraccion
    from .refset import asistente

    ext = Extraccion.desde_json(extraccion_json)
    ind_path = indicadores or (RAIZ / "config" / "indicadores_externos.yaml")
    ind = asistente.Indicadores.cargar(ind_path) if Path(ind_path).exists() else None
    cola = asistente.preparar_cola(ext, indicadores=ind, reporte=_leer_reporte(reporte))

    out = Path(salida) if salida else (RAIZ / "data" / "etiquetado" /
                                       (Path(extraccion_json).stem + "_cola.json"))
    asistente.escribir_cola(cola, out)
    meta = cola["meta"]
    console.print(f"[green]Cola escrita en[/green] {out}")
    console.print(f"  en cola: {meta['en_cola']}  ·  auto-ruido: {meta['auto_ruido']}"
                  f"  ·  total: {meta['total_funciones']}")
    console.print("  Edite el campo 'decision' (relevante | ruido) y luego "
                  "'rf etiquetar consolidar'.")


@etiquetar_app.command("consolidar")
def etiquetar_consolidar(cola_json: str, extraccion_json: str = "", salida: str = ""):
    """Convierte la cola revisada en etiquetas (verdad de terreno)."""
    import json as _json

    from .model import Extraccion
    from .refset import asistente

    cola = _json.loads(Path(cola_json).read_text(encoding="utf-8"))
    ext_path = extraccion_json
    if not ext_path:
        base = Path(cola_json).stem.replace("_cola", "")
        ext_path = RAIZ / _cfg()["extraccion"]["salida"] / (base + ".json")
    ext = Extraccion.desde_json(ext_path)
    et = asistente.consolidar(cola, ext)

    out = Path(salida) if salida else Path(cola_json).with_name(
        Path(cola_json).stem.replace("_cola", "") + "_etiquetas.json")
    asistente.guardar_etiquetas(et, cola["meta"].get("binario", ""), out)
    console.print(f"[green]Etiquetas escritas en[/green] {out}")
    console.print(f"  relevantes: {len(et.relevantes)}  ·  ruido: {len(et.ruido)}"
                  f"  ·  sin decidir: {et.sin_decidir}")


@app.command()
def capa(binario: str, salida: str = ""):
    """Ejecuta capa.exe sobre un binario y guarda su salida (detector externo).

    La ruta a capa.exe se toma de config.toml [capa].exe."""
    cfg = _cfg()
    exe = cfg.get("capa", {}).get("exe", "")
    if not exe:
        console.print("[red]capa no configurado[/red]: defina [capa].exe en config.toml")
        raise typer.Exit(code=2)
    from .detect import capa_runner

    out = Path(salida) if salida else (RAIZ / cfg["extraccion"]["salida"] /
                                       (Path(binario).stem + ".capa.json"))
    data = capa_runner.ejecutar(binario, exe, salida=out,
                                timeout_s=cfg.get("capa", {}).get("timeout_s", 300))
    n_reglas = len(data.get("rules", {})) if isinstance(data.get("rules"), dict) else 0
    console.print(f"[green]capa:[/green] {n_reglas} reglas detectadas · salida {out}")


@app.command()
def bsim(binario: str, salida: str = ""):
    """Consulta un binario contra la base BSim y guarda las coincidencias.

    Identifica funciones de librería por emparejamiento difuso (detector de
    Etapa 2 alternativo al de Ghidra). La ruta de la base H2 se toma de la
    sección 'bsim' (db) de config.toml; constrúyala antes con
    scripts/build_bsim_ref.ps1 a partir de binarios de referencia EXTERNOS. La
    salida se usa con 'rf run --detector bsim --bsim <salida>'."""
    cfg = _cfg()
    bcfg = cfg.get("bsim", {})
    db = bcfg.get("db", "")
    if not db:
        console.print("[red]BSim no configurado[/red]: defina [bsim].db en config.toml")
        raise typer.Exit(code=2)
    from .detect import bsim_runner

    out = Path(salida) if salida else (RAIZ / cfg["extraccion"]["salida"] /
                                       (Path(binario).stem + ".bsim.json"))
    try:
        bsim_runner.consultar(
            binario, ghidra_home=cfg["ghidra"]["home"], db=db, salida=out,
            umbral_sim=bcfg.get("umbral_similitud", 0.7),
            umbral_sig=bcfg.get("umbral_significancia", 0.0),
            max_coincidencias=bcfg.get("max_coincidencias", 10),
            timeout_min=bcfg.get("timeout_min", 30),
        )
    except bsim_runner.BaseBSimNoEncontrada as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(code=2)
    matches = bsim_runner.cargar_json(out)
    console.print(f"[green]BSim:[/green] {len(matches)} funciones con coincidencia · salida {out}")


@app.command()
def gui(port: int = 8010, host: str = "127.0.0.1"):
    """Lanza la interfaz web (grafo interactivo + métricas).

    Puerto 8010 por defecto (el 8000 suele estar ocupado por MobSF)."""
    from .gui.server import lanzar
    console.print(f"[green]GUI en[/green] http://{host}:{port}  (Ctrl+C para salir)")
    lanzar(host=host, port=port)


@app.command()
def full(binario: str, forzar: bool = False, capa: bool = False):
    """Etapa 0 + Etapa 1 + Etapas 2-4 + métricas en una sola llamada.

    Con --capa ejecuta capa.exe (ruta en config.toml [capa].exe) como detector
    independiente de comportamiento y suma sus funciones a las semillas.
    """
    cfg = _cfg()
    _compuerta_etapa0(binario, cfg, forzar)
    salida_dir = RAIZ / cfg["extraccion"]["salida"]
    out = ghidra_runner.extraer(
        binario, ghidra_home=cfg["ghidra"]["home"],
        salida_dir=salida_dir, timeout_min=cfg["ghidra"]["timeout_min"],
    )
    capa_json = ""
    if capa:
        from .detect import capa_runner
        exe = cfg.get("capa", {}).get("exe", "")
        if not exe:
            console.print("[yellow]capa no configurado[/yellow] (config.toml [capa].exe); se omite.")
        else:
            capa_out = salida_dir / (Path(binario).stem + ".capa.json")
            capa_runner.ejecutar(binario, exe, salida=capa_out,
                                 timeout_s=cfg.get("capa", {}).get("timeout_s", 300))
            capa_json = str(capa_out)
    run(str(out), capa=capa_json)


def main():
    app()


if __name__ == "__main__":
    main()
