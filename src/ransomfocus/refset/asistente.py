"""Asistente de etiquetado del conjunto realista (RanDS).

Construye la verdad de terreno (funciones *relevantes* frente a *ruido*) de una
muestra real con un humano en el bucle, SIN usar las señales del propio método
(catálogo de comportamientos, semillas, poda). Esto evita la circularidad que
inflaría artificialmente RFR y RFL: la verdad de terreno no puede derivarse de
lo mismo que se está evaluando.

Flujo de trabajo
----------------
1. ``preparar_cola(ext, indicadores, reporte)`` arma una *cola de revisión*: por
   cada función candidata reúne EVIDENCIA factual e independiente del método:
     - imports crudos (tabla de importación del binario),
     - strings de la función,
     - tamaño (bloques básicos),
     - si Ghidra la identificó como librería (FLIRT/FunctionID/thunk),
     - coincidencias con un reporte externo aportado por el analista.
   Añade una ``sugerencia`` de triage a partir de la lista EXTERNA de
   indicadores (ATT&CK), usada solo para ORDENAR la cola. Las funciones de
   librería o sin imports ni strings se consideran ruido por defecto (fuera de
   la cola), para no saturar al analista; quedan registradas como ``auto_ruido``.

2. El analista edita el campo ``decision`` de cada entrada: ``relevante`` o
   ``ruido`` (vacío = aún sin decidir, se trata como ruido al consolidar).

3. ``consolidar(cola, ext)`` produce las etiquetas finales: *relevantes* son las
   marcadas por el humano; *ruido* es todo lo demás del binario. El formato es
   compatible con ``pipeline.ejecutar(relevantes_verdaderas=, ruido_verdadero=)``.

La cola y las etiquetas se guardan en JSON (robusto frente a strings arbitrarios
de malware). Cada decisión queda con su evidencia, de modo que el etiquetado es
auditable y defendible en la tesis.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from ..model import Extraccion, Funcion

_MAX_STRINGS = 12


@dataclass
class Indicadores:
    por_api: dict[str, str] = field(default_factory=dict)
    cadenas: list[tuple[str, str]] = field(default_factory=list)

    @classmethod
    def cargar(cls, path: str | Path) -> "Indicadores":
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        ind = cls()
        for cat in data.get("categorias", []):
            etiqueta = "%s (%s)" % (cat.get("id", "?"), cat.get("attack", ""))
            for api in cat.get("apis", []) or []:
                ind.por_api[_norm_api(api)] = etiqueta
            for c in cat.get("cadenas", []) or []:
                ind.cadenas.append((c.lower(), etiqueta))
        return ind


def _norm_api(nombre: str) -> str:
    """Normaliza un nombre de API: solo la parte tras '::', en minúsculas y sin
    el sufijo ANSI/Unicode (A/W)."""
    api = nombre.split("::")[-1].strip().lower()
    if api.endswith(("a", "w")) and len(api) > 1:
        api = api[:-1]
    return api


def _coincidencias(f: Funcion, ind: Indicadores) -> list[str]:
    """Indicadores externos que toca la función (por API importada o string)."""
    hits: list[str] = []
    for imp in f.imported_calls:
        etiqueta = ind.por_api.get(_norm_api(imp))
        if etiqueta and etiqueta not in hits:
            hits.append(etiqueta)
    texto = " ".join(f.strings).lower()
    for substr, etiqueta in ind.cadenas:
        if substr in texto and etiqueta not in hits:
            hits.append(etiqueta)
    return hits


def _es_libreria_ghidra(f: Funcion) -> bool:
    """Identificación de librería INDEPENDIENTE del catálogo del método:
    se apoya en la identificación propia de Ghidra (FLIRT/FunctionID/thunk)."""
    if f.is_thunk or f.is_external:
        return True
    return f.nombrada and f.source_type in ("IMPORTED", "LIBRARY")


def _candidata(f: Funcion) -> bool:
    """Entra a la cola si tiene algo que un analista miraría."""
    return bool(f.imported_calls) or bool(f.strings)


def preparar_cola(
    ext: Extraccion,
    indicadores: Indicadores | None = None,
    reporte: set[str] | None = None,
) -> dict:
    """Arma la estructura de la cola de revisión (dict serializable a JSON).

    *reporte* es un conjunto opcional de nombres o direcciones de funciones que
    una fuente externa (informe de la familia, writeup, traza dinámica) señala
    como relevantes; marca ``en_reporte`` y empuja la sugerencia a 'relevante'.
    """
    reporte = reporte or set()
    entradas, auto_ruido = [], []

    for fid, f in ext.funciones.items():
        en_reporte = f.id in reporte or (f.nombrada and f.name in reporte)
        lib = _es_libreria_ghidra(f)
        if not en_reporte and (lib or not _candidata(f)):
            auto_ruido.append(fid)
            continue

        hits = _coincidencias(f, indicadores) if indicadores else []
        sugerencia = "relevante" if en_reporte else "revisar"
        entradas.append({
            "id": fid,
            "nombre": f.name,
            "bloques": f.block_count,
            "imports": list(f.imported_calls),
            "strings": list(f.strings)[:_MAX_STRINGS],
            "libreria_ghidra": lib,
            "indicadores_externos": hits,
            "en_reporte": en_reporte,
            "sugerencia": sugerencia,
            "decision": "",
        })

    entradas.sort(key=lambda e: (e["en_reporte"], len(e["indicadores_externos"]),
                                 e["bloques"]), reverse=True)

    return {
        "meta": {
            "binario": ext.binario.name,
            "sha256": ext.binario.sha256,
            "total_funciones": ext.total_funciones(),
            "en_cola": len(entradas),
            "auto_ruido": len(auto_ruido),
            "instrucciones": ("Edite 'decision' en cada función: relevante | ruido. "
                              "Vacío se trata como ruido. La sugerencia es solo triage."),
        },
        "auto_ruido_ids": auto_ruido,
        "funciones": entradas,
    }


def escribir_cola(cola: dict, salida: str | Path) -> Path:
    salida = Path(salida)
    salida.parent.mkdir(parents=True, exist_ok=True)
    salida.write_text(json.dumps(cola, indent=2, ensure_ascii=False),
                      encoding="utf-8")
    return salida


@dataclass
class Etiquetas:
    relevantes: set[str] = field(default_factory=set)
    ruido: set[str] = field(default_factory=set)
    sin_decidir: int = 0

    def total(self) -> int:
        return len(self.relevantes) + len(self.ruido)


def consolidar(cola: dict, ext: Extraccion) -> Etiquetas:
    """Convierte la cola revisada en etiquetas. Relevantes = lo marcado por el
    humano como 'relevante'; ruido = todo lo demás del binario."""
    et = Etiquetas()
    for e in cola.get("funciones", []):
        d = (e.get("decision") or "").strip().lower()
        if d in ("relevante", "relevant", "r", "si", "sí", "1"):
            et.relevantes.add(e["id"])
        elif d in ("", "revisar"):
            et.sin_decidir += 1
    et.ruido = set(ext.funciones) - et.relevantes
    return et


def guardar_etiquetas(et: Etiquetas, binario: str, salida: str | Path) -> Path:
    salida = Path(salida)
    salida.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "binario": binario,
        "relevantes": sorted(et.relevantes),
        "ruido": sorted(et.ruido),
        "sin_decidir": et.sin_decidir,
    }
    salida.write_text(json.dumps(payload, indent=2, ensure_ascii=False),
                      encoding="utf-8")
    return salida


def cargar_etiquetas(path: str | Path) -> tuple[set[str], set[str]]:
    """Lee un archivo de etiquetas y devuelve (relevantes, ruido)."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return set(data.get("relevantes", [])), set(data.get("ruido", []))
