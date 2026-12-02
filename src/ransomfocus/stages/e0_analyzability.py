"""Etapa 0 - filtro de analizabilidad estática.

Decide si un binario admite análisis estático o si está empaquetado/cifrado y
debe descartarse del flujo. Opera directamente sobre el PE con lief/pefile, antes
de invocar a Ghidra. Los umbrales viven en config.toml y se calibran con el
experimento.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from pathlib import Path

import lief


@dataclass
class Analizabilidad:
    analizable: bool
    entropia_max: float
    n_imports: int
    secciones_alta_entropia: list[str]
    motivo: str


def _entropia(datos: bytes) -> float:
    if not datos:
        return 0.0
    freq = [0] * 256
    for b in datos:
        freq[b] += 1
    n = len(datos)
    h = 0.0
    for c in freq:
        if c:
            p = c / n
            h -= p * math.log2(p)
    return h


def evaluar(
    binario: str | Path,
    entropia_seccion_max: float = 7.2,
    imports_min: int = 10,
) -> Analizabilidad:
    pe = lief.parse(str(binario))
    if pe is None:
        return Analizabilidad(False, 0.0, 0, [], "no se pudo parsear como PE")

    entropia_max = 0.0
    altas: list[str] = []
    for s in pe.sections:
        contenido = bytes(s.content)
        h = _entropia(contenido)
        if h > entropia_max:
            entropia_max = h
        if h > entropia_seccion_max and s.size > 0:
            altas.append(s.name)

    try:
        n_imports = sum(len(lib.entries) for lib in pe.imports)
    except Exception:
        n_imports = 0

    motivos = []
    if altas:
        motivos.append("entropía alta en secciones: " + ", ".join(altas))
    if n_imports < imports_min:
        motivos.append("tabla de importación reducida (%d)" % n_imports)

    analizable = not motivos
    return Analizabilidad(
        analizable=analizable,
        entropia_max=round(entropia_max, 3),
        n_imports=n_imports,
        secciones_alta_entropia=altas,
        motivo="; ".join(motivos) if motivos else "apto para análisis estático",
    )
