"""Modelo de datos del método.

Carga el JSON que produce el guion de extracción de Ghidra (Etapa 1) y lo
expone como objetos de Python, junto con el grafo de llamadas en networkx sobre
el que operan las etapas siguientes.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

import networkx as nx


class Categoria(str, Enum):
    """Clasificación de una función según el método."""

    DESCONOCIDA = "desconocida"      # aún sin clasificar
    LIBRERIA = "libreria"            # Etapa 2: ruido estructural
    RUNTIME = "runtime"              # Etapa 2: entorno de ejecución del lenguaje
    COMPILADOR = "compilador"        # Etapa 2: código generado por el compilador
    THUNK = "thunk"                  # Etapa 2: thunk / salto a importación
    SEMILLA = "semilla"              # Etapa 3: función semilla
    RELEVANTE = "relevante"          # Etapa 4: conservada por la poda
    RUIDO = "ruido"                  # descartada (sinónimo operativo de no relevante)


@dataclass
class Funcion:
    id: str                          # dirección de entrada, "0x...."
    name: str
    entry: str
    size: int                        # tamaño del cuerpo en bytes
    instr_count: int
    block_count: int
    is_thunk: bool = False
    is_external: bool = False
    source_type: str = "DEFAULT"     # DEFAULT / ANALYSIS / IMPORTED / USER_DEFINED
    namespace: str = ""
    imported_calls: list[str] = field(default_factory=list)   # "LIB::API"
    strings: list[str] = field(default_factory=list)
    # campos que rellenan las etapas:
    categoria: Categoria = Categoria.DESCONOCIDA
    comportamientos: list[str] = field(default_factory=list)  # ids del catálogo
    motivo: str = ""                 # trazabilidad: por qué se marcó así

    @property
    def nombrada(self) -> bool:
        """Verdadero si Ghidra le dio un nombre real (no FUN_xxxx)."""
        return not self.name.startswith(("FUN_", "SUB_", "thunk_FUN_"))


@dataclass
class Binario:
    name: str
    sha256: str | None
    format: str
    arch: str
    image_base: str | None
    entry_point: str | None
    function_count: int = 0


@dataclass
class Extraccion:
    binario: Binario
    funciones: dict[str, Funcion]            # id -> Funcion
    edges: list[tuple[str, str]]             # (caller_id, callee_id) internos
    imports: list[dict]
    strings: list[dict]

    # ---------- carga ----------
    @classmethod
    def desde_json(cls, path: str | Path) -> "Extraccion":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        b = data["binary"]
        binario = Binario(
            name=b.get("name", ""),
            sha256=b.get("sha256"),
            format=b.get("format", ""),
            arch=b.get("arch", ""),
            image_base=b.get("image_base"),
            entry_point=b.get("entry_point"),
            function_count=b.get("function_count", 0),
        )
        funciones: dict[str, Funcion] = {}
        for fd in data["functions"]:
            funciones[fd["id"]] = Funcion(
                id=fd["id"],
                name=fd.get("name", ""),
                entry=fd.get("entry", fd["id"]),
                size=fd.get("size", 0),
                instr_count=fd.get("instr_count", 0),
                block_count=fd.get("block_count", 0),
                is_thunk=fd.get("is_thunk", False),
                is_external=fd.get("is_external", False),
                source_type=fd.get("source_type", "DEFAULT"),
                namespace=fd.get("namespace", ""),
                imported_calls=fd.get("imported_calls", []),
                strings=fd.get("strings", []),
            )
        edges = [(e[0], e[1]) for e in data.get("edges", [])]
        return cls(
            binario=binario,
            funciones=funciones,
            edges=edges,
            imports=data.get("imports", []),
            strings=data.get("strings", []),
        )

    # ---------- grafo ----------
    def grafo(self) -> nx.DiGraph:
        """Grafo de llamadas dirigido: arista caller -> callee."""
        g = nx.DiGraph()
        for fid, f in self.funciones.items():
            g.add_node(fid, funcion=f)
        for a, b in self.edges:
            if a in self.funciones and b in self.funciones:
                g.add_edge(a, b)
        return g

    def total_funciones(self) -> int:
        return len(self.funciones)
