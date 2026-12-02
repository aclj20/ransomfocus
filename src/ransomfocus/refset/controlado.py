"""Conjunto de referencia controlado.

Construye la verdad de terreno a partir del archivo .map que produce el enlazador
de MSVC al compilar código fuente. Las funciones que provienen del objeto del
autor son las funciones relevantes; las que provienen de las bibliotecas
enlazadas (LIBCMT, etc.) son el ruido estructural. Las direcciones del .map
(columna Rva+Base) coinciden con las direcciones absolutas que reporta Ghidra
cuando el binario se carga en su base preferida.

Así se obtienen etiquetas exactas sin intervención manual, porque dependen del
código fuente y no de las señales que usa el método (no hay circularidad).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

_HEX = set("0123456789abcdefABCDEF")

# palabras que parecen llamadas pero no son definiciones de función
_NO_FUNC = {"if", "for", "while", "switch", "return", "sizeof", "do", "else"}
# definición de función en C: al inicio de línea, tipo + nombre + '(' sin ';'
_DEF_RE = re.compile(r"^[A-Za-z_][\w \t\*]*?\b([A-Za-z_]\w*)\s*\([^;{]*\)\s*\{?\s*$",
                     re.MULTILINE)


def nombres_funciones_fuente(paths: list[str | Path]) -> set[str]:
    """Extrae los nombres de las funciones definidas en los archivos fuente.

    Son la verdad de terreno de funciones relevantes del conjunto controlado:
    el código que escribió el autor, no el que incrusta el compilador.
    """
    nombres: set[str] = set()
    for p in paths:
        texto = Path(p).read_text(encoding="utf-8", errors="ignore")
        for m in _DEF_RE.finditer(texto):
            n = m.group(1)
            if n not in _NO_FUNC:
                nombres.add(n)
    return nombres


def _es_hex16(t: str) -> bool:
    return len(t) == 16 and all(c in _HEX for c in t)


@dataclass
class Etiquetas:
    relevantes: set[str] = field(default_factory=set)   # ids "0x..." del autor
    ruido: set[str] = field(default_factory=set)         # ids "0x..." de librería
    nombres: dict[str, str] = field(default_factory=dict)  # id -> símbolo
    objeto_autor: str = ""

    def total(self) -> int:
        return len(self.relevantes) + len(self.ruido)


def parsear_map(
    map_path: str | Path,
    objeto_autor: str = "sample_tool.obj",
    nombres_autor: set[str] | None = None,
) -> Etiquetas:
    """Lee el .map y clasifica cada función como relevante o ruido.

    *objeto_autor* es el nombre del .obj del código del autor (lo que en un caso
    real sería el objeto compilado desde la fuente filtrada de la familia).

    Si se entrega *nombres_autor* (por ejemplo, extraído del código fuente con
    nombres_funciones_fuente), una función solo se cuenta como relevante si
    además su símbolo está en ese conjunto. Así se excluye el código del CRT que
    el compilador incrusta en el objeto del autor, y la verdad de terreno queda
    definida por función fuente, no por archivo objeto.
    """
    et = Etiquetas(objeto_autor=objeto_autor)
    texto = Path(map_path).read_text(encoding="utf-8", errors="ignore")
    for linea in texto.splitlines():
        toks = linea.split()
        if len(toks) < 4 or ":" not in toks[0]:
            continue
        # localizar la columna Rva+Base (16 dígitos hex)
        rva_idx = None
        for i in range(1, len(toks)):
            if _es_hex16(toks[i]):
                rva_idx = i
                break
        if rva_idx is None:
            continue
        despues = toks[rva_idx + 1:]
        if "f" not in despues:       # solo funciones (flag 'f')
            continue
        simbolo = " ".join(toks[1:rva_idx])
        if simbolo.startswith("$"):   # metadatos ($unwind$, etc.)
            continue
        objeto = despues[-1]
        addr = int(toks[rva_idx], 16)
        fid = "0x%x" % addr

        es_autor = objeto == objeto_autor
        if nombres_autor is not None:
            es_autor = es_autor and (simbolo in nombres_autor)

        if es_autor:
            et.relevantes.add(fid)
            et.ruido.discard(fid)
            et.nombres[fid] = simbolo
        else:
            if fid not in et.relevantes:
                et.ruido.add(fid)
                et.nombres.setdefault(fid, simbolo)
    return et
