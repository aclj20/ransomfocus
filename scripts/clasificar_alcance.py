#!/usr/bin/env python3
"""Clasifica cada JSON de extraccion por ALCANCE del metodo.

El metodo opera sobre PE nativo x86. Los ejecutables .NET (managed) quedan
FUERA DE ALCANCE: Ghidra (sin modulo .NET) solo ve el arranque del CLR
(import unico MSCOREE.DLL::_CorExeMain), no el IL/MSIL, de modo que el
detector de comportamiento no puede anclar semillas y la poda es vacua.

Clasifica en tres categorias:
  - managed : binario .NET (fuera de alcance) -> se excluye de las metricas
  - corrupto: JSON que no parsea (truncado) -> hay que re-extraer
  - nativo  : PE nativo analizable -> conjunto USABLE para calibrar

Uso:
  python scripts/clasificar_alcance.py <dir_json> [--manifest salida.txt]

Escribe (opcional) un manifiesto con las rutas de los JSON USABLES (nativos),
una por linea, para alimentar la calibracion solo con muestras en alcance.
"""
import argparse
import glob
import json
import os
import sys


def es_managed(binario, imports):
    """True si el binario es .NET/managed PURO (fuera de alcance).

    Un ensamblado .NET puro tiene la tabla de importacion reducida al arranque
    del CLR (MSCOREE.DLL::_CorExeMain / _CorDllMain) y practicamente ninguna
    API nativa. Un PE nativo que solo *referencia* mscoree.dll (p. ej. una app
    C++ que hospeda el CLR) mantiene decenas de imports nativos y SI esta en
    alcance, asi que no basta con que MSCOREE aparezca: exigimos que domine.
    """
    tiene_mscoree = any((imp.get("library") or "").upper() == "MSCOREE.DLL"
                        for imp in imports)
    return tiene_mscoree and len(imports) <= 2


def clasificar(path):
    try:
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
    except Exception as e:
        return "corrupto", {"error": str(e)}
    binario = d.get("binary", {})
    imports = d.get("imports", [])
    funcs = d.get("functions", [])
    info = {
        "funcs": len(funcs),
        "imports": len(imports),
        "strings": len(d.get("strings", [])),
        "sha256": binario.get("sha256"),
    }
    if es_managed(binario, imports):
        return "managed", info
    return "nativo", info


def familia(path):
    base = os.path.basename(path)
    partes = base.split("_")
    return partes[1] if len(partes) > 1 else "?"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir_json")
    ap.add_argument("--manifest", default=None,
                    help="archivo donde escribir las rutas de los JSON usables (nativos)")
    ap.add_argument("--patron", default="*.json")
    args = ap.parse_args()

    rutas = sorted(glob.glob(os.path.join(args.dir_json, args.patron)))
    rutas = [r for r in rutas if not os.path.basename(r).startswith("_")
             and os.path.basename(r) != "sample_tool.json"
             and not os.path.basename(r).endswith("_bsim.json")]

    cat = {"nativo": [], "managed": [], "corrupto": []}
    por_fam = {}
    for r in rutas:
        clase, info = clasificar(r)
        cat[clase].append((r, info))
        fam = familia(r)
        por_fam.setdefault(fam, {"nativo": 0, "managed": 0, "corrupto": 0})
        por_fam[fam][clase] += 1

    print("== Clasificacion por ALCANCE (dir: %s) ==" % args.dir_json)
    print("  NATIVO (usable):   %d" % len(cat["nativo"]))
    print("  MANAGED (.NET, fuera de alcance): %d" % len(cat["managed"]))
    print("  CORRUPTO (re-extraer): %d" % len(cat["corrupto"]))
    print()
    print("%-12s %7s %8s %9s" % ("FAMILIA", "NATIVO", "MANAGED", "CORRUPTO"))
    for fam in sorted(por_fam):
        c = por_fam[fam]
        print("%-12s %7d %8d %9d" % (fam, c["nativo"], c["managed"], c["corrupto"]))

    if cat["managed"]:
        print("\n-- MANAGED (.NET) excluidas: --")
        for r, info in cat["managed"]:
            print("   %s  (funcs=%d imports=%d)" % (os.path.basename(r), info["funcs"], info["imports"]))
    if cat["corrupto"]:
        print("\n-- CORRUPTAS (re-extraer): --")
        for r, info in cat["corrupto"]:
            print("   %s  (%s)" % (os.path.basename(r), info.get("error", "")[:60]))

    if args.manifest:
        with open(args.manifest, "w", encoding="utf-8") as fh:
            for r, _ in cat["nativo"]:
                fh.write(r + "\n")
        print("\nManifiesto de usables (nativos) -> %s  (%d rutas)" % (args.manifest, len(cat["nativo"])))


if __name__ == "__main__":
    main()
