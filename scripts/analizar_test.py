#!/usr/bin/env python3
"""Analiza el conjunto de PRUEBA (una sola corrida, configuracion congelada).

Corre el pipeline con la configuracion de config.toml (punto de operacion
congelado) sobre cada JSON de extraccion del split indicado, excluye los
ensamblados gestionados (.NET, fuera de alcance) y agrega la tasa de reduccion y
la cobertura de comportamiento por familia, separando las familias ESTRATIFICADAS
(vistas en desarrollo) de las RETENIDAS (solo en prueba) y del software benigno.

RanDS no trae verdad de terreno por funcion, de modo que RFR/NRR-real salen n/d;
se reportan RR y comportamiento, que es lo que el conjunto realista permite.

Uso:
  python scripts/analizar_test.py <dir_json> [--split test] [--rf <ruta rf.exe>]
"""
import argparse
import glob
import json
import os
import re
import subprocess
import sys

ESTRATIFICADAS = {"Babuk", "Chaos", "Conti", "GandCrab", "LockBit", "Locky",
                  "Mallox", "Medusa", "Ryuk", "STOP", "WannaCry"}
RETENIDAS = {"Cerber", "CryptoLocker", "HiddenTear", "TeslaCrypt"}


def es_managed(imports):
    tiene = any((i.get("library") or "").upper() == "MSCOREE.DLL" for i in imports)
    return tiene and len(imports) <= 2


def num(out, pat):
    m = re.search(pat + r"\D*?([0-9]+)", out)
    return int(m.group(1)) if m else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir_json")
    ap.add_argument("--split", default="test")
    ap.add_argument("--rf", default="./.venv/Scripts/rf.exe")
    args = ap.parse_args()

    patron = os.path.join(args.dir_json, args.split + "_*.json")
    rutas = [r for r in sorted(glob.glob(patron)) if not r.endswith("_bsim.json")]
    if not rutas:
        print("No hay JSON que casen con %s" % patron)
        return

    por_familia = {}
    managed = {}
    cob = {}
    n_ok = 0
    for ruta in rutas:
        base = os.path.basename(ruta)[:-5]
        partes = base.split("_")
        fam = partes[1] if len(partes) > 1 else "?"
        try:
            d = json.load(open(ruta, encoding="utf-8"))
        except Exception:
            continue
        if es_managed(d.get("imports", [])):
            managed[fam] = managed.get(fam, 0) + 1
            continue
        out = subprocess.run([args.rf, "run", ruta, "--mostrar-funciones", "0"],
                             capture_output=True, text=True).stdout
        rr = re.search(r"Tasa de reducci.n\D*?([0-9]+\.[0-9]+)", out)
        cb = re.search(r"Cobertura de comportamiento\D*?([0-9]+\.[0-9]+)", out)
        if not rr:
            continue
        por_familia.setdefault(fam, []).append(float(rr.group(1)))
        if cb:
            cob.setdefault(fam, []).append(float(cb.group(1)))
        n_ok += 1

    def grupo(nombre, fams):
        fams = sorted(f for f in fams if f in por_familia)
        if not fams:
            return
        print("\n== %s ==" % nombre)
        print("%-14s %5s %8s %8s" % ("Familia", "n", "RR med", "Cob med"))
        todos = []
        for f in fams:
            rrs = por_familia[f]
            cbs = cob.get(f, [])
            todos += rrs
            cbm = (sum(cbs) / len(cbs)) if cbs else 0.0
            print("%-14s %5d %8.3f %8.3f" % (f, len(rrs), sum(rrs) / len(rrs), cbm))
        if todos:
            print("%-14s %5d %8.3f" % ("(media grupo)", len(todos), sum(todos) / len(todos)))

    print("== Analisis del conjunto de PRUEBA (%s), %d ejemplares analizables ==" % (args.split, n_ok))
    grupo("Estratificadas (vistas en desarrollo)", ESTRATIFICADAS)
    grupo("Retenidas (solo en prueba)", RETENIDAS)
    grupo("Benigno", {"Benigna"})
    if managed:
        print("\n== Excluidas por gestionadas (.NET) ==")
        for f in sorted(managed):
            print("  %-14s %d" % (f, managed[f]))


if __name__ == "__main__":
    main()
