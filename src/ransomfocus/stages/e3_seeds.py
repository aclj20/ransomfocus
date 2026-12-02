"""Etapa 3 - detección de funciones semilla.

Recorre el catálogo de comportamientos (config/catalogo.yaml) y marca como
semilla toda función cuyas interfaces importadas, cadenas o constantes
coincidan con alguna señal. Registra qué comportamientos la delatan, para la
trazabilidad y para medir la cobertura de comportamiento.
"""
from __future__ import annotations

from pathlib import Path

import yaml

from ..model import Categoria, Extraccion, Funcion


class Catalogo:
    def __init__(self, data: dict):
        self.cadenas = data.get("cadenas", [])
        self.interfaces = data.get("interfaces", [])
        self.constantes = data.get("constantes_cripto", [])
        self.resolucion = data.get("resolucion_dinamica", [])
        # índice api (minúscula) -> id de comportamiento
        self._api_idx: dict[str, str] = {}
        for grupo in self.interfaces:
            for api in grupo.get("apis", []):
                self._api_idx[api.lower()] = grupo["id"]
        self._dyn_idx: dict[str, str] = {}
        for grupo in self.resolucion:
            for api in grupo.get("apis", []):
                self._dyn_idx[api.lower()] = grupo["id"]

    @classmethod
    def cargar(cls, path: str | Path) -> "Catalogo":
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        return cls(data)

    def ids_comportamientos(self) -> set[str]:
        ids = {c["id"] for c in self.cadenas}
        ids |= {c["id"] for c in self.interfaces}
        ids |= {c["id"] for c in self.resolucion}
        return ids


def _api_simple(entrada: str) -> str:
    # "KERNEL32.dll::CreateFileW" -> "createfilew"
    return entrada.split("::")[-1].strip().lower()


def detectar(ext: Extraccion, catalogo: Catalogo) -> set[str]:
    """Marca funciones semilla. Devuelve el conjunto de ids semilla."""
    semillas: set[str] = set()
    for fid, f in ext.funciones.items():
        hits: list[str] = []
        motivos: list[str] = []

        # --- interfaces importadas ---
        apis = {_api_simple(a) for a in f.imported_calls}
        for api in apis:
            comp = catalogo._api_idx.get(api)
            if comp:
                hits.append(comp)
                motivos.append("API " + api)
            dyn = catalogo._dyn_idx.get(api)
            if dyn:
                hits.append(dyn)
                motivos.append("resolución dinámica: " + api)

        # --- cadenas de texto ---
        texto = " \n ".join(f.strings).lower()
        for grupo in catalogo.cadenas:
            for patron in grupo.get("patrones", []):
                if patron.lower() in texto:
                    hits.append(grupo["id"])
                    motivos.append("cadena «%s»" % patron)
                    break

        # --- constantes criptográficas (marcadores textuales) ---
        for grupo in catalogo.constantes:
            for marc in grupo.get("marcadores", []):
                if marc.lower() in texto:
                    hits.append(grupo["id"])
                    motivos.append("constante «%s»" % marc)
                    break

        if hits:
            f.categoria = Categoria.SEMILLA
            f.comportamientos = sorted(set(hits))
            f.motivo = "; ".join(sorted(set(motivos)))
            semillas.add(fid)
    return semillas
