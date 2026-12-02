# -*- coding: utf-8 -*-
# Guion de extraccion para Ghidra en modo no interactivo (Etapa 1).
#
# Se ejecuta como -postScript bajo analyzeHeadless. Exporta a un archivo JSON
# las funciones, el grafo de llamadas, los simbolos importados y las cadenas
# del binario analizado. El resto del metodo (Etapas 0, 2, 3, 4 y las metricas)
# opera sobre este JSON desde Python, sin volver a tocar el binario.
#
# IMPORTANTE: es un guion Jython 2.7 (lo ejecuta la JVM de Ghidra). No usar
# sintaxis exclusiva de Python 3 (f-strings, etc.).
#
# Uso (lo arma extract/ghidra_runner.py):
#   analyzeHeadless <proj_dir> <proj> -import <binario> \
#       -scriptPath <dir_de_este_guion> -postScript export_features.py <salida.json> \
#       -deleteProject -noanalysis? (se deja el analisis por defecto activado)

import json
import codecs

from ghidra.program.model.block import BasicBlockModel
from ghidra.util.task import ConsoleTaskMonitor


def hx(addr):
    if addr is None:
        return None
    return "0x" + addr.toString()


def main():
    args = getScriptArgs()
    if len(args) < 1:
        print("export_features: falta la ruta de salida")
        return
    out_path = args[0]

    monitor = ConsoleTaskMonitor()
    prog = currentProgram
    listing = prog.getListing()
    fm = prog.getFunctionManager()
    bbm = BasicBlockModel(prog)

    # ---- metadatos del binario ----
    exec_fmt = prog.getExecutableFormat()
    lang = prog.getLanguage().getLanguageID().getIdAsString()
    info = {
        "name": prog.getName(),
        "sha256": prog.getExecutableSHA256(),
        "format": exec_fmt,
        "arch": lang,
        "image_base": hx(prog.getImageBase()),
        "entry_point": None,
    }
    # punto de entrada (primer simbolo de entrada externo)
    st = prog.getSymbolTable()
    ext_entries = st.getExternalEntryPointIterator()
    if ext_entries.hasNext():
        info["entry_point"] = hx(ext_entries.next())

    # ---- indice de cadenas definidas (direccion -> valor) y quien las referencia ----
    strings_by_addr = {}       # addr_str -> value
    string_refs = {}           # addr_str -> set(from_addr_str)
    data_it = listing.getDefinedData(True)
    while data_it.hasNext():
        d = data_it.next()
        try:
            dt = d.getDataType().getName().lower()
        except:
            dt = ""
        is_str = ("unicode" in dt) or ("string" in dt) or ("char" in dt and d.getLength() > 3)
        if not is_str:
            continue
        val = d.getValue()
        if val is None:
            continue
        sval = unicode(val)
        if len(sval) < 4:
            continue
        a = hx(d.getAddress())
        strings_by_addr[a] = sval
        refs = prog.getReferenceManager().getReferencesTo(d.getAddress())
        froms = set()
        for r in refs:
            froms.add(hx(r.getFromAddress()))
        string_refs[a] = froms

    def func_at(addr_str):
        # devuelve la funcion que contiene una direccion (en hex "0x..")
        try:
            a = prog.getAddressFactory().getAddress(addr_str[2:])
            f = fm.getFunctionContaining(a)
            if f is not None:
                return hx(f.getEntryPoint())
        except:
            pass
        return None

    # cadenas por funcion
    strings_per_func = {}
    for saddr, froms in string_refs.items():
        sval = strings_by_addr.get(saddr)
        for fr in froms:
            owner = func_at(fr)
            if owner is None:
                continue
            strings_per_func.setdefault(owner, set()).add(sval)

    # ---- funciones, grafo y llamadas a importaciones ----
    functions = []
    edges = []
    fit = fm.getFunctions(True)
    while fit.hasNext():
        f = fit.next()
        try:
            entry = hx(f.getEntryPoint())
            body = f.getBody()
            # conteo de instrucciones
            icount = 0
            insns = listing.getInstructions(body, True)
            while insns.hasNext():
                insns.next()
                icount += 1
            # conteo de bloques basicos
            bcount = 0
            try:
                blocks = bbm.getCodeBlocksContaining(body, monitor)
                while blocks.hasNext():
                    blocks.next()
                    bcount += 1
            except:
                bcount = -1

            sym = f.getSymbol()
            source = sym.getSource().toString() if sym is not None else "UNKNOWN"
            ns = f.getParentNamespace().getName() if f.getParentNamespace() is not None else ""

            imported_calls = []
            called = f.getCalledFunctions(monitor)
            for c in called:
                if c.isExternal() or c.isThunk():
                    tgt = c
                    if c.isThunk():
                        th = c.getThunkedFunction(True)
                        if th is not None:
                            tgt = th
                    if tgt.isExternal():
                        lib = tgt.getParentNamespace().getName() if tgt.getParentNamespace() is not None else "?"
                        imported_calls.append(lib + "::" + tgt.getName())
                    else:
                        edges.append([entry, hx(tgt.getEntryPoint())])
                else:
                    edges.append([entry, hx(c.getEntryPoint())])

            functions.append({
                "id": entry,
                "name": f.getName(),
                "entry": entry,
                "size": int(body.getNumAddresses()),
                "instr_count": icount,
                "block_count": bcount,
                "is_thunk": bool(f.isThunk()),
                "is_external": bool(f.isExternal()),
                "source_type": source,
                "namespace": ns,
                "imported_calls": sorted(set(imported_calls)),
                "strings": sorted(strings_per_func.get(entry, set())),
            })
        except Exception, e:  # noqa (sintaxis Jython 2.7)
            print("export_features: error en funcion " + str(e))

    # ---- importaciones (tabla de simbolos externos) ----
    imports = []
    ext_mgr = prog.getExternalManager()
    for lib_name in ext_mgr.getExternalLibraryNames():
        loc_it = ext_mgr.getExternalLocations(lib_name)
        while loc_it.hasNext():
            loc = loc_it.next()
            imports.append({"name": loc.getLabel(), "library": lib_name})

    # ---- cadenas globales ----
    strings = []
    for a, v in strings_by_addr.items():
        strings.append({
            "address": a,
            "value": v,
            "refs": sorted(string_refs.get(a, set())),
        })

    info["function_count"] = len(functions)
    result = {
        "binary": info,
        "functions": functions,
        "edges": edges,
        "imports": imports,
        "strings": strings,
    }

    fh = codecs.open(out_path, "w", "utf-8")
    fh.write(json.dumps(result, ensure_ascii=False, indent=1))
    fh.close()
    print("export_features: escritas %d funciones, %d aristas, %d cadenas -> %s" % (
        len(functions), len(edges), len(strings), out_path))


main()
