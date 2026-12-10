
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
    st = prog.getSymbolTable()
    ext_entries = st.getExternalEntryPointIterator()
    if ext_entries.hasNext():
        info["entry_point"] = hx(ext_entries.next())

    strings_by_addr = {}
    string_refs = {}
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
        try:
            a = prog.getAddressFactory().getAddress(addr_str[2:])
            f = fm.getFunctionContaining(a)
            if f is not None:
                return hx(f.getEntryPoint())
        except:
            pass
        return None

    def resolver_llamada(ins):
        try:
            if not ins.getFlowType().isCall():
                return None
        except:
            return None
        for r in ins.getReferencesFrom():
            try:
                if not r.getReferenceType().isCall():
                    continue
            except:
                continue
            to = r.getToAddress()
            fn = fm.getFunctionAt(to)
            if fn is not None:
                real = fn
                if fn.isThunk():
                    th = fn.getThunkedFunction(True)
                    if th is not None:
                        real = th
                if real.isExternal():
                    lib = real.getParentNamespace().getName() if real.getParentNamespace() is not None else "?"
                    return lib + "::" + real.getName()
                return real.getName()
            sym = st.getPrimarySymbol(to)
            if sym is not None:
                return sym.getName()
        return None

    def bloques_de(body):
        starts = set()
        cbs = []
        try:
            blk_it = bbm.getCodeBlocksContaining(body, monitor)
            while blk_it.hasNext():
                cb = blk_it.next()
                cbs.append(cb)
                starts.add(hx(cb.getFirstStartAddress()))
        except:
            return []
        bloques = []
        for cb in cbs:
            bstart = hx(cb.getFirstStartAddress())
            instrs = []
            iit = listing.getInstructions(cb, True)
            while iit.hasNext():
                ins = iit.next()
                item = {"a": hx(ins.getAddress()), "t": ins.toString()}
                tgt = resolver_llamada(ins)
                if tgt:
                    item["call"] = tgt
                instrs.append(item)
            flows = []
            try:
                dit = cb.getDestinations(monitor)
                while dit.hasNext():
                    dref = dit.next()
                    ft = dref.getFlowType()
                    if ft is not None and ft.isCall():
                        continue
                    db = dref.getDestinationBlock()
                    if db is None:
                        continue
                    dstart = hx(db.getFirstStartAddress())
                    if dstart not in starts:
                        continue
                    flows.append({"to": dstart, "type": ft.toString() if ft is not None else "?"})
            except:
                pass
            bloques.append({"id": bstart, "instr": instrs, "flows": flows})
        bloques.sort(key=lambda b: b["id"])
        return bloques

    strings_per_func = {}
    for saddr, froms in string_refs.items():
        sval = strings_by_addr.get(saddr)
        for fr in froms:
            owner = func_at(fr)
            if owner is None:
                continue
            strings_per_func.setdefault(owner, set()).add(sval)

    functions = []
    edges = []
    fit = fm.getFunctions(True)
    while fit.hasNext():
        f = fit.next()
        try:
            entry = hx(f.getEntryPoint())
            body = f.getBody()
            bloques = bloques_de(body)
            bcount = len(bloques)
            icount = 0
            for b in bloques:
                icount += len(b["instr"])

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
                "bloques": bloques,
            })
        except Exception, e:
            print("export_features: error en funcion " + str(e))

    imports = []
    ext_mgr = prog.getExternalManager()
    for lib_name in ext_mgr.getExternalLibraryNames():
        loc_it = ext_mgr.getExternalLocations(lib_name)
        while loc_it.hasNext():
            loc = loc_it.next()
            imports.append({"name": loc.getLabel(), "library": lib_name})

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
