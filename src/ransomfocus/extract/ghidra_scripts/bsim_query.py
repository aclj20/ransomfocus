import json

from ghidra.features.bsim.query import BSimClientFactory, GenSignatures
from ghidra.features.bsim.query.protocol import QueryNearest


def _args():
    a = list(getScriptArgs())
    if not a:
        raise ValueError("bsim_query: falta el argumento de salida JSON")
    salida = a[0]
    db_url = a[1] if len(a) > 1 else None
    if not db_url:
        raise ValueError("bsim_query: falta la URL de la base BSim")
    sim = float(a[2]) if len(a) > 2 else 0.7
    sig = float(a[3]) if len(a) > 3 else 0.0
    maxm = int(a[4]) if len(a) > 4 else 10
    return salida, db_url, sim, sig, maxm


def _mejor_nota(simres):
    mejor = None
    it = simres.iterator()
    while it.hasNext():
        nota = it.next()
        if mejor is None or nota.getSimilarity() > mejor.getSimilarity():
            mejor = nota
    return mejor


def run():
    salida, db_url, sim, sig, maxm = _args()
    resultado = {}

    url = BSimClientFactory.deriveBSimURL(db_url)
    db = BSimClientFactory.buildClient(url, False)
    try:
        if not db.initialize():
            print("BSIM ERROR: no se pudo conectar a %s: %s"
                  % (db_url, db.getLastError().message))
            _escribir(salida, resultado)
            return

        gensig = GenSignatures(False)
        try:
            gensig.setVectorFactory(db.getLSHVectorFactory())
            gensig.openProgram(currentProgram, None, None, None, None, None)
            fman = currentProgram.getFunctionManager()
            it = fman.getFunctions(True)
            gensig.scanFunctions(it, fman.getFunctionCount(), monitor)

            query = QueryNearest()
            query.manage = gensig.getDescriptionManager()
            query.max = maxm
            query.thresh = sim
            query.signifthresh = sig

            response = query.execute(db)
            if response is None:
                print("BSIM ERROR: consulta nula: %s" % db.getLastError().message)
                _escribir(salida, resultado)
                return

            rit = response.result.iterator()
            while rit.hasNext():
                simres = rit.next()
                base = simres.getBase()
                fid = "0x%08x" % base.getAddress()
                nota = _mejor_nota(simres)
                if nota is None:
                    continue
                fdesc = nota.getFunctionDescription()
                exerec = fdesc.getExecutableRecord()
                resultado[fid] = {
                    "name": base.getFunctionName(),
                    "similarity": nota.getSimilarity(),
                    "significance": nota.getSignificance(),
                    "match_exe": exerec.getNameExec(),
                    "match_func": fdesc.getFunctionName(),
                }
        finally:
            gensig.dispose()
    finally:
        db.close()

    _escribir(salida, resultado)
    print("BSIM OK: %d funciones con coincidencia -> %s" % (len(resultado), salida))


def _escribir(salida, resultado):
    fh = open(salida, "w")
    try:
        json.dump(resultado, fh)
    finally:
        fh.close()


run()
