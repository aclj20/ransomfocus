# ransomfocus

Reduce el conjunto de funciones que un analista debe revisar en un binario PE de
ransomware, de forma determinística y trazable, sin aprendizaje automático.

## Método

| Etapa | Qué hace | Módulo |
|------|----------|--------|
| 0 | Filtro de analizabilidad estática (empaquetado) | `stages/e0_analyzability.py` |
| 1 | Extracción con Ghidra headless → JSON | `extract/` |
| 2 | Filtrado del ruido estructural (librería, runtime, compilador, thunks) | `stages/e2_noise.py` |
| 3 | Detección de funciones semilla (catálogo de comportamientos) | `stages/e3_seeds.py` |
| 4 | Poda del grafo de llamadas (P1–P5) | `stages/e4_prune.py` |
| — | Métricas (RR, NRR, RFR, RFL, cobertura) | `metrics/` |
| — | Detector independiente opcional (capa) | `detect/capa_runner.py` |

La Etapa 0 actúa como compuerta: `extract` y `full` se detienen si el binario no
admite análisis estático fiable.

El catálogo de comportamientos vive en
`config/catalogo.yaml` y se edita sin tocar el código.

## Requisitos

- Python 3.11+
- Ghidra 11.4 

## Instalación

```powershell
# automática (venv + extras + tests)
powershell -ExecutionPolicy Bypass -File scripts\setup.ps1

# manual
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev,gui,resultados]"
```

`scripts\build_controlado.ps1` recompila el binario de referencia del conjunto
controlado y lo extrae con Ghidra.

## Uso

```powershell
# Etapa 0: ¿es analizable?
.\.venv\Scripts\rf.exe analyze  muestra.exe

# Etapa 1: extraer con Ghidra
.\.venv\Scripts\rf.exe extract  muestra.exe

# Etapas 2-4 + métricas sobre la extracción
.\.venv\Scripts\rf.exe run  data\extracciones\muestra.json

# Todo de una vez
.\.venv\Scripts\rf.exe full  muestra.exe

# Experimento sobre el corpus 
.\.venv\Scripts\rf.exe experimento

# capa como detector independiente 
.\.venv\Scripts\rf.exe capa          muestra.exe
.\.venv\Scripts\rf.exe run  data\extracciones\muestra.json --capa data\extracciones\muestra.capa.json

# GUI web (grafo interactivo estilo Ghidra + métricas)
.\.venv\Scripts\rf.exe gui --port 8010
```

## GUI
**Funciones**
- rojo = comportamiento malicioso
- amarillo = contexto incierto
- verde = benigna.

**Grafo de llamadas**
- Buscar una función por nombre o dirección
- Reiniciar la vista, expandir todo el grafo o exportarlo como PNG

**Análisis del código** 
- Desensamblado dividido en bloques básicos
- Flechas entre bloques coloreadas según el tipo de salto
- Panel lateral con las funciones que llama y las que la llaman

