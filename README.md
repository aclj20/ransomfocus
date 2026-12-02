# ransomfocus

Herramienta de la tesis *Reducción del esfuerzo de análisis estático de
ransomware mediante poda del grafo de llamadas guiada por comportamiento*.

Reduce el conjunto de funciones que un analista debe revisar en un binario PE de
ransomware, de forma determinística y trazable, sin aprendizaje automático.

## Método (etapas)

| Etapa | Qué hace | Módulo |
|------|----------|--------|
| 0 | Filtro de analizabilidad estática (empaquetado) | `stages/e0_analyzability.py` |
| 1 | Extracción con Ghidra headless → JSON | `extract/` |
| 2 | Filtrado del ruido estructural (librería, runtime, compilador, thunks) | `stages/e2_noise.py` |
| 3 | Detección de funciones semilla (catálogo de comportamientos) | `stages/e3_seeds.py` |
| 4 | Poda del grafo de llamadas (P1–P5) | `stages/e4_prune.py` |
| — | Métricas (RR, NRR, RFR, RFL, cobertura) | `metrics/` |

El catálogo de comportamientos (Apéndice A del informe) vive en
`config/catalogo.yaml` y se edita sin tocar el código.

## Requisitos

- Python 3.11+ (el proyecto usa un venv en `.venv/`).
- Ghidra 11.4 con JDK 21+ configurado. La ruta va en `config/config.toml`.

## Instalación

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
```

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
```

## Seguridad

Las muestras de ransomware son código vivo. Analizar **solo** en un entorno
aislado y sin red. La carpeta `data/` está excluida del control de versiones.
