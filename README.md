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
| — | Detector independiente opcional (capa) | `detect/capa_runner.py` |

La Etapa 0 actúa como **compuerta**: `extract` y `full` se detienen si el binario no
admite análisis estático fiable (usar `--forzar` para continuar igual).

El catálogo de comportamientos (Apéndice A del informe) vive en
`config/catalogo.yaml` y se edita sin tocar el código.

## Requisitos

- Python 3.11+ (el proyecto usa un venv en `.venv/`).
- Ghidra 11.4 (trae/usa JDK 24) configurado. La ruta va en `config/config.toml`.

## Instalación

```powershell
# automática (venv + extras + tests)
powershell -ExecutionPolicy Bypass -File scripts\setup.ps1

# o manual
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev,gui,resultados]"
```

`scripts\build_controlado.ps1` recompila el binario de referencia del conjunto
controlado (benigno, sin PDB) y lo extrae con Ghidra.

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

# Experimento sobre el corpus (CSV + curva reducción-conservación)
.\.venv\Scripts\rf.exe experimento

# capa como detector independiente (requiere config.toml [capa].exe)
.\.venv\Scripts\rf.exe capa          muestra.exe
.\.venv\Scripts\rf.exe run  data\extracciones\muestra.json --capa data\extracciones\muestra.capa.json

# GUI web (grafo interactivo estilo Ghidra + métricas)
.\.venv\Scripts\rf.exe gui --port 8010
```

En la GUI: **buscar** una función por nombre o dirección, **Reiniciar vista**,
**Expandir todo** y **Exportar PNG** del grafo actual.

> La GUI se lanza en el puerto **8010** porque el 8000 suele estar ocupado por
> MobSF. Abre `http://127.0.0.1:8010`. La vista arranca en el `main`/raíz y las
> llamadas se despliegan al hacer clic (expansión progresiva). Colores: rojo =
> semilla maliciosa, amarillo = contexto incierto, verde = benigno/ruido.

**Vista de análisis (estilo IDA/Ghidra).** Al seleccionar una función, el panel
muestra **Ver código (análisis)**: abre el **grafo de flujo de control (CFG)** de
esa función con el desensamblado por bloque básico, las aristas coloreadas (verde =
salto condicional tomado, rojo = caída, azul = incondicional) y las instrucciones
`CALL` **anotadas con el comportamiento** del catálogo que delatan (p. ej.
`; ⟵ cifrado_sistema`). A la derecha lista sus llamadas: **a quién llama** y
**quién la llama**, navegables. Requiere que la extracción traiga el desensamblado
(lo produce `rf extract` de esta versión; las extracciones antiguas lo avisan).

## Conjuntos de referencia (verdad de terreno)

Las métricas RFR, RFL y NRR real necesitan saber qué funciones son realmente
relevantes. Hay dos conjuntos, con verdad de terreno **independiente** del método
(para no inflar los resultados por circularidad):

- **Controlado** — un binario benigno que se compila desde fuente con MSVC y su
  `.map`. Las funciones del autor son la verdad de terreno (`refset/controlado.py`).
  Se compila **sin PDB**: con símbolos completos Ghidra marca todo como `IMPORTED`
  y distorsiona el filtro de ruido (el método está pensado para binarios *stripped*).

- **Realista** — una muestra real (RanDS), etiquetada con un humano en el bucle
  (`refset/asistente.py`). Los indicadores externos (ATT&CK, en
  `config/indicadores_externos.yaml`) solo **ordenan** la cola de revisión; la
  etiqueta final la decide el analista.

  ```powershell
  .\.venv\Scripts\rf.exe etiquetar preparar    data\extracciones\muestra.json
  #  -> editar el campo "decision" (relevante | ruido) en el JSON de cola
  .\.venv\Scripts\rf.exe etiquetar consolidar  data\etiquetado\muestra_cola.json
  .\.venv\Scripts\rf.exe run data\extracciones\muestra.json --etiquetas data\etiquetado\muestra_etiquetas.json
  ```

## Tests

```powershell
.\.venv\Scripts\python.exe -m pip install -e .[dev]
.\.venv\Scripts\python.exe -m pytest
```

## Seguridad

Las muestras de ransomware son código vivo. Analizar **solo** en un entorno
aislado y sin red. La carpeta `data/` está excluida del control de versiones.
