# Laboratorio 4 — Respuesta a incidentes multiagente

> Laboratorio defensivo que integra las capacidades de los Labs 1–3. Un
> supervisor LangGraph coordina agentes de **triage**, **hunting** y **respuesta**
> sobre un caso compartido. La contención requiere aprobación humana, se limita a
> una lista permitida y tiene rollback verificable.

## 1. Qué demuestra

Los laboratorios anteriores validaron capacidades separadas:

- Lab 1: detectar y clasificar;
- Lab 2: contener con aprobación;
- Lab 3: buscar actividad que no activó firmas.

Este laboratorio reconstruye una cadena sintética completa:

`reconocimiento → acceso anómalo → C2 beaconing → transferencia compatible con exfiltración → contención`

No se ejecutan ataques ni se transfieren datos. El generador solo escribe
telemetría sintética y reproducible.

## 2. Arquitectura

```text
alertas + red + DNS + aplicación
                ↓
       Supervisor LangGraph
      ↙          ↓          ↘
  triage      hunting     respuesta
      ↘          ↓          ↙
          caso compartido
                ↓
       aprobación humana
                ↓
 control de aislamiento simulado → verificación → rollback
                ↓
 dashboard + informe + métricas
```

El análisis de eventos y la política de control son deterministas. Ollama se usa
para resumir e interpretar evidencia, pero no puede cambiar IP, técnicas, rutas
del grafo ni parámetros de contención.

## 3. Requisitos

- Docker y Docker Compose.
- Aproximadamente 5 GB de RAM libres.
- Puerto `8502` libre.
- Modelo Ollama `llama3.2:3b`.

## 4. Preparación

```bash
cd labs/lab4_multiagente
cp .env.example .env
docker compose up -d --build
```

Descarga el modelo si aún no existe en el volumen del Lab 4:

```bash
docker compose exec ollama ollama pull llama3.2:3b
```

Para copiar el modelo ya instalado en el Lab 3 y evitar otra descarga:

```bash
# Detén Lab 3 durante la copia y libera RAM.
cd ../lab3_hunting && docker compose stop
cd ../lab4_multiagente
docker compose create
docker run --rm \
  -v lab3_hunting_ollama_models:/from:ro \
  -v lab4_multiagente_ollama_models:/to \
  alpine sh -c "cp -a /from/. /to/"
docker compose up -d
```

## 5. Verificación antes de la demo

```bash
# Pruebas unitarias, sin depender del LLM.
docker compose exec coordinador \
  python3 -m unittest discover -s tests -v

# Regeneración reproducible de telemetría (opcional).
docker compose exec coordinador \
  python3 datos/generar_incidente.py --force
```

El generador produce 2 alertas, 125 conexiones, 17 eventos DNS y 3 eventos de
aplicación. `output/ground_truth.json` queda separado y los agentes no lo leen.

## 6. Ejecución por CLI

### Modo normal, con aprobación manual

```bash
docker compose exec coordinador python3 agente/ejecutar.py
```

El flujo se detiene antes de contener y pregunta `¿Aprobar? [s/N]`.

### Corrida de evaluación desatendida

```bash
docker compose exec coordinador \
  python3 agente/ejecutar.py --auto-aprobar --rollback-final
```

`--auto-aprobar` queda registrado como `auto_evaluador`; no se presenta como
aprobación humana.

### Prueba sin Ollama

```bash
docker compose exec coordinador \
  python3 agente/ejecutar.py --sin-llm --auto-aprobar --rollback-final
```

Los fallbacks mantienen el flujo seguro y permiten diagnosticar Docker/LangGraph
sin mezclar errores del modelo.

## 7. Dashboard Streamlit

```bash
docker compose exec -d coordinador streamlit run ui/app.py \
  --server.address 0.0.0.0 --server.port 8501 --server.headless true
open http://localhost:8502
```

El dashboard muestra:

1. transiciones del supervisor;
2. línea temporal ATT&CK;
3. resultado separado de cada agente;
4. orden e impacto antes de aprobar;
5. verificación, rollback y referencias de evidencia.

También puede reproducir la última corrida real si Ollama tarda durante la
exposición.

## 8. Métricas

Después de una o más corridas de evaluación identificadas con el mismo lote:

```bash
# Ejemplo de corrida (repetir tres veces).
docker compose exec coordinador \
  python3 agente/ejecutar.py --auto-aprobar --rollback-final \
  --batch-id evaluacion-final-v1

# Consolidar exclusivamente ese lote con Ollama.
python3 scripts/calcular_metricas.py \
  --modo-modelo ollama --batch-id evaluacion-final-v1
```

El evaluador, y solo el evaluador, compara los casos con
`output/ground_truth.json`. Calcula:

- recall de etapas de la cadena;
- correlación correcta de host, C2 y dominio;
- cobertura ATT&CK y técnicas inventadas;
- paso por la compuerta de aprobación;
- contención correcta y falsos positivos;
- fundamentación mediante IDs de eventos;
- automatización, tiempo y reproducibilidad.

## 9. Evidencias

```text
output/
├── eventos/          # entradas sintéticas para los agentes
├── ground_truth.json # exclusivo del evaluador
├── casos/            # estado final compartido
├── trazas/           # decisiones por agente
├── ordenes/          # orden + aprobación
├── control/          # estado antes/después/rollback
├── informes/         # informe consolidado
└── metricas/         # resultados por corrida y resumen
```

## 10. Seguridad

- El enforcer no usa shell, iptables ni texto producido por el LLM.
- Solo acepta hosts internos incluidos en `LAB_HOSTS_PERMITIDOS`.
- Rechaza una aprobación para otra orden u objetivo.
- Aplicar y revertir son operaciones idempotentes.
- La contención es un estado simulado y auditable del laboratorio.
- Los eventos no contienen etiquetas de “malicioso” ni IDs ATT&CK.

## 11. Archivos principales

- [`DISENO.md`](DISENO.md): alcance, contratos y amenazas al diseño.
- [`PLAN_EJECUCION.md`](PLAN_EJECUCION.md): fases y criterios de aceptación.
- `datos/generar_incidente.py`: escenario reproducible.
- `agente/supervisor.py`: grafo y compuerta de aprobación.
- `agente/triage.py`, `hunting.py`, `respuesta.py`: agentes especializados.
- `control/enforcer.py`: contención y rollback.
- `ui/app.py`: dashboard.
- `scripts/calcular_metricas.py`: evaluación separada.

## 12. Limpieza

```bash
docker compose down
```

Para eliminar también el modelo del volumen del Lab 4, solo cuando ya no se
necesite:

```bash
docker compose down -v
```
