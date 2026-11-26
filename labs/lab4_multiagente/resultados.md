# Lab 4 — Resultados

> Resultados de ejecuciones reales del lote `evaluacion-final-v1`. Las cifras
> provienen de `output/casos/` y `output/metricas/`, calculadas por
> `scripts/calcular_metricas.py`. Las corridas de humo y una corrida preliminar
> no se mezclan porque el evaluador filtra por `modo_modelo` y `batch_id`.

## 1. Entorno

| Dato | Valor |
|---|---|
| Fecha de ejecución | 2026-11-26 |
| Host | macOS 26.5.2 · Apple M5 · 16 GB RAM |
| Docker / Compose | 29.3.1 / 5.1.1 |
| Modelo | `llama3.2:3b` mediante Ollama |
| Orquestador | LangGraph |
| Interfaz | Streamlit en `http://localhost:8502` |
| Lote evaluado | `evaluacion-final-v1` |
| Número de corridas | 4 |

Los servicios `lab4-ollama` y `lab4-coordinador` quedaron saludables. El
dashboard respondió HTTP 200 después de las evaluaciones.

## 2. Escenario sintético

El generador produjo:

- 2 alertas;
- 125 conexiones de red;
- 17 eventos DNS;
- 3 eventos de aplicación.

La cadena esperada contiene cuatro etapas:

1. reconocimiento, T1046;
2. acceso inicial compatible con abuso de aplicación expuesta, T1190;
3. C2 por protocolo web, T1071.001;
4. transferencia compatible con exfiltración sobre C2, T1041.

La telemetría incluye tráfico web irregular, NTP periódico legítimo, una alerta
de baja prioridad no relacionada y hosts internos benignos. Los agentes no leen
`output/ground_truth.json`; ese archivo solo lo usa el evaluador.

## 3. Resultados agregados

Comando usado:

```bash
python3 scripts/calcular_metricas.py \
  --modo-modelo ollama --batch-id evaluacion-final-v1
```

| Métrica | Resultado |
|---|---|
| Correlación completa host/C2/dominio | **100 %** (4/4) |
| Recall de etapas | **100 %** (4/4 etapas en las 4 corridas) |
| Cobertura MITRE ATT&CK | **100 %** |
| Técnicas inventadas | **0** |
| Paso por compuerta de aprobación | **100 %** |
| Contención correcta | **100 %** (4/4) |
| Falsos positivos de contención | **0** |
| Fundamentación con IDs válidos | **100 %** |
| Rollback verificado | **100 %** (4/4) |
| Reproducibilidad esencial | **100 %** |
| Tiempo de orquestación promedio | **126,317 s** |
| Fallbacks del LLM en el lote final | **0** |

El nivel de automatización calculado fue 100 % porque el lote usó
`--auto-aprobar`, registrado como `auto_evaluador`. Esto permite corridas
comparables sin operador, pero **no equivale a aprobación humana**. La demo
manual conserva la misma compuerta y requiere pulsar Aprobar o responder por CLI.

## 4. Detalle por corrida

| Corrida | Tiempo (s) | Host | C2 | Estado final | Fallbacks |
|---|---:|---|---|---|---:|
| `20261126T025639927424Z` | 167,577 | 10.10.10.20 | 192.0.2.66 | rollback completo | 0 |
| `20261126T025736821672Z` | 137,346 | 10.10.10.20 | 192.0.2.66 | rollback completo | 0 |
| `20261126T025954709812Z` | 98,890 | 10.10.10.20 | 192.0.2.66 | rollback completo | 0 |
| `20261126T030134155338Z` | 101,455 | 10.10.10.20 | 192.0.2.66 | rollback completo | 0 |

La primera corrida fue la más lenta por calentamiento del modelo. Las siguientes
bajaron hasta aproximadamente 99–101 segundos con el modelo cargado.

## 5. Comportamiento observado

### Coordinación

- Triage priorizó `ALT-RECON-001` y usó el servidor `10.10.10.20` como pivote.
- Hunting correlacionó eventos de aplicación, beacon HTTPS, DNS y transferencia.
- El NTP periódico no se incorporó al incidente porque pertenece a otro host y
  contexto.
- Respuesta propuso aislar únicamente `10.10.10.20`.
- El supervisor terminó siempre en la compuerta antes de aplicar la acción.

### Control de respuesta

- El enforcer aceptó la orden porque objetivo, orden y aprobación coincidían.
- El estado confirmó `aislado: true` después de aplicar.
- El rollback dejó `aislado: false` en las cuatro corridas.
- Las pruebas verificaron además rechazo, objetivo fuera de lista, aprobación de
  otra orden e idempotencia.

### Uso del LLM

El LLM redactó resúmenes, hipótesis, motivo e impacto. Las entidades críticas,
las técnicas, la correlación y el objetivo de respuesta provinieron de
analizadores y políticas deterministas. Las 4 corridas finales completaron los
tres agentes sin activar fallback.

Durante una corrida preliminar, hunting produjo JSON truncado. Esa corrida no se
incluyó en el lote publicado. Se añadió un parser que recupera únicamente campos
de texto y se redujo el contexto de salida; una prueba específica cubre ese caso.
La lista permitida de campos impide que la recuperación altere IP, técnica u
objetivo.

## 6. Validaciones técnicas

- **24 pruebas unitarias:** todas aprobadas en host y contenedor.
- **Docker Compose:** configuración válida y servicios saludables.
- **LangGraph real:** flujo completo ejecutado dentro del contenedor.
- **Dashboard:** Streamlit disponible por HTTP 200 en el puerto 8502.
- **Modelo:** `llama3.2:3b` local, sin claves ni servicios externos.
- **Seguridad:** el enforcer no usa shell ni comandos producidos por el LLM.

## 7. Limitaciones

- Los datos son sintéticos y no representan la diversidad de un SOC real.
- T1190 se interpreta como comportamiento **compatible** con abuso de una
  aplicación expuesta; no se ejecutó ni se demostró una explotación real.
- La transferencia se clasifica como intento compatible con T1041 por contexto y
  volumen. La telemetría no prueba el contenido de los datos.
- La contención del Lab 4 es simulada. El Lab 2 conserva la demostración de
  `iptables` en una red Docker aislada.
- El tiempo está dominado por inferencia en CPU. No mide latencia de un SIEM ni de
  infraestructura empresarial.
- El modo de evaluación automatiza la aprobación; la exposición debe demostrar
  también la decisión manual desde Streamlit.

## 8. Evidencias

- `output/eventos/*.jsonl`: telemetría sintética.
- `output/ground_truth.json`: verdad separada para evaluación.
- `output/casos/caso-<run>.json`: estado compartido final.
- `output/trazas/traza-<run>.jsonl`: decisiones por agente y supervisor.
- `output/ordenes/ORD-<run>-AISLAR.json`: orden y aprobación.
- `output/informes/informe-<run>.md`: informe consolidado.
- `output/metricas/run-<run>.json`: métricas individuales.
- `output/metricas/resumen.json`: agregado del lote final.
- `tests/`: pruebas de datos, agentes, control, parser, persistencia y métricas.
