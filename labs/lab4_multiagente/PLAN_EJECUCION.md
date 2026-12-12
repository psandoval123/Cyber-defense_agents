# Lab 4 — Plan de ejecución en dos semanas

Este plan divide el laboratorio en entregas verificables. No se avanza a una
fase si su criterio de aceptación no se cumple.

## Principios de trabajo

- Un commit por fase o comportamiento terminado.
- Pruebas antes de integrar el LLM o la interfaz.
- Ground truth inaccesible para los agentes.
- Evidencias reales; `resultados.md` solo se completa después de ejecutar.
- Ninguna contención sin validación y aprobación registrada.
- No se mezclan en estos commits cambios pendientes de otros laboratorios.

## Semana 1 — Núcleo verificable

### Fase 1 — Diseño y contratos

**Entregables**

- `DISENO.md` con escenario, arquitectura, agentes y límites.
- Este plan con criterios de aceptación.
- ADR de la decisión multiagente.

**Aceptación**

- Las funciones de triage, hunting, respuesta y supervisor no se solapan.
- El escenario tiene ground truth, tráfico benigno y falsos positivos medibles.
- La aprobación y el rollback forman parte del diseño, no una mejora futura.

### Fase 2 — Generador y analizadores deterministas

**Entregables**

- Esquema común de eventos.
- Generador sintético con semilla fija.
- Analizadores de alertas, periodicidad y correlación de transferencia.
- Pruebas unitarias y `ground_truth.json`.

**Aceptación**

- Dos generaciones con la misma semilla producen los mismos eventos esenciales.
- El análisis encuentra el beacon y la transferencia relacionados.
- El NTP y el host limpio permanecen como candidatos benignos.
- Las pruebas no dependen de Ollama ni de Docker.

### Fase 3 — Agentes especializados y supervisor

**Entregables**

- Estado compartido tipado.
- Tres agentes con salida JSON estructurada.
- Supervisor LangGraph con rutas y límites explícitos.
- Trazas separadas por agente.

**Aceptación**

- El flujo completo funciona con respuestas LLM simuladas en pruebas.
- Un JSON inválido activa un fallback seguro.
- Ningún agente puede leer `ground_truth.json`.
- El supervisor no puede omitir la compuerta de aprobación.

## Semana 2 — Respuesta, demo y evaluación

### Fase 4 — Contención y aprobación humana

**Entregables**

- Enforcer aislado con lista permitida.
- Orden estructurada, aprobación/rechazo y rollback.
- Estado antes y después verificable.

**Aceptación**

- Rechazar no cambia el estado.
- Aprobar contiene exclusivamente el host permitido.
- Repetir una orden o rollback no rompe el estado (idempotencia).
- Parámetros generados por el LLM nunca se interpolan en shell.

### Fase 5 — Dashboard y experiencia de demostración

**Entregables**

- Dashboard Streamlit.
- Visualización del grafo, línea temporal, evidencia y ATT&CK.
- Panel de aprobación y botón de rollback.
- Modo de reproducción de la última corrida.

**Aceptación**

- El caso puede explicarse sin abrir archivos manualmente.
- La interfaz no revela el ground truth antes de evaluar.
- Si Ollama tarda, la UI informa el estado y conserva la traza.

### Fase 6 — Evaluación y exposición

**Entregables**

- Script de métricas.
- Tres corridas end-to-end.
- `resultados.md`, `README.md` y `EXPOSICION.md`.
- Evidencias versionables sin modelos, cachés ni secretos.

**Aceptación**

- Tres corridas mantienen host, C2 y respuesta correctos.
- No se contiene ningún host benigno.
- La contención y el rollback quedan verificados.
- Las cifras publicadas coinciden con los archivos JSON de métricas.
- Existe un ensayo de demo desde un entorno limpio.

## Hitos de seguimiento

| Momento | Resultado demostrable |
|---|---|
| Fin de fase 1 | Diseño aprobado y alcance congelado |
| Mitad de semana 1 | Datos sintéticos y pruebas deterministas |
| Fin de semana 1 | Flujo multiagente ejecutable por CLI |
| Mitad de semana 2 | Aprobación, contención y dashboard funcionales |
| Dos días antes | Tres corridas, métricas y documentos cerrados |
| Día anterior | Ensayo completo y plan de contingencia |

## Plan de contingencia

Si el LLM local o el dashboard amenazan el plazo, se conserva el núcleo evaluable:

1. el supervisor sigue funcionando por CLI;
2. los analizadores deterministas producen los hallazgos;
3. el LLM usa fallback estructurado y nunca bloquea la contención segura;
4. la demo puede reproducir una corrida real ya guardada;
5. no se recortan la aprobación, la trazabilidad ni el rollback.
