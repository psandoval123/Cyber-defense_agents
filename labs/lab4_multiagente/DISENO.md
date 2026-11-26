# Lab 4 — Respuesta a incidentes con orquestación multiagente

> Documento de diseño del cuarto laboratorio. Define el alcance antes de
> implementar para evitar que la demo dependa de decisiones improvisadas o de
> resultados no verificables.

## 1. Propósito y relación con los laboratorios anteriores

Los tres primeros laboratorios estudian capacidades aisladas:

1. **Lab 1 — Triage y detección:** clasifica alertas de reconocimiento.
2. **Lab 2 — Respuesta:** propone, autoriza, ejecuta y revierte una contención.
3. **Lab 3 — Hunting:** busca de forma proactiva un C2 que no activó firmas.

El Lab 4 integra esas capacidades en un único flujo de respuesta a incidentes.
Un **supervisor LangGraph** coordina tres agentes especializados sobre un caso
compartido:

- **Agente de triage:** valida la alerta inicial y abre el caso.
- **Agente de hunting:** busca actividad relacionada que no generó alertas.
- **Agente de respuesta:** propone una contención, solicita aprobación y verifica
  su aplicación.

El objetivo experimental no es demostrar que varios LLM “conversan”, sino medir
si la especialización y el estado compartido permiten reconstruir y contener una
cadena de ataque con trazabilidad completa.

## 2. Pregunta de investigación

> ¿Puede un sistema multiagente defensivo correlacionar una alerta inicial con
> actividad posterior no alertada, proponer una contención correcta y ejecutar
> una respuesta reversible bajo aprobación humana, sin inventar evidencia?

## 3. Escenario controlado

Una organización ficticia tiene un servidor web y varios equipos internos. El
conjunto de datos sintético representa una secuencia acotada:

1. Un origen externo realiza reconocimiento del servidor web.
2. El sensor genera una alerta inicial por el reconocimiento.
3. Un evento sintético de aplicación registra un acceso anómalo al servidor.
4. El servidor comienza comunicaciones periódicas hacia un C2. Estas conexiones
   no activan firmas y deben descubrirse mediante hunting.
5. Aparece un intento sintético de transferencia de datos hacia el mismo C2.
6. El sistema propone aislar el host comprometido.
7. La acción solo se ejecuta tras una aprobación explícita y debe poder revertirse.

También se incluirán:

- actividad web irregular benigna;
- tráfico NTP periódico legítimo;
- una alerta de baja prioridad no relacionada;
- al menos un host interno limpio.

Esto permite medir falsos positivos y evita que el resultado correcto sea
simplemente “marcar todo como malicioso”.

## 4. Ground truth y ATT&CK

`output/ground_truth.json` declarará la secuencia esperada sin ser accesible para
los agentes durante la ejecución. Solo la herramienta de evaluación podrá leerlo.

Técnicas previstas:

| Fase | Técnica | Uso en el escenario |
|---|---|---|
| Reconocimiento | T1046 — Network Service Discovery | Exploración inicial observada por el sensor |
| Acceso inicial | T1190 — Exploit Public-Facing Application | Evento sintético de aplicación, sin ejecutar explotación real |
| Comando y control | T1071.001 — Web Protocols | Beacon HTTPS periódico hacia el C2 |
| Exfiltración | T1041 — Exfiltration Over C2 Channel | Intento sintético hacia el mismo destino C2 |
| Respuesta defensiva | No aplica | Aislamiento reversible del host comprometido |

No se ejecutará ninguna explotación ni exfiltración real. El generador escribirá
telemetría sintética que representa esos comportamientos.

## 5. Arquitectura

```mermaid
flowchart TD
    G[Generador sintético] --> T[(Telemetría normalizada)]
    T --> S[Supervisor LangGraph]
    S --> TR[Agente de triage]
    TR --> C[(Estado compartido del caso)]
    C --> S
    S --> H[Agente de hunting]
    H --> C
    S --> R[Agente de respuesta]
    R --> P{Aprobación humana}
    P -->|Aprobar| F[Control de contención aislado]
    P -->|Rechazar| C
    F --> V[Verificación y rollback]
    V --> C
    C --> I[Informe y línea temporal]
    C --> UI[Dashboard Streamlit]
    KB[Playbooks locales / ATT&CK] --> TR
    KB --> H
    KB --> R
    LLM[Ollama local] --- TR
    LLM --- H
    LLM --- R
```

### Separación de responsabilidades

- El **supervisor** aplica reglas de transición explícitas. No delega el control
  del grafo a una conversación libre entre modelos.
- Los **analizadores deterministas** extraen indicadores, agrupan eventos,
  calculan periodicidad y correlacionan por host, destino y tiempo.
- El **LLM** resume, interpreta evidencia ya calculada y redacta recomendaciones.
- La **política de respuesta** valida los parámetros y exige aprobación antes de
  cualquier cambio de estado.
- El **evaluador** compara la salida final con el ground truth después de la
  ejecución; los agentes nunca consultan esa verdad durante el caso.

## 6. Estado compartido del incidente

El grafo mantendrá un estado tipado semejante a:

```python
class EstadoIncidente(TypedDict):
    run_id: str
    caso_id: str
    alertas: list[dict]
    timeline: list[dict]
    hipotesis: list[str]
    indicadores: list[dict]
    host_comprometido: str | None
    c2: dict | None
    tecnicas_attack: list[str]
    nivel_confianza: float
    recomendacion: dict | None
    aprobacion: dict | None
    contencion: dict | None
    estado: str
    errores: list[dict]
    traza: list[dict]
```

Cada entrada de `traza` tendrá timestamp, agente, acción, parámetros no
sensibles, evidencia consultada, resultado y posible error.

## 7. Flujo del supervisor

```text
inicio
  → triage
  → evaluar_triage
      ├─ alerta descartada → informe
      └─ incidente probable → hunting
  → correlacionar
      ├─ evidencia insuficiente → hunting_refinado (máximo N iteraciones)
      └─ evidencia suficiente → respuesta
  → proponer_contencion
  → aprobación_humana
      ├─ rechazada → informe_sin_ejecucion
      └─ aprobada → ejecutar_contencion
  → verificar_contencion
  → informe_final
  → fin
```

Las rutas y el número máximo de refinamientos serán deterministas. Un fallo del
LLM no podrá saltarse la aprobación ni ejecutar una acción con parámetros no
validados.

## 8. Agentes y contratos

### 8.1 Agente de triage

**Entrada:** alertas iniciales y ventana temporal acotada.

**Herramientas:**

- `consultar_alertas(ventana)`
- `agrupar_por_origen_y_destino(eventos)`
- `mapear_attack(firma)`
- `abrir_caso(evidencia)`

**Salida estructurada:** prioridad, tipo, entidades afectadas, técnicas ATT&CK,
evidencias y decisión `descartar | investigar`.

### 8.2 Agente de hunting

**Entrada:** caso abierto, host o destino pivote y telemetría de red/aplicación.

**Herramientas:**

- `consultar_conexiones(host, ventana)`
- `analizar_periodicidad(conexiones)`
- `correlacionar_dns(destino)`
- `buscar_transferencias_anomalas(host, destino)`

**Salida estructurada:** hipótesis, hallazgos, host comprometido, posible C2,
transferencia correlacionada, técnicas y evidencia fuente.

### 8.3 Agente de respuesta

**Entrada:** hallazgos confirmados y política de contención.

**Herramientas:**

- `proponer_aislamiento(host, motivo, evidencia)`
- `validar_orden(orden)`
- `solicitar_aprobacion(orden)`
- `aplicar_aislamiento(orden_aprobada)`
- `verificar_aislamiento(host)`
- `revertir_aislamiento(host)`

**Salida estructurada:** orden propuesta, aprobación, resultado, verificación y
procedimiento de rollback.

## 9. Aprobación humana y seguridad

La interfaz mostrará la IP/identidad del host, motivo, evidencia, impacto y plan
de reversión. El usuario podrá aprobar o rechazar.

Para evaluación desatendida existirá un modo `auto` claramente marcado como
**aprobación simulada**, nunca como sustituto del flujo humano. Cada aprobación
registrará modo, decisión, timestamp y actor (`humano` o `evaluador`).

La contención afectará solo el estado de una red Docker aislada o un firewall
simulado. Se aplicarán estas reglas:

- lista permitida de hosts internos del escenario;
- prohibición de direcciones del host, gateway, DNS y servicios de Ollama;
- ninguna orden de shell construida con texto producido por el LLM;
- parámetros validados mediante tipos y listas permitidas;
- rollback idempotente;
- registro antes y después de la acción.

## 10. Datos y formatos

El generador usará una semilla fija y producirá JSONL normalizado:

- `output/eventos/alertas.jsonl`
- `output/eventos/red.jsonl`
- `output/eventos/dns.jsonl`
- `output/eventos/aplicacion.jsonl`
- `output/ground_truth.json`

Cada evento incluirá `event_id`, `timestamp`, `source`, `event_type`, entidades y
campos específicos. Los eventos relacionados compartirán identificadores o
atributos correlacionables, pero no una etiqueta explícita de “malicioso”.

## 11. RAG y conocimiento

La base de conocimiento será pequeña, local y versionada:

- playbook de triage de reconocimiento;
- playbook de hunting de beaconing;
- playbook de correlación de exfiltración sobre C2;
- política de aislamiento y rollback;
- fichas ATT&CK de las técnicas cubiertas.

El sistema guardará los fragmentos y fuentes recuperadas. La evaluación separará:

1. recuperación relevante del documento;
2. cita explícita en la salida;
3. afirmaciones soportadas por eventos reales.

## 12. Dashboard Streamlit

La demo tendrá cinco vistas:

1. **Escenario:** fuentes y volumen de telemetría, sin revelar el ground truth.
2. **Orquestación:** nodo actual, agente activo y transiciones del grafo.
3. **Caso compartido:** línea temporal, indicadores, hipótesis y ATT&CK.
4. **Aprobación:** orden, impacto, evidencia y botones aprobar/rechazar.
5. **Resultado:** contención verificada, informe, métricas y opción de rollback.

## 13. Métricas y criterios de éxito

| Métrica | Criterio de aceptación inicial |
|---|---|
| Detección del incidente | El triage abre el caso correcto |
| Correlación de cadena | Reconoce host, C2 y transferencia del mismo incidente |
| Recall de etapas | 4/4 etapas esperadas identificadas |
| Falsos positivos | 0 hosts benignos contenidos |
| Cobertura ATT&CK | Al menos 3/4 técnicas correctas, sin técnicas inventadas |
| Aprobación | 100 % de contenciones pasan por la compuerta |
| Contención | Host correcto aislado y verificación positiva |
| Reversibilidad | Rollback restaura el estado inicial |
| Automatización | Se reportan por separado pasos automáticos y aprobación humana |
| Fundamentación | Toda afirmación crítica referencia eventos fuente |
| Reproducibilidad | Mismo resultado esencial en 3 corridas |
| Tiempo end-to-end | Medido desde alerta inicial hasta contención verificada |

El resultado se considerará esencialmente estable si en tres corridas se mantienen
el host comprometido, el C2, la decisión de contención y la ausencia de falsos
positivos, aunque cambie la redacción del informe.

## 14. Evidencias obligatorias

- telemetría sintética y ground truth;
- trazas por agente y transiciones del supervisor;
- estado compartido final del caso;
- orden de respuesta y aprobación;
- estado antes/después/rollback;
- informe consolidado;
- métricas por corrida y resumen de tres corridas;
- captura del dashboard para el informe/exposición.

## 15. Estructura prevista

```text
labs/lab4_multiagente/
├── DISENO.md
├── PLAN_EJECUCION.md
├── README.md
├── EXPOSICION.md
├── resultados.md
├── .env.example
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── datos/
│   └── generar_incidente.py
├── conocimiento/
│   ├── triage_reconocimiento.md
│   ├── hunting_beaconing.md
│   ├── exfiltracion_c2.md
│   ├── politica_contencion.md
│   └── attack_cadena.md
├── agente/
│   ├── estado.py
│   ├── herramientas.py
│   ├── analizadores.py
│   ├── triage.py
│   ├── hunting.py
│   ├── respuesta.py
│   ├── supervisor.py
│   └── ejecutar.py
├── control/
│   └── enforcer.py
├── ui/
│   └── app.py
├── scripts/
│   └── calcular_metricas.py
├── tests/
└── output/
```

## 16. Riesgos y mitigaciones

| Riesgo | Mitigación |
|---|---|
| Un modelo pequeño produce JSON incompleto | Esquemas, parser tolerante, fallback y validación |
| El supervisor entra en bucle | Transiciones explícitas y máximo de refinamientos |
| El LLM inventa eventos | Herramientas devuelven IDs y el informe exige referencias |
| La demo tarda por CPU | Calentamiento, contexto acotado y análisis determinista |
| La acción afecta algo externo | Red aislada, lista permitida y enforcer sin comandos del LLM |
| “Multiagente” solo nominal | Trazas y contratos separados, cada agente aporta una decisión medible |
| Métricas se contaminan con el ground truth | Evaluador separado; los agentes no pueden leer ese archivo |
| Fallo durante la exposición | Evidencias pregrabadas y modo de reproducción del último caso |

## 17. Fuera de alcance

- explotación real de vulnerabilidades;
- envío o extracción real de datos;
- acceso a redes externas o datos personales;
- ejecución autónoma sin compuerta para acciones de impacto;
- conversación libre e ilimitada entre agentes;
- integrar un SIEM empresarial completo en estas dos semanas.

## 18. Definición de terminado

El Lab 4 estará terminado cuando:

1. se levante con Docker Compose desde un entorno limpio;
2. genere el incidente sintético con semilla fija;
3. ejecute el flujo triage → hunting → respuesta;
4. pause o registre la aprobación antes de contener;
5. contenga el host correcto y permita rollback;
6. produzca trazas e informe con IDs de evidencia;
7. calcule métricas contra el ground truth;
8. repita el resultado esencial en tres corridas;
9. incluya README, resultados y guion de exposición;
10. pase pruebas unitarias y una prueba end-to-end.
