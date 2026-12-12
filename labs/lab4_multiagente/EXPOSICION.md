# Guion de exposición — Lab 4

Duración objetivo: **10–12 minutos**. La narrativa cierra el recorrido del
proyecto: detectar → responder → cazar → **coordinar el incidente completo**.

## 0. Preparación previa

```bash
cd labs/lab4_multiagente
cp .env.example .env                    # solo si no existe
docker compose up -d --build
docker compose exec ollama ollama list  # debe mostrar llama3.2:3b

docker compose exec coordinador \
  python3 -m unittest discover -s tests -v

# Calentamiento del modelo. El rollback deja el laboratorio listo.
docker compose exec coordinador \
  python3 agente/ejecutar.py --auto-aprobar --rollback-final

docker compose exec -d coordinador streamlit run ui/app.py \
  --server.address 0.0.0.0 --server.port 8501 --server.headless true
open http://localhost:8502
```

Comprueba que el dashboard carga la última corrida. Así existe un plan B si el
modelo tarda durante la presentación.

## 1. Apertura — problema (1 minuto)

> “Los tres laboratorios anteriores resolvían tareas separadas. En un SOC real,
> detectar una alerta no basta: hay que investigar qué ocurrió después, decidir
> una respuesta y controlar su impacto. Este laboratorio estudia esa
> coordinación.”

Explica que el escenario tiene cuatro etapas sintéticas:

1. reconocimiento;
2. acceso anómalo a una aplicación;
3. C2 beaconing sin alerta;
4. transferencia de volumen alto por el mismo canal.

Aclara que no se ejecuta explotación ni exfiltración: solo telemetría sintética.

## 2. Arquitectura y controles (2 minutos)

Muestra el diagrama del README o la pestaña **Orquestación**.

- El **supervisor LangGraph** controla las transiciones.
- **Triage** prioriza la alerta inicial.
- **Hunting** pivota desde el host y busca actividad sin firma.
- **Respuesta** propone el aislamiento.
- El **humano** aprueba o rechaza.
- El **enforcer** valida lista permitida, ejecuta el estado simulado y verifica.

Frase clave:

> “El LLM puede explicar la evidencia; no puede cambiar el objetivo, saltarse la
> aprobación ni construir un comando.”

## 3. Ejecutar la orquestación (2–3 minutos)

En el dashboard pulsa **Ejecutar incidente**.

Mientras corre, narra:

1. Triage selecciona `ALT-RECON-001`, conserva sus IDs y abre investigación.
2. Hunting correlaciona aplicación, periodicidad, DNS y transferencia.
3. Descarta el NTP porque pertenece a otro host y contexto.
4. Respuesta propone aislar `10.10.10.20`.
5. El supervisor termina en `esperando_aprobacion`.

En **Línea temporal**, señala las cuatro técnicas:

- T1046;
- T1190;
- T1071.001;
- T1041.

## 4. Human-in-the-loop (2 minutos)

Abre **Aprobación y control**. Antes de pulsar, muestra:

- objetivo;
- motivo;
- impacto;
- IDs de evidencia;
- plan de rollback.

Pulsa **Aprobar aislamiento**.

> “La aprobación se vincula al ID de la orden y al objetivo. Una aprobación para
> otra orden o una IP fuera de la lista permitida es rechazada.”

Muestra `aislado: true`. Después pulsa **Ejecutar rollback** y muestra
`aislado: false`.

## 5. Evidencia y métricas (2 minutos)

En la pestaña **Evidencia** muestra la traza por agente y los IDs de eventos.
Ejecuta o enseña el resumen ya calculado:

```bash
python3 scripts/calcular_metricas.py \
  --modo-modelo ollama --batch-id evaluacion-final-v1
```

Explica las métricas principales:

- recall de las cuatro etapas;
- correlación correcta de host/C2/dominio;
- cobertura ATT&CK;
- cero falsos positivos de contención;
- 100 % de acciones de impacto pasando por la compuerta;
- rollback y reproducibilidad.

No anuncies cifras que aún no estén en `output/metricas/resumen.json`.

## 6. Cierre (1 minuto)

> “El aporte del Lab 4 no es usar más prompts. Es separar responsabilidades,
> compartir evidencia estructurada y mantener controles deterministas alrededor
> del modelo. La automatización acelera el análisis, pero la acción de impacto
> continúa bajo política, aprobación y rollback.”

## 7. Preguntas probables

### ¿Por qué multiagente y no un agente con todas las herramientas?

La separación permite medir qué rol produjo cada hallazgo, limitar permisos y
probar cada etapa de forma aislada. El supervisor evita una conversación libre e
impredecible.

### ¿El LLM descubrió el beacon?

El cálculo de periodicidad es determinista. El agente de hunting coordina,
interpreta y resume la correlación con DNS y transferencia. Esto evita pedir al
modelo cálculos numéricos poco confiables.

### ¿Por qué la contención es simulada?

El objetivo del Lab 4 es evaluar orquestación y controles. El Lab 2 ya demostró
iptables dentro de una red aislada. Aquí se reduce el riesgo y se hace visible la
política: lista permitida, aprobación vinculada, verificación e idempotencia.

### ¿Cómo sabes que los agentes no “vieron la respuesta”?

Los agentes reciben únicamente `output/eventos/*.jsonl`. El ground truth está en
un archivo separado y solo lo importa `scripts/calcular_metricas.py`.

### ¿Qué ocurre si Ollama devuelve JSON inválido?

Cada agente tiene un fallback determinista. La salida del LLM solo puede reemplazar
campos textuales; IP, técnicas, evidencia y orden provienen de herramientas y
políticas.

### ¿Qué significa T1190 si no hubo explotación real?

El escenario representa telemetría compatible con abuso de una aplicación
expuesta. El informe conserva la incertidumbre y no afirma que se ejecutó una
explotación real.

### ¿Esto está listo para producción?

No. Faltan integración con SIEM/SOAR, identidad fuerte del aprobador, persistencia
transaccional, gestión de secretos y pruebas sobre telemetría real anonimizada. Es
un laboratorio controlado y reproducible.

## 8. Plan de contingencia

Si Ollama tarda o falla:

1. pulsa **Cargar última corrida**;
2. explica la traza real guardada;
3. si necesitas ejecutar, desactiva **Usar Ollama** y demuestra el fallback;
4. conserva siempre la aprobación y el rollback en vivo.

La demo no debe depender de internet ni de descargar modelos ese día.
