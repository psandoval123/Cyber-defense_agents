# ADR-002 — Orquestación multiagente con supervisor y estado compartido

- **Estado:** aceptada para implementación
- **Alcance:** Laboratorio 4

## Contexto

Los laboratorios 1, 2 y 3 validan triage, respuesta y hunting por separado. El
proyecto necesita evaluar si esas capacidades pueden colaborar sobre un mismo
incidente sin perder trazabilidad ni control humano sobre acciones de impacto.

Una conversación libre entre agentes sería difícil de repetir, medir y limitar.
También permitir que un LLM elija y ejecute comandos de contención introduciría
un riesgo innecesario.

## Decisión

Se implementará un supervisor con LangGraph y estado compartido tipado. El grafo
coordinará tres agentes especializados:

- triage;
- hunting;
- respuesta.

Las transiciones, límites de iteración y compuerta de aprobación serán
explícitos. Los cálculos y la correlación de eventos se implementarán con
herramientas deterministas. Los LLM se limitarán a interpretar evidencia,
proponer hipótesis y redactar salidas estructuradas.

La contención se ejecutará mediante un componente separado que:

- valida una orden tipada;
- restringe los objetivos a una lista permitida;
- exige aprobación registrada;
- no acepta comandos generados por el LLM;
- conserva estado y permite rollback idempotente.

## Alternativas consideradas

### Un único agente con todas las herramientas

Es más sencillo, pero no permite medir la coordinación entre roles y mezcla las
responsabilidades de investigación y respuesta.

### Conversación multiagente sin supervisor

Es visualmente atractiva, pero dificulta reproducibilidad, límites de iteración y
garantías sobre la aprobación.

### Integración inmediata con un SIEM/SOAR completo

Se aproxima más a producción, pero excede el plazo de dos semanas y aumenta los
puntos de fallo de la demostración. El laboratorio usará eventos normalizados y
contratos que permitan una integración futura.

## Consecuencias

### Positivas

- Las decisiones y responsabilidades quedan separadas.
- El flujo puede probarse sin depender del LLM.
- La aprobación humana no puede omitirse por una salida del modelo.
- Las trazas permiten atribuir cada hallazgo a un agente y una evidencia.
- El laboratorio integra los resultados de los tres laboratorios previos.

### Costes y limitaciones

- Hay más contratos y estado que mantener.
- La coordinación es controlada, no una autonomía multiagente abierta.
- El escenario usa telemetría sintética y no demuestra integración con un SOC
  real.
- El modelo local puede variar en redacción; las métricas deben evaluar entidades
  y decisiones estructuradas, no texto libre.
