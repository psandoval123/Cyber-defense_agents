# Arquitectura propuesta

## Principios

- Despliegue reproducible mediante Docker Compose.
- Redes internas aisladas para los servicios del laboratorio.
- Datos sintéticos y escenarios controlados.
- Separación entre recolección, análisis, decisión y respuesta.
- Trazabilidad de entradas, herramientas invocadas, decisiones y resultados.
- Intervención manual para acciones con impacto antes de automatizarlas.

## Componentes

| Capa | Componentes previstos | Responsabilidad |
|---|---|---|
| Generación controlada | Scripts y datos sintéticos | Producir eventos reproducibles |
| Sensores | Suricata, Zeek y Wazuh | Generar telemetría y alertas |
| Análisis | SIEM o almacenamiento de eventos | Normalizar, consultar y correlacionar |
| Agentes | Triage, respuesta, hunting y supervisor multiagente | Razonar sobre tareas acotadas, compartir estado y registrar trazabilidad |
| Herramientas | Consulta SIEM, enriquecimiento IOC, caso, informe y bloqueo simulado | Ejecutar acciones con contratos explícitos |
| Gestión de casos | TheHive y componentes compatibles | Registrar incidentes, observables y acciones |
| Evidencias | `data/`, `assets/`, `notebooks/` e `informe/` | Conservar resultados verificables |

## Flujo lógico

```mermaid
flowchart LR
    A[Datos sintéticos y escenarios] --> B[Suricata / Zeek / Wazuh]
    B --> C[Eventos y alertas normalizados]
    C --> D[Agente de triage]
    D --> E[Consulta SIEM]
    D --> F[Enriquecimiento IOC]
    D --> G[Creación de caso]
    G --> H[TheHive]
    D --> I[Informe y evidencia]
    I --> J[data / notebooks / informe]
    C --> K[Agente de hunting]
    K --> E
    H --> L[Agente de respuesta]
    L --> M[Respuesta simulada y trazable]
```

## Evolución implementada en el Laboratorio 4

El Laboratorio 4 añade un supervisor LangGraph sobre los tres agentes. El
supervisor mantiene un caso compartido, aplica transiciones explícitas y detiene
el flujo en una compuerta de aprobación. La contención se ejecuta mediante un
enforcer separado, restringido a una lista permitida y con rollback idempotente.
Los agentes solo reciben telemetría operativa; el ground truth permanece separado
y se utiliza después por el evaluador.

## Límites iniciales

La primera versión se diseñó sin bloqueos reales ni acciones destructivas. El Lab
2 validó un bloqueo con `iptables` dentro de una red Docker aislada; el Lab 4 usa
un estado de aislamiento simulado para concentrar la evaluación en coordinación,
aprobación, trazabilidad y reversibilidad.

La elección concreta de SIEM, almacenamiento, modelo local y mecanismo de RAG se validará durante el diseño de infraestructura. No se fijan credenciales ni resultados en esta fase.

## Preguntas abiertas

- ¿Qué combinación mínima de servicios cabe en el entorno disponible?
- ¿Qué formato común tendrán los eventos entre sensores y agentes?
- ¿Qué tareas requieren aprobación manual?
- ¿Qué modelo local será suficiente para los escenarios?
- ¿Qué evidencia será obligatoria para considerar válida una respuesta?
