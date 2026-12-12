# Agente de triage

El agente de triage (lado defensivo) razona sobre alertas de los sensores,
las clasifica, las enriquece con MITRE ATT&CK y abre casos/informes.

Su **primera implementación ejecutable** vive en el Laboratorio 1:

- Código: [`labs/lab1_deteccion/agente/`](../../labs/lab1_deteccion/agente/)
- Guía y ejecución: [`labs/lab1_deteccion/README.md`](../../labs/lab1_deteccion/README.md)

Allí el agente detecta **reconocimiento automatizado** (patrón ReAct sobre un
LLM local con Ollama).

Su segunda implementación participa en el flujo coordinado del Laboratorio 4:

- Código: [`labs/lab4_multiagente/agente/triage.py`](../../labs/lab4_multiagente/agente/triage.py)
- Orquestador: [`labs/lab4_multiagente/agente/supervisor.py`](../../labs/lab4_multiagente/agente/supervisor.py)
- Guía: [`labs/lab4_multiagente/README.md`](../../labs/lab4_multiagente/README.md)
