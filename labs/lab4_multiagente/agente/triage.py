"""Agente especializado de triage del Lab 4."""

from __future__ import annotations

import json
from typing import Any

from analizadores import seleccionar_alerta_inicial
from conocimiento import contexto
from estado import EstadoIncidente, entrada_traza, extender_traza
from modelo import ModeloJSON, consultar_con_fallback


def ejecutar_triage(state: EstadoIncidente, modelo: ModeloJSON | None = None) -> dict[str, Any]:
    alertas = state["fuentes"]["alertas"]
    alerta = seleccionar_alerta_inicial(alertas)
    if alerta is None:
        resultado = {
            "decision": "descartar",
            "prioridad": "sin_alertas",
            "resumen": "No hay alertas para analizar.",
            "evidence_ids": [],
        }
        return {
            "triage": resultado,
            "estado": "cerrado_sin_incidente",
            "traza": extender_traza(
                state, entrada_traza("triage", "seleccionar_alerta", resultado="sin_alertas")
            ),
        }

    severidad = int(alerta.get("severity", 99))
    categoria = alerta.get("category", "")
    investigar = severidad <= 2 and categoria == "attempted-recon"
    evidence_ids = [alerta["event_id"], *alerta.get("related_event_ids", [])]
    conocimiento, fuentes_conocimiento = contexto(
        f"triage reconocimiento {categoria} T1046", k=2
    )
    fallback = {
        "resumen": (
            f"La alerta {alerta['event_id']} registra reconocimiento contra "
            f"{alerta.get('dst_ip')}; requiere investigación del host objetivo."
        )
    }
    texto, error = consultar_con_fallback(
        modelo,
        system=(
            "Eres el agente de triage de un SOC. Resume únicamente la evidencia "
            "entregada. No inventes IP, técnica ni evento. Responde JSON con "
            "el campo 'resumen'."
        ),
        user=json.dumps({
            "conocimiento": conocimiento,
            "alerta": {k: alerta.get(k) for k in (
                "event_id", "timestamp", "severity", "category", "signature",
                "src_ip", "dst_ip", "related_event_ids"
            )}
        }, ensure_ascii=False),
        fallback=fallback,
        campos_texto=("resumen",),
    )
    resultado = {
        "decision": "investigar" if investigar else "descartar",
        "prioridad": "alta" if severidad <= 2 else "baja",
        "tipo": categoria,
        "src_ip": alerta.get("src_ip"),
        "dst_ip": alerta.get("dst_ip"),
        "tecnicas_attack": ["T1046"] if investigar else [],
        "evidence_ids": evidence_ids,
        "resumen": texto["resumen"],
        "fuentes_conocimiento": fuentes_conocimiento,
        "llm_fallback": bool(error),
    }
    errores = list(state.get("errores", []))
    if error:
        errores.append({"agente": "triage", "tipo": "llm_fallback", "detalle": error})

    return {
        "triage": resultado,
        "estado": "triage_completo" if investigar else "cerrado_sin_incidente",
        "host_comprometido": alerta.get("dst_ip") if investigar else None,
        "tecnicas_attack": resultado["tecnicas_attack"],
        "nivel_confianza": 0.90 if investigar else 0.20,
        "timeline": [*state.get("timeline", []), {
            "timestamp": alerta["timestamp"],
            "etapa": "reconocimiento",
            "agente": "triage",
            "evidence_ids": evidence_ids,
        }],
        "errores": errores,
        "traza": extender_traza(state, entrada_traza(
            "triage", "clasificar_alerta", evidencia=evidence_ids,
            detalle={"decision": resultado["decision"], "prioridad": resultado["prioridad"]},
        )),
    }
