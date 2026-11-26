"""Agente especializado de respuesta del Lab 4.

En esta fase el agente solo propone una orden estructurada. La ejecución se
implementa detrás de una compuerta de aprobación en el componente de control.
"""

from __future__ import annotations

import ipaddress
import json
from typing import Any

from conocimiento import contexto
from estado import EstadoIncidente, entrada_traza, extender_traza
from modelo import ModeloJSON, consultar_con_fallback

REDES_INTERNAS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def _es_host_interno(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        direccion = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(direccion in red for red in REDES_INTERNAS)


def ejecutar_respuesta(state: EstadoIncidente, modelo: ModeloJSON | None = None) -> dict[str, Any]:
    hunting = state.get("hunting", {})
    host = hunting.get("host_comprometido") or state.get("host_comprometido")
    evidencia = list(hunting.get("evidence_ids", []))
    valida = (
        hunting.get("decision") == "escalar_respuesta"
        and _es_host_interno(host)
        and bool(evidencia)
        and state.get("nivel_confianza", 0) >= 0.75
    )
    if not valida:
        resultado = {
            "decision": "no_proponer",
            "motivo": "evidencia_o_objetivo_insuficiente",
            "orden": None,
        }
        return {
            "respuesta": resultado,
            "estado": "cerrado_sin_contencion",
            "traza": extender_traza(state, entrada_traza(
                "respuesta", "validar_propuesta", evidencia=evidencia,
                resultado="rechazada_por_politica",
            )),
        }

    orden_id = f"ORD-{state['run_id']}-AISLAR"
    conocimiento, fuentes_conocimiento = contexto(
        "politica aislamiento aprobacion rollback contencion", k=2
    )
    fallback = {
        "motivo": (
            f"Aislar {host} por correlación de reconocimiento, acceso anómalo, "
            "C2 periódico y transferencia de volumen alto."
        ),
        "impacto": "El host perderá conectividad con los demás servicios del laboratorio.",
    }
    texto, error = consultar_con_fallback(
        modelo,
        system=(
            "Eres el agente de respuesta de un SOC. Redacta motivo e impacto para "
            "una propuesta de aislamiento. Usa solo la evidencia recibida y no "
            "cambies el objetivo. Responde JSON con 'motivo' e 'impacto'."
        ),
        user=json.dumps({
            "conocimiento": conocimiento,
            "objetivo": host,
            "c2": state.get("c2"),
            "tecnicas": state.get("tecnicas_attack", []),
            "confianza": state.get("nivel_confianza"),
            "evidence_ids": evidencia,
        }, ensure_ascii=False),
        fallback=fallback,
        campos_texto=("motivo", "impacto"),
    )
    orden = {
        "orden_id": orden_id,
        "accion": "aislar_host",
        "objetivo": host,
        "motivo": texto["motivo"],
        "impacto": texto["impacto"],
        "evidence_ids": evidencia,
        "requiere_aprobacion": True,
        "estado": "pendiente_aprobacion",
        "rollback": {"accion": "restaurar_host", "objetivo": host},
    }
    errores = list(state.get("errores", []))
    if error:
        errores.append({"agente": "respuesta", "tipo": "llm_fallback", "detalle": error})
    resultado = {
        "decision": "solicitar_aprobacion",
        "orden": orden,
        "fuentes_conocimiento": fuentes_conocimiento,
        "llm_fallback": bool(error),
    }
    return {
        "respuesta": resultado,
        "estado": "pendiente_aprobacion",
        "errores": errores,
        "traza": extender_traza(state, entrada_traza(
            "respuesta", "proponer_aislamiento", evidencia=evidencia,
            detalle={"orden_id": orden_id, "objetivo": host,
                     "requiere_aprobacion": True},
        )),
    }
