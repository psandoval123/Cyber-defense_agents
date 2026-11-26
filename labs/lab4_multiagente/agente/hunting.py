"""Agente especializado de threat hunting del Lab 4."""

from __future__ import annotations

import json
from typing import Any

from analizadores import correlacionar_cadena
from conocimiento import contexto
from estado import EstadoIncidente, entrada_traza, extender_traza
from modelo import ModeloJSON, consultar_con_fallback


def ejecutar_hunting(state: EstadoIncidente, modelo: ModeloJSON | None = None) -> dict[str, Any]:
    caso = correlacionar_cadena(state["fuentes"])
    host = caso.get("host_pivote")
    canal = caso.get("canal_periodico") or {}
    dns = caso.get("dns") or []
    dominio = dns[0]["query"] if dns else None
    detectadas = sum(1 for etapa in caso.get("etapas", []) if etapa.get("detectada"))
    confianza = round(detectadas / 4, 2)
    conocimiento, fuentes_conocimiento = contexto(
        "hunting beaconing C2 periodicidad DNS transferencia exfiltracion T1071.001 T1041",
        k=3,
    )

    fallback = {
        "hipotesis": (
            f"El host {host} pudo continuar la cadena mediante un canal periódico "
            f"hacia {canal.get('dst_ip', 'un destino por confirmar')}."
        ),
        "resumen": (
            f"La correlación encontró {detectadas}/4 etapas y "
            f"{len(caso.get('evidence_ids', []))} referencias de evidencia."
        ),
    }
    texto, error = consultar_con_fallback(
        modelo,
        system=(
            "Eres el agente de threat hunting de un SOC. Formula una hipótesis y "
            "resume los hallazgos usando solo el JSON recibido. No cambies IP, "
            "dominio, técnica ni IDs. Cada campo debe tener máximo dos frases. "
            "Responde SOLO JSON con 'hipotesis' y 'resumen'."
        ),
        user=json.dumps({
            "conocimiento": conocimiento,
            "host": host,
            "canal": {k: canal.get(k) for k in (
                "dst_ip", "servicios", "puertos", "conexiones", "cv", "periodico"
            )},
            "dns": dns,
            "transferencias": caso.get("transferencias", []),
            "etapas": [
                {
                    "nombre": etapa.get("nombre"),
                    "detectada": etapa.get("detectada"),
                    "attack_id": etapa.get("attack_id"),
                    "cantidad_evidencias": len(etapa.get("evidence_ids", [])),
                }
                for etapa in caso.get("etapas", [])
            ],
        }, ensure_ascii=False),
        fallback=fallback,
        campos_texto=("hipotesis", "resumen"),
    )

    indicadores = [
        {"tipo": "host", "valor": host, "rol": "posible_comprometido"},
        {"tipo": "ip", "valor": canal.get("dst_ip"), "rol": "posible_c2"},
    ]
    if dominio:
        indicadores.append({"tipo": "dominio", "valor": dominio, "rol": "posible_c2"})

    nuevas_etapas = []
    for etapa in caso.get("etapas", [])[1:]:
        if etapa.get("detectada"):
            nuevas_etapas.append({
                "timestamp": None,
                "etapa": etapa["nombre"],
                "agente": "hunting",
                "attack_id": etapa.get("attack_id"),
                "evidence_ids": etapa.get("evidence_ids", []),
            })

    resultado = {
        "decision": "escalar_respuesta" if caso.get("incidente_probable") else "refinar",
        "hipotesis": texto["hipotesis"],
        "resumen": texto["resumen"],
        "host_comprometido": host,
        "c2_ip": canal.get("dst_ip"),
        "c2_dominio": dominio,
        "etapas": caso.get("etapas", []),
        "transferencias": caso.get("transferencias", []),
        "tecnicas_attack": caso.get("tecnicas_attack", []),
        "evidence_ids": caso.get("evidence_ids", []),
        "confianza": confianza,
        "fuentes_conocimiento": fuentes_conocimiento,
        "llm_fallback": bool(error),
    }
    errores = list(state.get("errores", []))
    if error:
        errores.append({"agente": "hunting", "tipo": "llm_fallback", "detalle": error})

    return {
        "hunting": resultado,
        "estado": "hunting_completo" if caso.get("incidente_probable") else "hunting_inconcluso",
        "host_comprometido": host,
        "c2": {"ip": canal.get("dst_ip"), "dominio": dominio} if canal else None,
        "tecnicas_attack": caso.get("tecnicas_attack", []),
        "nivel_confianza": confianza,
        "hipotesis": [*state.get("hipotesis", []), texto["hipotesis"]],
        "indicadores": [*state.get("indicadores", []), *indicadores],
        "timeline": [*state.get("timeline", []), *nuevas_etapas],
        "iteraciones_hunting": state.get("iteraciones_hunting", 0) + 1,
        "errores": errores,
        "traza": extender_traza(state, entrada_traza(
            "hunting", "correlacionar_cadena",
            evidencia=caso.get("evidence_ids", []),
            detalle={"decision": resultado["decision"], "confianza": confianza,
                     "etapas_detectadas": detectadas},
        )),
    }
