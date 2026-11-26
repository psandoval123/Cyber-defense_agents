"""Supervisor LangGraph para coordinar triage, hunting y respuesta."""

from __future__ import annotations

import os
from typing import Any, Protocol

from estado import EstadoIncidente, ahora_iso, entrada_traza, extender_traza
from hunting import ejecutar_hunting
from modelo import ModeloJSON
from respuesta import ejecutar_respuesta
from triage import ejecutar_triage

MAX_REFINAMIENTOS = max(1, int(os.getenv("LAB_MAX_REFINAMIENTOS", "2")))


def nodo_compuerta(state: EstadoIncidente) -> dict[str, Any]:
    """Detiene el flujo antes de toda acción de impacto."""
    orden = state.get("respuesta", {}).get("orden")
    if not orden or not orden.get("requiere_aprobacion"):
        errores = [*state.get("errores", []), {
            "agente": "supervisor",
            "tipo": "orden_invalida",
            "detalle": "La orden no declara aprobación obligatoria",
        }]
        return {
            "estado": "cerrado_sin_contencion",
            "errores": errores,
            "traza": extender_traza(state, entrada_traza(
                "supervisor", "compuerta_aprobacion", resultado="orden_invalida"
            )),
        }
    return {
        "estado": "esperando_aprobacion",
        "aprobacion": {
            "estado": "pendiente",
            "orden_id": orden["orden_id"],
            "objetivo": orden["objetivo"],
        },
        "traza": extender_traza(state, entrada_traza(
            "supervisor", "compuerta_aprobacion",
            evidencia=orden.get("evidence_ids", []), resultado="pausa",
            detalle={"orden_id": orden["orden_id"], "objetivo": orden["objetivo"]},
        )),
    }


def nodo_cierre(state: EstadoIncidente) -> dict[str, Any]:
    return {
        "estado": state.get("estado", "cerrado"),
        "traza": extender_traza(state, entrada_traza(
            "supervisor", "cerrar_flujo", resultado=state.get("estado", "cerrado")
        )),
    }


def _ruta_triage(state: EstadoIncidente) -> str:
    return "investigar" if state.get("triage", {}).get("decision") == "investigar" else "cerrar"


def _ruta_hunting(state: EstadoIncidente) -> str:
    if state.get("hunting", {}).get("decision") == "escalar_respuesta":
        return "responder"
    if state.get("iteraciones_hunting", 0) < MAX_REFINAMIENTOS:
        return "refinar"
    return "cerrar"


def _ruta_respuesta(state: EstadoIncidente) -> str:
    return "aprobar" if state.get("respuesta", {}).get("decision") == "solicitar_aprobacion" else "cerrar"


def construir_grafo(modelo: ModeloJSON | None = None):
    """Compila el flujo LangGraph. La dependencia se importa aquí."""
    try:
        from langgraph.graph import END, START, StateGraph
    except ImportError as exc:
        raise RuntimeError(
            "Falta 'langgraph'. Instala requirements.txt o usa "
            "ejecutar_hasta_aprobacion_manual para pruebas sin dependencias."
        ) from exc

    grafo = StateGraph(EstadoIncidente)
    grafo.add_node("triage", lambda state: ejecutar_triage(state, modelo))
    grafo.add_node("hunting", lambda state: ejecutar_hunting(state, modelo))
    grafo.add_node("respuesta", lambda state: ejecutar_respuesta(state, modelo))
    grafo.add_node("compuerta", nodo_compuerta)
    grafo.add_node("cierre", nodo_cierre)
    grafo.add_edge(START, "triage")
    grafo.add_conditional_edges(
        "triage", _ruta_triage, {"investigar": "hunting", "cerrar": "cierre"}
    )
    grafo.add_conditional_edges(
        "hunting", _ruta_hunting,
        {"responder": "respuesta", "refinar": "hunting", "cerrar": "cierre"},
    )
    grafo.add_conditional_edges(
        "respuesta", _ruta_respuesta, {"aprobar": "compuerta", "cerrar": "cierre"}
    )
    grafo.add_edge("compuerta", END)
    grafo.add_edge("cierre", END)
    return grafo.compile()


def _aplicar(state: EstadoIncidente, cambios: dict[str, Any]) -> EstadoIncidente:
    nuevo: EstadoIncidente = dict(state)  # type: ignore[assignment]
    nuevo.update(cambios)
    return nuevo


def ejecutar_hasta_aprobacion_manual(
    state: EstadoIncidente, modelo: ModeloJSON | None = None
) -> EstadoIncidente:
    """Ejecuta los mismos nodos sin LangGraph para pruebas unitarias.

    No contiene un host. Siempre termina en la compuerta o en un cierre seguro.
    """
    actual = _aplicar(state, ejecutar_triage(state, modelo))
    if _ruta_triage(actual) == "cerrar":
        return _aplicar(actual, nodo_cierre(actual))

    while True:
        actual = _aplicar(actual, ejecutar_hunting(actual, modelo))
        ruta = _ruta_hunting(actual)
        if ruta == "responder":
            break
        if ruta == "cerrar":
            return _aplicar(actual, nodo_cierre(actual))

    actual = _aplicar(actual, ejecutar_respuesta(actual, modelo))
    if _ruta_respuesta(actual) == "cerrar":
        return _aplicar(actual, nodo_cierre(actual))
    return _aplicar(actual, nodo_compuerta(actual))


class EnforcerLike(Protocol):
    def aplicar(self, orden: dict[str, Any], aprobacion: dict[str, Any]) -> dict[str, Any]: ...
    def verificar(self, host: str) -> dict[str, Any]: ...
    def rollback(self, host: str, actor: str) -> dict[str, Any]: ...


def continuar_tras_aprobacion(
    state: EstadoIncidente,
    *,
    aprobado: bool,
    actor: str,
    modo: str,
    enforcer: EnforcerLike,
) -> EstadoIncidente:
    """Reanuda el caso desde la compuerta y aplica una decisión registrada."""
    if state.get("estado") != "esperando_aprobacion":
        raise ValueError("El caso no está esperando aprobación")
    orden = state.get("respuesta", {}).get("orden")
    if not orden:
        raise ValueError("No existe una orden para aprobar")
    if modo not in {"manual", "auto_evaluador"}:
        raise ValueError("Modo de aprobación inválido")
    if not actor.strip():
        raise ValueError("La decisión debe identificar un actor")

    aprobacion = {
        "timestamp": ahora_iso(),
        "decision": "aprobada" if aprobado else "rechazada",
        "orden_id": orden["orden_id"],
        "objetivo": orden["objetivo"],
        "actor": actor.strip(),
        "modo": modo,
    }
    respuesta = dict(state["respuesta"])
    orden_actualizada = dict(orden)

    if not aprobado:
        orden_actualizada["estado"] = "rechazada"
        respuesta["orden"] = orden_actualizada
        return _aplicar(state, {
            "estado": "cerrado_sin_contencion",
            "aprobacion": aprobacion,
            "respuesta": respuesta,
            "traza": extender_traza(state, entrada_traza(
                "supervisor", "registrar_aprobacion", resultado="rechazada",
                detalle={"orden_id": orden["orden_id"], "actor": actor, "modo": modo},
            )),
        })

    try:
        aplicacion = enforcer.aplicar(orden, aprobacion)
        verificacion = enforcer.verificar(orden["objetivo"])
        if not verificacion.get("aislado"):
            raise RuntimeError("La verificación no confirmó el aislamiento")
    except Exception as exc:  # noqa: BLE001 - debe cerrar de forma segura
        errores = [*state.get("errores", []), {
            "agente": "supervisor",
            "tipo": "error_contencion",
            "detalle": f"{type(exc).__name__}: {exc}",
        }]
        return _aplicar(state, {
            "estado": "error_contencion",
            "aprobacion": aprobacion,
            "errores": errores,
            "traza": extender_traza(state, entrada_traza(
                "supervisor", "ejecutar_contencion", resultado="error",
                detalle={"error": f"{type(exc).__name__}: {exc}"},
            )),
        })

    orden_actualizada["estado"] = "aplicada"
    respuesta["orden"] = orden_actualizada
    contencion = {
        "objetivo": orden["objetivo"],
        "orden_id": orden["orden_id"],
        "aplicacion": aplicacion,
        "verificacion": verificacion,
        "rollback_disponible": True,
    }
    traza = extender_traza(state, entrada_traza(
        "control", "aplicar_aislamiento", evidencia=orden.get("evidence_ids", []),
        detalle={"objetivo": orden["objetivo"], "orden_id": orden["orden_id"]},
    ))
    temporal = _aplicar(state, {"traza": traza})
    traza = extender_traza(temporal, entrada_traza(
        "control", "verificar_aislamiento", resultado="confirmado",
        detalle={"objetivo": orden["objetivo"]},
    ))
    return _aplicar(state, {
        "estado": "contenido",
        "aprobacion": aprobacion,
        "respuesta": respuesta,
        "contencion": contencion,
        "traza": traza,
    })


def ejecutar_rollback(
    state: EstadoIncidente, *, actor: str, enforcer: EnforcerLike
) -> EstadoIncidente:
    """Revierte una contención; repetirlo conserva un resultado seguro."""
    contencion = state.get("contencion")
    if not contencion or not contencion.get("objetivo"):
        raise ValueError("El caso no tiene una contención reversible")
    if not actor.strip():
        raise ValueError("El rollback debe identificar un actor")
    host = contencion["objetivo"]
    resultado = enforcer.rollback(host, actor.strip())
    verificacion = enforcer.verificar(host)
    if verificacion.get("aislado"):
        raise RuntimeError("El host continúa aislado tras el rollback")
    contencion_actualizada = dict(contencion)
    contencion_actualizada.update({
        "rollback": resultado,
        "verificacion_rollback": verificacion,
        "rollback_disponible": False,
    })
    return _aplicar(state, {
        "estado": "rollback_completo",
        "contencion": contencion_actualizada,
        "traza": extender_traza(state, entrada_traza(
            "control", "rollback", resultado=resultado["resultado"],
            detalle={"objetivo": host, "actor": actor.strip()},
        )),
    })
