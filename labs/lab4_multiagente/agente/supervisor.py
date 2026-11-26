"""Supervisor LangGraph para coordinar triage, hunting y respuesta."""

from __future__ import annotations

from typing import Any

from estado import EstadoIncidente, entrada_traza, extender_traza
from hunting import ejecutar_hunting
from modelo import ModeloJSON
from respuesta import ejecutar_respuesta
from triage import ejecutar_triage

MAX_REFINAMIENTOS = 2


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
