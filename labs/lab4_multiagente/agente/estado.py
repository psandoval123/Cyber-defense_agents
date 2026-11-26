"""Estado compartido y utilidades de trazabilidad del Lab 4."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, TypedDict


class EstadoIncidente(TypedDict, total=False):
    run_id: str
    caso_id: str
    estado: str
    fuentes: dict[str, list[dict[str, Any]]]
    triage: dict[str, Any]
    hunting: dict[str, Any]
    respuesta: dict[str, Any]
    aprobacion: dict[str, Any]
    contencion: dict[str, Any]
    timeline: list[dict[str, Any]]
    hipotesis: list[str]
    indicadores: list[dict[str, Any]]
    host_comprometido: str | None
    c2: dict[str, Any] | None
    tecnicas_attack: list[str]
    nivel_confianza: float
    iteraciones_hunting: int
    errores: list[dict[str, Any]]
    traza: list[dict[str, Any]]
    modo_modelo: str
    motor_orquestacion: str
    batch_id: str | None
    inicio_ejecucion: str
    fin_orquestacion: str
    tiempo_orquestacion_s: float


def ahora_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def crear_estado(run_id: str, fuentes: dict[str, list[dict[str, Any]]]) -> EstadoIncidente:
    return {
        "run_id": run_id,
        "caso_id": f"CASO-{run_id}",
        "estado": "nuevo",
        "fuentes": fuentes,
        "timeline": [],
        "hipotesis": [],
        "indicadores": [],
        "host_comprometido": None,
        "c2": None,
        "tecnicas_attack": [],
        "nivel_confianza": 0.0,
        "iteraciones_hunting": 0,
        "errores": [],
        "traza": [],
    }


def entrada_traza(agente: str, accion: str, *, evidencia: list[str] | None = None,
                   resultado: str = "ok", detalle: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "timestamp": ahora_iso(),
        "agente": agente,
        "accion": accion,
        "evidencia": evidencia or [],
        "resultado": resultado,
        "detalle": detalle or {},
    }


def extender_traza(state: EstadoIncidente, entrada: dict[str, Any]) -> list[dict[str, Any]]:
    return [*state.get("traza", []), entrada]
