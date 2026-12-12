#!/usr/bin/env python3
"""Ejecuta el flujo multiagente del Lab 4 y conserva sus evidencias."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BASE = Path(__file__).resolve().parent.parent
for ruta in (BASE, BASE / "agente", BASE / "control", BASE / "datos"):
    if str(ruta) not in sys.path:
        sys.path.insert(0, str(ruta))

from analizadores import cargar_fuentes
from enforcer import Enforcer
from estado import EstadoIncidente, ahora_iso, crear_estado
from modelo import OllamaLocal
from supervisor import (
    construir_grafo,
    continuar_tras_aprobacion,
    ejecutar_hasta_aprobacion_manual,
    ejecutar_rollback,
)

OUTPUT = BASE / "output"
EVENTOS = OUTPUT / "eventos"
CASOS = OUTPUT / "casos"
TRAZAS = OUTPUT / "trazas"
ORDENES = OUTPUT / "ordenes"
INFORMES = OUTPUT / "informes"
CONTROL = OUTPUT / "control" / "estado.json"


def nuevo_run_id() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")


def hosts_permitidos() -> list[str]:
    valor = os.getenv("LAB_HOSTS_PERMITIDOS", "10.10.10.20")
    return [host.strip() for host in valor.split(",") if host.strip()]


def crear_modelo():
    return OllamaLocal(
        host=os.getenv("OLLAMA_HOST", "http://ollama:11434"),
        modelo=os.getenv("LAB_MODELO", "llama3.2:3b"),
        temperatura=float(os.getenv("LAB_TEMPERATURA", "0")),
    )


def iniciar_caso(*, modelo=None, usar_langgraph: bool = True,
                 run_id: str | None = None,
                 batch_id: str | None = None) -> EstadoIncidente:
    run_id = run_id or nuevo_run_id()
    fuentes = cargar_fuentes(EVENTOS)
    estado = crear_estado(run_id, fuentes)
    estado["modo_modelo"] = "fallback_determinista" if modelo is None else "ollama"
    estado["motor_orquestacion"] = "langgraph" if usar_langgraph else "runner_pruebas"
    estado["batch_id"] = batch_id
    estado["inicio_ejecucion"] = ahora_iso()
    inicio = time.monotonic()
    if usar_langgraph:
        final = construir_grafo(modelo).invoke(estado)
    else:
        final = ejecutar_hasta_aprobacion_manual(estado, modelo)
    final["fin_orquestacion"] = ahora_iso()
    final["tiempo_orquestacion_s"] = round(time.monotonic() - inicio, 3)
    return final


def _estado_publicable(state: EstadoIncidente) -> dict[str, Any]:
    """Evita duplicar toda la telemetría dentro del archivo del caso."""
    return {clave: valor for clave, valor in state.items() if clave != "fuentes"}


def escribir_informe(state: EstadoIncidente) -> Path:
    INFORMES.mkdir(parents=True, exist_ok=True)
    run_id = state["run_id"]
    triage = state.get("triage", {})
    hunting = state.get("hunting", {})
    respuesta = state.get("respuesta", {})
    orden = respuesta.get("orden") or {}
    aprobacion = state.get("aprobacion", {})
    contencion = state.get("contencion", {})
    lineas = [
        f"# Informe de incidente multiagente — {run_id}",
        "",
        f"- **Caso:** `{state.get('caso_id')}`",
        f"- **Estado:** `{state.get('estado')}`",
        f"- **Host investigado:** `{state.get('host_comprometido') or 'n/d'}`",
        f"- **C2:** `{(state.get('c2') or {}).get('ip', 'n/d')}`",
        f"- **Dominio C2:** `{(state.get('c2') or {}).get('dominio', 'n/d')}`",
        f"- **Confianza:** {state.get('nivel_confianza', 0):.2f}",
        f"- **Modo de modelo:** `{state.get('modo_modelo', 'n/d')}`",
        f"- **Orquestación:** `{state.get('motor_orquestacion', 'n/d')}`",
        f"- **Lote experimental:** `{state.get('batch_id') or 'n/d'}`",
        f"- **Tiempo de orquestación:** {state.get('tiempo_orquestacion_s', 'n/d')} s",
        "",
        "## Triage",
        "",
        triage.get("resumen", "Sin resultado de triage."),
        "",
        "## Hunting",
        "",
        hunting.get("resumen", "Sin resultado de hunting."),
        "",
        "## Técnicas MITRE ATT&CK",
        "",
    ]
    lineas.extend([f"- `{tecnica}`" for tecnica in state.get("tecnicas_attack", [])]
                  or ["- Ninguna"])
    lineas.extend([
        "",
        "## Respuesta",
        "",
        f"- **Acción propuesta:** `{orden.get('accion', 'n/d')}`",
        f"- **Objetivo:** `{orden.get('objetivo', 'n/d')}`",
        f"- **Estado de la orden:** `{orden.get('estado', 'n/d')}`",
        f"- **Aprobación:** `{aprobacion.get('decision', aprobacion.get('estado', 'n/d'))}`",
        f"- **Actor:** `{aprobacion.get('actor', 'n/d')}`",
        f"- **Contención verificada:** `{(contencion.get('verificacion') or {}).get('aislado', False)}`",
        f"- **Rollback disponible:** `{contencion.get('rollback_disponible', False)}`",
        "",
        "## Evidencia",
        "",
    ])
    lineas.extend([f"- `{evidence_id}`" for evidence_id in hunting.get("evidence_ids", [])]
                  or ["- Sin referencias"])
    lineas.extend([
        "",
        "## Trazabilidad",
        "",
        f"Pasos registrados: **{len(state.get('traza', []))}**. "
        f"Consulta `output/trazas/traza-{run_id}.jsonl`.",
        "",
        "> Las afirmaciones críticas se derivan de IDs de eventos sintéticos. "
        "El ground truth no fue consultado por los agentes.",
        "",
    ])
    ruta = INFORMES / f"informe-{run_id}.md"
    ruta.write_text("\n".join(lineas), encoding="utf-8")
    return ruta


def guardar_evidencias(state: EstadoIncidente) -> dict[str, Path]:
    run_id = state["run_id"]
    CASOS.mkdir(parents=True, exist_ok=True)
    TRAZAS.mkdir(parents=True, exist_ok=True)
    ORDENES.mkdir(parents=True, exist_ok=True)

    caso_path = CASOS / f"caso-{run_id}.json"
    caso_path.write_text(
        json.dumps(_estado_publicable(state), ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    traza_path = TRAZAS / f"traza-{run_id}.jsonl"
    with traza_path.open("w", encoding="utf-8") as fh:
        for paso in state.get("traza", []):
            fh.write(json.dumps(paso, ensure_ascii=False, sort_keys=True) + "\n")

    orden = state.get("respuesta", {}).get("orden")
    if orden:
        (ORDENES / f"{orden['orden_id']}.json").write_text(
            json.dumps({"orden": orden, "aprobacion": state.get("aprobacion")},
                       ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    informe_path = escribir_informe(state)
    return {"caso": caso_path, "traza": traza_path, "informe": informe_path}


def cargar_ultimo_caso() -> EstadoIncidente:
    archivos = sorted(CASOS.glob("caso-*.json"))
    if not archivos:
        raise FileNotFoundError("No hay casos guardados")
    return json.loads(archivos[-1].read_text(encoding="utf-8"))


def _pedir_decision(objetivo: str) -> bool:
    print("\n" + "!" * 72)
    print(f"APROBACIÓN REQUERIDA: aislar {objetivo}")
    print("La acción es reversible y solo afecta el estado simulado del laboratorio.")
    print("!" * 72)
    try:
        respuesta = input("¿Aprobar? [s/N]: ").strip().lower()
    except EOFError:
        respuesta = ""
    return respuesta in {"s", "si", "sí", "y", "yes"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    decision = parser.add_mutually_exclusive_group()
    decision.add_argument("--auto-aprobar", action="store_true",
                          help="Aprobación simulada para evaluación desatendida")
    decision.add_argument("--rechazar", action="store_true")
    parser.add_argument("--solo-proponer", action="store_true",
                        help="Termina en la compuerta sin pedir decisión")
    parser.add_argument("--sin-llm", action="store_true",
                        help="Usa los fallbacks deterministas")
    parser.add_argument("--sin-langgraph", action="store_true",
                        help="Runner de pruebas; conserva los mismos nodos")
    parser.add_argument("--rollback", action="store_true",
                        help="Revierte el último caso contenido")
    parser.add_argument("--rollback-final", action="store_true",
                        help="Revierte al terminar una corrida aprobada")
    parser.add_argument("--batch-id",
                        help="Identificador del lote experimental para filtrar métricas")
    args = parser.parse_args()

    enforcer = Enforcer(CONTROL, hosts_permitidos())
    if args.rollback:
        estado = cargar_ultimo_caso()
        estado = ejecutar_rollback(estado, actor="operador-cli", enforcer=enforcer)
        rutas = guardar_evidencias(estado)
        print(f"[OK] Rollback: {estado['contencion']['rollback']['resultado']}")
        print(f"[OK] Caso: {rutas['caso']}")
        return 0

    modelo = None if args.sin_llm else crear_modelo()
    print("=" * 72)
    print("Lab 4 — Orquestación multiagente: triage → hunting → respuesta")
    print(f"Modelo: {'fallback determinista' if modelo is None else os.getenv('LAB_MODELO', 'llama3.2:3b')}")
    print("=" * 72)
    estado = iniciar_caso(
        modelo=modelo,
        usar_langgraph=not args.sin_langgraph,
        batch_id=args.batch_id,
    )
    guardar_evidencias(estado)
    print(f"[triage] {estado.get('triage', {}).get('decision')}")
    print(f"[hunting] {estado.get('hunting', {}).get('decision')}")
    print(f"[respuesta] {estado.get('respuesta', {}).get('decision')}")
    print(f"[estado] {estado.get('estado')}")

    if estado.get("estado") != "esperando_aprobacion" or args.solo_proponer:
        ruta_caso = CASOS / f"caso-{estado['run_id']}.json"
        print(f"[OK] Caso: {ruta_caso}")
        return 0

    orden = estado["respuesta"]["orden"]
    if args.auto_aprobar:
        aprobado, actor, modo = True, "evaluador-cli", "auto_evaluador"
    elif args.rechazar:
        aprobado, actor, modo = False, "operador-cli", "manual"
    else:
        aprobado, actor, modo = _pedir_decision(orden["objetivo"]), "operador-cli", "manual"
    estado = continuar_tras_aprobacion(
        estado, aprobado=aprobado, actor=actor, modo=modo, enforcer=enforcer
    )
    if args.rollback_final and estado.get("estado") == "contenido":
        estado = ejecutar_rollback(estado, actor=actor, enforcer=enforcer)
    rutas = guardar_evidencias(estado)
    print(f"[resultado] {estado.get('estado')}")
    print(f"[OK] Caso: {rutas['caso']}")
    print(f"[OK] Informe: {rutas['informe']}")
    return 0 if estado.get("estado") not in {"error_contencion"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
