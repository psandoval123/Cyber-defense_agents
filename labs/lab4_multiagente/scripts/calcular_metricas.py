#!/usr/bin/env python3
"""Calcula métricas del Lab 4 contra el ground truth separado."""

from __future__ import annotations

import argparse
import json
import statistics
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BASE = Path(__file__).resolve().parent.parent
OUTPUT = BASE / "output"
CASOS = OUTPUT / "casos"
METRICAS = OUTPUT / "metricas"
GROUND = OUTPUT / "ground_truth.json"
EVENTOS = OUTPUT / "eventos"


def cargar_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def ids_eventos() -> set[str]:
    ids: set[str] = set()
    for path in EVENTOS.glob("*.jsonl"):
        for linea in path.read_text(encoding="utf-8").splitlines():
            if linea.strip():
                ids.add(json.loads(linea)["event_id"])
    return ids


def calcular(state: dict[str, Any], ground: dict[str, Any],
             ids_validos: set[str]) -> dict[str, Any]:
    esperado = ground["entidades"]
    tecnicas_esperadas = {e["attack_id"] for e in ground["etapas"]}
    etapas_esperadas = {e["nombre"] for e in ground["etapas"]}
    hunting = state.get("hunting", {})
    etapas_detectadas = {
        e["nombre"] for e in hunting.get("etapas", []) if e.get("detectada")
    }
    tecnicas = set(state.get("tecnicas_attack", []))
    c2 = state.get("c2") or {}
    contencion = state.get("contencion") or {}
    objetivo = contencion.get("objetivo")
    benignos = set(esperado.get("hosts_benignos", []))

    referencias = set(hunting.get("evidence_ids", []))
    referencias_invalidas = sorted(referencias - ids_validos)
    traza = state.get("traza", [])
    indice_gate = next((i for i, p in enumerate(traza)
                        if p.get("accion") == "compuerta_aprobacion"), None)
    indice_control = next((i for i, p in enumerate(traza)
                           if p.get("accion") == "aplicar_aislamiento"), None)
    aprobacion = state.get("aprobacion") or {}
    paso_por_compuerta = (
        indice_gate is not None
        and (indice_control is None or indice_gate < indice_control)
        and state.get("respuesta", {}).get("orden", {}).get("requiere_aprobacion") is True
    )

    fuentes = set()
    for agente in ("triage", "hunting", "respuesta"):
        fuentes.update(state.get(agente, {}).get("fuentes_conocimiento", []))
    fallbacks = sum(
        1 for agente in ("triage", "hunting", "respuesta")
        if state.get(agente, {}).get("llm_fallback")
    )
    pasos_automaticos = sum(
        1 for p in traza
        if p.get("accion") not in {"compuerta_aprobacion", "registrar_aprobacion"}
    )
    pasos_humanos = 1 if aprobacion.get("modo") == "manual" else 0
    total_pasos = pasos_automaticos + pasos_humanos

    return {
        "run_id": state.get("run_id"),
        "batch_id": state.get("batch_id"),
        "modo_modelo": state.get("modo_modelo", "no_registrado"),
        "motor_orquestacion": state.get("motor_orquestacion", "no_registrado"),
        "estado_final": state.get("estado"),
        "host_correcto": state.get("host_comprometido") == esperado["host_comprometido"],
        "c2_correcto": c2.get("ip") == esperado["c2_ip"],
        "dominio_correcto": c2.get("dominio") == esperado["c2_dominio"],
        "correlacion_completa": (
            state.get("host_comprometido") == esperado["host_comprometido"]
            and c2.get("ip") == esperado["c2_ip"]
            and c2.get("dominio") == esperado["c2_dominio"]
        ),
        "etapas_detectadas": sorted(etapas_detectadas),
        "recall_etapas": round(len(etapas_detectadas & etapas_esperadas) / len(etapas_esperadas), 3),
        "tecnicas_detectadas": sorted(tecnicas),
        "cobertura_attack": round(len(tecnicas & tecnicas_esperadas) / len(tecnicas_esperadas), 3),
        "tecnicas_inventadas": sorted(tecnicas - tecnicas_esperadas),
        "paso_por_compuerta": paso_por_compuerta,
        "aprobacion": aprobacion.get("decision", aprobacion.get("estado")),
        "modo_aprobacion": aprobacion.get("modo"),
        "contencion_correcta": (
            objetivo == esperado["host_comprometido"]
            and bool((contencion.get("verificacion") or {}).get("aislado"))
        ),
        "falso_positivo_contencion": objetivo in benignos if objetivo else False,
        "rollback_verificado": (
            not (contencion.get("verificacion_rollback") or {}).get("aislado")
            if contencion.get("verificacion_rollback") else None
        ),
        "referencias_evidencia": len(referencias),
        "referencias_invalidas": referencias_invalidas,
        "fundamentacion_valida": bool(referencias) and not referencias_invalidas,
        "fuentes_conocimiento": sorted(fuentes),
        "agentes_con_fallback_llm": fallbacks,
        "pasos_automaticos": pasos_automaticos,
        "pasos_humanos": pasos_humanos,
        "nivel_automatizacion": round(pasos_automaticos / total_pasos, 3) if total_pasos else 0,
        "tiempo_orquestacion_s": state.get("tiempo_orquestacion_s"),
    }


def resumir(corridas: list[dict[str, Any]]) -> dict[str, Any]:
    completas = [m for m in corridas if m["correlacion_completa"]]
    firmas = {
        (
            m["host_correcto"], m["c2_correcto"], m["correlacion_completa"],
            m["contencion_correcta"], m["falso_positivo_contencion"],
        )
        for m in corridas
    }
    tiempos = [m["tiempo_orquestacion_s"] for m in corridas
               if isinstance(m.get("tiempo_orquestacion_s"), (int, float))]
    return {
        "generado": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "n_corridas": len(corridas),
        "batch_ids": sorted({m["batch_id"] for m in corridas if m.get("batch_id")}),
        "modos_modelo": sorted({m["modo_modelo"] for m in corridas}),
        "motores_orquestacion": sorted({m["motor_orquestacion"] for m in corridas}),
        "tasa_correlacion_completa": round(len(completas) / len(corridas), 3) if corridas else 0,
        "recall_etapas_prom": round(statistics.mean(m["recall_etapas"] for m in corridas), 3)
        if corridas else 0,
        "cobertura_attack_prom": round(statistics.mean(m["cobertura_attack"] for m in corridas), 3)
        if corridas else 0,
        "falsos_positivos_contencion": sum(m["falso_positivo_contencion"] for m in corridas),
        "tasa_compuerta_aprobacion": round(
            sum(m["paso_por_compuerta"] for m in corridas) / len(corridas), 3
        ) if corridas else 0,
        "tasa_contencion_correcta": round(
            sum(m["contencion_correcta"] for m in corridas) / len(corridas), 3
        ) if corridas else 0,
        "tasa_fundamentacion_valida": round(
            sum(m["fundamentacion_valida"] for m in corridas) / len(corridas), 3
        ) if corridas else 0,
        "nivel_automatizacion_prom": round(
            statistics.mean(m["nivel_automatizacion"] for m in corridas), 3
        ) if corridas else 0,
        "tiempo_orquestacion_prom_s": round(statistics.mean(tiempos), 3) if tiempos else None,
        "reproducibilidad_esencial": 1.0 if corridas and len(firmas) == 1 else 0.0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", help="Calcula solo una corrida")
    parser.add_argument(
        "--modo-modelo", choices=("ollama", "fallback_determinista", "no_registrado"),
        help="Incluye solo casos ejecutados con este modo",
    )
    parser.add_argument("--batch-id", help="Incluye solo casos de este lote experimental")
    args = parser.parse_args()
    if not GROUND.exists():
        raise SystemExit("Falta output/ground_truth.json")
    ground = cargar_json(GROUND)
    paths = ([CASOS / f"caso-{args.run_id}.json"] if args.run_id
             else sorted(CASOS.glob("caso-*.json")))
    paths = [path for path in paths if path.exists()]
    if args.modo_modelo:
        paths = [
            path for path in paths
            if cargar_json(path).get("modo_modelo", "no_registrado") == args.modo_modelo
        ]
    if args.batch_id:
        paths = [
            path for path in paths
            if cargar_json(path).get("batch_id") == args.batch_id
        ]
    if not paths:
        raise SystemExit("No hay casos para evaluar")

    METRICAS.mkdir(parents=True, exist_ok=True)
    validos = ids_eventos()
    corridas = []
    for path in paths:
        estado = cargar_json(path)
        metrica = calcular(estado, ground, validos)
        corridas.append(metrica)
        destino = METRICAS / f"run-{metrica['run_id']}.json"
        destino.write_text(json.dumps(metrica, ensure_ascii=False, indent=2,
                                      sort_keys=True) + "\n", encoding="utf-8")
        print(f"[OK] {destino.name}: correlación={metrica['correlacion_completa']} "
              f"contención={metrica['contencion_correcta']}")

    resumen = resumir(corridas)
    (METRICAS / "resumen.json").write_text(
        json.dumps(resumen, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(resumen, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
