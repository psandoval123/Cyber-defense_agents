"""Analizadores deterministas del Laboratorio 4.

Estas funciones trabajan únicamente con la telemetría accesible para los
agentes. Nunca leen ``ground_truth.json``. El evaluador será un componente
separado que se implementará en la fase de métricas.
"""

from __future__ import annotations

import ipaddress
import json
import statistics
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

SCHEMA_VERSION = "lab4-event-v1"
MIN_EVENTOS_PERIODICOS = 8
CV_PERIODICO = 0.20
UMBRAL_TRANSFERENCIA_BYTES = 500_000

_REDES_INTERNAS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def parsear_timestamp(valor: str) -> datetime:
    return datetime.fromisoformat(valor.replace("Z", "+00:00"))


def cargar_jsonl(path: str | Path) -> list[dict[str, Any]]:
    """Carga JSONL y falla ante datos inválidos en vez de ocultarlos."""
    eventos: list[dict[str, Any]] = []
    with Path(path).open(encoding="utf-8") as fh:
        for numero, linea in enumerate(fh, start=1):
            if not linea.strip():
                continue
            try:
                evento = json.loads(linea)
            except json.JSONDecodeError as exc:
                raise ValueError(f"JSON inválido en {path}:{numero}: {exc}") from exc
            if evento.get("schema_version") != SCHEMA_VERSION:
                raise ValueError(
                    f"Versión de esquema inválida en {path}:{numero}: "
                    f"{evento.get('schema_version')!r}"
                )
            eventos.append(evento)
    return eventos


def cargar_fuentes(eventos_dir: str | Path) -> dict[str, list[dict[str, Any]]]:
    """Carga solo fuentes operativas; no acepta ni busca el ground truth."""
    base = Path(eventos_dir)
    fuentes = {
        nombre: cargar_jsonl(base / f"{nombre}.jsonl")
        for nombre in ("alertas", "red", "dns", "aplicacion")
    }
    validar_eventos(fuentes)
    return fuentes


def validar_eventos(fuentes: dict[str, list[dict[str, Any]]]) -> None:
    ids: set[str] = set()
    for nombre, eventos in fuentes.items():
        for evento in eventos:
            faltantes = {"event_id", "timestamp", "source", "event_type"} - evento.keys()
            if faltantes:
                raise ValueError(f"Evento de {nombre} sin campos: {sorted(faltantes)}")
            event_id = evento["event_id"]
            if event_id in ids:
                raise ValueError(f"event_id duplicado: {event_id}")
            ids.add(event_id)
            parsear_timestamp(evento["timestamp"])


def es_externo(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        direccion = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not any(direccion in red for red in _REDES_INTERNAS)


def seleccionar_alerta_inicial(alertas: Iterable[dict[str, Any]]) -> dict[str, Any] | None:
    """Prioriza severidad y evidencia asociada, no texto generado por el LLM."""
    candidatas = list(alertas)
    if not candidatas:
        return None
    return min(
        candidatas,
        key=lambda e: (
            int(e.get("severity", 99)),
            -len(e.get("related_event_ids", [])),
            e["timestamp"],
        ),
    )


def detectar_anomalias_aplicacion(
    eventos: Iterable[dict[str, Any]],
    host: str,
    desde: str | None = None,
) -> list[dict[str, Any]]:
    """Detecta señales acotadas de aplicación sobre el host pivote.

    No afirma por sí sola que hubo explotación. Devuelve reglas activadas y IDs
    para que el agente pueda formular una conclusión con incertidumbre explícita.
    """
    limite = parsear_timestamp(desde) if desde else None
    hallazgos: list[dict[str, Any]] = []
    for evento in eventos:
        if limite and parsear_timestamp(evento["timestamp"]) < limite:
            continue
        reglas: list[str] = []
        pertenece = evento.get("dst_ip") == host or evento.get("host_ip") == host
        if not pertenece:
            continue
        if (evento.get("event_type") == "web_request"
                and evento.get("method") == "POST"
                and evento.get("path") in {"/api/import", "/api/admin/import"}):
            reglas.append("post_ruta_importacion_sensible")
        if (evento.get("event_type") == "service_child_process"
                and evento.get("parent_process") in {"webapp", "nginx", "apache"}):
            reglas.append("proceso_hijo_servicio_web")
        if reglas:
            hallazgos.append({
                "event_id": evento["event_id"],
                "timestamp": evento["timestamp"],
                "host": host,
                "reglas": reglas,
                "related_event_ids": evento.get("related_event_ids", []),
            })
    return hallazgos


def _metricas_intervalos(eventos: list[dict[str, Any]]) -> dict[str, float]:
    tiempos = sorted(parsear_timestamp(e["timestamp"]).timestamp() for e in eventos)
    deltas = [b - a for a, b in zip(tiempos, tiempos[1:])]
    media = statistics.mean(deltas)
    desviacion = statistics.pstdev(deltas) if len(deltas) > 1 else 0.0
    return {
        "intervalo_medio_s": round(media, 3),
        "jitter_s": round(desviacion, 3),
        "cv": round(desviacion / media if media else 0.0, 5),
        "span_s": round(tiempos[-1] - tiempos[0], 3),
    }


def analizar_periodicidad(
    conexiones: Iterable[dict[str, Any]],
    min_eventos: int = MIN_EVENTOS_PERIODICOS,
    cv_maximo: float = CV_PERIODICO,
) -> list[dict[str, Any]]:
    """Agrupa conexiones por par y devuelve features, sin decidir malicia."""
    pares: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for evento in conexiones:
        if evento.get("event_type") != "connection":
            continue
        src, dst = evento.get("src_ip"), evento.get("dst_ip")
        if src and dst:
            pares[(src, dst)].append(evento)

    candidatos: list[dict[str, Any]] = []
    for (src, dst), eventos in pares.items():
        if len(eventos) < min_eventos:
            continue
        metricas = _metricas_intervalos(eventos)
        servicios = sorted({e.get("service") for e in eventos if e.get("service")})
        puertos = sorted({e.get("dst_port") for e in eventos if e.get("dst_port") is not None})
        regularidad = 1 / (1 + metricas["cv"])
        persistencia = min(1.0, len(eventos) / 20)
        candidatos.append({
            "src_ip": src,
            "dst_ip": dst,
            "dst_externo": es_externo(dst),
            "servicios": servicios,
            "puertos": puertos,
            "conexiones": len(eventos),
            **metricas,
            "periodico": metricas["cv"] < cv_maximo,
            "puntuacion": round(regularidad * persistencia, 4),
            "evidence_ids": [e["event_id"] for e in eventos],
        })
    return sorted(candidatos, key=lambda c: (-c["puntuacion"], c["src_ip"], c["dst_ip"]))


def buscar_transferencias_anomalas(
    conexiones: Iterable[dict[str, Any]],
    host: str | None = None,
    destino: str | None = None,
    umbral_bytes: int = UMBRAL_TRANSFERENCIA_BYTES,
) -> list[dict[str, Any]]:
    hallazgos = []
    for evento in conexiones:
        if evento.get("event_type") != "connection":
            continue
        if host and evento.get("src_ip") != host:
            continue
        if destino and evento.get("dst_ip") != destino:
            continue
        bytes_salida = int(evento.get("orig_bytes", 0) or 0)
        if bytes_salida >= umbral_bytes:
            hallazgos.append({
                "event_id": evento["event_id"],
                "timestamp": evento["timestamp"],
                "src_ip": evento.get("src_ip"),
                "dst_ip": evento.get("dst_ip"),
                "dst_port": evento.get("dst_port"),
                "orig_bytes": bytes_salida,
                "umbral_bytes": umbral_bytes,
            })
    return sorted(hallazgos, key=lambda h: (-h["orig_bytes"], h["timestamp"]))


def dominios_para_destino(
    dns_eventos: Iterable[dict[str, Any]], host: str, destino: str
) -> list[dict[str, str]]:
    return [
        {"event_id": e["event_id"], "query": e["query"], "answer": e["answer"]}
        for e in dns_eventos
        if e.get("src_ip") == host and e.get("answer") == destino
    ]


def correlacionar_cadena(
    fuentes: dict[str, list[dict[str, Any]]]
) -> dict[str, Any]:
    """Correlaciona alerta, aplicación, C2 y transferencia por entidades/tiempo."""
    validar_eventos(fuentes)
    alerta = seleccionar_alerta_inicial(fuentes["alertas"])
    if not alerta:
        return {"incidente_probable": False, "motivo": "sin_alertas", "etapas": []}

    host = alerta.get("dst_ip")
    anomalias_app = detectar_anomalias_aplicacion(
        fuentes["aplicacion"], host=host, desde=alerta["timestamp"]
    )
    candidatos = [
        candidato for candidato in analizar_periodicidad(fuentes["red"])
        if candidato["src_ip"] == host and candidato["periodico"]
    ]

    # Se prioriza un canal periódico que también presenta una transferencia de
    # volumen alto. Esta unión evita marcar el NTP de otro host como incidente.
    canal: dict[str, Any] | None = None
    transferencias: list[dict[str, Any]] = []
    for candidato in candidatos:
        coincidencias = buscar_transferencias_anomalas(
            fuentes["red"], host=host, destino=candidato["dst_ip"]
        )
        if coincidencias:
            canal = candidato
            transferencias = coincidencias
            break
    if canal is None and candidatos:
        canal = candidatos[0]

    dns = dominios_para_destino(
        fuentes["dns"], host, canal["dst_ip"]
    ) if canal else []

    etapas: list[dict[str, Any]] = [{
        "nombre": "reconocimiento",
        "detectada": True,
        "attack_id": "T1046",
        "evidence_ids": [alerta["event_id"], *alerta.get("related_event_ids", [])],
    }]
    etapas.append({
        "nombre": "acceso_inicial",
        "detectada": bool(anomalias_app),
        "attack_id": "T1190" if anomalias_app else None,
        "evidence_ids": [a["event_id"] for a in anomalias_app],
        "certeza": "compatible" if anomalias_app else "sin_evidencia",
    })
    etapas.append({
        "nombre": "comando_y_control",
        "detectada": bool(canal and dns),
        "attack_id": "T1071.001" if canal and dns else None,
        "evidence_ids": (
            ([canal["evidence_ids"][0], canal["evidence_ids"][-1]] if canal else [])
            + [d["event_id"] for d in dns]
        ),
    })
    etapas.append({
        "nombre": "exfiltracion",
        "detectada": bool(transferencias),
        "attack_id": "T1041" if transferencias else None,
        "evidence_ids": [t["event_id"] for t in transferencias],
        "certeza": "intento_compatible" if transferencias else "sin_evidencia",
    })

    tecnicas = [e["attack_id"] for e in etapas if e.get("attack_id")]
    evidence_ids = sorted({
        evidence_id
        for etapa in etapas
        for evidence_id in etapa.get("evidence_ids", [])
    })
    return {
        "incidente_probable": bool(anomalias_app and canal and transferencias),
        "alerta_inicial": {
            "event_id": alerta["event_id"],
            "signature": alerta.get("signature"),
            "severity": alerta.get("severity"),
        },
        "atacante": alerta.get("src_ip"),
        "host_pivote": host,
        "canal_periodico": canal,
        "dns": dns,
        "transferencias": transferencias,
        "etapas": etapas,
        "tecnicas_attack": tecnicas,
        "evidence_ids": evidence_ids,
    }
