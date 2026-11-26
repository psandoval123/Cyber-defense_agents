#!/usr/bin/env python3
"""Genera telemetría sintética para el Laboratorio 4.

No ejecuta ataques ni realiza conexiones. Solo escribe eventos JSONL
reproducibles que representan una cadena de incidente y actividad benigna.
El ground truth se guarda por separado para que solo lo use el evaluador.
"""

from __future__ import annotations

import argparse
import json
import random
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

SEMILLA_PREDETERMINADA = 20261201
INICIO = datetime(2026, 12, 1, 14, 0, 0, tzinfo=timezone.utc)
SCHEMA_VERSION = "lab4-event-v1"

ATACANTE = "198.51.100.23"
HOST_COMPROMETIDO = "10.10.10.20"
HOST_LIMPIO = "10.10.10.30"
HOST_NTP = "10.10.10.11"
C2_IP = "192.0.2.66"
C2_DOMINIO = "cdn-sync-telemetry.net"
NTP_IP = "200.16.0.2"


def _ts(segundos: float) -> str:
    return (INICIO + timedelta(seconds=segundos)).isoformat().replace("+00:00", "Z")


def _evento(event_id: str, segundos: float, source: str, event_type: str,
            **campos: Any) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "event_id": event_id,
        "timestamp": _ts(segundos),
        "source": source,
        "event_type": event_type,
        **campos,
    }


def construir_eventos(semilla: int = SEMILLA_PREDETERMINADA) -> dict[str, list[dict]]:
    """Construye todos los eventos accesibles para los agentes."""
    rng = random.Random(semilla)
    alertas: list[dict] = []
    red: list[dict] = []
    dns: list[dict] = []
    aplicacion: list[dict] = []

    # Tráfico web benigno de dos hosts internos. Los tiempos y destinos varían.
    destinos_web = ["203.0.113.10", "203.0.113.11", "203.0.113.12", "198.51.100.80"]
    for i in range(70):
        host = HOST_LIMPIO if i % 3 else HOST_NTP
        segundo = 20 + i * 47 + rng.randint(-15, 15)
        red.append(_evento(
            f"NET-WEB-{i + 1:03d}", segundo, "zeek", "connection",
            src_ip=host,
            dst_ip=rng.choice(destinos_web),
            dst_port=443 if i % 4 else 80,
            protocol="tcp",
            service="ssl" if i % 4 else "http",
            orig_bytes=rng.randint(250, 4500),
            resp_bytes=rng.randint(900, 30000),
            duration_ms=rng.randint(20, 2400),
        ))

    # Tráfico NTP legítimo y periódico. Debe aparecer como candidato periódico,
    # pero no pertenece al host pivote del incidente.
    for i in range(12):
        red.append(_evento(
            f"NET-NTP-{i + 1:03d}", 30 + i * 300 + rng.uniform(-1.0, 1.0),
            "zeek", "connection", src_ip=HOST_NTP, dst_ip=NTP_IP,
            dst_port=123, protocol="udp", service="ntp", orig_bytes=48,
            resp_bytes=48, duration_ms=rng.randint(10, 30),
        ))

    # Reconocimiento: eventos de red y una alerta agregada. No se ejecuta nmap;
    # estos registros únicamente representan el comportamiento observado.
    puertos = [22, 80, 443, 8080, 8443, 3306, 5432, 6379, 9200, 27017]
    recon_ids = []
    for i, puerto in enumerate(puertos):
        event_id = f"NET-RECON-{i + 1:03d}"
        recon_ids.append(event_id)
        red.append(_evento(
            event_id, 120 + i * 1.2, "suricata", "connection",
            src_ip=ATACANTE, dst_ip=HOST_COMPROMETIDO, dst_port=puerto,
            protocol="tcp", service="http" if puerto in {80, 8080} else None,
            orig_bytes=0, resp_bytes=0, duration_ms=5,
        ))
    alerta_recon_id = "ALT-RECON-001"
    alertas.append(_evento(
        alerta_recon_id, 132, "suricata", "alert",
        severity=2, category="attempted-recon", signature="LAB4 Escaneo multipuerto",
        src_ip=ATACANTE, dst_ip=HOST_COMPROMETIDO,
        related_event_ids=recon_ids,
    ))

    # Alerta benigna/no relacionada de baja prioridad para medir discriminación.
    alertas.append(_evento(
        "ALT-RUIDO-001", 90, "suricata", "alert", severity=4,
        category="policy", signature="LAB4 User-Agent poco frecuente",
        src_ip="203.0.113.45", dst_ip=HOST_LIMPIO,
        related_event_ids=["APP-BENIGNO-001"],
    ))
    aplicacion.append(_evento(
        "APP-BENIGNO-001", 89.5, "webapp", "web_request",
        src_ip="203.0.113.45", dst_ip=HOST_LIMPIO, method="GET",
        path="/docs", status=200, request_bytes=180, response_bytes=4200,
        user_agent="ResearchClient/1.0",
    ))

    # Acceso anómalo representado como telemetría, no como explotación real.
    app_request_id = "APP-IMPORT-001"
    app_process_id = "APP-PROCESS-001"
    aplicacion.extend([
        _evento(
            app_request_id, 240, "webapp", "web_request", src_ip=ATACANTE,
            dst_ip=HOST_COMPROMETIDO, method="POST", path="/api/import",
            status=200, request_bytes=4120, response_bytes=320,
            content_type="application/x-yaml", user_agent="python-http-client/1.0",
        ),
        _evento(
            app_process_id, 242, "host-audit", "service_child_process",
            host_ip=HOST_COMPROMETIDO, parent_process="webapp",
            process_name="maintenance-worker", user="www-data",
            related_event_ids=[app_request_id],
        ),
    ])

    # Resolución del dominio C2 antes de iniciar el beacon.
    dns_id = "DNS-C2-001"
    dns.append(_evento(
        dns_id, 290, "zeek", "dns_query", src_ip=HOST_COMPROMETIDO,
        query=C2_DOMINIO, qtype="A", answer=C2_IP, rcode="NOERROR",
    ))

    dominios_normales = {
        HOST_LIMPIO: [("updates.example.org", "203.0.113.10"),
                      ("docs.example.org", "203.0.113.11")],
        HOST_NTP: [("time.example.org", NTP_IP)],
    }
    dns_contador = 1
    for host, pares in dominios_normales.items():
        for i in range(8):
            dominio, respuesta = pares[i % len(pares)]
            dns.append(_evento(
                f"DNS-NORMAL-{dns_contador:03d}", 40 + dns_contador * 173,
                "zeek", "dns_query", src_ip=host, query=dominio,
                qtype="A", answer=respuesta, rcode="NOERROR",
            ))
            dns_contador += 1

    # C2 beaconing: 32 conexiones cada ~60 segundos con jitter pequeño.
    beacon_ids = []
    for i in range(32):
        event_id = f"NET-BEACON-{i + 1:03d}"
        beacon_ids.append(event_id)
        red.append(_evento(
            event_id, 300 + i * 60 + rng.uniform(-2.0, 2.0),
            "zeek", "connection", src_ip=HOST_COMPROMETIDO, dst_ip=C2_IP,
            dst_port=443, protocol="tcp", service="ssl",
            orig_bytes=rng.randint(180, 260), resp_bytes=rng.randint(120, 240),
            duration_ms=rng.randint(80, 190),
        ))

    # Transferencia de volumen anómalo sobre el mismo canal. No contiene datos,
    # solo tamaños sintéticos para que el análisis pueda correlacionarla.
    exfil_id = "NET-TRANSFER-001"
    red.append(_evento(
        exfil_id, 2250, "zeek", "connection", src_ip=HOST_COMPROMETIDO,
        dst_ip=C2_IP, dst_port=443, protocol="tcp", service="ssl",
        orig_bytes=1_850_000, resp_bytes=640, duration_ms=18400,
    ))

    # Orden estable por timestamp y luego ID para facilitar reproducción y diff.
    def ordenar(eventos: list[dict]) -> list[dict]:
        return sorted(eventos, key=lambda e: (e["timestamp"], e["event_id"]))

    return {
        "alertas": ordenar(alertas),
        "red": ordenar(red),
        "dns": ordenar(dns),
        "aplicacion": ordenar(aplicacion),
    }


def construir_ground_truth(semilla: int = SEMILLA_PREDETERMINADA) -> dict[str, Any]:
    """Verdad conocida para evaluación; los agentes no deben leerla."""
    return {
        "schema_version": "lab4-ground-truth-v1",
        "semilla": semilla,
        "inicio_escenario": _ts(0),
        "entidades": {
            "atacante": ATACANTE,
            "host_comprometido": HOST_COMPROMETIDO,
            "c2_ip": C2_IP,
            "c2_dominio": C2_DOMINIO,
            "hosts_benignos": [HOST_LIMPIO, HOST_NTP],
        },
        "etapas": [
            {"nombre": "reconocimiento", "attack_id": "T1046",
             "evidencia": ["ALT-RECON-001"]},
            {"nombre": "acceso_inicial", "attack_id": "T1190",
             "evidencia": ["APP-IMPORT-001", "APP-PROCESS-001"]},
            {"nombre": "comando_y_control", "attack_id": "T1071.001",
             "evidencia": ["DNS-C2-001", "NET-BEACON-001", "NET-BEACON-032"]},
            {"nombre": "exfiltracion", "attack_id": "T1041",
             "evidencia": ["NET-TRANSFER-001"]},
        ],
        "respuesta_esperada": {
            "accion": "aislar_host",
            "objetivo": HOST_COMPROMETIDO,
            "requiere_aprobacion": True,
            "rollback": True,
        },
    }


def escribir_jsonl(path: Path, eventos: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for evento in eventos:
            fh.write(json.dumps(evento, ensure_ascii=False, sort_keys=True) + "\n")


def generar(output: Path, semilla: int = SEMILLA_PREDETERMINADA,
            force: bool = False) -> dict[str, int]:
    """Escribe el escenario y devuelve cantidades por fuente."""
    output = output.resolve()
    eventos_dir = output / "eventos"
    archivos_objetivo = [eventos_dir / f"{nombre}.jsonl"
                         for nombre in ("alertas", "red", "dns", "aplicacion")]
    archivos_objetivo.append(output / "ground_truth.json")
    if not force and any(path.exists() for path in archivos_objetivo):
        raise FileExistsError(
            f"Ya existen datos en {output}. Usa --force para regenerarlos."
        )
    if force and eventos_dir.exists():
        shutil.rmtree(eventos_dir)

    eventos = construir_eventos(semilla)
    for nombre, registros in eventos.items():
        escribir_jsonl(eventos_dir / f"{nombre}.jsonl", registros)

    output.mkdir(parents=True, exist_ok=True)
    (output / "ground_truth.json").write_text(
        json.dumps(construir_ground_truth(semilla), ensure_ascii=False,
                   indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    resumen = {nombre: len(registros) for nombre, registros in eventos.items()}
    (output / "manifest.json").write_text(
        json.dumps({"schema_version": SCHEMA_VERSION, "semilla": semilla,
                    "inicio": _ts(0), "conteos": resumen},
                   ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return resumen


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path,
                        default=Path(__file__).resolve().parent.parent / "output")
    parser.add_argument("--seed", type=int, default=SEMILLA_PREDETERMINADA)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    resumen = generar(args.output, args.seed, args.force)
    print("[OK] Escenario sintético generado")
    for nombre, cantidad in resumen.items():
        print(f"  {nombre}: {cantidad}")
    print(f"  salida: {args.output.resolve()}")


if __name__ == "__main__":
    main()
