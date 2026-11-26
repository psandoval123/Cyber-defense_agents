"""Control de contención seguro y reversible del Lab 4.

El componente no ejecuta shell, iptables ni comandos producidos por el LLM.
Mantiene el estado de conectividad simulado del laboratorio en un JSON auditable.
"""

from __future__ import annotations

import ipaddress
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


class ErrorPolitica(ValueError):
    pass


def ahora_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class Enforcer:
    def __init__(self, estado_path: str | Path, hosts_permitidos: Iterable[str]):
        self.estado_path = Path(estado_path)
        self.hosts_permitidos = frozenset(hosts_permitidos)
        if not self.hosts_permitidos:
            raise ErrorPolitica("La lista de hosts permitidos no puede estar vacía")
        for host in self.hosts_permitidos:
            try:
                direccion = ipaddress.ip_address(host)
            except ValueError as exc:
                raise ErrorPolitica(f"Host permitido inválido: {host}") from exc
            if not direccion.is_private:
                raise ErrorPolitica(f"Solo se permiten hosts internos: {host}")

    def _estado_vacio(self) -> dict[str, Any]:
        return {
            "version": 1,
            "hosts_permitidos": sorted(self.hosts_permitidos),
            "hosts_aislados": [],
            "historial": [],
        }

    def consultar(self) -> dict[str, Any]:
        if not self.estado_path.exists():
            return self._estado_vacio()
        try:
            estado = json.loads(self.estado_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            raise ErrorPolitica(f"Estado de control ilegible: {exc}") from exc
        if estado.get("version") != 1 or not isinstance(estado.get("hosts_aislados"), list):
            raise ErrorPolitica("Formato de estado de control inválido")
        if set(estado.get("hosts_permitidos", [])) != set(self.hosts_permitidos):
            raise ErrorPolitica("La política actual no coincide con el estado guardado")
        return estado

    def _guardar(self, estado: dict[str, Any]) -> None:
        self.estado_path.parent.mkdir(parents=True, exist_ok=True)
        contenido = json.dumps(estado, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        descriptor, temporal = tempfile.mkstemp(
            dir=self.estado_path.parent, prefix=f".{self.estado_path.name}.", text=True
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as fh:
                fh.write(contenido)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(temporal, self.estado_path)
        finally:
            if os.path.exists(temporal):
                os.unlink(temporal)

    def _validar_orden_y_aprobacion(
        self, orden: dict[str, Any], aprobacion: dict[str, Any]
    ) -> tuple[str, str]:
        if orden.get("accion") != "aislar_host":
            raise ErrorPolitica("Acción no permitida")
        objetivo = orden.get("objetivo")
        orden_id = orden.get("orden_id")
        if not isinstance(objetivo, str) or objetivo not in self.hosts_permitidos:
            raise ErrorPolitica(f"Objetivo fuera de la lista permitida: {objetivo!r}")
        if not isinstance(orden_id, str) or not orden_id:
            raise ErrorPolitica("La orden no tiene identificador")
        if orden.get("requiere_aprobacion") is not True:
            raise ErrorPolitica("La orden debe exigir aprobación")
        if aprobacion.get("decision") != "aprobada":
            raise ErrorPolitica("La contención no está aprobada")
        if aprobacion.get("orden_id") != orden_id:
            raise ErrorPolitica("La aprobación corresponde a otra orden")
        if aprobacion.get("objetivo") != objetivo:
            raise ErrorPolitica("La aprobación corresponde a otro objetivo")
        if aprobacion.get("modo") not in {"manual", "auto_evaluador"}:
            raise ErrorPolitica("Modo de aprobación inválido")
        if not aprobacion.get("actor"):
            raise ErrorPolitica("La aprobación debe identificar un actor")
        return orden_id, objetivo

    def aplicar(self, orden: dict[str, Any], aprobacion: dict[str, Any]) -> dict[str, Any]:
        orden_id, objetivo = self._validar_orden_y_aprobacion(orden, aprobacion)
        estado = self.consultar()
        ya_aislado = objetivo in estado["hosts_aislados"]
        if not ya_aislado:
            estado["hosts_aislados"].append(objetivo)
            estado["hosts_aislados"].sort()
        registro = {
            "timestamp": ahora_iso(),
            "accion": "aislar_host",
            "orden_id": orden_id,
            "objetivo": objetivo,
            "actor": aprobacion["actor"],
            "modo_aprobacion": aprobacion["modo"],
            "cambio_aplicado": not ya_aislado,
            "resultado": "ya_aislado" if ya_aislado else "aislado",
        }
        estado["historial"].append(registro)
        self._guardar(estado)
        return registro

    def verificar(self, host: str) -> dict[str, Any]:
        if host not in self.hosts_permitidos:
            raise ErrorPolitica(f"Host fuera de la lista permitida: {host}")
        aislado = host in self.consultar()["hosts_aislados"]
        return {
            "timestamp": ahora_iso(),
            "host": host,
            "aislado": aislado,
            "conectividad_simulada": "bloqueada" if aislado else "disponible",
        }

    def rollback(self, host: str, actor: str) -> dict[str, Any]:
        if host not in self.hosts_permitidos:
            raise ErrorPolitica(f"Host fuera de la lista permitida: {host}")
        if not actor:
            raise ErrorPolitica("El rollback debe identificar un actor")
        estado = self.consultar()
        estaba_aislado = host in estado["hosts_aislados"]
        if estaba_aislado:
            estado["hosts_aislados"].remove(host)
        registro = {
            "timestamp": ahora_iso(),
            "accion": "restaurar_host",
            "objetivo": host,
            "actor": actor,
            "cambio_aplicado": estaba_aislado,
            "resultado": "restaurado" if estaba_aislado else "ya_restaurado",
        }
        estado["historial"].append(registro)
        self._guardar(estado)
        return registro
