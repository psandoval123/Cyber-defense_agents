"""Adaptadores de modelo con fallback seguro para el Lab 4."""

from __future__ import annotations

import json
import re
from typing import Any, Protocol


class ModeloJSON(Protocol):
    def generar_json(self, system: str, user: str) -> dict[str, Any]: ...


class ModeloNulo:
    """Modelo usado cuando el LLM no está disponible."""

    def generar_json(self, system: str, user: str) -> dict[str, Any]:
        return {}


class OllamaLocal:
    """Cliente Ollama cargado de forma diferida para no romper las pruebas."""

    def __init__(self, host: str, modelo: str, temperatura: float = 0.0):
        try:
            import ollama  # type: ignore
        except ImportError as exc:
            raise RuntimeError("Falta la dependencia 'ollama'") from exc
        self._cliente = ollama.Client(host=host)
        self.modelo = modelo
        self.temperatura = temperatura

    def generar_json(self, system: str, user: str) -> dict[str, Any]:
        respuesta = self._cliente.chat(
            model=self.modelo,
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            format="json",
            options={"temperature": self.temperatura, "num_predict": 300, "num_ctx": 4096},
        )
        return extraer_objeto_json(respuesta["message"]["content"])


def extraer_objeto_json(texto: str) -> dict[str, Any]:
    """Parsea JSON y recupera pares de texto si el modelo trunca el objeto.

    La recuperación solo extrae valores string. Los consumidores aplican además
    una lista permitida de campos, por lo que nunca altera entidades críticas.
    """
    texto = texto.strip()
    try:
        objeto = json.loads(texto)
        if isinstance(objeto, dict):
            return objeto
    except json.JSONDecodeError:
        pass

    coincidencia = re.search(r"\{.*\}", texto, re.DOTALL)
    if coincidencia:
        try:
            objeto = json.loads(coincidencia.group(0))
            if isinstance(objeto, dict):
                return objeto
        except json.JSONDecodeError:
            pass

    recuperado: dict[str, str] = {}
    patron = re.compile(r'"([A-Za-z_][A-Za-z0-9_]*)"\s*:\s*"((?:\\.|[^"\\])*)"')
    for clave, valor_escapado in patron.findall(texto):
        try:
            recuperado[clave] = json.loads(f'"{valor_escapado}"')
        except json.JSONDecodeError:
            continue
    if recuperado:
        return recuperado
    raise ValueError("El modelo no devolvió un objeto JSON recuperable")


def consultar_con_fallback(
    modelo: ModeloJSON | None,
    system: str,
    user: str,
    fallback: dict[str, Any],
    campos_texto: tuple[str, ...],
) -> tuple[dict[str, Any], str | None]:
    """Acepta del LLM solo campos textuales previstos y conserva el fallback."""
    if modelo is None:
        return dict(fallback), None
    try:
        salida = modelo.generar_json(system, user)
        if not isinstance(salida, dict):
            raise ValueError("salida no estructurada")
        resultado = dict(fallback)
        for campo in campos_texto:
            valor = salida.get(campo)
            if isinstance(valor, str) and valor.strip():
                resultado[campo] = valor.strip()
        return resultado, None
    except Exception as exc:  # noqa: BLE001 - el fallback es intencional
        return dict(fallback), f"{type(exc).__name__}: {exc}"
