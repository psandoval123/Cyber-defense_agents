"""Recuperación local y determinista de playbooks del Lab 4."""

from __future__ import annotations

import re
import unicodedata
from pathlib import Path
from typing import Any

BASE_CONOCIMIENTO = Path(__file__).resolve().parent.parent / "conocimiento"
STOPWORDS = {"para", "como", "este", "esta", "sobre", "desde", "hacia", "debe", "solo"}


def _tokens(texto: str) -> set[str]:
    normalizado = unicodedata.normalize("NFKD", texto.lower())
    normalizado = "".join(c for c in normalizado if not unicodedata.combining(c))
    return {
        token for token in re.findall(r"[a-z0-9.]+", normalizado)
        if len(token) >= 3 and token not in STOPWORDS
    }


def recuperar(consulta: str, k: int = 2) -> list[dict[str, Any]]:
    consulta_tokens = _tokens(consulta)
    resultados = []
    for path in sorted(BASE_CONOCIMIENTO.glob("*.md")):
        contenido = path.read_text(encoding="utf-8")
        doc_tokens = _tokens(contenido)
        coincidencias = consulta_tokens & doc_tokens
        puntuacion = len(coincidencias) / max(1, len(consulta_tokens))
        resultados.append({
            "fuente": path.name,
            "contenido": contenido,
            "puntuacion": round(puntuacion, 4),
            "coincidencias": sorted(coincidencias),
        })
    resultados.sort(key=lambda r: (-r["puntuacion"], r["fuente"]))
    return [r for r in resultados[:k] if r["puntuacion"] > 0]


def contexto(consulta: str, k: int = 2) -> tuple[str, list[str]]:
    documentos = recuperar(consulta, k)
    texto = "\n\n".join(
        f"FUENTE: {doc['fuente']}\n{doc['contenido']}" for doc in documentos
    )
    return texto, [doc["fuente"] for doc in documentos]
