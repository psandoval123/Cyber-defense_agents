"""Pruebas de agentes y supervisor hasta la compuerta de aprobación."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

LAB = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(LAB / "datos"))
sys.path.insert(0, str(LAB / "agente"))

from analizadores import cargar_fuentes  # noqa: E402
from estado import crear_estado  # noqa: E402
from generar_incidente import HOST_COMPROMETIDO, generar  # noqa: E402
from supervisor import ejecutar_hasta_aprobacion_manual, nodo_compuerta  # noqa: E402


class ModeloSimulado:
    def generar_json(self, system: str, user: str) -> dict[str, Any]:
        if "triage" in system:
            return {"resumen": "Alerta priorizada con evidencia fuente."}
        if "threat hunting" in system:
            return {
                "hipotesis": "El host pivote mantiene un canal C2 periódico.",
                "resumen": "La telemetría correlaciona C2 y transferencia.",
            }
        return {
            "motivo": "Contener el host correlacionado por los tres agentes.",
            "impacto": "Pérdida temporal de conectividad en el laboratorio.",
        }


class ModeloQueIntentaCambiarObjetivo:
    def generar_json(self, system: str, user: str) -> dict[str, Any]:
        return {
            "resumen": "Texto controlado",
            "hipotesis": "Texto controlado",
            "motivo": "Texto controlado",
            "impacto": "Texto controlado",
            "host_comprometido": "8.8.8.8",
            "objetivo": "8.8.8.8",
            "tecnicas_attack": ["T9999"],
        }


class ModeloInvalido:
    def generar_json(self, system: str, user: str):
        return "esto no es un objeto JSON"


class TestSupervisorFase3(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        output = Path(self.tmp.name) / "output"
        generar(output)
        self.fuentes = cargar_fuentes(output / "eventos")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def ejecutar(self, modelo=None):
        estado = crear_estado("TEST-001", self.fuentes)
        return ejecutar_hasta_aprobacion_manual(estado, modelo)

    def test_coordina_tres_agentes_y_pausa_antes_de_contener(self) -> None:
        final = self.ejecutar(ModeloSimulado())
        self.assertEqual(final["estado"], "esperando_aprobacion")
        self.assertEqual(final["triage"]["decision"], "investigar")
        self.assertEqual(final["hunting"]["decision"], "escalar_respuesta")
        self.assertEqual(final["respuesta"]["decision"], "solicitar_aprobacion")
        self.assertEqual(final["aprobacion"]["estado"], "pendiente")
        self.assertEqual(final["respuesta"]["orden"]["objetivo"], HOST_COMPROMETIDO)
        self.assertNotIn("contencion", final)
        agentes = {paso["agente"] for paso in final["traza"]}
        self.assertTrue({"triage", "hunting", "respuesta", "supervisor"} <= agentes)

    def test_modelo_no_puede_cambiar_entidades_ni_tecnicas(self) -> None:
        final = self.ejecutar(ModeloQueIntentaCambiarObjetivo())
        self.assertEqual(final["host_comprometido"], HOST_COMPROMETIDO)
        self.assertEqual(final["respuesta"]["orden"]["objetivo"], HOST_COMPROMETIDO)
        self.assertEqual(
            final["tecnicas_attack"],
            ["T1046", "T1190", "T1071.001", "T1041"],
        )
        self.assertNotIn("T9999", final["tecnicas_attack"])

    def test_salida_llm_invalida_activa_fallback_y_no_bloquea_flujo(self) -> None:
        final = self.ejecutar(ModeloInvalido())
        self.assertEqual(final["estado"], "esperando_aprobacion")
        self.assertTrue(final["triage"]["llm_fallback"])
        self.assertTrue(final["hunting"]["llm_fallback"])
        self.assertTrue(final["respuesta"]["llm_fallback"])
        self.assertEqual(len(final["errores"]), 3)

    def test_sin_alertas_cierra_sin_hunting_ni_respuesta(self) -> None:
        fuentes = dict(self.fuentes)
        fuentes["alertas"] = []
        final = ejecutar_hasta_aprobacion_manual(crear_estado("TEST-002", fuentes))
        self.assertEqual(final["estado"], "cerrado_sin_incidente")
        self.assertNotIn("hunting", final)
        self.assertNotIn("respuesta", final)

    def test_compuerta_rechaza_orden_sin_aprobacion_obligatoria(self) -> None:
        estado = crear_estado("TEST-003", self.fuentes)
        estado["respuesta"] = {
            "orden": {
                "orden_id": "ORD-INVALIDA",
                "objetivo": HOST_COMPROMETIDO,
                "requiere_aprobacion": False,
            }
        }
        cambios = nodo_compuerta(estado)
        self.assertEqual(cambios["estado"], "cerrado_sin_contencion")
        self.assertEqual(cambios["errores"][0]["tipo"], "orden_invalida")


if __name__ == "__main__":
    unittest.main()
