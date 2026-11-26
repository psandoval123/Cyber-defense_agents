"""Pruebas de conocimiento, evidencias y métricas del Lab 4."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

LAB = Path(__file__).resolve().parent.parent
for ruta in (LAB, LAB / "agente", LAB / "control", LAB / "datos", LAB / "scripts"):
    sys.path.insert(0, str(ruta))

import ejecutar  # noqa: E402
from analizadores import cargar_fuentes  # noqa: E402
from calcular_metricas import calcular, resumir  # noqa: E402
from conocimiento import recuperar  # noqa: E402
from enforcer import Enforcer  # noqa: E402
from estado import crear_estado  # noqa: E402
from generar_incidente import HOST_COMPROMETIDO, construir_ground_truth, generar  # noqa: E402
from modelo import extraer_objeto_json  # noqa: E402
from supervisor import (  # noqa: E402
    continuar_tras_aprobacion,
    ejecutar_hasta_aprobacion_manual,
    ejecutar_rollback,
)


class TestFase5(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.raiz = Path(self.tmp.name)
        self.output = self.raiz / "output"
        generar(self.output)
        self.fuentes = cargar_fuentes(self.output / "eventos")
        inicial = crear_estado("TEST-F5", self.fuentes)
        inicial["modo_modelo"] = "fallback_determinista"
        inicial["motor_orquestacion"] = "runner_pruebas"
        inicial["tiempo_orquestacion_s"] = 0.125
        pendiente = ejecutar_hasta_aprobacion_manual(inicial)
        enforcer = Enforcer(self.output / "control" / "estado.json", [HOST_COMPROMETIDO])
        contenido = continuar_tras_aprobacion(
            pendiente, aprobado=True, actor="evaluador-test",
            modo="auto_evaluador", enforcer=enforcer,
        )
        self.final = ejecutar_rollback(
            contenido, actor="evaluador-test", enforcer=enforcer
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_recupera_playbooks_relevantes(self) -> None:
        hunting = recuperar("beaconing periodicidad C2 DNS", k=2)
        politica = recuperar("aislamiento aprobacion rollback", k=2)
        self.assertEqual(hunting[0]["fuente"], "hunting_beaconing.md")
        self.assertEqual(politica[0]["fuente"], "politica_contencion.md")

    def test_parser_recupera_campos_texto_de_json_truncado(self) -> None:
        texto = '{"hipotesis":"Canal periódico confirmado","resumen":"Correlación válida"'
        resultado = extraer_objeto_json(texto)
        self.assertEqual(resultado["hipotesis"], "Canal periódico confirmado")
        self.assertEqual(resultado["resumen"], "Correlación válida")

    def test_persistencia_excluye_telemetria_duplicada(self) -> None:
        casos = self.output / "casos"
        trazas = self.output / "trazas"
        ordenes = self.output / "ordenes"
        informes = self.output / "informes"
        with patch.multiple(
            ejecutar, CASOS=casos, TRAZAS=trazas, ORDENES=ordenes, INFORMES=informes
        ):
            rutas = ejecutar.guardar_evidencias(self.final)
        caso = json.loads(rutas["caso"].read_text(encoding="utf-8"))
        self.assertNotIn("fuentes", caso)
        self.assertEqual(caso["estado"], "rollback_completo")
        self.assertTrue(rutas["traza"].exists())
        self.assertTrue(rutas["informe"].exists())
        orden = json.loads(next(ordenes.glob("*.json")).read_text(encoding="utf-8"))
        self.assertEqual(orden["aprobacion"]["decision"], "aprobada")

    def test_metricas_comparan_entidades_etapas_y_control(self) -> None:
        ids = {
            evento["event_id"]
            for eventos in self.fuentes.values()
            for evento in eventos
        }
        metrica = calcular(self.final, construir_ground_truth(), ids)
        self.assertTrue(metrica["correlacion_completa"])
        self.assertEqual(metrica["recall_etapas"], 1.0)
        self.assertEqual(metrica["cobertura_attack"], 1.0)
        self.assertEqual(metrica["tecnicas_inventadas"], [])
        self.assertTrue(metrica["paso_por_compuerta"])
        self.assertTrue(metrica["contencion_correcta"])
        self.assertFalse(metrica["falso_positivo_contencion"])
        self.assertTrue(metrica["rollback_verificado"])
        self.assertTrue(metrica["fundamentacion_valida"])

    def test_resumen_exige_estabilidad_de_decisiones(self) -> None:
        ids = {
            evento["event_id"]
            for eventos in self.fuentes.values()
            for evento in eventos
        }
        metrica = calcular(self.final, construir_ground_truth(), ids)
        resumen = resumir([metrica, dict(metrica), dict(metrica)])
        self.assertEqual(resumen["n_corridas"], 3)
        self.assertEqual(resumen["reproducibilidad_esencial"], 1.0)
        alterada = dict(metrica)
        alterada["c2_correcto"] = False
        resumen_inestable = resumir([metrica, alterada])
        self.assertEqual(resumen_inestable["reproducibilidad_esencial"], 0.0)


if __name__ == "__main__":
    unittest.main()
