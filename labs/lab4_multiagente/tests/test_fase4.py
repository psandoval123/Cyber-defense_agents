"""Pruebas de aprobación, contención y rollback del Lab 4."""

from __future__ import annotations

import inspect
import sys
import tempfile
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(LAB))
sys.path.insert(0, str(LAB / "datos"))
sys.path.insert(0, str(LAB / "agente"))
sys.path.insert(0, str(LAB / "control"))

from analizadores import cargar_fuentes  # noqa: E402
from enforcer import Enforcer, ErrorPolitica  # noqa: E402
from estado import crear_estado  # noqa: E402
from generar_incidente import HOST_COMPROMETIDO, HOST_NTP, generar  # noqa: E402
from supervisor import (  # noqa: E402
    continuar_tras_aprobacion,
    ejecutar_hasta_aprobacion_manual,
    ejecutar_rollback,
)


class TestControlFase4(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        raiz = Path(self.tmp.name)
        output = raiz / "output"
        generar(output)
        fuentes = cargar_fuentes(output / "eventos")
        inicial = crear_estado("TEST-CONTROL", fuentes)
        self.pendiente = ejecutar_hasta_aprobacion_manual(inicial)
        self.estado_control = output / "control" / "estado.json"
        self.enforcer = Enforcer(self.estado_control, [HOST_COMPROMETIDO])

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_rechazo_no_modifica_control(self) -> None:
        final = continuar_tras_aprobacion(
            self.pendiente, aprobado=False, actor="profesor",
            modo="manual", enforcer=self.enforcer,
        )
        self.assertEqual(final["estado"], "cerrado_sin_contencion")
        self.assertEqual(final["aprobacion"]["decision"], "rechazada")
        self.assertEqual(self.enforcer.consultar()["hosts_aislados"], [])
        self.assertFalse(self.estado_control.exists())

    def test_aprobacion_aisla_host_correcto_y_verifica(self) -> None:
        final = continuar_tras_aprobacion(
            self.pendiente, aprobado=True, actor="operador-demo",
            modo="manual", enforcer=self.enforcer,
        )
        self.assertEqual(final["estado"], "contenido")
        self.assertEqual(final["contencion"]["objetivo"], HOST_COMPROMETIDO)
        self.assertTrue(final["contencion"]["verificacion"]["aislado"])
        self.assertEqual(self.enforcer.consultar()["hosts_aislados"], [HOST_COMPROMETIDO])

    def test_aplicar_misma_orden_es_idempotente(self) -> None:
        final = continuar_tras_aprobacion(
            self.pendiente, aprobado=True, actor="evaluador",
            modo="auto_evaluador", enforcer=self.enforcer,
        )
        segunda = self.enforcer.aplicar(
            final["respuesta"]["orden"], final["aprobacion"]
        )
        self.assertFalse(segunda["cambio_aplicado"])
        self.assertEqual(segunda["resultado"], "ya_aislado")
        self.assertEqual(self.enforcer.consultar()["hosts_aislados"], [HOST_COMPROMETIDO])

    def test_host_fuera_de_lista_no_se_contiene(self) -> None:
        alterado = dict(self.pendiente)
        respuesta = dict(alterado["respuesta"])
        orden = dict(respuesta["orden"])
        orden["objetivo"] = HOST_NTP
        respuesta["orden"] = orden
        alterado["respuesta"] = respuesta
        final = continuar_tras_aprobacion(
            alterado, aprobado=True, actor="operador-demo",
            modo="manual", enforcer=self.enforcer,
        )
        self.assertEqual(final["estado"], "error_contencion")
        self.assertEqual(self.enforcer.consultar()["hosts_aislados"], [])
        self.assertIn("fuera de la lista permitida", final["errores"][-1]["detalle"])

    def test_aprobacion_de_otra_orden_es_rechazada(self) -> None:
        orden = self.pendiente["respuesta"]["orden"]
        aprobacion = {
            "decision": "aprobada",
            "orden_id": "ORD-OTRA",
            "objetivo": orden["objetivo"],
            "actor": "operador",
            "modo": "manual",
        }
        with self.assertRaises(ErrorPolitica):
            self.enforcer.aplicar(orden, aprobacion)

    def test_rollback_restaura_estado_y_es_idempotente(self) -> None:
        contenido = continuar_tras_aprobacion(
            self.pendiente, aprobado=True, actor="operador-demo",
            modo="manual", enforcer=self.enforcer,
        )
        restaurado = ejecutar_rollback(
            contenido, actor="operador-demo", enforcer=self.enforcer
        )
        self.assertEqual(restaurado["estado"], "rollback_completo")
        self.assertFalse(restaurado["contencion"]["verificacion_rollback"]["aislado"])
        repetido = ejecutar_rollback(
            restaurado, actor="operador-demo", enforcer=self.enforcer
        )
        self.assertEqual(repetido["contencion"]["rollback"]["resultado"], "ya_restaurado")
        self.assertEqual(self.enforcer.consultar()["hosts_aislados"], [])

    def test_enforcer_no_usa_shell(self) -> None:
        fuente = inspect.getsource(sys.modules[Enforcer.__module__])
        self.assertNotIn("subprocess", fuente)
        self.assertNotIn("os.system", fuente)
        self.assertNotIn("shell=True", fuente)


if __name__ == "__main__":
    unittest.main()
