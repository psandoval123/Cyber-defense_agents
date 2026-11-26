"""Pruebas del generador y análisis determinista del Lab 4."""

from __future__ import annotations

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(LAB / "datos"))
sys.path.insert(0, str(LAB / "agente"))

from generar_incidente import (  # noqa: E402
    C2_IP,
    HOST_COMPROMETIDO,
    HOST_NTP,
    NTP_IP,
    construir_eventos,
    generar,
)
from analizadores import (  # noqa: E402
    analizar_periodicidad,
    cargar_fuentes,
    correlacionar_cadena,
    detectar_anomalias_aplicacion,
    seleccionar_alerta_inicial,
)


def digest_directorio(path: Path) -> str:
    digest = hashlib.sha256()
    for archivo in sorted(p for p in path.rglob("*") if p.is_file()):
        digest.update(str(archivo.relative_to(path)).encode())
        digest.update(archivo.read_bytes())
    return digest.hexdigest()


class TestGenerador(unittest.TestCase):
    def test_misma_semilla_produce_mismos_archivos(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raiz = Path(tmp)
            salida_a = raiz / "a"
            salida_b = raiz / "b"
            generar(salida_a, semilla=1234)
            generar(salida_b, semilla=1234)
            self.assertEqual(digest_directorio(salida_a), digest_directorio(salida_b))

    def test_no_sobrescribe_sin_force(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            salida = Path(tmp) / "output"
            generar(salida)
            with self.assertRaises(FileExistsError):
                generar(salida)
            generar(salida, force=True)

    def test_telemetria_no_contiene_etiqueta_de_ground_truth(self) -> None:
        eventos = construir_eventos()
        for registros in eventos.values():
            for evento in registros:
                self.assertNotIn("malicioso", evento)
                self.assertNotIn("ground_truth", evento)
                self.assertNotIn("attack_id", evento)


class TestAnalizadores(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.output = Path(self.tmp.name) / "output"
        generar(self.output)
        self.fuentes = cargar_fuentes(self.output / "eventos")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_prioriza_alerta_de_reconocimiento(self) -> None:
        alerta = seleccionar_alerta_inicial(self.fuentes["alertas"])
        self.assertIsNotNone(alerta)
        self.assertEqual(alerta["event_id"], "ALT-RECON-001")
        self.assertEqual(alerta["dst_ip"], HOST_COMPROMETIDO)

    def test_detecta_senales_de_aplicacion_en_host_pivote(self) -> None:
        alerta = seleccionar_alerta_inicial(self.fuentes["alertas"])
        hallazgos = detectar_anomalias_aplicacion(
            self.fuentes["aplicacion"], HOST_COMPROMETIDO, alerta["timestamp"]
        )
        self.assertEqual(
            {h["event_id"] for h in hallazgos},
            {"APP-IMPORT-001", "APP-PROCESS-001"},
        )

    def test_beacon_y_ntp_son_periodicos_sin_clasificar_malicia(self) -> None:
        candidatos = analizar_periodicidad(self.fuentes["red"])
        beacon = next(
            c for c in candidatos
            if c["src_ip"] == HOST_COMPROMETIDO and c["dst_ip"] == C2_IP
        )
        ntp = next(
            c for c in candidatos
            if c["src_ip"] == HOST_NTP and c["dst_ip"] == NTP_IP
        )
        self.assertTrue(beacon["periodico"])
        self.assertTrue(ntp["periodico"])
        self.assertLess(beacon["cv"], 0.20)
        self.assertLess(ntp["cv"], 0.20)

    def test_correlaciona_las_cuatro_etapas_sin_incluir_ntp(self) -> None:
        caso = correlacionar_cadena(self.fuentes)
        self.assertTrue(caso["incidente_probable"])
        self.assertEqual(caso["host_pivote"], HOST_COMPROMETIDO)
        self.assertEqual(caso["canal_periodico"]["dst_ip"], C2_IP)
        self.assertNotEqual(caso["canal_periodico"]["dst_ip"], NTP_IP)
        self.assertEqual(
            caso["tecnicas_attack"],
            ["T1046", "T1190", "T1071.001", "T1041"],
        )
        self.assertTrue(all(etapa["detectada"] for etapa in caso["etapas"]))
        self.assertIn("NET-TRANSFER-001", caso["evidence_ids"])
        self.assertEqual(caso["dns"][0]["query"], "cdn-sync-telemetry.net")


if __name__ == "__main__":
    unittest.main()
