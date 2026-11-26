"""Dashboard Streamlit del Lab 4."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

LAB = Path(__file__).resolve().parent.parent
for ruta in (LAB, LAB / "agente", LAB / "control", LAB / "datos"):
    if str(ruta) not in sys.path:
        sys.path.insert(0, str(ruta))

from ejecutar import (  # noqa: E402
    CONTROL,
    cargar_ultimo_caso,
    crear_modelo,
    guardar_evidencias,
    hosts_permitidos,
    iniciar_caso,
)
from enforcer import Enforcer  # noqa: E402
from supervisor import continuar_tras_aprobacion, ejecutar_rollback  # noqa: E402

st.set_page_config(page_title="Lab 4 · SOC multiagente", page_icon="🛡️", layout="wide")
st.title("🛡️ Lab 4 · Respuesta a incidentes multiagente")
st.caption("Triage → hunting → respuesta, con evidencia compartida y aprobación humana")


def cargar_replay():
    try:
        return cargar_ultimo_caso()
    except FileNotFoundError:
        return None


def persistir(estado):
    guardar_evidencias(estado)
    st.session_state["estado"] = estado


with st.sidebar:
    st.header("Control de la demo")
    usar_llm = st.toggle("Usar Ollama", value=True,
                          help="Desactívalo para probar los fallbacks deterministas.")
    if st.button("▶ Ejecutar incidente", type="primary", use_container_width=True):
        with st.spinner("Los agentes están correlacionando la telemetría..."):
            try:
                modelo = crear_modelo() if usar_llm else None
                estado_nuevo = iniciar_caso(modelo=modelo, usar_langgraph=True)
                persistir(estado_nuevo)
                st.success("Orquestación completada hasta la compuerta de aprobación")
            except Exception as exc:  # noqa: BLE001
                st.error(f"No se pudo ejecutar: {type(exc).__name__}: {exc}")
    if st.button("↻ Cargar última corrida", use_container_width=True):
        replay = cargar_replay()
        if replay:
            st.session_state["estado"] = replay
        else:
            st.warning("Todavía no hay una corrida guardada.")
    st.divider()
    st.info("El dashboard no lee `ground_truth.json`. Ese archivo solo se usa al calcular métricas.")

estado = st.session_state.get("estado") or cargar_replay()
if not estado:
    st.warning("Ejecuta el incidente para comenzar. La telemetría sintética ya está preparada.")
    st.stop()

# Resumen superior.
triage = estado.get("triage", {})
hunting = estado.get("hunting", {})
respuesta = estado.get("respuesta", {})
contencion = estado.get("contencion", {})
columnas = st.columns(5)
columnas[0].metric("Estado", estado.get("estado", "n/d"))
columnas[1].metric("Host", estado.get("host_comprometido") or "n/d")
columnas[2].metric("C2", (estado.get("c2") or {}).get("ip", "n/d"))
columnas[3].metric("Etapas", f"{sum(1 for e in hunting.get('etapas', []) if e.get('detectada'))}/4")
columnas[4].metric("Confianza", f"{estado.get('nivel_confianza', 0):.0%}")

pestanas = st.tabs([
    "🧭 Orquestación", "🕒 Línea temporal", "🤖 Agentes",
    "✋ Aprobación y control", "🔎 Evidencia",
])

with pestanas[0]:
    st.subheader("Flujo supervisado")
    estados = {
        "Triage": triage.get("decision", "pendiente"),
        "Hunting": hunting.get("decision", "pendiente"),
        "Respuesta": respuesta.get("decision", "pendiente"),
        "Aprobación": estado.get("aprobacion", {}).get(
            "decision", estado.get("aprobacion", {}).get("estado", "pendiente")
        ),
        "Control": "verificado" if contencion.get("verificacion", {}).get("aislado") else "sin ejecutar",
    }
    st.code("Triage  →  Hunting  →  Respuesta  →  Aprobación  →  Control", language=None)
    st.dataframe(pd.DataFrame([
        {"Componente": nombre, "Resultado": resultado}
        for nombre, resultado in estados.items()
    ]), hide_index=True, use_container_width=True)
    st.subheader("Técnicas MITRE ATT&CK")
    st.write(" · ".join(f"`{t}`" for t in estado.get("tecnicas_attack", [])) or "Sin técnicas")

with pestanas[1]:
    st.subheader("Cadena reconstruida")
    timeline = estado.get("timeline", [])
    if timeline:
        filas = []
        for paso in timeline:
            filas.append({
                "Etapa": paso.get("etapa"),
                "Agente": paso.get("agente"),
                "ATT&CK": paso.get("attack_id", "T1046" if paso.get("etapa") == "reconocimiento" else ""),
                "Evidencias": ", ".join(paso.get("evidence_ids", [])),
            })
        st.dataframe(pd.DataFrame(filas), hide_index=True, use_container_width=True)
    else:
        st.info("No hay etapas reconstruidas.")

with pestanas[2]:
    st.subheader("Resultados por agente")
    with st.expander("1. Agente de triage", expanded=True):
        st.write(triage.get("resumen", "Sin resultado"))
        st.json({k: triage.get(k) for k in ("decision", "prioridad", "tipo", "tecnicas_attack")})
    with st.expander("2. Agente de hunting", expanded=True):
        st.write(hunting.get("hipotesis", "Sin hipótesis"))
        st.write(hunting.get("resumen", "Sin resultado"))
        st.json({k: hunting.get(k) for k in (
            "decision", "host_comprometido", "c2_ip", "c2_dominio", "confianza"
        )})
    with st.expander("3. Agente de respuesta", expanded=True):
        orden = respuesta.get("orden") or {}
        st.write(orden.get("motivo", "Sin propuesta"))
        st.json({k: orden.get(k) for k in (
            "orden_id", "accion", "objetivo", "impacto", "estado", "requiere_aprobacion"
        )})

with pestanas[3]:
    st.subheader("Compuerta human-in-the-loop")
    orden = respuesta.get("orden") or {}
    if estado.get("estado") == "esperando_aprobacion":
        st.warning(f"Se propone aislar **{orden.get('objetivo')}**. La acción aún no fue ejecutada.")
        st.write(f"**Motivo:** {orden.get('motivo')}")
        st.write(f"**Impacto:** {orden.get('impacto')}")
        st.write(f"**Rollback:** `{orden.get('rollback')}`")
        aprobar, rechazar = st.columns(2)
        if aprobar.button("✅ Aprobar aislamiento", type="primary", use_container_width=True):
            enforcer = Enforcer(CONTROL, hosts_permitidos())
            actualizado = continuar_tras_aprobacion(
                estado, aprobado=True, actor="operador-streamlit",
                modo="manual", enforcer=enforcer,
            )
            persistir(actualizado)
            st.rerun()
        if rechazar.button("⛔ Rechazar", use_container_width=True):
            enforcer = Enforcer(CONTROL, hosts_permitidos())
            actualizado = continuar_tras_aprobacion(
                estado, aprobado=False, actor="operador-streamlit",
                modo="manual", enforcer=enforcer,
            )
            persistir(actualizado)
            st.rerun()
    elif estado.get("estado") == "contenido":
        st.success(f"Host {contencion.get('objetivo')} aislado y verificado.")
        st.json(contencion.get("verificacion", {}))
        if st.button("↩ Ejecutar rollback", use_container_width=True):
            enforcer = Enforcer(CONTROL, hosts_permitidos())
            actualizado = ejecutar_rollback(
                estado, actor="operador-streamlit", enforcer=enforcer
            )
            persistir(actualizado)
            st.rerun()
    elif estado.get("estado") == "rollback_completo":
        st.success("Rollback verificado: la conectividad simulada fue restaurada.")
        st.json(contencion.get("verificacion_rollback", {}))
    else:
        st.info(f"El caso terminó en estado `{estado.get('estado')}`.")
        if estado.get("aprobacion"):
            st.json(estado["aprobacion"])

with pestanas[4]:
    st.subheader("Referencias de evidencia")
    referencias = hunting.get("evidence_ids", [])
    st.write(f"El caso cita **{len(referencias)}** eventos fuente.")
    st.code("\n".join(referencias) if referencias else "Sin referencias", language=None)
    st.subheader("Traza de decisiones")
    traza = estado.get("traza", [])
    if traza:
        st.dataframe(pd.DataFrame([{
            "Agente": p.get("agente"),
            "Acción": p.get("accion"),
            "Resultado": p.get("resultado"),
            "Evidencias": len(p.get("evidencia", [])),
        } for p in traza]), hide_index=True, use_container_width=True)
    with st.expander("Estado completo del caso"):
        st.json({k: v for k, v in estado.items() if k != "fuentes"})
