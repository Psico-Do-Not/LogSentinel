import altair as alt
import pandas as pd
import streamlit as st

from database import consultar_incidentes, consultar_eventos

st.set_page_config(page_title="LogSentinel", layout="wide")
st.title("LogSentinel")
st.caption("Panel de análisis de autenticación SSH (solo lectura)")

COLUMNAS_INCIDENTES = [
    "id", "fecha", "ip", "nivel", "intentos", "usuarios", "descripcion"
]
COLUMNAS_EVENTOS = ["id", "fecha", "usuario", "ip", "tipo_evento"]

ORDEN_NIVELES = ["BAJA", "MEDIA", "ALTA"]
COLORES_NIVELES = ["#f2c744", "#f28c28", "#d62728"]

incidentes = pd.DataFrame(consultar_incidentes(), columns=COLUMNAS_INCIDENTES)
eventos = pd.DataFrame(consultar_eventos(), columns=COLUMNAS_EVENTOS)

incidentes["fecha"] = pd.to_datetime(incidentes["fecha"], errors="coerce")
eventos["fecha"] = pd.to_datetime(eventos["fecha"], errors="coerce")

# Un parser que descarta datos sin avisar produce falsos negativos:
# si hay fechas ilegibles, lo decimos.
fechas_invalidas = int(eventos["fecha"].isna().sum())
if fechas_invalidas:
    st.warning(
        f"{fechas_invalidas} eventos tienen una fecha ilegible y no "
        f"aparecen en los gráficos por tiempo."
    )

fallos = eventos[eventos["tipo_evento"] == "FALLO"]

# --- Métricas ---
c1, c2, c3, c4 = st.columns(4)
c1.metric("Eventos", len(eventos))
c2.metric("Incidentes", len(incidentes))
c3.metric("IP únicas atacantes", incidentes["ip"].nunique())
c4.metric("Incidentes ALTA", int((incidentes["nivel"] == "ALTA").sum()))

# --- Gráficos ---
st.subheader("Visión general")

col_a, col_b = st.columns(2)

with col_a:
    st.markdown("**Incidentes por nivel**")
    por_nivel = (
        incidentes["nivel"]
        .value_counts()
        .reindex(ORDEN_NIVELES, fill_value=0)
        .rename_axis("nivel")
        .reset_index(name="incidentes")
    )
    grafico_nivel = (
        alt.Chart(por_nivel)
        .mark_bar()
        .encode(
            x=alt.X("nivel:N", sort=ORDEN_NIVELES, title="Nivel"),
            y=alt.Y(
                "incidentes:Q",
                title="Incidentes",
                axis=alt.Axis(tickMinStep=1),
            ),
            color=alt.Color(
                "nivel:N",
                scale=alt.Scale(
                    domain=ORDEN_NIVELES, range=COLORES_NIVELES
                ),
                legend=None,
            ),
            tooltip=["nivel", "incidentes"],
        )
    )
    st.altair_chart(grafico_nivel, use_container_width=True)

with col_b:
    st.markdown("**Top IP por intentos fallidos**")
    if fallos.empty:
        st.info("No hay intentos fallidos registrados.")
    else:
        top_ips = (
            fallos["ip"]
            .value_counts()
            .head(10)
            .rename_axis("ip")
            .reset_index(name="fallos")
        )
        grafico_ips = (
            alt.Chart(top_ips)
            .mark_bar()
            .encode(
                x=alt.X(
                    "fallos:Q",
                    title="Intentos fallidos",
                    axis=alt.Axis(tickMinStep=1),
                ),
                y=alt.Y("ip:N", sort="-x", title="IP"),
                tooltip=["ip", "fallos"],
            )
        )
        st.altair_chart(grafico_ips, use_container_width=True)

st.markdown("**Intentos fallidos por hora**")
fallos_con_fecha = fallos.dropna(subset=["fecha"])
if fallos_con_fecha.empty:
    st.info("No hay fallos con fecha válida.")
else:
    por_hora = (
        fallos_con_fecha
        .assign(hora=lambda d: d["fecha"].dt.floor("h"))
        .groupby("hora")
        .size()
        .reset_index(name="fallos")
    )
    grafico_hora = (
        alt.Chart(por_hora)
        .mark_bar()
        .encode(
            x=alt.X("hora:T", title="Hora (según el log)"),
            y=alt.Y(
                "fallos:Q",
                title="Intentos fallidos",
                axis=alt.Axis(tickMinStep=1),
            ),
            tooltip=[
                alt.Tooltip("hora:T", title="Hora"),
                alt.Tooltip("fallos:Q", title="Fallos"),
            ],
        )
    )
    st.altair_chart(grafico_hora, use_container_width=True)

st.markdown("**Línea de tiempo de incidentes** (tamaño = intentos)")
incidentes_con_fecha = incidentes.dropna(subset=["fecha"])
if incidentes_con_fecha.empty:
    st.info("No hay incidentes para mostrar.")
else:
    grafico_tiempo = (
        alt.Chart(incidentes_con_fecha)
        .mark_circle(opacity=0.85)
        .encode(
            x=alt.X("fecha:T", title="Inicio del ataque"),
            y=alt.Y("ip:N", title="IP"),
            size=alt.Size("intentos:Q", title="Intentos", scale=alt.Scale(range=[150, 900])),
            color=alt.Color(
                "nivel:N",
                scale=alt.Scale(
                    domain=ORDEN_NIVELES, range=COLORES_NIVELES
                ),
                title="Nivel",
            ),
            tooltip=[
                alt.Tooltip("fecha:T", title="Inicio"),
                "ip",
                "nivel",
                "intentos",
                "usuarios",
            ],
        )
    )
    st.altair_chart(grafico_tiempo, use_container_width=True)

# --- Tabla de incidentes ---
st.subheader("Incidentes")
st.dataframe(incidentes, use_container_width=True, hide_index=True)
