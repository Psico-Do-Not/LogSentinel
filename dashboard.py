import altair as alt
import pandas as pd
import streamlit as st

from database import consultar_eventos, consultar_incidentes_con_tipo
from mitre import MAPEO_TIPOS, agregar_columnas_mitre
from panel_logica import (
    COLORES_NIVEL,
    ORDEN_NIVELES,
    ORDEN_TIPOS,
    ESTILOS_PANEL,
    TIPO_ACCESO,
    barra_niveles_html,
    calcular_kpis,
    conteo_por_nivel,
    conteo_por_tecnica,
    estilo_nivel,
    nombre_tipo,
    texto_compromisos,
    tarjeta_incidente_html,
    tarjetas_kpis,
)

st.set_page_config(page_title="LogSentinel", layout="wide")
st.title("LogSentinel")
st.caption("Panel de análisis de autenticación SSH (solo lectura)")
st.markdown(ESTILOS_PANEL, unsafe_allow_html=True)

COLUMNAS_INCIDENTES = [
    "id", "fecha", "ip", "nivel", "intentos", "usuarios", "descripcion", "tipo"
]
COLUMNAS_EVENTOS = ["id", "fecha", "usuario", "ip", "tipo_evento"]

COLORES_NIVELES = [COLORES_NIVEL[nivel] for nivel in ORDEN_NIVELES]


def cargar_datos():
    incidentes = pd.DataFrame(
        consultar_incidentes_con_tipo(), columns=COLUMNAS_INCIDENTES
    )
    eventos = pd.DataFrame(consultar_eventos(), columns=COLUMNAS_EVENTOS)
    incidentes["fecha"] = pd.to_datetime(incidentes["fecha"], errors="coerce")
    eventos["fecha"] = pd.to_datetime(eventos["fecha"], errors="coerce")
    # tipo_nombre es solo para mostrar; los filtros usan tipo.
    incidentes["tipo_nombre"] = incidentes["tipo"].map(nombre_tipo)
    return agregar_columnas_mitre(incidentes), eventos


def normalizar_rango(rango, f_min, f_max):
    """date_input devuelve 1 fecha mientras el usuario elige la segunda."""
    if isinstance(rango, (tuple, list)):
        if len(rango) == 2:
            return rango[0], rango[1]
        if len(rango) == 1:
            return rango[0], rango[0]
        return f_min, f_max
    return rango, rango


def filtrar_por_fecha(df, desde, hasta):
    inicio = pd.Timestamp(desde)
    fin = pd.Timestamp(hasta) + pd.Timedelta(days=1)
    return df[(df["fecha"] >= inicio) & (df["fecha"] < fin)]


incidentes, eventos = cargar_datos()

if incidentes.empty and eventos.empty:
    st.info("Todavía no hay datos. Ejecutá el análisis de logs primero.")
    st.stop()

# Un parser que descarta datos sin avisar produce falsos negativos:
# si hay fechas ilegibles, lo decimos.
fechas_invalidas = int(eventos["fecha"].isna().sum())
if fechas_invalidas:
    st.warning(
        f"{fechas_invalidas} eventos tienen una fecha ilegible y quedan "
        f"fuera de los gráficos y del filtro de fechas."
    )

# --- Filtros (barra lateral) ---
st.sidebar.header("Filtros")

tipos_disponibles = sorted(incidentes["tipo"].unique())
tipos_sel = st.sidebar.multiselect(
    "Tipo de incidente",
    tipos_disponibles,
    default=tipos_disponibles,
    format_func=nombre_tipo,
)
niveles_sel = st.sidebar.multiselect(
    "Nivel", ORDEN_NIVELES, default=ORDEN_NIVELES
)

ips_disponibles = sorted(set(incidentes["ip"]) | set(eventos["ip"]))
ips_sel = st.sidebar.multiselect(
    "IP",
    ips_disponibles,
    default=[],
    placeholder="Elegí IPs (vacío = todas)",
)

todas_fechas = pd.concat([incidentes["fecha"], eventos["fecha"]]).dropna()
desde = hasta = None
if not todas_fechas.empty:
    f_min = todas_fechas.min().date()
    f_max = todas_fechas.max().date()
    rango = st.sidebar.date_input(
        "Rango de fechas",
        value=(f_min, f_max),
        min_value=f_min,
        max_value=f_max,
    )
    desde, hasta = normalizar_rango(rango, f_min, f_max)

inc = incidentes[
    incidentes["tipo"].isin(tipos_sel) & incidentes["nivel"].isin(niveles_sel)
]
ev = eventos

if ips_sel:
    inc = inc[inc["ip"].isin(ips_sel)]
    ev = ev[ev["ip"].isin(ips_sel)]

if desde is not None:
    inc = filtrar_por_fecha(inc, desde, hasta)
    ev = filtrar_por_fecha(ev, desde, hasta)

st.caption(
    f"Mostrando {len(inc)} de {len(incidentes)} incidentes y "
    f"{len(ev)} de {len(eventos)} eventos con los filtros actuales."
)

kpis = calcular_kpis(inc, ev)
accesos = inc[inc["tipo"] == TIPO_ACCESO]
fallos = ev[ev["tipo_evento"] == "FALLO"]

# --- Números clave ---
# Todo el texto de estas tarjetas pasa por escapar() en panel_logica.
st.markdown(
    f'<div class="ls-kpis">{"".join(tarjetas_kpis(kpis))}</div>',
    unsafe_allow_html=True,
)
st.markdown(
    barra_niveles_html(conteo_por_nivel(inc)), unsafe_allow_html=True
)

# --- Alertas críticas: posibles compromisos ---
if not accesos.empty:
    st.subheader("Alertas críticas")
    st.error(texto_compromisos(len(accesos)))
    # tarjeta_incidente_html() escapa todo lo que viene de la base.
    tarjetas = [
        tarjeta_incidente_html(fila)
        for _, fila in accesos.sort_values("fecha", ascending=False).iterrows()
    ]
    st.markdown(
        f'<div class="ls-incidentes">{"".join(tarjetas)}</div>',
        unsafe_allow_html=True,
    )

# --- Gráficos ---
st.subheader("Visión general")

col_a, col_b = st.columns(2)

with col_a:
    st.markdown("**Incidentes por nivel**")
    if inc.empty:
        st.info("No hay incidentes con estos filtros.")
    else:
        por_nivel = (
            inc["nivel"]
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
        st.altair_chart(grafico_nivel)

with col_b:
    st.markdown("**Top IP por intentos fallidos**")
    if fallos.empty:
        st.info("No hay intentos fallidos con estos filtros.")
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
        st.altair_chart(grafico_ips)

st.markdown("**Incidentes por técnica MITRE ATT&CK**")
por_tecnica = conteo_por_tecnica(inc)
if por_tecnica.empty:
    st.info("No hay incidentes con estos filtros.")
else:
    grafico_tecnica = (
        alt.Chart(por_tecnica)
        .mark_bar()
        .encode(
            x=alt.X(
                "incidentes:Q",
                title="Incidentes",
                axis=alt.Axis(tickMinStep=1),
            ),
            y=alt.Y(
                "tecnica:N",
                sort="-x",
                title=None,
                axis=alt.Axis(labelLimit=400),
            ),
            tooltip=[
                alt.Tooltip("tecnica:N", title="Técnica"),
                alt.Tooltip("tactica:N", title="Táctica"),
                alt.Tooltip("incidentes:Q", title="Incidentes"),
                alt.Tooltip("mitre_nota:N", title="Nota"),
            ],
        )
    )
    st.altair_chart(grafico_tecnica)

st.markdown("**Intentos fallidos por hora**")
fallos_con_fecha = fallos.dropna(subset=["fecha"])
if fallos_con_fecha.empty:
    st.info("No hay fallos con fecha válida con estos filtros.")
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
    st.altair_chart(grafico_hora)

st.markdown(
    "**Línea de tiempo de incidentes** "
    "(tamaño = intentos, forma = tipo)"
)
inc_con_fecha = inc.dropna(subset=["fecha"])
if inc_con_fecha.empty:
    st.info("No hay incidentes para mostrar con estos filtros.")
else:
    grafico_tiempo = (
        alt.Chart(inc_con_fecha)
        .mark_point(filled=True, opacity=0.85)
        .encode(
            x=alt.X("fecha:T", title="Momento del incidente"),
            y=alt.Y("ip:N", title="IP"),
            size=alt.Size(
                "intentos:Q",
                title="Intentos",
                scale=alt.Scale(range=[150, 900]),
            ),
            color=alt.Color(
                "nivel:N",
                scale=alt.Scale(
                    domain=ORDEN_NIVELES, range=COLORES_NIVELES
                ),
                title="Nivel",
            ),
            shape=alt.Shape(
                "tipo_nombre:N",
                scale=alt.Scale(
                    domain=[nombre_tipo(t) for t in ORDEN_TIPOS],
                    range=["circle", "diamond"],
                ),
                title="Tipo",
            ),
            tooltip=[
                alt.Tooltip("fecha:T", title="Momento"),
                "ip",
                alt.Tooltip("tipo_nombre:N", title="Tipo"),
                "nivel",
                "intentos",
                "usuarios",
                alt.Tooltip("tecnica:N", title="Técnica MITRE"),
                alt.Tooltip("tactica:N", title="Táctica"),
                alt.Tooltip("mitre_nota:N", title="Nota"),
            ],
        )
    )
    st.altair_chart(grafico_tiempo)

# --- Tabla de incidentes ---
st.subheader("Incidentes")
tabla = inc.sort_values("fecha", ascending=False)
st.dataframe(
    tabla.style.map(estilo_nivel, subset=["nivel"]),
    hide_index=True,
    column_order=[
        "fecha", "nivel", "tipo_nombre", "tecnica", "tactica", "mitre_url", "ip",
        "intentos", "usuarios", "descripcion", "id",
    ],
    column_config={
        "fecha": st.column_config.DatetimeColumn(
            "Fecha", format="YYYY-MM-DD HH:mm:ss"
        ),
        "nivel": st.column_config.TextColumn("Nivel"),
        "tipo_nombre": st.column_config.TextColumn("Tipo"),
        "tecnica": st.column_config.TextColumn(
            "Técnica MITRE",
            help=" ".join(m["nota"] for m in MAPEO_TIPOS.values()),
        ),
        "tactica": st.column_config.TextColumn("Táctica"),
        "mitre_url": st.column_config.LinkColumn(
            "Ref. ATT&CK",
            display_text=r"https://attack\.mitre\.org/techniques/(.+)/$",
            help="Ficha de la técnica principal en attack.mitre.org",
        ),
        "ip": st.column_config.TextColumn("IP"),
        "intentos": st.column_config.NumberColumn("Intentos"),
        "usuarios": st.column_config.TextColumn("Usuarios"),
        "descripcion": st.column_config.TextColumn("Descripción"),
        "id": st.column_config.NumberColumn("ID"),
    },
)
