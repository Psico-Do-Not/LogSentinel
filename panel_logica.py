"""Lógica del panel web separada de Streamlit, para poder testearla.

dashboard.py ejecuta todo apenas se importa, así que lo que se quiera
testear (conteos, colores, HTML de las tarjetas) vive acá.

SEGURIDAD: usuarios, IP y descripciones salen de auth.log, y el
usuario de un intento fallido lo elige el atacante. Todo texto que
venga de la base y termine en HTML pasa por html.escape(). Los
colores y las URL nunca salen de la base: salen de diccionarios
fijos de este módulo o de mitre.py.
"""

import html

import pandas as pd

ORDEN_NIVELES = ["BAJA", "MEDIA", "ALTA"]
COLORES_NIVEL = {
    "BAJA": "#f2c744",
    "MEDIA": "#f28c28",
    "ALTA": "#d62728",
}
COLOR_NEUTRO = "#6c757d"

TIPO_FUERZA_BRUTA = "FUERZA_BRUTA"
TIPO_ACCESO = "ACCESO_TRAS_FALLOS"
ORDEN_TIPOS = [TIPO_FUERZA_BRUTA, TIPO_ACCESO]


def color_nivel(nivel):
    """Color del nivel; gris si el nivel no es uno de los conocidos."""
    return COLORES_NIVEL.get(nivel, COLOR_NEUTRO)


def escapar(valor):
    """Texto seguro para meter en HTML (también entre comillas)."""
    if valor is None or (not isinstance(valor, str) and pd.isna(valor)):
        return ""
    return html.escape(str(valor), quote=True)


def calcular_kpis(incidentes, eventos):
    """Números clave del panel, ya filtrados."""
    return {
        "eventos": len(eventos),
        "fallos": int((eventos["tipo_evento"] == "FALLO").sum()),
        "incidentes": len(incidentes),
        "alta": int((incidentes["nivel"] == "ALTA").sum()),
        "fuerza_bruta": int(
            (incidentes["tipo"] == TIPO_FUERZA_BRUTA).sum()
        ),
        "compromisos": int((incidentes["tipo"] == TIPO_ACCESO).sum()),
        "ips_unicas": int(incidentes["ip"].nunique()),
    }


def conteo_por_nivel(incidentes):
    """{nivel: cantidad} en ORDEN_NIVELES, con 0 si no hay ninguno."""
    conteo = incidentes["nivel"].value_counts()
    return {nivel: int(conteo.get(nivel, 0)) for nivel in ORDEN_NIVELES}
