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
# Texto sobre cada color de nivel (blanco sobre rojo para más contraste)
TEXTO_NIVEL = {"BAJA": "#111", "MEDIA": "#111", "ALTA": "#fff"}
COLOR_NEUTRO = "#6c757d"

TIPO_FUERZA_BRUTA = "FUERZA_BRUTA"
TIPO_ACCESO = "ACCESO_TRAS_FALLOS"
ORDEN_TIPOS = [TIPO_FUERZA_BRUTA, TIPO_ACCESO]


def color_nivel(nivel):
    """Color del nivel; gris si el nivel no es uno de los conocidos."""
    return COLORES_NIVEL.get(nivel, COLOR_NEUTRO)


def estilo_nivel(nivel):
    """CSS de la celda de nivel en las tablas (para Styler.map)."""
    if nivel not in COLORES_NIVEL:
        return ""
    return (
        f"background-color: {COLORES_NIVEL[nivel]}; "
        f"color: {TEXTO_NIVEL[nivel]}; font-weight: 700"
    )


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


# --- Tarjetas de números clave ---

COLOR_INFO = "#4c78a8"


def formatear_numero(valor):
    """12345 -> '12.345'."""
    return f"{int(valor):,}".replace(",", ".")


def tarjeta_kpi_html(titulo, valor, color, detalle="", destacada=False):
    """Una tarjeta con borde de color y número grande.

    `color` debe venir de COLORES_NIVEL / COLOR_INFO, nunca de la base.
    Si `destacada`, el número también va en color (para alertas > 0).
    """
    color_valor = color if destacada else "inherit"
    clase = "ls-kpi ls-kpi-destacada" if destacada else "ls-kpi"
    detalle_html = (
        f'<div class="ls-kpi-detalle">{escapar(detalle)}</div>'
        if detalle else ""
    )
    return (
        f'<div class="{clase}" style="border-left-color:{color}">'
        f'<div class="ls-kpi-titulo">{escapar(titulo)}</div>'
        f'<div class="ls-kpi-valor" style="color:{color_valor}">'
        f"{formatear_numero(valor)}</div>"
        f"{detalle_html}"
        f"</div>"
    )


def tarjetas_kpis(kpis):
    """Las cinco tarjetas de la fila superior, en orden."""
    return [
        tarjeta_kpi_html(
            "Incidentes ALTA", kpis["alta"], COLORES_NIVEL["ALTA"],
            detalle="Requieren atención",
            destacada=kpis["alta"] > 0,
        ),
        tarjeta_kpi_html(
            "Posibles compromisos", kpis["compromisos"],
            COLORES_NIVEL["ALTA"],
            detalle="Acceso tras fallos · T1078 + T1021.004",
            destacada=kpis["compromisos"] > 0,
        ),
        tarjeta_kpi_html(
            "Incidentes", kpis["incidentes"], COLOR_INFO,
            detalle=(
                f"{kpis['fuerza_bruta']} ráfagas · "
                f"{kpis['compromisos']} accesos"
            ),
        ),
        tarjeta_kpi_html(
            "IP atacantes", kpis["ips_unicas"], COLOR_INFO,
            detalle="Únicas en incidentes",
        ),
        tarjeta_kpi_html(
            "Intentos fallidos", kpis["fallos"], COLOR_INFO,
            detalle=f"de {formatear_numero(kpis['eventos'])} eventos",
        ),
    ]


def barra_niveles_html(conteo):
    """Barra horizontal con la proporción de incidentes por nivel."""
    total = sum(conteo.values())
    if total == 0:
        return '<div class="ls-barra-vacia">Sin incidentes con estos filtros</div>'

    segmentos = []
    for nivel in ORDEN_NIVELES:
        cantidad = conteo.get(nivel, 0)
        if cantidad == 0:
            continue
        ancho = round(100 * cantidad / total, 2)
        segmentos.append(
            f'<div class="ls-barra-seg" title="{nivel}: {cantidad}" '
            f'style="width:{ancho}%;background:{color_nivel(nivel)};'
            f'color:{TEXTO_NIVEL[nivel]}">'
            f"{nivel} {cantidad}</div>"
        )
    return f'<div class="ls-barra">{"".join(segmentos)}</div>'


ESTILOS_PANEL = """
<style>
.ls-kpis { display: grid; gap: 0.8rem; margin: 0.4rem 0 0.8rem;
  grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); }
.ls-kpi { border: 1px solid rgba(128,128,128,0.25); border-left: 6px solid;
  border-radius: 0.5rem; padding: 0.7rem 1rem;
  background: rgba(128,128,128,0.06); }
.ls-kpi-destacada { background: rgba(214,39,40,0.10); }
.ls-kpi-titulo { font-size: 0.8rem; text-transform: uppercase;
  letter-spacing: 0.05em; opacity: 0.75; }
.ls-kpi-valor { font-size: 2.6rem; font-weight: 700; line-height: 1.15; }
.ls-kpi-detalle { font-size: 0.78rem; opacity: 0.7; }
.ls-barra { display: flex; height: 1.6rem; border-radius: 0.4rem;
  overflow: hidden; margin-bottom: 1rem; }
.ls-barra-seg { display: flex; align-items: center; justify-content: center;
  font-size: 0.75rem; font-weight: 700; white-space: nowrap;
  overflow: hidden; }
.ls-barra-vacia { opacity: 0.6; font-size: 0.85rem; margin-bottom: 1rem; }
</style>
"""
