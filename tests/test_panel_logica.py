import re

import pandas as pd

from panel_logica import (
    COLOR_INFO,
    COLOR_NEUTRO,
    COLORES_NIVEL,
    barra_niveles_html,
    calcular_kpis,
    color_nivel,
    conteo_por_nivel,
    escapar,
    estilo_nivel,
    formatear_numero,
    tarjeta_kpi_html,
    tarjetas_kpis,
)

COLUMNAS_INCIDENTES = [
    "id", "fecha", "ip", "nivel", "intentos", "usuarios", "descripcion", "tipo"
]
COLUMNAS_EVENTOS = ["id", "fecha", "usuario", "ip", "tipo_evento"]


def incidentes_de_prueba():
    return pd.DataFrame([
        (1, "2026-11-19 04:10:12", "192.0.2.1", "BAJA", 3, "admin",
         "d", "FUERZA_BRUTA"),
        (2, "2026-11-19 04:20:00", "192.0.2.1", "ALTA", 12, "root, admin, pi",
         "d", "FUERZA_BRUTA"),
        (3, "2026-11-19 04:22:00", "192.0.2.1", "ALTA", 12, "pi",
         "d", "ACCESO_TRAS_FALLOS"),
        (4, "2026-11-19 05:00:00", "2001:db8::1", "MEDIA", 6, "root",
         "d", "FUERZA_BRUTA"),
    ], columns=COLUMNAS_INCIDENTES)


def eventos_de_prueba():
    return pd.DataFrame([
        (1, "2026-11-19 04:10:12", "admin", "192.0.2.1", "FALLO"),
        (2, "2026-11-19 04:10:13", "admin", "192.0.2.1", "FALLO"),
        (3, "2026-11-19 04:22:00", "pi", "192.0.2.1", "EXITOSO"),
    ], columns=COLUMNAS_EVENTOS)


def test_calcular_kpis():
    kpis = calcular_kpis(incidentes_de_prueba(), eventos_de_prueba())
    assert kpis == {
        "eventos": 3,
        "fallos": 2,
        "incidentes": 4,
        "alta": 2,
        "fuerza_bruta": 3,
        "compromisos": 1,
        "ips_unicas": 2,
    }


def test_calcular_kpis_sin_datos():
    vacio_inc = pd.DataFrame(columns=COLUMNAS_INCIDENTES)
    vacio_ev = pd.DataFrame(columns=COLUMNAS_EVENTOS)
    kpis = calcular_kpis(vacio_inc, vacio_ev)
    assert set(kpis.values()) == {0}


def test_conteo_por_nivel_en_orden_y_con_ceros():
    inc = incidentes_de_prueba()
    assert list(conteo_por_nivel(inc).items()) == [
        ("BAJA", 1), ("MEDIA", 1), ("ALTA", 2)
    ]
    solo_alta = inc[inc["nivel"] == "ALTA"]
    assert conteo_por_nivel(solo_alta) == {"BAJA": 0, "MEDIA": 0, "ALTA": 2}


def test_color_nivel():
    assert color_nivel("ALTA") == COLORES_NIVEL["ALTA"]
    # Un nivel desconocido no rompe el panel ni se usa como color
    assert color_nivel("CRITICA") == COLOR_NEUTRO
    assert color_nivel('red;"><script>') == COLOR_NEUTRO


def test_estilo_nivel():
    assert COLORES_NIVEL["MEDIA"] in estilo_nivel("MEDIA")
    assert estilo_nivel("CRITICA") == ""
    assert estilo_nivel(None) == ""


def test_escapar_neutraliza_html():
    # El usuario de un intento fallido lo elige el atacante
    malicioso = '<img src=x onerror="alert(1)">'
    seguro = escapar(malicioso)
    assert "<" not in seguro and ">" not in seguro and '"' not in seguro
    assert seguro == "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;"
    assert escapar("o'brien") == "o&#x27;brien"


def test_escapar_valores_vacios_y_no_texto():
    assert escapar(None) == ""
    assert escapar(float("nan")) == ""
    assert escapar(pd.NaT) == ""
    assert escapar(12) == "12"


def test_formatear_numero():
    assert formatear_numero(7) == "7"
    assert formatear_numero(12345) == "12.345"


def test_tarjeta_kpi_escapa_texto():
    html = tarjeta_kpi_html(
        "<b>t</b>", 3, COLOR_INFO, detalle='usuario <script>x</script>'
    )
    assert "<script>" not in html and "<b>" not in html
    assert "&lt;script&gt;" in html


def test_tarjeta_kpi_destacada_pinta_el_numero():
    rojo = COLORES_NIVEL["ALTA"]
    normal = tarjeta_kpi_html("Incidentes ALTA", 0, rojo)
    destacada = tarjeta_kpi_html("Incidentes ALTA", 2, rojo, destacada=True)
    assert "color:inherit" in normal and "ls-kpi-destacada" not in normal
    assert f"color:{rojo}" in destacada and "ls-kpi-destacada" in destacada


def test_tarjetas_kpis_destacan_solo_alertas_mayores_a_cero():
    kpis = calcular_kpis(incidentes_de_prueba(), eventos_de_prueba())
    tarjetas = tarjetas_kpis(kpis)
    assert len(tarjetas) == 5
    assert "ls-kpi-destacada" in tarjetas[0]   # 2 ALTA
    assert "ls-kpi-destacada" in tarjetas[1]   # 1 compromiso

    sin_alertas = dict(kpis, alta=0, compromisos=0)
    assert not any("ls-kpi-destacada" in t for t in tarjetas_kpis(sin_alertas))


def test_barra_niveles_proporciones():
    html = barra_niveles_html({"BAJA": 1, "MEDIA": 0, "ALTA": 3})
    anchos = [float(a) for a in re.findall(r"width:([\d.]+)%", html)]
    assert anchos == [25.0, 75.0]          # MEDIA (0) no aparece
    assert COLORES_NIVEL["ALTA"] in html and "MEDIA" not in html


def test_barra_niveles_vacia():
    html = barra_niveles_html({"BAJA": 0, "MEDIA": 0, "ALTA": 0})
    assert "Sin incidentes" in html and "width" not in html
