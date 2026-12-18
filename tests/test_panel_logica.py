import pandas as pd

from panel_logica import (
    COLOR_NEUTRO,
    COLORES_NIVEL,
    calcular_kpis,
    color_nivel,
    conteo_por_nivel,
    escapar,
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
