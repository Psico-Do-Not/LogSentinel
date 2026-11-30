from database import (
    consultar_incidentes,
    consultar_incidentes_con_tipo,
    crear_tabla_incidentes,
    guardar_incidente,
)


def test_consulta_con_tipo_y_compatibilidad(db_temporal):
    crear_tabla_incidentes()
    guardar_incidente(
        "2026-11-19 04:10:12", "192.0.2.1", "BAJA", 3, "admin", "d1", "h1"
    )
    guardar_incidente(
        "2026-11-19 04:12:00", "192.0.2.1", "ALTA", 3, "admin", "d2", "h2",
        tipo="ACCESO_TRAS_FALLOS",
    )

    con_tipo = consultar_incidentes_con_tipo()
    assert len(con_tipo) == 2
    assert all(len(fila) == 8 for fila in con_tipo)
    assert {fila[7] for fila in con_tipo} == {
        "FUERZA_BRUTA", "ACCESO_TRAS_FALLOS"
    }

    # main.py depende de que esta siga devolviendo 7 columnas
    assert all(len(fila) == 7 for fila in consultar_incidentes())
