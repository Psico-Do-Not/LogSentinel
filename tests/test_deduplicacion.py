from database import consultar_eventos, consultar_incidentes
from incident_detector import detectar_incidentes
from log_analyzer import analizar_logs

IP = "198.51.100.9"


def linea(pid, puerto, hora="04:10:12"):
    return (
        f"2026-11-19T{hora}+00:00 servidor-ejemplo sshd[{pid}]: "
        f"Failed password for root from {IP} port {puerto} ssh2\n"
    )


def escribir(tmp_path, lineas):
    ruta = tmp_path / "auth.log"
    ruta.write_text("".join(lineas), encoding="utf-8")
    return str(ruta)


def test_intentos_en_el_mismo_segundo_no_son_duplicados(db_temporal, tmp_path):
    ruta = escribir(tmp_path, [
        linea(1001, 50001),
        linea(1002, 50002),
        linea(1003, 50003),
    ])

    _, _, nuevos, duplicados = analizar_logs(ruta)

    assert nuevos == 3
    assert duplicados == 0
    assert len(consultar_eventos()) == 3


def test_rafaga_en_el_mismo_segundo_genera_incidente(db_temporal, tmp_path):
    ruta = escribir(tmp_path, [
        linea(1001, 50001),
        linea(1002, 50002),
        linea(1003, 50003),
    ])

    analizar_logs(ruta)
    detectar_incidentes()

    filas = [f for f in consultar_incidentes() if f[2] == IP]
    assert len(filas) == 1
    assert filas[0][4] == 3


def test_misma_linea_releida_sigue_siendo_duplicado(db_temporal, tmp_path):
    ruta = escribir(tmp_path, [linea(1001, 50001)])

    analizar_logs(ruta)
    _, _, nuevos, duplicados = analizar_logs(ruta)

    assert nuevos == 0
    assert duplicados == 1
    assert len(consultar_eventos()) == 1
