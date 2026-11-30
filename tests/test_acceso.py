from database import conectar
from incident_detector import detectar_incidentes
from log_analyzer import analizar_logs

IP_ATACANTE = "203.0.113.50"
TIPO = "ACCESO_TRAS_FALLOS"


def linea_log(hora, resultado, usuario, ip, pid):
    return (
        f"2026-11-19T{hora}+00:00 servidor-ejemplo sshd[{pid}]: "
        f"{resultado} password for {usuario} from {ip} "
        f"port {50000 + pid} ssh2\n"
    )


def fallos_base():
    return [
        linea_log("04:10:22", "Failed", "admin", IP_ATACANTE, 1001),
        linea_log("04:10:25", "Failed", "operador", IP_ATACANTE, 1002),
        linea_log("04:10:28", "Failed", "root", IP_ATACANTE, 1003),
    ]


def procesar(tmp_path, lineas):
    ruta = tmp_path / "auth.log"
    ruta.write_text("".join(lineas), encoding="utf-8")
    analizar_logs(str(ruta))
    detectar_incidentes()


def incidentes_de_tipo(tipo):
    con = conectar()
    try:
        return con.execute(
            "SELECT ip, nivel, usuarios, fecha FROM incidentes "
            "WHERE tipo = ?",
            (tipo,),
        ).fetchall()
    finally:
        con.close()


def test_acceso_tras_fallos_genera_incidente_alta(db_temporal, tmp_path):
    lineas = fallos_base() + [
        linea_log("04:12:10", "Accepted", "operador", IP_ATACANTE, 1004)
    ]
    procesar(tmp_path, lineas)

    filas = incidentes_de_tipo(TIPO)
    assert len(filas) == 1
    ip, nivel, usuarios, fecha = filas[0]
    assert ip == IP_ATACANTE
    assert nivel == "ALTA"
    assert usuarios == "operador"
    assert fecha == "2026-11-19 04:12:10"


def test_acceso_tras_fallos_es_idempotente(db_temporal, tmp_path):
    lineas = fallos_base() + [
        linea_log("04:12:10", "Accepted", "operador", IP_ATACANTE, 1004)
    ]
    procesar(tmp_path, lineas)
    detectar_incidentes()

    assert len(incidentes_de_tipo(TIPO)) == 1


def test_acceso_sin_fallos_previos_no_alerta(db_temporal, tmp_path):
    lineas = [linea_log("09:00:00", "Accepted", "operador", "198.51.100.15", 3001)]
    procesar(tmp_path, lineas)

    assert incidentes_de_tipo(TIPO) == []


def test_acceso_tardio_no_cuenta(db_temporal, tmp_path):
    lineas = fallos_base() + [
        linea_log("10:30:00", "Accepted", "operador", IP_ATACANTE, 1005)
    ]
    procesar(tmp_path, lineas)

    assert incidentes_de_tipo(TIPO) == []
