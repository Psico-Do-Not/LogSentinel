import pytest

from database import conectar, consultar_eventos
from incident_detector import detectar_incidentes
from log_analyzer import analizar_logs

IP = "203.0.113.50"


def linea(hora, texto, pid):
    return (
        f"2026-11-19T{hora}+00:00 servidor-ejemplo sshd[{pid}]: {texto}\n"
    )


def procesar(tmp_path, lineas):
    ruta = tmp_path / "auth.log"
    ruta.write_text("".join(lineas), encoding="utf-8")
    analizar_logs(str(ruta))


@pytest.mark.parametrize("metodo, sufijo", [
    ("password", ""),
    ("publickey", ": RSA SHA256:abc123"),
    ("keyboard-interactive/pam", ""),
    ("keyboard-interactive", ""),
])
def test_metodo_de_acceso_se_guarda_como_exitoso(
    db_temporal, tmp_path, metodo, sufijo
):
    procesar(tmp_path, [linea(
        "09:00:00",
        f"Accepted {metodo} for operador from {IP} port 50001 ssh2{sufijo}",
        3001,
    )])

    eventos = consultar_eventos()
    assert len(eventos) == 1
    _, _, usuario, ip, tipo = eventos[0]
    assert (usuario, ip, tipo) == ("operador", IP, "EXITOSO")


def test_acceso_con_clave_tras_rafaga_genera_incidente(db_temporal, tmp_path):
    procesar(tmp_path, [
        linea("04:10:22",
              f"Failed password for admin from {IP} port 50001 ssh2", 1001),
        linea("04:10:25",
              f"Failed password for operador from {IP} port 50002 ssh2", 1002),
        linea("04:10:28",
              f"Failed password for root from {IP} port 50003 ssh2", 1003),
        linea("04:12:10",
              f"Accepted publickey for operador from {IP} port 50004 ssh2: "
              f"ED25519 SHA256:abc123", 1004),
    ])
    detectar_incidentes()

    con = conectar()
    try:
        filas = con.execute(
            "SELECT ip, usuarios FROM incidentes "
            "WHERE tipo = 'ACCESO_TRAS_FALLOS'"
        ).fetchall()
    finally:
        con.close()

    assert filas == [(IP, "operador")]
