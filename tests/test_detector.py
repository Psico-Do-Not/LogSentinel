import shutil
from pathlib import Path

from database import consultar_incidentes
from log_analyzer import analizar_logs
from incident_detector import detectar_incidentes

FIXTURE = Path(__file__).parent / "fixtures" / "dos_episodios.log"


def incidentes_de(ip):
    # fila = (id, fecha, ip, nivel, intentos, usuarios, descripcion)
    return [f for f in consultar_incidentes() if f[2] == ip]


def test_dos_episodios(db_temporal):
    analizar_logs(str(FIXTURE))
    detectar_incidentes()

    filas = incidentes_de("203.0.113.50")
    assert len(filas) == 2


def test_idempotencia(db_temporal):
    analizar_logs(str(FIXTURE))
    detectar_incidentes()
    detectar_incidentes()

    filas = incidentes_de("203.0.113.50")
    assert len(filas) == 2


def test_incidente_que_crece(db_temporal, tmp_path):
    log = tmp_path / "auth.log"
    shutil.copy(FIXTURE, log)

    analizar_logs(str(log))
    detectar_incidentes()

    # Llega un 4o intento dentro de la misma ventana de 2 minutos
    with open(log, "a", encoding="utf-8") as f:
        f.write(
            "2026-11-19T04:10:40+00:00 servidor-ejemplo sshd[1004]: "
            "Failed password for admin from 203.0.113.50 port 50004 ssh2\n"
        )

    analizar_logs(str(log))
    detectar_incidentes()

    filas = incidentes_de("203.0.113.50")
    assert len(filas) == 2, f"Se esperaban 2 incidentes y hay {len(filas)}"
    assert sorted(f[4] for f in filas) == [3, 4]


def test_fecha_es_la_del_ataque(db_temporal):
    analizar_logs(str(FIXTURE))
    detectar_incidentes()

    fechas = sorted(f[1] for f in incidentes_de("203.0.113.50"))
    assert fechas == ["2026-11-19 04:10:22", "2026-11-19 06:30:10"]
