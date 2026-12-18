from pathlib import Path

from database import consultar_eventos, consultar_incidentes_con_tipo
from incident_detector import detectar_incidentes
from log_analyzer import analizar_logs

FIXTURE = Path(__file__).parent / "fixtures" / "prueba_incidente.log"
IP = "203.0.113.77"


def test_rafaga_en_formato_syslog_genera_incidente_media(db_temporal):
    # 3 fallos en 10 segundos contra 3 cuentas distintas:
    # 1 punto por intentos + 1 por cuentas + 1 por velocidad = MEDIA
    analizar_logs(str(FIXTURE))
    detectar_incidentes()

    eventos = consultar_eventos()
    assert len(eventos) == 3
    assert {e[3] for e in eventos} == {IP}

    incidentes = consultar_incidentes_con_tipo()
    assert len(incidentes) == 1

    _, fecha, ip, nivel, intentos, usuarios, _, tipo = incidentes[0]
    assert ip == IP
    assert nivel == "MEDIA"
    assert intentos == 3
    assert usuarios == "admin, operador, root"
    assert tipo == "FUERZA_BRUTA"
    # El formato syslog no trae año: solo se compara mes, día y hora.
    assert fecha[5:] == "11-19 16:20:10"
