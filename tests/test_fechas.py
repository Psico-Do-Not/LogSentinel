import subprocess
import sys
from datetime import datetime
from pathlib import Path

import pytest

import log_analyzer
from database import consultar_eventos, crear_tabla, guardar_evento
from incident_detector import detectar_incidentes
from log_analyzer import analizar_logs, normalizar_fecha

RAIZ = Path(__file__).parent.parent


def fijar_reloj(monkeypatch, ahora):
    """Hace que log_analyzer vea 'ahora' como la fecha actual."""

    class RelojFijo(datetime):
        @classmethod
        def now(cls, tz=None):
            return ahora

    monkeypatch.setattr(log_analyzer, "datetime", RelojFijo)


def syslog(fecha):
    return (
        f"{fecha} servidor-ejemplo sshd[1001]: "
        f"Failed password for root from 198.51.100.1 port 50001 ssh2\n"
    )


@pytest.mark.parametrize("ahora, linea, esperada", [
    # Mismo año: caso normal
    (datetime(2026, 12, 18, 10, 0), "Nov 19 04:10:12",
     "2026-11-19 04:10:12"),
    # Log de diciembre leído en enero: es del año anterior
    (datetime(2027, 1, 1, 0, 5), "Dec 31 23:59:00",
     "2026-12-31 23:59:00"),
    # Día con un solo dígito (syslog lo rellena con espacio)
    (datetime(2026, 12, 18, 10, 0), "Nov  5 04:10:12",
     "2026-11-05 04:10:12"),
    # 29 de febrero en año bisiesto
    (datetime(2028, 3, 1, 12, 0), "Feb 29 10:00:00",
     "2028-02-29 10:00:00"),
    # 29 de febrero del año bisiesto anterior, leído en enero
    (datetime(2029, 1, 10, 12, 0), "Feb 29 10:00:00",
     "2028-02-29 10:00:00"),
    # Unos segundos "en el futuro" por desfase de reloj: mismo año
    (datetime(2026, 11, 19, 4, 10, 0), "Nov 19 04:10:30",
     "2026-11-19 04:10:30"),
])
def test_fecha_syslog_toma_el_anio_correcto(monkeypatch, ahora, linea,
                                           esperada):
    fijar_reloj(monkeypatch, ahora)
    assert normalizar_fecha(syslog(linea)) == esperada


def test_fecha_iso_no_depende_del_reloj(monkeypatch):
    fijar_reloj(monkeypatch, datetime(2030, 6, 1))
    linea = (
        "2026-11-19T04:10:22+00:00 servidor-ejemplo sshd[1]: "
        "Failed password for root from 198.51.100.1 port 1 ssh2\n"
    )
    assert normalizar_fecha(linea) == "2026-11-19 04:10:22"


def test_fecha_syslog_no_emite_deprecationwarning():
    # Python 3.15 cambiará cómo se leen fechas con día y sin año.
    # Se prueba en un proceso nuevo porque _strptime cachea los formatos
    # compilados y el aviso solo sale la primera vez en cada proceso.
    codigo = (
        "import log_analyzer; "
        "print(log_analyzer.normalizar_fecha("
        "'Nov 19 04:10:12 h sshd[1]: Failed password'))"
    )
    resultado = subprocess.run(
        [sys.executable, "-W", "error::DeprecationWarning", "-c", codigo],
        cwd=RAIZ, capture_output=True, text=True,
    )
    assert resultado.returncode == 0, resultado.stderr
    assert resultado.stdout.strip() != "None"


def test_fecha_ilegible_avisa_en_el_analizador(db_temporal, tmp_path, capsys):
    ruta = tmp_path / "auth.log"
    ruta.write_text(
        syslog("Nov 19 04:10:12") + syslog("Xyz 99 99:99:99"),
        encoding="utf-8",
    )

    analizar_logs(str(ruta))

    salida = capsys.readouterr().out
    assert "AVISO" in salida
    assert "1 evento" in salida
    assert "línea 2" in salida
    assert len(consultar_eventos()) == 1


def test_fecha_ilegible_avisa_en_el_detector(db_temporal, capsys):
    crear_tabla()
    guardar_evento("fecha-rota", "root", "198.51.100.1", "FALLO")

    detectar_incidentes()

    salida = capsys.readouterr().out
    assert "AVISO" in salida
    assert "1 evento" in salida


def test_totales_cuentan_solo_eventos_guardados(db_temporal, tmp_path):
    ruta = tmp_path / "auth.log"
    ruta.write_text(
        syslog("Nov 19 04:10:12")
        + syslog("Xyz 99 99:99:99")
        + "Xyz 99 99:99:99 servidor-ejemplo sshd[1002]: Accepted password "
          "for root from 198.51.100.1 port 50002 ssh2\n",
        encoding="utf-8",
    )

    fallidos, exitosos, nuevos, _ = analizar_logs(str(ruta))

    assert len(fallidos) == 1
    assert len(exitosos) == 0
    assert len(fallidos) + len(exitosos) == nuevos


def test_totales_incluyen_eventos_ya_guardados(db_temporal, tmp_path):
    # Al releer el log, los eventos ya están en la base: siguen contando
    ruta = tmp_path / "auth.log"
    ruta.write_text(syslog("Nov 19 04:10:12"), encoding="utf-8")

    analizar_logs(str(ruta))
    fallidos, _, nuevos, duplicados = analizar_logs(str(ruta))

    assert (len(fallidos), nuevos, duplicados) == (1, 0, 1)
