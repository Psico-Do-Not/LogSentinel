from datetime import datetime

import pytest

from incident_detector import parsear_fecha


def test_acepta_el_formato_de_la_base():
    assert parsear_fecha("2026-11-19 04:10:12") == datetime(
        2026, 11, 19, 4, 10, 12
    )


@pytest.mark.parametrize("texto", [
    # syslog sin año: la base solo guarda fechas completas
    "Nov 19 04:10:12",
    # ISO con "T": formato del log, no de la base
    "2026-11-19T04:10:12",
    "fecha-rota",
    "",
])
def test_rechaza_otros_formatos(texto):
    assert parsear_fecha(texto) is None
