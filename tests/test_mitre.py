import pandas as pd

from mitre import (
    MAPEO_TIPOS,
    SIN_MAPEO,
    TECNICAS,
    agregar_columnas_mitre,
    etiqueta_tacticas,
    etiqueta_tecnicas,
    nota_mitre,
    tecnicas_de,
    url_principal,
)


def test_fuerza_bruta_es_t1110_sin_subtecnica():
    tecnicas = tecnicas_de("FUERZA_BRUTA")
    assert [t["id"] for t in tecnicas] == ["T1110"]
    assert etiqueta_tecnicas("FUERZA_BRUTA") == "T1110 Brute Force"
    assert etiqueta_tacticas("FUERZA_BRUTA") == "Credential Access (TA0006)"
    # La nota explica por qué no hay subtécnica
    nota = nota_mitre("FUERZA_BRUTA")
    for sub in ("T1110.001", "T1110.003", "T1110.004"):
        assert sub in nota


def test_acceso_tras_fallos_es_t1078_mas_ssh():
    assert [t["id"] for t in tecnicas_de("ACCESO_TRAS_FALLOS")] == [
        "T1078", "T1021.004"
    ]
    assert etiqueta_tecnicas("ACCESO_TRAS_FALLOS") == (
        "T1078 Valid Accounts + T1021.004 Remote Services: SSH"
    )
    assert etiqueta_tacticas("ACCESO_TRAS_FALLOS") == (
        "Initial Access (TA0001), Lateral Movement (TA0008)"
    )
    assert url_principal("ACCESO_TRAS_FALLOS") == (
        "https://attack.mitre.org/techniques/T1078/"
    )


def test_tipo_desconocido_no_rompe():
    assert tecnicas_de("OTRO") == []
    assert etiqueta_tecnicas("OTRO") == SIN_MAPEO
    assert etiqueta_tacticas("OTRO") == ""
    assert nota_mitre("OTRO") == ""
    assert url_principal("OTRO") is None


def test_todas_las_tecnicas_mapeadas_existen_y_tienen_url_oficial():
    for mapeo in MAPEO_TIPOS.values():
        for id_ in mapeo["tecnicas"]:
            url = TECNICAS[id_]["url"]
            assert url.startswith("https://attack.mitre.org/techniques/")
            assert url.endswith(id_.replace(".", "/") + "/")


def test_agregar_columnas_mitre():
    inc = pd.DataFrame({"tipo": ["FUERZA_BRUTA", "ACCESO_TRAS_FALLOS"]})
    con_mitre = agregar_columnas_mitre(inc)
    assert list(con_mitre["tecnica"]) == [
        "T1110 Brute Force",
        "T1078 Valid Accounts + T1021.004 Remote Services: SSH",
    ]
    assert list(con_mitre["mitre_url"]) == [
        "https://attack.mitre.org/techniques/T1110/",
        "https://attack.mitre.org/techniques/T1078/",
    ]
    assert "tecnica" not in inc.columns  # no modifica el original
