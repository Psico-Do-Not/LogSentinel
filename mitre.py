"""Técnicas de MITRE ATT&CK asociadas a cada tipo de incidente.

Se calculan a partir de la columna `tipo`, sin guardarlas en la base:
no hace falta migrar nada y los incidentes viejos también las muestran.
"""

URL_BASE = "https://attack.mitre.org/techniques/"

# Para cada técnica, la táctica que corresponde en el contexto de
# LogSentinel (T1078 tiene varias tácticas en ATT&CK; acá es acceso
# inicial por SSH).
TECNICAS = {
    "T1110": {
        "nombre": "Brute Force",
        "tactica": "Credential Access (TA0006)",
        "url": URL_BASE + "T1110/",
    },
    "T1078": {
        "nombre": "Valid Accounts",
        "tactica": "Initial Access (TA0001)",
        "url": URL_BASE + "T1078/",
    },
    "T1021.004": {
        "nombre": "Remote Services: SSH",
        "tactica": "Lateral Movement (TA0008)",
        "url": URL_BASE + "T1021/004/",
    },
}

MAPEO_TIPOS = {
    "FUERZA_BRUTA": {
        "tecnicas": ["T1110"],
        "nota": (
            "T1110 sin subtécnica: con el log solo no se puede distinguir "
            "password guessing (T1110.001), password spraying (T1110.003) "
            "ni credential stuffing (T1110.004)."
        ),
    },
    "ACCESO_TRAS_FALLOS": {
        "tecnicas": ["T1078", "T1021.004"],
        "nota": (
            "Acceso por SSH con una cuenta válida poco después de una "
            "ráfaga de fallos desde la misma IP: posible cuenta comprometida."
        ),
    },
}

SIN_MAPEO = "Sin técnica asociada"


def tecnicas_de(tipo):
    """Lista de técnicas (dicts con id, nombre, tactica y url) del tipo."""
    mapeo = MAPEO_TIPOS.get(tipo)
    if mapeo is None:
        return []
    return [{"id": id_, **TECNICAS[id_]} for id_ in mapeo["tecnicas"]]


def etiqueta_tecnicas(tipo):
    """'T1078 Valid Accounts + T1021.004 Remote Services: SSH'."""
    tecnicas = tecnicas_de(tipo)
    if not tecnicas:
        return SIN_MAPEO
    return " + ".join(f"{t['id']} {t['nombre']}" for t in tecnicas)


def etiqueta_tacticas(tipo):
    tecnicas = tecnicas_de(tipo)
    if not tecnicas:
        return ""
    return ", ".join(dict.fromkeys(t["tactica"] for t in tecnicas))


def nota_mitre(tipo):
    mapeo = MAPEO_TIPOS.get(tipo)
    return mapeo["nota"] if mapeo else ""


def url_principal(tipo):
    """URL de la primera técnica (una celda de tabla admite un enlace)."""
    tecnicas = tecnicas_de(tipo)
    return tecnicas[0]["url"] if tecnicas else None


def agregar_columnas_mitre(incidentes):
    """Copia del DataFrame con columnas tecnica, tactica, mitre_url y
    mitre_nota calculadas a partir de `tipo`."""
    tipo = incidentes["tipo"]
    return incidentes.assign(
        tecnica=tipo.map(etiqueta_tecnicas),
        tactica=tipo.map(etiqueta_tacticas),
        mitre_url=tipo.map(url_principal),
        mitre_nota=tipo.map(nota_mitre),
    )
