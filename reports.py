import csv
import json
import os
from database import consultar_eventos


CARPETA_REPORTES = "reports"


def exportar_csv():

    eventos = consultar_eventos()

    os.makedirs(CARPETA_REPORTES, exist_ok=True)

    ruta = os.path.join(CARPETA_REPORTES, "informe_logsentinel.csv")

    with open(ruta, "w", newline="", encoding="utf-8") as archivo:

        escritor = csv.writer(archivo)

        escritor.writerow([
            "ID",
            "Fecha",
            "Usuario",
            "IP",
            "Tipo de evento"
        ])

        escritor.writerows(eventos)

    print(f"\nInforme CSV generado: {ruta}")


def exportar_json():

    eventos = consultar_eventos()

    os.makedirs(CARPETA_REPORTES, exist_ok=True)

    ruta = os.path.join(CARPETA_REPORTES, "informe_logsentinel.json")

    datos = []

    for evento in eventos:

        datos.append({
            "id": evento[0],
            "fecha": evento[1],
            "usuario": evento[2],
            "ip": evento[3],
            "tipo_evento": evento[4]
        })

    with open(ruta, "w", encoding="utf-8") as archivo:

        json.dump(datos, archivo, indent=4, ensure_ascii=False)

    print(f"\nInforme JSON generado: {ruta}")
