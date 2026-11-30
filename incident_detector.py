from collections import defaultdict
from datetime import datetime, timedelta
import hashlib

from database import (
    consultar_eventos,
    crear_tabla_incidentes,
    guardar_incidente
)


def calcular_severidad(intentos):

    cantidad = len(intentos)

    cuentas = {
        intento["usuario"]
        for intento in intentos
    }

    puntos = 0

    # Cantidad de intentos
    if cantidad >= 10:
        puntos += 3
    elif cantidad >= 5:
        puntos += 2
    elif cantidad >= 3:
        puntos += 1

    # Cantidad de cuentas afectadas
    if len(cuentas) >= 3:
        puntos += 1

    # Velocidad: 3 o más intentos en 10 segundos
    intentos_ordenados = sorted(
        intento["fecha"] for intento in intentos
    )

    for i in range(len(intentos_ordenados) - 2):

        diferencia = (
            intentos_ordenados[i + 2]
            - intentos_ordenados[i]
        )

        if diferencia <= timedelta(seconds=10):
            puntos += 1
            break

    if puntos >= 4:
        return "ALTA"
    elif puntos == 3:
        return "MEDIA"
    else:
        return "BAJA"


def detectar_incidentes():

    eventos = consultar_eventos()
    intentos_por_ip = defaultdict(list)

    crear_tabla_incidentes()

    for evento in eventos:

        fecha = evento[1]
        usuario = evento[2]
        ip = evento[3]
        tipo = evento[4]

        if tipo != "FALLO":
            continue

        try:
            momento = datetime.strptime(
                fecha,
                "%Y-%m-%d %H:%M:%S"
            )

        except ValueError:
            try:
                momento = datetime.strptime(
                    f"{datetime.now().year} {fecha}",
                    "%Y %b %d %H:%M:%S"
                )
            except ValueError:
                continue

        intentos_por_ip[ip].append({
            "fecha": momento,
            "usuario": usuario
        })

    print("\n========== DETECTOR DE INCIDENTES ==========")

    detectados = 0
    guardados = 0
    actualizados = 0

    for ip, intentos in intentos_por_ip.items():

        intentos.sort(key=lambda x: x["fecha"])

        ventanas = []
        ventana_actual = []

        for intento in intentos:

            if not ventana_actual:
                ventana_actual.append(intento)
                continue

            diferencia = (
                intento["fecha"] - ventana_actual[0]["fecha"]
            )

            if diferencia <= timedelta(minutes=2):
                ventana_actual.append(intento)

            else:
                if len(ventana_actual) >= 3:
                    ventanas.append(ventana_actual)

                ventana_actual = [intento]

        if len(ventana_actual) >= 3:
            ventanas.append(ventana_actual)

        for ventana in ventanas:

            cantidad = len(ventana)

            usuarios = sorted({
                intento["usuario"]
                for intento in ventana
            })

            nivel = calcular_severidad(ventana)

            descripcion = (
                f"{cantidad} intentos fallidos desde {ip} "
                f"en un intervalo de 2 minutos"
            )

            # IDENTIDAD del incidente: IP + inicio de la ventana.
            # No cambia aunque lleguen más intentos a la misma ventana.
            inicio = ventana[0]["fecha"]

            contenido_huella = f"{ip}|{inicio.isoformat()}"

            hash_incidente = hashlib.sha256(
                contenido_huella.encode("utf-8")
            ).hexdigest()

            # La fecha del incidente es la del ataque, no la de ejecución.
            fecha_incidente = inicio.strftime("%Y-%m-%d %H:%M:%S")

            detectados += 1

            resultado = guardar_incidente(
                fecha_incidente,
                ip,
                nivel,
                cantidad,
                ", ".join(usuarios),
                descripcion,
                hash_incidente
            )

            if resultado == "NUEVO":
                guardados += 1

            elif resultado == "ACTUALIZADO":
                actualizados += 1

            print(f"\nALERTA {nivel}")
            print(f"IP sospechosa: {ip}")
            print(f"Intentos fallidos: {cantidad}")
            print(f"Cuentas afectadas: {', '.join(usuarios)}")

            if resultado == "NUEVO":
                print("Incidente nuevo registrado.")

            elif resultado == "ACTUALIZADO":
                print("Incidente existente actualizado.")

            elif resultado == "SIN_CAMBIOS":
                print("Incidente ya registrado. Sin cambios.")

            else:
                print(f"Resultado inesperado: {resultado}")

    if detectados == 0:
        print("\nNo se detectaron incidentes.")

    print(f"\nTotal de alertas detectadas: {detectados}")
    print(f"Incidentes nuevos registrados: {guardados}")
    print(f"Incidentes actualizados: {actualizados}")
    print(
        f"Incidentes sin cambios: "
        f"{detectados - guardados - actualizados}"
    )


if __name__ == "__main__":
    detectar_incidentes()
