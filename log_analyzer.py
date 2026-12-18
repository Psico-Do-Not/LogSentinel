
import ipaddress
import re
from datetime import datetime, timedelta
from collections import Counter
from database import crear_tabla, guardar_evento

FORMATO_FECHA = "%Y-%m-%d %H:%M:%S"

# Tolerancia para fechas syslog apenas "en el futuro" (reloj del servidor
# adelantado o zona horaria distinta): no se las pasa al año anterior.
MARGEN_FUTURO = timedelta(days=1)


def normalizar_fecha(linea):
    """Devuelve la fecha de la línea como 'YYYY-MM-DD HH:MM:SS', o None.

    Formato ISO: trae el año. Formato syslog ('Nov 19 04:10:12'): no lo
    trae, así que se arma con el año actual y, si esa fecha queda en el
    futuro, con el anterior (un log de diciembre leído en enero).
    """
    try:
        fecha = datetime.strptime(linea[:19], "%Y-%m-%dT%H:%M:%S")
        return fecha.strftime(FORMATO_FECHA)
    except ValueError:
        pass

    ahora = datetime.now()

    for anio in (ahora.year, ahora.year - 1):
        try:
            # El año va en el texto: leer día y mes sin año es ambiguo,
            # falla el 29 de febrero y cambia en Python 3.15.
            fecha = datetime.strptime(
                f"{anio} {linea[:15]}", "%Y %b %d %H:%M:%S"
            )
        except ValueError:
            continue  # ilegible, o 29 de febrero en año no bisiesto

        if fecha <= ahora + MARGEN_FUTURO:
            return fecha.strftime(FORMATO_FECHA)

    return None


def normalizar_ip(texto):
    """Devuelve la IP (v4 o v6) en forma canónica, o None si no es válida."""
    try:
        return str(ipaddress.ip_address(texto))
    except ValueError:
        return None


def analizar_logs(ruta_archivo):

    intentos_fallidos = []
    accesos_exitosos = []
    nuevos_eventos = 0
    duplicados = 0
    lineas_sin_fecha = []

    patron_fallo = re.compile(
        r"Failed password for (?:invalid user )?(\S+) from (\S+)"
    )

    patron_exito = re.compile(
        r"Accepted (?:password|publickey|keyboard-interactive(?:/\S+)?) "
        r"for (\S+) from (\S+)"
    )

    patron_pid = re.compile(r"sshd\[(\d+)\]")
    patron_puerto = re.compile(r" port (\d+)")

    crear_tabla()

    with open(ruta_archivo, "r", encoding="utf-8") as archivo:

        for numero, linea in enumerate(archivo, start=1):

            fallo = patron_fallo.search(linea)
            exito = patron_exito.search(linea)

            if fallo:
                coincidencia, tipo = fallo, "FALLO"
            elif exito:
                coincidencia, tipo = exito, "EXITOSO"
            else:
                continue

            usuario = coincidencia.group(1)
            ip = normalizar_ip(coincidencia.group(2))

            if ip is None:
                continue

            fecha_normalizada = normalizar_fecha(linea)

            if fecha_normalizada is None:
                lineas_sin_fecha.append(numero)
                continue

            # Se cuenta después de validar la fecha: los totales solo
            # incluyen eventos que quedan en la base (nuevos o ya guardados).
            if tipo == "FALLO":
                intentos_fallidos.append({"usuario": usuario, "ip": ip})
            else:
                accesos_exitosos.append({"usuario": usuario, "ip": ip})

            pid = patron_pid.search(linea)
            puerto = patron_puerto.search(linea)

            guardado = guardar_evento(
                fecha_normalizada, usuario, ip, tipo,
                pid=pid.group(1) if pid else None,
                puerto=puerto.group(1) if puerto else None
            )

            if guardado:
                nuevos_eventos += 1
            else:
                duplicados += 1

    avisar_fechas_ilegibles(ruta_archivo, lineas_sin_fecha)

    return intentos_fallidos, accesos_exitosos, nuevos_eventos, duplicados


def avisar_fechas_ilegibles(ruta_archivo, lineas, maximo=10):
    """Avisa qué eventos no se guardaron por tener una fecha ilegible."""
    if not lineas:
        return

    muestra = ", ".join(str(n) for n in lineas[:maximo])
    if len(lineas) > maximo:
        muestra += ", ..."

    print(
        f"\nAVISO: {len(lineas)} evento(s) de {ruta_archivo} tienen una "
        f"fecha ilegible y no se guardaron "
        f"(línea{'s' if len(lineas) > 1 else ''} {muestra})."
    )


def mostrar_resultados(fallidos, exitosos, nuevos, duplicados):

    print("\n========== LOGSENTINEL ==========")

    print(f"\nIntentos fallidos: {len(fallidos)}")
    print(f"Accesos exitosos: {len(exitosos)}")

    print("\n--- IP CON INTENTOS FALLIDOS ---")

    conteo_ips = Counter(
        evento["ip"] for evento in fallidos
    )

    for ip, cantidad in conteo_ips.items():

        print(f"{ip}: {cantidad} intentos fallidos")

        if cantidad >= 3:
            print("ALERTA: posible ataque de fuerza bruta")

    print("\n--- ALMACENAMIENTO ---")
    print(f"Nuevos eventos guardados: {nuevos}")
    print(f"Eventos duplicados ignorados: {duplicados}")


if __name__ == "__main__":

    fallidos, exitosos, nuevos, duplicados = analizar_logs(
        "logs/auth.log"
    )

    mostrar_resultados(fallidos, exitosos, nuevos, duplicados)
