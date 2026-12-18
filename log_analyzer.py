
import ipaddress
import re
from datetime import datetime
from collections import Counter
from database import crear_tabla, guardar_evento

def normalizar_fecha(linea):

    try:
        fecha = datetime.strptime(
            linea[:19], "%Y-%m-%dT%H:%M:%S"
        )
        return fecha.strftime("%Y-%m-%d %H:%M:%S")

    except ValueError:
        pass

    try:
        fecha = datetime.strptime(
            linea[:15], "%b %d %H:%M:%S"
        )

        fecha = fecha.replace(year=datetime.now().year)

        return fecha.strftime("%Y-%m-%d %H:%M:%S")

    except ValueError:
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

        for linea in archivo:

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

            if tipo == "FALLO":
                intentos_fallidos.append({"usuario": usuario, "ip": ip})
            else:
                accesos_exitosos.append({"usuario": usuario, "ip": ip})

            fecha_normalizada = normalizar_fecha(linea)

            if fecha_normalizada is None:
                continue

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

    return intentos_fallidos, accesos_exitosos, nuevos_eventos, duplicados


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
