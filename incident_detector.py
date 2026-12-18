from collections import defaultdict
from datetime import datetime, timedelta
import hashlib

from database import (
    consultar_eventos,
    crear_tabla_incidentes,
    guardar_incidente
)

# --- Reglas de detección (ajustables) ---
VENTANA_FUERZA_BRUTA_MIN = 2   # minutos desde el primer intento de la ráfaga
UMBRAL_FALLOS = 3              # fallos mínimos para considerar una ráfaga
VENTANA_ACCESO_MIN = 10        # minutos máximos entre el último fallo y el éxito

TIPO_FUERZA_BRUTA = "FUERZA_BRUTA"
TIPO_ACCESO = "ACCESO_TRAS_FALLOS"

FORMATO_FECHA = "%Y-%m-%d %H:%M:%S"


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


def parsear_fecha(texto):
    """Devuelve un datetime, o None si la fecha no se puede leer."""
    try:
        return datetime.strptime(texto, FORMATO_FECHA)
    except ValueError:
        pass

    try:
        return datetime.strptime(
            f"{datetime.now().year} {texto}",
            "%Y %b %d %H:%M:%S"
        )
    except ValueError:
        return None


def calcular_hash(*partes):
    """Huella SHA-256 de la IDENTIDAD de un incidente."""
    contenido = "|".join(partes)
    return hashlib.sha256(contenido.encode("utf-8")).hexdigest()


def agrupar_ventanas(intentos):
    """Agrupa fallos de una IP en ráfagas independientes.

    La ventana se ancla al primer intento: un intento pertenece a la
    ráfaga si ocurre a VENTANA_FUERZA_BRUTA_MIN minutos o menos del
    primero. Solo se conservan las ráfagas con UMBRAL_FALLOS o más.
    """
    intentos = sorted(intentos, key=lambda x: x["fecha"])

    ventanas = []
    ventana_actual = []

    for intento in intentos:

        if not ventana_actual:
            ventana_actual.append(intento)
            continue

        diferencia = intento["fecha"] - ventana_actual[0]["fecha"]

        if diferencia <= timedelta(minutes=VENTANA_FUERZA_BRUTA_MIN):
            ventana_actual.append(intento)
        else:
            if len(ventana_actual) >= UMBRAL_FALLOS:
                ventanas.append(ventana_actual)
            ventana_actual = [intento]

    if len(ventana_actual) >= UMBRAL_FALLOS:
        ventanas.append(ventana_actual)

    return ventanas


def buscar_acceso_posterior(ventana, exitos):
    """Primer acceso exitoso posterior a la ráfaga y dentro del plazo.

    'exitos' debe venir ordenada por fecha. Devuelve None si no hay.
    """
    ultimo_fallo = ventana[-1]["fecha"]
    limite = ultimo_fallo + timedelta(minutes=VENTANA_ACCESO_MIN)

    for exito in exitos:
        if ultimo_fallo < exito["fecha"] <= limite:
            return exito

    return None


def registrar(contadores, fecha, ip, nivel, intentos, usuarios,
              descripcion, hash_incidente, tipo):
    """Guarda el incidente, actualiza contadores y devuelve el resultado."""
    contadores["detectados"] += 1

    resultado = guardar_incidente(
        fecha,
        ip,
        nivel,
        intentos,
        usuarios,
        descripcion,
        hash_incidente,
        tipo=tipo
    )

    if resultado == "NUEVO":
        contadores["nuevos"] += 1
    elif resultado == "ACTUALIZADO":
        contadores["actualizados"] += 1

    return resultado


def imprimir_resultado(resultado):

    if resultado == "NUEVO":
        print("Incidente nuevo registrado.")

    elif resultado == "ACTUALIZADO":
        print("Incidente existente actualizado.")

    elif resultado == "SIN_CAMBIOS":
        print("Incidente ya registrado. Sin cambios.")

    else:
        print(f"Resultado inesperado: {resultado}")


def detectar_incidentes():

    eventos = consultar_eventos()
    intentos_por_ip = defaultdict(list)
    exitos_por_ip = defaultdict(list)
    sin_fecha = 0

    crear_tabla_incidentes()

    for evento in eventos:

        fecha = evento[1]
        usuario = evento[2]
        ip = evento[3]
        tipo = evento[4]

        momento = parsear_fecha(fecha)

        if momento is None:
            sin_fecha += 1
            continue

        if tipo == "FALLO":
            intentos_por_ip[ip].append({
                "fecha": momento,
                "usuario": usuario
            })

        elif tipo == "EXITOSO":
            exitos_por_ip[ip].append({
                "fecha": momento,
                "usuario": usuario
            })

    print("\n========== DETECTOR DE INCIDENTES ==========")

    if sin_fecha:
        print(
            f"\nAVISO: {sin_fecha} evento(s) guardados tienen una fecha "
            f"ilegible y no se analizaron."
        )

    contadores = {"detectados": 0, "nuevos": 0, "actualizados": 0}

    for ip, intentos in intentos_por_ip.items():

        exitos = sorted(exitos_por_ip.get(ip, []), key=lambda x: x["fecha"])

        for ventana in agrupar_ventanas(intentos):

            cantidad = len(ventana)

            usuarios = sorted({
                intento["usuario"]
                for intento in ventana
            })

            nivel = calcular_severidad(ventana)

            # IDENTIDAD del incidente: IP + inicio de la ventana.
            # No cambia aunque lleguen más intentos a la misma ventana.
            inicio = ventana[0]["fecha"]

            descripcion = (
                f"{cantidad} intentos fallidos desde {ip} "
                f"en un intervalo de {VENTANA_FUERZA_BRUTA_MIN} minutos"
            )

            resultado = registrar(
                contadores,
                inicio.strftime(FORMATO_FECHA),
                ip,
                nivel,
                cantidad,
                ", ".join(usuarios),
                descripcion,
                calcular_hash(ip, inicio.isoformat()),
                TIPO_FUERZA_BRUTA
            )

            print(f"\nALERTA {nivel}")
            print(f"IP sospechosa: {ip}")
            print(f"Intentos fallidos: {cantidad}")
            print(f"Cuentas afectadas: {', '.join(usuarios)}")
            imprimir_resultado(resultado)

            # --- Regla 2: acceso exitoso tras la ráfaga ---
            exito = buscar_acceso_posterior(ventana, exitos)

            if exito is None:
                continue

            segundos = int(
                (exito["fecha"] - ventana[-1]["fecha"]).total_seconds()
            )

            descripcion_acceso = (
                f"Acceso exitoso de {exito['usuario']} desde {ip}, "
                f"{segundos} segundos después de {cantidad} "
                f"intentos fallidos"
            )

            # Identidad distinta a la de fuerza bruta: incluye el TIPO.
            # Sin esto, el índice único la confundiría con la ráfaga.
            resultado = registrar(
                contadores,
                exito["fecha"].strftime(FORMATO_FECHA),
                ip,
                "ALTA",
                cantidad,
                exito["usuario"],
                descripcion_acceso,
                calcular_hash(TIPO_ACCESO, ip, inicio.isoformat()),
                TIPO_ACCESO
            )

            print("\nALERTA ALTA - ACCESO TRAS FALLOS (posible compromiso)")
            print(f"IP sospechosa: {ip}")
            print(f"Fallos previos: {cantidad}")
            print(f"Cuenta que ingresó: {exito['usuario']}")
            print(f"Momento del acceso: {exito['fecha']}")
            imprimir_resultado(resultado)

    detectados = contadores["detectados"]
    guardados = contadores["nuevos"]
    actualizados = contadores["actualizados"]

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
