import os
import sqlite3
import hashlib


DB_PATH = os.environ.get("LOGSENTINEL_DB", "logs/logsentinel.db")


def conectar():
    return sqlite3.connect(DB_PATH)


def crear_tabla():

    conexion = conectar()
    cursor = conexion.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS eventos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fecha TEXT,
            usuario TEXT,
            ip TEXT,
            tipo_evento TEXT,
            hash_evento TEXT UNIQUE
        )
    """)

    conexion.commit()
    conexion.close()


def guardar_evento(fecha, usuario, ip, tipo_evento, pid=None, puerto=None):

    # El PID de sshd y el puerto de origen distinguen intentos que
    # ocurren en el mismo segundo; sin ellos se descartarían como
    # duplicados y una ráfaga rápida podría no detectarse.
    contenido = f"{fecha}|{usuario}|{ip}|{tipo_evento}|{pid}|{puerto}"

    hash_evento = hashlib.sha256(
        contenido.encode("utf-8")
    ).hexdigest()

    conexion = conectar()
    cursor = conexion.cursor()

    cursor.execute("""
        INSERT OR IGNORE INTO eventos
        (fecha, usuario, ip, tipo_evento, hash_evento)
        VALUES (?, ?, ?, ?, ?)
    """, (fecha, usuario, ip, tipo_evento, hash_evento))

    guardado = cursor.rowcount == 1

    conexion.commit()
    conexion.close()

    return guardado


def consultar_eventos():

    conexion = conectar()
    cursor = conexion.cursor()

    cursor.execute("""
        SELECT id, fecha, usuario, ip, tipo_evento
        FROM eventos
        ORDER BY id DESC
    """)

    resultados = cursor.fetchall()

    conexion.close()

    return resultados

def crear_tabla_incidentes():

    conexion = conectar()
    cursor = conexion.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS incidentes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fecha TEXT,
            ip TEXT,
            nivel TEXT,
            intentos INTEGER,
            usuarios TEXT,
            descripcion TEXT,
            hash_incidente TEXT
        )
    """)

    cursor.execute("PRAGMA table_info(incidentes)")
    columnas = [columna[1] for columna in cursor.fetchall()]

    if "hash_incidente" not in columnas:
        cursor.execute("""
            ALTER TABLE incidentes
            ADD COLUMN hash_incidente TEXT
        """)

    if "tipo" not in columnas:
        cursor.execute("""
            ALTER TABLE incidentes
            ADD COLUMN tipo TEXT NOT NULL DEFAULT 'FUERZA_BRUTA'
        """)

    cursor.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS
        idx_hash_incidente
        ON incidentes(hash_incidente)
    """)

    conexion.commit()
    conexion.close()

def guardar_incidente(fecha, ip, nivel, intentos, usuarios, descripcion, hash_incidente, tipo="FUERZA_BRUTA"):

    conexion = conectar()
    cursor = conexion.cursor()

    try:
        cursor.execute("""
            SELECT id, nivel, intentos, usuarios, descripcion
            FROM incidentes
            WHERE hash_incidente = ?
        """, (hash_incidente,))

        existente = cursor.fetchone()

        if existente:

            id_incidente = existente[0]

            datos_nuevos = (
                nivel,
                intentos,
                usuarios,
                descripcion
            )

            datos_actuales = existente[1:]

            if datos_actuales == datos_nuevos:
                return "SIN_CAMBIOS"

            cursor.execute("""
                UPDATE incidentes
                SET nivel = ?,
                    intentos = ?,
                    usuarios = ?,
                    descripcion = ?
                WHERE id = ?
            """, (*datos_nuevos, id_incidente))

            conexion.commit()
            return "ACTUALIZADO"

        cursor.execute("""
            INSERT INTO incidentes
            (fecha, ip, nivel, intentos, usuarios, descripcion,
             hash_incidente, tipo)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            fecha,
            ip,
            nivel,
            intentos,
            usuarios,
            descripcion,
            hash_incidente,
            tipo
        ))

        conexion.commit()
        return "NUEVO"

    except Exception:
        conexion.rollback()
        raise

    finally:
        conexion.close()

def consultar_incidentes():

    conexion = conectar()
    cursor = conexion.cursor()

    cursor.execute("""
        SELECT id, fecha, ip, nivel, intentos, usuarios, descripcion
        FROM incidentes
        ORDER BY id DESC
    """)

    resultados = cursor.fetchall()

    conexion.close()

    return resultados


def consultar_incidentes_con_tipo():
    """Como consultar_incidentes(), pero con la columna tipo al final."""

    conexion = conectar()
    cursor = conexion.cursor()

    cursor.execute("""
        SELECT id, fecha, ip, nivel, intentos, usuarios, descripcion, tipo
        FROM incidentes
        ORDER BY id DESC
    """)

    resultados = cursor.fetchall()

    conexion.close()

    return resultados
