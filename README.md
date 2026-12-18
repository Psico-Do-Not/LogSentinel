# LogSentinel

Analizador de logs de autenticación SSH. Lee `auth.log`, guarda los intentos
de acceso en una base SQLite, detecta ataques de fuerza bruta y accesos
sospechosos, y los muestra en un menú de consola y en un panel web.

## Qué detecta

**Fuerza bruta (`FUERZA_BRUTA`).** 3 o más intentos fallidos desde la misma
IP dentro de los 2 minutos siguientes al primero. Cada ráfaga es un
incidente aparte, con una severidad que sale de sumar puntos:

| Criterio | Puntos |
|---|---|
| 3 a 4 intentos / 5 a 9 / 10 o más | 1 / 2 / 3 |
| 3 o más cuentas distintas atacadas | +1 |
| 3 intentos en 10 segundos o menos | +1 |

2 puntos o menos es **BAJA**, 3 es **MEDIA** y 4 o más es **ALTA**.

**Acceso tras fallos (`ACCESO_TRAS_FALLOS`).** Un acceso exitoso desde la
misma IP hasta 10 minutos después de una ráfaga de fuerza bruta. Siempre es
**ALTA**, porque puede indicar una cuenta comprometida.

Los umbrales y las ventanas de tiempo se ajustan al principio de
`incident_detector.py`.

### Qué líneas reconoce

- Fallos: `Failed password for [invalid user] <usuario> from <ip>`
- Accesos: `Accepted password|publickey|keyboard-interactive for <usuario> from <ip>`
- IPv4 e IPv6.
- Fechas ISO (`2026-11-19T04:10:12+00:00`) y syslog (`Nov 19 04:10:12`).
  Como syslog no trae año, se usa el año actual, o el anterior si la fecha
  quedaría en el futuro.

Las líneas con fecha ilegible no se guardan, pero el programa avisa cuántas
son y en qué número de línea están. Procesar el mismo log varias veces no
duplica eventos ni incidentes.

## Instalación

Requiere Python 3.11 o superior.

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Uso

Todos los comandos se corren **desde la carpeta del proyecto**: las rutas
`logs/` y `reports/` son relativas.

### Menú de consola

```bash
python main.py
```

1. **Analizar registros:** lee `logs/auth.log` y guarda los eventos nuevos.
2. **Consultar eventos guardados.**
3. **Exportar informe CSV** y 4. **Exportar informe JSON:** escriben los
   eventos en `reports/`.
5. **Detectar incidentes:** corre las reglas sobre los eventos guardados.
6. **Consultar historial de incidentes.**
7. **Salir.**

El orden habitual es 1 y después 5.

### Panel web

```bash
streamlit run dashboard.py --server.address 127.0.0.1
```

Se abre en <http://localhost:8501>. Tiene filtros por tipo, nivel, IP y
fecha. El panel es de solo lectura y **no tiene contraseña**:
`--server.address 127.0.0.1` evita que quede accesible desde otras máquinas
de la red.

### Otra base de datos

La base por defecto es `logs/logsentinel.db`. Para usar otra:

```bash
LOGSENTINEL_DB=/ruta/a/otra.db python main.py
```

## Tests

```bash
python -m pytest
```

Cada test usa una base temporal, así que no toca `logs/logsentinel.db`. Los
logs de ejemplo están en `tests/fixtures/`.

## Estructura

| Archivo | Qué hace |
|---|---|
| `main.py` | Menú de consola |
| `log_analyzer.py` | Lee el log, valida IP y fecha, guarda eventos |
| `database.py` | Tablas y consultas SQLite |
| `incident_detector.py` | Reglas de detección y severidad |
| `reports.py` | Exportación a CSV y JSON |
| `dashboard.py` | Panel web con Streamlit |
| `tests/` | Tests y logs de ejemplo |

## Desarrollo

Este proyecto se desarrolló con ayuda de
[Claude Code](https://claude.com/claude-code), el asistente de programación de
Anthropic: revisión del código, corrección de errores, tests y documentación.
