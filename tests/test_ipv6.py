from database import consultar_eventos
from log_analyzer import analizar_logs


def linea(ip, pid, resultado="Failed"):
    return (
        f"2026-11-19T04:10:{pid % 60:02d}+00:00 servidor-ejemplo "
        f"sshd[{pid}]: {resultado} password for root from {ip} "
        f"port {50000 + pid} ssh2\n"
    )


def ips_guardadas(tmp_path, lineas):
    ruta = tmp_path / "auth.log"
    ruta.write_text("".join(lineas), encoding="utf-8")
    analizar_logs(str(ruta))
    return {evento[3] for evento in consultar_eventos()}


def test_ipv6_se_guarda_completa(db_temporal, tmp_path):
    ips = ips_guardadas(tmp_path, [linea("2001:db8::1", 1)])
    assert ips == {"2001:db8::1"}


def test_ipv6_con_mismo_prefijo_no_se_mezclan(db_temporal, tmp_path):
    ips = ips_guardadas(tmp_path, [
        linea("2001:db8::1", 1),
        linea("2001:db8::2", 2),
    ])
    assert ips == {"2001:db8::1", "2001:db8::2"}


def test_acceso_exitoso_desde_ipv6(db_temporal, tmp_path):
    ips = ips_guardadas(tmp_path, [linea("fe80::1", 3, "Accepted")])
    assert ips == {"fe80::1"}


def test_ipv4_sigue_funcionando(db_temporal, tmp_path):
    ips = ips_guardadas(tmp_path, [linea("203.0.113.50", 4)])
    assert ips == {"203.0.113.50"}


def test_direccion_invalida_se_descarta(db_temporal, tmp_path):
    ips = ips_guardadas(tmp_path, [
        linea("999.1.1.1", 5),
        linea("host.example.com", 6),
    ])
    assert ips == set()
