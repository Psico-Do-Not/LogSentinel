import pytest
import database


@pytest.fixture
def db_temporal(tmp_path, monkeypatch):
    """Redirige la base de datos a un archivo temporal.

    conectar() lee database.DB_PATH en cada llamada, así que
    al cambiarlo todas las funciones usan la base de prueba.
    """
    ruta = str(tmp_path / "test.db")
    monkeypatch.setattr(database, "DB_PATH", ruta)
    return ruta
