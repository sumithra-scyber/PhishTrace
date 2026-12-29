from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import text

from app.core.config import Settings
from app.db.base import Base
from app.db.dependencies import get_db
from app.db.session import create_db_engine, dispose_engine, get_session_factory


def test_database_config_loading_and_missing_url_error() -> None:
    empty_settings = Settings(database_url=None)
    with pytest.raises(ValueError, match="PHISHTRACE_DATABASE_URL"):
        empty_settings.require_database_url()

    configured = Settings(database_url="postgresql+psycopg://u:p@localhost:5432/db")
    assert configured.require_database_url() == "postgresql+psycopg://u:p@localhost:5432/db"


def test_create_db_engine_and_session_factory_isolated() -> None:
    dispose_engine()
    engine = create_db_engine("sqlite+pysqlite:///:memory:")
    try:
        with engine.connect() as conn:
            result = conn.execute(text("SELECT 1")).scalar_one()
            assert result == 1
    finally:
        engine.dispose()


def test_session_lifecycle_and_get_db_dependency_closes_session() -> None:
    dispose_engine()
    mock_session = MagicMock()
    mock_factory = MagicMock(return_value=mock_session)

    with patch("app.db.dependencies.get_session_factory", return_value=mock_factory):
        gen = get_db()
        yielded = next(gen)
        assert yielded is mock_session
        mock_session.close.assert_not_called()

        with pytest.raises(StopIteration):
            next(gen)
        mock_session.close.assert_called_once()


def test_get_session_factory_uses_configured_url() -> None:
    dispose_engine()
    with patch("app.db.session.settings.database_url", "sqlite+pysqlite:///:memory:"):
        factory = get_session_factory()
        session = factory()
        try:
            assert session.execute(text("SELECT 1")).scalar_one() == 1
        finally:
            session.close()
            dispose_engine()


def test_alembic_config_and_base_metadata() -> None:
    backend_dir = Path(__file__).resolve().parents[2]
    alembic_ini = backend_dir / "alembic.ini"
    assert alembic_ini.exists()

    cfg = Config(str(alembic_ini))
    cfg.set_main_option("script_location", str(backend_dir / "alembic"))
    script = ScriptDirectory.from_config(cfg)
    assert script.get_heads() == ["0002_create_indicators"]
    assert Base.metadata is not None
