from __future__ import annotations

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker


def _reset_connection_on_checkin(dbapi_connection, _connection_record) -> None:
    """Guarantee zero session-variable leakage when connections return to the pool."""
    try:
        with dbapi_connection.cursor() as cur:
            cur.execute("RESET ALL")
        dbapi_connection.commit()
    except Exception:
        # If the connection is already closed/broken, SQLAlchemy pool invalidates it.
        pass


def create_app_engine(database_url: str, *, echo: bool = False) -> Engine:
    """Create the runtime engine connecting as the restricted corvus_app role (NOBYPASSRLS)."""
    engine = create_engine(
        database_url,
        echo=echo,
        pool_pre_ping=True,
        pool_size=10,
        max_overflow=20,
        future=True,
    )
    event.listen(engine, "checkin", _reset_connection_on_checkin)
    return engine


def create_migrator_engine(migrator_database_url: str, *, echo: bool = False) -> Engine:
    """Create an engine connecting as corvus_migrator for migrations, seeding, and pruning."""
    return create_engine(
        migrator_database_url,
        echo=echo,
        pool_pre_ping=True,
        future=True,
    )


def get_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False, future=True)
