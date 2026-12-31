from contextlib import contextmanager
from typing import Generator

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import settings


class Base(DeclarativeBase):
    pass


engine: Engine = None  # type: ignore[assignment]
SessionLocal: sessionmaker = None  # type: ignore[assignment]


def configure_database() -> None:
    """Create or reconfigure the SQLAlchemy engine and session factory for settings.db_path."""
    global engine, SessionLocal
    settings.ensure_dirs()
    db_url = "sqlite:///{}".format(settings.db_path)

    if engine is not None:
        engine.dispose()

    new_engine = create_engine(
        db_url,
        connect_args={"check_same_thread": False, "timeout": 30},
        pool_pre_ping=True,
        future=True,
    )

    @event.listens_for(new_engine, "connect")
    def _set_sqlite_pragma(dbapi_connection, _connection_record) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA busy_timeout=30000")
        cursor.execute("PRAGMA temp_store=MEMORY")
        cursor.execute("PRAGMA cache_size=-32000")
        cursor.execute("PRAGMA journal_size_limit=67108864")
        cursor.close()

    engine = new_engine
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def get_session() -> Session:
    if SessionLocal is None:
        configure_database()
    return SessionLocal()


@contextmanager
def db_session() -> Generator[Session, None, None]:
    session = get_session()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def begin_sqlite_tx(db: Session, immediate: bool = False) -> None:
    """Start an explicit SQLite snapshot/write transaction if the underlying driver connection is not already in one."""
    conn = db.connection()
    if not conn.connection.driver_connection.in_transaction:
        conn.exec_driver_sql("BEGIN IMMEDIATE" if immediate else "BEGIN")


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a short-lived DB session."""
    session = get_session()
    try:
        yield session
    finally:
        session.close()
