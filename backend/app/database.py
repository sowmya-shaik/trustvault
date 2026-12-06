"""Database engine, session factory, and append-only trigger installation."""

from __future__ import annotations

from collections.abc import Generator

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.config import settings
from app.models import AuditChainState, Base
from app.security import GENESIS_HASH


def _build_engine(database_url: str) -> Engine:
    is_sqlite = database_url.startswith("sqlite")
    connect_args = {"check_same_thread": False, "timeout": 30} if is_sqlite else {}
    engine = create_engine(
        database_url,
        connect_args=connect_args,
        pool_pre_ping=True,
        future=True,
    )
    if is_sqlite:
        @event.listens_for(engine, "connect")
        def _enable_sqlite_fk(dbapi_connection, _connection_record):
            dbapi_connection.isolation_level = None
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.close()

        @event.listens_for(engine, "begin")
        def _sqlite_begin_immediate(conn):
            conn.exec_driver_sql("BEGIN IMMEDIATE")
    return engine


engine = _build_engine(settings.database_url)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def init_db(target_engine: Engine | None = None) -> None:
    """Create schema tables, install append-only triggers, and seed audit_chain_state."""
    eng = target_engine or engine
    Base.metadata.create_all(bind=eng)
    dialect = eng.dialect.name

    with eng.begin() as conn:
        if dialect == "postgresql":
            conn.execute(
                text(
                    """
                    CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
                    RETURNS TRIGGER AS $$
                    BEGIN
                        RAISE EXCEPTION 'audit_logs is append-only: % is forbidden', TG_OP;
                    END;
                    $$ LANGUAGE plpgsql;
                    """
                )
            )
            conn.execute(
                text(
                    """
                    DROP TRIGGER IF EXISTS trg_audit_logs_no_update ON audit_logs;
                    CREATE TRIGGER trg_audit_logs_no_update
                        BEFORE UPDATE ON audit_logs
                        FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();
                    """
                )
            )
            conn.execute(
                text(
                    """
                    DROP TRIGGER IF EXISTS trg_audit_logs_no_delete ON audit_logs;
                    CREATE TRIGGER trg_audit_logs_no_delete
                        BEFORE DELETE ON audit_logs
                        FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();
                    """
                )
            )
        elif dialect == "sqlite":
            conn.execute(
                text(
                    """
                    CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_update
                    BEFORE UPDATE ON audit_logs
                    BEGIN
                        SELECT RAISE(ABORT, 'audit_logs is append-only: UPDATE is forbidden');
                    END;
                    """
                )
            )
            conn.execute(
                text(
                    """
                    CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_delete
                    BEFORE DELETE ON audit_logs
                    BEGIN
                        SELECT RAISE(ABORT, 'audit_logs is append-only: DELETE is forbidden');
                    END;
                    """
                )
            )

    with Session(eng) as session:
        state = session.get(AuditChainState, 1)
        if state is None:
            session.add(AuditChainState(id=1, last_seq=0, last_hash=GENESIS_HASH))
            session.commit()


def get_db() -> Generator[Session, None, None]:
    """Yield a per-request SQLAlchemy session and close it cleanly."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
