
from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.core.config import load_config
from app.database.migrations import migrate_database


def create_database_engine(database_path=None):
    """Create the SQLite database engine."""

    if database_path is None:
        config = load_config()
        database_path = config.storage.database

    path = Path(database_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    engine = create_engine(
        f"sqlite:///{path.resolve()}",
        echo=False,
        connect_args={"check_same_thread": False},
    )


    @event.listens_for(engine, "connect")
    def configure_sqlite(dbapi_connection, connection_record):
        previous = dbapi_connection.autocommit
        dbapi_connection.autocommit = True

        try:
            cursor = dbapi_connection.cursor()

            try:
                cursor.execute("PRAGMA foreign_keys = ON")
                cursor.execute("PRAGMA busy_timeout = 5000")
                cursor.execute("PRAGMA foreign_keys")

                if cursor.fetchone()[0] != 1:
                    raise RuntimeError(
                        "SQLite foreign key enforcement failed"
                    )
            finally:
                cursor.close()
        finally:
            dbapi_connection.autocommit = previous

    return engine


def initialize_database(database_path=None):
    """Initialize and migrate the SQLite database."""

    engine = create_database_engine(database_path)

    try:
        migrate_database(engine)
    except BaseException:
        engine.dispose()
        raise

    return engine


def create_session_factory(engine):
    """Create a SQLAlchemy session factory."""

    return sessionmaker(
        bind=engine,
        autoflush=False,
        expire_on_commit=False,
    )
