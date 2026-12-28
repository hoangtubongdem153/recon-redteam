from pathlib import Path

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from .config import DATABASE_URL


class Base(DeclarativeBase):
    pass


if DATABASE_URL.startswith("sqlite:///"):
    Path(DATABASE_URL.removeprefix("sqlite:///")).parent.mkdir(parents=True, exist_ok=True)

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {},
    pool_pre_ping=True,
)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)


def init_db() -> None:
    from . import models  # noqa: F401

    Base.metadata.create_all(bind=engine)
    # Keep early local installations usable as the initial schema evolves.
    upgrades = {
        "scans": {"project_snapshot": "JSON"},
        "observations": {"evidence_ref": "TEXT"},
    }
    with engine.begin() as connection:
        inspector = inspect(connection)
        for table, fields in upgrades.items():
            existing = {column["name"] for column in inspector.get_columns(table)}
            for name, sql_type in fields.items():
                if name not in existing:
                    connection.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {sql_type}"))


def get_db():
    with SessionLocal() as session:
        yield session
