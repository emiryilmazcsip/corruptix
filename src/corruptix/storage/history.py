"""SQLite history and deterministic duplicate grouping."""

from pathlib import Path
from typing import Any

from sqlalchemy import (
    Column,
    DateTime,
    MetaData,
    String,
    Table,
    create_engine,
    func,
    select,
)
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError

from corruptix.core.exceptions import CorruptixError
from corruptix.models.diagnostic import AnalysisResult, CrashCluster

metadata = MetaData()
analyses = Table(
    "analyses",
    metadata,
    Column("id", String(36), primary_key=True),
    Column("sha256", String(64), nullable=False),
    Column("filename", String(255), nullable=False),
    Column("classification", String(64), nullable=False),
    Column("fingerprint", String(64), nullable=False, index=True),
    Column(
        "created_at", DateTime(timezone=True), server_default=func.current_timestamp()
    ),
)


class StorageError(CorruptixError):
    """Local history could not be accessed."""


def _engine(data_dir: str) -> Engine:
    directory = Path(data_dir).expanduser()
    try:
        directory.mkdir(parents=True, exist_ok=True)
        return create_engine(f"sqlite+pysqlite:///{directory / 'history.sqlite3'}")
    except OSError as exc:
        raise StorageError(f"Cannot prepare data directory: {exc.strerror}") from exc


def save_result(result: AnalysisResult, data_dir: str) -> None:
    """Store metadata only; never persist raw report or evidence excerpts."""
    engine = _engine(data_dir)
    try:
        metadata.create_all(engine)
        with engine.begin() as connection:
            connection.execute(
                analyses.insert().values(
                    id=str(result.artifact.id),
                    sha256=result.artifact.sha256,
                    filename=result.artifact.filename[:255],
                    classification=result.finding.classification,
                    fingerprint=result.fingerprint,
                )
            )
    except SQLAlchemyError as exc:
        raise StorageError("Cannot save local analysis history") from exc
    finally:
        engine.dispose()


def list_history(data_dir: str, *, limit: int = 50) -> list[dict[str, Any]]:
    """Return recent local analysis metadata."""
    engine = _engine(data_dir)
    try:
        metadata.create_all(engine)
        with engine.connect() as connection:
            rows = connection.execute(
                select(analyses).order_by(analyses.c.created_at.desc()).limit(limit)
            ).mappings()
            return [dict(row) for row in rows]
    except SQLAlchemyError as exc:
        raise StorageError("Cannot read local analysis history") from exc
    finally:
        engine.dispose()


def list_clusters(data_dir: str) -> list[CrashCluster]:
    """Group repeated reports by normalized deterministic fingerprint."""
    engine = _engine(data_dir)
    try:
        metadata.create_all(engine)
        with engine.connect() as connection:
            rows = connection.execute(
                select(
                    analyses.c.fingerprint,
                    analyses.c.classification,
                    func.count().label("count"),
                )
                .group_by(analyses.c.fingerprint, analyses.c.classification)
                .having(func.count() >= 2)
                .order_by(func.count().desc())
            ).mappings()
            return [CrashCluster.model_validate(dict(row)) for row in rows]
    except SQLAlchemyError as exc:
        raise StorageError("Cannot read duplicate clusters") from exc
    finally:
        engine.dispose()
