"""Database snapshot helpers for tests that share the test_app engine."""

import sqlite3
import tempfile
from contextlib import closing, contextmanager
from pathlib import Path


@contextmanager
def preserve_sqlite_database(engine):
    """Restore a file-backed SQLite database to its exact pre-suite state."""
    database = engine.url.database
    if engine.dialect.name != "sqlite" or database in (None, "", ":memory:"):
        raise RuntimeError("Test database snapshots require file-backed SQLite")

    database_path = Path(database).resolve()
    if not database_path.is_file():
        raise RuntimeError("Test database file is missing before suite snapshot")

    with tempfile.TemporaryDirectory(prefix="cloudwatchtower-test-snapshot-") as temp_dir:
        snapshot_path = Path(temp_dir) / "database.sqlite"
        engine.dispose()
        with closing(sqlite3.connect(str(database_path))) as source:
            with closing(sqlite3.connect(str(snapshot_path))) as snapshot:
                source.backup(snapshot)

        try:
            yield
        finally:
            # Close SQLAlchemy's pooled connections before replacing the database
            # contents. SQLite's backup API includes committed WAL state.
            engine.dispose()
            with closing(sqlite3.connect(str(snapshot_path))) as snapshot:
                with closing(sqlite3.connect(str(database_path))) as destination:
                    snapshot.backup(destination)
            engine.dispose()
