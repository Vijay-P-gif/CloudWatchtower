"""Database and output boundaries for local evaluation and benchmarking."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import time

from sqlalchemy import URL, inspect

ROOT = Path(__file__).resolve().parents[1]
EMBEDDED_PG = ROOT / "private/node_modules/@embedded-postgres/windows-x64/native/bin"


def sqlite_artifacts(path):
    for suffix in ("", "-wal", "-shm", "-journal"):
        candidate = path.with_name(path.name + suffix)
        if candidate.exists() or candidate.is_symlink():
            return True
    return False


class Workspace:
    def __init__(self, path):
        self.path = path

    def sqlite(self, name):
        if Path(name).name != name or not name.endswith(".db"):
            raise ValueError("Use a plain SQLite filename inside the temporary workspace.")
        path = self.path / name
        if sqlite_artifacts(path):
            raise ValueError("The disposable SQLite database or a sidecar already exists.")
        return URL.create("sqlite", database=str(path))

    def configure(self, url, ai="0"):
        # Set the explicit database before importing main, store, or db-backed modules.
        if url.get_backend_name() == "sqlite" and Path(url.database).resolve().parent != self.path:
            raise ValueError("The SQLite database must be inside this temporary workspace.")
        os.environ.pop("AUDIT_HMAC_KEY", None)
        os.environ.update(
            MODE="demo", DATABASE_URL=url.render_as_string(hide_password=False),
            CLOUDTRAIL_AUTO_POLL="0", AI_ENABLED=ai, APP_ORIGIN="", SESSION_COOKIE_SECURE="0",
            OIDC_ISSUER="", AUDIT_KEY_FILE=str(self.path / "audit.key"),
            AUDIT_CHECKPOINT_DIR=str(self.path / "checkpoints"),
            AUDIT_CHECKPOINT_KEY_FILE=str(self.path / "checkpoint.key"),
            REPORT_EXPORT_DIR=str(self.path / "exports"),
        )


@contextmanager
def temporary_workspace(purpose):
    with tempfile.TemporaryDirectory(prefix=f"tower-{purpose}-") as directory:
        yield Workspace(Path(directory).resolve())


def verify_fresh(engine, expected):
    # Do not even connect to an engine imported with an unexpected URL.
    if engine.url != expected:
        raise ValueError("The application engine does not point to the disposable database.")
    if expected.get_backend_name() == "sqlite":
        path = Path(expected.database)
        if sqlite_artifacts(path):
            raise ValueError("The disposable SQLite database or a sidecar already exists.")
    if inspect(engine).get_table_names():
        raise ValueError("The disposable database must start with an empty schema.")


def write_json(path, data):
    if path.suffix.lower() != ".json":
        raise ValueError("Use a new .json path for the result.")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as output:
        json.dump(data, output, indent=2, allow_nan=False)
        output.write("\n")


@contextmanager
def postgres_cluster(workspace, bin_dir=None):
    import psycopg

    def binary(name):
        executable = name + (".exe" if os.name == "nt" else "")
        if bin_dir:
            return str(bin_dir / executable)
        if (EMBEDDED_PG / executable).is_file():
            return str(EMBEDDED_PG / executable)
        found = shutil.which(executable)
        if found is None:
            raise ValueError("Supply the installed PostgreSQL binaries with --postgres-bin.")
        return found

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    directory = workspace.path / "pg"
    password = secrets.token_urlsafe(32)
    pwfile = workspace.path / "initpw"
    pwfile.write_text(password + "\n", encoding="ascii")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    env = {key: val for key, val in os.environ.items() if not key.upper().startswith("PG")}
    with (workspace.path / "postgres.log").open("wb") as log:
        try:
            subprocess.run(
                [binary("initdb"), "-D", str(directory), "-U", "tower_bench", "-A", "scram-sha-256",
                 "--pwfile=" + str(pwfile), "-E", "UTF8", "--locale=C"],
                env=env, stdout=log, stderr=subprocess.STDOUT, check=True, creationflags=flags, timeout=60,
            )
        finally:
            pwfile.unlink(missing_ok=True)
        child = subprocess.Popen(
            [binary("postgres"), "-D", str(directory), "-h", "127.0.0.1", "-p", str(port),
             "-c", "shared_buffers=32MB", "-c", "track_io_timing=on"],
            env=env, stdout=log, stderr=subprocess.STDOUT, creationflags=flags,
        )
        try:
            settings = dict(host="127.0.0.1", port=port, user="tower_bench", password=password,
                            dbname="postgres", autocommit=True, connect_timeout=1)
            deadline = time.monotonic() + 25
            while time.monotonic() < deadline and child.poll() is None:
                try:
                    connection = psycopg.connect(**settings)
                except psycopg.OperationalError:
                    time.sleep(.2)
                else:
                    with connection:
                        connection.execute("CREATE DATABASE benchmark")
                    break
            else:
                raise RuntimeError("The temporary PostgreSQL server could not start.")
            yield URL.create("postgresql+psycopg", "tower_bench", password, "127.0.0.1", port, "benchmark"), child.pid
        finally:
            if child.poll() is None:
                try:
                    subprocess.run([binary("pg_ctl"), "-D", str(directory), "-m", "fast", "-w", "stop"],
                                   env=env, stdout=log, stderr=subprocess.STDOUT, timeout=20, creationflags=flags)
                finally:
                    if child.poll() is None:
                        child.terminate()
                    child.wait(timeout=10)
