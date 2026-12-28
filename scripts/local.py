"""Run the local web application, with an isolated database for browser tests."""

import os, sys, subprocess, socket, secrets, time, tempfile, urllib.request, signal
from pathlib import Path

root = Path(__file__).resolve().parents[1]
os.chdir(root / "backend")
sys.path.insert(0, str(Path.cwd()))


def wait(url, process):
    for _ in range(90):
        if process.poll() != None:
            raise SystemExit("Local service stopped")
        try:
            with urllib.request.urlopen(url, timeout=1):
                return
        except OSError:
            time.sleep(0.4)
    raise SystemExit("Service startup timeout")


def run():
    for port in [5173, 8000]:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", port))
    testing = "--test" in sys.argv
    test_ai = testing and "--test-ai" in sys.argv
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        if testing:
            os.environ.update(
                MODE="demo",
                DATABASE_URL=os.getenv("TEST_DATABASE_URL")
                or "sqlite:///" + tmp + "/browser.db",
                AUDIT_KEY_FILE=tmp + "/browser-audit.key",
                AUDIT_CHECKPOINT_DIR=tmp + "/checkpoints",
                AUDIT_CHECKPOINT_KEY_FILE=tmp + "/checkpoint.key",
                REPORT_EXPORT_DIR=tmp + "/exports",
                APP_ORIGIN="",
                OIDC_ISSUER="",
                SESSION_COOKIE_SECURE="0",
                AI_ENABLED="0",
            )
            os.environ.pop("AUDIT_HMAC_KEY", None)
        from alembic import command
        from alembic.config import Config
        from sqlalchemy import inspect
        from store import initialize, create_user, engine, users, select, mode

        if testing and inspect(engine).get_table_names():
            raise SystemExit("Browser tests require a fresh empty test database")
        command.upgrade(Config("alembic.ini"), "head")
        initialize()
        secret = None
        if testing:
            secret = secrets.token_urlsafe()
            create_user("labuser", secret, "analyst")
        else:
            with engine.connect() as c:
                empty = c.scalar(select(users.c.id)) is None
            if empty:
                if not sys.stdin.isatty():
                    raise SystemExit("Use an interactive terminal")
                from getpass import getpass

                create_user(
                    input("Local admin username "),
                    getpass("Password (14-128 characters) "),
                )
        print(mode, "http://127.0.0.1:5173")
        children = []
        mock = None
        try:
            if test_ai:
                from mock_ollama import MODEL, serve

                mock = serve()
                os.environ.update(AI_ENABLED="1", AI_MODEL=MODEL,
                                  AI_OLLAMA_URL=f"http://127.0.0.1:{mock.server_port}")
                with urllib.request.urlopen(os.environ["AI_OLLAMA_URL"] + "/api/tags", timeout=5) as ready:
                    if ready.status != 200:
                        raise SystemExit("Synthetic Ollama service did not start")
            children.append(
                subprocess.Popen(
                    [
                        sys.executable,
                        "-m",
                        "uvicorn",
                        "main:app",
                        "--no-access-log",
                        "--no-proxy-headers",
                    ],
                    creationflags=subprocess.CREATE_NEW_PROCESS_GROUP
                    if os.name == "nt"
                    else 0,
                )
            )
            wait("http://127.0.0.1:8000/api/health", children[-1])
            os.chdir(root / "frontend")
            clean = {
                k: v
                for k, v in os.environ.items()
                if not k.startswith(
                    (
                        "AWS",
                        "AI_",
                        "DATABASE",
                        "TEST_DATABASE",
                        "POSTGRES",
                        "AUDIT",
                        "REPORT",
                        "OIDC",
                        "API_URL",
                        "VITE_",
                    )
                )
            }
            children.append(
                subprocess.Popen(["node", "node_modules/vite/bin/vite.js"], env=clean)
            )
            wait("http://127.0.0.1:5173", children[-1])
            if testing:
                sys.exit(
                    subprocess.call(
                        [
                            "node",
                            "node_modules/@playwright/test/cli.js",
                            "test",
                            "--reporter=line",
                        ],
                        env=dict(clean, LAB_PASS=secret, LAB_AI="1" if test_ai else "0"),
                    )
                )
            while all(p.poll() is None for p in children):
                time.sleep(1)
        except KeyboardInterrupt:
            pass
        finally:
            for index, p in reversed(list(enumerate(children))):
                if p.poll() is None:
                    if index == 0 and os.name == "nt":
                        try:
                            p.send_signal(signal.CTRL_BREAK_EVENT)
                            p.wait(timeout=22)
                        except (OSError, subprocess.TimeoutExpired):
                            p.terminate()
                    else:
                        p.terminate()
                p.wait()
            if mock:
                mock.shutdown()
                mock.server_close()
            engine.dispose()


if __name__ == "__main__":
    run()
