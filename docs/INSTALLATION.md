# Installation on Windows
Run commands in the repository root. Python 3.14.2 and Node 24.13 were tested. For a fresh checkout with a working Python launcher use the following.

```powershell
py -3.14 -m venv .cw
.\.cw\Scripts\python -m pip install -r backend\requirements.txt
npm.cmd ci --prefix frontend
.\.cw\Scripts\python scripts/local.py
```

If the launcher cannot locate Python, use an existing working interpreter for the first line. Here the original .venv interpreter was used. The existing .cw already has the packages. Choose a unique 2–32 character username using letters, numbers, hyphen or underscore and a 14–128 character password. Use a private interactive terminal. Never paste credentials into chat.

The launcher checks ports, runs Alembic, creates a demo only in an empty demo scope and starts both processes. SQLite defaults to backend/tower.db. Set DATABASE_URL through a private process environment to use an existing dedicated PostgreSQL database via postgresql+psycopg. The database must already exist with schema rights. Keep the same environment in each backend shell. Host Python reads environment variables directly. Compose consumes .env.

To create an additional user run the following from backend with the same database and mode.

```powershell
..\.cw\Scripts\python store.py reviewer analyst
```

Roles are viewer, analyst and admin. Only admins change rules or start API sync. Users are shared across modes in a database. For different access groups use separate databases.

## Docker demo
Start Docker Desktop first. From the root run scripts/start.ps1 where local script policy allows. Alternatively create an ignored .env with a unique random 64-character hexadecimal POSTGRES_PASSWORD using a password manager, then run the following.

```powershell
docker compose up -d --build
docker compose exec api python store.py localadmin admin
docker compose ps
docker compose stop
```

The database is private and data stays in the named volume. Do not use down -v. Compose is demo only. The API and UI run unprivileged. The initial PostgreSQL role is also the database owner and needs splitting before wider use. Do not print resolved Compose configuration with real secrets.

## Reset without deleting
Stop the app. Select a fresh database file in a demo-only shell.

```powershell
$env:MODE='demo'
$env:DATABASE_URL="sqlite:///demo-$([guid]::NewGuid()).db"
.\.cw\Scripts\python scripts/local.py
```

Close that shell to return to previous settings. Old files remain. For repeatable browser testing use scripts/local.py --test which selects a temporary SQLite file.

## Backup and restore
Stop writes first. For SQLite copy the closed database to encrypted private storage. For PostgreSQL configure libpq service profiles securely and run pg_dump --format=custom --file=private/tower.dump --dbname=service=tower. Restore only into a fresh empty target using pg_restore --exit-on-error --no-owner --dbname=service=tower_restore private/tower.dump. Verify counts, migration revision and sample case links before switching. Treat backups as confidential including password hashes. Never share the dump.

## Phase 2 verification and migration

The normal launcher applies Alembic migrations through revision 003 before starting the API. Revision 003 builds a compact index of existing events and adds audit protection and federation tables. Follow the backup instructions above before migrating a database with evidence you need to retain. Use the live startup commands in the AWS setup guide to configure the host profile, regions and polling. [Live setup](AWS_SETUP.md) · [Audit key and OpenID Connect setup](AUTHENTICATION_AND_AUDIT.md)

Switch back to demo from a PowerShell shell that has live settings.

~~~powershell
Set-Location "$env:USERPROFILE\CloudWatchtower"
$env:MODE = 'demo'
Remove-Item Env:DATABASE_URL -ErrorAction SilentlyContinue
.\.cw\Scripts\python.exe scripts\local.py
~~~

The frontend build, backend suite and Edge workflow can be run independently.

~~~powershell
.\.cw\Scripts\python.exe -m pytest -q backend
npm.cmd --prefix frontend run build
.\.cw\Scripts\python.exe scripts\local.py --test
~~~

For PostgreSQL verification set TEST_DATABASE_URL to an empty disposable database before running the backend suite. Use a second empty database for the browser test. Both suites apply migrations and insert test data. The launcher's test mode always uses demo. The two browser test runs use ports 5173 and 8000, so run them sequentially.
