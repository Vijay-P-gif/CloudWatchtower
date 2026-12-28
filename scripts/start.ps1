$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot '..')
if (Get-NetTCPConnection -State Listen -LocalPort 5173,8000 -ErrorAction SilentlyContinue) { throw 'Port already in use' }
if (!(Test-Path .env)) {
    .cw\Scripts\python -c "import secrets,pathlib; pathlib.Path('.env').open('x').write('POSTGRES_PASSWORD='+secrets.token_hex(32))"
}
docker compose up -d --build
if ($LASTEXITCODE) {throw 'Check Docker Desktop and .env'}
