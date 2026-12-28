"""Scan candidate repository text without printing matching lines or values."""

import subprocess, re, pathlib

patterns = [
    rb"(?:AKIA|ASIA)[A-Z0-9]{16}",
    rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY",
    rb"(?i)aws_secret_access_key\s*=\s*[a-z0-9/+]{35}",
    rb"arn:aws:[^:\s]*:[^:\s]*:\d{12}:",
    rb"(?i)postgresql(?:\+psycopg)?://[^:/\s]+:[a-z0-9]{10,}@",
]
files = (
    subprocess.check_output(["git", "ls-files", "-co", "--exclude-standard", "-z"])
    .decode()
    .split("\0")
)
flags = []
for file in filter(None, files):
    path = pathlib.Path(file)
    if path.is_file() and any(re.search(p, path.read_bytes()) for p in patterns):
        flags.append(file)
print("Flagged paths", flags)
raise SystemExit(bool(flags))
