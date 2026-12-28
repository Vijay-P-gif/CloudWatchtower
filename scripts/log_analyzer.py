"""Stream sanitized summaries from a local CloudTrail export."""

import sys, gzip, json, argparse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from events import parse, fixtures

p = argparse.ArgumentParser()
p.add_argument("path", nargs="?")
p.add_argument("--generate", action="store_true")
args = p.parse_args()
if args.generate:
    print(json.dumps({"Events": list(fixtures())}))
elif args.path:
    with (gzip.open if args.path.endswith(".gz") else open)(
        args.path, "rt", encoding="utf-8-sig"
    ) as f:
        records = json.load(f)
    for item in records.get("Records", records.get("Events", [])):
        try:
            print(json.dumps(parse(item)))
        except ValueError:
            print("Invalid record", file=sys.stderr)
else:
    p.print_help()
