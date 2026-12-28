import io, csv, json
from collections import Counter
from document import document
from store import mode, stamp, now, timedelta

kinds = ["Daily", "Weekly", "Incident", "IAM", "Failures", "Executive", "Coverage"]


def export(kind, fmt, events, findings, cases, rules, posture=None):
    generated = now()
    start = generated - timedelta(days=1 if kind == "Daily" else 7)
    events = [
        e
        for e in events
        if start <= stamp(e["time"]) <= generated
        and (kind != "IAM" or e["source"] == "iam.amazonaws.com")
        and (kind != "Failures" or e["outcome"] == "Recorded failure")
    ]
    ids = {e["id"] for e in events}
    findings = [f for f in findings if f["event"] in ids]
    cases = [i for i in cases if i["finding"] in {f["id"] for f in findings}]
    if kind == "Incident":
        findings = [
            f for f in findings if f["id"] in {case["finding"] for case in cases}
        ]
        evidence = {
            (key["account"], key["region"], key["eventId"])
            for f in findings
            for key in f.get("evidenceKeys", [])
        }
        legacy = {
            identifier
            for f in findings
            if "evidenceKeys" not in f
            for identifier in f["evidence"]
        }
        events = [
            e
            for e in events
            if (e["account"], e["region"], e["eventId"]) in evidence
            or e["eventId"] in legacy
        ]
    rows = [
        ("CloudWatchtower", mode.upper() + " / " + kind),
        ("Generated UTC", generated.isoformat()),
        ("Since", start.isoformat()),
        (
            "Executive summary",
            f"{len(events)} events, {len(findings)} signals, {len(cases)} cases",
        ),
        ("Risk distribution", str(dict(Counter(f["severity"] for f in findings)))),
        ("Coverage", f"{sum(r['enabled'] for r in rules)} enabled of {len(rules)}"),
        (
            "Limits",
            "CloudTrail regional management history only. Results can omit late, malformed "
            "or unavailable records and regions. Signals require analyst validation.",
        ),
    ]
    if posture:
        score = posture["score"]
        coverage = posture["coverage"]
        rows.extend(
            [
                (
                    "Security posture",
                    f"{score}%" if score is not None else "Unknown",
                    f"{coverage}% evaluated"
                    if coverage is not None
                    else "Coverage unknown",
                    str(posture["counts"]),
                ),
                (
                    "Posture timestamp",
                    posture["time"]
                    or ("Synthetic fixture" if mode == "demo" else "No scan"),
                ),
                (
                    "Posture calculation",
                    "Pass / (Pass + Fail); coverage includes Unknown in the denominator.",
                ),
                ("Inventory resources", len(posture["inventory"])),
                ("Posture coverage limits", posture["limits"]),
            ]
        )
        rows.extend(
            (
                "Posture",
                r["code"],
                r["status"],
                r["region"],
                r["resource"] or "",
                r["reason"],
                r["remediation"],
            )
            for r in posture["checks"]
            if r["status"] in ("Fail", "Unknown")
        )
    if kind == "Executive":
        rows.append(
            (
                "Active cases",
                sum(
                    i["status"] in ("Open", "Investigating", "Reopened") for i in cases
                ),
            )
        )
        rows.append(
            ("Top services", str(Counter(e["source"] for e in events).most_common(3)))
        )
        rows.append(
            (
                "Priority",
                "Review critical signals first and confirm scope with system owners.",
            )
        )
    if kind == "Coverage":
        rows.extend(("Rule", r["name"], r["enabled"]) for r in rules)
    for i in cases:
        rows.append(
            ("Incident", i["id"], i["time"], i["status"], "Finding", i["finding"])
        )
        rows.extend(
            ("Analyst note", n["time"], "Text withheld for privacy") for n in i["notes"]
        )
    if kind in ("Executive", "Coverage"):
        findings = [f for f in findings if f["severity"] in ("High", "Critical")][:5]
        events = [e for e in events if e["id"] in {f["event"] for f in findings}]
        rows.append(("Evidence sample", "Up to five recent high or critical signals"))
    for f in findings:
        rows.append(
            (
                "Finding",
                f["id"],
                f["name"],
                f["severity"],
                f["outcome"],
                f["time"],
                f["resource"],
                f["status"],
                ",".join(f["evidence"]),
                f["remediation"],
            )
        )
    rows.extend(
        ("Evidence", e["eventId"], e["time"], e["name"], e["outcome"]) for e in events
    )
    rows.append(("Conclusion", "Validate open signals with owners before containment."))
    if fmt == "json":
        return json.dumps(rows).encode()
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf, quoting=csv.QUOTE_ALL)
        for row in rows:
            writer.writerow(
                [
                    ("'" + str(x))
                    if str(x).startswith(("\t", "\r", "\n"))
                    or str(x)
                    .lstrip("\ufeff \t\r\n")
                    .startswith(("=", "+", "-", "@", "＝", "＋", "－", "＠"))
                    else x
                    for x in row
                ]
            )
        return buf.getvalue().encode()
    return document(rows, "CloudWatchtower / " + mode.upper() + " / " + kind)
