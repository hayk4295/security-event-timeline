#!/usr/bin/env python3
"""Assemble a local security event timeline from normalized JSON Lines exports."""
import argparse
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys

MAX_BYTES = 65_536
MAX_EVENTS = 200_000
FIELDS = ("timestamp", "source", "event_id", "asset", "action")


def timestamp(value):
    if not isinstance(value, str) or not 10 <= len(value) <= 64:
        raise ValueError("invalid timestamp")
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.utcoffset() is None:
        raise ValueError("timestamp needs an explicit offset")
    return dt.astimezone(timezone.utc)


def utc_text(dt):
    return dt.isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class Event:
    at: datetime
    source: str
    event_id: str
    asset: str
    action: str

    def as_record(self):
        return {"timestamp": utc_text(self.at), "source": self.source,
                "event_id": self.event_id, "asset": self.asset, "action": self.action}


def parse(line):
    row = json.loads(line)
    if not isinstance(row, dict):
        raise ValueError("not an object")
    values = []
    for key in FIELDS[1:]:
        val = row.get(key)
        if not isinstance(val, str) or not 1 <= len(val.strip()) <= 160:
            raise ValueError("missing or invalid field")
        values.append(val.strip())
    return Event(timestamp(row.get("timestamp")), *values)


def read_events(paths):
    records = {}
    stats = Counter(invalid=0, duplicates=0, conflicts=0)
    conflicts = set()
    for path in paths:
        with path.open("rb") as stream:
            while True:
                line = stream.readline(MAX_BYTES + 1)
                if not line:
                    break
                if len(line) > MAX_BYTES:
                    while line and not line.endswith(b"\n"):
                        line = stream.readline(MAX_BYTES + 1)
                    stats["invalid"] += 1
                    continue
                if not line.strip():
                    continue
                try:
                    ev = parse(line)
                except (ValueError, TypeError, OverflowError, RecursionError):
                    stats["invalid"] += 1
                    continue
                key = (ev.source, ev.event_id)
                if key in conflicts:
                    stats["conflicts"] += 1
                    continue
                if key in records:
                    if ev == records[key]:
                        stats["duplicates"] += 1
                    else:
                        stats["conflicts"] += 1
                        conflicts.add(key)
                        del records[key]
                    continue
                records[key] = ev
                if len(records) + len(conflicts) > MAX_EVENTS:
                    raise ValueError(f"more than {MAX_EVENTS:,} unique event IDs; split the export")
    return records.values(), stats


def summarize(values, asset=None, since=None, until=None, gap_seconds=300):
    ordered = sorted((ev for ev in values
                      if (asset is None or ev.asset == asset)
                      and (since is None or ev.at >= since)
                      and (until is None or ev.at < until)),
                     key=lambda ev: (ev.at, ev.source, ev.event_id))
    groups = []
    latest = {}
    gap = timedelta(seconds=gap_seconds)
    for ev in ordered:
        prev = latest.get(ev.asset)
        if prev is None or ev.at - prev["end"] > gap:
            prev = {"asset": ev.asset, "start": ev.at, "end": ev.at,
                    "sources": set(), "events": 0}
            groups.append(prev)
            latest[ev.asset] = prev
        prev["end"] = ev.at
        prev["sources"].add(ev.source)
        prev["events"] += 1
    return {"timeline": [ev.as_record() for ev in ordered],
            "activity_groups": [{"asset": g["asset"], "start_utc": utc_text(g["start"]),
                                 "end_utc": utc_text(g["end"]),
                                 "sources": sorted(g["sources"]),
                                 "event_count": g["events"]} for g in groups]}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("files", type=Path, nargs="+")
    p.add_argument("--asset", help="exact asset label")
    p.add_argument("--since", help="inclusive ISO timestamp")
    p.add_argument("--until", help="exclusive ISO timestamp")
    p.add_argument("--gap-seconds", type=int, default=300)
    args = p.parse_args(argv)
    if not 1 <= args.gap_seconds <= 86400:
        p.error("gap must be between 1 and 86400 seconds")
    try:
        since = timestamp(args.since) if args.since else None
        until = timestamp(args.until) if args.until else None
        if since and until and since >= until:
            raise ValueError("since must precede until")
        values, stats = read_events(args.files)
        result = summarize(values, args.asset, since, until, args.gap_seconds)
    except (OSError, ValueError, OverflowError) as exc:
        print(f"Cannot build timeline: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"input_summary": dict(stats), **result}, indent=2))
    return 1 if stats["invalid"] or stats["conflicts"] else 0


if __name__ == "__main__":
    sys.exit(main())
