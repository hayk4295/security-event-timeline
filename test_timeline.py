import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from security_event_timeline import parse, read_events, summarize

ROOT = Path(__file__).resolve().parent


def event(stamp, asset="demo", source="endpoint", id_="1", action="review"):
    return json.dumps(dict(timestamp=stamp, source=source, event_id=id_,
                           asset=asset, action=action)).encode()


class TimelineTest(unittest.TestCase):
    def test_equivalent_timestamps(self):
        self.assertEqual(parse(event("2026-01-01T00:00:00Z")),
                         parse(event("2026-01-01T04:00:00+04:00")))
        with self.assertRaises(ValueError):
            parse(event("2026-01-01T00:00:00"))

    def test_bad_record_duplicates_and_conflicts(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / "data.jsonl"
            base = event("2026-01-01T00:00:00Z")
            other = event("2026-01-01T00:00:00Z", id_="2")
            variant = event("2026-01-01T00:00:00Z", action="conflicts")
            p.write_bytes(b"\n".join((base, base, b"not json", other, variant, base)))
            rows, stats = read_events([p])
        self.assertEqual([r.event_id for r in rows], ["2"])
        self.assertEqual(dict(stats), {"invalid": 1, "duplicates": 1, "conflicts": 2})

    def test_gap_is_inclusive_and_groups_by_asset(self):
        rows = [parse(event("2026-01-01T00:00:00Z")),
                parse(event("2026-01-01T00:05:00Z", id_="2")),
                parse(event("2026-01-01T00:03:00Z", asset="other", id_="3")),
                parse(event("2026-01-01T00:11:00Z", id_="4"))]
        self.assertEqual([g["event_count"] for g in summarize(rows)["activity_groups"]], [2, 1, 1])
        self.assertEqual(len(summarize(rows, asset="other")["timeline"]), 1)

    def test_cli_examples(self):
        command = [sys.executable, str(ROOT/"security_event_timeline.py"),
                   str(ROOT/"identity.jsonl"), str(ROOT/"endpoint.jsonl"),
                   "--asset", "demo-stage-api"]
        output = subprocess.run(command, capture_output=True, text=True, check=True)
        report = json.loads(output.stdout)
        self.assertEqual([x["event_id"] for x in report["timeline"]], ["id-1", "ep-1", "ep-2"])
        self.assertEqual(len(report["activity_groups"]), 2)
        output = subprocess.run(command+["--until", "2026-01-01T00:01:15Z"],
                                capture_output=True, text=True, check=True)
        self.assertEqual(len(json.loads(output.stdout)["timeline"]), 1)
