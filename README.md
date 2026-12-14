# Security Event Timeline

Build a chronologically ordered timeline from local security exports. This
command-line tool combines identity, endpoint, or firewall records by their
timestamps and labels close events on the same asset as **activity groups**.
A group shows timing proximity, not proof that events share a cause. Requires
Python 3.10+. It does not talk to a network or modify its input files.

    python security_event_timeline.py identity.jsonl endpoint.jsonl --asset demo-stage-api

Each input line is a JSON object containing `timestamp` (ISO 8601 with an explicit
offset), `source`, `event_id`, `asset`, and `action`. Use unique event IDs
within each source. Times are converted to UTC. Filters `--since` (inclusive)
and `--until` (exclusive) narrow the report. Groups split on `--gap-seconds`
(default: 300), measured between neighboring events on the same asset.

Exact duplicates are dropped. If two records with the same source and event ID
disagree, all records for that identifier are excluded rather than picking one
silently. The output includes per-run invalid/duplicate/conflict counts.
Exit code 0 means no invalid/conflicting records; 1 means a partial report;
2 means the job could not run. This tool limits a run to 200,000 unique IDs.
Names in real exports can be sensitive; keep source material and output local unless sanitized.

## Exercise

Run the example twice, first with the default gap and then with
`--gap-seconds 60`. Explain which records split into separate groups and
why this alone should not establish an incident.

    python -m unittest -v
