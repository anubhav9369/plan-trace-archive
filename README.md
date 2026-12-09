# plan-trace-archive

Bundle an approval trace and its evidence into one portable archive —
a single `.tar.gz` with a SHA-256 manifest — so a signed-off run can
be filed away or handed to a reviewer as one file, and checked later.

A signed-off run leaves a `trace.jsonl` (the format from
[`plan-trace`](https://github.com/anubhav9369/plan-trace): one JSON
event per line with `step_id`, `ts`, `modality`, `kind`, `ref`,
`note`) plus the evidence files its `ref` fields point at. Copying
that loose folder around means something can fall out unnoticed.
This tool packs the trace, every evidence file, and a manifest of
SHA-256 hashes into one archive, and can re-hash everything inside
it later to prove nothing changed.

## What it does

| Command | Result |
|---|---|
| `archive` | `.tar.gz` holding `trace.jsonl`, `evidence/<ref>` files, and `manifest.json` (SHA-256 + size of each member, the trace's own hash, and any missing/unsafe refs) |
| `verify` | Re-hashes every member against the manifest: `INTACT` (all match), `GAPS` (a ref was missing or unsafe at archive time), `TAMPERED` (a hash mismatch or a member missing from the archive) |

Refs that point nowhere are listed `MISSING` in the manifest — the
archive still completes, and the hole stays visible instead of being
silently dropped. Refs that escape `--evidence-dir` are `UNSAFE` and
are never read, so a crafted trace cannot pull in files outside the
evidence folder.

## Usage

```bash
python3 plan_trace_archive.py archive <trace.jsonl> \
    --evidence-dir DIR --out archive.tar.gz [--json]
python3 plan_trace_archive.py verify <archive.tar.gz> [--json]
```

Exit codes: `0` = archive written / INTACT, `1` = GAPS, `2` =
TAMPERED, `3` = INVALID input (missing file, bad JSON, event missing
`step_id` / `ts`, empty trace, unreadable archive).

## Example

`examples/trace.jsonl` holds one run of 8 events across 3 steps and
2 days; three of its refs exist under `examples/evidence/`, and one
(`refund-note.txt`) was never saved:

```bash
python3 plan_trace_archive.py archive examples/trace.jsonl \
    --evidence-dir examples/evidence --out examples/run.tar.gz
# GAPS: examples/run.tar.gz — 8 events, 3 evidence files
#   MISSING ref: refund-note.txt

python3 plan_trace_archive.py verify examples/run.tar.gz
# GAPS: examples/run.tar.gz — 4 files checked
#   ref refund-note.txt: missing at archive time
```

The archive still holds everything that existed, and the manifest
(`examples/manifest.json`) records the missing ref — so the gap is
visible to whoever opens the bundle, instead of the file quietly
not being there. If any member is altered after archiving, `verify`
reports `TAMPERED` with the exact file whose hash no longer matches.

## Tests

```bash
python3 -m unittest discover -s tests -v
# 12 tests, all passing
```

Part of the Week 4 multimodal-tracing toolset for BRJP26100123 —
Building Trustworthy AI Systems through Explainability and
Human-in-the-Loop Control (BITS-RMIT).
