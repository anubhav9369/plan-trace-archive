#!/usr/bin/env python3
"""Bundle an approval trace and its evidence into one portable archive.

A signed-off run leaves a ``trace.jsonl`` (the format from `plan-trace
<https://github.com/anubhav9369/plan-trace>`_: one JSON event per line
with ``step_id``, ``ts``, ``modality``, ``kind``, ``ref``, ``note``)
plus the evidence files its ``ref`` fields point at. Handing that
record to a reviewer or filing it away means copying a loose folder
and hoping nothing falls out. This tool packs it all into one
``.tar.gz`` with a SHA-256 manifest, so the bundle is one file and
its contents can be checked later:

* ``archive`` — writes ``trace.jsonl``, every evidence file found
  under ``--evidence-dir``, and ``manifest.json`` (SHA-256 + size of
  each member, and the trace's own hash) into the archive.
* ``verify`` — re-hashes every member inside the archive against the
  manifest and reports INTACT / GAPS / TAMPERED.

Refs that point nowhere are listed MISSING in the manifest — the
archive still completes, and the hole stays visible instead of being
silently dropped. Refs that escape ``--evidence-dir`` are UNSAFE and
are never read, so a crafted trace cannot pull in files outside the
evidence folder.

Usage::

    python3 plan_trace_archive.py archive <trace.jsonl>
        --evidence-dir DIR --out archive.tar.gz [--json]
    python3 plan_trace_archive.py verify <archive.tar.gz> [--json]

Exit codes: ``0`` = archive written / INTACT, ``1`` = GAPS (a ref was
missing at archive time, or a manifest file is missing from the
archive), ``2`` = TAMPERED (a hash mismatch), ``3`` = INVALID input
(missing file, bad JSON, event missing ``step_id`` / ``ts``, empty
trace, unreadable archive).
Stdlib only — no dependencies.

Part of the Week 4 multimodal-tracing toolset for BRJP26100123 —
Building Trustworthy AI Systems through Explainability and
Human-in-the-Loop Control (BITS-RMIT).
"""

import argparse
import hashlib
import io
import json
import os
import sys
import tarfile
from datetime import datetime, timezone

REQUIRED_FIELDS = ("step_id", "ts")
TRACE_NAME = "trace.jsonl"
MANIFEST_NAME = "manifest.json"


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Bundle an approval trace and its evidence into one "
                    "portable archive, or verify such an archive.")
    sub = parser.add_subparsers(dest="command", required=True)

    archive = sub.add_parser("archive", help="pack a trace + evidence")
    archive.add_argument("trace", help="trace.jsonl file to archive")
    archive.add_argument("--evidence-dir", required=True,
                         help="base directory evidence refs are read from")
    archive.add_argument("--out", required=True,
                         help="archive file to write (.tar.gz)")
    archive.add_argument("--json", action="store_true",
                         help="print the archive report as JSON on stderr")

    verify = sub.add_parser("verify", help="verify an archive")
    verify.add_argument("archive", help="archive file to verify")
    verify.add_argument("--json", action="store_true",
                        help="print the verify report as JSON on stderr")
    return parser.parse_args(argv)


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def load_trace(path):
    """Read a trace file; raise ValueError with a plain message on bad input."""
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as exc:
        raise ValueError(f"cannot read trace file: {exc.strerror or exc}")
    events = []
    for lineno, line in enumerate(raw.decode("utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            raise ValueError(f"line {lineno}: not valid JSON")
        if not isinstance(event, dict):
            raise ValueError(f"line {lineno}: event is not a JSON object")
        for field in REQUIRED_FIELDS:
            if field not in event or event[field] in (None, ""):
                raise ValueError(f"line {lineno}: event missing '{field}'")
        events.append(event)
    if not events:
        raise ValueError("trace is empty")
    return raw, events


def resolve_ref(ref, evidence_dir):
    """Return the absolute path for a ref, or None if it is unsafe.

    A ref is unsafe when it escapes the evidence directory (absolute
    path, or ``..`` after normalisation) — it is never read.
    """
    if not ref or not isinstance(ref, str):
        return None
    base = os.path.realpath(evidence_dir)
    candidate = os.path.realpath(os.path.join(base, ref))
    if candidate != base and not candidate.startswith(base + os.sep):
        return None
    return candidate


def collect_members(raw_trace, events, evidence_dir):
    """Build the manifest entries for the trace and its evidence refs.

    Returns (members, missing, unsafe) where members is a list of
    dicts {path, sha256, bytes} and missing / unsafe list the refs
    that could not be read and why.
    """
    members = [{
        "path": TRACE_NAME,
        "sha256": sha256_hex(raw_trace),
        "bytes": len(raw_trace),
    }]
    seen = set()
    missing, unsafe = [], []
    for event in events:
        ref = event.get("ref")
        if not ref or ref in seen:
            continue
        seen.add(ref)
        resolved = resolve_ref(ref, evidence_dir)
        if resolved is None:
            unsafe.append(ref)
            continue
        try:
            with open(resolved, "rb") as f:
                data = f.read()
        except OSError:
            missing.append(ref)
            continue
        members.append({
            "path": "evidence/" + ref,
            "sha256": sha256_hex(data),
            "bytes": len(data),
        })
    return members, missing, unsafe


def build_manifest(members, missing, unsafe):
    return {
        "created": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "trace_sha256": members[0]["sha256"],
        "files": members[1:],
        "missing": sorted(missing),
        "unsafe": sorted(unsafe),
    }


def write_archive(trace_path, raw_trace, events, evidence_dir, out_path):
    """Write the archive; returns (manifest, report)."""
    members, missing, unsafe = collect_members(raw_trace, events, evidence_dir)
    manifest = build_manifest(members, missing, unsafe)
    manifest_bytes = json.dumps(manifest, indent=2).encode("utf-8")

    member_data = {TRACE_NAME: raw_trace, MANIFEST_NAME: manifest_bytes}
    for entry in members[1:]:
        ref = entry["path"][len("evidence/"):]
        resolved = resolve_ref(ref, evidence_dir)
        with open(resolved, "rb") as f:
            member_data[entry["path"]] = f.read()

    with tarfile.open(out_path, "w:gz") as tar:
        for name in [TRACE_NAME] + [e["path"] for e in members[1:]] + [MANIFEST_NAME]:
            data = member_data[name]
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            tar.addfile(info, io.BytesIO(data))

    report = {
        "archive": out_path,
        "events": len(events),
        "files": len(members) - 1,
        "missing": sorted(missing),
        "unsafe": sorted(unsafe),
        "verdict": "GAPS" if (missing or unsafe) else "COMPLETE",
    }
    return manifest, report


def read_archive(path):
    """Open an archive; raise ValueError with a plain message on bad input."""
    try:
        tar = tarfile.open(path, "r:gz")
    except (tarfile.TarError, OSError) as exc:
        raise ValueError(f"cannot read archive: {exc}")
    try:
        names = tar.getnames()
        if MANIFEST_NAME not in names:
            raise ValueError("archive has no manifest.json")
        if TRACE_NAME not in names:
            raise ValueError("archive has no trace.jsonl")
        contents = {}
        for name in names:
            member = tar.getmember(name)
            if not member.isfile():
                continue
            contents[name] = tar.extractfile(member).read()
    finally:
        tar.close()
    try:
        manifest = json.loads(contents[MANIFEST_NAME].decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise ValueError("manifest.json is not valid JSON")
    if not isinstance(manifest, dict) or "files" not in manifest:
        raise ValueError("manifest.json is missing its file list")
    return contents, manifest


def verify_archive(path):
    """Re-hash every member against the manifest; returns (report, code)."""
    contents, manifest = read_archive(path)
    problems = []

    trace_hash = sha256_hex(contents[TRACE_NAME])
    if trace_hash != manifest.get("trace_sha256"):
        problems.append(f"trace.jsonl hash mismatch "
                        f"(manifest {str(manifest.get('trace_sha256'))[:8]}, "
                        f"actual {trace_hash[:8]})")

    for entry in manifest["files"]:
        name = entry["path"]
        if name not in contents:
            problems.append(f"{name}: missing from archive")
            continue
        actual = sha256_hex(contents[name])
        if actual != entry.get("sha256"):
            problems.append(f"{name}: hash mismatch "
                            f"(manifest {str(entry.get('sha256'))[:8]}, "
                            f"actual {actual[:8]})")

    if problems:
        verdict, code = "TAMPERED", 2
    elif manifest.get("missing") or manifest.get("unsafe"):
        verdict, code = "GAPS", 1
        problems = [f"ref {ref}: missing at archive time"
                    for ref in manifest["missing"]]
        problems += [f"ref {ref}: unsafe at archive time"
                     for ref in manifest["unsafe"]]
    else:
        verdict, code = "INTACT", 0

    report = {
        "archive": path,
        "verdict": verdict,
        "files_checked": len(manifest["files"]) + 1,
        "problems": problems,
    }
    return report, code


def print_report(report, as_json):
    if as_json:
        print(json.dumps(report, indent=2), file=sys.stderr)
        return
    if "verdict" in report and "files_checked" in report:
        print(f"{report['verdict']}: {report['archive']} — "
              f"{report['files_checked']} files checked", file=sys.stderr)
        for problem in report["problems"]:
            print(f"  {problem}", file=sys.stderr)
        return
    print(f"{report['verdict']}: {report['archive']} — "
          f"{report['events']} events, {report['files']} evidence files",
          file=sys.stderr)
    for ref in report["missing"]:
        print(f"  MISSING ref: {ref}", file=sys.stderr)
    for ref in report["unsafe"]:
        print(f"  UNSAFE ref (not read): {ref}", file=sys.stderr)


def main(argv=None):
    args = parse_args(argv)
    if args.command == "archive":
        try:
            raw_trace, events = load_trace(args.trace)
        except ValueError as exc:
            print(f"INVALID: {exc}", file=sys.stderr)
            return 3
        try:
            _, report = write_archive(args.trace, raw_trace, events,
                                      args.evidence_dir, args.out)
        except OSError as exc:
            print(f"INVALID: cannot write archive: {exc}", file=sys.stderr)
            return 3
        print_report(report, args.json)
        return 1 if report["verdict"] == "GAPS" else 0
    # verify
    try:
        report, code = verify_archive(args.archive)
    except ValueError as exc:
        print(f"INVALID: {exc}", file=sys.stderr)
        return 3
    print_report(report, args.json)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
