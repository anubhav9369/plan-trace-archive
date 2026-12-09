#!/usr/bin/env python3
"""Tests for plan_trace_archive.py — 12 stdlib tests, no dependencies."""
import hashlib
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import plan_trace_archive as pta


def event(step, ts, kind="note", modality="text", ref=None, note=""):
    e = {"step_id": step, "ts": ts, "kind": kind, "modality": modality,
         "note": note}
    if ref is not None:
        e["ref"] = ref
    return e


class TestArchive(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ev = os.path.join(self.tmp.name, "evidence")
        os.makedirs(self.ev)
        with open(os.path.join(self.ev, "note.txt"), "w") as f:
            f.write("deploy log, 42 lines, no errors\n")
        with open(os.path.join(self.ev, "shot.svg"), "w") as f:
            f.write("<svg>summary chart</svg>\n")
        self.trace_path = os.path.join(self.tmp.name, "trace.jsonl")
        self.out_path = os.path.join(self.tmp.name, "run.tar.gz")

    def tearDown(self):
        self.tmp.cleanup()

    def write_trace(self, events):
        with open(self.trace_path, "w") as f:
            for e in events:
                f.write(json.dumps(e) + "\n")

    def make_archive(self, events):
        self.write_trace(events)
        raw, loaded = pta.load_trace(self.trace_path)
        _, report = pta.write_archive(self.trace_path, raw, loaded,
                                      self.ev, self.out_path)
        return report

    def test_archive_contains_trace_manifest_and_evidence(self):
        events = [event("s1", "2026-12-09T03:30:00Z", "note", "text",
                        "note.txt", "deploy note"),
                  event("s2", "2026-12-09T03:31:00Z", "approve", "text",
                        None, "approved")]
        report = self.make_archive(events)
        self.assertEqual(report["verdict"], "COMPLETE")
        self.assertEqual(report["files"], 1)
        with tarfile.open(self.out_path, "r:gz") as tar:
            names = sorted(tar.getnames())
        self.assertEqual(names, ["evidence/note.txt", "manifest.json",
                                 "trace.jsonl"])

    def test_manifest_hashes_match_contents(self):
        events = [event("s1", "2026-12-09T03:30:00Z", "note", "text",
                        "note.txt")]
        self.make_archive(events)
        contents, manifest = pta.read_archive(self.out_path)
        with open(os.path.join(self.ev, "note.txt"), "rb") as f:
            data = f.read()
        self.assertEqual(manifest["files"][0]["sha256"],
                         hashlib.sha256(data).hexdigest())
        self.assertEqual(manifest["trace_sha256"],
                         hashlib.sha256(contents["trace.jsonl"]).hexdigest())

    def test_missing_ref_listed_and_archive_still_written(self):
        events = [event("s1", "2026-12-09T03:30:00Z", "note", "text",
                        "gone.txt")]
        report = self.make_archive(events)
        self.assertEqual(report["verdict"], "GAPS")
        self.assertEqual(report["missing"], ["gone.txt"])
        self.assertTrue(os.path.exists(self.out_path))
        _, manifest = pta.read_archive(self.out_path)
        self.assertEqual(manifest["missing"], ["gone.txt"])

    def test_unsafe_ref_never_read(self):
        events = [event("s1", "2026-12-09T03:30:00Z", "note", "text",
                        "../secret.txt")]
        report = self.make_archive(events)
        self.assertEqual(report["verdict"], "GAPS")
        self.assertEqual(report["unsafe"], ["../secret.txt"])
        with tarfile.open(self.out_path, "r:gz") as tar:
            self.assertNotIn("evidence/../secret.txt", tar.getnames())

    def test_duplicate_ref_archived_once(self):
        events = [event("s1", "2026-12-09T03:30:00Z", "note", "text",
                        "note.txt"),
                  event("s1", "2026-12-09T03:31:00Z", "note", "text",
                        "note.txt")]
        report = self.make_archive(events)
        self.assertEqual(report["files"], 1)

    def test_verify_intact(self):
        events = [event("s1", "2026-12-09T03:30:00Z", "note", "text",
                        "note.txt"),
                  event("s2", "2026-12-09T03:31:00Z", "approve")]
        self.make_archive(events)
        report, code = pta.verify_archive(self.out_path)
        self.assertEqual(code, 0)
        self.assertEqual(report["verdict"], "INTACT")
        self.assertEqual(report["files_checked"], 2)

    def test_verify_tampered_evidence(self):
        events = [event("s1", "2026-12-09T03:30:00Z", "note", "text",
                        "note.txt")]
        self.make_archive(events)
        # Rewrite the archive with the same manifest but altered evidence.
        with tarfile.open(self.out_path, "r:gz") as tar:
            members = {n: tar.extractfile(n).read()
                       for n in tar.getnames()}
        members["evidence/note.txt"] = b"forged evidence\n"
        with tarfile.open(self.out_path, "w:gz") as tar:
            for name, data in members.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mtime = 0
                tar.addfile(info, io.BytesIO(data))
        report, code = pta.verify_archive(self.out_path)
        self.assertEqual(code, 2)
        self.assertEqual(report["verdict"], "TAMPERED")
        self.assertTrue(any("evidence/note.txt" in p for p in report["problems"]))

    def test_verify_tampered_trace(self):
        events = [event("s1", "2026-12-09T03:30:00Z", "note", "text",
                        "note.txt")]
        self.make_archive(events)
        with tarfile.open(self.out_path, "r:gz") as tar:
            members = {n: tar.extractfile(n).read()
                       for n in tar.getnames()}
        members["trace.jsonl"] = members["trace.jsonl"].replace(
            b"note", b"forged")
        with tarfile.open(self.out_path, "w:gz") as tar:
            for name, data in members.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mtime = 0
                tar.addfile(info, io.BytesIO(data))
        report, code = pta.verify_archive(self.out_path)
        self.assertEqual(code, 2)
        self.assertEqual(report["verdict"], "TAMPERED")

    def test_verify_missing_member_is_tampered(self):
        events = [event("s1", "2026-12-09T03:30:00Z", "note", "text",
                        "note.txt")]
        self.make_archive(events)
        with tarfile.open(self.out_path, "r:gz") as tar:
            members = {n: tar.extractfile(n).read()
                       for n in tar.getnames()}
        del members["evidence/note.txt"]
        with tarfile.open(self.out_path, "w:gz") as tar:
            for name, data in members.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mtime = 0
                tar.addfile(info, io.BytesIO(data))
        report, code = pta.verify_archive(self.out_path)
        self.assertEqual(code, 2)
        self.assertEqual(report["verdict"], "TAMPERED")

    def test_verify_gaps_when_ref_was_missing(self):
        events = [event("s1", "2026-12-09T03:30:00Z", "note", "text",
                        "gone.txt")]
        self.make_archive(events)
        report, code = pta.verify_archive(self.out_path)
        self.assertEqual(code, 1)
        self.assertEqual(report["verdict"], "GAPS")

    def test_empty_trace_invalid(self):
        open(self.trace_path, "w").close()
        with self.assertRaises(ValueError) as ctx:
            pta.load_trace(self.trace_path)
        self.assertIn("empty", str(ctx.exception))

    def test_bad_json_and_missing_field_invalid(self):
        with open(self.trace_path, "w") as f:
            f.write('{"step_id": "s1", "ts": "2026-12-09T03:30:00Z"}\n')
            f.write("not json\n")
        with self.assertRaises(ValueError):
            pta.load_trace(self.trace_path)
        with open(self.trace_path, "w") as f:
            f.write('{"step_id": "s1"}\n')
        with self.assertRaises(ValueError) as ctx:
            pta.load_trace(self.trace_path)
        self.assertIn("missing 'ts'", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
