"""Release gates reject incomplete or mixed-revision evidence."""
import hashlib
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from verification import asan_units, bundle, check_paired_report, replay


class ReleaseEvidenceTests(unittest.TestCase):
    def test_kani_groups_require_the_same_revision_and_complete_harnesses(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(replay, "run", return_value="a" * 40):
            root = Path(directory)
            reports = {}
            for group, (_, expected) in replay.KANI_GROUPS.items():
                item = reports[group] = {
                    "source": "a" * 40, "passed": [group], "system": "Linux", "architecture": "x86_64",
                    "results": {group: {"compiler": "rustc 1.100.0-nightly (8925ea358 2026-08-20)",
                                        "harnesses": sorted(expected)}},
                }
                (root / f"kani-{group}.json").write_text(json.dumps(item))
            self.assertEqual(len(set(replay.kani(root)["harnesses"])), 27)
            path = root / "kani-timer.json"
            item = reports["timer"]
            path.write_text(json.dumps({**item, "source": "b" * 40}))
            with self.assertRaisesRegex(RuntimeError, "report for this revision"):
                replay.kani(root)
            item["results"]["timer"]["harnesses"].clear()
            path.write_text(json.dumps(item))
            with self.assertRaisesRegex(RuntimeError, "unexpected Kani harness set"):
                replay.kani(root)
            path.unlink()
            with self.assertRaisesRegex(RuntimeError, "missing or unexpected Kani group reports"):
                replay.kani(root)

    def test_paired_report_rejects_relaxed_acceptance_settings(self):
        strict = {"comparison": "paired", "rounds": 16, "rtt_samples": 1024,
                  "tcp_bytes": 512 * 1024**2, "duration": 3, "setup_cohorts": 9,
                  "regression_pct": 10, "shortfall_tolerance_pp": 1}
        report = dict.fromkeys(("cases", "runs", "aggregates", "comparisons"), [])
        report.update(complete=True, platform={"os": "linux"}, server_sha256={}, client_sha256="")
        for field, value, expected in (("duration", 2, "3 seconds"), ("setup_cohorts", 8, "9 setup cohorts"),
                                       ("regression_pct", 11, "tolerance"), ("shortfall_tolerance_pp", 2, "tolerance")):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, expected):
                check_paired_report.check({**report, "config": {**strict, field: value}})

    def test_asan_manifest_rejects_matching_crate_without_instrumentation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            digest = "11223344"
            old = root / "debug" / "deps"
            new = root / "debug" / "build" / "masque-probe" / digest / "out"
            for binaries, fingerprint in (
                (old, old.parent / ".fingerprint" / f"masque-probe-{digest}"),
                (new, new.parent / "fingerprint"),
            ):
                with self.subTest(layout=binaries.name):
                    binaries.mkdir(parents=True)
                    fingerprint.mkdir(parents=True)
                    (fingerprint / "test-bin-masque-probe.json").write_text('{"rustflags":[]}')
                    exe = str(binaries / f"masque_probe-{digest}")
                    msg = {"reason": "compiler-artifact", "package_id": "masque-probe@0.1.2",
                           "manifest_path": "tools/masque-probe/Cargo.toml", "target": {"name": "masque-probe", "kind": ["bin"]},
                           "filenames": [exe], "executable": exe}
                    with self.assertRaisesRegex(ValueError, "missing address sanitizer in actual flags"):
                        asan_units.collect(root, [json.dumps(msg)])

    def test_bundle_requires_each_gate_for_the_same_revision(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source = "a" * 40
            replay = root / "replay.json"
            replay.write_text(json.dumps({"source": source, "passed": ["z3", "lean", "kani", "tamarin"]}))
            names = ["mutations", "wire-miri", "linux-asan", "native-ubsan"]
            names += [f"abi-{runner}-{libc}" for runner in ("ubuntu-24.04", "ubuntu-24.04-arm")
                      for libc in ("gnu", "musl")]
            for name in names:
                (root / f"{name}.json").write_text(json.dumps({
                    "check": name, "status": "passed", "source": source, "os": "Linux",
                    "arch": "aarch64" if "-arm-" in name else "x86_64", "units": ["test-unit"], "details": ["test detail"],
                }))
            def git(command, *_):
                return source if command == "rev-parse" else ""

            with patch.object(bundle, "git", git):
                dest = root / "dist"
                bundle.bundle(dest, replay, root)
                with tarfile.open(next(dest.glob("*.tar.gz"))) as archive:
                    digests = json.load(archive.extractfile("manifest.json"))["sha256"]
                    for name in names:
                        path = f"checks/{name}.json"
                        self.assertEqual(digests[path], hashlib.sha256(archive.extractfile(path).read()).hexdigest())
                item = root / "native-ubsan.json"
                gate = json.loads(item.read_text())
                for change in ({"source": "b" * 40}, {"units": []}, {"status": "skipped"}, {"arch": "aarch64"}):
                    with self.subTest(change=change):
                        item.write_text(json.dumps({**gate, **change}))
                        with self.assertRaises(ValueError):
                            bundle.bundle(dest, replay, root)
                item.unlink()
                with self.assertRaises(FileNotFoundError):
                    bundle.bundle(dest, replay, root)
