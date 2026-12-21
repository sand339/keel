#!/usr/bin/env python3
"""Tests for the pure parts of ci/measure.py and ci/evidence.py."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evidence  # noqa: E402
import measure  # noqa: E402


def package(identifier: str, name: str, version: str = "1.0.0") -> dict:
    return {"id": identifier, "name": name, "version": version}


def dependency(identifier: str, kind: str | None) -> dict:
    return {"pkg": identifier, "dep_kinds": [{"kind": kind}]}


class Summaries(unittest.TestCase):
    def test_median_and_range(self) -> None:
        self.assertEqual(
            measure.summarize([3.0, 1.0, 2.0, 10.0]),
            {"count": 4, "median": 2.5, "min": 1.0, "max": 10.0},
        )

    def test_no_samples(self) -> None:
        self.assertEqual(measure.summarize([]), {"count": 0})

    def test_curl_lines(self) -> None:
        samples = measure.parse_curl(["200 10 0.5", "", "garbage", "403 0 0.01"])
        self.assertEqual(
            samples,
            [{"code": "200", "bytes": 10, "seconds": 0.5}, {"code": "403", "bytes": 0, "seconds": 0.01}],
        )

    def test_transfer_counts_only_complete_successes(self) -> None:
        samples = measure.parse_curl(["200 1000000 1.0", "200 1000000 3.0", "200 10 0.1", "403 1000000 0.2"])
        summary = measure.transfer_summary(samples, 1_000_000)
        self.assertEqual(summary["count"], 2)
        self.assertEqual(summary["failed"], 2)
        self.assertEqual(summary["median"], 2.0)
        self.assertEqual(summary["median_mbit_per_s"], 4.0)


class Dependencies(unittest.TestCase):
    def test_closure_follows_normal_dependencies_only(self) -> None:
        metadata = {
            "workspace_members": ["trusted", "helper", "untrusted"],
            "packages": [
                package("trusted", "keel-trusted"),
                package("helper", "keel-helper"),
                package("untrusted", "keel-untrusted"),
                package("ring", "ring", "0.17.0"),
                package("cc", "cc"),
                package("proptest", "proptest"),
                package("spin", "spin"),
                package("tokio", "tokio"),
            ],
            "resolve": {
                "nodes": [
                    {"id": "trusted", "deps": [
                        dependency("ring", None), dependency("cc", "build"),
                        dependency("proptest", "dev"), dependency("helper", None),
                    ]},
                    {"id": "helper", "deps": [dependency("spin", None)]},
                    {"id": "untrusted", "deps": [dependency("tokio", None)]},
                    {"id": "ring", "deps": [dependency("cc", "build")]},
                    {"id": "cc", "deps": []},
                    {"id": "proptest", "deps": []},
                    {"id": "spin", "deps": []},
                    {"id": "tokio", "deps": []},
                ]
            },
        }
        surface = measure.dependency_surface(metadata, {"keel-trusted"})
        self.assertEqual(surface["direct"], {"keel-trusted": ["ring"]})
        self.assertEqual(surface["closure"], ["ring 0.17.0", "spin 1.0.0"])
        self.assertEqual(surface["closure_count"], 2)


class PersonalStrings(unittest.TestCase):
    def test_finds_each_needle_with_its_file(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / "a.json").write_text('{"path": "/Users/alice/work"}')
            (root / "sub").mkdir()
            (root / "sub" / "b.txt").write_text("nothing here")
            (root / "sub" / "c.bin").write_bytes(b"\x00alice@example.com\x00")
            hits = evidence.personal_strings(root, ["/Users/alice", "alice@example.com"])
        self.assertEqual(hits, ["a.json: /Users/alice", "sub/c.bin: alice@example.com"])

    def test_empty_needles_are_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            (Path(scratch) / "a.txt").write_text("anything")
            self.assertEqual(evidence.personal_strings(Path(scratch), ["", "  "]), [])

    def test_home_is_redacted_in_harness_output(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / "e2e-summary.json").write_text('{"detail": "[COMMAND=\\"/home/runner/.local/bin/keel run\\"]"}')
            (root / "clean.log").write_text("nothing here")
            evidence.redact_home(root, "/home/runner")
            self.assertEqual(
                (root / "e2e-summary.json").read_text(),
                '{"detail": "[COMMAND=\\"~/.local/bin/keel run\\"]"}',
            )
            self.assertEqual(evidence.personal_strings(root, ["/home/runner"]), [])

    def test_checksums_cover_every_file_but_themselves(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / "x").write_text("x")
            (root / "d").mkdir()
            (root / "d" / "y").write_text("y")
            (root / "SHA256SUMS").write_text("stale")
            lines = evidence.checksums(root).splitlines()
        self.assertEqual([line.split("  ")[1] for line in lines], ["d/y", "x"])


class HarnessEnvironment(unittest.TestCase):
    def test_model_settings_are_replaced_by_the_placeholder(self) -> None:
        environment = evidence.harness_environment(
            {"PATH": "/bin", "AWS_PROFILE": "p", "CLAUDE_CODE_USE_BEDROCK": "1",
             "KEEL_MODEL_PROVIDER": "bedrock", "KEEL_AWS_CREDENTIAL_PROCESS": "x", "ANTHROPIC_API_KEY": "real", "KEEL_CONFIG": "c"}
        )
        self.assertEqual(
            environment, {"PATH": "/bin", "KEEL_CONFIG": "c", "ANTHROPIC_API_KEY": evidence.PLACEHOLDER_KEY}
        )


if __name__ == "__main__":
    unittest.main()
