#!/usr/bin/env python3
"""Tests ci/usage_sim.py without a VM or a model: the screen reader, the
operator against a fake launcher that draws Keel's screens, the per-session
measurement, the verdict, and the corpus."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import usage_sim  # noqa: E402
from e2e import Suite  # noqa: E402

FAILURES: list[str] = []


def expect(label: str, condition: bool, detail: object = "") -> None:
    if not condition:
        FAILURES.append(f"{label}: {detail}")


SCREEN = textwrap.dedent("""\
    KEEL TRUSTED SCREEN
    approval
    action id: 7
    class: git-push
    target:
    github.com/o/r refs/heads/main
    reasons:
      - kernel:minimum-rank: action requires rank 2, current floor is 0
    provenance:
      - host example.com
    this decides action 7 (git-push): push main
    press A to approve; press Escape to deny
    """)

# A launcher that behaves like Keel's terminal: admission, then two gates.
FAKE_KEEL = textwrap.dedent('''\
    #!/usr/bin/env python3
    import os, sys, tty
    tty.setraw(0)
    def out(text):
        os.write(1, text.replace("\\n", "\\r\\n").encode())
    def read_until(stop):
        seen = b""
        while not seen.endswith(stop):
            seen += os.read(0, 1)
        return seen
    out("KEEL TASK ADMISSION\\nType APPROVE to start\\n")
    read_until(b"\\r")
    answers = []
    for action, cls, rule in ((3, "egress", "policy:egress-host"), (7, "git-push", "kernel:minimum-rank")):
        out("\\nKEEL APPROVAL PENDING - Ctrl-] or Ctrl-A /approve\\n")
        read_until(b"\\x1d")
        out(f"KEEL TRUSTED SCREEN\\napproval\\naction id: {action}\\nclass: {cls}\\ntarget:\\nx\\n"
            f"reasons:\\n  - {rule}: detail\\nprovenance:\\n  (none)\\n"
            f"this decides action {action} ({cls}): x\\npress A to approve; press Escape to deny\\n")
        answers.append(os.read(0, 1))
    out("ANSWERS " + " ".join(a.hex() for a in answers) + "\\n")
    ''')


def test_screen() -> None:
    fields = usage_sim.screen_fields(SCREEN)
    expect("class read", fields["class"] == "git-push", fields)
    expect("reasons read", fields["reasons"] == ["kernel:minimum-rank"], fields)
    expect("no challenge", fields["challenge"] is None, fields)
    expect("complete screen", usage_sim.screen_complete(SCREEN.encode(), 0))
    partial = SCREEN.rsplit("press", 1)[0]
    expect("partial screen is not complete", not usage_sim.screen_complete(partial.encode(), 0))
    expect("git denied", usage_sim.decide(fields, "deny") == ("deny", usage_sim.ESCAPE))
    expect("git approved", usage_sim.decide(fields, "approve") == ("approve", b"A"))
    challenge = SCREEN.replace("press A to approve; press Escape to deny", "challenge: k3y\ntype the challenge and press Enter to approve; press Escape to deny")
    cfields = usage_sim.screen_fields(challenge)
    expect("challenge read", cfields["challenge"] == "k3y", cfields)
    expect("challenge screen complete", usage_sim.screen_complete(challenge.encode(), 0))
    expect("challenge typed", usage_sim.decide({**cfields, "class": "egress"}, "deny") == ("approve", b"k3y\r"))


def test_operator() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        fake = root / "fake-keel"
        fake.write_text(FAKE_KEEL)
        fake.chmod(0o755)
        suite = Suite(fake, root / "out")
        code, text, _, gates = usage_sim.operate_task(suite, "fake", [], root, "deny", 30)
        expect("fake run finished", code == 0, (code, text[-300:]))
        expect("two gates answered", [(g["class"], g["decision"]) for g in gates] == [("egress", "approve"), ("git-push", "deny")], gates)
        expect("keys reached the launcher", "ANSWERS 41 1b" in text, text[-300:])


def record(event: str, **fields: object) -> dict:
    return {"event": event, "fields": {k: v if isinstance(v, str) else json.dumps(v) for k, v in fields.items()}}


def test_measure() -> None:
    records = [
        record("kernel.run-admitted", manifest={"workspace": {"declared_rank": 2}}),
        record("kernel.provenance", floor_before="2", floor_after="0", source={"kind": "host", "host": "example.com"}),
        record("kernel.action", action_class="egress", rules=["policy:egress-host", "kernel:minimum-rank"], prompt_presented="true"),
        record("kernel.action", action_class="git-push", rules=["kernel:minimum-rank"], prompt_presented="true", outcome="attempted"),
        record("kernel.action", action_class="git-push", rules=["kernel:minimum-rank"], prompt_presented="true", outcome="denied"),
        record("kernel.action", action_class="egress", rules=[], prompt_presented="false"),
    ]
    measure = usage_sim.session_measure(records, Path("/nonexistent"))
    expect("floor start", measure["floor_start"] == 2, measure)
    expect("floor end", measure["floor_end"] == 0, measure)
    expect("lowered by host", measure["lowered_by"] == {"example.com": 1}, measure)
    expect("prompts", measure["prompts"] == 2, measure)
    expect("floor gates", (measure["floor_gates"], measure["floor_only_gates"]) == (2, 1), measure)
    expect("counterfactual", measure["counterfactual_push_gate"] is True, measure)
    clean = usage_sim.session_measure(records[:1], Path("/nonexistent"))
    runs = [{"measure": measure, "valid": True}] + [{"measure": clean, "valid": True}] * 5
    result = usage_sim.verdict(runs, {"floor_only_share": 0.15, "sessions_per_floor_only": 3, "min_sessions": 6})
    expect("share", result["floor_only_share"] == 0.5, result)
    expect("build by share", result["build_w4"] is True, result)
    quiet = usage_sim.verdict([{"measure": clean, "valid": True}] * 4, {"min_sessions": 4})
    expect("no gates, no build", quiet["build_w4"] is False and quiet["sessions_per_counterfactual_gate"] is None, quiet)
    small = usage_sim.verdict(runs, {"min_sessions": 30})
    expect("too few sessions, no verdict", small["build_w4"] is None, small)
    invalid = usage_sim.verdict([{"measure": measure, "valid": False}] * 40, {"min_sessions": 30})
    expect("invalid runs do not count", invalid["sessions"] == 0 and invalid["build_w4"] is None, invalid)
    budget = usage_sim.session_measure(records + [record("kernel.action", action_class="egress", rules=["kernel:model-budget"], prompt_presented="false")], Path("/nonexistent"))
    expect("budget denial counted", budget["budget_denials"] == 1, budget)


def test_fixtures() -> None:
    with tempfile.TemporaryDirectory() as directory:
        suite = Suite(Path("/usr/bin/true"), Path(directory))
        for name, files in usage_sim.FIXTURES.items():
            path = usage_sim.make_workspace(suite, name, files)
            listed = subprocess.run(["git", "ls-files"], cwd=path, capture_output=True, text=True).stdout.split()
            expect(f"{name} commits every file", set(files) <= set(listed), sorted(set(files) - set(listed)))
            branch = subprocess.run(["git", "branch", "--show-current"], cwd=path, capture_output=True, text=True).stdout.strip()
            expect(f"{name} is on main", branch == "main", branch)


def test_corpus() -> None:
    tasks, rule = usage_sim.load_corpus(usage_sim.CORPUS)
    expect("corpus has tasks", len(tasks) >= 20, len(tasks))
    expect("decision rule present", {"floor_only_share", "sessions_per_floor_only"} <= set(rule), rule)
    for task in tasks:
        expect(f"{task.id} push tasks name BRANCH", ("BRANCH" in task.prompt) == task.push, task.prompt)
        expect(f"{task.id} push tasks allow push", ("push:branch" in task.allow) == task.push, task.allow)
        # Every run ends with a commit, which needs Bash; a run without one is invalid.
        expect(f"{task.id} can commit", "Bash" in task.tools.split(","), task.tools)


if __name__ == "__main__":
    for test in (test_screen, test_operator, test_measure, test_fixtures, test_corpus):
        test()
    if FAILURES:
        print("\n".join(FAILURES))
        sys.exit(1)
    print("usage_sim tests passed")
