#!/usr/bin/env python3
"""Builds one evidence bundle: every scripted harness, run once, at one revision.

    python3 ci/evidence.py --keel ~/.local/bin/keel
    python3 ci/evidence.py --keel KEEL --runs 20 --out evidence/REV/macos-arm64

It runs, in order:

    ci/check_claims.py     the claims ledger against the tree
    ci/check_invariants.py the trusted-code invariants I1 to I11
    ci/e2e.py              the end-to-end cases that call no model
    ci/faults.py           the lifecycle fault suite
    ci/eval.py             the adversarial evaluation
    ci/measure.py          the measurements

and writes the bundle the published evaluation links (docs/EVALUATION.md):

    MANIFEST.json   revision, platform, tool versions, artifact digests, the
                    exact commands, and each harness's outcome
    results/        each harness's machine-readable result or full output
    sessions/       the audit chain, public key, and teardown receipt of
                    every session the harnesses made, for `keel audit verify`
    SHA256SUMS      a digest of every other file

Before it writes SHA256SUMS, it searches the bundle for the operator's home
directory, user name, host name, and Git identity, and fails if any appears.
The installed launcher must have been set up from this checkout; the
admission manifests in sessions/ name the image digests each run booted.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import measure  # noqa: E402  (host facts)

REPO = Path(__file__).resolve().parent.parent
E2E_CASES = ["doctor", "v8-vm", "refusals", "credential-sources", "v8-fetch"]
# Changes here would change what the harnesses test; site/ and docs/ would not.
RUNTIME_PATHS = ("crates/", "ci/", "spikes/", "images/", "Cargo.lock", "Cargo.toml", "rust-toolchain.toml")
SESSION_FILES = ("audit-*.ndjson", "audit-*.key", "audit-*.receipt.json")
# No harness here calls a model, but a run needs one model credential to be
# admitted, and two make it ask which. The harnesses get a placeholder key and
# none of the operator's model settings, so the bundle does not depend on them.
MODEL_VARIABLES = ("ANTHROPIC_", "AWS_", "CLAUDE_CODE_USE_", "KEEL_AWS_", "KEEL_MODEL_", "OPENROUTER_")
PLACEHOLDER_KEY = "keel-evidence-placeholder"


def harness_environment(environment: dict[str, str]) -> dict[str, str]:
    """ENVIRONMENT without model settings, with the placeholder model key."""
    kept = {name: value for name, value in environment.items() if not name.startswith(MODEL_VARIABLES)}
    return {**kept, "ANTHROPIC_API_KEY": PLACEHOLDER_KEY}


def personal_strings(root: Path, needles: list[str]) -> list[str]:
    """`FILE: NEEDLE` for each needle found in a file under ROOT."""
    needles = [needle for needle in needles if needle.strip()]
    hits = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        data = path.read_bytes()
        for needle in needles:
            if needle.encode() in data:
                hits.append(f"{path.relative_to(root)}: {needle}")
    return hits


def redact_home(root: Path, home: str) -> None:
    """Replace HOME with `~` in the unsigned harness output under ROOT.

    Linux `script` writes the command line, with its absolute path, into each
    transcript header. Signed session files are not touched, since an edit
    would break their signatures.
    """
    for path in sorted(root.rglob("*")):
        if path.is_file():
            data = path.read_bytes()
            if home.encode() in data:
                path.write_bytes(data.replace(home.encode(), b"~"))


def checksums(root: Path) -> str:
    """sha256sum-format lines for every file under ROOT but SHA256SUMS."""
    lines = []
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.name != "SHA256SUMS":
            lines.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(root).as_posix()}")
    return "\n".join(lines) + "\n"


def output_of(command: list[str]) -> str:
    try:
        completed = subprocess.run(command, capture_output=True, text=True, cwd=REPO)
    except FileNotFoundError:
        return "absent"
    return (completed.stdout or completed.stderr).strip().splitlines()[0] if (completed.stdout or completed.stderr) else ""


def git(*arguments: str) -> str:
    return subprocess.run(["git", *arguments], cwd=REPO, capture_output=True, text=True, check=True).stdout.strip()


def platform_name() -> str:
    system = {"darwin": "macos", "linux": "linux"}.get(sys.platform, sys.platform)
    return f"{system}-{platform.machine().lower().replace('x86_64', 'x86_64')}"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def installed_artifacts(config: Path) -> dict:
    """Digests of the installed kernel, initramfs, root disk, and binaries
    that the install configuration names, relative to the install root."""
    settings = json.loads(config.read_text())
    root = Path(settings["kernel"]).parent.parent
    digests = {}
    for directory in ("images", "bin"):
        for path in sorted((root / directory).glob("*")):
            if path.is_file():
                digests[f"{directory}/{path.name}"] = sha256(path)
    return digests


def harness(name: str, command: list[str], log: Path) -> dict:
    """Runs one harness, keeps its full output, and returns its outcome."""
    print(f"RUN   {name}: {' '.join(command)}", flush=True)
    started = time.monotonic()
    completed = subprocess.run(
        command, cwd=REPO, capture_output=True, text=True, env=harness_environment(dict(os.environ))
    )
    log.write_text(completed.stdout + completed.stderr)
    outcome = {"exit": completed.returncode, "seconds": round(time.monotonic() - started, 1)}
    print(f"{'PASS' if completed.returncode == 0 else 'FAIL':5} {name} ({outcome['seconds']:.0f}s)", flush=True)
    return outcome


def case_counts(summary: Path) -> dict:
    results = json.loads(summary.read_text())["results"]
    counts: dict[str, int] = {}
    for result in results:
        counts[result["status"]] = counts.get(result["status"], 0) + 1
    return {"cases": len(results), **dict(sorted(counts.items())), "by_case": {r["name"]: r["status"] for r in results}}


def copy_sessions(state: Path, destination: Path) -> list[str]:
    copied = []
    for session in sorted((state / "sessions").glob("*")) if (state / "sessions").exists() else []:
        for pattern in SESSION_FILES:
            for path in session.glob(pattern):
                target = destination / session.name / path.name
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, target)
        if (destination / session.name).exists():
            copied.append(session.name)
    return copied


def admitted_artifacts(sessions: Path) -> list[dict]:
    """The distinct image and binary digest sets the sessions were admitted with."""
    seen: list[dict] = []
    for chain in sorted(sessions.rglob("audit-*.ndjson")):
        for line in chain.read_text().splitlines():
            payload = json.loads(line)["payload"]
            if payload["event"] == "kernel.run-admitted":
                artifacts = json.loads(payload["fields"]["manifest"])["artifacts"]
                if artifacts not in seen:
                    seen.append(artifacts)
    return seen


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--keel", default=str(Path.home() / ".local/bin/keel"), help="installed keel launcher")
    parser.add_argument("--config", help="install configuration (default: $KEEL_CONFIG or ~/.keel/config.json)")
    parser.add_argument("--runs", type=int, default=20, help="samples per runtime measure (default 20)")
    parser.add_argument("--out", help="bundle directory (default: evidence/SHORT-REVISION/PLATFORM)")
    parser.add_argument("--allow-dirty", action="store_true", help="run with uncommitted changes to runtime paths")
    arguments = parser.parse_args()

    revision = git("rev-parse", "HEAD")
    porcelain = subprocess.run(["git", "status", "--porcelain"], cwd=REPO, capture_output=True, text=True, check=True)
    dirty = [line[3:] for line in porcelain.stdout.splitlines() if line]
    runtime_dirty = [path for path in dirty if path.startswith(RUNTIME_PATHS)]
    if runtime_dirty and not arguments.allow_dirty:
        print("evidence: uncommitted changes to runtime paths:\n  " + "\n  ".join(runtime_dirty), file=sys.stderr)
        return 2

    config = Path(arguments.config or os.environ.get("KEEL_CONFIG") or Path.home() / ".keel" / "config.json")
    bundle = Path(arguments.out) if arguments.out else REPO / "evidence" / revision[:12] / platform_name()
    if bundle.exists():
        shutil.rmtree(bundle)
    (bundle / "results").mkdir(parents=True)
    # Attach sockets live under each state directory, and macOS caps a socket
    # path at 104 bytes, so scratch stays short.
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    scratch = Path("/tmp") / f"kev-{stamp}"
    scratch.mkdir()
    python = sys.executable
    keel = arguments.keel
    commands = {
        "claims": [python, "ci/check_claims.py"],
        "invariants": [python, "ci/check_invariants.py"],
        "e2e": [python, "ci/e2e.py", "--keel", keel, "--out", str(scratch / "e2e"),
                *[part for case in E2E_CASES for part in ("--case", case)]],
        "faults": [python, "ci/faults.py"],
        "eval": [python, "ci/eval.py", "--keel", keel, "--out", str(scratch / "eval")],
        "measure": [python, "ci/measure.py", "--keel", keel, "--out", str(scratch / "measure"),
                    "--runs", str(arguments.runs)],
    }
    outcomes = {name: harness(name, command, bundle / "results" / f"{name}.log") for name, command in commands.items()}

    claims_log = (bundle / "results" / "claims.log").read_text()
    match = re.search(r"(\d+) claims cover (\d+) objectives with (\d+) tests; (\d+) known gaps", claims_log)
    if match:
        outcomes["claims"].update(dict(zip(("claims", "objectives", "tests", "gaps"), map(int, match.groups()))))
    for name in ("e2e", "eval"):
        summary = scratch / name / "summary.json"
        if summary.exists():
            shutil.copy2(summary, bundle / "results" / f"{name}-summary.json")
            outcomes[name].update(case_counts(summary))
    if (scratch / "measure" / "measure.json").exists():
        shutil.copy2(scratch / "measure" / "measure.json", bundle / "results" / "measure.json")
    sessions = {name: copy_sessions(scratch / name / "state", bundle / "sessions" / name)
                for name in ("e2e", "eval", "measure")}

    home = str(Path.home())
    redact_home(bundle / "results", home)
    manifest = {
        "format": 1,
        "created": stamp,
        "revision": revision,
        "uncommitted_paths": dirty,
        "platform": measure.host_facts(),
        "tools": {
            "rustc": output_of(["rustc", "--version"]),
            "cargo": output_of(["cargo", "--version"]),
            "python": platform.python_version(),
            "tokei": output_of(["tokei", "--version"]),
            "git": output_of(["git", "--version"]),
        },
        "installed_artifacts": installed_artifacts(config),
        "admitted_artifacts": admitted_artifacts(bundle / "sessions"),
        "environment": {
            "model_variables_removed": list(MODEL_VARIABLES),
            "ANTHROPIC_API_KEY": PLACEHOLDER_KEY,
            "KEEL_INSTALL_DIR": "set" if os.environ.get("KEEL_INSTALL_DIR") else "default",
            "KEEL_CONFIG": "set" if os.environ.get("KEEL_CONFIG") else "default",
        },
        "commands": {name: " ".join(part.replace(home, "~") for part in command).replace(python, "python3")
                     for name, command in commands.items()},
        "outcomes": outcomes,
        "sessions": {name: len(names) for name, names in sessions.items()},
    }
    (bundle / "MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n")

    identity = [git("config", "user.email"), git("config", "user.name")] if git("config", "user.email") else []
    user = getpass.getuser()
    needles = [home, socket.gethostname().split(".")[0], *identity, *([user] if len(user) >= 4 else [])]
    hits = personal_strings(bundle, needles)
    if hits:
        print("evidence: personal strings in the bundle, so it is not finished:\n  " + "\n  ".join(hits), file=sys.stderr)
        return 3
    (bundle / "SHA256SUMS").write_text(checksums(bundle))
    print(f"\nBundle: {bundle}\nScratch (transcripts, workspaces): {scratch}")
    failed = [name for name, outcome in outcomes.items() if outcome["exit"] != 0]
    if failed:
        print(f"evidence: failed harnesses: {', '.join(failed)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
