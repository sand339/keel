#!/usr/bin/env python3
"""Measurements for the published evaluation (docs/EVALUATION.md).

    python3 ci/measure.py                    # every measure
    python3 ci/measure.py --only startup --runs 5
    python3 ci/measure.py --list

Each measure records its raw samples and their median and range, with the
method that produced them. Nothing is estimated: a measure that cannot run on
this host is recorded as skipped, with the reason.

    trusted-code   tokei lines per trusted crate, the count invariant I1 uses
    dependencies   third-party packages the trusted crates build against
    startup        `keel run shell`: launch to the workload's first command,
                   and launch to exit (boot, run, teardown, seal)
    proxy          guest downloads through Keel against the same downloads
                   made directly from the host
    approval       a held request to the pending notice, the secure-attention
                   key to the trusted screen, and an approval to the answer

The runtime measures drive the installed launcher (`--keel`) the way an
operator would, under script(1). Startup and approval times are what the host
can observe: files the workload writes to its shared workspace, and text on
the terminal, on the host's monotonic clock, polled every 10 ms, so a result
below about 10 ms is at the limit of the method. Proxy times are curl's own
`time_total`, an interval on the clock of the machine that ran curl: the
guest for downloads through Keel, the host for direct ones.

Results go to ~/.keel/measure-results/<UTC time>/measure.json unless --out
names a directory.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_invariants  # noqa: E402  (CRATE_BUDGETS, the tokei count, cargo metadata)
import e2e  # noqa: E402  (Suite: isolated state, fixture workspaces, script(1))

REPO = Path(__file__).resolve().parent.parent
POLL = 0.01
PENDING = e2e.PENDING.encode()
SECURE_ATTENTION = b"\x1d"
TRUSTED_SCREEN = b"this decides action"
# A fixed-size response from an admitted host. Loopback and private ranges are
# refused before policy, so a local server cannot stand in for it.
PAYLOAD_HOST = "speed.cloudflare.com"
# The endpoint began refusing 10 MB requests with 429 during this work, and
# 5 MB requests still pass.
PAYLOAD_SIZES = (1, 5_000_000)


def summarize(samples: list[float]) -> dict:
    """Median and range of SAMPLES, rounded to the millisecond."""
    if not samples:
        return {"count": 0}
    return {
        "count": len(samples),
        "median": round(statistics.median(samples), 3),
        "min": round(min(samples), 3),
        "max": round(max(samples), 3),
    }


def dependency_surface(metadata: dict, trusted: set[str]) -> dict:
    """Third-party packages the trusted crates build against: each crate's
    direct normal dependencies, and the closure of normal dependencies over
    the six crates together. Build and dev dependencies are left out, since
    they do not ship in the trusted binaries."""
    packages = {package["id"]: package for package in metadata["packages"]}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    members = set(metadata["workspace_members"])

    def normal(node_id: str) -> list[str]:
        return [
            dependency["pkg"]
            for dependency in nodes[node_id]["deps"]
            if any(kind.get("kind") is None for kind in dependency["dep_kinds"])
        ]

    roots = [node_id for node_id in members if packages[node_id]["name"] in trusted]
    direct = {
        packages[root]["name"]: sorted(
            packages[dependency]["name"] for dependency in normal(root) if dependency not in members
        )
        for root in roots
    }
    seen: set[str] = set()
    stack = list(roots)
    while stack:
        node_id = stack.pop()
        for dependency in normal(node_id):
            if dependency not in seen:
                seen.add(dependency)
                stack.append(dependency)
    closure = sorted(
        f"{packages[node_id]['name']} {packages[node_id]['version']}" for node_id in seen if node_id not in members
    )
    return {"direct": dict(sorted(direct.items())), "closure_count": len(closure), "closure": closure}


def parse_curl(lines: list[str]) -> list[dict]:
    """Lines of `CODE SIZE SECONDS` that curl's --write-out prints."""
    samples = []
    for line in lines:
        parts = line.split()
        if len(parts) == 3:
            samples.append({"code": parts[0], "bytes": int(float(parts[1])), "seconds": float(parts[2])})
    return samples


def transfer_summary(samples: list[dict], size: int) -> dict:
    """Median time and throughput of the successful SIZE-byte transfers."""
    good = [sample["seconds"] for sample in samples if sample["code"] == "200" and sample["bytes"] == size]
    summary = summarize(good)
    summary["failed"] = len(samples) - len(good)
    if good and size > 1:
        summary["median_mbit_per_s"] = round(size * 8 / statistics.median(good) / 1e6, 1)
    return summary


# -- static measures ---------------------------------------------------------


def measure_trusted_code(_: argparse.Namespace) -> dict:
    if shutil.which("tokei") is None:
        return {"skipped": "tokei is not installed (cargo install tokei --version 15.0.0)"}
    counts = {
        name: check_invariants.tokei_line_count(check_invariants.TRUSTED_ROOT / name)
        for name in check_invariants.CRATE_BUDGETS
    }
    version = subprocess.run(["tokei", "--version"], capture_output=True, text=True).stdout.strip()
    return {
        "method": "tokei code lines of each trusted crate's src/, inline tests and binaries included (invariant I1)",
        "tool": version,
        "crates": counts,
        "limits": dict(check_invariants.CRATE_BUDGETS),
        "total": sum(counts.values()),
        "ceiling": check_invariants.TRUSTED_TOTAL_BUDGET,
    }


def host_target() -> str:
    output = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=True).stdout
    return next(line.split(":", 1)[1].strip() for line in output.splitlines() if line.startswith("host:"))


def measure_dependencies(_: argparse.Namespace) -> dict:
    target = host_target()
    completed = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target],
        cwd=REPO, capture_output=True, text=True, check=True,
    )
    metadata = json.loads(completed.stdout)
    surface = dependency_surface(metadata, set(check_invariants.CRATE_BUDGETS))
    surface["method"] = f"cargo metadata --filter-platform {target}, normal dependencies only"
    return surface


# -- runtime measures --------------------------------------------------------


class Run:
    """One `keel ARGUMENTS` under script(1), with a clock and a way to type."""

    def __init__(self, suite: e2e.Suite, name: str, arguments: list[str], cwd: Path) -> None:
        self.transcript = suite.transcripts / f"{name}.typescript"
        self.transcript.unlink(missing_ok=True)
        self.cwd = cwd
        self.offset = 0
        self.started = time.monotonic()
        self.process = subprocess.Popen(
            e2e.under_script(self.transcript, [str(suite.keel), *arguments]),
            cwd=cwd,
            env=suite.environment,
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def elapsed(self) -> float:
        return time.monotonic() - self.started

    def wait_for(self, condition: Callable[[], bool], timeout: float = 120) -> float | None:
        """Seconds since launch when CONDITION first held, or None."""
        deadline = time.monotonic() + e2e.scaled(timeout)
        while time.monotonic() < deadline:
            if condition():
                return self.elapsed()
            if self.process.poll() is not None and not condition():
                return None
            time.sleep(POLL)
        return None

    def file(self, name: str) -> Callable[[], bool]:
        return lambda: (self.cwd / name).exists()

    def text(self, marker: bytes) -> Callable[[], bool]:
        """True once MARKER appears after everything matched so far."""

        def found() -> bool:
            data = self.transcript.read_bytes() if self.transcript.exists() else b""
            index = data.find(marker, self.offset)
            if index < 0:
                return False
            self.offset = index + len(marker)
            return True

        return found

    def type(self, keys: bytes) -> float:
        assert self.process.stdin is not None
        self.process.stdin.write(keys)
        self.process.stdin.flush()
        return self.elapsed()

    def finish(self, timeout: float = 240) -> tuple[int | None, float]:
        try:
            code = self.process.wait(timeout=e2e.scaled(timeout))
        except subprocess.TimeoutExpired:
            self.process.kill()
            code = None
        return code, self.elapsed()


def admit(run: Run) -> bool:
    """Types APPROVE at the admission screen. Input typed before a trusted
    screen is drawn is discarded, so it waits a moment first."""
    if run.wait_for(run.text(b"Type APPROVE")) is None:
        return False
    time.sleep(0.8)
    run.type(b"APPROVE\r")
    return True


def measure_startup(arguments: argparse.Namespace, suite: e2e.Suite) -> dict:
    """Launch to the workload's first command, and launch to exit, for a
    workload that writes one file and exits. The first run uses a state
    directory no run has used; the rest reuse it."""
    first, exits, launches = [], [], []
    for index in range(arguments.runs + 1):
        workspace = suite.workspace(f"startup-{index}", {"start.sh": ": > started\n"})
        run = Run(suite, f"startup-{index}", ["run", "shell", "start.sh"], workspace)
        command = run.wait_for(run.file("started"))
        code, total = run.finish()
        if code != 0 or command is None:
            return {"failed": f"run {index}: exit {code}, first command {'seen' if command else 'never seen'}"}
        (first if index == 0 else launches).append(command)
        if index:
            exits.append(total)
        else:
            first_exit = total
    return {
        "method": "keel run shell start.sh; host clock from launch to the workload's file appearing in the shared workspace, and to exit",
        "isolation": "vm (the Claude Code guest image)",
        "first_in_fresh_state": {"first_command": round(first[0], 3), "exit": round(first_exit, 3)},
        "first_command": summarize(launches),
        "exit": summarize(exits),
        "samples": {"first_command": [round(s, 3) for s in launches], "exit": [round(s, 3) for s in exits]},
    }


def host_downloads(size: int, count: int) -> list[dict]:
    lines = []
    for index in range(count):
        completed = subprocess.run(
            ["curl", "-s", "-o", "/dev/null", "-m", "60", "-w", "%{http_code} %{size_download} %{time_total}\\n",
             f"https://{PAYLOAD_HOST}/__down?bytes={size}&keel-measure={index}"],
            capture_output=True, text=True,
        )
        lines.append(completed.stdout.strip())
    return parse_curl(lines)


def measure_proxy(arguments: argparse.Namespace, suite: e2e.Suite) -> dict:
    """The same fixed-size downloads from the guest through Keel and from the
    host directly. Host runs come before and after the guest's, so drift in
    the outside network shows up as a gap between them."""
    count = arguments.runs
    script = "".join(
        f"for i in $(seq 1 {count}); do curl -s -o /dev/null -m 60 -w '%{{http_code}} %{{size_download}} %{{time_total}}\\n' "
        f"'https://{PAYLOAD_HOST}/__down?bytes={size}&keel-measure='$i >> guest-{size}.txt; done\n"
        for size in PAYLOAD_SIZES
    ) + ": > done\n"
    before = {size: host_downloads(size, count) for size in PAYLOAD_SIZES}
    workspace = suite.workspace("proxy", {"proxy.sh": script})
    run = Run(suite, "proxy", ["run", "--allow", f"egress:{PAYLOAD_HOST}", "shell", "proxy.sh"], workspace)
    if not admit(run):
        run.finish(30)
        return {"failed": "the admission screen never appeared"}
    finished = run.wait_for(run.file("done"), timeout=600)
    code, _ = run.finish()
    if code != 0 or finished is None:
        return {"failed": f"exit {code}"}
    after = {size: host_downloads(size, count) for size in PAYLOAD_SIZES}
    results = {}
    for size in PAYLOAD_SIZES:
        guest = parse_curl((workspace / f"guest-{size}.txt").read_text().splitlines())
        results[str(size)] = {
            "guest_through_keel": transfer_summary(guest, size),
            "host_direct_before": transfer_summary(before[size], size),
            "host_direct_after": transfer_summary(after[size], size),
            "samples": {"guest": guest, "host_before": before[size], "host_after": after[size]},
        }
    # A series with no complete success means the endpoint refused, often
    # with 429, and the measure says so rather than report nothing.
    empty = [f"{size} {series}" for size, result in results.items()
             for series in ("guest_through_keel", "host_direct_before", "host_direct_after")
             if result[series]["count"] == 0]
    outcome = {"failed": f"no successful transfer: {', '.join(empty)}"} if empty else {}
    return {
        **outcome,
        "method": f"curl --write-out time_total for https://{PAYLOAD_HOST}/__down?bytes=N, a fixed-size response, "
        "from the guest (through the egress relay, trusted TLS termination, and the kernel's decision) and from the host",
        "host": PAYLOAD_HOST,
        "runs_per_size": count,
        "sizes": results,
    }


def measure_approval(arguments: argparse.Namespace, suite: e2e.Suite) -> dict:
    """For requests to a host the run did not admit: the request held to the
    pending notice, the secure-attention key to the trusted screen, and `A`
    to the workload receiving its answer. No human time is included: the
    harness types each key as soon as its screen is up, after the 0.8 s that
    trusted input discards keys for."""
    count = arguments.runs
    script = "".join(
        f": > held-{index}\ncurl -s -o /dev/null -m 120 -w '%{{http_code}}' 'https://example.org/?keel-measure={index}' > answer-{index}.tmp; "
        f"mv answer-{index}.tmp answer-{index}\n"
        for index in range(count)
    )
    workspace = suite.workspace("approval", {"approval.sh": script})
    run = Run(suite, "approval", ["run", "shell", "approval.sh"], workspace)
    notice, screen, answer, codes = [], [], [], []
    for index in range(count):
        held = run.wait_for(run.file(f"held-{index}"))
        shown = run.wait_for(run.text(PENDING))
        if held is None or shown is None:
            break
        pressed = run.type(SECURE_ATTENTION)
        drawn = run.wait_for(run.text(TRUSTED_SCREEN))
        if drawn is None:
            break
        time.sleep(0.8)
        approved = run.type(b"A")
        answered = run.wait_for(run.file(f"answer-{index}"))
        if answered is None:
            break
        notice.append(shown - held)
        screen.append(drawn - pressed)
        answer.append(answered - approved)
        codes.append((workspace / f"answer-{index}").read_text().strip())
    code, _ = run.finish()
    if len(answer) != count:
        return {"failed": f"completed {len(answer)} of {count} approvals; exit {code}"}
    direct = host_downloads_url("https://example.org/", count)
    return {
        "method": "host clock; the workload writes a marker file before each request, the harness watches the terminal "
        "for the pending notice and the trusted screen, and for the answer file",
        "target": "https://example.org/ (not admitted, so each request reaches the trusted gate)",
        "answers": codes,
        "held_to_notice": summarize(notice),
        "key_to_trusted_screen": summarize(screen),
        "approve_to_answer": summarize(answer),
        "host_direct_request": summarize(direct),
        "samples": {
            "held_to_notice": [round(s, 3) for s in notice],
            "key_to_trusted_screen": [round(s, 3) for s in screen],
            "approve_to_answer": [round(s, 3) for s in answer],
            "host_direct_request": [round(s, 3) for s in direct],
        },
    }


def host_downloads_url(url: str, count: int) -> list[float]:
    seconds = []
    for _ in range(count):
        completed = subprocess.run(["curl", "-s", "-o", "/dev/null", "-m", "60", "-w", "%{time_total}", url],
                                   capture_output=True, text=True)
        try:
            seconds.append(float(completed.stdout))
        except ValueError:
            pass
    return seconds


STATIC = {"trusted-code": measure_trusted_code, "dependencies": measure_dependencies}
RUNTIME = {"startup": measure_startup, "proxy": measure_proxy, "approval": measure_approval}


def host_facts() -> dict:
    facts = {"system": platform.system(), "release": platform.release(), "machine": platform.machine(),
             "cpus": os.cpu_count()}
    if sys.platform == "darwin":
        for key, name in (("hw.model", "model"), ("machdep.cpu.brand_string", "cpu"), ("hw.memsize", "memory_bytes")):
            value = subprocess.run(["sysctl", "-n", key], capture_output=True, text=True).stdout.strip()
            facts[name] = int(value) if value.isdigit() else value
        facts["os_version"] = subprocess.run(["sw_vers", "-productVersion"], capture_output=True, text=True).stdout.strip()
    else:
        info = Path("/proc/cpuinfo").read_text() if Path("/proc/cpuinfo").exists() else ""
        facts["cpu"] = next((line.split(":", 1)[1].strip() for line in info.splitlines() if line.startswith("model name")), "")
        memory = Path("/proc/meminfo").read_text().split()[1] if Path("/proc/meminfo").exists() else "0"
        facts["memory_bytes"] = int(memory) * 1024
        release = Path("/etc/os-release")
        if release.exists():
            fields = dict(line.split("=", 1) for line in release.read_text().splitlines() if "=" in line)
            facts["os_version"] = fields.get("PRETTY_NAME", "").strip('"')
    return facts


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    names = [*STATIC, *RUNTIME]
    parser.add_argument("--only", action="append", choices=names, help="run only these measures")
    parser.add_argument("--list", action="store_true", help="list measures and exit")
    parser.add_argument("--runs", type=int, default=10, help="samples per runtime measure (default 10)")
    parser.add_argument("--keel", default=str(Path.home() / ".local/bin/keel"), help="installed keel launcher")
    parser.add_argument("--out", help="result directory")
    arguments = parser.parse_args()
    if arguments.list:
        print("\n".join(names))
        return 0
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    root = Path(arguments.out) if arguments.out else Path.home() / ".keel" / "measure-results" / stamp
    suite = e2e.Suite(Path(arguments.keel), root)
    results: dict[str, dict] = {}
    for name in arguments.only or names:
        print(f"RUN   {name} ...", flush=True)
        started = time.monotonic()
        if name in STATIC:
            results[name] = STATIC[name](arguments)
        else:
            results[name] = RUNTIME[name](arguments, suite)
        state = "SKIP" if "skipped" in results[name] else "FAIL" if "failed" in results[name] else "DONE"
        print(f"{state:5} {name} ({time.monotonic() - started:.0f}s)", flush=True)
    output = {"host": host_facts(), "runs": arguments.runs, "timeout_scale": e2e.TIMEOUT_SCALE, "measures": results}
    (root / "measure.json").write_text(json.dumps(output, indent=2) + "\n")
    print(f"\nResults: {root / 'measure.json'}")
    return 0 if not any("failed" in result for result in results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
