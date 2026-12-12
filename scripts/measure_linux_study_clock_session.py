#!/usr/bin/env python3
"""Bracket guest UTC samples over one authenticated SSH session.

This avoids including a password prompt in every round trip. SSH handles
authentication at the user's console; this program neither reads nor stores it.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


def iso_utc(epoch_ns: int) -> str:
    return datetime.fromtimestamp(epoch_ns / 1_000_000_000, timezone.utc).isoformat(
        timespec="microseconds"
    )


def sample_clock(remote: str, count: int) -> list[dict]:
    command = "printf 'READY\\n'; while IFS= read -r line; do date -u +%s%N; done"
    process = subprocess.Popen(
        ["ssh", "-T", "-o", "ConnectTimeout=10", remote, command],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=None,
        text=True,
        encoding="utf-8",
        bufsize=1,
    )
    try:
        assert process.stdout is not None and process.stdin is not None
        ready = process.stdout.readline().strip()
        if ready != "READY":
            raise RuntimeError(f"SSH clock session did not start (first line: {ready!r})")
        samples = []
        for index in range(1, count + 1):
            before_wall = time.time_ns()
            before_counter = time.perf_counter_ns()
            process.stdin.write("go\n")
            process.stdin.flush()
            guest_text = process.stdout.readline().strip()
            after_counter = time.perf_counter_ns()
            after_wall = time.time_ns()
            if not re.fullmatch(r"\d{19}", guest_text):
                raise RuntimeError(f"Invalid guest timestamp in sample {index}: {guest_text!r}")
            guest_ns = int(guest_text)
            midpoint_ns = (before_wall + after_wall) // 2
            round_trip_ms = (after_counter - before_counter) / 1_000_000
            samples.append(
                {
                    "sample": index,
                    "host_before_utc": iso_utc(before_wall),
                    "guest_utc": iso_utc(guest_ns),
                    "host_after_utc": iso_utc(after_wall),
                    "guest_minus_host_ms": round((guest_ns - midpoint_ns) / 1_000_000, 3),
                    "round_trip_ms": round(round_trip_ms, 3),
                    "half_round_trip_bound_ms": round(round_trip_ms / 2, 3),
                }
            )
            time.sleep(0.1)
        process.stdin.close()
        if process.wait(timeout=10) != 0:
            raise RuntimeError(f"SSH clock session exited with status {process.returncode}")
        return samples
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="192.168.56.10")
    parser.add_argument("--user", default="ubuntu")
    parser.add_argument("--samples", type=int, default=10)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9.-]+", args.host) or not re.fullmatch(
        r"[A-Za-z0-9_-]+", args.user
    ):
        parser.error("host or user contains unexpected characters")
    if not 1 <= args.samples <= 100:
        parser.error("samples must be between 1 and 100")
    project = Path(__file__).resolve().parent.parent
    output = args.output or (
        project
        / "results"
        / "lifecycle-rehearsal"
        / f"clock-session-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}.json"
    )
    if output.exists():
        parser.error(f"output already exists: {output}")
    remote = f"{args.user}@{args.host}"
    host_clock = subprocess.run(
        ["w32tm", "/query", "/status"], capture_output=True, text=True, check=False
    )
    print(f"Opening one SSH session to {remote}; enter a password only in your terminal.", flush=True)
    samples = sample_clock(remote, args.samples)
    best = min(samples, key=lambda row: row["round_trip_ms"])
    record = {
        "method": "SSH persistent-session bracketed host/guest UTC sampling",
        "round_trip_timer": "Python perf_counter_ns (high-resolution performance counter)",
        "remote": remote,
        "host_w32tm_exit_code": host_clock.returncode,
        "host_w32tm_status": (host_clock.stdout + host_clock.stderr).strip(),
        "samples": samples,
        "shortest_round_trip_sample": best["sample"],
        "interpretation": (
            "Half the round trip bounds midpoint error if the guest timestamp occurs "
            "between host send and receive; add wall-clock read and rounding error. "
            "Repeat before and after each run, and check clock synchronization."
        ),
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x", encoding="utf-8") as stream:
        json.dump(record, stream, indent=2)
        stream.write("\n")
    print(f"Clock record: {output}")
    print(
        f"Best sample {best['sample']}: guest-host {best['guest_minus_host_ms']} ms; "
        f"round trip {best['round_trip_ms']} ms; "
        f"half-round-trip bound {best['half_round_trip_bound_ms']} ms"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"Clock session failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
