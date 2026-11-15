#!/usr/bin/env python3
"""Capture the attack session and a benign browsing baseline.

Packets are captured inside the target container (Docker's default NET_RAW
capability is enough), so the lab needs no host packet-capture privileges.
The target's evidence directory is bind-mounted, which puts the pcaps on the
host without docker cp.

attack.pcap  = weak-TLS handshakes + full Nmap scan + admin exploit
benign.pcap  = ordinary intranet browsing and a strong-TLS request, no /admin
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console

from tools.common import EVIDENCE, ROOT, find_tshark, write_json

console = Console()
BPF = "tcp"


def container_running(container: str) -> bool:
    if not shutil.which("docker"):
        return False
    proc = subprocess.run(
        ["docker", "inspect", "-f", "{{.State.Running}}", container],
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip() == "true"


def start_capture(container: str, host_path: Path) -> None:
    # Kill any stale capture from an interrupted run, then record the tcpdump
    # PID so stopping is deterministic (pkill can match unrelated/zombie PIDs).
    subprocess.run(
        [
            "docker", "exec", container, "sh", "-c",
            f"pkill -9 tcpdump 2>/dev/null || true; rm -f /evidence/pcaps/{host_path.name} /tmp/tcpdump.pid",
        ],
        check=True,
    )
    subprocess.run(
        [
            "docker", "exec", "-d", container, "sh", "-c",
            f"echo $$ > /tmp/tcpdump.pid; exec tcpdump -i eth0 -s 0 -U -n -w /evidence/pcaps/{host_path.name} '{BPF}'",
        ],
        check=True,
    )
    time.sleep(2)
    probe = subprocess.run(
        ["docker", "exec", container, "sh", "-c", "test -s /tmp/tcpdump.pid && pgrep -x tcpdump"],
        capture_output=True,
        text=True,
    )
    if probe.returncode != 0:
        raise RuntimeError("tcpdump did not start inside the target container")
    console.print(f"[dim]capturing inside {container} -> {host_path}[/dim]")


def stop_capture(container: str, host_path: Path) -> None:
    subprocess.run(
        [
            "docker", "exec", container, "sh", "-c",
            "pid=$(cat /tmp/tcpdump.pid 2>/dev/null) || exit 0; "
            "kill -INT \"$pid\" 2>/dev/null || true; "
            "for i in $(seq 1 20); do kill -0 \"$pid\" 2>/dev/null || break; sleep 0.25; done",
        ],
        check=False,
    )
    time.sleep(2)
    if not host_path.exists() or host_path.stat().st_size == 0:
        raise RuntimeError(f"capture was not written: {host_path}")


def packet_count(pcap: Path) -> int:
    tshark = find_tshark()
    proc = subprocess.run(
        [tshark, "-r", str(pcap), "-q", "-z", "io,stat,0"],
        capture_output=True,
        text=True,
    )
    for line in proc.stdout.splitlines():
        if "|" in line and "<>" in line:
            parts = [p.strip() for p in line.split("|")]
            if parts and parts[0] == "0":
                try:
                    return int(parts[1].split()[0]) if parts[1] else 0
                except (ValueError, IndexError):
                    pass
    # Fallback: count frames (used only if io,stat output changes).
    proc = subprocess.run(
        [tshark, "-r", str(pcap), "-T", "fields", "-e", "frame.number"],
        capture_output=True,
        text=True,
    )
    return len([ln for ln in proc.stdout.splitlines() if ln.strip()])


def run_tool(module: str, *extra: str) -> None:
    cmd = [sys.executable, str(ROOT / "tools" / f"{module}.py"), *extra]
    console.print(f"[bold]running:[/bold] {' '.join(cmd)}")
    subprocess.run(cmd, cwd=ROOT, check=True)


def capture_attack(container: str, pcap: Path, target: str) -> None:
    start_capture(container, pcap)
    try:
        # Cipher enumeration performs the legacy TLS handshakes.
        run_tool("cipher_check", "--target", target, "--container", container)
        # Full TCP service scan.
        run_tool("scan", "--container", container)
        # Unauthenticated read + state change.
        run_tool("exploit_admin", "--url", f"http://{target}:8080")
        time.sleep(1)  # let the exploit's final packets reach the capture
    finally:
        stop_capture(container, pcap)


def capture_benign(container: str, pcap: Path, target: str) -> None:
    start_capture(container, pcap)
    try:
        console.print("[bold]benign browsing loop:[/bold] / and /login on 8080, strong TLS on 9443")
        for _ in range(15):
            subprocess.run(
                ["curl", "-fsS", "-o", "/dev/null", f"http://{target}:8080/"],
                check=True,
            )
            subprocess.run(
                ["curl", "-fsS", "-o", "/dev/null", f"http://{target}:8080/login"],
                check=True,
            )
            subprocess.run(
                ["curl", "-kfsS", "-o", "/dev/null", f"https://{target}:9443/"],
                check=True,
            )
            time.sleep(0.2)
    finally:
        stop_capture(container, pcap)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default="127.0.0.1")
    parser.add_argument("--container", default="vpcsentry-target")
    parser.add_argument("--output-dir", default=str(EVIDENCE / "pcaps"))
    parser.add_argument("--skip-attack", action="store_true")
    parser.add_argument("--skip-benign", action="store_true")
    args = parser.parse_args()

    if not container_running(args.container):
        console.print(f"[red]{args.container} is not running. Run `make lab-up` first.[/red]")
        return 1

    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    attack = out / "attack.pcap"
    benign = out / "benign.pcap"

    if not args.skip_attack:
        capture_attack(args.container, attack, args.target)
    if not args.skip_benign:
        capture_benign(args.container, benign, args.target)

    summary = {"captured_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    for label, pcap in (("attack", attack), ("benign", benign)):
        if pcap.exists():
            count = packet_count(pcap)
            summary[label] = {
                "path": str(pcap.relative_to(ROOT)),
                "bytes": pcap.stat().st_size,
                "packets": count,
            }
            console.print(f"[green]{label}: {count} packets, {pcap.stat().st_size} bytes[/green]")
    write_json(out / "capture_summary.json", summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
