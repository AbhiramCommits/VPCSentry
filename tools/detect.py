#!/usr/bin/env python3
"""Run the hand-authored Suricata rules over attack and benign pcaps and
compute per-rule true-positive / false-positive counts.

A true positive is an alert on attack.pcap: the pcap was produced by the
weak-TLS handshake + Nmap scan + unauthenticated /admin exploit sequence, so
every alert fired on it is attributable to that activity. A false positive is
the same rule firing on benign.pcap, which contains only ordinary intranet
browsing and a strong-TLS request.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console
from rich.table import Table

from tools.common import DETECTION, EVIDENCE, REPORTS, ROOT, write_json

console = Console()

RULE_RE = re.compile(
    r'^alert\s+(?P<proto>\w+)\s+.*?msg:"(?P<msg>[^"]+)";.*?sid:(?P<sid>\d+);',
)


def parse_rules(path: Path) -> list[dict]:
    rules = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = RULE_RE.match(line)
        if match:
            rules.append(
                {
                    "sid": int(match.group("sid")),
                    "msg": match.group("msg"),
                    "proto": match.group("proto"),
                }
            )
    return rules


def run_suricata(pcap: Path, outdir: Path) -> Path:
    if outdir.exists():
        shutil.rmtree(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    cmd = [
        "suricata",
        "-r",
        str(pcap),
        "-S",
        "detection/local.rules",
        "-c",
        "detection/suricata.yaml",
        "-l",
        str(outdir),
        "--runmode=single",
    ]
    console.print(f"[bold]running:[/bold] {' '.join(cmd)}")
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    (outdir / "suricata_stdout.log").write_text(proc.stdout + proc.stderr, encoding="utf-8")
    if proc.returncode != 0:
        console.print(proc.stdout[-2000:], style="red")
        console.print(proc.stderr[-2000:], style="red")
        raise RuntimeError(f"suricata exited with {proc.returncode}")
    eve = outdir / "eve.json"
    if not eve.exists():
        raise RuntimeError(f"suricata produced no eve.json in {outdir}")
    return eve


def parse_alerts(eve: Path) -> list[dict]:
    alerts = []
    for line in eve.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if event.get("event_type") != "alert":
            continue
        alert = event.get("alert", {})
        alerts.append(
            {
                "timestamp": event.get("timestamp"),
                "src_ip": event.get("src_ip"),
                "src_port": event.get("src_port"),
                "dest_ip": event.get("dest_ip"),
                "dest_port": event.get("dest_port"),
                "proto": event.get("proto"),
                "sid": alert.get("signature_id"),
                "signature": alert.get("signature"),
                "severity": alert.get("severity"),
                "category": alert.get("category"),
            }
        )
    return alerts


def build_rule_metrics(rules: list[dict], attack_alerts: list[dict], benign_alerts: list[dict]) -> list[dict]:
    """Compute per-rule TP/FP metrics from parsed alert lists."""
    attack_counts = Counter(a["sid"] for a in attack_alerts)
    benign_counts = Counter(a["sid"] for a in benign_alerts)
    samples: dict[int, list[dict]] = defaultdict(list)
    for alert in attack_alerts:
        if len(samples[alert["sid"]]) < 3:
            samples[alert["sid"]].append(alert)

    metrics = []
    for rule in rules:
        sid = rule["sid"]
        tp = attack_counts.get(sid, 0)
        fp = benign_counts.get(sid, 0)
        metrics.append(
            {
                **rule,
                "true_positives": tp,
                "false_positives": fp,
                "precision": round(tp / (tp + fp), 4) if (tp + fp) else None,
                "verdict": "TP" if tp > 0 and fp == 0 else ("TP with FP" if tp > 0 else "no detection"),
                "samples": samples.get(sid, []),
            }
        )
    return metrics


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attack", default=str(EVIDENCE / "pcaps" / "attack.pcap"))
    parser.add_argument("--benign", default=str(EVIDENCE / "pcaps" / "benign.pcap"))
    parser.add_argument("--output-dir", default=str(EVIDENCE / "suricata"))
    parser.add_argument("--metrics", default=str(DETECTION / "metrics.json"))
    parser.add_argument("--report", default=str(REPORTS / "detection_results.md"))
    args = parser.parse_args()

    attack = Path(args.attack)
    benign = Path(args.benign)
    for pcap in (attack, benign):
        if not pcap.exists():
            console.print(f"[red]missing pcap: {pcap} (run `make capture`)[/red]")
            return 1

    rules = parse_rules(DETECTION / "local.rules")
    if not rules:
        console.print("[red]no rules parsed from detection/local.rules[/red]")
        return 1
    console.print(f"loaded {len(rules)} rules")

    outdir = Path(args.output_dir)
    attack_eve = run_suricata(attack, outdir / "attack")
    benign_eve = run_suricata(benign, outdir / "benign")

    attack_alerts = parse_alerts(attack_eve)
    benign_alerts = parse_alerts(benign_eve)

    # Consolidate real attack alerts (raw eve JSON) for the pipeline.
    alert_lines = []
    for line in attack_eve.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            if json.loads(line).get("event_type") == "alert":
                alert_lines.append(line)
        except json.JSONDecodeError:
            continue
    (DETECTION / "eve.json").write_text("\n".join(alert_lines) + "\n", encoding="utf-8")

    rule_metrics = build_rule_metrics(rules, attack_alerts, benign_alerts)

    metrics = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "attack_pcap": str(attack.relative_to(ROOT)),
        "benign_pcap": str(benign.relative_to(ROOT)),
        "definition": {
            "true_positive": "alert fired on attack.pcap (weak TLS + Nmap scan + unauthenticated /admin)",
            "false_positive": "same rule fired on benign.pcap (ordinary browsing + strong TLS only)",
        },
        "total_attack_alerts": len(attack_alerts),
        "total_benign_alerts": len(benign_alerts),
        "rules": rule_metrics,
        "totals": {
            "true_positives": sum(r["true_positives"] for r in rule_metrics),
            "false_positives": sum(r["false_positives"] for r in rule_metrics),
        },
    }
    write_json(Path(args.metrics), metrics)

    table = Table(title="Suricata detection results")
    table.add_column("SID", justify="right")
    table.add_column("Rule")
    table.add_column("TP (attack)", justify="right")
    table.add_column("FP (benign)", justify="right")
    table.add_column("Verdict")
    for rule in rule_metrics:
        table.add_row(
            str(rule["sid"]), rule["msg"], str(rule["true_positives"]), str(rule["false_positives"]), rule["verdict"]
        )
    console.print(table)

    lines = [
        "# Suricata detection results",
        "",
        f"Generated by `tools/detect.py` at {metrics['generated_at']}.",
        "",
        "| SID | Rule | TP on attack.pcap | FP on benign.pcap | Verdict |",
        "|---:|---|---:|---:|---|",
    ]
    for rule in rule_metrics:
        lines.append(
            f"| {rule['sid']} | {rule['msg']} | {rule['true_positives']} | "
            f"{rule['false_positives']} | {rule['verdict']} |"
        )
    lines += [
        "",
        f"**Totals: {metrics['totals']['true_positives']} true positives, "
        f"{metrics['totals']['false_positives']} false positives.**",
        "",
        "## Method",
        "",
        "- `attack.pcap` was captured while `cipher_check.py` performed legacy "
        "TLS handshakes, `scan.py` ran `nmap -sV -sC -p-`, and "
        "`exploit_admin.py` read and mutated `/admin` without credentials.",
        "- `benign.pcap` was captured during a loop of ordinary `/` and `/login` "
        "requests plus strong-TLS requests to :9443. It contains no scan, no "
        "legacy TLS negotiation and no `/admin` request.",
        "- A Suricata alert on the attack capture is counted as a true positive; "
        "the same rule firing on the benign capture is counted as a false positive.",
        "",
        "## Per-rule interpretation",
        "",
        "1. **Nmap-style port scan (SID 1000001).** Thresholded SYN sweep; a "
        "full-port scan trips it repeatedly while 15 normal HTTP requests do not.",
        "2. **Legacy TLS 1.0 / 1.1 (SIDs 1000002-1000003).** Fires only when a "
        "ServerHello selects a deprecated protocol version. The benign baseline "
        "uses TLS 1.3 on :9443, so it stays quiet.",
        "3. **Unauthenticated /admin (SID 1000004).** Fires on an HTTP request "
        "for `/admin` that carries no Authorization header.",
        "",
    ]
    if attack_alerts:
        first = attack_alerts[0]
        lines += [
            "## Sample alert (attack.pcap)",
            "",
            "```json",
            json.dumps(first, indent=2),
            "```",
            "",
        ]
    (Path(args.report)).write_text("\n".join(lines) + "\n", encoding="utf-8")

    console.print(
        f"[green]{metrics['totals']['true_positives']} TP, "
        f"{metrics['totals']['false_positives']} FP -> {args.metrics}, {args.report}[/green]"
    )

    missing = [r for r in rule_metrics if r["true_positives"] == 0]
    if missing:
        console.print(
            "[yellow]rules with no true positive: "
            + ", ".join(str(r["sid"]) for r in missing)
            + "[/yellow]"
        )
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
