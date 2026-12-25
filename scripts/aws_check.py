#!/usr/bin/env python3
"""Attack the server made by scripts/aws_up.sh, detect it, and run the findings pipeline.

The traffic is captured on the server itself, over SSH with a one-minute key from
EC2 Instance Connect. Suricata runs on this computer. The capture holds your own
address, so it stays in a temporary folder. Writes reports/aws_run.json.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import boto3

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pipeline.normalizer import finding_id  # noqa: E402
from tools.detect import parse_alerts, parse_rules, run_suricata  # noqa: E402


def outputs() -> dict[str, str]:
    raw = subprocess.run(["terraform", "-chdir=infra", "output", "-json"], cwd=ROOT,
                         check=True, capture_output=True, text=True).stdout
    return {k: v["value"] for k, v in json.loads(raw).items()}


class Server:
    def __init__(self, ip: str, instance: str, tmp: Path) -> None:
        self.ip, self.instance, self.key = ip, instance, tmp / "key"
        self.known_hosts = tmp / "known_hosts"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.key)],
                       check=True)

    def ssh(self, command: str, check: bool = True, binary: bool = False):
        boto3.client("ec2-instance-connect").send_ssh_public_key(
            InstanceId=self.instance, InstanceOSUser="ec2-user",
            SSHPublicKey=Path(f"{self.key}.pub").read_text())
        return subprocess.run(
            ["ssh", "-i", str(self.key), "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=8",
             "-o", f"UserKnownHostsFile={self.known_hosts}", "-o", "StrictHostKeyChecking=accept-new",
             "-o", "LogLevel=ERROR", f"ec2-user@{self.ip}", command],
            check=check, capture_output=True, text=not binary, timeout=90)


def get(url: str) -> str:
    with urllib.request.urlopen(url, timeout=8) as response:
        return response.read().decode()


def capture(server: Server, path: Path, action) -> None:
    """Record the lab ports (not SSH) on the server while ``action`` runs."""
    server.ssh("sudo sh -c 'rm -f /tmp/c.pcap; nohup tcpdump -i any -y LINUX_SLL -U -n -w /tmp/c.pcap "
               "\"tcp and not port 22 and not port 443 and not port 80\" >/tmp/c.log 2>&1 &'; sleep 2; "
               "pgrep -x tcpdump")
    action()
    time.sleep(2)
    server.ssh("sudo pkill -INT -x tcpdump; sleep 1; sudo chmod 644 /tmp/c.pcap")
    path.write_bytes(server.ssh("cat /tmp/c.pcap", binary=True).stdout)


def attack(ip: str, out: dict) -> None:
    # Every requested port outside the three open ones is dropped by the security group.
    scan = subprocess.run(["nmap", "-Pn", "-n", "-sT", "-T4", "--max-retries", "1",
                           "-p", "1-1000,8080,8443", ip], capture_output=True, text=True, check=True)
    out["open_ports_of_1002"] = [line.split()[0] for line in scan.stdout.splitlines()
                                 if "/tcp" in line and " open " in line]
    # The security group drops most of the scan, so the server sees few of its packets.
    subprocess.run(["nmap", "-Pn", "-n", "-sT", "-T4", "-p", "8080,8443", ip], capture_output=True)
    # Nmap builds the old handshakes itself, so this does not depend on the local OpenSSL.
    ciphers = subprocess.run(["nmap", "-Pn", "-n", "-sT", "-p", "8443", "--script", "ssl-enum-ciphers", ip],
                             capture_output=True, text=True, check=True).stdout
    out["accepted_ciphers"], protocol = {}, ""
    for line in ciphers.splitlines():
        if found := re.match(r"\|\s+(TLSv[\d.]+):", line):
            protocol = found.group(1)
        elif found := re.match(r"\|\s+(TLS_\w+)", line):
            out["accepted_ciphers"].setdefault(protocol, []).append(found.group(1))
    out["admin_without_login"] = json.loads(get(f"http://{ip}:8080/admin"))["authentication"] == "none"


def normal(ip: str) -> None:
    for _ in range(15):
        get(f"http://{ip}:8080/")
        subprocess.run(["curl", "-ksS", "-o", "/dev/null", "--tlsv1.2", f"https://{ip}:8443/"],
                       check=True, timeout=15)


def findings(db, table: str) -> dict[str, dict]:
    pages = db.get_paginator("scan").paginate(TableName=table, ConsistentRead=True)
    return {i["finding_id"]["S"]: i for p in pages for i in p["Items"]}


def send(sqs, queue: str, alerts: list[dict]) -> None:
    for i in range(0, len(alerts), 10):
        reply = sqs.send_message_batch(QueueUrl=queue, Entries=[
            {"Id": str(n), "MessageBody": json.dumps(a)} for n, a in enumerate(alerts[i:i + 10])])
        if reply.get("Failed"):
            raise RuntimeError(reply["Failed"])


def wait_until(db, table: str, occurrences: int, seconds: float = 90) -> tuple[dict, int]:
    end = time.time() + seconds
    while True:
        items = findings(db, table)
        seen = sum(int(i["occurrences"]["N"]) for i in items.values())
        if seen >= occurrences or time.time() > end:
            return items, seen
        time.sleep(0.5)


def main() -> int:
    res = outputs()
    ip, table, queue = res["weak_target_public_ip"], res["findings_table"], res["alerts_queue_url"]
    sqs, db, s3 = boto3.client("sqs"), boto3.client("dynamodb"), boto3.client("s3")
    out: dict = {"date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
                 "region": boto3.Session().region_name, "instance": "t3.micro"}
    if findings(db, table):
        raise SystemExit("the findings table is not empty")

    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        server = Server(ip, res["weak_target_instance_id"], tmp)
        for _ in range(40):  # the setup script installs nginx first
            if server.ssh("systemctl is-active nginx && which tcpdump || sudo dnf -qy install tcpdump",
                          check=False).stdout.startswith("active"):
                break
            time.sleep(5)
        out["server"] = server.ssh("nginx -v 2>&1; openssl version").stdout.split("\n")[:2]
        print("server ready", out["server"], flush=True)

        out["attack"] = {}
        capture(server, tmp / "attack.pcap", lambda: attack(ip, out["attack"]))
        capture(server, tmp / "normal.pcap", lambda: normal(ip))
        print("attack", out["attack"], flush=True)

        out["rules"], events = {}, []
        for name in ("attack", "normal"):
            eve = run_suricata(tmp / f"{name}.pcap", tmp / name)
            counts = Counter(a["sid"] for a in parse_alerts(eve))
            for rule in parse_rules(ROOT / "detection" / "local.rules"):
                out["rules"].setdefault(rule["msg"], {})[name] = counts.get(rule["sid"], 0)
            lines = [json.loads(line) for line in eve.read_text().splitlines() if line.strip()]
            if name == "attack":
                events = [e for e in lines if e.get("event_type") == "alert"]
    print("rules", out["rules"], flush=True)

    # Every alert, then every alert again: the counts double and the findings do not.
    expected = {finding_id(e["alert"]["signature"], e["src_ip"], e["dest_ip"], e["timestamp"])
                for e in events}
    send(sqs, queue, events)
    first, seen = wait_until(db, table, len(events))
    send(sqs, queue, events)
    second, seen_again = wait_until(db, table, 2 * len(events))
    evidence = s3.list_objects_v2(Bucket=res["evidence_bucket"], Prefix="evidence/alerts/")
    encryption = {s3.head_object(Bucket=res["evidence_bucket"], Key=o["Key"])["ServerSideEncryption"]
                  for o in evidence.get("Contents", [])}
    out["pipeline"] = {
        "alerts": len(events), "findings": len(first), "expected_findings": len(expected),
        "same_ids": set(first) == expected, "occurrences": seen,
        "after_sending_again": {"findings": len(second), "occurrences": seen_again},
        "evidence_files": evidence["KeyCount"], "encryption": sorted(encryption)}
    print("pipeline", out["pipeline"], flush=True)

    # One alert at a time: from sending it until the finding can be read.
    times = []
    for n in range(20):
        probe = json.loads(json.dumps(events[0]))
        probe["alert"]["signature"] = f"latency probe {n}"
        key = finding_id(probe["alert"]["signature"], probe["src_ip"], probe["dest_ip"], probe["timestamp"])
        start = time.perf_counter()
        sqs.send_message(QueueUrl=queue, MessageBody=json.dumps(probe))
        while "Item" not in db.get_item(TableName=table, Key={"finding_id": {"S": key}}, ConsistentRead=True):
            if time.perf_counter() - start > 30:
                raise RuntimeError("a finding did not appear within 30 s")
        times.append((time.perf_counter() - start) * 1000)
    times.sort()
    out["alert_sent_until_finding_readable_ms"] = {
        "count": 20, "p50": round(times[9]), "p95": round(times[18]), "max": round(times[-1])}

    (ROOT / "reports" / "aws_run.json").write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(out, indent=2))
    p = out["pipeline"]
    return 0 if p["same_ids"] and p["after_sending_again"]["findings"] == p["findings"] else 1


if __name__ == "__main__":
    for tool in ("nmap", "suricata", "ssh"):
        if not shutil.which(tool):
            raise SystemExit(f"{tool} is not installed")
    raise SystemExit(main())
