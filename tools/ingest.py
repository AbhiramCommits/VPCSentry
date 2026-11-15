#!/usr/bin/env python3
"""Publish Suricata alerts from detection/eve.json to the LocalStack SQS queue."""
from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import boto3
from botocore.exceptions import ClientError
from rich.console import Console

from pipeline.normalizer import finding_id
from tools.common import DETECTION, EVIDENCE, write_json

console = Console()
ENDPOINT = "http://localhost:4566"
REGION = "us-east-1"
QUEUE = "vpcsentry-alerts"


def sqs_client(endpoint: str):
    return boto3.client(
        "sqs",
        endpoint_url=endpoint,
        region_name=REGION,
        aws_access_key_id="test",
        aws_secret_access_key="test",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--eve", default=str(DETECTION / "eve.json"))
    parser.add_argument("--endpoint", default=ENDPOINT)
    parser.add_argument("--queue", default=QUEUE)
    args = parser.parse_args()

    os.environ.setdefault("AWS_ACCESS_KEY_ID", "test")
    os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "test")
    os.environ.setdefault("AWS_DEFAULT_REGION", REGION)

    eve = Path(args.eve)
    if not eve.exists():
        console.print(f"[red]missing {eve}; run `make detect` first[/red]")
        return 1

    alerts = []
    for line in eve.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        if event.get("event_type") == "alert":
            alerts.append(event)
    if not alerts:
        console.print("[red]no alert events in eve.json[/red]")
        return 1

    sqs = sqs_client(args.endpoint)
    try:
        queue_url = sqs.get_queue_url(QueueName=args.queue)["QueueUrl"]
    except ClientError:
        console.print("[red]queue not found; run tools/deploy_local.py first[/red]")
        return 1

    published = 0
    for start in range(0, len(alerts), 10):
        batch = alerts[start : start + 10]
        entries = [
            {"Id": str(i), "MessageBody": json.dumps(alert)}
            for i, alert in enumerate(batch)
        ]
        response = sqs.send_message_batch(QueueUrl=queue_url, Entries=entries)
        published += len(response.get("Successful", []))
        for failure in response.get("Failed", []):
            console.print(f"[red]failed to publish: {failure}[/red]")

    unique_ids = {
        finding_id(
            a["alert"]["signature"], a.get("src_ip", "?"), a.get("dest_ip", "?"), a["timestamp"]
        )
        for a in alerts
    }
    summary = {
        "ingested_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "alerts_published": published,
        "unique_finding_ids": len(unique_ids),
        "duplicates_expected": published - len(unique_ids),
        "queue_url": queue_url,
    }
    write_json(EVIDENCE / "ingest_summary.json", summary)
    console.print(
        f"[green]published {published} alerts; {len(unique_ids)} unique finding ids "
        f"({published - len(unique_ids)} duplicates collapse)[/green]"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
