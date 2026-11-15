"""SQS -> normalizer Lambda -> S3 + DynamoDB findings pipeline.

The Lambda receives Suricata eve.json alert events from SQS, derives a
deterministic finding id (sha256 of signature + source + destination + time
bucket) so repeated alerts collapse, stores the raw alert as evidence in the
encrypted S3 bucket, and upserts the deduplicated finding into DynamoDB.

The same code runs unchanged on AWS and on LocalStack; the endpoint is taken
from AWS_ENDPOINT_URL when LocalStack injects it.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timezone

import boto3

BUCKET_SECONDS = int(os.environ.get("DEDUP_BUCKET_SECONDS", "300"))


def parse_timestamp(value: str) -> datetime:
    """Parse Suricata's `2026-11-15T08:17:15.123456+0000` timestamps."""
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    # Python's fromisoformat accepts +00:00, not +0000, before 3.11 variants.
    text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text)
    return datetime.fromisoformat(text)


def finding_id(signature: str, src_ip: str, dest_ip: str, timestamp: str, bucket_seconds: int = BUCKET_SECONDS) -> str:
    """Deterministic dedup key: signature + src + dst + time bucket."""
    epoch = int(parse_timestamp(timestamp).timestamp())
    bucket = epoch // bucket_seconds
    material = f"{signature}|{src_ip}|{dest_ip}|{bucket}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def normalize_alert(event: dict, bucket_seconds: int = BUCKET_SECONDS) -> dict:
    """Convert one Suricata alert event into a finding record."""
    alert = event.get("alert") or {}
    signature = alert.get("signature") or "unknown"
    ts = event.get("timestamp") or datetime.now(timezone.utc).isoformat()
    epoch = int(parse_timestamp(ts).timestamp())
    bucket_start = datetime.fromtimestamp(
        (epoch // bucket_seconds) * bucket_seconds, tz=timezone.utc
    ).isoformat(timespec="seconds")
    sid = finding_id(signature, event.get("src_ip", "?"), event.get("dest_ip", "?"), ts, bucket_seconds)
    return {
        "finding_id": sid,
        "signature": signature,
        "signature_id": alert.get("signature_id"),
        "severity": str(alert.get("severity", 3)),
        "category": alert.get("category"),
        "src_ip": event.get("src_ip"),
        "src_port": event.get("src_port"),
        "dest_ip": event.get("dest_ip"),
        "dest_port": event.get("dest_port"),
        "proto": event.get("proto"),
        "first_seen": ts,
        "last_seen": ts,
        "ts_bucket": bucket_start,
        "pcap_pointer": os.environ.get(
            "PCAP_POINTER", "s3://vpcsentry-evidence-localstack/evidence/pcaps/attack.pcap"
        ),
        "status": "open",
        "occurrences": 1,
    }


def _clients():
    endpoint = os.environ.get("AWS_ENDPOINT_URL")
    if not endpoint:
        host = os.environ.get("LOCALSTACK_HOSTNAME")
        if host:
            endpoint = f"http://{host}:4566"
    return (
        boto3.client("s3", endpoint_url=endpoint),
        boto3.client("dynamodb", endpoint_url=endpoint),
    )


def handler(event, context):  # noqa: ANN001 - Lambda signature
    bucket = os.environ["EVIDENCE_BUCKET"]
    table = os.environ["FINDINGS_TABLE"]
    prefix = os.environ.get("EVIDENCE_PREFIX", "evidence")
    s3, dynamodb = _clients()

    failures = []
    for record in event.get("Records", []):
        try:
            body = json.loads(record["body"])
            if "event_type" not in body and "Message" in body:
                body = json.loads(body["Message"])
            if body.get("event_type") != "alert":
                continue

            finding = normalize_alert(body)
            s3_key = f"{prefix}/alerts/{finding['finding_id']}.json"
            finding["evidence_s3_key"] = s3_key

            s3.put_object(
                Bucket=bucket,
                Key=s3_key,
                Body=json.dumps(
                    {
                        "finding": finding,
                        "raw_alert": body,
                        "ingested_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    },
                    indent=2,
                ).encode("utf-8"),
                ContentType="application/json",
            )

            # Upsert: same finding_id updates the existing item, so duplicate
            # alerts collapse into one finding with an occurrence counter.
            dynamodb.update_item(
                TableName=table,
                Key={"finding_id": {"S": finding["finding_id"]}},
                UpdateExpression=(
                    "SET signature = :signature, rule_sid = :sid, severity = :severity, "
                    "category = :category, src_ip = :src, src_port = :sport, "
                    "dest_ip = :dst, dest_port = :dport, proto = :proto, "
                    "first_seen = if_not_exists(first_seen, :first), last_seen = :last, "
                    "ts_bucket = :bucket, evidence_s3_key = :key, pcap_pointer = :pcap, "
                    "#status = if_not_exists(#status, :open) "
                    "ADD occurrences :one"
                ),
                ExpressionAttributeNames={"#status": "status"},
                ExpressionAttributeValues={
                    ":signature": {"S": finding["signature"]},
                    ":sid": {"N": str(finding["signature_id"] or 0)},
                    ":severity": {"S": finding["severity"]},
                    ":category": {"S": finding["category"] or "unknown"},
                    ":src": {"S": finding["src_ip"] or "?"},
                    ":sport": {"N": str(finding["src_port"] or 0)},
                    ":dst": {"S": finding["dest_ip"] or "?"},
                    ":dport": {"N": str(finding["dest_port"] or 0)},
                    ":proto": {"S": finding["proto"] or "?"},
                    ":first": {"S": finding["first_seen"]},
                    ":last": {"S": finding["last_seen"]},
                    ":bucket": {"S": finding["ts_bucket"]},
                    ":key": {"S": s3_key},
                    ":pcap": {"S": finding["pcap_pointer"]},
                    ":open": {"S": "open"},
                    ":one": {"N": "1"},
                },
            )
        except Exception as exc:  # noqa: BLE001 - report per-message failures
            print(f"failed to process message {record.get('messageId')}: {exc}")
            failures.append({"itemIdentifier": record.get("messageId")})

    return {"batchItemFailures": failures}
