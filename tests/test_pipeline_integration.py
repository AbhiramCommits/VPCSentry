"""End-to-end pipeline test against LocalStack.

Skipped gracefully when LocalStack is not running or the pipeline has not been
deployed (run `make pipeline` first).
"""
from __future__ import annotations

import json
import os
import time
import urllib.request
import uuid
from datetime import datetime, timezone

import boto3
import pytest
from botocore.exceptions import ClientError

ENDPOINT = os.environ.get("LOCALSTACK_ENDPOINT", "http://localhost:4566")
REGION = "us-east-1"
QUEUE = "vpcsentry-alerts"
TABLE = "vpcsentry-findings"
BUCKET = "vpcsentry-evidence-localstack"


def _localstack_ready() -> bool:
    try:
        with urllib.request.urlopen(f"{ENDPOINT}/_localstack/health", timeout=2) as response:
            return response.status == 200
    except Exception:  # noqa: BLE001 - any failure means "not available"
        return False


def _client(name: str):
    return boto3.client(
        name,
        endpoint_url=ENDPOINT,
        region_name=REGION,
        aws_access_key_id="test",
        aws_secret_access_key="test",
    )


def test_pipeline_deduplicates_end_to_end():
    if not _localstack_ready():
        pytest.skip("LocalStack is not running on " + ENDPOINT)

    sqs = _client("sqs")
    dynamodb = _client("dynamodb")
    s3 = _client("s3")
    try:
        queue_url = sqs.get_queue_url(QueueName=QUEUE)["QueueUrl"]
        dynamodb.describe_table(TableName=TABLE)
    except ClientError:
        pytest.skip("pipeline resources not deployed; run `make pipeline`")

    unique = uuid.uuid4().hex
    signature = f"VPCSentry pytest integration {unique}"
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")
    event = {
        "timestamp": timestamp,
        "event_type": "alert",
        "src_ip": "198.51.100.10",
        "src_port": 40000,
        "dest_ip": "203.0.113.10",
        "dest_port": 8443,
        "proto": "TCP",
        "alert": {
            "signature_id": 999999,
            "signature": signature,
            "category": "pytest",
            "severity": 3,
        },
    }

    from pipeline.normalizer import finding_id

    expected_id = finding_id(signature, "198.51.100.10", "203.0.113.10", timestamp)

    # Publish the same alert twice: the two SQS messages must collapse into a
    # single DynamoDB item with occurrences == 2.
    for _ in range(2):
        sqs.send_message(QueueUrl=queue_url, MessageBody=json.dumps(event))

    item = None
    deadline = time.time() + 180
    while time.time() < deadline:
        item = dynamodb.get_item(
            TableName=TABLE, Key={"finding_id": {"S": expected_id}}
        ).get("Item")
        if item and int(item.get("occurrences", {}).get("N", "0")) >= 2:
            break
        time.sleep(3)

    assert item is not None, "Lambda did not write the finding to DynamoDB"
    assert item["signature"]["S"] == signature
    assert item["src_ip"]["S"] == "198.51.100.10"
    assert int(item["occurrences"]["N"]) == 2, "duplicate alerts were not collapsed"

    key = item["evidence_s3_key"]["S"]
    assert s3.head_object(Bucket=BUCKET, Key=key)["ContentLength"] > 0

    # Clean up only the synthetic test finding created by this test.
    dynamodb.delete_item(TableName=TABLE, Key={"finding_id": {"S": expected_id}})
    s3.delete_object(Bucket=BUCKET, Key=key)
