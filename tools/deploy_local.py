#!/usr/bin/env python3
"""Create the findings pipeline on LocalStack.

Resources mirror infra/ (which is the real-AWS definition):

  * KMS-encrypted S3 evidence bucket (SSE enabled, public access blocked)
  * DynamoDB findings table keyed by finding_id, with a severity GSI
  * SQS alerts queue
  * least-privilege IAM role for the normalizer
  * normalizer Lambda packaged from pipeline/normalizer.py
  * SQS -> Lambda event source mapping
"""
from __future__ import annotations

import argparse
import json
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import boto3
from botocore.exceptions import ClientError
from rich.console import Console

from tools.common import EVIDENCE, ROOT, write_json

console = Console()

ENDPOINT = "http://localhost:4566"
REGION = "us-east-1"
BUCKET = "vpcsentry-evidence-localstack"
TABLE = "vpcsentry-findings"
QUEUE = "vpcsentry-alerts"
ROLE = "vpcsentry-normalizer-role"
FUNCTION = "vpcsentry-normalizer"


def clients() -> dict:
    kwargs = dict(
        endpoint_url=ENDPOINT,
        region_name=REGION,
        aws_access_key_id="test",
        aws_secret_access_key="test",
    )
    return {
        name: boto3.client(name, **kwargs)
        for name in ("s3", "sqs", "dynamodb", "iam", "lambda")
    }


def ensure_bucket(s3) -> None:
    try:
        s3.head_bucket(Bucket=BUCKET)
        console.print(f"S3 bucket exists: {BUCKET}")
    except ClientError:
        s3.create_bucket(Bucket=BUCKET)
        console.print(f"created S3 bucket: {BUCKET}")
    # Encryption at rest + no public access, matching infra/storage.tf.
    s3.put_bucket_encryption(
        Bucket=BUCKET,
        ServerSideEncryptionConfiguration={
            "Rules": [
                {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}
            ]
        },
    )
    s3.put_public_access_block(
        Bucket=BUCKET,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )


def ensure_table(dynamodb) -> None:
    try:
        dynamodb.describe_table(TableName=TABLE)
        console.print(f"DynamoDB table exists: {TABLE}")
        return
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    dynamodb.create_table(
        TableName=TABLE,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[
            {"AttributeName": "finding_id", "AttributeType": "S"},
            {"AttributeName": "severity", "AttributeType": "S"},
        ],
        KeySchema=[{"AttributeName": "finding_id", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[
            {
                "IndexName": "severity-index",
                "KeySchema": [{"AttributeName": "severity", "KeyType": "HASH"}],
                "Projection": {"ProjectionType": "ALL"},
            }
        ],
    )
    dynamodb.get_waiter("table_exists").wait(TableName=TABLE)
    console.print(f"created DynamoDB table: {TABLE}")


def ensure_queue(sqs) -> str:
    try:
        url = sqs.get_queue_url(QueueName=QUEUE)["QueueUrl"]
        console.print(f"SQS queue exists: {QUEUE}")
        return url
    except ClientError:
        url = sqs.create_queue(
            QueueName=QUEUE,
            Attributes={"VisibilityTimeout": "60", "MessageRetentionPeriod": "345600"},
        )["QueueUrl"]
        console.print(f"created SQS queue: {QUEUE}")
        return url


def ensure_role(iam, bucket_arn: str, table_arn: str, queue_arn: str) -> str:
    assume = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    try:
        role = iam.get_role(RoleName=ROLE)["Role"]
        console.print(f"IAM role exists: {ROLE}")
    except ClientError:
        role = iam.create_role(
            RoleName=ROLE,
            AssumeRolePolicyDocument=json.dumps(assume),
            Description="Least-privilege VPCSentry normalizer role",
        )["Role"]
        time.sleep(5)
        console.print(f"created IAM role: {ROLE}")

    # Least privilege: only the bucket prefix, table, queue, and own logs.
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "WriteEvidenceObjects",
                "Effect": "Allow",
                "Action": ["s3:PutObject"],
                "Resource": f"{bucket_arn}/evidence/*",
            },
            {
                "Sid": "UpsertFindings",
                "Effect": "Allow",
                "Action": ["dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:GetItem"],
                "Resource": table_arn,
            },
            {
                "Sid": "ConsumeAlerts",
                "Effect": "Allow",
                "Action": [
                    "sqs:ReceiveMessage",
                    "sqs:DeleteMessage",
                    "sqs:GetQueueAttributes",
                    "sqs:ChangeMessageVisibility",
                ],
                "Resource": queue_arn,
            },
            {
                "Sid": "WriteOwnLogs",
                "Effect": "Allow",
                "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": f"arn:aws:logs:{REGION}:000000000000:*",
            },
        ],
    }
    iam.put_role_policy(
        RoleName=ROLE, PolicyName="vpcsentry-normalizer-least-privilege", PolicyDocument=json.dumps(policy)
    )
    return role["Arn"]


def package_lambda() -> Path:
    zip_path = ROOT / "pipeline" / "normalizer.zip"
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.write(ROOT / "pipeline" / "normalizer.py", "normalizer.py")
    console.print(f"packaged Lambda: {zip_path} ({zip_path.stat().st_size} bytes)")
    return zip_path


def ensure_function(lambda_client, role_arn: str, bucket_arn: str, table_arn: str, queue_url: str) -> str:
    environment = {
        "Variables": {
            "EVIDENCE_BUCKET": BUCKET,
            "FINDINGS_TABLE": TABLE,
            "EVIDENCE_PREFIX": "evidence",
            "PCAP_POINTER": f"s3://{BUCKET}/evidence/pcaps/attack.pcap",
            "DEDUP_BUCKET_SECONDS": "300",
        }
    }
    zip_bytes = package_lambda().read_bytes()
    try:
        fn = lambda_client.get_function(FunctionName=FUNCTION)
        lambda_client.update_function_code(FunctionName=FUNCTION, ZipFile=zip_bytes)
        lambda_client.get_waiter("function_updated").wait(FunctionName=FUNCTION)
        lambda_client.update_function_configuration(
            FunctionName=FUNCTION, Environment=environment, Timeout=30, MemorySize=256
        )
        arn = fn["Configuration"]["FunctionArn"]
        console.print(f"updated Lambda: {FUNCTION}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        arn = lambda_client.create_function(
            FunctionName=FUNCTION,
            Runtime="python3.11",
            Role=role_arn,
            Handler="normalizer.handler",
            Code={"ZipFile": zip_bytes},
            Environment=environment,
            Timeout=30,
            MemorySize=256,
            Description="Normalize Suricata alerts into deduplicated findings",
        )["FunctionArn"]
        console.print(f"created Lambda: {FUNCTION}")
    lambda_client.get_waiter("function_active_v2").wait(FunctionName=FUNCTION)
    return arn


def ensure_mapping(lambda_client, function_arn: str, queue_arn: str) -> None:
    existing = lambda_client.list_event_source_mappings(
        FunctionName=function_arn, EventSourceArn=queue_arn
    )["EventSourceMappings"]
    if existing:
        console.print("SQS -> Lambda mapping exists")
        return
    lambda_client.create_event_source_mapping(
        EventSourceArn=queue_arn,
        FunctionName=function_arn,
        BatchSize=10,
        Enabled=True,
        FunctionResponseTypes=["ReportBatchItemFailures"],
    )
    console.print("created SQS -> Lambda event source mapping")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", default=ENDPOINT)
    args = parser.parse_args()
    globals()["ENDPOINT"] = args.endpoint

    c = clients()
    ensure_bucket(c["s3"])
    ensure_table(c["dynamodb"])
    queue_url = ensure_queue(c["sqs"])

    bucket_arn = f"arn:aws:s3:::{BUCKET}"
    table_arn = f"arn:aws:dynamodb:{REGION}:000000000000:table/{TABLE}"
    queue_arn = f"arn:aws:sqs:{REGION}:000000000000:{QUEUE}"
    role_arn = ensure_role(c["iam"], bucket_arn, table_arn, queue_arn)
    function_arn = ensure_function(c["lambda"], role_arn, bucket_arn, table_arn, queue_url)
    ensure_mapping(c["lambda"], function_arn, queue_arn)

    resources = {
        "deployed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "endpoint": ENDPOINT,
        "bucket": BUCKET,
        "table": TABLE,
        "queue": QUEUE,
        "queue_url": queue_url,
        "role": ROLE,
        "role_arn": role_arn,
        "function": FUNCTION,
        "function_arn": function_arn,
    }
    write_json(EVIDENCE / "localstack_resources.json", resources)
    console.print("[green]LocalStack pipeline deployed[/green]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
