# ---------------------------------------------------------------------------
# Evidence storage: encrypted, private S3 bucket.
# This is the *remediated* side of the lab: raw alerts and pcap pointers land
# here, encrypted with a customer-managed KMS key and blocked from public
# access.
# ---------------------------------------------------------------------------
resource "aws_kms_key" "evidence" {
  description             = "${var.project} evidence encryption key"
  deletion_window_in_days = 7
  enable_key_rotation     = true

  tags = { Name = "${var.project}-evidence-key" }
}

resource "aws_kms_alias" "evidence" {
  name          = "alias/${var.project}-evidence"
  target_key_id = aws_kms_key.evidence.key_id
}

resource "aws_s3_bucket" "evidence" {
  bucket        = "${var.project}-evidence-${data.aws_caller_identity.current.account_id}"
  force_destroy = true

  tags = { Name = "${var.project}-evidence" }
}

resource "aws_s3_bucket_versioning" "evidence" {
  bucket = aws_s3_bucket.evidence.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.evidence.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "evidence" {
  bucket = aws_s3_bucket.evidence.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Defence in depth: reject any request that is not TLS.
data "aws_iam_policy_document" "evidence_bucket" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.evidence.arn, "${aws_s3_bucket.evidence.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  policy = data.aws_iam_policy_document.evidence_bucket.json
}

# ---------------------------------------------------------------------------
# Findings table: deduplicated findings keyed by deterministic finding_id.
# ---------------------------------------------------------------------------
resource "aws_dynamodb_table" "findings" {
  name         = var.findings_table_name
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "finding_id"

  attribute {
    name = "finding_id"
    type = "S"
  }

  attribute {
    name = "severity"
    type = "S"
  }

  # Operational query pattern: "show me all high findings".
  global_secondary_index {
    name            = "severity-index"
    hash_key        = "severity"
    projection_type = "ALL"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }

  tags = { Name = "${var.project}-findings" }
}

# ---------------------------------------------------------------------------
# Alert queue consumed by the normalizer Lambda.
# ---------------------------------------------------------------------------
resource "aws_sqs_queue" "alerts_dlq" {
  name                      = "${var.project}-alerts-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
}

resource "aws_sqs_queue" "alerts" {
  name                       = var.findings_queue_name
  message_retention_seconds  = 345600
  visibility_timeout_seconds = 60
  sqs_managed_sse_enabled    = true

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.alerts_dlq.arn
    maxReceiveCount     = 5
  })
}
