# ---------------------------------------------------------------------------
# Normalizer Lambda + least-privilege execution role.
# ---------------------------------------------------------------------------
resource "aws_cloudwatch_log_group" "normalizer" {
  name              = "/aws/lambda/${var.project}-normalizer"
  retention_in_days = 14
}

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "normalizer" {
  name               = "${var.project}-normalizer-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

# Least privilege: the function can write evidence objects, upsert findings,
# consume its own queue, use the evidence KMS key, and write its own logs.
# No wildcard actions, no wildcard resources.
data "aws_iam_policy_document" "normalizer" {
  statement {
    sid       = "WriteEvidenceObjects"
    effect    = "Allow"
    actions   = ["s3:PutObject", "s3:AbortMultipartUpload"]
    resources = ["${aws_s3_bucket.evidence.arn}/evidence/*"]
  }

  statement {
    sid       = "UpsertFindings"
    effect    = "Allow"
    actions   = ["dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:GetItem"]
    resources = [aws_dynamodb_table.findings.arn]
  }

  statement {
    sid       = "ConsumeAlerts"
    effect    = "Allow"
    actions   = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes", "sqs:ChangeMessageVisibility"]
    resources = [aws_sqs_queue.alerts.arn]
  }

  statement {
    sid       = "UseEvidenceKey"
    effect    = "Allow"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.evidence.arn]
  }

  statement {
    sid       = "WriteOwnLogs"
    effect    = "Allow"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.normalizer.arn}:*"]
  }
}

resource "aws_iam_policy" "normalizer" {
  name        = "${var.project}-normalizer-policy"
  description = "Least-privilege policy for the VPCSentry findings normalizer"
  policy      = data.aws_iam_policy_document.normalizer.json
}

resource "aws_iam_role_policy_attachment" "normalizer" {
  role       = aws_iam_role.normalizer.name
  policy_arn = aws_iam_policy.normalizer.arn
}

resource "aws_lambda_function" "normalizer" {
  function_name    = "${var.project}-normalizer"
  description      = "Normalize Suricata alerts from SQS into deduplicated findings"
  role             = aws_iam_role.normalizer.arn
  runtime          = "python3.11"
  handler          = "normalizer.handler"
  filename         = var.lambda_zip_path
  source_code_hash = filebase64sha256(var.lambda_zip_path)
  timeout          = 30
  memory_size      = 256

  environment {
    variables = {
      EVIDENCE_BUCKET = aws_s3_bucket.evidence.id
      FINDINGS_TABLE  = aws_dynamodb_table.findings.name
      EVIDENCE_PREFIX = "evidence"
      PCAP_POINTER    = "s3://${aws_s3_bucket.evidence.id}/evidence/pcaps/attack.pcap"
    }
  }

  depends_on = [
    aws_iam_role_policy_attachment.normalizer,
    aws_cloudwatch_log_group.normalizer,
  ]

  tags = { Name = "${var.project}-normalizer" }
}

resource "aws_lambda_event_source_mapping" "alerts" {
  event_source_arn = aws_sqs_queue.alerts.arn
  function_name    = aws_lambda_function.normalizer.arn
  batch_size       = 10
  enabled          = true
}
