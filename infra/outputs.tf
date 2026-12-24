output "vpc_id" {
  description = "Lab VPC id."
  value       = aws_vpc.lab.id
}

output "public_subnet_id" {
  description = "Public subnet hosting the weak workload."
  value       = aws_subnet.public.id
}

output "weak_target_instance_id" {
  description = "EC2 instance running the weak nginx workload."
  value       = aws_instance.weak_target.id
}

output "weak_target_public_ip" {
  description = "Public IP of the weak workload (assessment target)."
  value       = aws_instance.weak_target.public_ip
}

output "security_group_id" {
  description = "Security group of the vulnerable server."
  value       = aws_security_group.weak_target.id
}

output "evidence_bucket" {
  description = "KMS-encrypted S3 bucket for raw evidence."
  value       = aws_s3_bucket.evidence.id
}

output "findings_table" {
  description = "DynamoDB findings table name."
  value       = aws_dynamodb_table.findings.name
}

output "alerts_queue_url" {
  description = "SQS queue feeding the normalizer Lambda."
  value       = aws_sqs_queue.alerts.url
}

output "normalizer_lambda_name" {
  description = "Findings normalizer function name."
  value       = aws_lambda_function.normalizer.function_name
}

output "normalizer_role_arn" {
  description = "Least-privilege Lambda execution role."
  value       = aws_iam_role.normalizer.arn
}
