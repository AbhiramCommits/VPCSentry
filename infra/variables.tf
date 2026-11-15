variable "aws_region" {
  description = "AWS region for the real deployment."
  type        = string
  default     = "us-east-1"
}

variable "project" {
  description = "Project prefix used in resource names."
  type        = string
  default     = "vpcsentry"

  validation {
    condition     = can(regex("^[a-z0-9-]{3,20}$", var.project))
    error_message = "project must be 3-20 lowercase alphanumeric or hyphen characters."
  }
}

variable "environment" {
  description = "Deployment environment tag."
  type        = string
  default     = "lab"
}

variable "vpc_cidr" {
  description = "CIDR block for the lab VPC."
  type        = string
  default     = "10.42.0.0/16"
}

variable "public_subnet_cidr" {
  description = "CIDR block for the public subnet that hosts the weak workload."
  type        = string
  default     = "10.42.10.0/24"
}

variable "instance_type" {
  description = "EC2 instance type for the weak workload."
  type        = string
  default     = "t3.micro"
}

variable "key_name" {
  description = "Optional existing EC2 key pair for SSH. Empty means no key pair is attached."
  type        = string
  default     = ""
}

variable "lambda_zip_path" {
  description = "Lambda deployment package built from pipeline/."
  type        = string
  default     = "../pipeline/normalizer.zip"
}

variable "findings_table_name" {
  description = "DynamoDB findings table name."
  type        = string
  default     = "vpcsentry-findings"
}

variable "findings_queue_name" {
  description = "SQS queue that carries Suricata alerts into the normalizer Lambda."
  type        = string
  default     = "vpcsentry-alerts"
}

variable "use_localstack" {
  description = "Point every provider endpoint at LocalStack instead of real AWS."
  type        = bool
  default     = false
}

variable "localstack_endpoint" {
  description = "LocalStack edge endpoint used when use_localstack is true."
  type        = string
  default     = "http://localhost:4566"
}
