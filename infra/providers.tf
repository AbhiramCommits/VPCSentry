terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.40, < 6.0"
    }
  }
}

# The same configuration targets real AWS or LocalStack. With
# use_localstack=true every service endpoint is pointed at LocalStack and
# dummy credentials are supplied; with the default (false) the provider uses
# the normal AWS credential chain and public endpoints.
provider "aws" {
  region = var.aws_region

  access_key = var.use_localstack ? "test" : null
  secret_key = var.use_localstack ? "test" : null

  skip_credentials_validation = var.use_localstack
  skip_metadata_api_check     = var.use_localstack
  skip_requesting_account_id  = var.use_localstack
  s3_use_path_style           = var.use_localstack

  dynamic "endpoints" {
    for_each = var.use_localstack ? [1] : []
    content {
      ec2            = var.localstack_endpoint
      iam            = var.localstack_endpoint
      kms            = var.localstack_endpoint
      lambda         = var.localstack_endpoint
      logs           = var.localstack_endpoint
      s3             = var.localstack_endpoint
      sqs            = var.localstack_endpoint
      dynamodb       = var.localstack_endpoint
      sts            = var.localstack_endpoint
    }
  }

  default_tags {
    tags = {
      Project     = var.project
      Environment = var.environment
      ManagedBy   = "terraform"
      Lab         = "true"
    }
  }
}
