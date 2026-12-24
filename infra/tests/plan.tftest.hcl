# Runs without an AWS account.
mock_provider "aws" {
  mock_data "aws_availability_zones" {
    defaults = { names = ["us-east-1a"] }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{}" }
  }
}

variables {
  allowed_cidr = "203.0.113.7/32"
  alert_email  = "alerts@example.com"
}

run "only_one_address_can_reach_the_server" {
  command = plan
  assert {
    condition     = length(aws_security_group.weak_target.ingress) == 3 && alltrue([for r in aws_security_group.weak_target.ingress : r.cidr_blocks == tolist(["203.0.113.7/32"])])
    error_message = "Every port must be limited to allowed_cidr."
  }
  assert {
    condition     = aws_budgets_budget.monthly[0].limit_amount == "10"
    error_message = "The budget must default to 10 USD."
  }
}

run "the_internet_is_refused" {
  command = plan
  variables {
    allowed_cidr = "0.0.0.0/0"
  }
  expect_failures = [var.allowed_cidr]
}
