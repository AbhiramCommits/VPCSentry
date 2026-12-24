#!/usr/bin/env bash
# Create the lab in the AWS account you are signed in to. Terraform asks first.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
: "${ALERT_EMAIL:?set the address for budget alerts}"
: "${ALLOWED_CIDR:?set your own public address, for example 203.0.113.7/32}"
make package
terraform -chdir=infra init -input=false
terraform -chdir=infra apply -var "alert_email=$ALERT_EMAIL" -var "allowed_cidr=$ALLOWED_CIDR" "$@"
