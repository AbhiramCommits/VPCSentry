#!/usr/bin/env bash
# Delete everything scripts/aws_up.sh created, then list what is still tagged.
# AWS keeps the encryption key for its waiting period before deleting it.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
terraform -chdir=infra destroy -var alert_email=unused@example.com -var allowed_cidr=203.0.113.7/32 "$@"
aws resourcegroupstaggingapi get-resources --tag-filters Key=Project,Values=vpcsentry \
  --query 'ResourceTagMappingList[].ResourceARN' --output text
