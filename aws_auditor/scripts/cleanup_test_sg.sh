#!usr/bin/env bash

set -euo pipefail

PROFILE = "{1: -HarshithM}"
REGION = "{2: -useast-1}"
SG_ID = "{3: ?Usage: cleanup_test_sg.sh <profile> <region> <sg-id>}"

echo "[+] Deleting SG $SG_ID in $REGION"
aws ec2 delete-security-group --profile "$PROFILE" --region "$REGION" --group-id "$SG_ID"

echo "[+] Deleted"
