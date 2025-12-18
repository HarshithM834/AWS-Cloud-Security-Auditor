#!/usr/bin/env bash
set -euo pipefail

PROFILE="${1:-HarshithM}"
REGION="${2:-us-east-1}"
BUCKET="${3:?Usage: cleanup_test_s3_bucket.sh <profile> <region> <bucket>}"

echo "[+] Removing all objects (if any) and deleting bucket $BUCKET"
aws s3 rm "s3://$BUCKET" --profile "$PROFILE" --region "$REGION" --recursive || true
aws s3api delete-bucket --profile "$PROFILE" --region "$REGION" --bucket "$BUCKET"
echo "[+] Deleted."
