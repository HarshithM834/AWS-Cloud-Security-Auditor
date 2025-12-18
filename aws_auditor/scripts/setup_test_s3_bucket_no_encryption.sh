#!/usr/bin/env bash
set -euo pipefail

PROFILE="${1:-HarshithM}"
REGION="${2:-us-east-1}"
RAND="$(date +%s)"
BUCKET="cloudsecurity-auditor-test-${RAND}"

echo "[+] Creating bucket: $BUCKET"

aws s3api create-bucket \
  --profile "$PROFILE" \
  --region "$REGION" \
  --bucket "$BUCKET"

echo "[+] Created: $BUCKET"
echo "[+] Intentionally NOT setting default encryption yet."
echo "[+] Save bucket name for fix/cleanup: $BUCKET"
