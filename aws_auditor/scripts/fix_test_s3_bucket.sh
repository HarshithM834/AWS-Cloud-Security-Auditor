#!/usr/bin/env bash
set -euo pipefail

PROFILE="${1:-HarshithM}"
REGION="${2:-us-east-1}"
BUCKET="${3:?Usage: fix_test_s3_bucket.sh <profile> <region> <bucket>}"

echo "[+] Enabling default encryption (SSE-S3 AES256) on $BUCKET"
aws s3api put-bucket-encryption \
  --profile "$PROFILE" \
  --region "$REGION" \
  --bucket "$BUCKET" \
  --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'  # [web:281]

echo "[+] Enabling Public Access Block on $BUCKET"
aws s3api put-public-access-block \
  --profile "$PROFILE" \
  --region "$REGION" \
  --bucket "$BUCKET" \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
