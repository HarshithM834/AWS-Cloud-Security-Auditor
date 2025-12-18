#!/usr/bin/env bash
set -euo pipefail

PROFILE = "${1:-HarshithM}"
REGION = "${2: -us-east-1}"
GROUP_NAME = "cloudsecurity-auditor-test-ssh-world"
DESC = "Intentiionally insecure SG for CloudSecurity auditor testing and deleting afterwards"

echo "[+] Using profile = $PROFILE region = $REGION"

SG_ID = "$(aws ec2 create-security-group \ --profile "$PROFILE" \ --region "$REGION" \ --group-name "$GROUP_NAME" \ --description "$DESC" \ --query 'GroupID' \ --output text)"

echo "[+] Created SG: $SG_ID"

aws ec2 authorize-security-group-ingross \ --profile "$PROFILE" \ --region "$REGION" \ --group-id "$SG_ID" \ --protocol tcp \ --port 22 \ cidr 0.0.0.0/0

echo "[x] Added Inbound SSH 22 from 0.0.0.0/0"
echo "[+] Save this SG_ID for cleanup: $SG_ID"