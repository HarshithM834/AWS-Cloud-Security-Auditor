from typing import List
from botocore.exceptions import ClientError
from aws_auditor.models import Finding


class S3Auditor:
    """
    S3 is a global service namespace, so list_buckets is not region-scoped.
    We'll store region as 'global' for findings in v1.
    """
    def __init__(self, s3_client):
        self.s3 = s3_client
        self.region = "global"

    def collect_findings(self) -> List[Finding]:
        findings: List[Finding] = []

        resp = self.s3.list_buckets()
        for b in resp.get("Buckets", []):
            name = b["Name"]

            # Check 1: Default bucket encryption exists.
            try:
                enc = self.s3.get_bucket_encryption(Bucket=name)  # [web:83]
                rules = enc.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
                if not rules:
                    findings.append(
                        Finding(
                            service="s3",
                            region=self.region,
                            resource_id=name,
                            issue_code="S3_NO_DEFAULT_ENCRYPTION",
                            severity="High",
                            description=f"S3 bucket {name} has no default encryption rules.",
                            remediation="Enable default encryption (SSE-S3 or SSE-KMS) on the bucket.",
                            evidence={"bucket": name, "rules": rules},
                        )
                    )
            except ClientError as e:
                code = e.response.get("Error", {}).get("Code", "Unknown")
                # Many accounts will throw an error if encryption isn't configured.
                # Treat that as "missing encryption" in v1.
                findings.append(
                    Finding(
                        service="s3",
                        region=self.region,
                        resource_id=name,
                        issue_code="S3_NO_DEFAULT_ENCRYPTION",
                        severity="High",
                        description=f"S3 bucket {name} missing default encryption (error: {code}).",
                        remediation="Enable default encryption (SSE-S3 or SSE-KMS) on the bucket.",
                        evidence={"bucket": name, "error_code": code},
                    )
                )

            # Check 2: Public Access Block should be fully enabled.
            try:
                pab = self.s3.get_public_access_block(Bucket=name)  # [web:276]
                cfg = pab.get("PublicAccessBlockConfiguration", {})
                expected = {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                }
                missing = {k: cfg.get(k) for k in expected if cfg.get(k) != expected[k]}
                if missing:
                    findings.append(
                        Finding(
                            service="s3",
                            region=self.region,
                            resource_id=name,
                            issue_code="S3_PUBLIC_ACCESS_BLOCK_WEAK",
                            severity="Medium",
                            description=f"S3 bucket {name} does not have full Public Access Block enabled.",
                            remediation="Enable all four PublicAccessBlock settings on the bucket.",
                            evidence={"bucket": name, "current": cfg, "expected": expected},
                        )
                    )
            except ClientError as e:
                code = e.response.get("Error", {}).get("Code", "Unknown")
                # If there's no config at all, treat it as weak.
                findings.append(
                    Finding(
                        service="s3",
                        region=self.region,
                        resource_id=name,
                        issue_code="S3_PUBLIC_ACCESS_BLOCK_MISSING",
                        severity="Medium",
                        description=f"S3 bucket {name} has no Public Access Block configuration (error: {code}).",
                        remediation="Enable PublicAccessBlock with all settings true.",
                        evidence={"bucket": name, "error_code": code},
                    )
                )

        return findings
