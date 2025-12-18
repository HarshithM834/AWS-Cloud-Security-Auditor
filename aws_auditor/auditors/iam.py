from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from typing import List, Optional

from botocore.exceptions import ClientError

from aws_auditor.models import Finding


@dataclass(frozen=True)
class IAMAuditorConfig:
    max_key_age_days: int = 90
    flag_never_used: bool = True
    flag_inactive_keys: bool = False  


class IAMAuditor:
    """
    IAM is effectively global, so findings use region="global".
    """
    def __init__(self, iam_client, config: Optional[IAMAuditorConfig] = None):
        self.iam = iam_client
        self.region = "global"
        self.config = config or IAMAuditorConfig()

    def collect_findings(self) -> List[Finding]:
        findings: List[Finding] = []
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(days=self.config.max_key_age_days)

        paginator = self.iam.get_paginator("list_users") 
        for page in paginator.paginate():
            for user in page.get("Users", []):
                username = user["UserName"]

                keys = self.iam.list_access_keys(UserName=username).get("AccessKeyMetadata", [])

                for meta in keys:
                    key_id = meta["AccessKeyId"]
                    status = meta.get("Status", "Unknown")
                    created = meta["CreateDate"]

                    if status != "Active" and not self.config.flag_inactive_keys:
                        continue

                    if created < cutoff and status == "Active":
                        findings.append(
                            Finding(
                                service="iam",
                                region=self.region,
                                resource_id=f"{username}:{key_id}",
                                issue_code="IAM_ACCESS_KEY_OLD",
                                severity="High",
                                description=(
                                    f"IAM user {username} has an active access key older than "
                                    f"{self.config.max_key_age_days} days."
                                ),
                                remediation="Rotate the access key: create a new key, update apps, then delete the old key.",
                                evidence={
                                    "user": username,
                                    "access_key_id": key_id,
                                    "status": status,
                                    "create_date": created.isoformat(),
                                    "max_age_days": self.config.max_key_age_days,
                                },
                            )
                        )

                    if self.config.flag_never_used and status == "Active":
                        try:
                            last_used_resp = self.iam.get_access_key_last_used(AccessKeyId=key_id)
                            last_used = last_used_resp.get("AccessKeyLastUsed", {})
                            last_used_date = last_used.get("LastUsedDate")

                            if not last_used_date:
                                findings.append(
                                    Finding(
                                        service="iam",
                                        region=self.region,
                                        resource_id=f"{username}:{key_id}",
                                        issue_code="IAM_ACCESS_KEY_NEVER_USED",
                                        severity="Medium",
                                        description=f"IAM user {username} has an active access key that has never been used.",
                                        remediation="Delete unused keys; prefer short-lived credentials where possible.",
                                        evidence={
                                            "user": username,
                                            "access_key_id": key_id,
                                            "status": status,
                                            "create_date": created.isoformat(),
                                            "last_used": last_used,
                                        },
                                    )
                                )
                        except ClientError as e:
                            code = e.response.get("Error", {}).get("Code", "Unknown")
                            findings.append(
                                Finding(
                                    service="iam",
                                    region=self.region,
                                    resource_id=f"{username}:{key_id}",
                                    issue_code="IAM_LAST_USED_LOOKUP_FAILED",
                                    severity="Low",
                                    description=f"Could not fetch last-used info for key (error: {code}).",
                                    remediation="Ensure permission iam:GetAccessKeyLastUsed for the auditor user.",
                                    evidence={"user": username, "access_key_id": key_id, "error": str(e)},
                                )
                            )

        return findings
