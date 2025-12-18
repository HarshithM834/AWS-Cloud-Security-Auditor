# This file deals with boo3 and tells boto3 to use the AWS CLI profile and a default region
import argparse

import boto3
from botocore.exceptions import ClientError

from aws_auditor.auditors.ec2 import EC2Auditor
from aws_auditor.auditors.iam import IAMAuditor, IAMAuditorConfig
from aws_auditor.auditors.s3 import S3Auditor
from aws_auditor.reporting import write_json_report


def parse_args():
    p = argparse.ArgumentParser(prog="aws_auditor")
    p.add_argument("--profile", default="HarshithM", help="AWS CLI profile name to use.")
    p.add_argument("--home-region", default="us-east-1", help="Region used to bootstrap region discovery.")
    p.add_argument("--max-key-age-days", type=int, default=90, help="Flag IAM keys older than this age.")
    return p.parse_args()


def get_regions(session, home_region: str):
    ec2_home = session.client("ec2", region_name=home_region)
    resp = ec2_home.describe_regions(AllRegions=True)  # [web:154]
    return [
        r["RegionName"]
        for r in resp.get("Regions", [])
        if r.get("OptInStatus") in ("opt-in-not-required", "opted-in")
    ]



def main():
    args = parse_args()

    session = boto3.Session(profile_name=args.profile, region_name=args.home_region)  # [web:98]

    regions = get_regions(session, args.home_region)

    all_findings = []

    try:
        iam = session.client("iam")
        iam_cfg = IAMAuditorConfig(max_key_age_days=args.max_key_age_days)
        iam_findings = IAMAuditor(iam, iam_cfg).collect_findings()
        all_findings.extend([f.to_dict() for f in iam_findings])
    except ClientError as e:
        all_findings.append(
            {
                "service": "iam",
                "region": "global",
                "resource_id": "",
                "issue_code": "IAM_SCAN_FAILED",
                "severity": "Low",
                "description": f"IAM scan failed: {e.response.get('Error', {}).get('Code', 'Unknown')}",
                "remediation": "Verify IAM permissions (list_users, list_access_keys, get_access_key_last_used).",
                "evidence": {"error": str(e)},
            }
        )

    try:
        s3 = session.client("s3")
        s3_findings = S3Auditor(s3).collect_findings()
        all_findings.extend([f.to_dict() for f in s3_findings])
    except ClientError as e:
        all_findings.append(
            {
                "service": "s3",
                "region": "global",
                "resource_id": "",
                "issue_code": "S3_SCAN_FAILED",
                "severity": "Low",
                "description": f"S3 scan failed: {e.response.get('Error', {}).get('Code', 'Unknown')}",
                "remediation": "Verify S3 permissions for the auditor user.",
                "evidence": {"error": str(e)},
            }
        )

    for region in regions:
        try:
            ec2 = session.client("ec2", region_name=region)
            ec2_findings = EC2Auditor(ec2_client=ec2, region=region).collect_findings()
            all_findings.extend([f.to_dict() for f in ec2_findings])
        except ClientError as e:
            all_findings.append(
                {
                    "service": "ec2",
                    "region": region,
                    "resource_id": "",
                    "issue_code": "REGION_SCAN_FAILED",
                    "severity": "Low",
                    "description": (
                        "Skipped region due to AWS error: "
                        f"{e.response.get('Error', {}).get('Code', 'Unknown')}"
                    ),
                    "remediation": "Enable the region (opt-in) or exclude it from scanning.",
                    "evidence": {"error": str(e)},
                }
            )

    report = {"count": len(all_findings), "findings": all_findings}
    write_json_report(report, "reports/report.json")
    print("Wrote reports/report.json")


if __name__ == "__main__":
    main()
