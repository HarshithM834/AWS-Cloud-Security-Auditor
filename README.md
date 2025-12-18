# AWS Cloud Security Auditor

This tool scans your AWS account for common security misconfigurations and generates a structured JSON report. It performs checks similar to a mini-CSPM (Cloud Security Posture Management) tool.

## Features

The auditor checks for the following high-risk misconfigurations:

*   **EC2**: Detects Security Groups exposing sensitive ports (SSH 22, RDP 3389) to the entire internet (`0.0.0.0/0`).
*   **S3**: Identifies buckets missing default server-side encryption and checks for weak "Public Access Block" settings.
*   **IAM**: Flags IAM User access keys that are old (default > 90 days) or have never been used.

## Prerequisites

*   Python 3.8+
*   AWS Credentials configured (e.g., via `aws configure` or environment variables).

## Installation

1.  Clone the repository.
2.  Install dependencies:

    ```bash
    pip install -r requirements.txt
    ```

## Usage

Run the auditor as a module:

```bash
python -m aws_auditor
```

### Options

*   `--profile`: Specify the AWS CLI profile to use (default: `HarshithM`).
*   `--home-region`: Specify the region to use for bootstrapping (default: `us-east-1`).
*   `--max-key-age-days`: Set the threshold for flagging old IAM keys (default: `90`).

**Example:**

```bash
python -m aws_auditor --profile my-profile --max-key-age-days 30
```

## Report

The tool writes a report to `reports/report.json` containing findings with:
*   **Severity**: High, Medium, Low.
*   **Description**: Details of the misconfiguration.
*   **Remediation**: Guidance on how to fix the issue.
*   **Evidence**: Technical details (e.g., specific ports, key IDs).
