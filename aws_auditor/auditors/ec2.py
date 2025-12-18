# This file does the real AWS call, then inspects inbound rules for unsafe exposures
# In the repsonse model, inbound permissions contain IpProtocol, port ranges, and CIDR ranges

from typing import List, Optional
from aws_auditor.models import Finding


class EC2Auditor:
    def __init__(self, ec2_client, region: str):
        self.ec2 = ec2_client
        self.region = region

    def _tcp_port_in_range(self, from_port: int, to_port: int, port: int) -> bool:
        return from_port <= port <= to_port

    def collect_findings(self) -> List[Finding]:
        findings: List[Finding] = []
        resp = self.ec2.describe_security_groups()  # [web:79]

        for sg in resp.get("SecurityGroups", []):
            group_id = sg.get("GroupId", "")
            group_name = sg.get("GroupName", "")

            for perm in sg.get("IpPermissions", []):
                ip_protocol = perm.get("IpProtocol")
                from_port: Optional[int] = perm.get("FromPort")
                to_port: Optional[int] = perm.get("ToPort")

                if ip_protocol != "tcp" or from_port is None or to_port is None:
                    continue

                for r in perm.get("IpRanges", []):
                    if r.get("CidrIp") != "0.0.0.0/0":
                        continue

                    if self._tcp_port_in_range(from_port, to_port, 22):
                        findings.append(
                            Finding(
                                service="ec2",
                                region=self.region,
                                resource_id=group_id,
                                issue_code="EC2_SG_OPEN_SSH",
                                severity="High",
                                description=f"Security group {group_id} ({group_name}) allows SSH (22) from 0.0.0.0/0.",
                                remediation="Restrict SSH to trusted IPs (or remove it and use SSM Session Manager).",
                                evidence={
                                    "group_id": group_id,
                                    "group_name": group_name,
                                    "protocol": ip_protocol,
                                    "from_port": from_port,
                                    "to_port": to_port,
                                    "cidr": "0.0.0.0/0",
                                },
                            )
                        )

                    if self._tcp_port_in_range(from_port, to_port, 3389):
                        findings.append(
                            Finding(
                                service="ec2",
                                region=self.region,
                                resource_id=group_id,
                                issue_code="EC2_SG_OPEN_RDP",
                                severity="High",
                                description=f"Security group {group_id} ({group_name}) allows RDP (3389) from 0.0.0.0/0.",
                                remediation="Restrict RDP to trusted IPs/VPN; avoid exposing 3389 publicly.",
                                evidence={
                                    "group_id": group_id,
                                    "group_name": group_name,
                                    "protocol": ip_protocol,
                                    "from_port": from_port,
                                    "to_port": to_port,
                                    "cidr": "0.0.0.0/0",
                                },
                            )
                        )

        return findings
