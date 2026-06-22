"""
generate_mock_findings.py — Generates mock AWS Config compliance findings for local testing.
"""
import json
import os
import datetime

MOCK_FINDINGS = [
    {
        "config_rule": "restricted-ssh",
        "resource_id": "sg-0abc123def456",
        "resource_type": "AWS::EC2::SecurityGroup",
        "compliance_type": "NON_COMPLIANT",
        "annotation": "Security group allows unrestricted SSH access on port 22"
    },
    {
        "config_rule": "s3-bucket-public-read-prohibited",
        "resource_id": "your-org-siem-logs-bucket",
        "resource_type": "AWS::S3::Bucket",
        "compliance_type": "NON_COMPLIANT",
        "annotation": "S3 bucket allows public read access"
    },
    {
        "config_rule": "mfa-enabled-for-iam-console-access",
        "resource_id": "DENYLIST_ENTRY_27",
        "resource_type": "AWS::IAM::User",
        "compliance_type": "NON_COMPLIANT",
        "annotation": "IAM user does not have MFA enabled for console access"
    }
]

OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "../db")

def generate():
    timestamp = datetime.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    output_path = os.path.join(OUTPUT_DIR, f"mock_findings_{timestamp}.json")
    with open(output_path, "w") as f:
        json.dump(MOCK_FINDINGS, f, indent=2)
    print(f"[MOCK] Written: {output_path}")
    return MOCK_FINDINGS

if __name__ == "__main__":
    generate()
