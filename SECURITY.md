# Security Policy — GRC P2 Compliance Monitor

## Supported Versions

| Version | Supported |
|---|---|
| 1.x (current) | ✅ Active |

---

## Reporting a Vulnerability

If you discover a security vulnerability in this project, please follow responsible disclosure practices:

1. **Do not open a public GitHub issue** for security vulnerabilities
2. Email the maintainer directly at the address listed on [ReneeBuilds.com](https://reneebuilds.com)
3. Include the following in your report:
   - Description of the vulnerability
   - Steps to reproduce
   - Potential impact assessment
   - Suggested remediation (if known)

You will receive a response within **72 hours**. If the vulnerability is confirmed, a fix will be prioritized and a patched release issued. You will be credited in the CHANGELOG unless you request otherwise.

---

## Security Controls

| Control | Implementation |
|---|---|
| No secrets in source control | `.env` gitignored; `.env.example` contains placeholder values only |
| IAM least privilege | `GRCPlatformPolicy` v2 scoped to required actions per service; Lambda role ARN resource-scoped in `GRCP2IAMPassRole`; Lambda execution role's S3 access scoped via `compliance-monitor-lambda-s3-scoped` (see Resolved Limitations below) |
| Prompt injection protection | `_sanitize_input()` strips five injection pattern classes before Bedrock invocation |
| XML context isolation | `<compliance_context>` delimiter blocks raw Config payloads from escaping into prompt instruction context |
| Output validation | `_parse_recommendation()` with regex anchoring on field names prevents false-positive risk ratings |
| PII blocking | Bedrock Guardrail (PII-only scope) applied on every `invoke_model` call via `guardrailIdentifier`/`guardrailVersion` |
| Lambda resource policy | EventBridge invoke permission scoped to `org-compliance-drift` rule ARN via `ArnLike` condition |
| Immutable evidence | SQLite `compliance_findings` table uses append-only `INSERT`; no `UPDATE` or `DELETE` in codebase |
| Idempotent pipeline runs | `INSERT OR REPLACE` on `run_id` prevents duplicate run records from cron overlap window |
| Local-first architecture | No internet-exposed endpoints; Flask runs on LAN only (port 5002) |
| Account ID scrubbed | AWS account identifier removed from all Python source files, the packaged `lambda/ingestor.zip` build artifact, and git history (see CHANGELOG); visible only in `.env` (gitignored) |

---

## Known Limitations

- **Flask runs without authentication** — the dashboard is intended for single-operator use on a private LAN. A production deployment should add authentication (e.g., AWS Cognito, API Gateway + IAM) before exposing the endpoint beyond localhost.
- **SQLite is not multi-instance safe** — concurrent Flask workers or cron runs would cause write contention on `compliance_findings.db`. A production deployment should migrate to Amazon RDS or DynamoDB.
- **`BedrockInference` uses wildcard resource** — `GRCPlatformPolicy` grants `bedrock:InvokeModel` on `Resource: *`. A production deployment should scope to the specific model ARN.
- **Self-signed VM environment** — this project runs in a lab VM context. A production deployment should use properly issued certificates and hardened OS configuration.
- **AWS Config not enabled in lab account** — the EventBridge → Lambda pipeline is validated via direct Lambda invocation with a mock event payload. Live Config rule triggers require AWS Config to be enabled with rules deployed in the target account.

---

## Resolved Limitations

- **Lambda execution role's `AmazonS3FullAccess` (resolved 2026-09-05)** — the role attached the AWS-managed `AmazonS3FullAccess` policy (account-wide S3) when the Lambda's actual code only performs `s3:PutObject` against `org-siem-logs-<account-id>`, identified during a cross-project audit as the real privilege-amplification path behind `GRCPlatformPolicy`'s scoped `iam:PassRole`/`CreateRole`/`AttachRolePolicy` statement (`GRCP2IAMPassRole`) — pass the role to a new Lambda, inherit account-wide S3 instead of bucket-scoped. Replaced with a new customer-managed policy, `compliance-monitor-lambda-s3-scoped` (`s3:PutObject`/`GetObject`/`ListBucket` on `org-siem-logs-<account-id>` only — identical scope to `GRCPlatformPolicy`'s own `GRCP2S3Write` statement). `AmazonS3FullAccess` detached. Verified live post-change: direct Lambda invocation completed successfully, the written object was confirmed present in S3 with correct content, and CloudWatch Logs showed no `AccessDenied` or other errors.

---

## Do Not

| Action | Risk |
|---|---|
| Commit `.env` | Exposes AWS region, SNS ARN, guardrail ID, and bucket name; use `.env.example` for sharing config structure |
| Use `git add -f .env` | `.gitignore` covers `.env` but `-f` overrides it |
| Manually edit `compliance_findings.db` | Violates evidence integrity — the DB is an immutable audit artifact for QSA review |
| Remove `_sanitize_input()` from the pipeline | The Guardrail's PII-only scope doesn't cover prompt injection; sanitization is still the primary injection control |
| Expose Flask dashboard on a public IP without authentication | Dashboard has no auth layer; LAN-only until Cognito or API Gateway auth is added |
