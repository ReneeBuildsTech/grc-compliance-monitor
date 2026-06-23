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
| IAM least privilege | `GRCPlatformPolicy` v2 scoped to required actions per service; Lambda role ARN resource-scoped in `GRCP2IAMPassRole` |
| Prompt injection protection | `_sanitize_input()` strips five injection pattern classes before Bedrock invocation |
| XML context isolation | `<compliance_context>` delimiter blocks raw Config payloads from escaping into prompt instruction context |
| Output validation | `_parse_recommendation()` with regex anchoring on field names prevents false-positive risk ratings |
| PII blocking | Bedrock Guardrail (PII-only scope) available at `GUARDRAIL_ID` in `.env` |
| Lambda resource policy | EventBridge invoke permission scoped to `org-compliance-drift` rule ARN via `ArnLike` condition |
| Immutable evidence | SQLite `compliance_findings` table uses append-only `INSERT`; no `UPDATE` or `DELETE` in codebase |
| Idempotent pipeline runs | `INSERT OR REPLACE` on `run_id` prevents duplicate run records from cron overlap window |
| Local-first architecture | No internet-exposed endpoints; Flask runs on LAN only (port 5002) |
| Account ID scrubbed | AWS account identifier removed from all Python source files; visible only in `.env` (gitignored) |

---

## Known Limitations

- **Flask runs without authentication** — the dashboard is intended for single-operator use on a private LAN. A production deployment should add authentication (e.g., AWS Cognito, API Gateway + IAM) before exposing the endpoint beyond localhost.
- **SQLite is not multi-instance safe** — concurrent Flask workers or cron runs would cause write contention on `compliance_findings.db`. A production deployment should migrate to Amazon RDS or DynamoDB.
- **Guardrail not enforced at `invoke_model` level** — the Bedrock Guardrail is configured but not applied per-call. During P4 build, applying the guardrail to `invoke_model` produced silently empty responses on full payloads. `_sanitize_input()` is the current mitigation. Re-enable and test before production deployment.
- **Lambda execution role uses managed policies** — `AmazonS3FullAccess` is broader than required. A production deployment should scope to the specific bucket ARN and required actions (`s3:PutObject`, `s3:GetObject`).
- **`BedrockInference` uses wildcard resource** — `GRCPlatformPolicy` grants `bedrock:InvokeModel` on `Resource: *`. A production deployment should scope to the specific model ARN.
- **Self-signed VM environment** — this project runs in a lab VM context. A production deployment should use properly issued certificates and hardened OS configuration.
- **AWS Config not enabled in lab account** — the EventBridge → Lambda pipeline is validated via direct Lambda invocation with a mock event payload. Live Config rule triggers require AWS Config to be enabled with rules deployed in the target account.

---

## Do Not

| Action | Risk |
|---|---|
| Commit `.env` | Exposes AWS region, SNS ARN, guardrail ID, and bucket name; use `.env.example` for sharing config structure |
| Use `git add -f .env` | `.gitignore` covers `.env` but `-f` overrides it |
| Manually edit `compliance_findings.db` | Violates evidence integrity — the DB is an immutable audit artifact for QSA review |
| Remove `_sanitize_input()` from the pipeline | Guardrail is not currently enforced at `invoke_model` level; sanitization is the only prompt injection control |
| Expose Flask dashboard on a public IP without authentication | Dashboard has no auth layer; LAN-only until Cognito or API Gateway auth is added |
| Apply guardrail to `invoke_model` without testing | Known to produce silently empty responses on full payloads — validate on a controlled payload set first |
