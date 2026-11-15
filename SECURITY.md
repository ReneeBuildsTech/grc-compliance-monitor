# Security Policy — grc-compliance-monitor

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
| IAM least privilege | `GRCPlatformPolicy` v3 scoped to required actions per service; Lambda role ARN resource-scoped in the PassRole statement, which also now requires an MFA-authenticated session (see Resolved Limitations below — **currently shadowed for `<iam-admin-user>`, see Known Limitations**); Lambda execution role's S3 access scoped via `compliance-monitor-lambda-s3-scoped` |
| Prompt injection protection | `_sanitize_input()` strips five injection pattern classes before Bedrock invocation |
| XML context isolation | `<compliance_context>` delimiter blocks raw Config payloads from escaping into prompt instruction context |
| Output validation | `_parse_recommendation()` with regex anchoring on field names prevents false-positive risk ratings |
| PII blocking | Bedrock Guardrail (PII-only scope) applied on `invoke_model` calls via `guardrailIdentifier`/`guardrailVersion` when `GUARDRAIL_ID` is set |
| Lambda resource policy | EventBridge invoke permission scoped to `org-compliance-drift` rule ARN via `ArnLike` condition |
| Append-only evidence | SQLite `compliance_findings` table uses `INSERT OR IGNORE` on a unique `finding_key`, so a finding re-read from S3 is stored once; append-only by convention (the code never issues UPDATE or DELETE) |
| Pipeline run records | `monitor/monitor.py` generates a new uuid `run_id` for each run and writes one `pipeline_runs` row with `INSERT OR REPLACE` |
| Local-first architecture | Flask binds `127.0.0.1` on port 5002 by default (`DASHBOARD_HOST` overrides it) and has no authentication, so a non-loopback value lets any host that can reach the port read the dashboard |
| Account ID scrubbed | AWS account identifier removed from all Python source files, the packaged `lambda/ingestor.zip` build artifact, and git history (see CHANGELOG); visible only in `.env` (gitignored) |

---

## Known Limitations

- **Flask runs without authentication** — the dashboard binds to loopback by default and is intended for single-operator use on the local machine. A production deployment should add authentication (e.g., AWS Cognito, API Gateway + IAM) before exposing the endpoint beyond localhost.
- **SNS alert is not retried** — a CRITICAL finding is written to SQLite before its SNS alert is sent; if the SNS call fails after the insert, the finding is stored, the error is logged, and a later run skips the finding as already stored, so no second alert is sent.
- **An event without `event_time` that is delivered twice gets two keys** — `lambda/ingestor.py` fills a missing `event_time` with the current time, so the two copies differ in a key field and are both stored.
- **SQLite is not multi-instance safe** — concurrent Flask workers or cron runs would cause write contention on `compliance_findings.db`. A production deployment should migrate to Amazon RDS or DynamoDB.
- **`BedrockInference` uses wildcard resource** — `GRCPlatformPolicy` grants `bedrock:InvokeModel` on `Resource: *`. A production deployment should scope to the specific model ARN.
- **Self-signed VM environment** — this project runs in a lab VM context. A production deployment should use properly issued certificates and hardened OS configuration.
- **AWS Config not enabled in lab account** — the EventBridge → Lambda pipeline is validated via direct Lambda invocation with a mock event payload. Live Config rule triggers require AWS Config to be enabled with rules deployed in the target account.
- **The PassRole statement's MFA condition (added 2026-09-05) is currently shadowed and provides no practical protection** — `<iam-admin-user>` belongs to IAM group `platform-admins`, which carries the AWS-managed `AdministratorAccess` policy (`Action: "*"`, `Resource: "*"`, no conditions). IAM authorization is a union of every applicable Allow across all attached policies, so this unconditional grant shadows every scoped statement in `GRCPlatformPolicy` — not just the new MFA condition, but every action/resource scope decision made in this policy, including the S3-scoping fix above. Live-tested: an unauthenticated (non-MFA) `iam:GetRole` call against `compliance-monitor-lambda-role` succeeded despite the condition, traced via `iam simulate-principal-policy` to `AdministratorAccess` as the matching statement, not `GRCPlatformPolicy`. A proper permissions-scoping review of `<iam-admin-user>`/`platform-admins` is a planned future item — deliberately not remediated as part of the MFA-condition change; that change was scoped to a single statement, not the account's broader admin-access structure.

---

## Resolved Limitations

- **Lambda execution role's `AmazonS3FullAccess` (resolved 2026-09-05)** — the role attached the AWS-managed `AmazonS3FullAccess` policy (account-wide S3) when the Lambda's actual code only performs `s3:PutObject` against `org-siem-logs-<account-id>`, identified during a cross-project audit as the real privilege-amplification path behind `GRCPlatformPolicy`'s scoped `iam:PassRole`/`CreateRole`/`AttachRolePolicy` statement (the PassRole statement) — pass the role to a new Lambda, inherit account-wide S3 instead of bucket-scoped. Replaced with a new customer-managed policy, `compliance-monitor-lambda-s3-scoped` (`s3:PutObject`/`GetObject`/`ListBucket` on `org-siem-logs-<account-id>` only — identical scope to `GRCPlatformPolicy`'s own S3 write statement). `AmazonS3FullAccess` detached. Verified live post-change: direct Lambda invocation completed successfully, the written object was confirmed present in S3 with correct content, and CloudWatch Logs showed no `AccessDenied` or other errors.
- **The PassRole statement had no MFA condition (policy change resolved 2026-09-05, real-world effect still pending — see Known Limitations)** — added `"Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}` to the PassRole statement only (`GRCPlatformPolicy` v3), deliberately scoped to this one statement and not the other 7 added statements or the original v1 statements, to keep blast radius narrow. Verified correct in isolation via `iam simulate-custom-policy` against just this statement: with no MFA context supplied, `EvalDecision: "implicitDeny"` (`MissingContextValues: ["aws:MultiFactorAuthPresent"]`); with `aws:MultiFactorAuthPresent=true` supplied, `EvalDecision: "allowed"`. The condition logic itself is correct. **However, it currently has no practical effect for `<iam-admin-user>`** — see the shadowing entry in Known Limitations. Future workflow, once the shadowing gap is closed: any work touching `compliance-monitor-lambda-role` (redeploys, role/policy updates) will need MFA-authenticated temporary credentials via `aws sts get-session-token --serial-number <MFA device ARN of <iam-admin-user>> --token-code <TOTP>`, not the long-lived access keys used today.

---

## Do Not

| Action | Risk |
|---|---|
| Commit `.env` | Exposes AWS region, SNS ARN, guardrail ID, and bucket name; use `.env.example` for sharing config structure |
| Use `git add -f .env` | `.gitignore` covers `.env` but `-f` overrides it |
| Manually edit `compliance_findings.db` | Violates evidence integrity — the DB is an append-only audit artifact for QSA review |
| Remove `_sanitize_input()` from the pipeline | The Guardrail's PII-only scope doesn't cover prompt injection; sanitization is still the primary injection control |
| Expose Flask dashboard on a public IP without authentication | Dashboard has no auth layer and binds `127.0.0.1` by default; keep `DASHBOARD_HOST` on loopback until Cognito or API Gateway auth is added |
