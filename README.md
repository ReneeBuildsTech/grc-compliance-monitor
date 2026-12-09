# grc-compliance-monitor — AI-Powered Compliance Monitor

> **Portfolio context:** This project is part of the [ReneeBuilds Identity & Compliance Platform](https://reneebuilds.com).
> Previous: [grc-access-ai — Access Certification Platform](https://github.com/ReneeBuildsTech/grc-access-ai) · Next: [multicloud-identity-governance](https://github.com/ReneeBuildsTech/multicloud-identity-governance)
> grc-access-ai establishes the identity certification pipeline and shared AWS infrastructure that grc-compliance-monitor extends with event-driven drift detection and AI-generated QSA narratives.

---

## Portfolio Summary

Manual compliance monitoring is a gap that PCI DSS Req 10.4.1.1 explicitly closes — automated, continuous review of audit logs is required, not optional. grc-compliance-monitor implements that requirement as working infrastructure: an EventBridge → Lambda pipeline ingests AWS Config drift events in real time, a concurrent Bedrock inference pipeline wraps each finding in `<compliance_context>` XML to block prompt injection, and a Flask dashboard surfaces risk narratives with QSA-ready evidence artifacts. CRITICAL findings trigger SNS alerts without human polling.

**Key capabilities:**
- **Event-driven automation** — EventBridge rule fires on AWS Config compliance changes; zero manual trigger; satisfies PCI DSS Req 10.4.1.1
- **Prompt injection defense** — `<compliance_context>` XML delimiter isolation prevents indirect injection from raw Config payloads; maps to Req 6.4.3
- **Concurrent AI inference** — `ThreadPoolExecutor(max_workers=4)` for parallel Bedrock calls per finding; ~9s for 3 concurrent findings
- **False-positive neutralization** — `_parse_recommendation()` regex anchoring filters LLM negation strings; prevents erroneous CRITICAL classification
- **Append-only audit evidence** — SQLite `compliance_findings` table, append-only by convention (the code never issues UPDATE or DELETE); findings are stored once per `finding_key`; `pipeline_runs` is written with `INSERT OR REPLACE` on `run_id`
- **CRITICAL alerting** — Amazon SNS publish on CRITICAL risk findings; shared topic reused across okta-aws-siem, okta-aws-siem-stage2, iam-auditor-ai, and grc-access-ai
- **Flask reviewer dashboard** — findings table with risk badges, JSON API (`/api/findings`, and pipeline runs at `/api/runs`), 30s auto-refresh

---

## Threat Model

**Adversary:** An attacker who has achieved initial access and is making configuration changes to AWS resources — disabling Config rules, modifying security groups, or relaxing IAM policies — expecting that detection depends on manual log review cycles.

**Attack vector addressed:** Configuration drift in AWS-managed resources that would pass undetected between periodic compliance scans, including disabling of security controls and unauthorized policy modifications.

**Detection / prevention boundary:** grc-compliance-monitor detects and classifies Config compliance drift events within the EventBridge delivery window (near real-time). It generates risk narratives and CRITICAL alerts but does not auto-remediate — findings are surfaced to a human reviewer via dashboard and SNS.

**Out of scope:** Identity-layer drift (covered in grc-access-ai), IAM policy risk scoring (covered in iam-auditor-ai), and network-layer anomaly detection. Remediation automation is a production delta item documented in Known Limitations.

---

## Simulated Environment Scope

> **CDE Boundary Definition** *(PCI DSS Req 12.5.2)*

| Scope Element | Simulated Value | Production Equivalent |
|---|---|---|
| Event source | AWS Config rules in lab account | Config rules scoped to CDE-tagged resources |
| Drift signal | Mock findings via `generate_mock_findings.py` + live Config events | Real-time Config compliance changes across CDE VPC |
| Network boundary | RHEL 10 VM — local cron runner polling shared S3 | Lambda + Fargate scheduled task in CDE-adjacent VPC |
| IAM boundary | `GRCPlatformPolicy` v3 — EventBridge, Lambda, Config, S3, Glue, Athena | Production least-privilege role scoped to compliance operations |
| Data lake | Shared `org-siem-logs` S3 bucket — `source=compliance-monitor/` prefix | Dedicated compliance log bucket with S3 Object Lock |

**Mock data:** `scripts/generate_mock_findings.py` generates three representative Config findings covering MFA, encryption, and access control drift scenarios — sufficient to exercise the full AI pipeline and produce SQLite evidence artifacts without Lambda invocation.

```bash
# Regenerate mock findings and run pipeline locally
python3 scripts/generate_mock_findings.py
python3 monitor/monitor.py --mock
```

---

## Operational Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                    AWS Config Drift Event                           │
│           EventBridge rule · org-compliance-drift                   │
│              source: aws.config · state: ENABLED                    │
│                                                                     │
│         PCI DSS Req 10.4.1.1 — automated audit log review           │
└─────────────────────────────────┬───────────────────────────────────┘
                                  │ Config compliance change event
                                  ▼
┌─────────────────────────────────────────────────────────────────────┐
│                      Lambda Ingestor                                │
│         compliance-monitor-ingestor · python3.12 · 30s              │
│         IAM role: compliance-monitor-lambda-role                    │
│                                                                     │
│  Parses EventBridge payload ──► Writes finding JSON to S3           │
│  source=compliance-monitor/year=/month=/uuid.json                   │
└─────────────────────────────────┬───────────────────────────────────┘
                                  │ raw finding JSON
                                  ▼
┌─────────────────────────────────────────────────────────────────────┐
│                         S3 Data Lake                                │
│  org-siem-logs · shared with okta-aws-siem-stage2 + iam-auditor-ai  │
│         source=compliance-monitor/ · partitioned by year/month      │
└─────────────────────────────────┬───────────────────────────────────┘
                                  │ polled every 6h by cron_runner.py
                                  ▼
┌─────────────────────────────────────────────────────────────────────┐
│                     monitor.py — AI Pipeline                        │
│         ThreadPoolExecutor(max_workers=4) · Python 3.12             │
│                                                                     │
│  _sanitize_input() ──► <compliance_context> XML prompt ──► Bedrock  │
│  _parse_recommendation()   CRITICAL / HIGH / MEDIUM / LOW           │
│  Guardrail (PII blocking)  QSA-ready risk narrative                 │
│                                                                     │
│         PCI DSS Req 6.4.3 — script integrity via XML isolation      │
└─────────────────────────────────┬───────────────────────────────────┘
                                  │ structured findings
                                  ▼
┌─────────────────────────────────────────────────────────────────────┐
│                    SQLite Evidence Store                            │
│   compliance_findings.db · compliance_findings + pipeline_runs      │
│   Append-only by convention · INSERT OR REPLACE on pipeline_runs    │
└──────────────────────┬──────────────────────┬───────────────────────┘
                       │                      │ CRITICAL findings
                       ▼                      ▼
┌─────────────────────────────┐  ┌────────────────────────────────────┐
│   Flask Dashboard · :5002   │  │   Amazon SNS                       │
│   GET / · /api/findings     │  │   okta-siem-alerts (shared topic)  │
│   /api/runs · /health       │  │   Email alert to operator          │
│   30s auto-refresh          │  └────────────────────────────────────┘
│   Risk badges: CRITICAL+    │
└─────────────────────────────┘

                      ▼ (cross-project — aspirational, not yet built)
┌─────────────────────────────────────────────────────────────────────┐
│  No verified Athena join exists today.                              │
│  compliance_findings lives in local SQLite, not Glue — see          │
│  Known Limitations for what a real cross-join would require.        │
└─────────────────────────────────────────────────────────────────────┘

Compliance controls: PCI DSS v4.0 Req 6.4.3 · Req 10.4.1 · Req 10.4.1.1
```

---

## v1 Architectural Decisions

| Decision | Rationale |
|---|---|
| EventBridge → Lambda over manual ingest | Satisfies Req 10.4.1.1 real-time monitoring; zero manual intervention |
| `<compliance_context>` XML isolation | Prevents indirect prompt injection from raw Config payloads (Req 6.4.3) |
| `ThreadPoolExecutor` parallel inference | Neutralizes Bedrock latency at batch volume; ~9s for 3 concurrent findings |
| `_parse_recommendation()` regex anchor | Eliminates false-positive CRITICAL on LLM negation strings |
| Reused iam-auditor-ai guardrail (`IAMAuditorGuardrail`) | PII-only scope already confirmed correct; avoids duplicate infrastructure |
| `INSERT OR REPLACE` on `pipeline_runs` | Run records are keyed by `run_id`; the 7h lookback is longer than the 6h cron cadence so no gap opens at the boundary; findings re-read in the overlap are skipped by `finding_key` |
| SQLite over RDS | Single-operator lab context; migrate to RDS for multi-instance production |

---

## Component Breakdown

- **Lambda ingestor** (`lambda/ingestor.py`) — receives EventBridge Config drift events; parses payload; writes finding JSON to S3 under `source=compliance-monitor/` prefix. IAM role scoped to S3 write and CloudWatch Logs only.
- **Monitor pipeline** (`monitor/monitor.py`) — entry point `run_monitor(findings, mock)`; `ThreadPoolExecutor` parallel Bedrock inference; `_sanitize_input()` strips injection patterns; `_parse_recommendation()` extracts structured risk output with regex anchoring; skips findings already stored before the Bedrock call; writes to SQLite; publishes newly stored CRITICAL findings to SNS.
- **Prompt engine** (`_build_prompt()`) — wraps sanitized finding in `<compliance_context>` XML; instructs Bedrock to respond with `RISK_LEVEL`, `NARRATIVE`, and `RECOMMENDATION` fields; PII guardrail applied at invocation.
- **DB initializer** (`scripts/init_db.py`) — creates `compliance_findings` and `pipeline_runs` tables idempotently; safe to re-run.
- **Mock findings generator** (`scripts/generate_mock_findings.py`) — generates three representative Config findings for local smoke testing without Lambda invocation; covers MFA, encryption, and access control drift scenarios.
- **Cron runner** (`scripts/cron_runner.py`) — polls S3 for findings written in the last 7 hours; passes to `run_monitor()`; fires every 6 hours via cron.
- **Flask dashboard** (`dashboard.py`) — reviewer UI with risk-level badges; `/api/findings`, `/api/runs`, `/health` endpoints; reads SQLite only at request time; 30s auto-refresh.

---

## Technology Stack

| Layer | Technology | Justification |
|---|---|---|
| Language | Python 3.12 | Type hint support; native `concurrent.futures` for parallel Bedrock inference |
| Web framework | Flask 3.x | Lightweight reviewer UI; SQLite-backed; no ORM overhead needed |
| Event pipeline | Amazon EventBridge → AWS Lambda | Native AWS Config integration; zero-polling event delivery; satisfies Req 10.4.1.1 |
| AI / ML | Amazon Bedrock — Claude Sonnet 4.6 | Structured compliance narrative generation with XML prompt isolation |
| Guardrail | Amazon Bedrock Guardrails (PII blocking) | Prevents cardholder or personal data from appearing in AI-generated narratives |
| Evidence store | SQLite (`db/compliance_findings.db`) | Append-pattern ledger; zero external dependency; portable audit artifact |
| Data lake | Amazon S3 (shared `org-siem-logs` bucket) | Unified log store shared across okta-aws-siem-stage2, iam-auditor-ai, grc-access-ai — an Athena cross-join of this repo's findings is not implemented yet |
| Alerting | Amazon SNS (shared `okta-siem-alerts` topic) | Shared alerting channel; single subscription covers all platform projects |
| Analytics | AWS Glue + Amazon Athena | Not implemented yet: a federated schema that joins compliance findings against IAM audit logs from iam-auditor-ai |
| IAM | `GRCPlatformPolicy` v3 | Extends grc-access-ai policy with EventBridge, Lambda, Config, S3, Glue, Athena. **Known gap** (see SECURITY.md): `BedrockInference` grants `bedrock:InvokeModel` on `Resource: *`. The Lambda execution role's prior `AmazonS3FullAccess` gap was resolved 2026-09-05 — replaced with bucket-scoped `compliance-monitor-lambda-s3-scoped` |
| Runtime | RHEL 10 VM · cron every 6 hours | Consistent platform runtime across all portfolio projects |

> **Implementation:** This pipeline performs continuous compliance monitoring on native AWS services, with AI-enriched narrative generation in place of static rule outputs.

---

## Compliance & Security Controls

| Control | Implementation | File | Framework |
|---|---|---|---|
| Script integrity monitoring | `<compliance_context>` XML isolation blocks indirect prompt injection | `monitor/monitor.py` | PCI DSS Req 6.4.3 |
| Automated audit log review | EventBridge → Lambda on Config drift — zero manual trigger | `lambda/ingestor.py` | PCI DSS Req 10.4.1.1 |
| Log review process | `_parse_recommendation()` extracts a structured risk narrative; `test_parse_recommendation_does_not_match_risk_level_embedded_in_narrative` checks that a RISK_LEVEL phrase inside narrative text is not read as the field | `monitor/monitor.py` | PCI DSS Req 10.4.1 |
| Prompt injection protection | `_sanitize_input()` strips injection patterns pre-invocation | `monitor/monitor.py` | NIST SP 800-53 SI-10 |
| Output validation | `_parse_recommendation()` with regex anchoring | `monitor/monitor.py` | NIST SP 800-53 SI-10 |
| IAM least privilege | `GRCPlatformPolicy` v3: actions scoped per service, but 8 of its 11 statements still use `Resource: *` (checked on the deployed policy, 2026-11-18). The Bedrock wildcard and the PassRole statement's shadowed MFA condition are documented in SECURITY.md | AWS IAM | NIST SP 800-53 AC-6 |
| PII blocking | Bedrock Guardrail applied on `invoke_model` when `GUARDRAIL_ID` is set | `monitor/monitor.py` | NIST SP 800-53 SI-12 |
| Append-only audit evidence | Append-only by convention: the code never issues UPDATE or DELETE on findings | `monitor/monitor.py` | PCI DSS Req 10.5 |
| CRITICAL alerting | SNS publish on CRITICAL risk findings | `monitor/monitor.py` | PCI DSS Req 10.8 |
| No secrets in source control | `.env` gitignored; `.env.example` placeholders only | `.gitignore` | General hygiene |

---

## Regulatory Framework Alignment

| Framework | Control ID | Control Name | Implementation |
|---|---|---|---|
| **PCI DSS v4.0** | Req 6.4.3 | Script integrity | `<compliance_context>` XML delimiter isolation prevents prompt injection from raw Config payloads |
| | Req 10.4.1 | Log review process | `_parse_recommendation()` extracts a structured risk narrative for QSA review cycles; `test_parse_recommendation_does_not_match_risk_level_embedded_in_narrative` checks that a RISK_LEVEL phrase inside narrative text is not read as the field |
| | Req 10.4.1.1 | Automated log review | EventBridge → Lambda pipeline triggers automatically on Config drift — no manual intervention |
| | Req 10.5 | Audit log protection | Append-pattern SQLite; append-only by convention (the code never issues UPDATE or DELETE) |
| | Req 10.8 | Control failure alerts | SNS CRITICAL alert fires within EventBridge delivery window of Config state change |
| **NIST SP 800-53 r5** | SI-10 | Information Input Validation | `_sanitize_input()` + `_parse_recommendation()` guard against injection and false positives |
| | SI-12 | Information Management | Bedrock Guardrail blocks PII from appearing in AI-generated compliance narratives |
| | AC-6 | Least Privilege | `GRCPlatformPolicy` v3 scopes actions per service. The Lambda role's `AmazonS3FullAccess` gap was resolved 2026-09-05 (see SECURITY.md). Two limitations remain documented in SECURITY.md's Known Limitations: the wildcard `bedrock:InvokeModel` resource, and the PassRole statement's MFA condition, which is currently shadowed and gives no practical protection |

> **QSA Evidence Pointer:** Primary audit artifacts for this project:
> - `db/compliance_findings.db` → `compliance_findings` table — risk level, AI narrative, and recommendation per Config finding
> - `db/compliance_findings.db` → `pipeline_runs` table — pipeline execution metadata with timestamps
> - S3 `source=compliance-monitor/` prefix — raw Config finding JSON with EventBridge delivery timestamps
> - CloudWatch Logs → `compliance-monitor-ingestor` log group — Lambda execution records per drift event

---

## Known Limitations & Production Delta

| Limitation | Current State | Production Remediation |
|---|---|---|
| Auto-remediation | CRITICAL findings are advisory — no automated Config rule re-enable or resource revert | Integrate AWS Systems Manager Automation runbooks triggered on CRITICAL SNS events |
| Config rule scope | Lab account Config rules — not scoped to CDE-tagged resources specifically | Tag-based Config rule scope filtering; separate Config recorder for CDE resources |
| Lambda cold start | No provisioned concurrency — cold start latency on first EventBridge trigger | Provisioned concurrency on `compliance-monitor-ingestor` for latency-sensitive CDE events |
| SQLite at scale | Single-file DB suitable for simulation | Migrate to RDS PostgreSQL with row-level audit triggers and read replica for dashboard |
| Dashboard auth | Flask dashboard has no authentication and binds to `127.0.0.1` by default (`DASHBOARD_HOST` overrides it) | OIDC-protected dashboard behind Entra ID or Cognito Conditional Access policy |
| S3 Object Lock | Shared bucket uses versioning only — no WORM enforcement | Dedicated compliance bucket with S3 Object Lock in Compliance mode for Req 10.5 |
| No shared Glue table | Findings live in local SQLite (`compliance_findings`) only — no cross-project Athena join against iam-auditor-ai's `iam_audit_logs` exists today, despite being referenced in RUNBOOK.md | Ship findings to the shared Glue catalog (`okta_siem_db` or a dedicated database), matching the pattern iam-auditor-ai and multicloud-identity-governance already use |

---

## AI Security Forward-Link

grc-compliance-monitor generates structured, per-finding compliance narratives with AI-assigned risk levels and QSA-ready recommendations. In a future iteration, this output feeds an **AI-assisted drift pattern detection layer** that:
- Builds a **baseline of expected Config state** per resource type — enabling anomaly scoring on deviations rather than binary compliant / non-compliant classification
- Produces **labeled training data** mapping Config drift patterns to risk levels — input for a supervised drift severity classifier
- Enables **cross-domain correlation** via Athena joins: Config drift events surfaced alongside IAM escalation paths (iam-auditor-ai) and Okta auth failures (okta-aws-siem-stage2) on the same identity or resource within a time window

*Platform trajectory: GRC Engineering → Cloud Security Engineering → AI Security Engineering*

---

## Prerequisites

- AWS account with Bedrock, SNS, Lambda, EventBridge, Config, S3, Glue, Athena, and IAM access
- Amazon Bedrock model access enabled for `us.anthropic.claude-sonnet-4-6`
- Python 3.12 with pip
- AWS CLI configured with appropriate credentials
- `GRCPlatformPolicy` v3 attached to the operating IAM user
- grc-access-ai deployed — shared SNS topic and S3 bucket required

---

## Deployment

```bash
# 1. Clone
git clone https://github.com/ReneeBuildsTech/grc-compliance-monitor.git
cd grc-compliance-monitor

# 2. Virtual environment
python3 -m venv venv && source venv/bin/activate

# 3. Dependencies
pip install -r requirements.txt

# 4. Configure
cp .env.example .env
# Required vars: AWS_REGION, BEDROCK_MODEL_ID, S3_DATA_LAKE_BUCKET,
#                COMPLIANCE_SOURCE_PREFIX, SNS_TOPIC_ARN, FLASK_PORT,
#                GUARDRAIL_ID, GUARDRAIL_VERSION
# AWS credentials are read from the default boto3 credential chain
# (~/.aws/credentials, IAM role, etc.) — not from .env

# 5. Initialize SQLite schema (db/ is gitignored and must be created first)
mkdir -p db logs
python3 scripts/init_db.py

# 6. Deploy Lambda ingestor
zip -j lambda/ingestor.zip lambda/ingestor.py
aws lambda create-function \
  --function-name compliance-monitor-ingestor \
  --runtime python3.12 \
  --role arn:aws:iam::<ACCOUNT_ID>:role/compliance-monitor-lambda-role \
  --handler ingestor.lambda_handler \
  --zip-file fileb://lambda/ingestor.zip \
  --environment Variables="{S3_DATA_LAKE_BUCKET=<your-bucket>,COMPLIANCE_SOURCE_PREFIX=source=compliance-monitor}" \
  --timeout 30

# 7. Create EventBridge rule and wire Lambda
aws events put-rule \
  --name org-compliance-drift \
  --event-pattern '{"source":["aws.config"],"detail-type":["Config Rules Compliance Change"]}' \
  --state ENABLED

# 8. Run mock smoke test
python3 scripts/generate_mock_findings.py
python3 monitor/monitor.py --mock

# 9. Start Flask dashboard
python3 dashboard.py
# Visit http://127.0.0.1:5002 (from another machine, use an SSH tunnel; see RUNBOOK.md)
```

---

## Verification

```bash
# Verify AWS auth
aws sts get-caller-identity

# Verify Bedrock model access
aws bedrock list-foundation-models --region us-east-1 \
  | python3 -c "import sys,json; [print(m['modelId']) for m in json.load(sys.stdin)['modelSummaries'] if 'sonnet' in m['modelId'].lower()]"

# Verify Lambda deployed
aws lambda get-function \
  --function-name compliance-monitor-ingestor \
  --query "Configuration.State" --output text

# Verify EventBridge rule active
aws events describe-rule \
  --name org-compliance-drift \
  --query "State" --output text

# Run mock pipeline end-to-end
python3 scripts/generate_mock_findings.py
python3 monitor/monitor.py --mock

# Verify evidence written
sqlite3 db/compliance_findings.db \
  "SELECT config_rule, risk_level, substr(ai_narrative,1,80) FROM compliance_findings ORDER BY created_at DESC LIMIT 3;"

# Verify Flask health endpoint
curl http://localhost:5002/health
```

---

## Repository Structure

```
grc-compliance-monitor/
├── monitor/
│   ├── __init__.py
│   └── monitor.py                  # Core AI pipeline — sanitize · infer · store · alert
├── lambda/
│   ├── __init__.py
│   └── ingestor.py                 # Lambda ingestor — EventBridge → S3
├── scripts/
│   ├── __init__.py
│   ├── init_db.py                  # SQLite schema initializer — idempotent
│   ├── generate_mock_findings.py   # Mock Config findings for local pipeline testing
│   └── cron_runner.py              # Scheduled S3 poll + pipeline runner (every 6h)
├── tests/
│   ├── __init__.py
│   ├── test_dashboard.py           # 2 tests: dashboard bind address
│   ├── test_dedupe.py              # 12 tests: finding de-duplication in monitor/monitor.py
│   ├── test_init_db.py             # 2 tests: finding_key schema in scripts/init_db.py
│   └── test_monitor.py             # 13 unit tests: _sanitize_input, _build_prompt, _parse_recommendation
├── db/                             # SQLite DB (gitignored)
├── logs/                           # Cron and run logs (gitignored)
├── dashboard.py                    # Flask reviewer UI + REST API
├── .env.example                    # Safe config template — no secrets
├── .gitignore
├── requirements.txt
├── ARCHITECTURE.md
├── CHANGELOG.md
├── COMPLIANCE                      # Control mapping by framework
├── CONTRIBUTING.md
├── INCIDENTS.md
├── LICENSE.md
├── RUNBOOK.md
└── SECURITY.md
```

---

## Related Projects

| Project | Repo | Relationship |
|---|---|---|
| grc-access-ai — Access Certification | [ReneeBuildsTech/grc-access-ai](https://github.com/ReneeBuildsTech/grc-access-ai) | Upstream — provides shared SNS topic, S3 data lake, and identity baseline grc-compliance-monitor monitors against |
| iam-auditor-ai — IAM Auditor AI | [ReneeBuildsTech/iam-auditor-ai](https://github.com/ReneeBuildsTech/iam-auditor-ai) | Independent project on the same shared AWS account — no verified Athena join against `iam_audit_logs` exists today |
| okta-aws-siem-stage2 — Okta SIEM | [ReneeBuildsTech/okta-aws-siem-stage2](https://github.com/ReneeBuildsTech/okta-aws-siem-stage2) | Shared S3 data lake and Glue catalog (`okta_siem_db`) — querying compliance findings alongside Okta auth events is not implemented yet |

- **Author:** [ReneeBuilds.com](https://reneebuilds.com)
- **License:** [MIT](LICENSE.md)
