# GRC P2 — Compliance Monitor

> **This project is part of a multi-stage security engineering portfolio.**
> GRC P1 (Access Certification Platform) lives at [ReneeBuildsTech/grc-access-ai](https://github.com/ReneeBuildsTech/grc-access-ai).
> P1 establishes the identity certification pipeline and shared AWS infrastructure that P2 extends.

---

## Portfolio Summary

GRC P2 is an AI-powered PCI DSS compliance narrative generator that ingests AWS Config drift events via an EventBridge → Lambda pipeline, wraps raw findings in `<compliance_context>` XML to block prompt injection, invokes Amazon Bedrock concurrently via `ThreadPoolExecutor`, and surfaces false-positive-free risk narratives through a Flask dashboard on port 5002. CRITICAL findings trigger SNS alerts. Evidence is persisted to an immutable SQLite store suitable for QSA artifact packages.

- **Event-driven automation** — EventBridge rule fires on AWS Config compliance changes; no manual trigger required
- **Prompt injection defense** — `<compliance_context>` XML delimiter isolation prevents indirect injection from raw Config payloads
- **Concurrent AI inference** — `ThreadPoolExecutor(max_workers=4)` for parallel Bedrock calls per finding
- **False-positive neutralization** — `_parse_recommendation()` regex anchoring filters LLM negation strings
- **Immutable audit evidence** — SQLite `compliance_findings` table with `INSERT OR REPLACE` idempotency
- **CRITICAL alerting** — Amazon SNS publish on CRITICAL risk findings
- **Flask reviewer dashboard** — findings table with risk badges, pipeline run log, JSON API, 30s auto-refresh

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
│              org-siem-logs · shared with P3 + P4                    │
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
│   Immutable · INSERT OR REPLACE · idempotent pipeline runs          │
└──────────────────────┬──────────────────────┬───────────────────────┘
                       │                      │ CRITICAL findings
                       ▼                      ▼
┌─────────────────────────────┐  ┌────────────────────────────────────┐
│   Flask Dashboard · :5002   │  │   Amazon SNS                       │
│   GET / · /api/findings     │  │   okta-siem-alerts (shared P1-P4)  │
│   /api/runs · /health       │  │   Email alert to operator          │
│   30s auto-refresh          │  └────────────────────────────────────┘
│   Risk badges: CRITICAL+    │
└─────────────────────────────┘

                      ▼ (cross-project)
┌─────────────────────────────────────────────────────────────────────┐
│  Athena Cross-Join                                                  │
│  GRC P2 compliance_findings ↔ P4 iam_audit_logs                     │
│  Glue DB: okta_siem_db · workgroup: primary                         │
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
| Reused P4 guardrail (`IAMAuditorGuardrail`) | PII-only scope already confirmed correct; avoids duplicate infrastructure |
| `INSERT OR REPLACE` idempotency | Cron overlap window (7h > 6h cadence) prevents gap at boundary without duplicates |
| SQLite over RDS | Single-operator lab context; migrate to RDS for multi-instance production |

---

## Project Components

- **Lambda ingestor** (`lambda/ingestor.py`) — receives EventBridge Config drift events; parses payload; writes finding JSON to S3 under `source=compliance-monitor/` prefix.
- **Monitor pipeline** (`monitor/monitor.py`) — entry point `run_monitor(findings, mock)`; `ThreadPoolExecutor` parallel Bedrock inference; `_sanitize_input()` strips injection patterns; `_parse_recommendation()` extracts structured risk output; writes to SQLite; publishes CRITICAL findings to SNS.
- **Prompt engine** — `_build_prompt()` wraps sanitized finding in `<compliance_context>` XML; instructs Bedrock to respond with `RISK_LEVEL`, `NARRATIVE`, and `RECOMMENDATION` fields.
- **DB initializer** (`scripts/init_db.py`) — creates `compliance_findings` and `pipeline_runs` tables; idempotent (`CREATE TABLE IF NOT EXISTS`).
- **Mock findings generator** (`scripts/generate_mock_findings.py`) — generates three representative Config findings for local smoke testing without Lambda invocation.
- **Cron runner** (`scripts/cron_runner.py`) — polls S3 for findings written in the last 7 hours; passes to `run_monitor()`; fires every 6 hours via cron.
- **Flask dashboard** (`dashboard.py`) — reviewer UI with risk-level badges; `/api/findings`, `/api/runs`, `/health` endpoints; reads SQLite only at request time.

---

## Technology Stack

| Layer | Technology |
|---|---|
| Language | Python 3.12 |
| Web framework | Flask 3.x |
| Event pipeline | Amazon EventBridge → AWS Lambda |
| AI / ML | Amazon Bedrock — Claude Sonnet 4.6 (`us.anthropic.claude-sonnet-4-6`) |
| Guardrail | Amazon Bedrock Guardrails (PII blocking) |
| Evidence store | SQLite (`db/compliance_findings.db`) |
| Data lake | Amazon S3 (`org-siem-logs` shared bucket) |
| Alerting | Amazon SNS (`okta-siem-alerts` shared topic) |
| Analytics | AWS Glue (`okta_siem_db`) + Amazon Athena |
| AWS SDK | boto3, botocore |
| IAM | `GRCPlatformPolicy` v2 — extends P1 with EventBridge, Lambda, Config, S3, Glue, Athena |
| Config | python-dotenv, `.env` |
| Runtime | RHEL 10 VM · cron scheduler every 6 hours |

---

## Compliance and Security Controls

| Control | Implementation | Framework |
|---|---|---|
| Script integrity monitoring | `<compliance_context>` XML isolation blocks indirect prompt injection | PCI DSS Req 6.4.3 |
| Automated audit log review | EventBridge → Lambda pipeline on Config drift — zero manual trigger | PCI DSS Req 10.4.1.1 |
| Log review process | `_parse_recommendation()` produces false-positive-free QSA narratives | PCI DSS Req 10.4.1 |
| Prompt injection protection | `_sanitize_input()` strips injection patterns pre-invocation | NIST SP 800-53 SI-10 |
| Output validation | `_parse_recommendation()` with regex anchoring | NIST SP 800-53 SI-10 |
| IAM least privilege | `GRCPlatformPolicy` scoped to required actions and ARNs | NIST SP 800-53 AC-6 |
| PII blocking | Bedrock Guardrail applied at invocation | NIST SP 800-53 SI-12 |
| Immutable audit evidence | Append-pattern SQLite with idempotent `INSERT OR REPLACE` | PCI DSS Req 10.5 |
| CRITICAL alerting | SNS publish on CRITICAL risk findings | PCI DSS Req 10.8 |
| No secrets in source control | `.env` gitignored; `.env.example` placeholders only | General security hygiene |

---

## Regulatory Framework Alignment

| Framework | Control | P2 Mapping |
|---|---|---|
| **PCI DSS v4.0** | Req 6.4.3 | `<compliance_context>` XML delimiter isolation prevents prompt injection from raw Config payloads |
| | Req 10.4.1 | `_parse_recommendation()` produces false-positive-free risk narratives for QSA review cycles |
| | Req 10.4.1.1 | EventBridge → Lambda pipeline triggers automatically on Config drift — no manual intervention |
| **NIST SP 800-53 r5** | SI-10 (Input Validation) | `_sanitize_input()` + `_parse_recommendation()` guard against injection and false positives |
| | SI-12 (Information Management) | Bedrock Guardrail blocks PII from appearing in AI-generated narratives |
| | AC-6 (Least Privilege) | `GRCPlatformPolicy` scoped to specific actions per service |

---

## Prerequisites

- AWS account with Bedrock, SNS, Lambda, EventBridge, S3, and IAM access
- Amazon Bedrock model access enabled for `us.anthropic.claude-sonnet-4-6`
- Python 3.12 with pip
- AWS CLI configured with appropriate credentials
- `GRCPlatformPolicy` v2 attached to the operating IAM user
- S3 bucket for data lake storage
- SNS topic for alerting

---

## Deployment

```bash
# 1. Clone the repo
git clone https://github.com/ReneeBuildsTech/grc-compliance-monitor.git
cd grc-compliance-monitor

# 2. Create and activate virtual environment
python3 -m venv venv
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure environment
cp .env.example .env
# Edit .env with your values

# 5. Initialize the SQLite database
python3 scripts/init_db.py

# 6. Deploy Lambda ingestor
zip -j lambda/ingestor.zip lambda/ingestor.py
aws lambda create-function \
  --function-name compliance-monitor-ingestor \
  --runtime python3.12 \
  --role arn:aws:iam::YOUR_ACCOUNT_ID:role/compliance-monitor-lambda-role \
  --handler ingestor.lambda_handler \
  --zip-file fileb://lambda/ingestor.zip \
  --environment Variables="{S3_DATA_LAKE_BUCKET=your-s3-bucket,COMPLIANCE_SOURCE_PREFIX=source=compliance-monitor}" \
  --timeout 30

# 7. Create EventBridge rule and wire Lambda
aws events put-rule \
  --name org-compliance-drift \
  --event-pattern '{"source":["aws.config"],"detail-type":["Config Rules Compliance Change"]}' \
  --state ENABLED

# 8. Run mock smoke test
python3 scripts/generate_mock_findings.py
python3 monitor/monitor.py --mock

# 9. Start the Flask dashboard
python3 dashboard.py
# Visit http://your-host-ip:5002
```

---

## First Run Verification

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

# Run mock pipeline
python3 scripts/generate_mock_findings.py
python3 monitor/monitor.py --mock

# Verify evidence written
sqlite3 db/compliance_findings.db \
  "SELECT config_rule, risk_level, substr(ai_narrative,1,80) FROM compliance_findings ORDER BY created_at DESC LIMIT 3;"

# Verify Flask health
curl http://localhost:5002/health
```

---

## Repository Structure

```
grc-compliance-monitor/
├── monitor/
│   ├── __init__.py
│   └── monitor.py              # Core AI pipeline
├── lambda/
│   ├── __init__.py
│   └── ingestor.py             # Lambda ingestor function
├── scripts/
│   ├── __init__.py
│   ├── init_db.py              # SQLite schema initializer
│   ├── generate_mock_findings.py  # Mock findings for local testing
│   └── cron_runner.py          # Scheduled S3 poll + pipeline runner
├── db/                         # SQLite DB (gitignored)
├── logs/                       # Cron and run logs (gitignored)
├── tests/
│   └── __init__.py
├── dashboard.py                # Flask reviewer UI + REST API
├── .env.example                # Safe config template
├── .gitignore
├── requirements.txt
├── ARCHITECTURE.md
├── CHANGELOG.md
├── CONTRIBUTING.md
├── INCIDENTS.md
├── LICENSE.md
├── RUNBOOK.md
└── SECURITY.md
```

---

## Blog

> Full write-up coming soon on [Idempotent](https://reneebuilds.com).

---

## Related

- **GRC P1 — Access Certification Platform:** [ReneeBuildsTech/grc-access-ai](https://github.com/ReneeBuildsTech/grc-access-ai)
- **Author:** [ReneeBuilds.com](https://reneebuilds.com)
- **License:** [MIT](LICENSE.md)
