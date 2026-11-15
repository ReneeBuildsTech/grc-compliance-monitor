# Runbook — grc-compliance-monitor

Operational procedures for every session and deployment task. Run the session startup checklist at the beginning of every work session before touching any AWS resource.

---

## Session Startup Checklist

Run these in order every session. Do not skip clock verification — AWS rejects signatures outside a 15-minute window (see `INCIDENTS.md` INC-001).

```bash
# 1. Verify system clock is synchronized
timedatectl status
# Expected: System clock synchronized: yes
# If no: see Clock Sync Procedure below

# 2. Verify network
ping -c 3 8.8.8.8

# 3. Activate venv
cd ~/grc-compliance-monitor && source venv/bin/activate

# 4. Verify AWS auth
aws sts get-caller-identity
# Expected: Account your-aws-account-id, UserId your-iam-user

# 5. Verify Flask is not already running on port 5002
ss -tlnp | grep 5002
```

---

## Clock Sync Procedure

Use this when `timedatectl status` shows `System clock synchronized: no` or AWS returns `SignatureDoesNotMatch`.

```bash
# Step 1 — try chrony force-step first
sudo chronyc makestep
aws sts get-caller-identity

# Step 2 — if still failing, read the AWS error message
# Error format: "is now earlier than 20260622T163928Z (20260622T164528Z - 15 min.)"
# The value before "- 15 min." is AWS current UTC time
# Convert to local time: EDT = UTC-4, so 16:45 UTC = 12:45 EDT

# Step 3 — set time manually using LOCAL timezone value
sudo timedatectl set-ntp false
sudo timedatectl set-time "YYYY-MM-DD HH:MM:00"   # use LOCAL time, not UTC
sudo timedatectl set-ntp true
aws sts get-caller-identity
```

> **Critical:** `timedatectl set-time` takes LOCAL time input and converts to UTC internally. Passing a UTC value will apply the timezone offset twice and overshoot. Always use the local timezone equivalent of the target UTC time.

---

## Start Flask Dashboard

```bash
cd ~/grc-compliance-monitor
source venv/bin/activate
python3 dashboard.py
# Running on http://127.0.0.1:5002
# Access from the Windows host: use the SSH tunnel described at the end of this runbook, then open http://127.0.0.1:5002
```

Verify in a second terminal:

```bash
curl http://localhost:5002/health
# Expected: {"port": 5002, "status": "ok"}
```

> **Note:** The terminal running `dashboard.py` must stay open. Closing it stops the server. Use `nohup` or `tmux` for background sessions.

---

## Run Mock Pipeline (No SNS Alerts)

Use this for local smoke testing without publishing SNS alerts. The pipeline still invokes Bedrock, so AWS credentials and Bedrock model access are required. `db/` must exist (`mkdir -p db`) and be initialized with `python3 scripts/init_db.py`.

```bash
cd ~/grc-compliance-monitor
source venv/bin/activate
python3 scripts/generate_mock_findings.py
python3 monitor/monitor.py --mock
```

Expected output:
```
[MOCK] Written: .../db/mock_findings_YYYYMMDDTHHMMSSZ.json
[MONITOR] Run <uuid> started — 3 findings
[MONITOR] mfa-enabled-for-iam-console-access → CRITICAL
[MONITOR] s3-bucket-public-read-prohibited → CRITICAL
[MONITOR] restricted-ssh → CRITICAL
[MONITOR] Run complete — 3 processed, 0 errors, ~9s
```

---

## Run Live Pipeline (Bedrock + SNS)

```bash
cd ~/grc-compliance-monitor
source venv/bin/activate
python3 scripts/cron_runner.py
```

This polls S3 for findings in the last 7 hours and passes them to `run_monitor(mock=False)` — live Bedrock inference and SNS alerting.

---

## Invoke Lambda Manually (Test Event)

```bash
cat > /tmp/test-config-event.json << 'EOF'
{
  "version": "0",
  "id": "test-event-001",
  "detail-type": "Config Rules Compliance Change",
  "source": "aws.config",
  "time": "2026-06-22T21:48:00Z",
  "detail": {
    "configRuleName": "restricted-ssh",
    "resourceId": "sg-your-security-group-id",
    "resourceType": "AWS::EC2::SecurityGroup",
    "newEvaluationResult": {
      "complianceType": "NON_COMPLIANT",
      "annotation": "Security group allows unrestricted SSH access on port 22"
    }
  }
}
EOF

aws lambda invoke \
  --function-name compliance-monitor-ingestor \
  --payload fileb:///tmp/test-config-event.json \
  --region us-east-1 \
  /tmp/lambda-response.json

cat /tmp/lambda-response.json
# Expected: {"statusCode": 200, "body": "Finding written: source=compliance-monitor/..."}
```

---

## Redeploy Lambda After Code Change

```bash
cd ~/grc-compliance-monitor
source venv/bin/activate

zip -j lambda/ingestor.zip lambda/ingestor.py

aws lambda update-function-code \
  --function-name compliance-monitor-ingestor \
  --zip-file fileb://lambda/ingestor.zip \
  --region us-east-1
```

Verify update:

```bash
aws lambda get-function \
  --function-name compliance-monitor-ingestor \
  --query "Configuration.[LastModified,CodeSize]" \
  --output text
```

---

## Inspect SQLite Evidence

```bash
# Last 10 findings
sqlite3 ~/grc-compliance-monitor/db/compliance_findings.db \
  "SELECT config_rule, risk_level, created_at FROM compliance_findings ORDER BY created_at DESC LIMIT 10;"

# Full narrative for a specific rule
sqlite3 ~/grc-compliance-monitor/db/compliance_findings.db \
  "SELECT ai_narrative FROM compliance_findings WHERE config_rule='restricted-ssh' ORDER BY created_at DESC LIMIT 1;"

# Pipeline run history
sqlite3 ~/grc-compliance-monitor/db/compliance_findings.db \
  "SELECT run_id, trigger_source, findings_processed, duration_seconds, status, created_at FROM pipeline_runs ORDER BY created_at DESC LIMIT 5;"

# Finding counts by risk level
sqlite3 ~/grc-compliance-monitor/db/compliance_findings.db \
  "SELECT risk_level, COUNT(*) FROM compliance_findings GROUP BY risk_level;"
```

---

## Inspect S3 Findings

```bash
# List all compliance-monitor objects
aws s3 ls s3://your-s3-bucket/source=compliance-monitor/ --recursive

# Download and inspect a specific finding
aws s3 cp s3://your-s3-bucket/source=compliance-monitor/year=2026/month=06/your-uuid.json /tmp/finding.json
cat /tmp/finding.json
```

---

## Check Cron Log

```bash
cat ~/grc-compliance-monitor/logs/cron.log

# Tail for live cron output
tail -f ~/grc-compliance-monitor/logs/cron.log
```

Verify cron is registered:

```bash
crontab -l | grep grc-compliance-monitor
# Expected: 0 */6 * * * cd /home/your-username/grc-compliance-monitor && ...
```

---

## Verify EventBridge → Lambda Wiring

```bash
# Confirm rule is active
aws events describe-rule \
  --name org-compliance-drift \
  --query "State" --output text
# Expected: ENABLED

# Confirm Lambda is the target
aws events list-targets-by-rule \
  --rule org-compliance-drift \
  --query "Targets[*].[Id,Arn]" \
  --output text
# Expected: compliance-monitor-ingestor  arn:aws:lambda:...

# Confirm Lambda resource policy grants EventBridge invoke
aws lambda get-policy \
  --function-name compliance-monitor-ingestor \
  --query "Policy" --output text | python3 -m json.tool
```

---

## Verify GRCPlatformPolicy Version

```bash
aws iam get-policy \
  --policy-arn arn:aws:iam::your-aws-account-id:policy/GRCPlatformPolicy \
  --query "Policy.[DefaultVersionId,AttachmentCount]" \
  --output text
# Expected: v3  1
```

---

## Open Port 5002 (If Not Already Open)

```bash
sudo firewall-cmd --permanent --add-port=5002/tcp
sudo firewall-cmd --reload
sudo firewall-cmd --list-ports
# Expected output includes: 5002/tcp
```

---

## Pre-Push Checklist (Before Every Git Commit)

```bash
# 1. Confirm no sensitive files staged
git status
# .env, *.db, mock_findings_*.json, venv/ must NOT appear under "Changes to be committed"

# 2. Scan for account ID or usernames
git diff --cached | grep -E "123456789012|<your-username>|your-real-username"
# No output expected

# 3. Confirm .gitignore is committed
git ls-files .gitignore
# Expected: .gitignore
```

---

## Athena Cross-Join Query (grc-compliance-monitor + iam-auditor-ai) — not currently runnable

This repo's compliance findings live in a local SQLite table (`compliance_findings` in `db/compliance_findings.db`) — there is no Glue table by that name in `okta_siem_db` or anywhere else in this portfolio, so the query below **cannot run as written**. Verified ground truth as of this writing: `okta_siem_db` contains exactly `iam_audit_logs`, `mcig_governance_findings`, `okta_siem_logs`.

Building a real cross-join would require first shipping this repo's findings to the shared Glue catalog (see README's Known Limitations), at which point a query in this shape would become possible:

```sql
SELECT
  cf.config_rule,
  cf.resource_id,
  cf.risk_level,
  cf.created_at AS compliance_finding_time,
  ial.policy_name,
  ial.risk_score,
  ial.severity
FROM
  "okta_siem_db"."compliance_findings" cf  -- does not exist yet
JOIN
  "okta_siem_db"."iam_audit_logs" ial
  ON cf.resource_id = ial.resource_id
WHERE
  cf.risk_level IN ('CRITICAL', 'HIGH')
ORDER BY
  cf.created_at DESC
LIMIT 50;
```

## Reaching the dashboard from another machine

The dashboard binds to 127.0.0.1 by default, so it is not reachable from other hosts.
Use an SSH tunnel: `ssh -L 5002:127.0.0.1:5002 <user>@<host>`, then open http://127.0.0.1:5002 on the local machine.
VS Code Remote-SSH port forwarding also works.
Setting `DASHBOARD_HOST` to a non-loopback value exposes an unauthenticated dashboard (see SECURITY.md).
