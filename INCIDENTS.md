# Incident Log — grc-compliance-monitor

This file documents operational incidents that occurred during the initial build and deployment of grc-compliance-monitor. Incidents are recorded to support post-incident review, inform future operators, and satisfy audit trail requirements.

---

## INC-001 — VM System Clock Skew Blocking All AWS API Calls

| Field | Value |
|---|---|
| **Incident ID** | INC-001 |
| **Date** | 2026-06-22 |
| **Severity** | High |
| **Status** | Resolved |
| **Duration** | ~25 minutes |
| **Affected component** | All AWS CLI and boto3 API calls from `rhel10-iam` VM |
| **Impact** | Prerequisites checklist failed; no AWS API calls could be made; grc-compliance-monitor build blocked at Step 0 |

---

### Summary

All AWS API calls failed with `SignatureDoesNotMatch` at the start of the grc-compliance-monitor build session. The VM system clock had drifted approximately 24 minutes behind real UTC time. AWS requires request signatures to be within 15 minutes of server time — the drift exceeded this threshold in both directions during recovery attempts, making the fix non-trivial.

---

### Timeline

| Time (EDT) | Event |
|---|---|
| ~12:15 | Prerequisites checklist run; `aws sts get-caller-identity` returns `SignatureDoesNotMatch` — signature timestamp `161532Z` rejected; AWS current time `163928Z` |
| ~12:17 | `sudo timedatectl set-ntp true` executed; NTP service reports active but `System clock synchronized: no`; RTC time shows `16:40:59` (~24 min ahead of system clock) |
| ~12:18 | `sudo chronyc makestep` executed; AWS call still fails — signature timestamp unchanged at `161825Z` |
| ~12:19 | `sudo timedatectl set-time` attempted; fails with `Failed to set time: Automatic time synchronization is enabled` |
| ~12:20 | NTP disabled via `sudo timedatectl set-ntp false`; manual time set to `16:44:00 UTC`; AWS returns `Signature not yet current` — signature `204400Z` is in the future relative to AWS time `165806Z` |
| ~12:21 | Root cause identified — `timedatectl set-time` interprets input as local time (EDT = UTC-4); but the clock is already applying the offset, resulting in the value being doubled: `16:44 local → 20:44 UTC` sent to AWS |
| ~12:22 | Correct fix: set time using local EDT value matching AWS UTC target; `sudo timedatectl set-time "2026-06-22 12:46:00"` (EDT equivalent of AWS UTC `16:46`); `aws sts get-caller-identity` returns successfully |
| ~12:23 | NTP re-enabled via `sudo timedatectl set-ntp true` to prevent future drift |

---

### Root Causes

**RC-1: VM RTC drift**
The hardware clock (RTC) on the RHEL 10 VM was approximately 24 minutes ahead of real UTC. The system clock had not synchronized from the RTC drift, resulting in a 24-minute lag behind real time. This exceeded the AWS 15-minute signature window.

**RC-2: NTP did not step the clock immediately**
`timedatectl set-ntp true` activates the NTP service but uses gradual drift correction by default — it does not immediately jump the clock. `chronyc makestep` forces an immediate step, but on this system it did not take effect before the next AWS call was attempted.

**RC-3: `timedatectl set-time` doubles the UTC offset**
When NTP is disabled and `timedatectl set-time` is called with a UTC value (e.g., `16:44:00`), the system interprets the input as local time and converts it to UTC by applying the EDT offset (UTC-4). The resulting UTC time sent in the AWS signature was `20:44:00Z` — 4 hours ahead of real UTC — causing `Signature not yet current` errors in the opposite direction.

---

### Resolution Steps

1. Disabled NTP to allow manual time set:
   ```bash
   sudo timedatectl set-ntp false
   ```

2. Set system time using the local EDT equivalent of the current AWS UTC time:
   ```bash
   sudo timedatectl set-time "2026-06-22 12:46:00"
   # 12:46 EDT = 16:46 UTC — within AWS 15-minute window
   ```

3. Re-enabled NTP to prevent future drift:
   ```bash
   sudo timedatectl set-ntp true
   ```

4. Verified AWS auth restored:
   ```bash
   aws sts get-caller-identity
   # Returns Account, UserId, Arn — confirmed
   ```

---

### Remediations Applied

| Remediation | Implementation |
|---|---|
| Clock sync procedure documented | `RUNBOOK.md` — Session startup checklist includes clock verification step |
| NTP re-enabled after fix | Prevents recurrence between sessions |
| AWS error timestamp reading documented | Error message `is now earlier than X (Y - 15 min.)` gives exact AWS current time; use `Y` minus 15 minutes as the set-time target in UTC, then convert to local timezone |

---

### Operator Notes

- The AWS `SignatureDoesNotMatch` error message always contains the current AWS server time in the format `(20260622T163928Z - 15 min.)`. The value in parentheses before `- 15 min.` is the AWS current UTC time. Convert this to local time before calling `timedatectl set-time`.
- `chronyc makestep` is the correct tool but may not take effect instantly on RHEL 10 depending on NTP server reachability. If `makestep` does not resolve the issue within one retry, fall back to the manual `set-ntp false` → `set-time` → `set-ntp true` procedure.
- This incident is likely to recur after extended VM suspend/resume cycles, which cause RTC drift. Add clock verification to every session startup — see `RUNBOOK.md`.

---

## INC-002 — `venv/` and Sensitive Files Committed to Public Repo

| Field | Value |
|---|---|
| **Incident ID** | INC-002 |
| **Date** | 2026-06-22 |
| **Severity** | Medium |
| **Status** | Resolved |
| **Duration** | ~15 minutes |
| **Affected component** | GitHub repository `grc-compliance-monitor` |
| **Impact** | `venv/` (thousands of package files), `.env`, and `*.db` files committed and pushed to remote before gitignore was applied |

---

### Summary

The initial `git add -A` and push included the entire `venv/` directory, the `.env` file, and SQLite database files. The `.gitignore` had been created but the patterns had not been staged before the first commit. The `.env` file contained non-credential configuration values (SNS ARN, model ID, guardrail ID, S3 bucket name) — no AWS access keys or passwords were exposed. The `venv/` commit bloated the repository history with thousands of package files.

---

### Timeline

| Time (EDT) | Event |
|---|---|
| ~17:48 | `git add -A` run; `.gitignore` present but patterns not yet committed |
| ~17:49 | `git commit` and `git push` executed; 4360 objects pushed including full `venv/` tree, `.env`, and `*.db` files |
| ~17:50 | Output reviewed; `venv/` inclusion identified from `create mode` lines in push output |
| ~17:51 | Sensitive file exposure confirmed — `.env` and `*.db` visible in GitHub UI |
| ~17:52 | `git rm -r --cached venv/` executed; `venv/` staged for removal |
| ~17:53 | `.gitignore` updated with `venv/`, `.env`, `*.db`, `db/mock_findings_*.json` patterns |
| ~17:54 | Cleanup commit pushed; GitHub UI confirmed clean |
| ~17:55 | `.env` content reviewed for credential exposure — no AWS access keys, secret keys, or passwords present; SNS ARN, model ID, guardrail ID assessed as low-risk without accompanying credentials |

---

### Root Causes

**RC-1: `.gitignore` not staged before first `git add -A`**
The `.gitignore` file was created and written, but `git add -A` was run before the ignore patterns were committed. Git applies `.gitignore` rules only to untracked files — once files are staged, they remain staged regardless of `.gitignore` content.

**RC-2: `.gitignore` patterns incomplete at time of first commit**
The initial `.gitignore` did not include `.env`, `*.db`, or `db/mock_findings_*.json` patterns. These were added only after the exposure was identified.

---

### Resolution Steps

1. Removed `venv/` from git tracking:
   ```bash
   git rm -r --cached venv/
   ```

2. Removed `.env` and database files from tracking:
   ```bash
   git rm --cached .env db/compliance_findings.db db/mock_findings_*.json
   ```

3. Updated `.gitignore` with all required patterns:
   ```
   .env
   *.db
   venv/
   logs/
   __pycache__/
   *.pyc
   *.pyo
   /tmp/
   .DS_Store
   db/mock_findings_*.json
   ```

4. Committed cleanup and pushed:
   ```bash
   git commit -m "chore: remove venv, .env, and db files from tracking"
   git push origin main
   ```

5. Assessed git history exposure — `.env` values reviewed; no credential rotation required (no AWS access keys, secret keys, or passwords in `.env`; values are configuration identifiers not usable without accompanying AWS credentials).

---

### Remediations Applied

| Remediation | Implementation |
|---|---|
| `.gitignore` completed before any future `git add` | All sensitive patterns now present and committed |
| `.env` content documented as non-credential | Confirmed: SNS ARN, model ID, guardrail ID, bucket name, port, region — none usable without AWS credentials |
| Pre-push checklist added to `RUNBOOK.md` | `git status` review step added before every commit |

---

### Operator Notes

- Always run `git status` and review staged files before `git commit` on a public repo.
- The `.env` values exposed in this incident (SNS ARN, guardrail ID, bucket name) are low-risk without accompanying AWS credentials. The IAM boundary is the actual security control.
- **Correction (pre-public-release audit pass):** the original "declined history rewrite" assessment above reviewed `.env` only. It missed that `db/compliance_findings.db` (committed in the same initial commit) contains the real AWS account ID embedded in AI-generated risk narrative text and a `resource_id` field, and that a committed `monitor/__pycache__/*.pyc` file contains the real local username in compiled absolute-path string constants. Both are more than "configuration identifiers, not secrets" — the account ID in particular is exactly the kind of value this portfolio treats as sensitive elsewhere. History was subsequently purged via `git filter-repo` (see CHANGELOG's `[Unreleased]` section) once this was caught.

---

*No additional incidents recorded for grc-compliance-monitor v1.0.0.*
