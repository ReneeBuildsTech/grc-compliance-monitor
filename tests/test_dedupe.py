"""
Offline tests for finding de-duplication in monitor/monitor.py. Each test uses
a temporary SQLite database; Bedrock and SNS are replaced with test doubles.
"""
import os
import sqlite3
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from monitor import monitor
from tests.test_init_db import OLD_COMPLIANCE_FINDINGS_DDL
from scripts.init_db import migrate_finding_key


class FakeSns:
    def __init__(self):
        self.published = []

    def publish(self, **kwargs):
        self.published.append(kwargs)


@pytest.fixture
def env(tmp_path, monkeypatch):
    db = tmp_path / "findings.db"
    conn = sqlite3.connect(db)
    conn.execute(OLD_COMPLIANCE_FINDINGS_DDL)
    conn.execute("""
        CREATE TABLE pipeline_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT UNIQUE, trigger_source TEXT,
            findings_processed INTEGER DEFAULT 0, duration_seconds REAL, status TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)
    """)
    migrate_finding_key(conn)
    conn.close()

    calls = []

    def fake_bedrock(finding):
        calls.append(finding)
        return {
            "risk_level": "CRITICAL",
            "ai_narrative": "test narrative",
            "recommendation": "",
            "config_rule": finding.get("config_rule", "unknown"),
            "resource_id": finding.get("resource_id", ""),
            "resource_type": finding.get("resource_type", ""),
            "compliance_type": finding.get("compliance_type", ""),
            "raw_finding": "{}",
        }

    fake_sns = FakeSns()
    monkeypatch.setattr(monitor, "DB_PATH", str(db))
    monkeypatch.setattr(monitor, "_invoke_bedrock", fake_bedrock)
    monkeypatch.setattr(monitor, "sns", fake_sns)
    monkeypatch.setattr(monitor, "SNS_TOPIC_ARN", "arn:aws:sns:us-east-1:test-account:test-topic")
    return {"db": str(db), "calls": calls, "sns": fake_sns}


def _count(db):
    conn = sqlite3.connect(db)
    n = conn.execute("SELECT COUNT(*) FROM compliance_findings").fetchone()[0]
    conn.close()
    return n


def _finding(**over):
    f = {
        "config_rule": "restricted-ssh",
        "resource_id": "sg-0fake0000",
        "resource_type": "AWS::EC2::SecurityGroup",
        "compliance_type": "NON_COMPLIANT",
        "annotation": "test annotation",
        "event_time": "2026-01-01T00:00:00Z",
    }
    f.update(over)
    return f


def test_same_finding_in_overlapping_runs_is_stored_once(env):
    monitor.run_monitor([_finding()])
    monitor.run_monitor([_finding()])
    assert _count(env["db"]) == 1


def test_second_pass_makes_no_bedrock_calls(env):
    monitor.run_monitor([_finding()])
    assert len(env["calls"]) == 1
    result = monitor.run_monitor([_finding()])
    assert len(env["calls"]) == 1
    assert result["processed"] == 0


def test_critical_finding_sends_sns_once_across_two_runs(env):
    monitor.run_monitor([_finding()])
    monitor.run_monitor([_finding()])
    assert len(env["sns"].published) == 1


def test_repeat_inside_one_batch_is_processed_once(env):
    monitor.run_monitor([_finding(), _finding()])
    assert len(env["calls"]) == 1
    assert _count(env["db"]) == 1


def test_old_schema_database_is_migrated_then_deduplicates(tmp_path, monkeypatch, env):
    old = tmp_path / "old.db"
    conn = sqlite3.connect(old)
    conn.execute(OLD_COMPLIANCE_FINDINGS_DDL)
    conn.execute("""
        CREATE TABLE pipeline_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT UNIQUE, trigger_source TEXT,
            findings_processed INTEGER DEFAULT 0, duration_seconds REAL, status TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)
    """)
    conn.execute("INSERT INTO compliance_findings (config_rule, resource_id) VALUES ('legacy-rule', 'res-1')")
    conn.commit()
    conn.close()
    monkeypatch.setattr(monitor, "DB_PATH", str(old))

    monitor.run_monitor([_finding()])
    monitor.run_monitor([_finding()])

    conn = sqlite3.connect(old)
    assert "finding_key" in [r[1] for r in conn.execute("PRAGMA table_info(compliance_findings)")]
    rules = [r[0] for r in conn.execute("SELECT config_rule FROM compliance_findings ORDER BY id")]
    conn.close()
    assert rules == ["legacy-rule", "restricted-ssh"]


def test_mock_mode_inserts_on_every_run_and_sends_no_sns(env):
    monitor.run_monitor([_finding()], mock=True)
    monitor.run_monitor([_finding()], mock=True)
    assert _count(env["db"]) == 2
    assert env["sns"].published == []


def test_findings_differing_in_a_stable_field_are_both_stored(env):
    monitor.run_monitor([
        _finding(event_time="2026-01-01T00:00:00Z"),
        _finding(event_time="2026-01-01T06:00:00Z"),
    ])
    assert _count(env["db"]) == 2
    assert len(env["calls"]) == 2


def test_none_and_missing_field_give_the_same_key():
    with_none = _finding(annotation=None)
    without = _finding()
    del without["annotation"]
    empty = _finding(annotation="")
    assert monitor._finding_key(with_none) == monitor._finding_key(without)
    assert monitor._finding_key(with_none) == monitor._finding_key(empty)


def test_field_boundary_shift_gives_a_different_key():
    a = _finding(config_rule="a", resource_id="bc")
    b = _finding(config_rule="ab", resource_id="c")
    assert monitor._finding_key(a) != monitor._finding_key(b)


def test_finding_without_identity_is_not_sent_or_stored(env, capsys):
    result = monitor.run_monitor([{}, {f: None for f in monitor._IDENTITY_FIELDS}])
    out = capsys.readouterr().out
    assert env["calls"] == []
    assert _count(env["db"]) == 0
    assert env["sns"].published == []
    assert out.count("[WARN]") == 2
    assert result["errors"] == 2
    assert "0 new, 0 skipped (already stored), 2 failed" in out


def _lose_the_race(env, monkeypatch, finding, risk_level="LOW"):
    """Store the finding, then run again with the pre-check reporting 'not stored'.

    This stands in for another process writing the same key between the
    pre-check and the write.
    """
    def fake_bedrock(f):
        env["calls"].append(f)
        return {
            "risk_level": risk_level,
            "ai_narrative": "test narrative",
            "recommendation": "",
            "config_rule": f.get("config_rule", "unknown"),
            "resource_id": f.get("resource_id", ""),
            "resource_type": f.get("resource_type", ""),
            "compliance_type": f.get("compliance_type", ""),
            "raw_finding": "{}",
        }

    monkeypatch.setattr(monitor, "_invoke_bedrock", fake_bedrock)
    monitor.run_monitor([finding])
    env["sns"].published.clear()
    monkeypatch.setattr(monitor, "_already_stored", lambda key: False)
    return monitor.run_monitor([finding])


def test_write_race_on_the_same_key_keeps_one_row_and_sends_no_alert(env, monkeypatch):
    result = _lose_the_race(env, monkeypatch, _finding())
    assert result["errors"] == 0
    assert result["processed"] == 0
    assert _count(env["db"]) == 1
    assert env["sns"].published == []


def test_write_race_on_a_critical_finding_sends_no_second_alert(env, monkeypatch):
    result = _lose_the_race(env, monkeypatch, _finding(), risk_level="CRITICAL")
    assert result["errors"] == 0
    assert _count(env["db"]) == 1
    assert len(env["calls"]) == 2
    assert env["sns"].published == []
