"""
Tests for the finding_key schema in scripts/init_db.py. Offline; each test
uses its own temporary SQLite database.
"""
import os
import sqlite3
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts import init_db as init_db_module
from scripts.init_db import migrate_finding_key

# Table definition as created before finding_key existed.
OLD_COMPLIANCE_FINDINGS_DDL = """
    CREATE TABLE IF NOT EXISTS compliance_findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        config_rule TEXT NOT NULL,
        resource_id TEXT,
        resource_type TEXT,
        compliance_type TEXT,
        risk_level TEXT,
        ai_narrative TEXT,
        raw_finding TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
"""


def _columns(conn):
    return [r[1] for r in conn.execute("PRAGMA table_info(compliance_findings)")]


def test_new_database_has_finding_key_and_unique_index(tmp_path, monkeypatch):
    db = str(tmp_path / "new.db")
    monkeypatch.setattr(init_db_module, "DB_PATH", db)
    init_db_module.init_db()
    conn = sqlite3.connect(db)
    assert "finding_key" in _columns(conn)
    conn.execute("INSERT INTO compliance_findings (config_rule, finding_key) VALUES ('r', 'k')")
    try:
        conn.execute("INSERT INTO compliance_findings (config_rule, finding_key) VALUES ('r', 'k')")
        raised = False
    except sqlite3.IntegrityError:
        raised = True
    assert raised
    conn.close()


def test_old_database_is_migrated_in_place_and_keeps_rows(tmp_path):
    conn = sqlite3.connect(str(tmp_path / "old.db"))
    conn.execute(OLD_COMPLIANCE_FINDINGS_DDL)
    conn.execute("INSERT INTO compliance_findings (config_rule, resource_id) VALUES ('old-rule-1', 'res-1')")
    conn.execute("INSERT INTO compliance_findings (config_rule, resource_id) VALUES ('old-rule-1', 'res-1')")
    conn.commit()
    assert "finding_key" not in _columns(conn)

    migrate_finding_key(conn)
    migrate_finding_key(conn)  # idempotent

    assert "finding_key" in _columns(conn)
    rows = conn.execute("SELECT config_rule, finding_key FROM compliance_findings").fetchall()
    assert rows == [("old-rule-1", None), ("old-rule-1", None)]
    conn.close()
