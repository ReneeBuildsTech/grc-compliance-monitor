"""
Offline tests for the dashboard bind address in dashboard.py. Importing the
module only builds the Flask app and reads .env (no network, AWS or database
access); load_dotenv is replaced so a local .env cannot affect the result.
"""
import importlib
import os
import sys

import dotenv

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import dashboard


def _reload_dashboard(monkeypatch):
    monkeypatch.setattr(dotenv, "load_dotenv", lambda *a, **k: False)
    return importlib.reload(dashboard)


def test_default_host_is_loopback(monkeypatch):
    monkeypatch.delenv("DASHBOARD_HOST", raising=False)
    assert _reload_dashboard(monkeypatch).DASHBOARD_HOST == "127.0.0.1"


def test_dashboard_host_env_overrides_default(monkeypatch):
    monkeypatch.setenv("DASHBOARD_HOST", "0.0.0.0")
    assert _reload_dashboard(monkeypatch).DASHBOARD_HOST == "0.0.0.0"
