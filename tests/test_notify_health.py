"""Offline unit tests for the control-health SMTP notifier."""
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
import os
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest


ROOT = Path(__file__).resolve().parents[1]
NOTIFIER_PATH = ROOT / "ansible/roles/monitoring/files/notify-health"


def _load_notifier():
    loader = SourceFileLoader("notify_health_mod", str(NOTIFIER_PATH))
    spec = spec_from_loader("notify_health_mod", loader)
    mod = module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_parse_env_and_build_alert_and_recovery_emails():
    mod = _load_notifier()
    env = mod.parse_env_file(
        "# comment\n"
        "SMTP_HOST=smtp.example.test:465\n"
        "SMTP_USER='alerts@example.test'\n"
        'SMTP_FROM="alerts@example.test"\n'
        "SMTP_TO=ops@example.test\n"
    )
    assert env["SMTP_HOST"] == "smtp.example.test:465"
    assert env["SMTP_USER"] == "alerts@example.test"

    alert = mod.build_email(
        {"host": "control-01", "checked_at": "2026-12-31T20:00:00Z", "healthy": False, "failures": ["nginx.service: inactive"]},
        "alerts@example.test",
        "ops@example.test",
    )
    assert "[ALERT]" in alert["Subject"]
    assert "nginx.service: inactive" in alert.get_content()

    ok = mod.build_email(
        {"host": "control-01", "checked_at": "2026-12-31T20:05:00Z", "healthy": True, "failures": []},
        "alerts@example.test",
        "ops@example.test",
    )
    assert "[RECOVERED]" in ok["Subject"]


def test_send_email_uses_tls_for_465_and_starttls_for_587():
    mod = _load_notifier()
    msg = mod.build_email(
        {"host": "control-01", "checked_at": "2026-12-31T20:00:00Z", "healthy": True, "failures": []},
        "alerts@example.test",
        "ops@example.test",
    )
    cfg465 = {
        "host": "smtp.example.test",
        "port": 465,
        "user": "alerts@example.test",
        "password": "synthetic-test-value",  # pragma: allowlist secret
        "from_address": "alerts@example.test",
        "to_address": "ops@example.test",
    }
    with patch.object(mod.smtplib, "SMTP_SSL") as mock_ssl:
        client = MagicMock()
        mock_ssl.return_value.__enter__.return_value = client
        mod.send_email(cfg465, msg)
        mock_ssl.assert_called_once()
        client.login.assert_called_once_with("alerts@example.test", "synthetic-test-value")  # pragma: allowlist secret
        client.send_message.assert_called_once_with(msg)

    cfg587 = dict(cfg465, port=587)
    with patch.object(mod.smtplib, "SMTP") as mock_smtp:
        client = MagicMock()
        mock_smtp.return_value.__enter__.return_value = client
        mod.send_email(cfg587, msg)
        mock_smtp.assert_called_once()
        client.starttls.assert_called_once()
        client.login.assert_called_once_with("alerts@example.test", "synthetic-test-value")  # pragma: allowlist secret
        client.send_message.assert_called_once_with(msg)


def test_check_protected_file_rejects_world_readable(tmp_path):
    mod = _load_notifier()
    f = tmp_path / "env"
    f.write_text("SMTP_HOST=smtp.example.test:465\n", encoding="utf-8")
    os.chmod(f, 0o644)
    with pytest.raises(ValueError):
        mod._check_protected_file(f)
