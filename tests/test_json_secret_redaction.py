"""
Tests for JSON-style secret redaction in app.gui.workspace_panels.sanitize_log_message.

These tests run headless (no GUI) and do not require Qt.
"""

from __future__ import annotations

import pathlib
import sys

_ROOT = pathlib.Path(__file__).parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from app.gui.workspace_panels import sanitize_log_message


def test_redacts_json_api_key():
    """JSON-style API key should be redacted."""
    msg = '{"api_key": "sk-abc123XYZ456secrettoken"}'
    result = sanitize_log_message(msg)
    assert "[REDACTED]" in result
    assert "sk-abc123XYZ456secrettoken" not in result


def test_redacts_json_password():
    """JSON-style password should be redacted."""
    msg = '{"password": "supersecret123"}'
    result = sanitize_log_message(msg)
    assert "[REDACTED]" in result
    assert "supersecret123" not in result


def test_redacts_json_secret():
    """JSON-style secret should be redacted."""
    msg = '{"secret": "myTopSecret"}'
    result = sanitize_log_message(msg)
    assert "[REDACTED]" in result
    assert "myTopSecret" not in result


def test_redacts_json_token():
    """JSON-style token should be redacted."""
    msg = '{"access_token": "ya29.a0AfH6SMB"}'
    result = sanitize_log_message(msg)
    assert "[REDACTED]" in result
    assert "ya29.a0AfH6SMB" not in result


def test_redacts_json_bearer_token():
    """JSON-style bearer token should be redacted."""
    msg = '{"bearer_token": "hYv7kLmN9pQ2rT"}'
    result = sanitize_log_message(msg)
    assert "[REDACTED]" in result
    assert "hYv7kLmN9pQ2rT" not in result


def test_redacts_json_private_key_placeholder():
    """JSON-style private key field should be redacted."""
    msg = '{"private_key": "-----BEGIN PRIVATE KEY-----"}'
    result = sanitize_log_message(msg)
    assert "[REDACTED]" in result
    assert "BEGIN PRIVATE KEY" not in result


def test_redacts_single_quoted_json_keys():
    """Single-quoted JSON keys should be redacted too."""
    msg = "{'api_key': 'sk-testvalue123456'}"
    result = sanitize_log_message(msg)
    assert "[REDACTED]" in result
    assert "sk-testvalue123456" not in result


def test_does_not_redact_harmless_json():
    """Harmless JSON data should NOT be redacted."""
    msg = '{"version": "1.0.0", "status": "ok"}'
    result = sanitize_log_message(msg)
    assert result == msg  # unchanged


def test_does_not_redact_non_secret_keys():
    """Non-secret keys should not be redacted."""
    msg = '{"app_name": "MyApp", "debug_mode": false}'
    result = sanitize_log_message(msg)
    assert result == msg  # unchanged


def test_redacts_json_key_value_colon_with_spaces():
    """JSON with spaces around colon should be redacted."""
    msg = '{ "password" : "secret123" }'
    result = sanitize_log_message(msg)
    assert "[REDACTED]" in result
    assert "secret123" not in result


def test_mixed_content_redacts_only_secrets():
    """Only secret fields should be redacted in mixed JSON."""
    msg = '{"app_name": "TestApp", "api_key": "sk-hidden", "version": "1.0"}'
    result = sanitize_log_message(msg)
    assert "[REDACTED]" in result
    assert "sk-hidden" not in result
    assert "TestApp" in result
    assert "1.0" in result


def test_json_secret_with_underscore_key():
    """Keys with underscores should be redacted."""
    msg = '{"access_token": "tok123", "client_secret": "cli456"}'
    result = sanitize_log_message(msg)
    assert "[REDACTED]" in result
    assert "tok123" not in result
    assert "cli456" not in result


def test_case_insensitive_json_keys():
    """JSON keys should be matched case-insensitively."""
    msg = '{"API_KEY": "sk-test123456789012"}'
    result = sanitize_log_message(msg)
    assert "[REDACTED]" in result
    assert "sk-test123456789012" not in result


def test_log_with_json_and_plaintext_both_redacted():
    """Both JSON-style and plaintext secrets in same message should be redacted."""
    msg = '{"api_key": "sk-json"} and password=plaintext'
    result = sanitize_log_message(msg)
    assert "[REDACTED]" in result
    assert "sk-json" not in result
    assert "plaintext" not in result


def test_redacts_standalone_token_and_spaced_value():
    """Standalone 'token' key and values with spaces should be redacted."""
    msg = '{"token": "Bearer eyJhbGciOiJIUzI1NiJ9.payload"}'
    result = sanitize_log_message(msg)
    assert "[REDACTED]" in result
    assert "eyJhbGciOiJIUzI1NiJ9" not in result


def test_redacts_refresh_token_and_secret_key():
    """Additional common JSON secret keys should be redacted."""
    msg = '{"refresh_token": "rt_98765", "secret_key": "sk_live_444"}'
    result = sanitize_log_message(msg)
    assert "[REDACTED]" in result
    assert "rt_98765" not in result
    assert "sk_live_444" not in result


def test_redacts_escaped_json_secrets_in_logs():
    """Escaped JSON payloads inside log lines should be redacted."""
    msg = r'Request payload: {\"api_key\": \"sk-escaped-secret-99\"}'
    result = sanitize_log_message(msg)
    assert "[REDACTED]" in result
    assert "sk-escaped-secret-99" not in result


def test_does_not_redact_similar_harmless_keys():
    """Harmless keys with secret-like prefixes should NOT be redacted."""
    msg = '{"token_count": "42", "password_policy": "strong"}'
    result = sanitize_log_message(msg)
    assert result == msg



if __name__ == "__main__":
    tests = [
        test_redacts_json_api_key,
        test_redacts_json_password,
        test_redacts_json_secret,
        test_redacts_json_token,
        test_redacts_json_bearer_token,
        test_redacts_json_private_key_placeholder,
        test_redacts_single_quoted_json_keys,
        test_does_not_redact_harmless_json,
        test_does_not_redact_non_secret_keys,
        test_redacts_json_key_value_colon_with_spaces,
        test_mixed_content_redacts_only_secrets,
        test_json_secret_with_underscore_key,
        test_case_insensitive_json_keys,
        test_log_with_json_and_plaintext_both_redacted,
    ]
    passed = 0
    failed = 0
    for t in tests:
        try:
            t()
            print(f"PASS: {t.__name__}")
            passed += 1
        except AssertionError as exc:
            print(f"FAIL: {t.__name__}: {exc}")
            failed += 1
        except Exception as exc:  # noqa: BLE001
            print(f"ERROR: {t.__name__}: {exc}")
            failed += 1
    print(f"\n{passed} passed, {failed} failed out of {len(tests)}")
    sys.exit(1 if failed else 0)
