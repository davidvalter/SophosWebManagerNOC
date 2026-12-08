"""Unit tests for credential vault encryption, key file fallback, and log masking."""

from __future__ import annotations

import logging
import os
from pathlib import Path

import pytest
from src.config import Settings, get_settings
from src.models import FirewallCredential
from src.security.crypto import (
    CryptoService,
    VaultConfigError,
    VaultDecryptionError,
    generate_fernet_key,
    get_crypto_service,
)
from src.security.masking import (
    MaskedFormatter,
    SecretMaskingFilter,
    mask_log_message,
    mask_xml_secrets,
    record_audit_log,
    redact_query_string,
    redact_sensitive_data,
)


def test_crypto_service_encrypts_firewall_credentials_without_plaintext() -> None:
    key = generate_fernet_key()
    crypto = CryptoService(key)

    plain_user = "brf-automate"
    plain_pass = "Sup3r!S3cret#Sophos2026"

    cred = FirewallCredential(
        firewall_id=1,
        encrypted_username=crypto.encrypt(plain_user),
        encrypted_password=crypto.encrypt(plain_pass),
    )

    assert cred.encrypted_username != plain_user
    assert cred.encrypted_password != plain_pass
    assert plain_user not in cred.encrypted_username
    assert plain_pass not in cred.encrypted_password
    assert crypto.decrypt(cred.encrypted_username) == plain_user
    assert crypto.decrypt(cred.encrypted_password) == plain_pass


def test_crypto_service_rejects_wrong_key_or_missing_config() -> None:
    crypto_a = CryptoService(generate_fernet_key())
    crypto_b = CryptoService(generate_fernet_key())
    ciphertext = crypto_a.encrypt("TopSecret!999")

    with pytest.raises(VaultDecryptionError):
        crypto_b.decrypt(ciphertext)

    with pytest.raises(VaultConfigError):
        CryptoService("")

    with pytest.raises(VaultConfigError):
        CryptoService("not-a-valid-fernet-key")


def test_vault_master_key_file_fallback_and_permission_warning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    key = generate_fernet_key()
    key_file = tmp_path / "vault.key"
    key_file.write_text(f"{key}\n", encoding="utf-8")
    os.chmod(key_file, 0o644)

    monkeypatch.setenv("VAULT_MASTER_KEY", "")
    monkeypatch.setenv("VAULT_MASTER_KEY_FILE", str(key_file))
    get_settings.cache_clear()

    try:
        with caplog.at_level(logging.WARNING, logger="sophos_manager.config"):
            crypto = get_crypto_service()

        assert "permissive mode" in caplog.text
        token = crypto.encrypt("firewall-pass")
        assert crypto.decrypt(token) == "firewall-pass"

        caplog.clear()
        os.chmod(key_file, 0o600)
        resolved = Settings(
            VAULT_MASTER_KEY="",
            VAULT_MASTER_KEY_FILE=str(key_file),
        ).resolve_vault_master_key()
        assert resolved == key
        assert "permissive mode" not in caplog.text
    finally:
        get_settings.cache_clear()


def test_missing_vault_key_file_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("VAULT_MASTER_KEY", "")
    monkeypatch.setenv("VAULT_MASTER_KEY_FILE", str(tmp_path / "does-not-exist.key"))
    get_settings.cache_clear()

    try:
        with pytest.raises(VaultConfigError):
            get_crypto_service()
    finally:
        get_settings.cache_clear()


def test_masking_helpers_redact_xml_tokens_and_queries() -> None:
    xml_payload = (
        '<Request APIVersion="2200.1">'
        "<Login><Username>apiuser</Username><Password>MyPass!123</Password></Login>"
        "<User><PasswordHash>abc123hash</PasswordHash><Password/></User>"
        "</Request>"
    )
    masked_xml = mask_xml_secrets(xml_payload)
    assert "MyPass!123" not in masked_xml
    assert "abc123hash" not in masked_xml
    assert "<Password>***</Password>" in masked_xml
    assert "<PasswordHash>***</PasswordHash>" in masked_xml
    assert "<Password/>" in masked_xml

    raw_log = (
        'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig '
        'Cookie: sophos_session=secret-cookie-val '
        '{"password": "json-password"} '
        'password=query-pass '
        "%3CPassword%3Eencoded-pass%3C%2FPassword%3E"
    )
    masked_log = mask_log_message(raw_log)
    for secret in (
        "eyJhbGciOiJIUzI1NiJ9.payload.sig",
        "secret-cookie-val",
        "json-password",
        "query-pass",
        "encoded-pass",
    ):
        assert secret not in masked_log

    masked_query = redact_query_string("page=2&token=secret-jwt&password=p123")
    assert "page=2" in masked_query
    assert "secret-jwt" not in masked_query
    assert "p123" not in masked_query


def test_logging_filter_and_formatter_mask_record_args() -> None:
    record = logging.LogRecord(
        name="sophos_manager.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Failed auth password=%s payload=%s",
        args=("InlineSecret1", {"api_key": "KeySecret2", "host": "fw-01"}),
        exc_info=None,
    )
    flt = SecretMaskingFilter()
    assert flt.filter(record) is True

    formatter = MaskedFormatter("%(levelname)s | %(message)s")
    rendered = formatter.format(record)
    assert "InlineSecret1" not in rendered
    assert "KeySecret2" not in rendered
    assert "fw-01" in rendered
    assert "password=***" in rendered


async def test_record_audit_log_redacts_nested_secrets(fake_db: object) -> None:
    redacted = redact_sensitive_data(
        {"username": "admin", "password": "plain", "nested": [{"token": "abc"}]}
    )
    assert redacted == {
        "username": "admin",
        "password": "***",
        "nested": [{"token": "***"}],
    }

    entry = await record_audit_log(
        fake_db,  # type: ignore[arg-type]
        operator="admin",
        action="firewall.update",
        target_type="firewall",
        target_id=7,
        details={"password": "do-not-store", "xml": "<Password>do-not-store</Password>"},
    )
    assert entry.details_json == {
        "password": "***",
        "xml": "<Password>***</Password>",
    }
