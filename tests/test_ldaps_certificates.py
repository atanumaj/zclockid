"""Tests for Samba LDAPS certificate inspection, regeneration, and custom upload."""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi import HTTPException
import pytest

from api.routers import certificates as cert_router
from api.schemas.cert_schema import LdapsRegenerateRequest, LdapsUploadRequest


def _make_cert_and_key(cn: str = "bdc.example.local"):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode("utf-8")
    return cert, cert_pem, key_pem


@pytest.fixture
def tmp_samba_tls(tmp_path, monkeypatch):
    tls_dir = tmp_path / "tls"
    tls_dir.mkdir()
    monkeypatch.setattr(cert_router, "SAMBA_TLS_DIR", str(tls_dir))
    monkeypatch.setattr(cert_router, "SAMBA_TLS_CERT_PATH", str(tls_dir / "cert.pem"))
    monkeypatch.setattr(cert_router, "SAMBA_TLS_KEY_PATH", str(tls_dir / "key.pem"))
    monkeypatch.setattr(cert_router, "SAMBA_TLS_CA_PATH", str(tls_dir / "ca.pem"))
    monkeypatch.setattr(cert_router, "log_audit", lambda *a, **kw: None)
    return tls_dir


def test_ldaps_missing_returns_missing_status(tmp_samba_tls):
    res = cert_router.get_ldaps_certificate()
    assert res.present is False
    assert res.status == "MISSING"


def test_ldaps_negative_serial_flagged(tmp_samba_tls):
    cert, cert_pem, _ = _make_cert_and_key()
    (tmp_samba_tls / "cert.pem").write_text(cert_pem)

    class _NegSerialCert:
        def __init__(self, inner):
            self._inner = inner

        def __getattr__(self, item):
            return getattr(self._inner, item)

        @property
        def serial_number(self):
            return -123456

    with patch.object(cert_router.x509, "load_pem_x509_certificate", return_value=_NegSerialCert(cert)):
        res = cert_router.get_ldaps_certificate()

    assert res.present is True
    assert res.serial_positive is False
    assert res.status == "NEGATIVE_SERIAL"
    assert res.warning and "negative or zero serial" in res.warning


def test_ldaps_regenerate_and_inspect(tmp_samba_tls, monkeypatch):
    calls = []
    monkeypatch.setattr(cert_router, "run_cmd", lambda cmd, timeout=30: (calls.append(cmd) or (0, "", "")))

    out = cert_router.regenerate_ldaps_certificate(
        LdapsRegenerateRequest(common_name="bdc.inetcsc.net", san_list=["192.168.180.44"], validity_days=365)
    )
    assert out["status"] == "success"
    assert calls == [["systemctl", "restart", "samba-ad-dc"]]
    assert (tmp_samba_tls / "cert.pem").exists()
    assert (tmp_samba_tls / "key.pem").exists()
    assert (tmp_samba_tls / "ca.pem").exists()

    inspected = cert_router.get_ldaps_certificate()
    assert inspected.present is True
    assert inspected.serial_positive is True
    assert inspected.status == "VALID"
    assert "bdc.inetcsc.net" in inspected.san_list
    assert "192.168.180.44" in inspected.san_list


def test_ldaps_regenerate_rollback_on_samba_failure(tmp_samba_tls, monkeypatch):
    (tmp_samba_tls / "cert.pem").write_text("OLD_CERT")
    (tmp_samba_tls / "key.pem").write_text("OLD_KEY")
    monkeypatch.setattr(cert_router, "run_cmd", lambda cmd, timeout=30: (1, "", "unit failed"))

    with pytest.raises(HTTPException) as exc:
        cert_router.regenerate_ldaps_certificate(LdapsRegenerateRequest(common_name="bdc.inetcsc.net"))
    assert exc.value.status_code == 500
    assert (tmp_samba_tls / "cert.pem").read_text() == "OLD_CERT"
    assert (tmp_samba_tls / "key.pem").read_text() == "OLD_KEY"


def test_ldaps_upload_valid_and_rejects_mismatch_or_negative_serial(tmp_samba_tls, monkeypatch):
    monkeypatch.setattr(cert_router, "run_cmd", lambda cmd, timeout=30: (0, "", ""))
    cert, cert_pem, key_pem = _make_cert_and_key("ldaps.inetcsc.net")
    _, _, other_key_pem = _make_cert_and_key("other.inetcsc.net")

    # Key mismatch -> 400
    with pytest.raises(HTTPException) as exc_mismatch:
        cert_router.upload_ldaps_certificate(LdapsUploadRequest(cert_pem=cert_pem, key_pem=other_key_pem))
    assert exc_mismatch.value.status_code == 400

    # Negative serial -> 400
    class _NegSerialCert:
        def __init__(self, inner):
            self._inner = inner

        def __getattr__(self, item):
            return getattr(self._inner, item)

        @property
        def serial_number(self):
            return -99

    with patch.object(cert_router.x509, "load_pem_x509_certificate", return_value=_NegSerialCert(cert)):
        with pytest.raises(HTTPException) as exc_neg:
            cert_router.upload_ldaps_certificate(LdapsUploadRequest(cert_pem=cert_pem, key_pem=key_pem))
        assert exc_neg.value.status_code == 400

    # Valid upload -> succeeds
    res = cert_router.upload_ldaps_certificate(LdapsUploadRequest(cert_pem=cert_pem, key_pem=key_pem))
    assert res["status"] == "success"
    inspected = cert_router.get_ldaps_certificate()
    assert inspected.status == "VALID"
    assert inspected.serial_positive is True
