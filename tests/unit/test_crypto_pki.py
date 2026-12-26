"""Unit tests for Cisco ASA crypto-pki public CA / SAML IdP certificate installation."""

from __future__ import annotations

import base64
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from carve.core.engine import Engine
from carve.core.models import ChangeAction, Plan, RiskSeverity
from carve.core.plugin import PlanContext, ValidationContext, default_registry
from carve.platforms.cisco_asa.plugins.crypto_pki import (
    CryptoPkiPlugin,
    extract_cert_serial,
    normalize_cert_base64,
    parse_crypto_pki,
    parse_installed_certs,
    parse_saml_idp_refs,
)
from carve.transport.mock import MockSession
from carve.transport.session import NetmikoSession


def _der_tlv(tag: int, value: bytes) -> bytes:
    length = len(value)
    if length < 0x80:
        len_bytes = bytes([length])
    else:
        enc = length.to_bytes((length.bit_length() + 7) // 8, "big")
        len_bytes = bytes([0x80 | len(enc)]) + enc
    return bytes([tag]) + len_bytes + value


def _make_der_cert(serial_bytes: bytes, *, v3: bool = True, pad_len: int = 120) -> bytes:
    """Construct a minimal RFC 5280 ASN.1 DER X.509 certificate with the given serial."""
    tbs_parts: list[bytes] = []
    if v3:
        # version [0] EXPLICIT INTEGER 2 (v3)
        tbs_parts.append(_der_tlv(0xA0, _der_tlv(0x02, b"\x02")))
    tbs_parts.append(_der_tlv(0x02, serial_bytes))
    # Dummy trailing fields so base64 spans multiple 64-char lines
    tbs_parts.append(_der_tlv(0x30, b"\x06\x03\x55\x04\x03" + b"\x00" * pad_len))
    tbs = _der_tlv(0x30, b"".join(tbs_parts))
    sig_alg = _der_tlv(0x30, b"\x05\x00")
    sig_val = _der_tlv(0x03, b"\x00\x01\x02\x03")
    return _der_tlv(0x30, tbs + sig_alg + sig_val)


def _to_pem(der: bytes) -> str:
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n"


CERT_A_DER = _make_der_cert(bytes.fromhex("01abcdef1234"))
CERT_A_PEM = _to_pem(CERT_A_DER)
CERT_A_B64 = base64.b64encode(CERT_A_DER).decode("ascii")
CERT_A_SERIAL = "1abcdef1234"

# Leading 0x00 DER sign-padding byte for MSB >= 0x80
CERT_B_DER = _make_der_cert(bytes.fromhex("009f8e7d6c5b4a392817"))
CERT_B_PEM = _to_pem(CERT_B_DER)
CERT_B_SERIAL = "9f8e7d6c5b4a392817"

# X.509 v1 certificate (no explicit [0] version tag)
CERT_V1_DER = _make_der_cert(bytes.fromhex("0042"), v3=False)
CERT_V1_PEM = _to_pem(CERT_V1_DER)


def test_extract_cert_serial_pem_b64_v1_and_msb_padding():
    assert extract_cert_serial(CERT_A_PEM) == CERT_A_SERIAL
    assert extract_cert_serial(CERT_A_B64) == CERT_A_SERIAL
    assert extract_cert_serial(CERT_B_PEM) == CERT_B_SERIAL
    assert extract_cert_serial(CERT_V1_PEM) == "42"
    wrapped = normalize_cert_base64(CERT_A_PEM)
    assert all(len(line) <= 64 for line in wrapped.splitlines())
    assert len(wrapped.splitlines()) >= 3


def test_validate_rejects_private_keys_and_invalid_certs():
    plugin = CryptoPkiPlugin()
    priv_key = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIBOgIBAAJBALeFakeKeyMaterial==\n"
        "-----END RSA PRIVATE KEY-----\n"
    )
    issues = plugin.validate(
        {"trustpoints": [{"name": "TP_BAD", "cert": priv_key}]},
        ValidationContext(),
    )
    assert len(issues) == 1
    assert "Private keys are not allowed" in issues[0].message
    assert issues[0].path == "trustpoints[0].cert"

    ec_priv = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"
    with pytest.raises(ValueError, match="Private keys are not allowed"):
        extract_cert_serial(ec_priv)

    bad_issues = plugin.validate(
        {"trustpoints": [{"name": "TP_CORRUPT", "cert": "not-valid-base64!!!"}]},
        ValidationContext(),
    )
    assert len(bad_issues) == 1
    assert "Base64" in bad_issues[0].message

    ok_issues = plugin.validate(
        {"trustpoints": [{"name": "TP_OK", "cert": CERT_A_PEM, "cert_type": "ca"}]},
        ValidationContext(),
    )
    assert ok_issues == []


def test_parse_installed_certs_and_saml_refs():
    certs_out = """\
CA Certificate
  Status: Available
  Certificate Serial Number: 01:ab:cd:ef:12:34
  Certificate Usage: Signature
  Associated Trustpoints: TP_ROOT_CA

Certificate
  Status: Available
  Certificate Serial Number: 00:9f:8e:7d:6c:5b:4a:39:28:17
  Certificate Usage: General Purpose
  Associated Trustpoints: TP_SAML_IDP
"""
    parsed = parse_installed_certs(certs_out)
    assert parsed == {
        "TP_ROOT_CA": {"ca": CERT_A_SERIAL},
        "TP_SAML_IDP": {"identity": CERT_B_SERIAL},
    }

    webvpn_out = """\
webvpn
 saml idp https://idp.example.com/tenant-1
  url sign-in https://idp.example.com/login
  trustpoint idp TP_SAML_IDP
 saml idp https://idp.example.com/tenant-2
  trustpoint idp TP_OTHER
"""
    assert parse_saml_idp_refs(webvpn_out, "TP_SAML_IDP") == [
        "https://idp.example.com/tenant-1"
    ]
    assert parse_saml_idp_refs(webvpn_out, "TP_MISSING") == []


def test_plan_cert_managed_add_noop_and_serial_drift():
    plugin = CryptoPkiPlugin()
    desired = {
        "trustpoints": [
            {
                "name": "TP_ROOT_CA",
                "enrollment": "terminal",
                "revocation_check": "none",
                "id_usage": False,
                "ca_check": False,
                "cert_type": "ca",
                "cert": CERT_A_PEM,
                "nointeractive": True,
            },
            {
                "name": "TP_MANUAL_SSL",
                "enrollment": "pkcs12",
            },
        ]
    }

    # 1. Empty device -> ADD both trustpoints (cert-managed + config-only exempt)
    empty_live = parse_crypto_pki("", "", "")
    sp_add = plugin.plan(desired, empty_live, PlanContext())
    assert len(sp_add.changes) == 2
    c_cert = sp_add.changes[0]
    assert c_cert.action == ChangeAction.ADD
    assert c_cert.metadata["cert_install"]["expected_serial"] == CERT_A_SERIAL
    assert c_cert.risks[0].severity == RiskSeverity.HIGH
    assert any("crypto ca authenticate TP_ROOT_CA nointeractive" in cmd for cmd in c_cert.commands)
    assert sp_add.changes[1].metadata == {}  # exempt trustpoint has no cert_install metadata

    # 2. Matching persisted config (ASA omits revocation-check none / no id-usage) -> NOOP
    live_synced = parse_crypto_pki(
        """\
crypto ca trustpoint TP_ROOT_CA
 enrollment terminal
 no ca-check
crypto ca trustpoint TP_MANUAL_SSL
 enrollment pkcs12
""",
        "",
        """\
CA Certificate
  Certificate Serial Number: 01:ab:cd:ef:12:34
  Associated Trustpoints: TP_ROOT_CA
""",
    )
    sp_noop = plugin.plan(desired, live_synced, PlanContext())
    assert sp_noop.changes == []

    # 3. Drifted serial -> UPDATE and different plan_hash
    desired_rotated = {
        "trustpoints": [
            {**desired["trustpoints"][0], "cert": CERT_B_PEM},
            desired["trustpoints"][1],
        ]
    }
    sp_rot = plugin.plan(desired_rotated, live_synced, PlanContext())
    assert len(sp_rot.changes) == 1
    assert sp_rot.changes[0].action == ChangeAction.UPDATE
    assert sp_rot.changes[0].metadata["cert_install"]["exists"] is True
    assert sp_rot.changes[0].metadata["cert_install"]["expected_serial"] == CERT_B_SERIAL

    p1 = Plan(host="asav", sections=[sp_add]).seal()
    p2 = Plan(host="asav", sections=[sp_rot]).seal()
    assert p1.plan_hash != p2.plan_hash
    # Approved plan JSON round-trip preserves metadata and hash
    reloaded = Plan.from_json(p2.to_json())
    assert reloaded.verify_hash()
    reloaded_meta = reloaded.sections[0].changes[0].metadata["cert_install"]
    assert reloaded_meta["expected_serial"] == CERT_B_SERIAL


def test_apply_ca_cert_nointeractive_and_interactive_prompt():
    plugin = CryptoPkiPlugin()

    # Case A: CA cert with nointeractive=True (no yes prompt)
    desired_nointer = {
        "trustpoints": [
            {"name": "TP_CA_AUTO", "cert_type": "ca", "cert": CERT_A_PEM, "nointeractive": True}
        ]
    }
    sp = plugin.plan(desired_nointer, parse_crypto_pki("", "", ""), PlanContext())
    s1 = MockSession()
    res1 = plugin.apply(sp, s1)
    assert res1.success
    assert not s1.in_config_mode
    assert s1.timing_commands[0] == "crypto ca authenticate TP_CA_AUTO nointeractive"
    assert s1.timing_commands[-1] == "quit"
    assert "yes" not in s1.timing_commands

    # Case B: CA cert with nointeractive=False (answers yes to acceptance prompt)
    desired_inter = {
        "trustpoints": [
            {"name": "TP_CA_PROMPT", "cert_type": "ca", "cert": CERT_A_PEM, "nointeractive": False}
        ]
    }
    sp2 = plugin.plan(desired_inter, parse_crypto_pki("", "", ""), PlanContext())
    def _prompt_handler(sess: MockSession, cmd: str) -> str:
        if cmd == "quit":
            return (
                "INFO: Certificate has the following attributes:\n"
                "Do you accept this certificate? [yes/no]: "
            )
        return ""
    s2 = MockSession(timing_handler=_prompt_handler)
    res2 = plugin.apply(sp2, s2)
    assert res2.success
    assert not s2.in_config_mode
    assert s2.timing_commands[0] == "crypto ca authenticate TP_CA_PROMPT"
    assert s2.timing_commands[-2:] == ["quit", "yes"]


def test_apply_saml_idp_identity_cert_unbind_delete_recreate_rebind():
    plugin = CryptoPkiPlugin()
    desired = {
        "trustpoints": [
            {
                "name": "TP_IDP",
                "enrollment": "terminal",
                "revocation_check": "none",
                "id_usage": False,
                "ca_check": False,
                "cert_type": "identity",
                "cert": CERT_B_PEM,
            }
        ]
    }
    live_crypto = "crypto ca trustpoint TP_IDP\n enrollment terminal\n no ca-check\n"
    live_ssl = "ssl trust-point TP_IDP outside\n"
    live_webvpn = (
        "webvpn\n"
        " saml idp https://idp.example.com/sso\n"
        "  trustpoint idp TP_IDP\n"
    )
    live_certs = (
        "Certificate\n"
        "  Certificate Serial Number: 01:ab:cd:ef:12:34\n"
        "  Associated Trustpoints: TP_IDP\n"
    )
    current = parse_crypto_pki(live_crypto, live_ssl, live_certs)
    sp = plugin.plan(desired, current, PlanContext())
    assert len(sp.changes) == 1
    assert sp.changes[0].action == ChangeAction.UPDATE

    def _asa_prompts(sess: MockSession, cmd: str) -> str:
        if cmd.startswith("no crypto ca trustpoint"):
            return "WARNING: Removing trustpoint...\nAre you sure you want to do this? [yes/no]: "
        if cmd == "quit":
            return "WARNING: Certificate import\nDo you accept this certificate? [yes/no]: "
        return ""

    sess = MockSession(
        responses={
            "show running-config webvpn": live_webvpn,
            "show running-config ssl": live_ssl,
        },
        timing_handler=_asa_prompts,
    )
    res = plugin.apply(sp, sess)
    assert res.success, res.error
    assert not sess.in_config_mode

    # Verify unbind -> recreate -> rebind sequence in config_commands
    assert "no trustpoint idp TP_IDP" in sess.config_commands
    assert "no ssl trust-point TP_IDP outside" in sess.config_commands
    assert "crypto ca trustpoint TP_IDP" in sess.config_commands
    assert "trustpoint idp TP_IDP" in sess.config_commands
    assert "ssl trust-point TP_IDP outside" in sess.config_commands
    assert sess.config_commands.index("no trustpoint idp TP_IDP") < sess.config_commands.index(
        "crypto ca trustpoint TP_IDP"
    )
    assert sess.config_commands.index("crypto ca trustpoint TP_IDP") < sess.config_commands.index(
        "trustpoint idp TP_IDP"
    )

    # Verify interactive delete confirmation + identity cert import + acceptance prompt
    assert sess.timing_commands[0] == "no crypto ca trustpoint TP_IDP noconfirm"
    assert sess.timing_commands[1] == "yes"
    assert sess.timing_commands[2] == "crypto ca import TP_IDP certificate"
    assert sess.timing_commands[-2:] == ["quit", "yes"]


def test_apply_cert_install_handles_asa_error():
    plugin = CryptoPkiPlugin()
    desired = {"trustpoints": [{"name": "TP_ERR", "cert": CERT_A_PEM}]}
    sp = plugin.plan(desired, parse_crypto_pki("", "", ""), PlanContext())

    def _err_handler(sess: MockSession, cmd: str) -> str:
        if cmd == "quit":
            return "ERROR: Failed to parse or verify imported certificate"
        return ""

    sess = MockSession(timing_handler=_err_handler)
    res = plugin.apply(sp, sess)
    assert not res.success
    assert res.error and "ERROR: Failed to parse or verify imported certificate" in res.error
    assert not sess.in_config_mode


def test_engine_end_to_end_plan_apply_verify(tmp_path: Path):
    (tmp_path / "carve.yaml").write_text("platform: cisco_asa\n")
    (tmp_path / "inventory.yaml").write_text(
        "devices:\n  asav-01:\n    file: config/devices/asav-01.yaml\n"
    )
    (tmp_path / "config" / "devices").mkdir(parents=True)
    pem_indented = "\n".join("        " + ln for ln in CERT_A_PEM.strip().splitlines())
    (tmp_path / "config" / "devices" / "asav-01.yaml").write_text(
        f"""\
device:
  hostname: asav-01
  platform: cisco_asa
  ip: 192.0.2.10
crypto-pki:
  trustpoints:
    - name: TP_LAB_CA
      enrollment: terminal
      revocation_check: none
      id_usage: false
      cert_type: ca
      nointeractive: true
      cert: |
{pem_indented}
"""
    )

    state = {"crypto": "", "certs": ""}

    def _on_config(sess: MockSession, cmds: list[str]) -> None:
        if cmds and cmds[0] == "crypto ca trustpoint TP_LAB_CA":
            state["crypto"] = "crypto ca trustpoint TP_LAB_CA\n enrollment terminal\n"
            sess.responses["show running-config crypto ca"] = state["crypto"]

    def _on_timing(sess: MockSession, cmd: str) -> str:
        if cmd == "quit":
            state["certs"] = (
                "CA Certificate\n"
                "  Certificate Serial Number: 01:ab:cd:ef:12:34\n"
                "  Associated Trustpoints: TP_LAB_CA\n"
            )
            sess.responses["show crypto ca certificates"] = state["certs"]
            return "INFO: Trustpoint CA certificate accepted."
        return ""

    sess = MockSession(
        responses={
            "show running-config crypto ca": "",
            "show running-config ssl": "",
            "show crypto ca certificates": "",
        },
        config_handler=_on_config,
        timing_handler=_on_timing,
    )

    engine = Engine(tmp_path, registry=default_registry(), session_factory=lambda _dev: sess)
    val = engine.validate(host="asav-01")
    assert val.valid, val.issues

    plans = engine.plan(host="asav-01", sections=["crypto-pki"])
    assert len(plans) == 1
    plan = plans[0]
    assert not plan.is_empty
    assert plan.requires_approval

    plan_path = tmp_path / "approved-plan.json"
    plan_path.write_text(plan.to_json(), encoding="utf-8")

    apply_results = engine.apply(
        host="asav-01",
        sections=["crypto-pki"],
        plan_file=plan_path,
        snapshot=False,
        write_memory=False,
    )
    assert len(apply_results) == 1
    assert apply_results[0].success, apply_results[0].errors
    assert apply_results[0].verified is True

    verify_results = engine.verify(host="asav-01", sections=["crypto-pki"])
    assert len(verify_results) == 1
    assert verify_results[0].in_sync


def test_netmiko_session_timing_and_config_mode(monkeypatch):
    conn = MagicMock()
    conn.check_enable_mode.return_value = True
    conn.send_command.return_value = ""
    conn.config_mode.return_value = "asav(config)#"
    conn.exit_config_mode.return_value = "asav#"
    conn.send_command_timing.return_value = "Do you accept this certificate? [yes/no]: "
    monkeypatch.setattr("netmiko.ConnectHandler", MagicMock(return_value=conn))

    with NetmikoSession(host="192.0.2.10", username="admin", password="pw") as s:
        assert "config" in s.config_mode()
        out = s.send_command_timing("quit", read_timeout=60.0)
        assert "[yes/no]" in out
        assert s.exit_config_mode() == "asav#"
    conn.send_command_timing.assert_called_once_with("quit", read_timeout=60.0)
