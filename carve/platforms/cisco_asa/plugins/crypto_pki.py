"""Tier-2 plugin for Cisco ASA Crypto / PKI trustpoints, public certs, and SSL bindings.

Manages 'crypto ca trustpoint <name>' configuration, public CA and SAML IdP
X.509 certificate installation (with ASN.1 DER serial-number drift detection,
safe unbind/recreate/rebind, and interactive prompt handling), and
'ssl trust-point <tp> <iface>' bindings.

Private keys are strictly rejected in YAML and are never exported, logged, or
stored in plans; CA-signed SSL identity certificates carrying private keys
remain manual/exempt by omitting the 'cert' field.
"""

from __future__ import annotations

import base64
import re
import textwrap
from typing import Any

from carve.core.confirmations import (
    GuardedOperation,
    check_confirmation,
    format_guarded_error,
)
from carve.core.errors import CarveError, ConfigError, DeviceCommandError
from carve.core.models import (
    Change,
    ChangeAction,
    ImportedSecret,
    RiskFlag,
    RiskSeverity,
    SectionApplyResult,
    SectionPlan,
    ValidationIssue,
)
from carve.core.plugin import PlanContext, ValidationContext
from carve.core.references import matches_ignore_pattern
from carve.platforms.cisco_asa.plugins._common import AsaTier2Plugin, parse_indented_blocks
from carve.transport.session import SessionProtocol

_SSL_TP_RE = re.compile(r"^ssl\s+trust-point\s+(\S+)\s+(\S+)$")
_SAML_IDP_RE = re.compile(r"^saml\s+idp\s+(\S+)$")
_PRIVATE_KEY_RE = re.compile(r"-----\s*BEGIN\s+[^-]*PRIVATE\s+KEY\s*-----", re.IGNORECASE)
_PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----",
    re.DOTALL,
)
_CONFIRM_DELETE_RE = re.compile(
    r"Are you sure you want to do this\?\s*\[yes/no\]", re.IGNORECASE
)
_ACCEPT_CERT_RE = re.compile(
    r"Do you accept this certificate\?\s*\[yes/no\]", re.IGNORECASE
)
_PKI_ERROR_PATTERNS = [
    re.compile(r"^\s*%\s*Error\b.*$", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*%\s*Invalid\b.*$", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*ERROR:.*$", re.IGNORECASE | re.MULTILINE),
]
# Lines that Cisco ASA either omits (defaults) or auto-injects ('crl configure')
# in 'show running-config crypto ca' once a trustpoint is created/authenticated.
_ASA_EPHEMERAL_TP_LINES = frozenset({"revocation-check none", "no id-usage", "crl configure"})


def _norm(text: str) -> str:
    return " ".join(text.strip().split())


def _normalize_serial(raw: str) -> str:
    """Normalize an X.509 hex serial (colons/spaces/leading zeros) to lowercase hex."""
    cleaned = raw.strip().replace(":", "").replace(" ", "").lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if not cleaned:
        return ""
    try:
        return f"{int(cleaned, 16):x}"
    except ValueError:
        return cleaned.lstrip("0") or "0"


def _read_der_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """Read one ASN.1 DER Tag-Length-Value element starting at offset."""
    if offset >= len(data):
        raise ValueError("Unexpected end of ASN.1 DER data")
    tag = data[offset]
    pos = offset + 1
    if pos >= len(data):
        raise ValueError("Truncated ASN.1 DER length")
    first_len = data[pos]
    pos += 1
    if first_len < 0x80:
        length = first_len
    else:
        num_bytes = first_len & 0x7F
        if num_bytes == 0 or pos + num_bytes > len(data):
            raise ValueError("Invalid ASN.1 DER length encoding")
        length = int.from_bytes(data[pos : pos + num_bytes], "big")
        pos += num_bytes
    end = pos + length
    if end > len(data):
        raise ValueError("ASN.1 DER value exceeds buffer length")
    return tag, data[pos:end], end


def _decode_cert_der(cert_text: str) -> bytes:
    """Validate and decode a PEM or raw-Base64 public X.509 certificate to DER bytes."""
    if not isinstance(cert_text, str) or not cert_text.strip():
        raise ValueError("Certificate must be a non-empty PEM or Base64 string")
    if _PRIVATE_KEY_RE.search(cert_text):
        raise ValueError(
            "Private keys are not allowed in crypto-pki 'cert'; "
            "only public X.509 certificates are supported"
        )
    if "-----BEGIN" in cert_text:
        m = _PEM_CERT_RE.search(cert_text)
        if not m:
            raise ValueError(
                "PEM block must be a valid '-----BEGIN CERTIFICATE-----' certificate"
            )
        raw_b64 = "".join(m.group(1).split())
    else:
        raw_b64 = "".join(cert_text.split())
    if not raw_b64:
        raise ValueError("Certificate Base64 payload is empty")
    try:
        der = base64.b64decode(raw_b64, validate=True)
    except Exception as exc:
        raise ValueError(f"Invalid Base64 certificate data: {exc}") from exc
    if not der:
        raise ValueError("Decoded certificate DER payload is empty")
    return der


def extract_cert_serial(cert_text: str) -> str:
    """Extract the canonical lowercase hex X.509 serial number using stdlib ASN.1 DER."""
    der = _decode_cert_der(cert_text)
    tag, cert_seq, _ = _read_der_tlv(der, 0)
    if tag != 0x30:
        raise ValueError("Certificate is not an ASN.1 SEQUENCE")
    tag, tbs_seq, _ = _read_der_tlv(cert_seq, 0)
    if tag != 0x30:
        raise ValueError("TBSCertificate is not an ASN.1 SEQUENCE")
    tag, val, next_pos = _read_der_tlv(tbs_seq, 0)
    if tag == 0xA0:
        # Optional explicit [0] version tag (X.509 v2/v3); serialNumber follows.
        tag, val, _ = _read_der_tlv(tbs_seq, next_pos)
    if tag != 0x02 or not val:
        raise ValueError("TBSCertificate serialNumber is not a valid ASN.1 INTEGER")
    serial_int = int.from_bytes(val, "big", signed=False)
    return f"{serial_int:x}"


def normalize_cert_base64(cert_text: str) -> str:
    """Validate a PEM/Base64 public certificate and return 64-char wrapped Base64."""
    der = _decode_cert_der(cert_text)
    extract_cert_serial(cert_text)
    encoded = base64.b64encode(der).decode("ascii")
    return textwrap.fill(encoded, width=64)


def parse_installed_certs(certs_out: str) -> dict[str, dict[str, str]]:
    """Parse 'show crypto ca certificates' into {tp_name: {cert_type: serial}}.

    cert_type is 'ca' for 'CA Certificate' blocks and 'identity' for 'Certificate' blocks.
    """
    installed: dict[str, dict[str, str]] = {}
    current_type: str | None = None
    serial: str | None = None

    for raw in (certs_out or "").splitlines():
        stripped = raw.strip()
        if stripped == "CA Certificate":
            current_type = "ca"
            serial = None
            continue
        if stripped == "Certificate":
            current_type = "identity"
            serial = None
            continue
        if stripped.startswith("Certificate Serial Number:"):
            raw_serial = stripped.split(":", 1)[1].strip()
            serial = _normalize_serial(raw_serial)
            continue
        if stripped.startswith("Associated Trustpoints:"):
            rest = stripped.split(":", 1)[1].strip()
            tp_name = rest.split()[0] if rest else ""
            if tp_name and current_type and serial is not None:
                installed.setdefault(tp_name, {})[current_type] = serial
            current_type = None
            serial = None

    return installed


def parse_saml_idp_refs(webvpn_out: str, tp_name: str) -> list[str]:
    """Return SAML IdP URLs in 'show running-config webvpn' referencing tp_name."""
    refs: list[str] = []
    current_idp: str | None = None
    target = f"trustpoint idp {tp_name}"
    for raw in (webvpn_out or "").splitlines():
        stripped = _norm(raw)
        m = _SAML_IDP_RE.match(stripped)
        if m:
            current_idp = m.group(1)
            continue
        if current_idp and stripped == target:
            if current_idp not in refs:
                refs.append(current_idp)
    return refs


def parse_crypto_pki(
    crypto_out: str, ssl_out: str = "", certs_out: str = ""
) -> dict[str, Any]:
    """Parse show running-config crypto ca, show running-config ssl, and certs."""
    trustpoints: dict[str, list[str]] = {}
    for header, children in parse_indented_blocks(crypto_out, "crypto ca trustpoint "):
        name = header[len("crypto ca trustpoint ") :].strip()
        if name:
            trustpoints[name] = [_norm(c) for c in children]

    ssl_bindings: dict[str, str] = {}
    for raw in (ssl_out or "").splitlines():
        m = _SSL_TP_RE.match(_norm(raw))
        if m:
            ssl_bindings[m.group(2)] = m.group(1)  # interface -> trustpoint

    installed_certs = parse_installed_certs(certs_out)
    return {
        "trustpoints": trustpoints,
        "ssl_trustpoints": ssl_bindings,
        "certificates": installed_certs,
    }


def _check_pki_response(output: str, command: str) -> str:
    """Check ASA PKI output for real errors while tolerating ASA WARNING lines."""
    errors: list[str] = []
    for pattern in _PKI_ERROR_PATTERNS:
        errors.extend(m.group(0).strip() for m in pattern.finditer(output or ""))
    if errors:
        raise DeviceCommandError(command, output, errors)
    return output


def _desired_tp_lines(tp: dict[str, Any]) -> list[str]:
    """Build ordered trustpoint sub-commands to send during creation/configuration."""
    lines: list[str] = []
    enrollment = tp.get("enrollment")
    if not enrollment and tp.get("cert"):
        enrollment = "terminal"
    if enrollment:
        lines.append(f"enrollment {enrollment}")
    if tp.get("fqdn"):
        lines.append(f"fqdn {tp['fqdn']}")
    if tp.get("subject_name"):
        lines.append(f"subject-name {tp['subject_name']}")
    if tp.get("keypair"):
        lines.append(f"keypair {tp['keypair']}")
    if tp.get("crl_configure"):
        lines.append("crl configure")
    if tp.get("revocation_check"):
        lines.append(f"revocation-check {tp['revocation_check']}")
    if tp.get("id_usage") is False:
        lines.append("no id-usage")
    if tp.get("ca_check") is False:
        lines.append("no ca-check")
    for extra in tp.get("attributes") or []:
        normed = _norm(extra)
        if normed and normed not in lines:
            lines.append(normed)
    return lines


def _persisted_tp_lines(lines: list[str]) -> list[str]:
    """Return lines that ASA persists in running-config for drift comparison."""
    return [ln for ln in lines if ln not in _ASA_EPHEMERAL_TP_LINES]



_BUILTIN_TRUSTPOINTS = frozenset({"_LOCAL_CA_SERVER", "LOCAL-CA-SERVER"})
_SSL_TP_REF_RE = re.compile(r"^ssl\s+trust-point\s+(\S+)\s+(\S+)$")
_SSH_TP_REF_RE = re.compile(r"^ssh\s+trustpoint\s+sign\s+(\S+)$")
_SAML_TP_REF_RE = re.compile(r"^trustpoint\s+(idp|sp)\s+(\S+)$")
_IKE_TP_REF_RE = re.compile(r"\btrustpoint\s+(\S+)\b")
_IKEV2_CERT_REF_RE = re.compile(r"\bikev2\s+local-authentication\s+certificate\s+(\S+)\b")


def find_trustpoint_references(
    running_config: str,
    tp_names: set[str],
) -> dict[str, list[tuple[str, str, str | None]]]:
    """Scan ASA running-config for live references to PKI trustpoints."""
    refs: dict[str, list[tuple[str, str, str | None]]] = {}
    if not running_config or not tp_names:
        return refs
    current_parent: str | None = None
    for raw in running_config.splitlines():
        if not raw or not raw.strip():
            continue
        stripped = raw.strip()
        if stripped.startswith("!"):
            current_parent = None
            continue
        if not raw[0].isspace():
            current_parent = stripped
            if stripped.startswith("crypto ca trustpoint "):
                continue
            m_ssh = _SSH_TP_REF_RE.match(stripped)
            if m_ssh and m_ssh.group(1) in tp_names:
                refs.setdefault(m_ssh.group(1), []).append(("ssh-trustpoint", stripped, None))
                continue
            m_ssl = _SSL_TP_REF_RE.match(stripped)
            if m_ssl and m_ssl.group(1) in tp_names:
                refs.setdefault(m_ssl.group(1), []).append(
                    ("ssl-trustpoint", stripped, m_ssl.group(2))
                )
                continue
            continue
        parent = current_parent or ""
        if parent.startswith("crypto ca trustpoint "):
            continue
        m_saml = _SAML_TP_REF_RE.match(stripped)
        if m_saml and m_saml.group(2) in tp_names:
            refs.setdefault(m_saml.group(2), []).append(
                ("saml-idp", f"{parent} -> {stripped}", parent)
            )
            continue
        m_ike = _IKEV2_CERT_REF_RE.search(stripped)
        if m_ike and m_ike.group(1) in tp_names:
            refs.setdefault(m_ike.group(1), []).append(
                ("tunnel-group", f"{parent} -> {stripped}", parent)
            )
            continue
        m_tp = _IKE_TP_REF_RE.search(stripped)
        if m_tp and m_tp.group(1) in tp_names:
            refs.setdefault(m_tp.group(1), []).append(
                ("reference", f"{parent} -> {stripped}", parent)
            )
    return refs


def _tp_ref_removed_in_plan(
    tp_name: str,
    kind: str,
    owner: str | None,
    desired_pki: dict[str, Any],
    context: PlanContext | None,
) -> bool:
    if kind == "ssl-trustpoint" and owner:
        if "ssl_trustpoints" not in desired_pki or desired_pki["ssl_trustpoints"] is None:
            return False
        for bind in desired_pki.get("ssl_trustpoints") or []:
            if bind.get("interface") == owner:
                if bind.get("state", "present") == "absent":
                    return True
                return bind.get("trustpoint") != tp_name
        return False
    return False


class CryptoPkiPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA PKI trustpoints, public certs, and SSL bindings."""

    name = "crypto-pki"
    depends_on: tuple[str, ...] = ("interface",)

    def schema(self) -> dict[str, Any]:
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA crypto-pki section",
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "prune_unmanaged": {"type": "boolean", "default": True},
                "ignore": {"type": "array", "items": {"type": "string", "minLength": 1}},
                "confirm_remove": {"type": "array", "items": {"type": "string", "minLength": 1}},
                "trustpoints": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["name"],
                        "properties": {
                            "name": {"type": "string", "minLength": 1},
                            "state": {"type": "string", "enum": ["present", "absent"]},
                            "enrollment": {
                                "type": "string",
                                "enum": ["terminal", "self", "url", "pkcs12"],
                            },
                            "fqdn": {"type": "string", "minLength": 1},
                            "subject_name": {"type": "string", "minLength": 1},
                            "keypair": {"type": "string", "minLength": 1},
                            "crl_configure": {"type": "boolean"},
                            "revocation_check": {"type": "string"},
                            "id_usage": {"type": "boolean"},
                            "ca_check": {"type": "boolean"},
                            "cert_type": {"type": "string", "enum": ["ca", "identity"]},
                            "cert": {"type": "string", "minLength": 1},
                            "nointeractive": {"type": "boolean"},
                            "attributes": {"type": "array", "items": {"type": "string"}},
                        },
                    },
                },
                "ssl_trustpoints": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["trustpoint", "interface"],
                        "properties": {
                            "trustpoint": {"type": "string", "minLength": 1},
                            "interface": {"type": "string", "minLength": 1},
                            "state": {"type": "string", "enum": ["present", "absent"]},
                        },
                    },
                },
            },
        }

    def validate(self, desired: Any, context: ValidationContext) -> list[ValidationIssue]:
        issues: list[ValidationIssue] = []
        if desired is None:
            return issues
        if not isinstance(desired, dict):
            return [
                ValidationIssue(section=self.name, message="crypto-pki section must be a mapping")
            ]

        present_tps: set[str] = set()
        ignore_patterns = [p for p in (desired.get("ignore") or []) if isinstance(p, str)]
        seen_tp: set[str] = set()
        for idx, tp in enumerate(desired.get("trustpoints") or []):
            name = tp.get("name", "")
            if name in seen_tp:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"trustpoints[{idx}].name",
                        message=f"Duplicate trustpoint {name!r}",
                    )
                )
            seen_tp.add(name)
            if tp.get("state", "present") == "absent":
                if context and not check_confirmation(
                    context.confirm_removals, self.name, name, context.matched_confirmations
                ):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"trustpoints[{idx}].state",
                            message=(
                                f"Deleting PKI trustpoint {name!r} is service-affecting and "
                                f"requires confirmation (confirm_removals.crypto-pki: [{name}] "
                                f"or --confirm crypto-pki:{name})."
                            ),
                        )
                    )
            else:
                present_tps.add(name)

            cert_text = tp.get("cert")
            if cert_text is not None:
                try:
                    normalize_cert_base64(cert_text)
                except ValueError as exc:
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"trustpoints[{idx}].cert",
                            message=str(exc),
                        )
                    )

        seen_if: set[str] = set()
        for idx, bind in enumerate(desired.get("ssl_trustpoints") or []):
            iface = bind.get("interface", "")
            if iface in seen_if:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"ssl_trustpoints[{idx}].interface",
                        message=f"Duplicate SSL trust-point binding for interface {iface!r}",
                    )
                )
            seen_if.add(iface)
            if bind.get("state", "present") != "absent" and "trustpoints" in desired:
                ref_tp = bind.get("trustpoint", "")
                if ref_tp and ref_tp not in present_tps and not any(
                    matches_ignore_pattern(ref_tp, pat) for pat in ignore_patterns
                ):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"ssl_trustpoints[{idx}].trustpoint",
                            message=(
                                f"ssl_trustpoints on interface {iface!r} references trustpoint "
                                f"{ref_tp!r}, not declared as present in 'crypto-pki.trustpoints' "
                                "(referenced trustpoints cannot be removed even with confirmation)."
                            ),
                        )
                    )
        return issues

    def fetch(self, session: SessionProtocol) -> dict[str, Any]:
        crypto_out = session.send_command("show running-config crypto ca")
        ssl_out = session.send_command("show running-config ssl")
        certs_out = session.send_command("show crypto ca certificates", check=False)
        parsed = parse_crypto_pki(crypto_out, ssl_out, certs_out)
        running = session.send_command("show running-config")
        parsed["references"] = find_trustpoint_references(
            running, set((parsed.get("trustpoints") or {}).keys())
        )
        return parsed

    def plan(
        self,
        desired: Any,
        current: dict[str, Any],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        changes: list[Change] = []
        live_tps: dict[str, list[str]] = dict(current.get("trustpoints") or {})
        live_ssl: dict[str, str] = dict(current.get("ssl_trustpoints") or {})
        live_certs: dict[str, dict[str, str]] = dict(current.get("certificates") or {})
        live_refs: dict[str, list[tuple[str, str, str | None]]] = dict(
            current.get("references") or {}
        )
        confirmations = context.confirm_removals if context else {}
        matched = context.matched_confirmations if context else None
        prune_unmanaged = bool(desired.get("prune_unmanaged", True))
        ignore_patterns = [p for p in (desired.get("ignore") or []) if isinstance(p, str)]
        declared_tps: set[str] = set()
        ref_blocked: dict[str, list[str]] = {}
        unconfirmed: list[GuardedOperation] = []

        def _plan_tp_delete(name: str, live: list[str], *, undeclared: bool) -> None:
            # 1. Reference safety (hard error EVEN IF confirmed!)
            rem_refs = [
                desc
                for kind, desc, owner in live_refs.get(name, [])
                if not _tp_ref_removed_in_plan(name, kind, owner, desired, context)
            ]
            # Also check live_ssl in case running_config wasn't populated in unit tests
            for iface, bound_tp in live_ssl.items():
                if bound_tp == name and not _tp_ref_removed_in_plan(
                    name, "ssl-trustpoint", iface, desired, context
                ):
                    desc = f"ssl trust-point {name} {iface}"
                    if desc not in rem_refs:
                        rem_refs.append(desc)
            if rem_refs:
                ref_blocked[name] = rem_refs
                return

            cmds = [f"no crypto ca trustpoint {name} noconfirm"]
            reason = (
                f"Deleting PKI trustpoint '{name}' "
                f"({'undeclared in YAML' if undeclared else 'state: absent'}) "
                "removes its certificate/CA chain and can break TLS/VPN."
            )
            if not check_confirmation(confirmations, self.name, name, matched):
                unconfirmed.append(
                    GuardedOperation(
                        section=self.name,
                        item=name,
                        reason=reason,
                        commands=tuple(cmds),
                    )
                )
                return
            changes.append(
                self.make_change(
                    action=ChangeAction.DELETE,
                    section=self.name,
                    target=f"crypto ca trustpoint {name}",
                    commands=cmds,
                    before=[f"crypto ca trustpoint {name}", *[f" {c}" for c in live]],
                    after=[],
                    phase="reverse",
                    risks=[
                        RiskFlag(
                            code="CRYPTO_CHANGE",
                            severity=RiskSeverity.CRITICAL,
                            message=f"Deleting PKI trustpoint {name} (confirmed)",
                            section=self.name,
                            commands=cmds,
                        )
                    ],
                    metadata={"trustpoint_delete": {"name": name}},
                )
            )

        for tp in desired.get("trustpoints") or []:
            name = tp["name"]
            declared_tps.add(name)
            state = tp.get("state", "present")
            live = live_tps.get(name)

            if state == "absent":
                if live is None:
                    continue
                _plan_tp_delete(name, live, undeclared=False)
                continue

            want_lines = _desired_tp_lines(tp)
            cert_text = tp.get("cert")

            if cert_text is not None:
                cert_type = tp.get("cert_type", "ca")
                nointeractive = tp.get("nointeractive", cert_type == "ca")
                cert_b64 = normalize_cert_base64(cert_text)
                expected_serial = extract_cert_serial(cert_text)
                current_serial = (live_certs.get(name) or {}).get(cert_type)

                want_persisted = _persisted_tp_lines(want_lines)
                live_persisted = _persisted_tp_lines(live) if live is not None else None
                config_ok = live_persisted is not None and set(want_persisted) == set(
                    live_persisted
                )
                cert_ok = current_serial == expected_serial

                if config_ok and cert_ok:
                    continue

                if cert_type == "ca":
                    suffix = " nointeractive" if nointeractive else ""
                    install_cmd = f"crypto ca authenticate {name}{suffix}"
                else:
                    install_cmd = f"crypto ca import {name} certificate"

                cmds: list[str] = []
                if live is not None:
                    cmds.append(f"no crypto ca trustpoint {name} noconfirm")
                cmds.extend(
                    [
                        f"crypto ca trustpoint {name}",
                        *[f" {ln}" for ln in want_lines],
                        "exit",
                        f"{install_cmd}  ! cert_type={cert_type} serial={expected_serial}",
                    ]
                )
                before_lines: list[str] = []
                if live is not None:
                    before_lines = [f"crypto ca trustpoint {name}", *[f" {c}" for c in live]]
                    if current_serial:
                        before_lines.append(f"! {cert_type} cert serial={current_serial}")
                    else:
                        before_lines.append(f"! no installed {cert_type} cert")
                after_lines = [
                    f"crypto ca trustpoint {name}",
                    *[f" {ln}" for ln in want_lines],
                    f"! {cert_type} cert serial={expected_serial}",
                ]
                action = ChangeAction.ADD if live is None else ChangeAction.UPDATE
                verb = "Creating" if live is None else "Reinstalling"
                changes.append(
                    self.make_change(
                        action=action,
                        section=self.name,
                        target=f"crypto ca trustpoint {name}",
                        commands=cmds,
                        before=before_lines,
                        after=after_lines,
                        phase="forward",
                        risks=[
                            RiskFlag(
                                code="CRYPTO_CHANGE",
                                severity=RiskSeverity.HIGH,
                                message=(
                                    f"{verb} PKI trustpoint {name} with {cert_type} certificate "
                                    f"(serial {expected_serial})"
                                ),
                                section=self.name,
                                commands=cmds,
                            )
                        ],
                        metadata={
                            "cert_install": {
                                "name": name,
                                "cert_type": cert_type,
                                "cert_b64": cert_b64,
                                "expected_serial": expected_serial,
                                "nointeractive": nointeractive,
                                "exists": live is not None,
                                "config_lines": want_lines,
                            }
                        },
                    )
                )
                continue

            # Config-only trustpoint management (installed cert is exempt/untouched).
            if live is None:
                cmds = [f"crypto ca trustpoint {name}", *[f" {ln}" for ln in want_lines], "exit"]
                changes.append(
                    self.make_change(
                        action=ChangeAction.ADD,
                        section=self.name,
                        target=f"crypto ca trustpoint {name}",
                        commands=cmds,
                        before=[],
                        after=cmds[:-1],
                        phase="forward",
                        risks=[
                            RiskFlag(
                                code="CRYPTO_CHANGE",
                                severity=RiskSeverity.HIGH,
                                message=f"Creating PKI trustpoint {name}",
                                section=self.name,
                                commands=cmds,
                            )
                        ],
                    )
                )
            elif set(_persisted_tp_lines(want_lines)) != set(_persisted_tp_lines(live)):
                sub_cmds: list[str] = []
                want_p = _persisted_tp_lines(want_lines)
                live_p = _persisted_tp_lines(live)
                for old in live_p:
                    if old not in want_p:
                        sub_cmds.append(f" no {old}")
                for new in want_lines:
                    if new not in live:
                        sub_cmds.append(f" {new}")
                cmds = [f"crypto ca trustpoint {name}", *sub_cmds, "exit"]
                changes.append(
                    self.make_change(
                        action=ChangeAction.UPDATE,
                        section=self.name,
                        target=f"crypto ca trustpoint {name}",
                        commands=cmds,
                        before=[f"crypto ca trustpoint {name}", *[f" {c}" for c in live]],
                        after=[f"crypto ca trustpoint {name}", *[f" {c}" for c in want_lines]],
                        phase="forward",
                        risks=[
                            RiskFlag(
                                code="CRYPTO_CHANGE",
                                severity=RiskSeverity.HIGH,
                                message=f"Modifying PKI trustpoint {name}",
                                section=self.name,
                                commands=cmds,
                            )
                        ],
                    )
                )

        for bind in desired.get("ssl_trustpoints") or []:
            tp_name = bind["trustpoint"]
            iface = bind["interface"]
            state = bind.get("state", "present")
            live_tp = live_ssl.get(iface)

            if state == "absent":
                if live_tp is None:
                    continue
                cmd = f"no ssl trust-point {live_tp} {iface}"
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target=f"ssl trust-point {iface}",
                        commands=[cmd],
                        before=[f"ssl trust-point {live_tp} {iface}"],
                        after=[],
                        phase="reverse",
                        risks=[
                            RiskFlag(
                                code="CRYPTO_CHANGE",
                                severity=RiskSeverity.HIGH,
                                message=f"Removing SSL trust-point on interface {iface}",
                                section=self.name,
                                commands=[cmd],
                            )
                        ],
                    )
                )
                continue

            if live_tp == tp_name:
                continue
            cmd = f"ssl trust-point {tp_name} {iface}"
            changes.append(
                self.make_change(
                    action=ChangeAction.ADD if live_tp is None else ChangeAction.UPDATE,
                    section=self.name,
                    target=f"ssl trust-point {iface}",
                    commands=[cmd],
                    before=[f"ssl trust-point {live_tp} {iface}"] if live_tp else [],
                    after=[cmd],
                    phase="forward",
                    risks=[
                        RiskFlag(
                            code="CRYPTO_CHANGE",
                            severity=RiskSeverity.HIGH,
                            message=f"Binding SSL trust-point {tp_name} to interface {iface}",
                            section=self.name,
                            commands=[cmd],
                        )
                    ],
                )
            )

        if prune_unmanaged and "trustpoints" in desired and desired["trustpoints"] is not None:
            for name in sorted(live_tps):
                if (
                    name in declared_tps
                    or name in _BUILTIN_TRUSTPOINTS
                    or name.startswith("_SmartCallHome_")
                ):
                    continue
                if any(matches_ignore_pattern(name, pat) for pat in ignore_patterns):
                    continue
                _plan_tp_delete(name, live_tps[name], undeclared=True)

        if ref_blocked:
            lines = []
            for tp_name in sorted(ref_blocked):
                refs_s = "\n".join(f"    - {r}" for r in ref_blocked[tp_name])
                lines.append(f"  trustpoint '{tp_name}' is still referenced by:\n{refs_s}")
            raise CarveError(
                "Refusing to delete PKI trustpoint(s) still referenced on the device "
                "(blocked even with confirmation):\n"
                + "\n".join(lines)
                + "\nRemove the referencing SSL, SSH, SAML IdP, or tunnel-group binding first."
            )
        if unconfirmed:
            raise ConfigError(format_guarded_error([], unconfirmed))

        return SectionPlan(section=self.name, tier=2, changes=changes)

    def _delete_trustpoint_interactive(self, session: SessionProtocol, name: str) -> str:
        """Delete a trustpoint via config mode, answering [yes/no] if ASA prompts."""
        cmd = f"no crypto ca trustpoint {name} noconfirm"
        session.config_mode()
        try:
            out = session.send_command_timing(cmd, read_timeout=30.0)
            if _CONFIRM_DELETE_RE.search(out):
                out += session.send_command_timing("yes", read_timeout=30.0)
        finally:
            session.exit_config_mode()
        return _check_pki_response(out, cmd)

    def _apply_cert_install(
        self,
        session: SessionProtocol,
        info: dict[str, Any],
        planned_ssl_ifaces: set[str],
    ) -> str:
        """Safely unbind, delete, recreate, install public cert, and rebind references."""
        name = info["name"]
        cert_type = info["cert_type"]
        cert_b64 = info["cert_b64"]
        nointeractive = bool(info.get("nointeractive", cert_type == "ca"))
        exists = bool(info.get("exists", False))
        config_lines: list[str] = list(info.get("config_lines") or [])

        outputs: list[str] = []
        unbound_saml_idps: list[str] = []
        unbound_ssl_ifaces: list[str] = []

        # 1. Unbind active references and delete existing trustpoint before re-enrollment.
        if exists:
            webvpn_out = session.send_command("show running-config webvpn", check=False)
            unbound_saml_idps = parse_saml_idp_refs(webvpn_out, name)
            for idp_url in unbound_saml_idps:
                outputs.append(
                    session.send_config(
                        ["webvpn", f"saml idp {idp_url}", f"no trustpoint idp {name}"]
                    )
                )

            ssl_out = session.send_command("show running-config ssl", check=False)
            ssl_bindings = parse_crypto_pki("", ssl_out)["ssl_trustpoints"]
            for iface, bound_tp in sorted(ssl_bindings.items()):
                if bound_tp == name:
                    outputs.append(session.send_config([f"no ssl trust-point {name} {iface}"]))
                    unbound_ssl_ifaces.append(iface)

            outputs.append(self._delete_trustpoint_interactive(session, name))

        # 2. Create trustpoint configuration cleanly.
        tp_cmds = [f"crypto ca trustpoint {name}", *[f" {ln}" for ln in config_lines], "exit"]
        tp_out = session.send_config(tp_cmds, check=False)
        _check_pki_response(tp_out, f"crypto ca trustpoint {name}")
        outputs.append(tp_out)

        # 3. Stream public Base64 certificate interactively and handle confirmation prompts.
        if cert_type == "ca":
            suffix = " nointeractive" if nointeractive else ""
            install_cmd = f"crypto ca authenticate {name}{suffix}"
        else:
            install_cmd = f"crypto ca import {name} certificate"

        session.config_mode()
        try:
            install_out = session.send_command_timing(install_cmd, read_timeout=30.0)
            _check_pki_response(install_out, install_cmd)
            for line in cert_b64.splitlines():
                install_out += session.send_command_timing(line, read_timeout=10.0)
            install_out += session.send_command_timing("quit", read_timeout=60.0)
            if _ACCEPT_CERT_RE.search(install_out):
                install_out += session.send_command_timing("yes", read_timeout=30.0)
        finally:
            session.exit_config_mode()

        _check_pki_response(install_out, install_cmd)
        outputs.append(install_out)

        # 4. Rebind previously unbound SAML IdP and SSL trust-point references.
        for idp_url in unbound_saml_idps:
            outputs.append(
                session.send_config(["webvpn", f"saml idp {idp_url}", f"trustpoint idp {name}"])
            )
        for iface in unbound_ssl_ifaces:
            if iface not in planned_ssl_ifaces:
                outputs.append(session.send_config([f"ssl trust-point {name} {iface}"]))

        return "\n".join(part for part in outputs if part)

    def apply(self, plan: SectionPlan, session: SessionProtocol) -> SectionApplyResult:
        """Apply planned PKI changes, using interactive prompt flows for cert installs."""
        sent: list[str] = []
        outputs: list[str] = []
        planned_ssl_ifaces = {
            c.target[len("ssl trust-point ") :].strip()
            for c in plan.changes
            if c.target.startswith("ssl trust-point ")
        }
        try:
            for change in plan.changes:
                if change.action == ChangeAction.NOOP:
                    continue
                cert_info = change.metadata.get("cert_install")
                delete_info = change.metadata.get("trustpoint_delete")
                if cert_info is not None:
                    sent.extend(change.commands)
                    outputs.append(
                        self._apply_cert_install(session, cert_info, planned_ssl_ifaces)
                    )
                elif delete_info is not None:
                    sent.extend(change.commands)
                    outputs.append(
                        self._delete_trustpoint_interactive(session, delete_info["name"])
                    )
                elif change.commands:
                    sent.extend(change.commands)
                    outputs.append(session.send_config(change.commands))
        except Exception as exc:  # noqa: BLE001 - reported as a failed section result
            return SectionApplyResult(
                section=plan.section,
                phase=plan.phase,
                success=False,
                commands_sent=sent,
                output="\n".join(part for part in outputs if part),
                error=str(exc),
            )
        return SectionApplyResult(
            section=plan.section,
            phase=plan.phase,
            commands_sent=sent,
            output="\n".join(part for part in outputs if part),
        )

    def export_state(
        self, current: Any, host: str = ""
    ) -> tuple[dict[str, Any] | None, list[ImportedSecret], list[str]]:
        if not isinstance(current, dict):
            return None, [], []
        out: dict[str, Any] = {}
        tps = current.get("trustpoints") or {}
        if tps:
            tp_list: list[dict[str, Any]] = []
            for name in sorted(tps):
                lines = list(tps[name] or [])
                entry: dict[str, Any] = {"name": name}
                if lines:
                    entry["attributes"] = lines
                tp_list.append(entry)
            if tp_list:
                out["trustpoints"] = tp_list
        ssl_tps = current.get("ssl_trustpoints") or {}
        if ssl_tps:
            out["ssl_trustpoints"] = [
                {"interface": iface, "trustpoint": ssl_tps[iface]}
                for iface in sorted(ssl_tps)
            ]
        return (out if out else None), [], []
