"""Cisco ASA platform profile for the Tier-0 raw-CLI base layer.

Supplies ASA-specific ephemeral lines, ownership rules (auto-derived from all
Tier-1 specs plus explicit rules for all 23 Tier-2 plugins), ASA 9.20 negation
quirks, management-access guards, and secret masking patterns.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from carve.generic.spec import Tier1Spec
from carve.raw.profile import (
    DEFAULT_MGMT_ACCESS_PATTERNS,
    DEFAULT_SECRET_PATTERNS,
    NegationRule,
    OwnershipRule,
    RawPlatformProfile,
    ownership_rules_from_specs,
)

# Ephemeral / non-configuration lines printed by ASA "show running-config".
ASA_EPHEMERAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^:"),
    re.compile(r"^!$"),
    re.compile(r"^ASA Version\b"),
    re.compile(r"^Cryptochecksum:"),
    re.compile(r"^terminal width\b"),
    re.compile(r"^Building configuration\.{0,3}$"),
    re.compile(r"^Current configuration\b"),
)

# Explicit ownership rules for all 23 ASA Tier-2 plugins plus ASA default
# argumentless "no ..." lines belonging to Tier-1 sections.
ASA_TIER2_OWNERSHIP_RULES: tuple[OwnershipRule, ...] = (
    OwnershipRule("vxlan", re.compile(r"^(?:vxlan\b|nve\s+\d+|interface\s+vni\d+)", re.IGNORECASE)),
    OwnershipRule("interface", re.compile(r"^interface\s+")),
    OwnershipRule("access-list", re.compile(r"^access-list\s+")),
    OwnershipRule("access-group", re.compile(r"^access-group\s+")),
    OwnershipRule("nat", re.compile(r"^nat\s+")),
    OwnershipRule("group-policy", re.compile(r"^group-policy\s+")),
    OwnershipRule("tunnel-group", re.compile(r"^tunnel-group\s+")),
    OwnershipRule("dap", re.compile(r"^dynamic-access-policy-record\s+")),
    OwnershipRule("webvpn", re.compile(r"^webvpn\b")),
    OwnershipRule(
        "crypto-pki",
        re.compile(r"^crypto ca (?:trustpoint|certificate chain)\b"),
    ),
    OwnershipRule("failover", re.compile(r"^failover\b")),
    OwnershipRule("boot-image", re.compile(r"^(?:boot system|asdm image)\b")),
    OwnershipRule("username", re.compile(r"^(?:username|enable password)\b")),
    OwnershipRule("banner", re.compile(r"^banner (?:login|motd|exec|asdm)\b")),
    OwnershipRule("crypto-ikev1", re.compile(r"^crypto ikev1\b")),
    OwnershipRule("crypto-ikev2", re.compile(r"^crypto ikev2\b")),
    OwnershipRule("crypto-ipsec", re.compile(r"^crypto ipsec\b")),
    OwnershipRule("crypto-map", re.compile(r"^crypto map\b")),
    OwnershipRule("router-ospf", re.compile(r"^router ospf\b")),
    OwnershipRule("router-eigrp", re.compile(r"^router eigrp\b")),
    OwnershipRule("router-bgp", re.compile(r"^router bgp\b")),
    OwnershipRule("policy-map", re.compile(r"^policy-map\b")),
    OwnershipRule("multicast-routing", re.compile(r"^(?:multicast-routing|pim)\b")),
    OwnershipRule("bfd", re.compile(r"^(?:bfd-template|bfd)\b")),
    OwnershipRule(
        "device-mode",
        re.compile(r"^(?:firewall\s+transparent|mode\s+(?:single|multiple))\b"),
    ),
    OwnershipRule("multi-context", re.compile(r"^(?:admin-context\s+|context\s+|class\s+)")),
    OwnershipRule("cluster", re.compile(r"^cluster\s+group\b")),
    # ASA default argumentless negated lines owned by Tier-1 specs
    OwnershipRule(
        "snmp",
        re.compile(r"^no snmp-server (?:location|contact)$"),
        match_negated=False,
    ),
    OwnershipRule(
        "threat-detection",
        re.compile(r"^no threat-detection\b"),
        match_negated=False,
    ),
)

# ASA 9.20 negation override table for known CLI quirks.
ASA_NEGATION_OVERRIDES: tuple[NegationRule, ...] = (
    NegationRule(
        pattern=re.compile(r"^sysopt connection tcpmss (minimum )?(\d+)$"),
        replacement=r"no sysopt connection tcpmss \1\2",
        note="ASA 9.20 requires the byte value when negating sysopt connection tcpmss",
    ),
    NegationRule(
        pattern=re.compile(r"^fragment (size|chain|timeout) (\d+) (\S+)$"),
        replacement=r"no fragment \1 \2 \3",
        note="ASA 9.20 requires the value argument when negating fragment commands",
    ),
    NegationRule(
        pattern=re.compile(r"^description\s+.+$"),
        replacement="no description",
        note="ASA submode description is negated without repeating the text",
    ),
    NegationRule(
        pattern=re.compile(r"^lifetime seconds \d+$"),
        replacement="no lifetime seconds",
        note="ASA IKEv2 policy lifetime is negated without repeating the seconds value",
    ),
    NegationRule(
        pattern=re.compile(r"^lifetime kilobytes \d+$"),
        replacement="no lifetime kilobytes",
        note="ASA IPsec lifetime kilobytes is negated without repeating the value",
    ),
)


def build_asa_raw_profile(specs: Iterable[Tier1Spec]) -> RawPlatformProfile:
    """Build the Cisco ASA RawPlatformProfile from loaded Tier-1 specs."""
    tier1_rules = ownership_rules_from_specs(specs)
    return RawPlatformProfile(
        platform="cisco_asa",
        show_command="show running-config",
        exit_command="exit",
        indent_unit=" ",
        ephemeral_patterns=ASA_EPHEMERAL_PATTERNS,
        ownership_rules=(*tier1_rules, *ASA_TIER2_OWNERSHIP_RULES),
        negation_overrides=ASA_NEGATION_OVERRIDES,
        mgmt_access_patterns=DEFAULT_MGMT_ACCESS_PATTERNS,
        secret_patterns=DEFAULT_SECRET_PATTERNS,
    )
