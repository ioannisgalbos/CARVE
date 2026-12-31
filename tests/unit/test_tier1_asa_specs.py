"""Realistic Cisco ASA 9.20 parsing, diffing, DAG, and end-to-end tests for Tier-1 specs."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from carve.cli import app
from carve.core.dag import DependencyDAG
from carve.core.engine import Engine
from carve.core.models import ChangeAction
from carve.core.plugin import PlanContext, default_registry
from carve.transport.mock import MockSession
from tests.unit.conftest import write

ASA_920_FIXTURE = """!
object network WEB-01
 description Primary web server
 host 192.0.2.80
object network APP-SUBNET
 subnet 198.51.100.0 255.255.255.0
object network VPN-RANGE
 range 10.10.20.10 10.10.20.50
object network PORTAL-FQDN
 fqdn v4 portal.example.com
object service SVC-HTTPS
 description HTTPS service
 service tcp destination eq https
object service SVC-CUSTOM-RANGE
 service tcp source range 1024 65535 destination range 8000 8080
object-group network GRP-SERVERS
 description Core servers
 network-object host 192.0.2.81
 network-object object WEB-01
 network-object 203.0.113.0 255.255.255.0
object-group service GRP-WEB tcp
 description Web ports
 port-object eq 80
 port-object eq 443
object-group service GRP-ENHANCED
 service-object object SVC-HTTPS
 service-object udp destination eq 53
object-group protocol GRP-IPSEC-PROTO
 protocol-object esp
 protocol-object ah
object-group icmp-type GRP-ICMP-BASIC
 icmp-object echo
 icmp-object echo-reply
ip local pool VPN-POOL-1 10.10.30.1-10.10.30.254 mask 255.255.255.0
route outside 0.0.0.0 0.0.0.0 192.0.2.1 1
route inside 10.10.0.0 255.255.0.0 10.10.1.254 1
ipv6 route outside 2001:db8:1::/48 2001:db8::1 10
priority-queue outside
 queue-limit 1024
 tx-ring-limit 128
ntp authenticate
ntp trusted-key 1
ntp authentication-key 1 sha256 *****
ntp server 192.0.2.123 key 1 source management prefer
ssh version 2
ssh timeout 15
ssh scopy enable
ssh key-exchange group dh-group14-sha256
ssh 192.0.2.0 255.255.255.0 management
http server enable 443
http 192.0.2.0 255.255.255.0 management
ssl server-version tlsv1.2
ssl client-version tlsv1.2
ssl dh-group group14
ssl ecdh-group group19
ssl cipher tlsv1.2 custom ECDHE-ECDSA-AES256-GCM-SHA384
logging enable
logging timestamp
logging buffer-size 65536
logging buffered informational
logging trap warnings
logging facility 20
logging host management 192.0.2.200 udp/514
snmp-server enable
snmp-server location Stockholm-Lab
snmp-server contact netops@example.com
snmp-server community *****
snmp-server group MON-GRP v3 priv
snmp-server host management 192.0.2.210 poll community ***** version 2c
dns domain-lookup management
dns server-group DefaultDNS
 name-server 192.0.2.53 management
 domain-name lab.example.com
 retries 2
 timeout 3
timeout xlate 3:00:00
timeout uauth 0:05:00 absolute
same-security-traffic permit inter-interface
same-security-traffic permit intra-interface
class-map inspection_default
 match default-inspection-traffic
policy-map global_policy
 class inspection_default
  inspect dns
  inspect icmp
service-policy global_policy global
ldap attribute-map CORP-LDAP-MAP
 map-name memberOf IETF-Radius-Class
 map-value memberOf CN=VPN-Users,DC=example,DC=com GP-VPN
aaa-server CORP-LDAP protocol ldap
aaa-server CORP-LDAP (inside) host 10.10.1.10
 key *****
 timeout 10
 ldap-base-dn DC=example,DC=com
 ldap-scope subtree
 ldap-login-dn CN=svc-asa,DC=example,DC=com
 ldap-login-password *****
 ldap-over-ssl enable
 ldap-attribute-map CORP-LDAP-MAP
crypto ca certificate map VPN-CERT-MAP 10
 issuer-name co Example-CA
 subject-name attr cn eq vpn-client
hostname fw-edge-01
lacp system-priority 32768
domain-name corp.example.com
clock timezone CET 1
clock summer-time CEST recurring last Sun Mar 2:00 last Sun Oct 3:00
icmp unreachable rate-limit 1 burst-size 1
icmp permit 192.0.2.0 255.255.255.0 echo inside
icmp deny any outside
mtu outside 1500
mtu inside 1500
dhcpd address 192.0.2.100-192.0.2.200 inside
dhcpd dns 192.0.2.53
dhcpd domain corp.example.com
dhcpd lease 3600
dhcpd ping_timeout 50
dhcpd enable inside
dhcprelay server 198.51.100.53 outside
dhcprelay enable inside
dhcprelay timeout 60
threat-detection basic-threat
threat-detection statistics access-list
threat-detection statistics tcp-intercept rate-interval 30 burst-rate 400 average-rate 200
aaa authentication ssh console LOCAL
aaa authentication enable console LOCAL
sysopt connection permit-vpn
sysopt connection tcpmss 1380
fragment size 200 outside
fragment chain 24 outside
fragment timeout 5 outside
prefix-list PL_BRANCH seq 10 permit 198.51.100.0/24
route-map RM_OSPF_IN permit 10
 match ip address prefix-list PL_BRANCH
 set metric 100
!
"""


def test_all_35_specs_parse_asa_920_fixture_cleanly():
    reg = default_registry()
    session = MockSession(running_config=ASA_920_FIXTURE)

    # Every single built-in spec should parse non-empty state from ASA_920_FIXTURE
    tier1 = [p for p in reg.list("cisco_asa") if p.tier == 1]
    assert len(tier1) == 37
    for plugin in tier1:
        state = plugin.fetch(session)
        has_cmds = any(bool(v) for v in state["commands"].values())
        has_blocks = bool(state["blocks"])
        assert has_cmds or has_blocks, f"Spec {plugin.name} parsed empty from fixture"

    # Spot-check detailed parsed fields
    obj_net = reg.get("cisco_asa", "object-network").fetch(session)
    assert len(obj_net["blocks"]) == 4
    by_name = {b["parent"]["name"]: b for b in obj_net["blocks"]}
    assert by_name["WEB-01"]["children"]["host"] == [{"address": "192.0.2.80"}]
    assert by_name["WEB-01"]["children"]["description"] == [{"text": "Primary web server"}]
    assert by_name["APP-SUBNET"]["children"]["subnet"] == [
        {"network": "198.51.100.0", "netmask": "255.255.255.0"}
    ]
    assert by_name["VPN-RANGE"]["children"]["range"] == [
        {"start": "10.10.20.10", "end": "10.10.20.50"}
    ]
    assert by_name["PORTAL-FQDN"]["children"]["fqdn"] == [
        {"fqdn": "portal.example.com", "family": "v4"}
    ]

    grp_net = reg.get("cisco_asa", "object-group-network").fetch(session)
    grp = grp_net["blocks"][0]
    assert grp["children"]["host_entry"] == [{"address": "192.0.2.81"}]
    assert grp["children"]["object_entry"] == [{"name": "WEB-01"}]
    assert grp["children"]["subnet_entry"] == [
        {"network": "203.0.113.0", "netmask": "255.255.255.0"}
    ]

    aaa = reg.get("cisco_asa", "aaa-server").fetch(session)
    assert aaa["commands"]["aaa_group"] == [{"tag": "CORP-LDAP", "protocol": "ldap"}]
    assert aaa["blocks"][0]["parent"] == {
        "tag": "CORP-LDAP",
        "interface": "inside",
        "address": "10.10.1.10",
    }
    assert aaa["blocks"][0]["children"]["ldap_attribute_map"] == [{"map_name": "CORP-LDAP-MAP"}]


def test_block_in_place_updates_and_idempotency():
    reg = default_registry()
    obj_net = reg.get("cisco_asa", "object-network")
    grp_net = reg.get("cisco_asa", "object-group-network")
    session = MockSession(running_config=ASA_920_FIXTURE)

    # 1. Replacing host -> subnet and removing description on WEB-01
    desired_objs = [
        {"name": "WEB-01", "subnet": {"network": "192.0.2.0", "netmask": "255.255.255.240"}},
        {"name": "APP-SUBNET", "subnet": {"network": "198.51.100.0", "netmask": "255.255.255.0"}},
        {"name": "VPN-RANGE", "range": {"start": "10.10.20.10", "end": "10.10.20.50"}},
        {"name": "PORTAL-FQDN", "fqdn": {"fqdn": "portal.example.com", "family": "v4"}},
    ]
    sp = obj_net.plan(desired_objs, obj_net.fetch(session), PlanContext())
    assert len(sp.changes) == 1
    chg = sp.changes[0]
    assert chg.action == ChangeAction.UPDATE
    assert chg.commands == [
        "object network WEB-01",
        " no description",
        " subnet 192.0.2.0 255.255.255.240",
    ]

    # 2. Updating object-group-network: add a host, remove a subnet, keep WEB-01
    desired_grps = [
        {
            "name": "GRP-SERVERS",
            "description": "Core servers",
            "hosts": ["192.0.2.81", "192.0.2.82"],
            "objects": ["WEB-01"],
        }
    ]
    gsp = grp_net.plan(desired_grps, grp_net.fetch(session), PlanContext())
    assert len(gsp.changes) == 1
    assert gsp.changes[0].commands == [
        "object-group network GRP-SERVERS",
        " no network-object 203.0.113.0 255.255.255.0",
        " network-object host 192.0.2.82",
    ]


def test_two_phase_dag_ordering_across_dependent_tier1_specs():
    reg = default_registry()
    dag = DependencyDAG.from_plugins(reg.list("cisco_asa"), ignore_missing=True)
    fwd = dag.forward_order()
    rev = dag.reverse_order()
    pos_f = {name: i for i, name in enumerate(fwd)}
    pos_r = {name: i for i, name in enumerate(rev)}

    # Forward: parents before children
    assert pos_f["object-network"] < pos_f["object-group-network"]
    assert pos_f["object-service"] < pos_f["object-group-service"]
    assert pos_f["ldap"] < pos_f["aaa-server"]
    assert pos_f["class-map"] < pos_f["policy-map"] < pos_f["service-policy"]

    # Reverse: children before parents
    assert pos_r["object-group-network"] < pos_r["object-network"]
    assert pos_r["object-group-service"] < pos_r["object-service"]
    assert pos_r["aaa-server"] < pos_r["ldap"]
    assert pos_r["service-policy"] < pos_r["policy-map"] < pos_r["class-map"]


def _apply_asa_commands(state_lines: list[str], commands: list[str]) -> list[str]:
    """Minimal stateful ASA running-config simulator for end-to-end MockSession tests."""
    lines = list(state_lines)
    current_parent: str | None = None
    for cmd in commands:
        if not cmd:
            continue
        if not cmd[0].isspace():
            current_parent = None
            if cmd.startswith("no "):
                target = cmd[3:]
                # Remove matching block or flat line
                new_lines: list[str] = []
                skip_block = False
                for line in lines:
                    if not line[0].isspace():
                        skip_block = line == target or line.startswith(target + " ")
                        if not skip_block:
                            new_lines.append(line)
                    elif not skip_block:
                        new_lines.append(line)
                lines = new_lines
            else:
                if cmd.startswith(("object ", "object-group ")):
                    current_parent = cmd
                    if cmd not in lines:
                        lines.append(cmd)
                else:
                    if cmd not in lines:
                        lines.append(cmd)
        else:
            if current_parent is None:
                continue
            # Find block bounds for current_parent
            idx = lines.index(current_parent)
            end = idx + 1
            while end < len(lines) and lines[end].startswith(" "):
                end += 1
            sub = cmd.strip()
            if sub.startswith("no "):
                rem = " " + sub[3:]
                lines = lines[: idx + 1] + [
                    ln for ln in lines[idx + 1 : end] if ln != rem and not ln.startswith(rem + " ")
                ] + lines[end:]
            else:
                if cmd not in lines[idx + 1 : end]:
                    lines.insert(end, cmd)
    return lines


def test_end_to_end_plan_apply_replan_zero_changes_and_cli_json(tmp_path: Path):
    root = tmp_path / "e2e-repo"
    write(root / "carve.yaml", {"platform": "cisco_asa"})
    write(
        root / "inventory.yaml",
        {"devices": {"asav-staging": {"file": "config/devices/asav-staging.yaml"}}},
    )
    write(
        root / "config/devices/asav-staging.yaml",
        {
            "device": {
                "hostname": "asav-staging",
                "platform": "cisco_asa",
                "environment": "staging",
                "asa_version": "9.20(4)54",
                "ip": "127.0.0.1",
                "port": 2221,
            },
            "object-network": [
                {"name": "WEB-NEW", "description": "New web server", "host": "192.0.2.90"}
            ],
            "object-group-network": [
                {"name": "GRP-NEW", "objects": ["WEB-NEW"], "hosts": ["192.0.2.91"]}
            ],
            "ip-local-pool": [
                {
                    "name": "VPN-POOL-NEW",
                    "start": "10.10.40.1",
                    "end": "10.10.40.254",
                    "netmask": "255.255.255.0",
                }
            ],
            "route": [
                {
                    "interface": "outside",
                    "network": "0.0.0.0",
                    "netmask": "0.0.0.0",
                    "gateway": "192.0.2.1",
                    "metric": 1,
                }
            ],
        },
    )

    # Start with stale object + stale object-group on the simulated device
    live_lines: list[str] = [
        "object network WEB-OLD",
        " host 192.0.2.10",
        "object-group network GRP-OLD",
        " network-object object WEB-OLD",
    ]
    executed_order: list[str] = []

    def handler(sess: MockSession, cmds: list[str]) -> None:
        nonlocal live_lines
        executed_order.extend(cmds)
        live_lines = _apply_asa_commands(live_lines, cmds)
        sess.running_config = "\n".join(live_lines) + "\n"

    def session_factory(device):
        return MockSession(
            host=device.hostname,
            running_config="\n".join(live_lines) + "\n",
            config_handler=handler,
        )

    engine = Engine(root, session_factory=session_factory)

    # 1. Validate offline
    report = engine.validate()
    assert report.valid, report.issues

    # 2. First plan: forward creates object-network before object-group-network,
    #    reverse deletes object-group-network before object-network!
    [plan1] = engine.plan(host="asav-staging")
    assert not plan1.is_empty
    seq = [(sp.phase, sp.section) for sp in plan1.sections]
    assert seq.index(("forward", "object-network")) < seq.index(("forward", "object-group-network"))
    assert seq.index(("reverse", "object-group-network")) < seq.index(("reverse", "object-network"))

    # 3. Apply
    [apply_res] = engine.apply(host="asav-staging")
    assert apply_res.success, apply_res.errors
    assert apply_res.verified is True
    assert apply_res.saved is True
    assert executed_order.index("object network WEB-NEW") < executed_order.index(
        "object-group network GRP-NEW"
    )
    assert executed_order.index("no object-group network GRP-OLD") < executed_order.index(
        "no object network WEB-OLD"
    )

    # 4. Second plan must report 0 changes (full idempotency!)
    [plan2] = engine.plan(host="asav-staging")
    assert plan2.is_empty
    assert plan2.summary.add == 0
    assert plan2.summary.update == 0
    assert plan2.summary.delete == 0

    # 5. CLI validate --json works cleanly
    runner = CliRunner()
    cli_res = runner.invoke(app, ["validate", "--config-dir", str(root), "--json"])
    assert cli_res.exit_code == 0, cli_res.stdout
    assert json.loads(cli_res.stdout)["valid"] is True
