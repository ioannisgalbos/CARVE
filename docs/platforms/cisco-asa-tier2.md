# Cisco ASA Tier-2 Specialized Plugins

## 5.1 Why Tier 2 exists

Some ASA behaviour cannot be derived from CLI syntax alone:

- **Ordering matters:** firewall ACL entries (a `deny` must precede a later `permit`), `access-group` bindings, and manual NAT sections and sequence numbers.
- **Reference locks and multi-step flows:** objects, ACLs, group-policies and tunnel-groups cannot be removed while referenced.
- **State outside running-config:** DAP policies live in `disk0:/dap.xml` and are referenced from CLI.
- **Interactive or file-based operations:** crypto/PKI enrolment and certificate import, boot image changes.
- **High-impact operations:** interfaces, failover.

These sections get dedicated Tier-2 plugins that still implement the same `SectionPlugin` interface and export JSON Schemas.

## Built-In Safety Rails (27 Tier-2 Plugins)

| Plugin | Why Tier 2? | Key Safety Rails |
|---|---|---|
| `interface` | Physical/sub-interface/VTI `Tunnel` state, `nameif`, `security-level`, IPv4/IPv6, PBR (`policy-route`), and per-interface OSPF/EIGRP/PIM/IGMP/BFD tuning | Protects `Management0/0` from accidental shutdown or deletion; warns on `security-level` or IP changes |
| `access-list` | Ordered rule tables where insertion position changes security semantics | Computes exact line-numbered additions/removals and preserves order |
| `access-group` | Binds ACLs to interfaces/directions | Enforces DAG dependency on `interface` and `access-list`; unbinds first during Phase 2 removals |
| `nat` | Manual/twice NAT and auto-NAT precedence rules | Tracks section order (before/after-auto) and references to network/service objects |
| `group-policy` | AnyConnect/VPN group policies with inherited attributes | Protects built-in `DfltGrpPolicy` from deletion |
| `tunnel-group` | Remote-access & site-to-site (`ipsec-l2l`) VPN connection profiles & pre-shared keys | Protects built-in `DefaultWEBVPNGroup`, `DefaultRAGroup`, and `DefaultL2LGroup`; masks IKEv1/IKEv2 PSKs and compares against ASA `*****` with zero drift |
| `dap` | Dynamic Access Policies (`dynamic-access-policy-record` CLI + `disk0:/dap.xml` selection criteria) | Generates deterministic XML from YAML `selection` criteria (`aaa.ldap.memberOf`, `aaa.cisco.grouppolicy`, Lua `EVAL`), shows per-record diffs, uploads via SCP + `dynamic-access-policy-config activate`, prunes both CLI and XML, and imports live `dap.xml` into YAML |
| `webvpn` | AnyConnect packages, client profiles, and portal settings | Coordinates SCP file transfers and XML profiles; validates local profile XML; re-uploads files whose SHA-512 differs; checks group-policy profile references |
| `crypto-pki` | Trustpoints, public CA & SAML IdP certificates, and SSL bindings | Rejects private keys in YAML; detects X.509 serial drift; unbinds/rebinds active `webvpn` SAML IdP & `ssl trust-point` references |
| `failover` | Active/Standby HA configuration | Defaults to **plan-only** guard so HA changes require explicit confirmation |
| `boot-image` | Boot system image selection | Emits `REQUIRES_RELOAD` risk flag and verifies image presence on flash |
| `username` | Local user accounts and `enable password` with PBKDF2/encrypted hashes | Treats ASA `pbkdf2`/`encrypted`/`*****` hashes as matching to prevent perpetual drift; masks all secrets; raises high-severity `MGMT_ACCESS` risk when removing the last management user, last priv-15 user, or `enable password` |
| `banner` | Multi-line `login`, `motd`, `exec`, and `asdm` banners | Emits `no banner <type>` before replacing lines because ASA `banner` commands append |
| `logging` | Syslog logging for production collectors: destinations by level or logging list, logging lists, per-message overrides, rate limits, device-id, mail addresses, flash/FTP buffer wrap, and `logging host` over UDP, TCP and TLS (`secure`, `format emblem`, `reference-identity`, `analytics`, per-host timestamp). Hosts carry optional `name` and `collector` metadata (for example `collector: splunk`) that emit no CLI | Compares the stored ASA form (`6/<port>` for TCP, `17/<port>` for UDP, hidden defaults) to avoid false drift; removes hosts with the exact stored line; warns about TCP hosts without `permit_hostdown`; masks the FTP password. A list bound to any destination cannot be changed on the ASA, so CARVE unbinds those destinations, changes the list and rebinds them in one change, with a MEDIUM `LOGGING_LIST_REBIND` risk |
| `crypto-ikev1` | IKEv1 policies (`crypto ikev1 policy N`) and interface enablement | Flags disabling IKEv1 on an interface as HIGH risk (`VPN_CHANGE`) |
| `crypto-ikev2` | IKEv2 policies (`crypto ikev2 policy N`) and interface enablement | Negates removed algorithms before adding replacements; handles ASA `no lifetime seconds`; flags disabling IKEv2 on an interface as HIGH risk |
| `crypto-ipsec` | IKEv1 transform sets and IKEv2 IPsec proposals | Manages both flat transform sets and hierarchical ESP proposals in one section |
| `crypto-map` | Ordered site-to-site crypto map sequences and interface bindings | Applies map entries in `(name, sequence)` order before interface binding; unbinds before deleting entries; flags interface unbind/rebind or entry deletion as HIGH risk (`VPN_CRYPTO_MAP_UNBIND`, `VPN_CRYPTO_MAP_DELETE`) |
| `router-ospf` | OSPF routing processes (`router ospf N`) | Supports single-process or multi-process YAML; flags process deletion or network removal as HIGH risk (`ROUTING`) |
| `policy-map` | Nested per-class MPF inspection and QoS (`priority`, `police`, `shape average`) | Normalizes ASA default police actions; raises `MEDIUM` (`QOS`) risk on deletion |
| `router-eigrp` | EIGRP processes (`router eigrp`), networks, passive-interface, redistribution, distance | Raises `HIGH` (`ROUTING`) risk on process deletion or network removal |
| `multicast-routing` | Global `multicast-routing` and PIM RP/register/SPT settings | Raises `HIGH` (`MULTICAST`) risk on disabling multicast or removing an RP; tolerates ASA explicit-zone warning |
| `bfd` | Global `bfd-template` (single-hop/multi-hop), `bfd slow-timers`, and `bfd map` | Normalizes `interval both` to `min-tx`/`min-rx` to match ASA 9.20 output |
| `router-bgp` | BGP routing process (`router bgp ASN`) with `address-family ipv4 unicast` | Emits `neighbor remote-as` before neighbor attributes; masks BGP MD5 passwords against ASA `*****`; flags process deletion, ASN change, or neighbor removal as HIGH risk (`ROUTING`) |

## Public CA & SAML IdP Certificate Installation (`crypto-pki`)

The `crypto-pki` Tier-2 plugin manages `crypto ca trustpoint` definitions, `ssl trust-point <tp> <iface>` bindings, and automated installation of **public X.509 certificates** (certificates that carry no private key):

- **Public CA certificates (`cert_type: ca`, default):** Installed via `crypto ca authenticate <name> [nointeractive]`. Ideal for corporate root/intermediate CAs and external partner CAs.
- **Public SAML IdP certificates (`cert_type: identity`):** Installed via `crypto ca import <name> certificate`. Ideal for identity provider signing certificates used by WebVPN SAML SSO.
- **Exempt / manual identity certificates:** CA-signed SSL server certificates that require a private key (or PKCS#12 bundle) stay manual by omitting `cert`. CARVE still manages their trustpoint definition and `ssl trust-point` interface binding without touching the installed certificate or keypair.

### Drift Detection, Prompt Handling & Reference Safety

1. **X.509 Serial-Number Drift Detection:** During `carve plan` and `carve verify`, CARVE parses the canonical X.509 serial number directly from the YAML `cert` (using Python stdlib ASN.1 DER parsing — no extra native dependencies) and compares it against `show crypto ca certificates`. If both the persisted trustpoint config and installed serial match, the plan is empty (fully idempotent). Rotating a certificate changes the serial and `plan_hash`, triggering a clean reinstall.
2. **Safe Unbind / Recreate / Rebind:** Because Cisco ASA requires deleting a trustpoint before re-enrolling a new certificate and blocks deletion while references exist, `crypto-pki` automatically checks `show running-config webvpn` (`saml idp <url>` → `trustpoint idp <name>`) and `show running-config ssl` (`ssl trust-point <name> <iface>`), unbinds them, deletes and recreates the trustpoint, installs the certificate, and rebinds every reference afterward.
3. **Interactive Prompt Handling:** CARVE streams 64-character wrapped Base64 lines followed by `quit`, and automatically answers `yes` whenever the ASA prompts `Are you sure you want to do this? [yes/no]` or `Do you accept this certificate? [yes/no]:`.
4. **Strict Private-Key Guardrail:** `carve validate` rejects any `cert` value containing a `-----BEGIN ... PRIVATE KEY-----` block. Private keys are never accepted in YAML, plans, or logs.

### Example YAML

```yaml
crypto-pki:
  trustpoints:
    # 1. Public Root/Intermediate CA (automated, non-interactive)
    - name: TP_CORP_ROOT_CA
      enrollment: terminal
      revocation_check: none
      id_usage: false
      ca_check: false
      cert_type: ca
      nointeractive: true
      cert: |
        -----BEGIN CERTIFICATE-----
        <BASE64_CERT_BODY>
        -----END CERTIFICATE-----

    # 2. Public SAML IdP signing certificate (automated, interactive confirmation)
    - name: TP_SAML_IDP
      enrollment: terminal
      revocation_check: none
      id_usage: false
      ca_check: false
      cert_type: identity
      nointeractive: false
      cert: |
        -----BEGIN CERTIFICATE-----
        <BASE64_CERT_BODY>
        -----END CERTIFICATE-----

    # 3. CA-signed SSL server identity certificate (exempt — private key stays on ASA)
    - name: TP_EDGE_SSL
      enrollment: pkcs12

  ssl_trustpoints:
    - trustpoint: TP_EDGE_SSL
      interface: outside
```

!!! note "ASA Ephemeral Trustpoint Lines"
    On Cisco ASA, `revocation-check none`, `no id-usage`, and ASA's auto-injected `crl configure` are sent during trustpoint creation but are omitted from `show running-config crypto ca` after authentication. CARVE accounts for this during `plan` and `verify` so authenticated trustpoints report `in_sync: true` without false drift.

## Interface fields that are omitted from YAML

An interface declared with only `name` and `shutdown: true` is shut down, but its live `nameif`, IP address and several other fields are preserved. Set `nameif: null` to remove the name; CARVE also clears its security level with `no security-level`. Set `ip_address: null` to remove the IPv4 address, or use `state: absent` to reset the entire interface. The full behavior is described in [Partial interface management](../user-guide/authoritative-and-confirmations.md#partial-interface-management).

## Next Steps

- Build a custom Tier-2 plugin in [Writing Tier-2 Plugins & Platforms](../developer/writing-plugins.md).
- Inspect section schemas dynamically via `carve schema <section>`.


## DAP Coverage (disk0:/dap.xml and CLI) {#dap-coverage}

CARVE manages both places where Cisco ASA Dynamic Access Policy configuration lives: the `dynamic-access-policy-record` CLI blocks and the selection criteria in `disk0:/dap.xml`. The table compares Cisco's documented DAP options with CARVE.

| DAP option | Where it lives | CARVE | Notes |
|---|---|---|---|
| Record name, `description`, `priority` (0–2147483647) | CLI | Supported | `description` is quoted automatically |
| `action continue \| terminate \| quarantine` | CLI (and `<action>` in dap.xml) | Supported | Default `continue` is hidden by the ASA; `quarantine` verified on 9.20(4) |
| `user-message` | CLI | Supported | Quoted automatically |
| `network-acl` (multiple) | CLI | Supported | References checked against `access-list` |
| `webvpn` block: `appl-acl`, `url-list none \| value`, `port-forward enable \| auto-start \| disable`, `file-browsing`, `file-entry`, `http-proxy`, `url-entry`, `svc ask`, `always-on-vpn` | CLI (`webvpn` sub-mode) | Supported | `records[].webvpn`; updates enter the sub-mode; `appl_acls` references checked |
| Secure Client custom attributes on a DAP | ASDM only | Not in CLI | Not offered by the ASA 9.20 DAP CLI (`?` lists only the commands above) |
| `smart-tunnel` in DAP webvpn | — | Not in CLI | Rejected by ASA 9.20 (`Unrecognized command`) |
| Basic view criteria, `match-all` / `match-any` / `match-none` | dap.xml `<dapPolicy>` | Supported | `match-none` added after this audit |
| Multiple `<dapSelection>` blocks or several `<dapPolicy>` groups | dap.xml | Supported | One `criteria[]` entry each |
| `dapViewsRelation` `and` / `or` | dap.xml | Supported | `selection.logical_op` |
| `advancedView` Lua, including `EVAL` and `CheckAndMsg` | dap.xml | Supported | Free text in `selection.lua`, XML-escaped |
| Operators `EQ NE LT LE GT GE` | dap.xml `<operation>` | Supported | |
| Types `string`, `caseless`, `integer`, `hex`, `version` | dap.xml `<type>` | Supported | `caseless: true` shorthand |
| AAA attributes `aaa.cisco.grouppolicy`, `ipaddress`, `ipv6address`, `tunnelgroup`, `username` | dap.xml | Supported | Generic attribute entries |
| `aaa.ldap.<attribute>`, `aaa.radius.<id>`, `aaa.saml.<attribute>` (e.g. `memberOf`, `cisco_group_policy`) | dap.xml | Supported | Semicolon-separated multi-values are kept as one value |
| Endpoint families: `anyconnect` (clientversion, platform, platformversion, devicetype, deviceuniqueid, macaddress), `application.clienttype`, `device` (hostname, MAC, id, port, protection_version, protection_extension), `os` (version, servicepack, windows.hotfix), `policy.location`, `nac.status`, `vlan.type`, `am`, `pfw`, `file`, `process`, `registry`, `cert[n]` | dap.xml | Supported | Any name is accepted; undocumented names give a validation warning |
| Legacy AV/AS endpoint attributes (HostScan before 4.6) | dap.xml | Supported (generic) | Accepted as-is with a warning |
| Unknown XML elements | dap.xml | Partial | Import falls back to raw `dap_xml_content` with a warning |
| `dynamic-access-policy-config activate` | exec CLI | Supported | Run after each dap.xml upload |
| `test dynamic-access-policy-record`, `debug dap trace` | exec CLI | Not managed | Operational commands, not configuration |
| `DfltAccessPolicy` | CLI + dap.xml | Supported | Never pruned |

Official Cisco documentation:

- [ASDM 7.22 VPN Configuration Guide: Dynamic Access Policies](https://www.cisco.com/c/en/us/td/docs/security/asa/asa922/asdm722/vpn/asdm-722-vpn-config/vpn-asdm-dap.html)
- [ASDM 7.20 VPN Configuration Guide: Dynamic Access Policies](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/asdm720/vpn/asdm-720-vpn-config/vpn-asdm-dap.html)
- [ASA CLI Command Reference: dynamic-access-policy-record](https://www.cisco.com/c/en/us/td/docs/security/asa/asa-cli-reference/A-H/asa-command-ref-A-H/m_dn-dz.html)

## AnyConnect Images and Profiles (`webvpn`) {#anyconnect-files}

- **Location:** Profile XML files and client images are stored in the root of `disk0:` by default, for example `disk0:/example-profile.xml`. If a declared `path` includes a subfolder that does not exist on the device, `plan` fails with an error. CARVE does not create folders.
- **Offline profile validation:** When `local_path` is set on an `anyconnect_profiles` entry, `carve validate` checks that the file is well-formed XML, that the root element is `<AnyConnectProfile>` in the namespace `http://schemas.xmlsoap.org/encoding/`, that every `<HostEntry>` has a non-empty `<HostName>` and `<HostAddress>`, and that `<HostName>`, `<HostAddress>` and `<UserGroup>` have no leading or trailing whitespace. A duplicate `<HostName>` is a warning. A `<UserGroup>` that matches no declared tunnel-group `group-alias` or `group-url` is also a warning.
- **Checksum upload:** CARVE reads each file on `disk0:` with `verify /sha-512 disk0:/<file>`, which prints `verify /SHA-512 (disk0:/<file>) = <128 hex characters>`. If the local file's SHA-512 differs, the file is uploaded again. The plan shows this as an update: HIGH risk for images and MEDIUM risk for profiles. After the upload, the next plan shows no drift. Without `local_path`, CARVE manages only the registration and does not compare hashes. Local hashes are cached by path, modification time and size.
- **References:** A group-policy `webvpn` line `anyconnect profiles value <name> ...` must name a profile declared in `webvpn.anyconnect_profiles`. Otherwise `carve validate` fails. Neither group policies nor tunnel groups reference image files by name.
- **Ordering:** `group-policy` runs before `webvpn` in the forward phase, so a profile is unbound from a group policy before `no anyconnect profiles` removes its registration. The ASA rejects `anyconnect profiles value <name>` until that profile is registered, and registration requires the file on `disk0:`. CARVE therefore applies new profile bindings in the reverse phase, after the `webvpn` upload and registration in the forward phase. The ASA also hides `anyconnect profiles <name> <path>` in `show running-config webvpn`, so CARVE reads `show running-config all webvpn`.
- **Deleting files:** Removing a registration leaves the file on the device. To delete it too, declare the entry with `state: absent` and `delete_file: true`. The deletion runs in the reverse phase and requires confirmation, for example `--confirm webvpn:example-profile.xml`.

See [Recipe 10](../asa-reference/recipes.md#recipe-10-anyconnect-client-profile-and-image-files).
