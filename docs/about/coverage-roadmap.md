# Coverage Roadmap: Common Features First, Then More Platforms

CARVE `v1.0.0` manages **65 Cisco ASA sections**: the Tier-0 raw-CLI base layer (`raw`), 37 declarative Tier-1 specs, and 27 Tier-2 plugins (Phases 1–3 plus Routing/VTI/QoS and Modes/HA/EtherChannel/VXLAN). That covers bringing a fresh ASA to a working baseline and running a firewall, dynamic routing, VPN, clustering, and VXLAN day to day, while leaving rarely used or specialised areas for later phases.

This page sets out how CARVE grows from here:

- **Common features first.** Cover the features people actually use on each platform, and leave rarely used or very specific features for later.
- **Gradually.** Each phase has a clear exit criterion. Phases are ordered by how much they help, not by dates.
- **Better Cisco support than general-purpose tools.** The aim is deeper, safer declarative coverage for Cisco ASA and IOS/IOS-XE than general automation tools give out of the box.
- **Then other vendors.** Huawei VRP first, then Juniper Junos, Palo Alto PAN-OS and other platforms reachable over SSH.
- **Documented examples.** For every feature, this page shows what the CARVE YAML looks like and links to the official vendor documentation for that feature.

See [Roadmap & Milestones](roadmap.md) for the build milestones that led to `v1.0.0`.

!!! info "Status of this roadmap"
    Everything marked **Done** exists in `v1.0.0`. Everything else is **planned**. YAML examples for planned features show the *intended* shape and may change during implementation. Effort figures are **rough estimates** for one developer who knows the codebase, including tests against a lab device and documentation. They are not commitments.

---

## Supported Cisco ASA Versions

| ASA release | Status |
|---|---|
| 9.20 | Live-tested on ASAv 9.20(4)54 ([Cisco release notes](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/release/notes/asarn920.html)) |
| 9.21 | No 9.21 release is listed in Cisco's [New Features by Release](https://www.cisco.com/c/en/us/td/docs/security/asa/roadmap/asa_new_features.html); Cisco's documented releases go from 9.20 to 9.22 |
| 9.22 | Compatible by release-note review; not live-tested ([Cisco release notes](https://www.cisco.com/c/en/us/td/docs/security/asa/asa922/release/notes/asarn922.html)) |

See [Cisco ASA Supported Versions](../platforms/cisco-asa-versions.md) for the full matrix and upgrade caveats.

---

## 1. Guiding Principles

1. **Cover what people commonly use, not every command.** The ASA command reference spans four volumes and thousands of entries, and many of them (`show`, `debug`, `clear`, `copy`, `packet-tracer`) are operational rather than configuration. CARVE aims to manage the configuration features that most deployments use, with validation and safety checks, instead of modelling every keyword.
2. **Raw CLI as a safety net, not the main interface.** The Tier-0 generic base layer (`raw`) lets users manage sections that have no spec yet by writing the exact CLI lines. Structured YAML stays the preferred form because it is validated.
3. **Specs before plugins.** A regular section (independent lines, or a parent line with indented children) becomes a YAML spec with no Python. A plugin is written only when order, references or state outside `running-config` matter.
4. **Safe by default.** Changes that could cut management access, reload the device or remove referenced objects are flagged in the plan. Raw blocks get the same guards.
5. **Platform-neutral core.** The core engine, the spec engine and the Tier-0 base layer do not depend on ASA specifics. A new platform brings its own specs, plugins and a small driver.
6. **Every feature is documented with an example.** Each supported feature gets a YAML example and a link to the official vendor documentation, so users can see where the setting lives on the device.

---

## 2. Layered Architecture

| Layer | What it handles | Status |
|---|---|---|
| **Base layer: generic raw CLI** (Tier 0) | Parses `show running-config` into a generic tree of parent lines and indented child lines. Sections without a spec or plugin can be declared as raw CLI blocks in YAML (`raw`). CARVE diffs the tree, enforces ownership rules against Tier-1/Tier-2 sections, and removes lines with their `no` form plus platform overrides. Safety guards flag any management-access change as high-severity `MGMT_ACCESS`. | **Done** ([Raw-CLI base layer](../platforms/raw-cli.md)) |
| **Spec engine** (Tier 1) | Regular sections described by YAML spec files: rendering, validation, JSON Schema, version checks, secret masking, negation rules and reverse import. | **Done** for 36 ASA sections ([Tier-1 specs](../platforms/cisco-asa-tier1.md)) |
| **Plugins** (Tier 2) | Sections where order matters (ACLs, NAT), references lock deletions, or state lives outside `running-config` (DAP XML, certificates, AnyConnect files). | **Done** for 23 ASA sections ([Tier-2 plugins](../platforms/cisco-asa-tier2.md)) |

The base layer and the spec engine are platform-neutral. That is what makes support for IOS/IOS-XE and other vendors realistic: the raw-CLI layer gives basic coverage of a new CLI-based platform quickly, and specs and plugins are then added for the common features.

---

## 3. Phased Milestones

| Phase | Scope | Exit criteria | Effort (estimate) |
|---|---|---|---|
| **Phase 1: ASA day-0 and common gaps** (**Done**) | `hostname`, `domain-name`, local `username` and `enable password`, `banner`, `clock timezone`, `icmp` rules, `mtu`, DHCP server and relay, basic threat detection, management AAA (`aaa authentication`), `sysopt connection permit-vpn`, `fragment`. 10 Tier-1 specs + 2 Tier-2 plugins (`username`, `banner`). | Implemented with Draft 2020-12 JSON Schemas, hashed-password drift prevention, secret masking, `MGMT_ACCESS` safety rails, unit tests, and docs examples. | **Done** |
| **Phase 2: raw-CLI base layer** (**Done**) | Platform-neutral running-config tree (`carve/raw/`), Tier-0 `raw` section (`lines`, recursive `blocks`, `absent`) with Draft 2020-12 JSON Schema, diff and ASA 9.20 negation override table, auto-derived Tier-1 + explicit Tier-2 ownership rules, high-severity `MGMT_ACCESS` guards, `{{ secret:... }}` masking, and `carve import` round-trip support. | Live-tested on `asav-staging` (add, update, delete, verify, and 0-drift re-plan after full import). | **Done** |
| **Phase 3: ASA site-to-site VPN and dynamic routing** | IKEv1 and IKEv2 policies, IKEv1 transform sets and IKEv2 IPsec proposals, crypto maps and their interface binding, route maps, prefix lists, OSPF and BGP. Specs where the syntax is regular; plugins where order or neighbour state matters. | A site-to-site IKEv2 tunnel and a basic OSPF or BGP setup can be managed from YAML, with pre-shared keys handled as secrets. | **Done** |
| **Phase 4: IOS / IOS-XE common features** | Platform driver (snapshot on `flash:`/`bootflash:`, verified save), raw-CLI base layer on IOS, and specs for hostname, users, NTP, logging, SNMP, SSH, banners, interfaces, VLANs, static routes, ACLs, prefix lists, route maps, OSPF and BGP basics. | A lab IOS/IOS-XE device can be imported, planned, changed and verified for the listed features, with zero diff after import. | **4–6 weeks** |
| **Phase 5: multi-vendor over netmiko/SSH** | Huawei VRP first (system basics, interfaces, VLANs, static routes, users, NTP, SNMP, ACLs), then other SSH-based platforms through the base layer plus specs for common features. Junos and PAN-OS are evaluated for their structured APIs (see [section 6](#6-ios-and-planned-vendors)). | Huawei VRP: common features managed from YAML with plan, apply and verify. Other vendors: at least raw-block coverage plus a documented decision on CLI versus API. | **6–8 weeks** for Huawei VRP; **4–6 weeks per additional vendor** |
| **Later / not planned yet** | Rarely used or specialised areas (see [section 7](#7-later-not-planned-yet)). | Revisited when there is a real use case. Until then, the raw-CLI base layer can carry these lines without validation. | Not estimated |

The phases can overlap. Phase 2 does not depend on Phase 1, and work on Phase 4 can start once the base layer exists.

---

## 4. Cisco ASA Coverage Matrix

**Status values:** **Done** (in `v1.0.0`), **Phase N** (planned in that phase), **Later** (not planned yet).

**Documentation links** point to the chapter of the official *CLI Configuration Guide, 9.20* that covers the feature, which shows where the setting lives. The command syntax itself is in the [ASA Command Reference list](https://www.cisco.com/c/en/us/support/security/adaptive-security-appliance-asa-software/products-command-reference-list.html).

The matrix lists each feature with its status, CARVE section (linked to the full [Cisco ASA Configuration Reference](../asa-reference/index.md)) and documentation link. The YAML examples for all completed ASA features follow in [section 4.2](#42-yaml-examples-features-available-today).

### 4.1 Matrix

| Feature | Status | CARVE section | Official Cisco documentation |
|---|---|---|---|
| Network objects | Done | [`object-network`](../asa-reference/objects.md#object-network) (Tier 1) | [Objects for Access Control](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/firewall/asa-920-firewall-config/access-objects.html) |
| Service objects | Done | [`object-service`](../asa-reference/objects.md#object-service) (Tier 1) | [Objects for Access Control](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/firewall/asa-920-firewall-config/access-objects.html) |
| Network object groups | Done | [`object-group-network`](../asa-reference/objects.md#object-group-network) (Tier 1) | [Objects for Access Control](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/firewall/asa-920-firewall-config/access-objects.html) |
| Service object groups | Done | [`object-group-service`](../asa-reference/objects.md#object-group-service) (Tier 1) | [Objects for Access Control](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/firewall/asa-920-firewall-config/access-objects.html) |
| Protocol object groups | Done | [`object-group-protocol`](../asa-reference/objects.md#object-group-protocol) (Tier 1) | [Objects for Access Control](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/firewall/asa-920-firewall-config/access-objects.html) |
| ICMP-type object groups | Done | [`object-group-icmp-type`](../asa-reference/objects.md#object-group-icmp-type) (Tier 1) | [Objects for Access Control](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/firewall/asa-920-firewall-config/access-objects.html) |
| Static routes | Done | [`route`](../asa-reference/routing.md#route) (Tier 1) | [Static and Default Routes](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/route-static.html) |
| NTP | Done | [`ntp`](../asa-reference/system-day0.md#ntp) (Tier 1) | [Basic Settings](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/basic-hostname-pw.html) |
| DNS | Done | [`dns`](../asa-reference/system-day0.md#dns) (Tier 1) | [Basic Settings](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/basic-hostname-pw.html) |
| SSH management access | Done | [`ssh`](../asa-reference/management-access.md#ssh) (Tier 1) | [Management Access](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/admin-management.html) |
| HTTPS / ASDM access | Done | [`http`](../asa-reference/management-access.md#http) (Tier 1) | [Management Access](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/admin-management.html) |
| SSL/TLS settings | Done | [`ssl`](../asa-reference/management-access.md#ssl) (Tier 1) | [Management Access](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/admin-management.html) |
| Syslog logging (UDP, TCP, TLS, lists, message filters, collectors such as Splunk) | Done | [`logging`](../asa-reference/management-access.md#logging) (plugin) | [Logging](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/monitor-syslog.html) |
| SNMP | Done | [`snmp`](../asa-reference/management-access.md#snmp) (Tier 1) | [SNMP](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/monitor-snmp.html) |
| Connection timeouts | Done | [`timeout`](../asa-reference/system-day0.md#timeout) (Tier 1) | [Connection Settings](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/firewall/asa-920-firewall-config/conns-connlimits.html) |
| Same-security traffic | Done | [`same-security-traffic`](../asa-reference/interfaces.md#same-security-traffic) (Tier 1) | [Routed and Transparent Mode Interfaces](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/interface-routed-tfw.html) |
| Modular Policy Framework class maps | Done | [`class-map`](../asa-reference/access-control.md#class-map) (Tier 1) | [Service Policy](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/firewall/asa-920-firewall-config/inspect-service-policy.html) |
| Modular Policy Framework policy maps | Done | [`policy-map`](../asa-reference/access-control.md#policy-map) (Tier 1) | [Service Policy](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/firewall/asa-920-firewall-config/inspect-service-policy.html) |
| Service policy binding | Done | [`service-policy`](../asa-reference/access-control.md#service-policy) (Tier 1) | [Service Policy](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/firewall/asa-920-firewall-config/inspect-service-policy.html) |
| AAA server groups (RADIUS, TACACS+, LDAP) | Done | [`aaa-server`](../asa-reference/remote-access-vpn.md#aaa-server) (Tier 1) | [RADIUS Servers for AAA](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/aaa-radius.html) |
| LDAP attribute maps | Done | [`ldap`](../asa-reference/remote-access-vpn.md#ldap) (Tier 1) | [LDAP Servers for AAA](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/aaa-ldap.html) |
| Certificate maps | Done | [`cert-map`](../asa-reference/remote-access-vpn.md#cert-map) (Tier 1) | [Digital Certificates](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/basic-certs.html) |
| VPN address pools | Done | [`ip-local-pool`](../asa-reference/remote-access-vpn.md#ip-local-pool) (Tier 1) | [IP Addresses for VPNs](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/vpn/asa-920-vpn-config/vpn-addresses.html) |
| Interfaces | Done | [`interface`](../asa-reference/interfaces.md#interface) (Tier 2) | [Basic Interface Configuration](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/interface-basic.html) |
| Access lists and access groups | Done | [`access-list`](../asa-reference/access-control.md#access-list), [`access-group`](../asa-reference/access-control.md#access-group) (Tier 2) | [Access Rules](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/firewall/asa-920-firewall-config/access-rules.html) |
| NAT (object NAT and twice NAT) | Done | [`nat`](../asa-reference/nat.md#nat) (Tier 2) | [Network Address Translation](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/firewall/asa-920-firewall-config/nat-basics.html) |
| VPN group policies | Done | [`group-policy`](../asa-reference/remote-access-vpn.md#group-policy) (Tier 2) | [Connection Profiles, Group Policies, and Users](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/vpn/asa-920-vpn-config/vpn-groups.html) |
| VPN tunnel groups | Done | [`tunnel-group`](../asa-reference/remote-access-vpn.md#tunnel-group) (Tier 2) | [Connection Profiles, Group Policies, and Users](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/vpn/asa-920-vpn-config/vpn-groups.html) |
| Dynamic Access Policies | Done | [`dap`](../asa-reference/remote-access-vpn.md#dap) (Tier 2) | [Command reference: dynamic-access-policy-record](https://www.cisco.com/c/en/us/td/docs/security/asa/asa-cli-reference/A-H/asa-command-ref-A-H/m_dn-dz.html#wp2509344029) |
| WebVPN / AnyConnect | Done | [`webvpn`](../asa-reference/remote-access-vpn.md#webvpn) (Tier 2) | [AnyConnect VPN Client Connections](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/vpn/asa-920-vpn-config/vpn-anyconnect.html) |
| PKI trustpoints and public certificates | Done | [`crypto-pki`](../asa-reference/pki.md#crypto-pki) (Tier 2) | [Digital Certificates](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/basic-certs.html) |
| Failover (active/standby) | Done | [`failover`](../asa-reference/high-availability.md#failover) (Tier 2) | [Failover for High Availability](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/ha-failover.html) |
| Boot image selection | Done | [`boot-image`](../asa-reference/system-image.md#boot-image) (Tier 2) | [Software and Configurations](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/admin-swconfig.html) |
| Hostname and domain name | Done | [`hostname`](../asa-reference/system-day0.md#hostname) (spec) | [Basic Settings](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/basic-hostname-pw.html) |
| Local users and enable password | Done | [`username`](../asa-reference/system-day0.md#username) (plugin) | [AAA and the Local Database](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/aaa-local.html) |
| Login banners | Done | [`banner`](../asa-reference/system-day0.md#banner) (plugin) | [Management Access](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/admin-management.html) |
| Time zone and daylight saving | Done | [`clock`](../asa-reference/system-day0.md#clock) (spec) | [Basic Settings](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/basic-hostname-pw.html) |
| ICMP rules to the ASA | Done | [`icmp`](../asa-reference/management-access.md#icmp) (spec) | [Access Rules](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/firewall/asa-920-firewall-config/access-rules.html) (see "Configure ICMP Access Rules") |
| Interface MTU | Done | [`mtu`](../asa-reference/interfaces.md#mtu) (spec) | [Advanced Interface Configuration](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/interface-mtu.html) |
| DHCP server | Done | [`dhcpd`](../asa-reference/dhcp.md#dhcpd) (spec) | [DHCP and DDNS Services](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/basic-dhcp-ddns.html) |
| DHCP relay | Done | [`dhcprelay`](../asa-reference/dhcp.md#dhcprelay) (spec) | [DHCP and DDNS Services](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/basic-dhcp-ddns.html) |
| Threat detection (basic) | Done | [`threat-detection`](../asa-reference/system-day0.md#threat-detection) (spec) | [Threat Detection](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/firewall/asa-920-firewall-config/conns-threat.html) |
| Management AAA (SSH/enable authentication) | Done | [`aaa`](../asa-reference/system-day0.md#aaa) (spec) | [Management Access](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/admin-management.html) |
| VPN traffic bypass of interface ACLs | Done | [`sysopt`](../asa-reference/system-day0.md#sysopt) (spec) | [General VPN Parameters](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/vpn/asa-920-vpn-config/vpn-params.html) |
| Fragment settings | Done | [`fragment`](../asa-reference/system-day0.md#fragment) (spec) | [Advanced Interface Configuration](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/interface-mtu.html) |
| Any section without a spec or plugin | Done | [`raw`](../asa-reference/raw-cli.md#raw) (Tier-0 base layer) | [ASA Command Reference list](https://www.cisco.com/c/en/us/support/security/adaptive-security-appliance-asa-software/products-command-reference-list.html) |
| IKEv1 / IKEv2 policies | Done | [`crypto-ikev1`](../asa-reference/site-to-site-vpn.md#crypto-ikev1), [`crypto-ikev2`](../asa-reference/site-to-site-vpn.md#crypto-ikev2) (Tier 2) | [IPsec and ISAKMP](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/vpn/asa-920-vpn-config/vpn-ike.html) |
| IKEv1 transform sets, IKEv2 IPsec proposals | Done | [`crypto-ipsec`](../asa-reference/site-to-site-vpn.md#crypto-ipsec) (Tier 2) | [IPsec and ISAKMP](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/vpn/asa-920-vpn-config/vpn-ike.html) |
| Site-to-site crypto maps | Done | [`crypto-map`](../asa-reference/site-to-site-vpn.md#crypto-map) (Tier 2) | [LAN-to-LAN IPsec VPNs](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/vpn/asa-920-vpn-config/vpn-site2site.html) |
| Prefix lists | Done | [`prefix-list`](../asa-reference/routing.md#prefix-list) (Tier 1) | [Route Maps](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/route-maps.html) |
| Route maps | Done | [`route-map`](../asa-reference/routing.md#route-map) (Tier 1) | [Route Maps](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/route-maps.html) |
| OSPF | Done | [`router-ospf`](../asa-reference/routing.md#router-ospf) (Tier 2) | [OSPF](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/route-ospf.html) |
| BGP | Done | [`router-bgp`](../asa-reference/routing.md#router-bgp) (Tier 2) | [BGP](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/route-bgp.html) |
| Static IPv6 routes | **Done** | Tier 1 ([ipv6-route](../asa-reference/routing.md#ipv6-route)) | [Static and Default Routes](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/route-static.html) |
| EIGRP (process & per-interface) | **Done** | Tier 2 ([router-eigrp](../asa-reference/routing.md#router-eigrp) + [interface](../asa-reference/interfaces.md#interface)) | [EIGRP](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/route-eigrp.html) |
| Policy-based routing (PBR) | **Done** | Tier 1 + Tier 2 ([route-map](../asa-reference/routing.md#route-map) + [interface](../asa-reference/interfaces.md#interface)) | [Policy-Based Routing](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/route-pbr.html) |
| Virtual Tunnel Interfaces (VTI & IPsec profiles) | **Done** | Tier 2 ([crypto-ipsec](../asa-reference/site-to-site-vpn.md#crypto-ipsec) + [interface](../asa-reference/interfaces.md#interface)) | [Virtual Tunnel Interfaces](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/vpn/asa-920-vpn-config/vpn-vti.html) |
| QoS (priority-queue, LLQ priority & policing; shaping fixture-tested) | **Done** (shaping not live-testable on ASAv) | Tier 1 + Tier 2 ([priority-queue](../asa-reference/access-control.md#priority-queue), [class-map](../asa-reference/access-control.md#class-map), [policy-map](../asa-reference/access-control.md#policy-map)) | [Quality of Service (QoS)](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/firewall/asa-920-firewall-config/conns-qos.html) |
| Multicast routing (global, PIM & per-interface IGMP) | **Done** | Tier 2 ([multicast-routing](../asa-reference/routing.md#multicast-routing) + [interface](../asa-reference/interfaces.md#interface)) | [Multicast Routing](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/route-multicast.html) |
| BFD (templates, per-interface & BGP fall-over) | **Done** | Tier 2 ([bfd](../asa-reference/routing.md#bfd), [interface](../asa-reference/interfaces.md#interface), [router-bgp](../asa-reference/routing.md#router-bgp)) | [BFD](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/route-bfd.html) |
| Static IPv6 routes | Later | – | [Static and Default Routes](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/route-static.html) |
| EIGRP | Later | – | [EIGRP](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/route-eigrp.html) |
| Policy-based routing | Later | – | [Policy Based Routing](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/route-policy-based.html) |
| Virtual tunnel interfaces | Later | – | [Virtual Tunnel Interface](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/vpn/asa-920-vpn-config/vpn-vti.html) |
| Multiple context mode | Done | [`device-mode`](../asa-reference/high-availability.md#device-mode), [`multi-context`](../asa-reference/high-availability.md#multi-context) (Tier 2) + `metadata.context` | [Multiple Context Mode](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/ha-contexts.html) |
| Clustering | Done | [`cluster`](../asa-reference/high-availability.md#cluster) (Tier 2, plan-only default) | [ASA Cluster](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/ha-cluster.html) |
| Rare inspection engines (GTP, Diameter, SCTP, M3UA, ...) | Later | – | [Inspection for Mobile Networks](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/firewall/asa-920-firewall-config/inspect-mobile.html) |
| QoS (priority queue, policing, shaping) | Later | – | [Quality of Service](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/firewall/asa-920-firewall-config/conns-qos.html) |
| Multicast routing | Later | – | [Multicast Routing](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/route-multicast.html) |
| Transparent firewall mode | Done | [`device-mode`](../asa-reference/high-availability.md#device-mode), [`interface`](../asa-reference/interfaces.md#interface) (`BVI`, `bridge_group`) | [Transparent or Routed Firewall Mode](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/intro-fw.html) |
| EtherChannel & LACP | Done | [`interface`](../asa-reference/interfaces.md#interface) (`Port-channel`), [`lacp`](../asa-reference/interfaces.md#lacp) (Tier 1) | [EtherChannel Interfaces](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/interface-echannel.html) |
| VXLAN (`nve`, `vni`) | Done | [`vxlan`](../asa-reference/interfaces.md#vxlan) (Tier 2) | [VXLAN Interfaces](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/interface-vxlan.html) |
| BFD | Later | – | [BFD](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/route-ospf.html) |

### 4.2 YAML Examples: Features Available Today

These examples use the real `v1.0.0` syntax. Addresses come from the documentation ranges in RFC 5737.

??? example "Network objects, service objects and object groups (Done)"
    ```yaml
    object-network:
      - name: obj-web-01
        description: Web server
        host:
          address: 192.0.2.80
      - name: obj-branch-lan
        subnet:
          network: 198.51.100.0
          netmask: 255.255.255.0

    object-service:
      - name: obj-svc-https
        service:
          protocol: tcp
          dest_op: eq
          dest_port: https

    object-group-network:
      - name: grp-web-servers
        objects:
          - name: obj-web-01

    object-group-service:
      - name: grp-web-ports
        protocol: tcp
        port_objects:
          - operator: eq
            port: https
          - operator: eq
            port: www

    object-group-protocol:
      - name: grp-ip-protocols
        protocols: [tcp, udp]

    object-group-icmp-type:
      - name: grp-icmp-allowed
        icmp_types: [echo, echo-reply]
    ```

??? example "Interfaces and static routes (Done)"
    ```yaml
    interface:
      - name: GigabitEthernet0/0
        nameif: outside
        security_level: 0
        ip_address: 203.0.113.2
        netmask: 255.255.255.0
        shutdown: false
      - name: GigabitEthernet0/1
        nameif: inside
        security_level: 100
        ip_address: 192.0.2.1
        netmask: 255.255.255.0
        shutdown: false

    route:
      - interface: outside
        network: 0.0.0.0
        netmask: 0.0.0.0
        gateway: 203.0.113.1
        metric: 1
    ```

??? example "Access lists, access groups and NAT (Done)"
    ```yaml
    access-list:
      - name: outside_in
        mode: ordered
        entries:
          - action: permit
            protocol: tcp
            source: any
            destination: object obj-web-01
            destination_port: eq https
          - action: deny
            protocol: ip
            source: any
            destination: any

    access-group:
      - access_list: outside_in
        direction: in
        interface: outside

    nat:
      object_nat:
        - object: obj-web-01
          rule: "(inside,outside) static 203.0.113.80"
    ```

??? example "NTP, DNS, logging and SNMP (Done)"
    ```yaml
    ntp:
      servers:
        - address: 192.0.2.20
          source_if: outside
          prefer: true

    dns:
      domain_lookup:
        - interface: outside
      server_groups:
        - name: DefaultDNS
          domain_name:
            domain: corp.example.com
          name_servers:
            - address: 192.0.2.53

    logging:
      enable: true
      timestamp: true
      device_id:
        type: hostname
      buffered: warnings
      trap: informational
      hosts:
        - name: splunk-hf-01
          collector: splunk
          interface: inside
          address: 192.0.2.50

    snmp:
      enable: true
      location: Stockholm DC1
      contact: netops@example.com
      hosts:
        - interface: inside
          address: 192.0.2.51
          community: "{{ secret:SNMP_COMMUNITY }}"
          trap: true
    ```

??? example "SSH, HTTPS/ASDM and SSL settings (Done)"
    ```yaml
    ssh:
      timeout:
        minutes: 10
      allowed_hosts:
        - network: 192.0.2.0
          netmask: 255.255.255.0
          interface: inside

    http:
      server_enable:
        port: 443
      allowed_hosts:
        - network: 192.0.2.0
          netmask: 255.255.255.0
          interface: inside

    ssl:
      server_version:
        version: tlsv1.2
    ```

??? example "Timeouts and same-security traffic (Done)"
    ```yaml
    timeout:
      entries:
        - name: conn
          value: "1:00:00"
        - name: xlate
          value: "3:00:00"

    same-security-traffic:
      permit_inter_interface: true
      permit_intra_interface: false
    ```

??? example "Modular Policy Framework: class maps, policy maps, service policy (Done)"
    ```yaml
    class-map:
      - name: inspection_default
        match_default_inspection_traffic: true

    policy-map:
      - name: global_policy
        classes:
          - name: inspection_default
        inspects:
          - protocol: icmp

    service-policy:
      global_policy:
        policy_map: global_policy
    ```

??? example "AAA servers and LDAP attribute maps (Done)"
    ```yaml
    ldap:
      - name: LDAP_MAP
        map_names:
          - cisco_attr: IETF-Radius-Class
            ldap_attr: memberOf

    aaa-server:
      groups:
        - tag: LDAP_SERVERS
          protocol: ldap
      hosts:
        - tag: LDAP_SERVERS
          interface: inside
          address: 192.0.2.60
          ldap_base_dn:
            dn: dc=example,dc=com
          ldap_attribute_map:
            map_name: LDAP_MAP
    ```

??? example "Remote-access VPN: pools, group policies, tunnel groups, certificate maps (Done)"
    ```yaml
    ip-local-pool:
      - name: pool-vpn-users
        start: 198.51.100.10
        end: 198.51.100.250
        netmask: 255.255.255.0

    group-policy:
      - name: GP-CORP-VPN
        type: internal
        dns_servers: [192.0.2.53]
        default_domain: corp.example.com
        vpn_tunnel_protocol: [ssl-client]
        address_pools: [pool-vpn-users]

    tunnel-group:
      - name: TG-CORP-VPN
        type: remote-access
        default_group_policy: GP-CORP-VPN
        address_pool: pool-vpn-users

    cert-map:
      - name: CERTMAP_CORP
        priority: 10
        rules:
          - field: subject-name
            operator: co
            value: example.com
    ```

??? example "WebVPN / AnyConnect, DAP and PKI (Done)"
    ```yaml
    webvpn:
      enable_interfaces: [outside]
      anyconnect_enable: true
      tunnel_group_list_enable: true

    dap:
      records:
        - name: DAP_DEFAULT
          priority: 10
          action: continue

    crypto-pki:
      trustpoints:
        - name: TP_CORP_ROOT_CA
          enrollment: terminal
          revocation_check: none
          cert_type: ca
          cert: |
            -----BEGIN CERTIFICATE-----
            <BASE64_CERT_BODY>
            -----END CERTIFICATE-----
      ssl_trustpoints:
        - trustpoint: TP_CORP_ROOT_CA
          interface: outside
    ```

    See [Cisco ASA Tier-2 Plugins](../platforms/cisco-asa-tier2.md) for the full `crypto-pki` certificate options.

??? example "Failover and boot image (Done)"
    ```yaml
    failover:
      allow_apply: false        # plan-only unless explicitly allowed
      enabled: true
      lan_unit: primary
      lan_interface:
        logical_name: failover-link
        interface: GigabitEthernet0/2

    boot-image:
      boot_system:
        - disk0:/asa9-20-3-7.bin
    ```

??? example "Hostname, domain name, local users and enable password (Done)"
    ```yaml
    hostname:
      name: fw-edge-01
      domain_name: corp.example.com

    username:
      enable_password: "{{ secret:FW_ENABLE }}"
      users:
        - name: netops
          password: "{{ secret:FW_NETOPS }}"
          privilege: 15
    ```

??? example "Banners, time zone, ICMP rules and MTU (Done)"
    ```yaml
    banner:
      login: |
        Authorized access only.
        All sessions are logged and monitored.
      motd: Managed by CARVE.

    clock:
      timezone: CET 1
      summer_time: CEST recurring last Sun Mar 2:00 last Sun Oct 3:00

    icmp:
      unreachable_rate_limit:
        rate_limit: 1
        burst_size: 1
      rules:
        - action: permit
          source: 192.0.2.0
          netmask: 255.255.255.0
          icmp_type: echo
          interface: inside
        - action: deny
          source: any
          interface: outside

    mtu:
      interfaces:
        - interface: outside
          mtu: 1500
        - interface: inside
          mtu: 1500
    ```

??? example "DHCP server, DHCP relay and threat detection (Done)"
    ```yaml
    dhcpd:
      addresses:
        - range: 192.0.2.100-192.0.2.200
          interface: inside
      dns:
        - primary: 192.0.2.53
          interface: inside
      domains:
        - domain: corp.example.com
          interface: inside
      leases:
        - seconds: 7200
          interface: inside
      enable_interfaces: [inside]

    dhcprelay:
      servers:
        - address: 198.51.100.53
          interface: outside
      enable_interfaces: [inside]
      timeout: 60

    threat-detection:
      basic_threat: true
      statistics: [access-list]
      scanning_threat: false
    ```

??? example "Management AAA, VPN sysopt and fragments (Done)"
    ```yaml
    aaa:
      authentication:
        - target: ssh
          console: LOCAL
        - target: enable
          console: LOCAL

    sysopt:
      connection_preserve_vpn_flows: true
      connection_tcpmss: 1360
      noproxyarp_interfaces: [outside]

    fragment:
      size:
        - interface: outside
          size: 250
      chain:
        - interface: outside
          chain: 32
      timeout:
        - interface: outside
          timeout: 10
    ```

??? example "Site-to-site VPN: IKEv1/IKEv2, IPsec proposals, L2L tunnel-group and crypto maps (Done)"
    ```yaml
    crypto-ikev2:
      enable_interfaces: [outside]
      policies:
        - priority: 10
          encryption: [aes-256]
          integrity: [sha256]
          group: [14]
          prf: [sha256]
          lifetime: 86400

    crypto-ipsec:
      ikev2_proposals:
        - name: PROP_AES256_SHA256
          protocol_esp_encryption: [aes-256]
          protocol_esp_integrity: [sha-256]

    tunnel-group:
      - name: 198.51.100.1
        type: ipsec-l2l
        ikev2_local_psk: "{{ secret:BRANCH_VPN_PSK }}"
        ikev2_remote_psk: "{{ secret:BRANCH_VPN_PSK }}"

    crypto-map:
      maps:
        - name: S2S_MAP
          sequence: 10
          match_address: ACL_S2S_BRANCH
          set_peer: [198.51.100.1]
          ikev2_ipsec_proposal: [PROP_AES256_SHA256]
          pfs: group14
          lifetime_seconds: 28800
      interfaces:
        - map: S2S_MAP
          interface: outside
    ```

??? example "Prefix lists, route maps, OSPF and BGP (Done)"
    ```yaml
    prefix-list:
      - name: PL_BRANCH
        sequence: 10
        action: permit
        prefix: 198.51.100.0/24

    route-map:
      - name: RM_OSPF_IN
        action: permit
        sequence: 10
        match_ip_address_prefix_list: [PL_BRANCH]
        set_metric: 100

    router-ospf:
      process_id: 1
      router_id: 192.0.2.1
      networks:
        - prefix: 192.0.2.0
          netmask: 255.255.255.0
          area: 0
      log_adj_changes: true

    router-bgp:
      asn: 65001
      router_id: 192.0.2.1
      log_neighbor_changes: true
      ipv4_unicast:
        neighbors:
          - address: 198.51.100.1
            remote_as: 65002
            description: Branch-Peer
            activate: true
            route_map_in: RM_OSPF_IN
        networks:
          - prefix: 192.0.2.0
            mask: 255.255.255.0
    ```

??? example "Raw CLI base layer for unmodelled lines and blocks (Done)"
    ```yaml
    raw:
      lines:
        - arp timeout 14400
      blocks:
        - parent: sla monitor 10
          children:
            - type echo protocol ipIcmpEcho 198.51.100.1 interface outside
      absent:
        - ftp mode passive
    ```

---

## 5. Comparison with Ansible and Salt

This is a short, factual comparison of how each tool approaches network configuration. All three are capable tools with different goals: Ansible and Salt are general-purpose automation frameworks that cover many operating systems and vendors, while CARVE focuses on declarative reconciliation of network device configuration.

| Area | Ansible | Salt | CARVE |
|---|---|---|---|
| **Cisco ASA** | The `cisco.asa` collection provides `asa_config` (manages configuration sections given as CLI lines), `asa_acls`, `asa_ogs`, `asa_facts` and `asa_command`. Its documentation says the collection "has been deprecated and will be removed from Ansible 12", and the current collection index says it "has been removed from Ansible 12" (it can still be installed manually from Galaxy). | No ASA-specific module. ASA can be reached through SSH-based proxy minions and configuration templates. | 65 ASA sections (37 Tier-1 specs + 27 Tier-2 plugins with structured YAML, validation and JSON Schema, plus Tier-0 `raw` base layer for any remaining CLI line). |
| **Cisco IOS / IOS-XE** | The `cisco.ios` collection has resource modules for many common features (interfaces, VLANs, ACLs, static routes, OSPF, BGP, NTP, SNMP, logging, users, route maps, prefix lists and more), plus `ios_config` for CLI lines. | Through NAPALM (IOS driver) or Netmiko. | Not implemented yet; placeholder platform (Phase 4). |
| **Model** | Resource modules support `merged`, `replaced`, `overridden` and other states, and can report or apply the difference. `ios_config` and `asa_config` work with CLI lines. | `netconfig.managed` loads configuration from templates (Jinja) and can merge or replace; `test=True` gives a dry run. | Desired state per section in YAML. `plan` shows the exact CLI diff, `apply` executes a reviewed, hash-locked plan, and `verify` reports drift. |
| **Safety** | Check mode and diff mode; the resource module documentation warns that `overridden` can remove management access. | Dry run with `test=True`; commit confirmed on platforms that support it. | Pre-deploy snapshot on the device, risk flags (`MGMT_INTERFACE`, `ACL_REORDER`, `NAT_REORDER`, `REQUIRES_RELOAD`, `FAILOVER_CHANGE`, ...), two-phase dependency order, verified `write memory`. |
| **Brownfield import** | `*_facts` modules can gather structured facts for resources that have resource modules. | Not a built-in onboarding workflow. | `carve import` turns live configuration into schema-valid YAML for all 65 ASA sections (capturing unmodelled lines in `raw`). |
| **Secrets** | Ansible Vault. | Pillar and GPG renderers. | `{{ secret:<KEY> }}` from `env`, `sops`, `vault` or `gpg`, with automatic redaction. |
| **AI / GitOps** | Through external tooling. | Through external tooling. | Optional MCP server with read-only tools, plan-hash approval for apply, and opt-in GitOps tools for pull requests and deploys. |

What CARVE adds for Cisco ASA today is **full-section declarative reconciliation**: every managed section is compared as a whole, drift is reported even when nothing is changed, and removals are computed automatically. It also adds a reviewed plan/apply cycle, device snapshots, risk flags, reverse import, generated JSON Schema and an MCP interface with approval guardrails.

Where Ansible is ahead today: `cisco.ios` already covers many IOS/IOS-XE features that CARVE has not implemented yet. Closing that gap is the goal of Phase 4.

Sources: [cisco.asa collection (Ansible 11 docs)](https://docs.ansible.com/projects/ansible/11/collections/cisco/asa/index.html), [cisco.asa collection (current docs)](https://docs.ansible.com/projects/ansible/latest/collections/cisco/asa/index.html), [cisco.ios collection](https://docs.ansible.com/projects/ansible/latest/collections/cisco/ios/index.html), [Ansible network resource modules](https://docs.ansible.com/projects/ansible/latest/network/user_guide/network_resource_modules.html), [Salt network automation](https://docs.saltproject.io/en/latest/topics/network_automation/index.html), [salt.states.netconfig](https://docs.saltproject.io/en/latest/ref/states/all/salt.states.netconfig.html), [NAPALM support matrix](https://napalm.readthedocs.io/en/latest/support/index.html).

!!! note "Salt proxy modules"
    Salt's network automation is built on proxy minions. The NAPALM and Netmiko proxy modules are documented for Salt 3006 ([napalm](https://docs.saltproject.io/en/3006/ref/proxy/all/salt.proxy.napalm.html), [netmiko](https://docs.saltproject.io/en/3006/ref/proxy/all/salt.proxy.netmiko_px.html)). They were removed from the Salt core source tree in 2024 as part of moving community extensions out of core, and the current proxy module index no longer lists them. The NAPALM-based execution and state modules, including `netconfig`, are still part of Salt.

---

## 6. IOS and Planned Vendors

**Cisco IOS / IOS-XE today:** `carve/platforms/cisco_ios/` is a placeholder. It declares the platform name, the Netmiko device type and the `flash:` file system, but registers no specs or plugins. No IOS feature is supported yet.

| Platform | Status | Planned common features | Official documentation |
|---|---|---|---|
| **Cisco IOS / IOS-XE** | Placeholder, Phase 4 | Hostname, users, NTP, logging, SNMP, SSH, banners, interfaces, VLANs, static routes, ACLs, prefix lists, route maps, OSPF, BGP | [Command Reference Guides for Access and Edge Routers](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/17_xe/command/command-references.html), [Configuration Fundamentals Command Reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/fundamentals/command/Cisco_IOS_Configuration_Fundamentals_Command_Reference.html) |
| **Huawei VRP** (CloudEngine switches, AR routers) | Planned, Phase 5 (first new vendor) | System basics, users, interfaces, VLANs, static routes, NTP, SNMP, ACLs | [CloudEngine 9800/8800/6800/5800 Command Reference](https://support.huawei.com/enterprise/en/doc/EDOC1100352705), [NetEngine AR command reference](https://support.huawei.com/enterprise/en/doc/EDOC1100336617/33212786/commands-on-ar-routers) |
| **Juniper Junos** | Planned, Phase 5 or later | To be decided after evaluating NETCONF | [CLI User Guide for Junos OS](https://www.juniper.net/documentation/us/en/software/junos/cli/index.html), [Junos OS CLI Reference](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/index.html) |
| **Palo Alto PAN-OS** | Planned, Phase 5 or later | To be decided after evaluating the XML API | [PAN-OS CLI Quick Start](https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start), [Getting Started with the PAN-OS XML API](https://docs.paloaltonetworks.com/ngfw/api/getting-started) |
| **Other SSH platforms supported by Netmiko** | Later | Raw-CLI base layer first, then specs for common features | Vendor documentation, linked when work starts |

Intended IOS YAML (illustrative, Phase 4):

```yaml
device:
  platform: cisco_ios
  connection:
    host: 192.0.2.30

hostname:
  name: sw-access-01

ntp:
  servers:
    - address: 192.0.2.20

vlan:
  - id: 10
    name: USERS
```

Intended Huawei VRP YAML (illustrative, Phase 5):

```yaml
device:
  platform: huawei_vrp
  connection:
    host: 192.0.2.40

sysname:
  name: ce-leaf-01

vlan:
  - id: 10
    description: USERS
```

!!! note "Structured APIs on Junos and PAN-OS"
    Junos offers NETCONF, and PAN-OS offers an XML API. Both return structured configuration, which avoids parsing CLI text and its formatting differences. For these platforms CARVE may use the API instead of, or in addition to, screen-scraping over SSH. The decision will be made and documented when that work starts. Huawei VRP also supports NETCONF on many platforms, but SSH/CLI is the planned starting point because it reuses the existing transport.

---

## 7. Later / Not Planned Yet

These areas are uncommon or specialised, or hard to test in the current lab. They are deliberately left for later. Once the raw-CLI base layer (Phase 2) exists, their configuration lines can still be managed as raw blocks, without validation.

- **Multiple context mode** and **clustering**.
- **Rare inspection engines** such as GTP, Diameter, SCTP, M3UA and MGCP, and custom inspection policy maps.
- **IS-IS** and **RIP** (EIGRP, multicast routing, BFD, and policy-based routing are now **Done**).
- **L2TP over IPsec**, **VPN load balancing** and **IKEv2 remote-access** (Virtual Tunnel Interfaces are now **Done**).
- **Hardware-only QoS traffic shaping** (`shape average` is implemented in `policy-map` from Cisco ASA docs with unit/fixture tests, but is not supported on ASAv 9.20; `priority-queue`, `priority`, and `police` are **Done** and live-tested).
- **Transparent firewall mode**, **EtherChannel**, **VXLAN**, **traffic zones**.
- **IPv6 dynamic routing protocols** (static IPv6 routes via `ipv6-route` are now **Done**).
- **Platform-specific hardware features** (switch ports on Firepower 1010, alarms on ISA 3000, and similar).
- **Other vendors** beyond Huawei, Juniper and Palo Alto, except through raw-CLI coverage.

If a feature in this list becomes important for a real deployment, it can move into a numbered phase.

---

## 8. How Progress Will Be Tracked

- Each completed feature is added to the matrix in [section 4](#4-cisco-asa-coverage-matrix) with status **Done**, a YAML example and a documentation link.
- Each phase is complete only when its exit criteria are met on a lab device.
- Changes are recorded in the [Changelog](changelog.md).
