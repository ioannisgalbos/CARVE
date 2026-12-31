# Cisco ASA Supported Versions

| ASA release | CARVE status | Cisco documentation |
|---|---|---|
| 9.16–9.19 | Existing version checks allow these releases, subject to each section's minimum version. Not covered by the 9.22 review below. | [Cisco Secure Firewall ASA Compatibility](https://www.cisco.com/c/en/us/td/docs/security/asa/compatibility/asamatrx.html) |
| 9.20 | **Live-tested** on ASAv 9.20(4)54. | [Release Notes for ASA 9.20(x)](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/release/notes/asarn920.html) |
| 9.21 | Cisco's [release notes list](https://www.cisco.com/c/en/us/support/security/adaptive-security-appliance-asa-software/products-release-notes-list.html) and [New Features by Release](https://www.cisco.com/c/en/us/td/docs/security/asa/roadmap/asa_new_features.html) go directly from 9.20 to 9.22; neither lists a 9.21 release. The comparison between 9.20 and 9.22 covers this transition. | [Cisco Secure Firewall ASA New Features by Release](https://www.cisco.com/c/en/us/td/docs/security/asa/roadmap/asa_new_features.html) |
| 9.22 | **Compatible by release-note review**, covering 9.22(1.1), 9.22(2), and 9.22(3). Not live-tested on 9.22. | [Release Notes for ASA 9.22(x)](https://www.cisco.com/c/en/us/td/docs/security/asa/asa922/release/notes/asarn922.html) |
| 9.23 and later | Not reviewed for CARVE support. | [ASA Upgrade Guide](https://www.cisco.com/c/en/us/td/docs/security/asa/upgrade/asa-upgrade/planning.html) |

The review compared Cisco's 9.22 changes with all 65 CARVE ASA sections. Cisco does not document a general change to `show running-config`, which CARVE uses to read device configuration. The changed output of operational commands such as `show access-list`, `show access-list element-count`, and `show object-group` does not affect CARVE, which reads `show running-config access-list` and `show running-config object-group network`.

## Release changes and caveats

| Change | Effect on CARVE |
|---|---|
| **SSH X.509 certificate authentication** (9.20(4), 9.22(3)) | `aaa authorization exec ssh-x509 <server-group or LOCAL> [auto-enable]` is a separate AAA setting, managed as `aaa.authorization_ssh_x509`. It no longer collides with normal `aaa authorization exec` rules. CARVE blocks deletion of a PKI trustpoint referenced by `ssh trustpoint sign <trustpoint>`, even with a removal confirmation. |
| **VLAN 1 on subinterfaces** (9.22+) | ASA models with built-in switches cannot use VLAN 1 on a subinterface. Cisco removes VLAN 1 from such a subinterface during an upgrade. Change these VLANs before upgrading. If `metadata.asa_version` is 9.22 or later, CARVE warns about VLAN 1 on subinterfaces. It is only a warning because other platforms, such as ASA Virtual, are not affected. |
| **IKEv1 IPsec-over-TCP removed** | `crypto ikev1 ipsec-over-tcp` is no longer supported. CARVE's structured sections do not generate this command. Regular IKEv1 policies and interface activation remain supported by CARVE; Cisco's 9.22 notes do not announce removal of IKEv1 itself. |
| **Smart Licensing default transport** (9.20(4), 9.22) | The default changes from Smart Call Home to Smart Transport. CARVE has no dedicated licensing section. If you manage licensing with `raw`, update the desired transport or set it explicitly, and allow access to `smartreceiver.cisco.com`. |
| **SSH ciphers, SSH key exchange, TLS** | 9.22(3) adds the AES-256-GCM SSH cipher, enabled by default for the `all` and `high` levels of `ssh cipher encryption`. CARVE does not generate `ssh cipher` commands. Cisco's 9.22 notes do not document changed defaults for SSH key exchange or TLS. |
| **Failover MOTD banner** (9.22(3)) | When failover is enabled, the message displayed at login includes the failover state and time. CARVE continues to manage the configured `banner motd` text from running-config. |
| **Cluster individual interfaces** (9.22) | Secure Firewall 3100/4200 clusters gained individual interface mode. CARVE does not model `cluster interface-mode` or per-interface cluster address pools. Top-level `cluster interface-mode` can be managed with `raw`. |
| **Other new optional features** | SSH certificate settings (`ssh authentication method`, `ssh trustpoint sign`, `ssh username-from-certificate`), USB port control, block depletion monitoring, and DTLS offload are not dedicated CARVE fields. Unowned commands can be managed with [raw CLI](raw-cli.md). Existing trustpoints can declare `validation-usage ...` lines in `attributes`. |
| **Hardware** | ASA 9.20 is the last release for Firepower 2100. Check [Cisco's compatibility matrix](https://www.cisco.com/c/en/us/td/docs/security/asa/compatibility/asamatrx.html), including the matching ASDM version, before upgrading. |

The older ASA SSH stack is deprecated in **9.23**, which is outside this review. CARVE does not generate the `ssh key-exchange hostkey` command affected by that change.

## SSH certificate authorization example

```yaml
aaa:
  authorization:
    - target: exec
      method: LOCAL
  authorization_ssh_x509: LOCAL auto-enable
```

This produces:

```text
aaa authorization exec LOCAL
aaa authorization exec ssh-x509 LOCAL auto-enable
```

See Cisco's [AAA command reference](https://www.cisco.com/c/en/us/td/docs/security/asa/asa-cli-reference/A-H/asa-command-ref-A-H/aa-ac-commands.html). Earlier versions of CARVE imported the certificate authorization line under `aaa.authorization` with `target: exec` and a `method` starting with `ssh-x509`. Move that value to `aaa.authorization_ssh_x509`, without the leading `ssh-x509` keyword, or import the device again. Like other AAA settings, omitting this field from a managed `aaa` section removes it from the device.

## Planning an upgrade

CARVE does not run `show version`. Version checks use the optional `metadata.asa_version` value declared in your device YAML.

Steps:

1. Back up the ASA configuration and follow Cisco's [upgrade planning guide](https://www.cisco.com/c/en/us/td/docs/security/asa/upgrade/asa-upgrade/planning.html).
2. Replace VLAN 1 on subinterfaces of models with built-in switches.
3. After the upgrade, update `metadata.asa_version`, for example to `"9.22(3)"`.
4. Create and review a plan. Replace the path and hostname with your configuration repository and device, and review every change, especially deletions:

   ```bash
   carve validate -c /path/to/config-repo --host fw-01
   carve plan -c /path/to/config-repo --host fw-01 --out /tmp/plan.json
   ```

5. If the plan contains intended changes, apply that saved plan and verify the result:

   ```bash
   carve apply -c /path/to/config-repo --host fw-01 --plan-file /tmp/plan.json --log-dir ./logs
   carve verify -c /path/to/config-repo --host fw-01
   ```
