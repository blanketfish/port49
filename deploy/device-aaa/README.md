# Reference AAA configurations

<!-- --8<-- [start:reference] -->
One file per platform and transport. The files are in the repository, not in the packages: take them
from the tag of the release you installed. No file holds a password. Each setup page says when to create
the break-glass account by hand.

| Platform | TCP (RFC 8907) | TLS (RFC 9887) |
|---|---|---|
| Arista EOS | `arista_eos.cfg` | `arista_eos-tls.cfg` |
| Cisco IOS XE | `cisco_iosxe.cfg` | `cisco_iosxe-tls.cfg` |
| Cisco NX-OS | `cisco_nxos.cfg` | `cisco_nxos-tls.cfg` |
| Juniper Junos | `juniper_junos.set` | `juniper_junos-tls.set` |
| Cisco IOS XR | `cisco_iosxr.cfg` | `cisco_iosxr-tls.cfg` |
| Nokia SR Linux | `nokia_srlinux.cli` | none |

`policy-platforms.yaml` is the `platforms:` block XR and SR Linux need in the policy file.

## Placeholders

| Placeholder | What it is |
|---|---|
| `<PORT49_1>`, `<PORT49_2>` | The addresses of your port49d servers. With one server, set `<PORT49_1>` and delete every line that names `<PORT49_2>` or `port49-2`: on IOS XE the whole `tacacs server port49-2` block, and on SR Linux the whole `server <PORT49_2> { ... }` block. While it is stopped, only break-glass works ([what one costs](https://blanketfish.github.io/port49/latest/install/#choose-how-to-run-it)). |
| `<TACACS_KEY>` | The shared secret you made in step 3 of your install guide. With systemd, `sudo cat /etc/port49/keys/example-v1` shows it: do that where nobody else sees your screen. Only in the TCP files. |
| `<SOURCE_INTERFACE>` | EOS, IOS XE, NX-OS and XR: the interface the device connects from. Its address must be the one in your inventory. |
| `<SOURCE_ADDRESS>` | Junos and SR Linux: the address the device connects from, the one in your inventory. |
| `<MGMT_VRF>` | The management VRF or routing instance (`management`, `mgmt_junos`, `Mgmt-intf`...). |
| `<BREAKGLASS_USER>` | The local account that works when port49 does not. Put the same name in `decision_log.local_usernames` in `port49d.yaml`, or port49's log leaves it out. |
| `<TLS_PORT>` | port49d's TLS port. Always set it, because the devices' defaults differ: IOS XE dials 6049, EOS 300, and NX-OS, XR and Junos 49. |
| `<SERVER_NAME>` | This device's own name (hostname or FQDN), which its certificate carries. Not port49's hostname. |
| `<CERT_ID>` | The device certificate's trustpoint or certificate id. |

port49 knows a device by the address it connects from, so keep the line that fixes that address.

**No management VRF?** On Arista EOS, write `default`. We haven't tested the other platforms: each `<MGMT_VRF>` is in a line that names a VRF or a routing instance. By the vendors' syntax,
you delete that word or that line, and the device uses its global table.
<!-- --8<-- [end:reference] -->

## The steps

The steps for each platform are on its setup page in the documentation. Each page has the same
sections in the same order: before you start, load the configuration, the paste step by step,
check that it works, locked out partway, turn it off again, and what we haven't tested. The
details page lists what we measured, with the release and the lab note for each fact.

| Platform | Setup page | What we measured |
|---|---|---|
| Arista EOS | [Set up Arista EOS](https://blanketfish.github.io/port49/latest/install/device/arista-eos/) | [How Arista EOS behaves](https://blanketfish.github.io/port49/latest/agents/platforms/arista-eos/) |
| Cisco IOS XE | [Set up Cisco IOS XE](https://blanketfish.github.io/port49/latest/install/device/cisco-ios-xe/) | [How Cisco IOS XE behaves](https://blanketfish.github.io/port49/latest/agents/platforms/cisco-ios-xe/) |
| Cisco NX-OS | [Set up Cisco NX-OS](https://blanketfish.github.io/port49/latest/install/device/cisco-nx-os/) | [How Cisco NX-OS behaves](https://blanketfish.github.io/port49/latest/agents/platforms/cisco-nx-os/) |
| Juniper Junos | [Set up Juniper Junos](https://blanketfish.github.io/port49/latest/install/device/juniper-junos/) | [How Juniper Junos behaves](https://blanketfish.github.io/port49/latest/agents/platforms/juniper-junos/) |
| Cisco IOS XR | [Set up Cisco IOS XR](https://blanketfish.github.io/port49/latest/install/device/cisco-ios-xr/) | [How Cisco IOS XR behaves](https://blanketfish.github.io/port49/latest/agents/platforms/cisco-ios-xr/) |
| Nokia SR Linux | [Set up Nokia SR Linux](https://blanketfish.github.io/port49/latest/install/device/nokia-sr-linux/) | [How Nokia SR Linux behaves](https://blanketfish.github.io/port49/latest/agents/platforms/nokia-sr-linux/) |
