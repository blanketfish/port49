# Reference AAA configurations

<!-- --8<-- [start:reference] -->
One file per platform and transport. The files are in the repository, not in the packages: take them
from the tag of the release you installed. Replace each placeholder, create the break-glass
account by hand (with a password only you know: no file here holds one), and paste.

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
| `<PORT49_1>`, `<PORT49_2>` | The port49 servers' addresses. Two distinct ones are best. With one server, set `<PORT49_1>` and delete every line that names `<PORT49_2>` or `port49-2`: on IOS XE the whole `tacacs server port49-2` block, and on SR Linux the whole `server <PORT49_2> { ... }` block. While the one server is stopped, only break-glass works ([what one costs](https://blanketfish.github.io/port49/latest/install/#the-servers)). |
| `<KEY>` | The device's shared key (TCP only; an RFC 9887 server carries none). |
| `<SOURCE_INTERFACE>` | EOS, IOS XE, NX-OS and XR: the interface TACACS+ is sourced from. |
| `<SOURCE_ADDRESS>` | Junos and SR Linux: the source address. |
| `<MGMT_VRF>` | The management VRF or routing instance (`management`, `mgmt_junos`, `Mgmt-intf`...). |
| `<BREAKGLASS_USER>` | The local account that works when port49 does not. Put the same name in `decision_log.local_usernames` in `port49d.yaml`, or port49's log leaves it out. |
| `<TLS_PORT>` | port49d's RFC 9887 listener port. Always set it, because the devices' defaults differ: IOS XE dials 6049, EOS 300, and NX-OS, XR and Junos 49. |
| `<SERVER_NAME>` | This device's own name (hostname or FQDN), which its certificate carries. Not port49's hostname. |
| `<CERT_ID>` | The device certificate's trustpoint or certificate id. |

Pin the source address: port49 identifies a device by its source address, so it must not
change with the route.

**No management VRF?** We haven't tested a device without one. Each `<MGMT_VRF>` sits in a line that names a VRF or routing instance
(`vrf`, `ip vrf forwarding`, `use-vrf`, `routing-instance`, `network-instance`). By each vendor's syntax a line without that word
uses the global table or the default instance, so you would delete the word or the line. That is what the syntax means, not
something we ran.
<!-- --8<-- [end:reference] -->

## The steps

The steps for each platform are on its setup page in the documentation. Each page has the same
sections in the same order: before you start, load the configuration, the paste step by step,
check that it works, locked out partway, turn it off again, and what we haven't tested. The
details page lists what we measured, with the release and the lab note for each fact.

| Platform | Setup page | What we measured |
|---|---|---|
| Arista EOS | [Set up Arista EOS](https://blanketfish.github.io/port49/latest/install/device/arista-eos/) | [How Arista EOS behaves](https://blanketfish.github.io/port49/latest/reference/platforms/arista-eos/) |
| Cisco IOS XE | [Set up Cisco IOS XE](https://blanketfish.github.io/port49/latest/install/device/cisco-ios-xe/) | [How Cisco IOS XE behaves](https://blanketfish.github.io/port49/latest/reference/platforms/cisco-ios-xe/) |
| Cisco NX-OS | [Set up Cisco NX-OS](https://blanketfish.github.io/port49/latest/install/device/cisco-nx-os/) | [How Cisco NX-OS behaves](https://blanketfish.github.io/port49/latest/reference/platforms/cisco-nx-os/) |
| Juniper Junos | [Set up Juniper Junos](https://blanketfish.github.io/port49/latest/install/device/juniper-junos/) | [How Juniper Junos behaves](https://blanketfish.github.io/port49/latest/reference/platforms/juniper-junos/) |
| Cisco IOS XR | [Set up Cisco IOS XR](https://blanketfish.github.io/port49/latest/install/device/cisco-ios-xr/) | [How Cisco IOS XR behaves](https://blanketfish.github.io/port49/latest/reference/platforms/cisco-ios-xr/) |
| Nokia SR Linux | [Set up Nokia SR Linux](https://blanketfish.github.io/port49/latest/install/device/nokia-sr-linux/) | [How Nokia SR Linux behaves](https://blanketfish.github.io/port49/latest/reference/platforms/nokia-sr-linux/) |
