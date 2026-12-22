# Reference AAA configurations

<!-- --8<-- [start:reference] -->
One file per platform and transport. Replace each placeholder, create the break-glass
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
| `<PORT49_1>`, `<PORT49_2>` | The two port49 servers' addresses. Always two, and distinct. |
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
<!-- --8<-- [end:reference] -->

## Paste the file

The steps for each platform are on its setup page in the documentation. Each page has the same
sections in the same order: what you need, the file to load, the paste step by step, how to check
it, what to do if you are locked out partway, what happens when port49 is down, how to turn it
off again, and problems you may see.

| Platform | Setup page | What we measured |
|---|---|---|
| Arista EOS | `docs/site/admin/devices/arista-eos.md` | `docs/site/admin/devices/arista-eos-details.md` |
| Cisco IOS XE | `docs/site/admin/devices/cisco-ios-xe.md` | `docs/site/admin/devices/cisco-ios-xe-details.md` |
| Cisco NX-OS | `docs/site/admin/devices/cisco-nx-os.md` | `docs/site/admin/devices/cisco-nx-os-details.md` |
| Juniper Junos | `docs/site/admin/devices/juniper-junos.md` | `docs/site/admin/devices/juniper-junos-details.md` |
| Cisco IOS XR | `docs/site/admin/devices/cisco-ios-xr.md` | `docs/site/admin/devices/cisco-ios-xr-details.md` |
| Nokia SR Linux | `docs/site/admin/devices/nokia-sr-linux.md` | `docs/site/admin/devices/nokia-sr-linux-details.md` |

### Locked out partway

If the inventory is synced from NetBox or Nautobot, take the device out of it there, or the next
sync puts the device back. In a fleet of fewer than ten devices, the 10% limit refuses the removal,
so [raise the limit for this change](../../docs/site/admin/inventory.md#a-deliberate-large-removal).
Stopping every port49d the device uses is a second way in, and it takes port49 away from every
other device those servers serve. Each setup page says when it is the right one.

To take port49 off an IOS XE router, follow
[Turning it off again](../../docs/site/admin/devices/cisco-ios-xe.md#take-port49-off-the-router).

## What is measured

Every measured fact about a platform is on its details page, sorted by topic, with the release and
the lab note. A fact that rests on an open register entry is unmeasured: treat it as unknown, not as
a promise. The sections below keep their old names so that links to them still lead somewhere.

### Junos

[How Juniper Junos behaves](../../docs/site/admin/devices/juniper-junos-details.md). Keep
`authentication-order tacplus` alone: with `password` listed, a port49 deny falls through to the
local password.

### Cisco IOS XE

[How Cisco IOS XE behaves](../../docs/site/admin/devices/cisco-ios-xe-details.md). Set an enable
secret before you paste, and paste without a pause.

### Cisco NX-OS

[How Cisco NX-OS behaves](../../docs/site/admin/devices/cisco-nx-os-details.md). Paste the file in
its order: the accounting line comes before `aaa authorization config-commands`. The file has no
`deadtime` line; the details page says what you gain and lose if you add one.

### Arista EOS

[How Arista EOS behaves](../../docs/site/admin/devices/arista-eos-details.md). Set the switch's own
enable password before you paste. A switch on the earlier enable list, `group port49 local`, with
no enable password set is open: set one now.

### Cisco IOS XR

[How Cisco IOS XR behaves](../../docs/site/admin/devices/cisco-ios-xr-details.md). Add the
`policy-platforms.yaml` block to your policy file, and read the paste for `% Invalid input` before
you `commit`.

### Nokia SR Linux

[How Nokia SR Linux behaves](../../docs/site/admin/devices/nokia-sr-linux-details.md). SR Linux
sends no command authorization to port49, so port49's command policy does not apply on it: the
roles on the device decide what a user may run. A `tls-profile` was seen to send plain TACACS+ to
the TLS port on 26.7.2, so keep SR Linux on port 49 with the shared key.
