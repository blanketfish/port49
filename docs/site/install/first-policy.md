---
title: Write your first policy
description: Replace the starting policy with one that lets you read one device and nothing else, test it, and see port49 decide.
---

# Write your first policy

This page replaces the starting policy your install put in place with a small one of your own. At the end port49 lets you, as an admin,
configure two devices, lets a second person only read them, your tests pass, and every port49d and broker runs the file. You need a running port49
([Install the servers](index.md)), your own client ([Set up your own client](your-client.md)), and your devices in the
[inventory](devices/index.md). The device itself is set up in the next step, so you can't log in to it here.
[Policy](../operate/policy/index.md) explains every block.

## 1. Get your inventory as a file

The test commands read your devices from a file.

=== "NetBox or Nautobot"

    Save the list that port49-inventory publishes. Run the command on a port49d server: it signs in with that server's own etcd
    certificate, so you need no new certificate. Then copy `inventory.yaml` to your policy repository. Command reference:
    [`port49 inventory export`](../reference/commands.md#port49-inventory-export).

    ```sh title="On the port49d server"
    sudo -u port49d port49 inventory export --service https://port49-inventory.example.com:8445 \
      --ca /etc/port49/etcd/ca.pem --cert /etc/port49/etcd/port49d.pem --key /etc/port49/etcd/port49d-key.pem \
      --verify-key /etc/port49/inventory-signing.pub > inventory.yaml
    ```

    You should see no output, and a new `inventory.yaml`. If you keep devices out of the sync until their device pages ([why](devices/index.md#set-up-later)), the file lacks `leaf1` and `router1`. Add them to this copy, for the tests only: `- {name: leaf1, platform: arista_eos, addresses: [192.0.2.1]}`. With containers or Helm, use the first command of
    [step 5 of First sync](devices/netbox-nautobot.md#moving-from-a-file) for your method, and keep its output as `inventory.yaml`.

=== "A file"

    Use the `inventory.yaml` you wrote ([Devices from a file](devices/file.md)). It is the file `inventory_file`
    names in `port49d.yaml`.

Pick two devices in it: the first one you will set up, and one more. The rest of this page calls them `leaf1` and `router1`. Use
their names instead. With only one device, leave the second out everywhere.

## 2. Edit the policy

Copy the policy your install put in place into your policy repository: `/etc/port49/policy.yaml` from a port49d server with systemd, `config/policy.yaml` with containers, or the `policy.yaml` you gave Helm. Keep three things in it: `platform_set: 1.4.0`, your `key_groups:` and your
`keys:`. They tie your devices to their shared key, and the key file path depends on how you installed. Replace everything
else with the blocks below. Change `leaf1` and `router1` to your devices, `alice@example.com` to your own sign-in name and
`bob@example.com` to a colleague's.

You need an admin role now. Setting up a device means saving its configuration while you are signed in as a port49 user, and the device refuses
break-glass from then on ([Set up a device](device/index.md)). Narrow your role later, when the devices are set up ([Roles and grants](../operate/policy/roles-and-grants.md)). Your colleague gets a role that
can only read, so that the tests below show both a permit and a deny.

```yaml title="policy.yaml"
platform_set: 1.4.0

scopes:
  - {name: first_devices, match: {name: [leaf1, router1]}}

roles:
  - name: installer
    privilege: admin
    permit: ["**"]
    max_session_age: 8h
  - name: read_only
    privilege: readonly
    permit: ["show **", "terminal length *"]
    max_session_age: 8h

subjects:
  - {name: me, identity: ["user:alice@example.com"], username: alice, token_ttl: 15m}
  - {name: colleague, identity: ["user:bob@example.com"], username: bob, token_ttl: 15m}

grants:
  - {subject: me, scope: first_devices, roles: [installer]}
  - {subject: colleague, scope: first_devices, roles: [read_only]}

key_groups: [{match: {cidr: 192.0.2.0/24}, key_ref: example}]

keys:
  example:
    current: {version: 1, secret_ref: "file:/etc/port49/keys/example-v1"}

tests:
  - {subject: me, device: leaf1, command: "write memory", expect: permit}
  - {subject: colleague, device: leaf1, command: "show version", expect: permit}
  - {subject: colleague, device: router1, command: "configure terminal", expect: deny}
```

If your broker has a directory (directory password sign-in does), delete `username:` from each subject. The directory supplies it, and the broker refuses the
file otherwise.

The keys that matter:

- [`platform_set`](../reference/config/policy.md#platform_set): which version of port49's platform knowledge to use
- [`scopes.match`](../reference/config/policy.md#scopes-match): which devices the scope selects. Here, two devices by name.
- [`roles.permit`](../reference/config/policy.md#roles-permit): the commands the role allows. Anything else is denied. `installer` allows everything.
- [`subjects.identity`](../reference/config/policy.md#subjects-identity): the person, by the name they sign in with
- [`grants`](../reference/config/policy.md#grants-subject): ties the subject to the scope with the role
- [`key_groups.match.cidr`](../reference/config/policy.md#key_groups-match-cidr) and [`keys`](../reference/config/policy.md#keys-name-current-version): the installed device key. Keep yours, with your own addresses.
- [`tests`](../reference/config/policy.md#tests-subject): the three checks that run on every change

The key file is `/etc/port49/keys/example-v1` with systemd, `/run/port49/keys/tacacs_v1` with containers and
`/run/port49/keys/core_v1` with Helm. A group of people instead of one name is in [Policy](../operate/policy/index.md#the-pieces).

## 3. Test it

Command reference: [`port49 policy test`](../reference/commands.md#port49-policy-test) and
[`port49 explain`](../reference/commands.md#port49-explain). `policy test` also checks that your key file is in a folder port49d
allows. systemd uses another folder than the default, so there the command needs your `port49d.yaml`.

=== "systemd"

    Copy `/etc/port49/port49d.yaml` from a port49d server into your policy repository. It is the file whose
    `key_secret_refs` names `/etc/port49/keys`. Without `--config`, the command checks key paths against the folder
    `/run/port49/keys` and reports a key fault for yours.

    ```sh title="In your policy repository"
    port49 policy test --policy policy.yaml --inventory inventory.yaml --config port49d.yaml
    ```

=== "Containers"

    ```sh title="In your policy repository"
    port49 policy test --policy policy.yaml --inventory inventory.yaml
    ```

=== "Helm"

    ```sh title="In your policy repository"
    port49 policy test --policy policy.yaml --inventory inventory.yaml
    ```

You should see this, and exit code 0. With containers and Helm there is one more line, `keys: checked against the default
key_secret_refs ...`. It only says which folder was checked.

```text title="You should see"
platform_set: 1.4.0
PASS me on leaf1: "write memory" -> permit permit_dominates
PASS colleague on leaf1: "show version" -> permit permit_dominates
PASS colleague on router1: "configure terminal" -> deny no_rule_matched
3 tests, 0 failed; 0 shadowed denies, 0 unacknowledged; 0 quarantined, 0 projection refusals
```

Any other line that starts with `keys:` is a real problem, and the exit code is 1. If it says port49d "refuses the policy", a key
file path is outside the folder port49d allows: use `--config` as above, or correct the path.

If a test fails, the line says what the policy decided and what you wanted, and the exit code is 1:

```text title="You should see"
platform_set: 1.4.0
PASS me on leaf1: "write memory" -> permit permit_dominates
PASS colleague on leaf1: "show version" -> permit permit_dominates
FAIL colleague on router1: "configure terminal" -> deny no_rule_matched, want permit
3 tests, 1 failed; 0 shadowed denies, 0 unacknowledged; 0 quarantined, 0 projection refusals
```

Change the policy or the test, and run it again. If a line says `device "leaf1" is not in the inventory`, the device name in
the test isn't in your `inventory.yaml`. Nothing is applied until the tests pass.

Then ask what the policy decides for one command:

```sh title="In your policy repository"
port49 explain --policy policy.yaml --inventory inventory.yaml --subject me --device leaf1 --command "write memory"
```

You should see `permit`, then the grant that matched, the role, the level and the session age. A last line starting with
`note:` appears for some platforms. It says port49 doesn't know whether the device sends commands typed in configuration mode
to port49 at all. It is expected here, and it doesn't change the answer.

## 4. Put it in place

Put the file where port49d and the broker read it, for your install method, and check it:
[Change the policy or the inventory file](../operate/policy/change.md). Its last step takes the hash of your file and
looks for it in every process's log. You should see each of them say `reloaded` or `in force again` with that hash.

## 5. See it work through the broker

On your workstation, sign in ([`port49 login`](../reference/commands.md#port49-login)) and ask port49 as yourself. This asks the broker about the policy in force, so it also shows
the file reached it.

```sh title="On your workstation"
port49 login
port49 explain --device leaf1 --command "write memory"
```

You should see `permit`, for the grant `first_devices [installer]`. Your colleague can only read, as the tests showed.

The login to the device itself comes at the end of [Set up a device](device/index.md), in
its check that it works.

## Next

- [Set up a device](device/index.md).
- [Set up admin access](admin-access.md).
