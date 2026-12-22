---
title: Write your first policy
description: Replace the starting policy with one that lets you read one device and nothing else, test it, and see port49 decide.
---

# Write your first policy

This page replaces the starting policy your install put in place with a small one of your own. At the end port49 lets you
read one device and nothing else, your tests pass, and every port49d and broker runs the file. You need a running port49
([Install the servers](../operate/deploy/index.md)), a way to sign in, and your devices in the
[inventory](../admin/inventory.md). The device itself is set up in the next step, so you can't log in to it here.
[Policy](../admin/policy.md) explains every block.

## 1. Get your inventory as a file

The test commands read your devices from a file.

=== "NetBox or Nautobot"

    Save what port49-inventory publishes. You need the service's address, its CA, a client certificate whose name is listed
    under `readers` or `syncers` in `port49-inventory.yaml`, and the public signing key `signing.pub`. First sync
    ([Devices from NetBox or Nautobot](../operate/first-sync.md)) made them. Command reference:
    [`port49 inventory export`](../reference/commands.md#port49-inventory-export).

    ```sh title="On your workstation"
    port49 inventory export --service https://port49-inventory.example.com:8445 \
      --ca ca.pem --cert alice.pem --key alice-key.pem \
      --verify-key signing.pub --out inventory.yaml
    ```

    You should see no output, and a new `inventory.yaml`. It is refused if `--out` exists, or if the signature doesn't match.

=== "A file"

    Use the `inventory.yaml` you wrote ([Devices in a file](../admin/inventory-file.md)). It is the file `inventory_file`
    names in `port49d.yaml`.

Pick one device in it. The rest of this page calls it `leaf1`. Use its name instead.

## 2. Edit the policy

Open the policy your install put in place, and keep three things in it: `platform_set: 1.4.0`, your `key_groups:` and your
`keys:`. They tie your devices to their shared key, and the key file path depends on how you installed. Replace everything
else with the blocks below. Change `leaf1` to your device and `alice@example.com` to your own sign-in name.

```yaml title="policy.yaml"
platform_set: 1.4.0

scopes:
  - {name: first_devices, match: {name: [leaf1]}}

roles:
  - name: read_only
    privilege: readonly
    permit: ["show **", "terminal length *"]
    max_session_age: 8h

subjects:
  - {name: me, identity: ["user:alice@example.com"], username: alice, token_ttl: 15m}

grants:
  - {subject: me, scope: first_devices, roles: [read_only]}

key_groups: [{match: {cidr: 192.0.2.0/24}, key_ref: example}]

keys:
  example:
    current: {version: 1, secret_ref: "file:/etc/port49/keys/example-v1"}

tests:
  - {subject: me, device: leaf1, command: "show version", expect: permit}
  - {subject: me, device: leaf1, command: "configure terminal", expect: deny}
```

The keys that matter:

- [`platform_set`](../reference/config/policy.md#platform_set): which version of port49's platform knowledge to use
- [`scopes.match`](../reference/config/policy.md#scopes-match): which devices the scope selects. Here, one device by name.
- [`roles.permit`](../reference/config/policy.md#roles-permit): the commands the role allows. Anything else is denied.
- [`subjects.identity`](../reference/config/policy.md#subjects-identity): the person, by the name they sign in with
- [`grants`](../reference/config/policy.md#grants-subject): ties the subject to the scope with the role
- [`key_groups.match.cidr`](../reference/config/policy.md#key_groups-match-cidr) and [`keys`](../reference/config/policy.md#keys-name-current-version): the installed device key. Keep yours, with your own addresses.
- [`tests`](../reference/config/policy.md#tests-subject): the two checks that run on every change

The key file is `/etc/port49/keys/example-v1` with systemd, `/run/port49/keys/tacacs_v1` with containers and
`/run/port49/keys/core_v1` with Helm. A group of people instead of one name is in [Policy](../admin/policy.md#the-pieces).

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
PASS me on leaf1: "show version" -> permit permit_dominates
PASS me on leaf1: "configure terminal" -> deny no_rule_matched
2 tests, 0 failed; 0 shadowed denies, 0 unacknowledged; 0 quarantined, 0 projection refusals
```

Any other line that starts with `keys:` is a real problem, and the exit code is 1. If it says port49d "refuses the policy", a key
file path is outside the folder port49d allows: use `--config` as above, or correct the path.

If a test fails, the line says what the policy decided and what you wanted, and the exit code is 1:

```text title="You should see"
platform_set: 1.4.0
PASS me on leaf1: "show version" -> permit permit_dominates
FAIL me on leaf1: "configure terminal" -> deny no_rule_matched, want permit
2 tests, 1 failed; 0 shadowed denies, 0 unacknowledged; 0 quarantined, 0 projection refusals
```

Change the policy or the test, and run it again. If a line says `device "leaf1" is not in the inventory`, the device name in
the test isn't in your `inventory.yaml`. Nothing is applied until the tests pass.

Then ask what the policy decides for one command:

```sh title="In your policy repository"
port49 explain --policy policy.yaml --inventory inventory.yaml --subject me --device leaf1 --command "show version"
```

You should see `permit`, then the grant that matched, the role, the level and the session age. A last line starting with
`note:` appears for some platforms. It says port49 doesn't know whether the device sends commands typed in configuration mode
to port49 at all. It is expected here, and it doesn't change the answer for `show version`.

## 4. Put it in place

Put the file where port49d and the broker read it, for your install method, and check it:
[Change the policy or the inventory file](../operate/change-the-policy.md). Its last step takes the hash of your file and
looks for it in every process's log. You should see each of them say `reloaded` or `in force again` with that hash.

## 5. See it work through the broker

On your workstation, sign in and ask port49 as yourself. This asks the broker about the policy in force, so it also shows
the file reached it.

```sh title="On your workstation"
port49 login
port49 explain --device leaf1 --command "show version"
```

You should see `permit`, for the grant `first_devices [read_only]`. Then ask about a command the role doesn't permit:

```sh title="On your workstation"
port49 explain --device leaf1 --command "configure terminal"
```

You should see `deny`. The login to the device itself comes at the end of [Set up a device](../admin/devices/index.md), in
its check that it works.

## Next

- [Set up a device](../admin/devices/index.md).
- [Set up admin access](../admin/admin-access.md).
