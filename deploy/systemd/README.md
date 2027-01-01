# port49 on systemd

port49 runs as two systemd units, `port49d` and `port49-broker`, on your own etcd. A third one, `port49-inventory`, is optional. The `port49-server`
package installs them.

<!-- --8<-- [start:install] -->
Install port49d (the TACACS+ server) and the broker (the program that signs people in) on one Linux
server, with their own etcd on three more.

You need everything on [Before you start](https://blanketfish.github.io/port49/latest/install/), above all [the certificates](https://blanketfish.github.io/port49/latest/install/#the-certificates). For logins that keep working when
a server fails, add [another server](https://blanketfish.github.io/port49/latest/install/scaling/) afterwards.

## 1. Get the software

One package holds the programs and the example files. Install it on the port49d server and on each etcd server, which only
uses its example files. Nothing starts by itself.

1. Download the `.deb` or `.rpm` from the [GitHub release](https://github.com/blanketfish/port49/releases).
2. Check that port49's release workflow built it. This needs the `gh` CLI, logged in to GitHub. You can run it on any computer, such as **your computer**:

    ```sh title="On your computer"
    gh attestation verify port49-server_<version>_amd64.deb --repo blanketfish/port49 \
      --signer-workflow blanketfish/port49/.github/workflows/release.yml --source-ref refs/tags/v<version>
    ```

    **You should see:** `Verification succeeded`.
3. Install it on **the port49d server**, and on **every etcd server**:

    ```sh title="On the port49d and broker servers, and every etcd server"
    sudo apt install ./port49-server_<version>_amd64.deb      # or the .rpm, with your rpm tool
    systemctl list-unit-files 'port49*'
    ```

    **You should see:** three units, all `disabled`. `port49-inventory` is optional and stays off.

## 2. Set up etcd

etcd is port49's database. It holds revocations, second factors and open sessions. Do this on each of the three etcd servers. The
commands are for the first: on the others, write `etcd-2` and `etcd-3`.

etcd needs [a fast disk](https://blanketfish.github.io/port49/latest/reference/requirements/#etcd-disk): on a slow one, logins fail in bursts. In each
server's firewall, [let only port49, your backup job and the other members reach etcd](https://blanketfish.github.io/port49/latest/reference/threat-model/#your-part).

1. On **an etcd server**, download etcd 3.6.15 or later from [etcd's releases](https://github.com/etcd-io/etcd/releases). Check the file, and install its three
   programs. For another version or arm64, take the checksum from `SHA256SUMS` in that release:

    ```sh title="On an etcd server"
    echo "b51d86e6bff2168de5ba8cd631c0fe6c785c7a1b32b083079f5677d6b7e2772c  etcd-v3.6.15-linux-amd64.tar.gz" | sha256sum -c - &&
      tar -xzf etcd-v3.6.15-linux-amd64.tar.gz &&
      cd etcd-v3.6.15-linux-amd64 && sudo install -m 0755 etcd etcdctl etcdutl /usr/local/bin/
    ```
2. Make etcd's user and folders, and copy the unit and this member's config:

    ```sh title="On an etcd server"
    cd /usr/share/doc/port49-server/examples/systemd
    sudo install -m 0644 sysusers-etcd.conf /usr/lib/sysusers.d/etcd.conf
    sudo install -m 0644 tmpfiles-etcd.conf /usr/lib/tmpfiles.d/port49-etcd.conf
    sudo systemd-sysusers etcd.conf && sudo systemd-tmpfiles --create port49-etcd.conf
    sudo install -m 0644 etcd@.service /etc/systemd/system/
    sudo install -m 0644 etcd-1.yaml /etc/etcd/
    ```
3. In `/etc/etcd/etcd-1.yaml`, replace each `etcd-N.example.com` with your servers' names.
4. Copy `etcd-ca.pem`, `etcd-1.pem` and `etcd-1-key.pem` from your CA to this server, and put them in place:

    ```sh title="On an etcd server"
    sudo install -m 0644 etcd-ca.pem /etc/etcd/pki/ca.pem
    sudo install -m 0644 etcd-1.pem /etc/etcd/pki/
    sudo install -o etcd -g etcd -m 0400 etcd-1-key.pem /etc/etcd/pki/ &&
      shred -u etcd-1-key.pem      # deletes the copy you brought here
    ```
5. Start the member. It waits until a second one is up:

    ```sh title="On an etcd server"
    sudo systemctl enable --now etcd@etcd-1
    ```

To check, copy `root.pem` and `root-key.pem` to one etcd server. As root, run this in the folder where they are.
Step 5 uses the same variables:

```sh title="On an etcd server"
install -d -m 0700 /root/port49-etcd && install -m 0400 root.pem root-key.pem /root/port49-etcd/ && shred -u root-key.pem
export ETCDCTL_ENDPOINTS=https://etcd-1.example.com:2379 ETCDCTL_CACERT=/etc/etcd/pki/ca.pem \
       ETCDCTL_CERT=/root/port49-etcd/root.pem ETCDCTL_KEY=/root/port49-etcd/root-key.pem
etcdctl endpoint health --cluster
```

**You should see:** three lines, each saying `is healthy`.

## 3. Make the secrets

Every secret is a file. Do this step on **the port49d server**.

Ansible, Puppet and other tools can put the same files in place, and so can a
[secret manager](https://blanketfish.github.io/port49/latest/install/secret-managers/). Each file needs the
[owner and mode port49 asks for](https://blanketfish.github.io/port49/latest/install/secret-managers/#the-secret-file-rule).

1. Make the encryption key with [`port49d key encryption`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-key-encryption). It encrypts what port49
   keeps in etcd. On **the port49d server**, it writes one copy for port49d and one for the broker:

    ```sh title="On the port49d server"
    sudo port49d key encryption
    ```

    !!! warning "Copy `/etc/port49/secrets/encryption.key` to offline storage now"
        Without this key nobody can read port49's records, or any backup of them. Never keep it beside the backups: whoever has both
        can read everything.
2. Make the TACACS+ key, the shared secret between your devices and port49d, with
   [`port49d key device`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-key-device). A group of devices can share one. `example-v1` is the name in
   the starting policy:

    ```sh title="On the port49d server"
    sudo port49d key device example-v1
    ```

    You type this key into each device later. `sudo cat /etc/port49/keys/example-v1` shows it: do that where nobody else sees your screen.
3. Copy the certificates and keys below from your CA to a folder that only you can read. Then put them in place:

    ```sh title="On the port49d server"
    sudo install -m 0644 etcd-ca.pem /etc/port49/etcd/ca.pem
    sudo install -m 0644 port49d.pem port49-broker.pem /etc/port49/etcd/
    sudo install -o port49d -g port49d -m 0400 port49d-key.pem /etc/port49/etcd/
    sudo install -o port49-broker -g port49-broker -m 0400 port49-broker-key.pem /etc/port49/etcd/
    sudo install -m 0644 broker.pem /etc/port49/broker/
    sudo install -o port49-broker -g port49-broker -m 0400 broker-key.pem /etc/port49/broker/
    sudo install -m 0644 client-ca.pem /etc/port49/broker/      # only if people sign in with a certificate
    ```

    Then delete the keys you brought here: `shred -u port49d-key.pem port49-broker-key.pem broker-key.pem`.

To check, list them:

```sh title="On the port49d server"
sudo ls -l /etc/port49/secrets /etc/port49/keys /etc/port49/etcd /etc/port49/broker
```

**You should see** these owners and modes. The `.pem` certificates are `root`, 0644.

| File | Owner and mode |
|---|---|
| `keys/example-v1` | `root:port49d` 0440 |
| `secrets/encryption.key`, `etcd/port49d-key.pem` | `port49d:port49d` 0400 |
| `secrets/broker-encryption.key`, `etcd/port49-broker-key.pem`, `broker/broker-key.pem` | `port49-broker:port49-broker` 0400 |

## 4. Write the config

1. On **the port49d server**, copy the starting files:

    ```sh title="On the port49d server"
    cd /usr/share/doc/port49-server/examples/config
    sudo cp port49d.yaml port49-broker.yaml policy.yaml inventory.yaml /etc/port49/
    ```
2. In `port49d.yaml` and `port49-broker.yaml`, name your three etcd servers in
   [`endpoints`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#stores-directory-etcd-endpoints), never a load balancer.
3. In `policy.yaml`, replace `192.0.2.0/24` in [`key_groups`](https://blanketfish.github.io/port49/latest/reference/config/policy/#key_groups-match-cidr) with the network your
   devices connect from. port49d refuses a device outside it.
4. Leave `inventory.yaml` with its empty list, `devices: []`. A device goes in later, on its own setup page, so that port49d doesn't
   answer it while you change it. Devices from [NetBox or Nautobot](https://blanketfish.github.io/port49/latest/install/devices/netbox-nautobot/) come later too.
5. In `port49d.yaml`, add the name of your devices' local emergency account, so that you can find its logins in port49's log
   ([`local_usernames`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#decision_log-local_usernames)):

    ```yaml title="/etc/port49/port49d.yaml"
    decision_log: {local_usernames: [breakglass]}
    ```

### How people sign in

Set up one of these in `port49-broker.yaml` now: the broker doesn't start with a half-made choice. To give access by group, connect your
[directory](https://blanketfish.github.io/port49/latest/install/sign-in/groups/) too, now or later. Not sure? See
[Which one is yours?](https://blanketfish.github.io/port49/latest/install/sign-in/which-one-is-yours/)

**Client certificates.** Keep this line if your CA runs an OCSP responder, a service that says whether a certificate was revoked. Many don't, AD CS
and step-ca among them. Then use `crls:`, or every sign-in is refused ([how](https://blanketfish.github.io/port49/latest/install/sign-in/client-certificate/)).

```yaml title="/etc/port49/port49-broker.yaml"
broker:
  certificate_status: {ocsp: {use_aia: true}}
```

!!! warning "Never set `certificate_status` to `disabled` outside a trial"
    With it, a certificate that your CA revoked still signs in.

!!! tip "Highly recommended with OIDC or a directory password: require a YubiKey touch"
    Write `issuance: {require_hardware_key_touch: true}` in place of `issuance: {}` below. A stolen password or laptop alone then can't create a
    certificate. Everyone needs a YubiKey first ([how it works](https://blanketfish.github.io/port49/latest/install/sign-in/security-key/)).

**OIDC.** Replace the whole `humans:` list with this one, add `issuance: {}`, and delete the `certificate_status` line.

```yaml title="/etc/port49/port49-broker.yaml"
broker:
  identity:
    humans:
      - type: oidc
        issuer: https://idp.example.com/realms/corp
        client_id: port49
        principal_claim: email
        scopes: [email]
        principal_domains: ["example.com"]
    issuance: {}
```

- [`issuer`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-issuer): your provider's address
- [`client_id`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-client_id): the name you will register port49 under
- [`principal_claim`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-principal_claim): `email` for Keycloak. For Entra ID
  and Okta, `preferred_username` with `scopes: [profile]`. Entra ID also needs a setting of its own ([both, untested](https://blanketfish.github.io/port49/latest/install/sign-in/oidc/#set-it-up)).
- [`principal_domains`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-principal_domains): the domains whose people may sign in

**Directory password.** Replace the whole `humans:` list with this one, add `issuance: {}`, and delete the `certificate_status` line. Add the `directory:` block from [Groups from your directory](https://blanketfish.github.io/port49/latest/install/sign-in/groups/). In `policy.yaml`, delete
`username:` from every subject, because the directory supplies the names.

```yaml title="/etc/port49/port49-broker.yaml"
broker:
  identity:
    humans:
      - type: directory_password
        second_factor: totp
        principal_domains: ["example.com"]
    issuance: {}
```

**More than one.** Put one entry for each way under `humans:`. While the `certificate` entry stays, keep `certificate_status` and `client-ca.pem`.

## 5. Give port49 its etcd roles

etcd's roles limit what each program may do. A stolen port49d certificate, for example, can't undo a revocation. port49d doesn't start
until the roles are in and etcd's login check is on.

1. On **the port49d server**, print the commands with [`port49d store-roles`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-store-roles), and copy them to the etcd server
   from step 2's check:

    ```sh title="On the port49d server"
    port49d store-roles > roles.sh
    scp roles.sh <etcd-server>:
    ```

    An error and no commands? See [`store-roles` refuses](https://blanketfish.github.io/port49/latest/troubleshoot/wont-start-systemd/#store-roles-refuses-and-prints-no-commands).
2. There, as root with step 2's variables, run them and turn on etcd's login check:

    ```sh title="On an etcd server"
    sh ~<your-user>/roles.sh
    etcdctl user add root --no-password
    etcdctl user grant-role root root
    etcdctl auth enable
    ```

To check, run this in the same shell:

```sh title="On an etcd server"
etcdctl role list
etcdctl auth status
```

**You should see:** `port49_broker`, `port49_daemon` (port49d's role) and `root`, then `Authentication Status: true`.

## 6. Start port49

1. On **every port49d and broker server**, check both configs with [`port49d check-config`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-check-config) and
   [`port49-broker check-config`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-check-config):

    ```sh title="On the port49d and broker servers"
    sudo -u port49d port49d check-config
    sudo -u port49-broker port49-broker check-config
    ```

    **You should see:** `0 refusals` at the end of each, and a warning that the inventory lists no devices.
2. Tighten both units. Skip this if a drop-in of yours runs another program, or an address in your config names an interface, such as
   `fe80::1%eth0`:

    ```sh title="On the port49d and broker servers"
    for u in port49d port49-broker; do
      sudo install -D -m 0644 /usr/share/doc/port49-server/examples/systemd/hardening.conf /etc/systemd/system/$u.service.d/hardening.conf
    done
    sudo systemctl daemon-reload
    ```
3. Start both, and after a few seconds ask if they are ready ([`port49d healthcheck`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-healthcheck),
   [`port49-broker healthcheck`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-healthcheck)):

    ```sh title="On the port49d and broker servers"
    sudo systemctl enable --now port49d port49-broker
    ```

    ```sh title="On the port49d and broker servers"
    port49d healthcheck --ready && port49-broker healthcheck --ready && echo ready
    ```

    **You should see:** `ready`. With OIDC or a directory password the broker's log says its issuing CA is missing. Step 7 makes it.

If one doesn't start, see [port49 won't start](https://blanketfish.github.io/port49/latest/troubleshoot/wont-start-systemd/).

## 7. Make the issuing CA

Only for OIDC and a directory password. The broker signs a short-lived certificate for each person who signs in, with a CA of its own.

!!! warning "Run `init-issuing-ca` once"
    A second CA doesn't work with certificates from the first. If the CA is ever lost, restore it from a backup, unless it leaked: then make a new one.

1. On **the broker server**, make the CA with [`port49-broker init-issuing-ca`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-init-issuing-ca), and restart the broker to load it:

    ```sh title="On the broker server"
    sudo -u port49-broker port49-broker init-issuing-ca
    sudo systemctl restart port49-broker
    ```

    Wait a few seconds, then check:

    ```sh title="On the broker server"
    sudo journalctl -u port49-broker -b | grep 'issuing as'
    ```

**You should see:** a line `issuing as ... (sha256:...)`.

## 8. Create the enrollment store

Only for a directory password. It holds each person's authenticator.

!!! warning "Run this once, by hand, never from the unit"
    If the store were ever lost, a unit that makes a new one would hide it, and everyone would lose their authenticator.

1. On **the broker server**, run [`port49-broker init-enrollments`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-init-enrollments):

    ```sh title="On the broker server"
    sudo -u port49-broker port49-broker init-enrollments
    ```

**You should see:** `created the enrollment store; password sign-in is on`. The broker finds the store within 30 seconds.

## What next

**Next:** [Choose how people sign in](https://blanketfish.github.io/port49/latest/install/sign-in/which-one-is-yours/) has the provider's side of the choice you made in step 4.

When you need it: [more servers](https://blanketfish.github.io/port49/latest/install/scaling/), [TACACS+ over TLS](https://blanketfish.github.io/port49/latest/install/tls/),
[several regions](https://blanketfish.github.io/port49/latest/install/several-regions/), [secrets in a secrets manager](https://blanketfish.github.io/port49/latest/install/secret-managers/).
<!-- --8<-- [end:install] -->

<!-- --8<-- [start:upgrade] -->
Upgrade port49 on systemd, one server at a time. Devices that list a second port49d use it while the first restarts.

!!! warning "With only one port49d server, nobody can log in while it restarts"
    Have the [break-glass](https://blanketfish.github.io/port49/latest/troubleshoot/break-glass/) password at hand.

Read the [release notes](https://github.com/blanketfish/port49/releases) of every version you skip. They say whether you must change a role, a setting or a key
([how versions work](https://blanketfish.github.io/port49/latest/reference/versions/)).

## 1. Download the release

1. On **your computer**, download the `.deb` or `.rpm` named in the release notes. Never install a build from a branch.
2. Check that port49's release workflow built it. This needs the `gh` CLI, logged in to GitHub:

    ```sh title="On your computer"
    gh attestation verify port49-server_<version>_amd64.deb --repo blanketfish/port49 \
      --signer-workflow blanketfish/port49/.github/workflows/release.yml --source-ref refs/tags/v<version>
    ```

    **You should see:** `Verification succeeded`.
3. Copy it to each server. Keep the old package file: you need it to go back.

## 2. Take a snapshot

On **an etcd server**, save etcd ([more on backups](https://blanketfish.github.io/port49/latest/install/backups/)):

```sh title="On an etcd server"
sudo systemctl start port49-etcd-snapshot.service
```

Save the config and keys of each server. Delete the copy when the new version runs, because it holds secrets:

```sh title="On the port49d and broker servers"
sudo cp -a /etc/port49 /root/port49-etc-before-<version>
```

## 3. Apply the etcd roles when the release notes say so

Do this before any restart: a new port49d can refuse to start for a grant the old roles lack. port49d doesn't apply them for you.

1. On one port49d server, install the new package (the first command of step 4). Nothing restarts.
2. Print the roles with [`port49d store-roles`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-store-roles) and run them as etcd's root,
   as in points 1 and 2 of [step 5 of the install](https://blanketfish.github.io/port49/latest/install/systemd/#5-give-port49-its-etcd-roles). `already exists` errors are normal.

## 4. Upgrade one server

On **every port49d and broker server**, install the package and check your config with the new version. Nothing restarts yet:

```sh title="On the port49d and broker servers"
sudo apt install ./port49-server_<version>_amd64.deb      # or the .rpm
sudo -u port49d port49d check-config
sudo -u port49-broker port49-broker check-config
```

Each check must end with `0 refusals`. If not, [fix what it names](https://blanketfish.github.io/port49/latest/reference/config/port49d/#checking-a-config-before-a-restart) first. Then restart, which ends the
sessions in flight on this server:

```sh title="On the port49d and broker servers"
sudo systemctl restart port49d port49-broker
port49d --version
```

Wait a few seconds, then check that both are ready:

```sh title="On the port49d and broker servers"
port49d healthcheck --ready && port49-broker healthcheck --ready
```

You should see the new version, and no error. Then do the next server.

If you run port49-inventory, install the package on its server too, then
[check](https://blanketfish.github.io/port49/latest/reference/commands/port49-inventory/#port49-inventory-check-config) and restart it. Logins go on meanwhile:

```sh title="On the inventory server"
sudo -u port49-inventory port49-inventory check-config
sudo systemctl restart port49-inventory
port49-inventory --version
```

We recommend the tighter limits of [step 6 of the install](https://blanketfish.github.io/port49/latest/install/systemd/#6-start-port49), if you don't have them. Restart
both programs afterwards. For port49-inventory, use its name in the same command.

When every server is done, [check that everything is healthy](https://blanketfish.github.io/port49/latest/operate/check-health/).

## 5. Go back if the new version won't start

Install the old package. It leaves `/etc/port49` as it is, so today's policy and keys stay in force. If the release notes say that the encryption key changed,
follow them instead. We haven't tested going back.

On **every port49d and broker server**:

```sh title="On the port49d and broker servers"
sudo apt install ./port49-server_<old-version>_amd64.deb      # or sudo dnf install ./<the old .rpm>
sudo -u port49d port49d check-config
sudo -u port49-broker port49-broker check-config
```

Each check must end with `0 refusals`. If one refuses a file, copy only that file from `/root/port49-etc-before-<version>`, make the changes in it that you
have made since, and check again. Then restart:

```sh title="On the port49d and broker servers"
sudo systemctl restart port49d port49-broker
```

!!! warning "Never copy the whole folder back"
    That brings back every person and every key you have taken out since.

## 6. Two groups of servers

If you run two separate groups, for example a lab and production, upgrade one group, check it, then the other.
<!-- --8<-- [end:upgrade] -->

<!-- --8<-- [start:troubleshoot] -->
Find out why `port49d` or `port49-broker` doesn't start, and fix it. While port49d is down, devices use [break-glass](https://blanketfish.github.io/port49/latest/troubleshoot/break-glass/). Run every
command here on the server that fails.

## Find the cause

1. On **every port49d and broker server**, read the log. The last error names the file, setting or key that is wrong:

    ```sh title="On the port49d and broker servers"
    sudo journalctl -u port49d -b -n 50 --no-pager
    sudo journalctl -u port49-broker -b -n 50 --no-pager
    ```
2. To see every mistake in the config at once, run [`check-config`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-check-config). It changes nothing and needs no etcd:

    ```sh title="On the port49d and broker servers"
    sudo -u port49d port49d check-config
    sudo -u port49-broker port49-broker check-config
    ```
3. Find the line below and fix the cause. You don't need to restart anything: systemd tries again every ten seconds.

## A secret file is missing or unreadable

```text title="What the log says"
config: encryption.current.secret_ref (id "e1") file:/etc/port49/secrets/encryption.key: lstat ...
config: keys.k version 1 secret_ref file:...: ...
```

`lstat` means the file is missing, and `open` means the service can't read it. A line with `keys.` names a device's key.

1. Restore the file from a backup, with the owner and mode in the [install's table](https://blanketfish.github.io/port49/latest/install/systemd/#3-make-the-secrets).
2. For `encryption.key`, a copy from another port49 server on the same etcd works too.

Never make a new encryption key to get past this. port49 can't read what it stored under the old one.

## A key file is missing after a restart

```text title="What the log says"
lstat ...: no such file
```

Restore the file under `/etc/port49/keys`.

If the key is lost, take the policy line that names it out. port49d then starts, but it refuses every device that still has that key, until you
[put another key on it](https://blanketfish.github.io/port49/latest/operate/keys/device-key/).

## A directory above a key file can be written by others

```text title="What the log says"
...is mode drwxrwxr-x, writable by others than its owner; whoever can write it decides who gets access - chmod go-w it ...
```

Someone else could swap the TACACS+ key. Run `sudo chmod go-w` on the directory the line names.

## A key file is readable by a group the service isn't in

```text title="What the log says"
...is group-readable by gid N, which this process is not in (gid M); ... chgrp it to the service's group ...
```

Run `sudo chgrp port49d` (or `port49-broker`) on the file the line names.

## A secret file has an access-list entry for someone else

```text title="What the log says"
...carries the ACL entry user:N:r--, a user that is neither this process's (uid M) nor root; ... remove it with setfacl -x u:N on the file ...
```

Run the `setfacl` command the line prints, on the file it names.

## etcd is too old

```text title="What the log says"
etcd at <url> is version <v>, below the floor port49 needs (3.4.24, 3.5.8 or 3.6): ...
```

Upgrade the etcd member that the line names.

## etcd can't be reached at boot

port49d waits for etcd for [`start_timeout`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#stores-session-etcd-start_timeout) (30 seconds unless you set it), then stops, and systemd starts it again. Nothing is wrong with port49. [Bring etcd back](https://blanketfish.github.io/port49/latest/troubleshoot/etcd/).

## The broker refuses its issuing CA

The issuing CA signs the certificates the broker gives people. Every broker must hold the same one.

!!! warning "Don't run `init-issuing-ca` or `forget-issuing-ca` until you know which CA is right"
    `init-issuing-ca` makes a different CA. After `forget-issuing-ca`, every certificate the old CA issued stops working.

```text title="What the log says"
issuance: this broker's issuing CA (...) is not the one the store records (...)
```

First ask: was the store's CA replaced because it leaked, or are you not sure? Then put back nothing of it: stop every broker, check that all hold the CA you want, and run `forget-issuing-ca` with the fingerprint the log names. If it did not leak, either this broker's files are wrong: copy `issuing-ca.pem` and `issuing-ca.key` from a broker that starts. Or, after [a restore from an old snapshot](https://blanketfish.github.io/port49/latest/operate/servers/restore/#issuing-ca-changed), the store is older than the last rotation: run `forget-issuing-ca` as above.

```text title="What the log says"
issuance: this broker's issuing CA (...) is behind a promotion: the store records ..., promoted from it by <broker> at <time>. ...
```

This broker missed a change of the CA. Copy `issuing-ca.pem`, `issuing-ca.key` and `issuing-ca-previous.pem` from the broker the line names.

Put the files in `/var/lib/port49-broker/`, owned by `port49-broker` and with mode 0600. The broker then starts by itself. See also [Rotate the issuing CA](https://blanketfish.github.io/port49/latest/operate/keys/issuing-ca/).

```text title="What the log says"
issuance: the store's issuing CA record kept changing under this start; start again
```

Two brokers started at once. Wait: systemd starts it again.

## The broker can't write its state directory

```text title="What the log says"
broker.state_dir <dir> cannot be written by this process (uid N): permission denied; ...
```

1. On **the broker server**, give the directory back to the broker:

    ```sh title="On the broker server"
    sudo chown port49-broker: /var/lib/port49-broker
    sudo chmod 0700 /var/lib/port49-broker
    ```
2. If the line says `read-only file system`, `state_dir` is outside the folder that systemd lets the broker write. Set [`broker.state_dir`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-state_dir) back to `/var/lib/port49-broker`.

## store-roles refuses and prints no commands

[`port49d store-roles`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-store-roles) names one of three causes:

1. **`port49d` and the broker share a certificate name.** etcd takes the common name as the login, so they need different ones, such as `port49d` and `port49-broker`.
2. **Their configs name different prefixes.** Set the same etcd `prefix` in `port49d.yaml` and `port49-broker.yaml`.
3. **A name holds a character that is unsafe in a shell.** Use letters, digits, `-`, `_` and `.`.

## etcd's roles are not in force

```text title="What the log says"
stores.directory.etcd.port49d: its identity (CN=port49d): ... etcd's roles for port49 are not in force (auth disabled, ...)
```

While etcd's authentication is off, any certificate can read and write everything, so `port49d` doesn't start.

1. On an etcd server, with the `ETCDCTL_*` variables of [the install](https://blanketfish.github.io/port49/latest/install/systemd/#2-set-up-etcd), run `etcdctl auth status`.
2. On **an etcd server**, if it says `Authentication Status: false`, turn it on:

    ```sh title="On an etcd server"
    etcdctl user add root --no-password
    etcdctl user grant-role root root
    etcdctl auth enable
    ```
3. If it says `true`, a role is missing or wrong. [Give port49 its roles](https://blanketfish.github.io/port49/latest/install/systemd/#5-give-port49-its-etcd-roles) again.
<!-- --8<-- [end:troubleshoot] -->

## More

- [Install overview](https://blanketfish.github.io/port49/latest/install/)
- [Set up admin access](https://blanketfish.github.io/port49/latest/install/admin-access/)
- [Deployment design](https://github.com/blanketfish/port49/blob/main/docs/deployment-design.md): why the
  units are hardened the way they are, and the smoke test

`make systemd-smoke` installs the package under systemd in a container and drives it. The smokes run in CI
(`.github/workflows/systemd.yml`). Locally they refuse to start on a host with a TPM or a security key
(`/dev/tpm0`, `/dev/tpmrm0`, a Yubico device on the USB bus), because the container holds `CAP_SYS_ADMIN`
and is not an isolation boundary.
