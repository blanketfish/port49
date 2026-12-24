# port49 on systemd

port49 runs as two systemd units, `port49d` and `port49-broker`, on your own etcd. A third one, `port49-inventory`, is optional. The `port49-server`
package installs them.

<!-- --8<-- [start:install] -->
At the end of this page port49d (the TACACS+ server) and the broker (the program that signs people in) run on one Linux
server, with their own etcd on three more.

You need everything on [Before you start](https://blanketfish.github.io/port49/latest/install/), above all [the certificates](https://blanketfish.github.io/port49/latest/install/#the-certificates). A second port49d
and broker server comes later, on [its own page](https://blanketfish.github.io/port49/latest/install/second-server/).

## 1. Get the software

One package holds the programs and the example files. Install it on the port49d server and on each etcd server, which only
uses its example files. Nothing starts by itself.

1. Download the `.deb` or `.rpm` from the [GitHub release](https://github.com/blanketfish/port49/releases).
2. Check that port49's release workflow built it. This needs the `gh` CLI, logged in to GitHub. You can run it on any computer:

    ```sh title="On your workstation"
    gh attestation verify port49-server_<version>_amd64.deb --repo blanketfish/port49
    ```

    **You should see:** `Verification succeeded`.
3. Install it:

    ```sh title="On the port49d and broker servers"
    sudo apt install ./port49-server_<version>_amd64.deb      # or the .rpm, with your rpm tool
    systemctl list-unit-files 'port49*'
    ```

    **You should see:** three units, all `disabled`. `port49-inventory` is optional and stays off.

## 2. Set up etcd

etcd is port49's database. It holds revocations, second factors and open sessions. Do this on each of the three etcd servers. The
commands are for the first: on the others, write `etcd-2` and `etcd-3`.

etcd needs [a fast disk](https://blanketfish.github.io/port49/latest/reference/requirements/#etcd-disk): on a slow one, logins fail in bursts.

1. Download etcd 3.6.15 or later from [etcd's releases](https://github.com/etcd-io/etcd/releases), and install its three programs:

    ```sh title="On an etcd server"
    tar -xzf etcd-v3.6.15-linux-amd64.tar.gz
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
    sudo install -o etcd -g etcd -m 0400 etcd-1-key.pem /etc/etcd/pki/
    ```
5. Start the member. It waits until a second one is up:

    ```sh title="On an etcd server"
    sudo systemctl enable --now etcd@etcd-1
    ```

To check, put `root.pem` and `root-key.pem` on one etcd server, in `/root/port49-etcd` (mode 0700). As root, run this there.
Step 5 uses the same variables:

```sh title="On an etcd server"
export ETCDCTL_ENDPOINTS=https://etcd-1.example.com:2379 ETCDCTL_CACERT=/etc/etcd/pki/ca.pem \
       ETCDCTL_CERT=/root/port49-etcd/root.pem ETCDCTL_KEY=/root/port49-etcd/root-key.pem
etcdctl endpoint health --cluster
```

**You should see:** three lines, each saying `is healthy`.

## 3. Make the secrets

Every secret is a file. Do this step on the port49d server.

1. Make the sealing key with [`port49d key sealing`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-key-sealing). It encrypts what port49
   keeps in etcd. The command writes one copy for port49d and one for the broker:

    ```sh title="On the port49d server"
    sudo port49d key sealing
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

To check, list them:

```sh title="On the port49d server"
sudo ls -l /etc/port49/secrets /etc/port49/keys /etc/port49/etcd /etc/port49/broker
```

**You should see** these owners and modes. port49 refuses a secret that others can read. The `.pem` certificates are `root`, 0644.

| File | Owner and mode |
|---|---|
| `keys/example-v1` | `root:port49d` 0440 |
| `secrets/encryption.key`, `etcd/port49d-key.pem` | `port49d:port49d` 0400 |
| `secrets/broker-encryption.key`, `etcd/port49-broker-key.pem`, `broker/broker-key.pem` | `port49-broker:port49-broker` 0400 |

## 4. Write the config

1. Copy the starting files:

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

Set up one of these in `port49-broker.yaml` now: the broker doesn't start with a half-made choice. Not sure? See
[Which one is yours?](https://blanketfish.github.io/port49/latest/install/sign-in/which-one-is-yours/)

**Client certificates.** The shipped file is right if your CA runs an OCSP responder, a service that says whether a certificate was
revoked. Many don't, AD CS and step-ca among them. Then set `certificate_status` to `crls:`, or every sign-in is refused
([how](https://blanketfish.github.io/port49/latest/install/sign-in/client-certificate/)).

!!! warning "Never set `certificate_status` to `disabled` outside a trial"
    With it, a certificate that your CA revoked still signs in.

**OIDC.** Replace the whole `humans:` list with this one, add `issuance: {}`, and delete the `certificate_status` line. Keep `per_login_mfa:`.

```yaml title="/etc/port49/port49-broker.yaml"
broker:
  identity:
    humans:
      - type: oidc
        issuer: https://idp.example.com/realms/corp
        client_id: port49
        principal_claim: email
        principal_domains: ["example.com"]
    issuance: {}
```

- [`issuer`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-issuer): your provider's address
- [`client_id`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-client_id): the name you will register port49 under
- [`principal_claim`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-principal_claim): `email` for Keycloak. For Entra ID,
  `preferred_username`, which is untested ([why](https://blanketfish.github.io/port49/latest/install/sign-in/oidc/#set-it-up)).
- [`principal_domains`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-principal_domains): the domains whose people may sign in

**Directory password.** Replace the whole `humans:` list with this one, add `issuance: {}`, and delete the `certificate_status` line. Keep
`per_login_mfa:`. Add the `directory:` block from [Groups from your directory](https://blanketfish.github.io/port49/latest/install/sign-in/groups/). In `policy.yaml`, delete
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

**More than one.** Put one entry for each way under `humans:`. While the `x509` entry stays, keep `certificate_status` and `client-ca.pem`.

## 5. Give port49 its etcd roles

etcd's roles limit what each program may do. A stolen port49d certificate, for example, can't undo a revocation. port49d doesn't start
until the roles are in and etcd's login check is on.

1. Print the commands with [`port49d store-roles`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-store-roles), and copy them to the etcd server
   from step 2's check:

    ```sh title="On the port49d server"
    port49d store-roles > roles.sh
    scp roles.sh <etcd-server>:
    ```

    An error and no commands? See [`store-roles` refuses](https://blanketfish.github.io/port49/latest/fix/wont-start-systemd/#store-roles-refuses-and-prints-no-commands).
2. There, as root with step 2's variables, run them and turn on etcd's login check:

    ```sh title="On an etcd server"
    sh roles.sh
    etcdctl user add root --no-password
    etcdctl user grant-role root root
    etcdctl auth enable
    ```

To check, run this in the same shell:

```sh title="On an etcd server"
etcdctl role list
etcdctl auth status
```

**You should see:** `port49_broker`, `port49_daemon` and `root`, then `Authentication Status: true`.

## 6. Start port49

1. Check both configs with [`port49d check-config`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-check-config) and
   [`port49-broker check-config`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-check-config):

    ```sh title="On the port49d and broker servers"
    sudo -u port49d port49d check-config
    sudo -u port49-broker port49-broker check-config
    ```

    **You should see:** `0 refusals` at the end of each, and a warning that the inventory lists no devices. That is right for now.
2. Start both, wait a few seconds, and ask if they are ready ([`port49d healthcheck`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-healthcheck),
   [`port49-broker healthcheck`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-healthcheck)):

    ```sh title="On the port49d and broker servers"
    sudo systemctl enable --now port49d port49-broker
    port49d healthcheck --ready && port49-broker healthcheck --ready && echo ready
    ```

    **You should see:** `ready`. With OIDC or a directory password the broker's log says its issuing CA is missing. Step 7 makes it.

If one doesn't start, see [port49 won't start](https://blanketfish.github.io/port49/latest/fix/wont-start-systemd/).

## 7. Make the issuing CA

Only for OIDC and a directory password. The broker signs a short-lived certificate for each person who signs in, with a CA of its own.

!!! warning "Run `init-issuer` once"
    A second CA doesn't work with certificates from the first. If the CA is ever lost, restore it from a backup.

1. Make the CA with [`port49-broker init-issuer`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-init-issuer), and restart the broker to load it:

    ```sh title="On the broker server"
    sudo -u port49-broker port49-broker init-issuer
    sudo systemctl restart port49-broker
    sudo journalctl -u port49-broker -b | grep 'issuing as'
    ```

**You should see:** a line `issuing as ... (sha256:...)`.

## 8. Create the enrollment store

Only for a directory password. It holds each person's authenticator.

!!! warning "Run this once, by hand, never from the unit"
    If the store were ever lost, a unit that makes a new one would hide it, and everyone would lose their authenticator.

1. Run [`port49-broker init-enrollments`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-init-enrollments):

    ```sh title="On the broker server"
    sudo -u port49-broker port49-broker init-enrollments
    ```

**You should see:** `created the enrollment store; password sign-in is on`. The broker finds the store within 30 seconds.

## What next

**Next:** [Choose how people sign in](https://blanketfish.github.io/port49/latest/install/sign-in/which-one-is-yours/) has the provider's side of the choice you made in step 4.

When you need it: [a second server](https://blanketfish.github.io/port49/latest/install/second-server/), [TACACS+ over TLS](https://blanketfish.github.io/port49/latest/install/tls/),
[several regions](https://blanketfish.github.io/port49/latest/install/several-regions/), [secrets in a secrets manager](https://blanketfish.github.io/port49/latest/install/secret-managers/).
<!-- --8<-- [end:install] -->

<!-- --8<-- [start:upgrade] -->
This page upgrades port49 on systemd, one host at a time. At the end every host runs the new version. A device that lists a second `port49d` uses it while the first restarts. With one port49d host, **no login is answered on it while it restarts. Have break-glass ready** (the device's local account).

Read the [release notes](https://github.com/blanketfish/port49/releases) and
[Versions and upgrades](https://blanketfish.github.io/port49/latest/reference/versions/) first. They say whether
the release changes the roles, the config or the sealing key.

## 1. Download the release

Download the `.deb` or `.rpm` of the release in the release notes, `v<version>`, to each host. Never install a build from a
branch. Keep the old package file: it is how you go back.

## 2. Take a snapshot

Take a snapshot of etcd before the roles or the services change, as in
[Turn on backups](https://blanketfish.github.io/port49/latest/install/backups/). Run this on an etcd server:

```sh title="On an etcd server"
sudo systemctl start port49-etcd-snapshot.service
```

Copy `/etc/port49` aside on each port49d and broker server too. It holds the device keys and the etcd client keys, so the
copy goes where only root can read it, with the owners and modes kept:

```sh title="On the port49d and broker servers"
sudo cp -a /etc/port49 /root/port49-etc-before-<version>
```

Delete the copy once the new version runs: `sudo rm -r /root/port49-etc-before-<version>`.

## 3. Re-apply the roles when the release notes say so

Do this before the restart in the next step: a new port49d can refuse to start for a grant the old roles lack. Install the
package first (the first command of the next step restarts nothing), so that you print the roles with the new `port49d`.
Run [`port49d store-roles`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-store-roles) as in [step 5 of the install](https://blanketfish.github.io/port49/latest/install/systemd/#5-give-port49-its-etcd-roles) and run its output as etcd's root. port49d does not apply
roles for you. It refuses to start for some missing grants and names `port49d store-roles` in the line, for
example `the daemon's role cannot read meta/witness`. It does not check every grant, so do not wait for a
refusal.

## 4. Upgrade the package on one host

On the port49d and broker server you are upgrading:

```sh title="On the port49d and broker servers"
sudo apt install ./port49-server_<version>_amd64.deb      # or the .rpm
sudo -u port49d port49d check-config
sudo -u port49-broker port49-broker check-config
sudo systemctl restart port49d port49-broker
```

The package reloads systemd's unit files and never restarts a unit, so the restart is yours. The checks run
the new binaries against your config while the old processes still serve, so a key the release removed (refused
before beta) shows here, before the restart. Each ends `0 refusals`; if one refuses, fix it before the restart. What it
checks is in the
[configuration reference](https://blanketfish.github.io/port49/latest/reference/config/port49d/#checking-a-config-before-a-restart).
A restart closes the sessions in flight on that host. To check, run this on the same server:

```sh title="On the port49d and broker servers"
port49d --version
port49d healthcheck --ready && port49-broker healthcheck --ready
```

The version is the new one, and both healthchecks exit 0.

If this host runs `port49-inventory`, restart it too. The package does not, so until you do, the service
runs the old version. Run this on the inventory sync server ([`port49-inventory check-config`](https://blanketfish.github.io/port49/latest/reference/commands/port49-inventory/#port49-inventory-check-config), [`healthcheck`](https://blanketfish.github.io/port49/latest/reference/commands/port49-inventory/#port49-inventory-healthcheck)):

```sh title="On the inventory sync server"
systemctl is-enabled port49-inventory          # "enabled" means this host runs it
sudo -u port49-inventory port49-inventory check-config
sudo systemctl restart port49-inventory
port49-inventory --version
port49-inventory healthcheck --ready
```

The check ends `the offline checks pass`, the version is the new one, and the healthcheck exits 0. Logins go
on while the service restarts: port49d and the broker keep the devices they have.

## 5. Go back if the new version won't start

Install the old package again, put the copy of `/etc/port49` back, check the old programs against it, then restart. A new
config or policy can name keys the old port49d refuses, so the copy matters. In the copy's folder name, `<version>` is the
version you were upgrading to. If the notes say the sealing key changed, follow their way back, not this one. We haven't
tested going back.

The `/.` after the copy's name matters: without it, `cp` puts the copy inside `/etc/port49`, exits 0 and changes nothing.
Files the new version added stay in place.

```sh title="On the port49d and broker servers"
sudo apt install ./port49-server_<old-version>_amd64.deb      # or the .rpm
sudo cp -a /root/port49-etc-before-<version>/. /etc/port49/
sudo -u port49d port49d check-config
sudo -u port49-broker port49-broker check-config
sudo systemctl restart port49d port49-broker
```

## 6. Replace one group of servers at a time

Two groups that upgrade independently are two hosts, each with its own `listen`, `metrics_listen` and spool
directory. A second unit beside the first on one host needs its own three. Start the new group beside the
old, check it as in the upgrade step, then stop the old one. Upgrade one host at a time within a group.
<!-- --8<-- [end:upgrade] -->

<!-- --8<-- [start:troubleshoot] -->
Use this page when `port49d` or `port49-broker` won't start. Start with the first section: it finds the cause in one run. Every command here
runs on the `port49d` or broker server that fails.

## Find the cause

1. Read the unit's log. The last error names the file, setting or key that is wrong:

    ```sh title="On the port49d and broker servers"
    journalctl -u port49d -b
    journalctl -u port49-broker -b
    ```
2. To see every problem at once, run [`check-config`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-check-config). It lists every refusal in one run, needs no etcd and doesn't touch the running service:

    ```sh title="On the port49d and broker servers"
    sudo -u port49d port49d check-config
    sudo -u port49-broker port49-broker check-config
    ```
3. Fix the cause. You don't need to restart the unit: it has no start limit, so a failed start is tried again every ten seconds
   (`Restart=on-failure`, `RestartSec=10s`). journald rate-limits a repeated line.

A `port49d` whose etcd is down at boot comes back on its own when etcd does.

Find your line below. Each case gives the message, what it means and what to do.

## A secret file is missing or unreadable

In `journalctl -u port49d -b`, one of:

```text title="What the log says"
config: encryption.current.secret_ref (id "e1") file:/etc/port49/secrets/encryption.key: lstat ...
config: encryption.current.secret_ref (id "e1") file:/etc/port49/secrets/encryption.key: open ...
config: keys.k version 1 secret_ref file:...: ...
```

`lstat` means the file is missing. `open` means port49d can't read it. The `keys.` line names a key file for devices.

1. Restore the file from backup, with the owner and mode in the [step 3 table](https://blanketfish.github.io/port49/latest/install/systemd/#3-make-the-secrets).
2. For `encryption.key`, a copy from another port49 host on the same store works too. Every host needs the same key.
3. Make a new sealing key only for a new installation: a new key can't read what port49 has already stored.

## A key file is missing after a restart

```text title="What the log says"
lstat ...: no such file
```

Restore the file under `/etc/port49/keys`, or take the policy line that names it out.

## A directory above a key file can be written by others

```text title="What the log says"
...is mode drwxrwxr-x, writable by others than its owner; whoever can write it decides who gets access - chmod go-w it ...
```

port49d refuses a key file when someone else could swap it. Run `chmod go-w` on the directory the line names, or on a directory above it.

## A key file is readable by a group the service isn't in

```text title="What the log says"
...is group-readable by gid N, which this process is not in (gid M); members of that group could read the secret too - chgrp it to the service's group ...
```

Run `chgrp port49d` (or `chgrp port49-broker`) on the file the line names. Run `chmod 0600` only if the service's user owns the file: on the shipped `root:port49d 0440` file it leaves the key readable by root alone. A group such as Debian's `ssl-cert` is refused.

## A secret file has an access-list entry for someone else

```text title="What the log says"
...carries the ACL entry user:N:r--, a user that is neither this process's (uid M) nor root; it could read the secret too - remove it with setfacl -x u:N on the file (setfacl -b clears every extended entry)
```

Run the `setfacl` the line prints on the file it names (`-x u:N` or `g:N` for a named entry; `-m g::-` or `-m o::-` for a base one), or run `setfacl -b` on it. port49d reads the ACL, not the mode's group bits (they are the ACL mask): a file with `group::---` and only port49d named is accepted.

## etcd is too old

```text title="What the log says"
etcd at <url> is version <v>, below the floor port49 needs (3.4.24, 3.5.8 or 3.6): ...
```

Upgrade the etcd member that the line names.

## etcd can't be reached at boot

```text title="What the log says"
a store refusal after start_timeout (30 s unless you set it), then the unit restarts
```

Nothing to fix in port49. It tries again every ten seconds. Start etcd.

## The broker refuses its issuing CA

All three lines are in `journalctl -u port49-broker -b`.

```text title="What the log says"
issuance: this broker's issuing CA (...) is not the one the store records (...)
```

This broker holds a different CA than the store records. Copy `issuing-ca.pem` and `issuing-ca.key` from a broker that holds the right one.

```text title="What the log says"
issuance: the store's issuing CA record kept changing under this start; start again
```

Two brokers wrote the record at once. Start it again.

```text title="What the log says"
issuance: this broker's issuing CA (...) is behind a promotion: the store records ..., promoted from it by <broker> at <time>. Copy issuing-ca.pem, issuing-ca.key and issuing-ca-previous.pem from that broker into broker.state_dir, then start
```

This broker missed a CA rotation. Copy the three files from the broker the line names into `/var/lib/port49-broker/`, owned by the broker's user and mode 0600, then start it. Never run `init-issuer` or `forget-issuer` for this. [Rotate the issuing CA](https://blanketfish.github.io/port49/latest/operate/keys/issuing-ca/) has the steps.

## The broker can't write its state directory

```text title="What the log says"
broker.state_dir <dir> cannot be written by this process (uid N): permission denied; the broker keeps its revocations and its certificate authority key there and cannot run without writing them: as root, run chown N:G <dir> and chmod 0700 <dir>
```

Someone changed the directory's owner, or `state_dir` points outside `StateDirectory=`.

1. Run `sudo chown port49-broker: <dir> && sudo chmod 0700 <dir>` on the directory the line names. Or point `state_dir` back at `/var/lib/port49-broker`.
2. A `read-only file system` line means the unit's sandbox (`ProtectSystem`) makes that path read-only. Keep `state_dir` inside `StateDirectory=`.

`sudo -u port49-broker port49-broker check-config` shows an ownership fault. A sandbox fault shows only under the unit.

## store-roles refuses and prints no commands

[`port49d store-roles`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-store-roles) exits 1 with an error and no commands in three cases. Fix the one the error names:

1. The two components share a certificate name. etcd names each login after the certificate's common name, so the broker and `port49d` need different ones. Issue the broker a client certificate with the common name `port49-broker`, and `port49d` one with `port49d`.
2. Their configs name different prefixes. Set the same etcd `prefix` in `port49d.yaml` and `port49-broker.yaml`.
3. A name holds a character that is unsafe in a shell. Rename it, using letters, digits, `-`, `_` and `.`.

## etcd's roles are not in force

```text title="What the log says"
stores.directory.etcd.daemon: its identity (CN=port49d): etcd: a store identity reaches past its role: ... etcd's roles for port49 are not in force (auth disabled, ...)
```

`port49d` refuses to start while etcd's authentication is off, because then any certificate can read and write everything. `roles.sh` makes the roles but doesn't turn authentication on.

1. On an etcd server, as etcd's root (the `ETCDCTL_*` variables of [step 2 of the install](https://blanketfish.github.io/port49/latest/install/systemd/#2-set-up-etcd)), run `etcdctl auth status`.
2. If it says `Authentication Status: false`, run these once:

    ```sh title="On an etcd server"
    etcdctl user add root --no-password
    etcdctl user grant-role root root
    etcdctl auth enable
    ```
3. If it says `true`, the roles are missing or wrong. Apply `port49d store-roles` as in [step 5 of the install](https://blanketfish.github.io/port49/latest/install/systemd/#5-give-port49-its-etcd-roles).

`port49d` starts again by itself within ten seconds. The broker doesn't notice this fault.

## More

- [Install overview](https://blanketfish.github.io/port49/latest/install/)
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
