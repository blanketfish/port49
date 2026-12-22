# port49 on systemd

port49 runs as two systemd units, `port49d` and `port49-broker`, on your own etcd. A third one, `port49-inventory`, is optional. The `port49-server`
package installs them.

<!-- --8<-- [start:install] -->
This page installs port49 on Linux hosts from the `.deb` or `.rpm` package. At the end you have `port49d` and the broker
running on your own etcd, and one person logging in to one device. You need root on the hosts and three hosts for etcd.

The package installs three units. None is enabled or started until you do it.

| Unit | Runs as | Does |
|---|---|---|
| `port49d.service` | `port49d` | TACACS+ on 49 (and, if you turn it on, TACACS+ over TLS on 300) |
| `port49-broker.service` | `port49-broker` | the login broker on 8443, the issuing CA, the directory |
| `port49-inventory.service` | `port49-inventory` | optional: reads your devices from NetBox or Nautobot |

The [Install overview](https://blanketfish.github.io/port49/latest/operate/deploy/) lists what to have
ready.

## 1. Verify and install the package

Download the `.deb` or `.rpm` from the [GitHub release](https://github.com/blanketfish/port49/releases).
On each port49d and broker server, check that the release workflow built the package (this needs the `gh` CLI, logged in), then install it:

```sh title="On the port49d and broker servers"
gh attestation verify port49-server_<version>_amd64.deb --repo blanketfish/port49
sudo apt install ./port49-server_<version>_amd64.deb      # or the .rpm, with your rpm tool
```

The verify command prints `Verification succeeded`. The package creates the three users and the directories under `/etc/port49`. To check, run this on the same servers:

```sh title="On the port49d and broker servers"
systemctl list-unit-files 'port49*'
id port49d && id port49-broker && id port49-inventory
```

All three units show `disabled`, and `id` prints the three users.

## 2. Install etcd

port49 needs its own etcd cluster of three members, version 3.6.15 or later at `/usr/local/bin/etcd`.
Run these commands on each etcd server, from `/usr/share/doc/port49-server/examples/systemd/` (`deploy/systemd/examples/`
in a checkout):

```sh title="On an etcd server"
sudo install -m 0644 sysusers-etcd.conf /usr/lib/sysusers.d/etcd.conf
sudo install -m 0644 tmpfiles-etcd.conf /usr/lib/tmpfiles.d/port49-etcd.conf
sudo systemd-sysusers etcd.conf && sudo systemd-tmpfiles --create port49-etcd.conf
sudo install -m 0644 etcd@.service /etc/systemd/system/
sudo install -m 0644 etcd-1.yaml /etc/etcd/          # etcd-2.yaml on the second host, and so on
```

`tmpfiles-etcd.conf` makes `/var/lib/etcd` (0700) and `/etc/etcd/pki`.
Edit each member file for your names and put its certificates in `/etc/etcd/pki/`. The examples turn on
TLS and client-certificate auth, periodic compaction every 10 minutes and an 8 GiB quota. Then start each
member, on the etcd server:

```sh title="On an etcd server"
sudo systemctl enable --now etcd@etcd-1       # etcd-2, etcd-3 on the others
```

!!! info "etcd's disk"
    etcd needs sustained WAL fsync p99 under 10 ms: datacenter NVMe or a cloud SSD volume. See
    [Requirements](https://blanketfish.github.io/port49/latest/reference/requirements/#etcd-disk).

To check, run this on an etcd server, with etcd's root client certificate:

```sh title="On an etcd server"
export ETCDCTL_ENDPOINTS=https://etcd-1.example.com:2379 ETCDCTL_CACERT=/etc/etcd/pki/ca.pem \
       ETCDCTL_CERT=<root-client.pem> ETCDCTL_KEY=<root-client-key.pem>
etcdctl endpoint health --cluster
```

Success prints three lines, each saying `is healthy`.

## 3. Put the secrets in place

Every secret is a file. No secret goes into a config file, an environment variable or a unit.

| File | Owner and mode | Holds |
|---|---|---|
| `/etc/port49/keys/<name>` | `root:port49d` 0440 | one version of a TACACS+ key, one file per version |
| `/etc/port49/secrets/encryption.key` | `port49d:port49d` 0400 | port49d's 32-byte sealing key |
| `/etc/port49/secrets/broker-encryption.key` | `port49-broker:port49-broker` 0400 | the broker's copy, the same 32 bytes |
| `/etc/port49/etcd/*-key.pem` | each process's own, 0400 | its etcd client key |
| `/etc/port49/broker/broker-key.pem` | `port49-broker:port49-broker` 0400 | the broker's TLS key |

The two encryption files hold one value and sit outside `/etc/port49/keys`, which a policy may name files from.

Make the sealing key once, on one port49d server. It is [`port49d key sealing`](https://blanketfish.github.io/port49/latest/reference/commands/#port49d-key-sealing):

```sh title="On the port49d server"
sudo port49d key sealing
```

On every other port49d and broker server, copy one of the two files over a private channel and import it. A second
`key sealing` would make a different key, and the hosts could not open each other's records:

```sh title="On the port49d server"
sudo cat /etc/port49/secrets/encryption.key | ssh host 'umask 077; cat > encryption.key'   # on the first host
ssh host 'sudo port49d key sealing --import encryption.key && shred -u encryption.key'
```

Then make the TACACS+ key. It encrypts the traffic between a device and port49d. A group of devices can
share one: the policy's `key_groups` say which devices use which key. On the port49d server, run [`port49d key device`](https://blanketfish.github.io/port49/latest/reference/commands/#port49d-key-device):

```sh title="On the port49d server"
sudo port49d key device example-v1     # the name the example policy's secret_ref uses
```

1. The command creates `/etc/port49/keys/example-v1`, the file the example policy's `secret_ref` points at.
2. It prints the path, never the key. Read the key from that file when you configure each device in the group.
3. To rotate, make a new file with a new name, such as `example-v2`, and add a policy line for it. Never
   overwrite a file that is still in use. The command refuses a name that exists.

To check, run this on the port49d server:

```sh title="On the port49d server"
sudo ls -l /etc/port49/secrets /etc/port49/keys
```

The listing shows the owners and modes of the table.

## 4. Configure

Copy the examples from `/usr/share/doc/port49-server/examples/config/` to `/etc/port49/` and edit them.
Name every etcd member's URL in each store block, never a load balancer or a VIP. Complete store blocks
are in `examples/stores/single-site/` and `multi-region/`. Then pick the sign-in backend.

**Your devices.** List them in `/etc/port49/inventory.yaml`, or take them from NetBox or Nautobot, now or later:
[First sync](https://blanketfish.github.io/port49/latest/operate/first-sync/) has the steps. List each device by
the address port49d sees. A NAT or a load balancer in front of this host that rewrites the device's address
breaks that: see [Requirements](https://blanketfish.github.io/port49/latest/reference/requirements/#device-source-address).

=== "OIDC"

    In `port49-broker.yaml`, add an `oidc` entry under `identity.humans` (keep the x509 entry and the
    `per_login_mfa` lines) and add `issuance:`. Register port49 at the provider first.
    [OIDC sign-in](https://blanketfish.github.io/port49/latest/admin/sign-in/oidc/) has the block.

=== "Client certificate (x509)"

    The shipped x509 entry under `identity.humans` trusts your client CA. If the CA has no OCSP responder (AD CS and step-ca
    often have none), set `certificate_status` to `crls:` before the first sign-in: the shipped setting
    refuses every certificate whose CA names no responder. Never set `disabled: true` outside a trial.
    [Client certificates](https://blanketfish.github.io/port49/latest/admin/sign-in/x509/) has the block.

=== "Directory password"

    Turn on `broker.directory` and add a `directory_password` verifier. A directory with a Kerberos bind
    needs its keytab at `/etc/port49/directory/svc-port49.keytab` (0600, owned by `port49-broker`) and
    `krb5.conf` beside it. Set the broker's site with `sudo systemctl edit port49-broker`:

    ```ini title="/etc/systemd/system/port49-broker.service.d/override.conf"
    [Service]
    Environment=PORT49_SITE=hq
    ```

    [Directory password](https://blanketfish.github.io/port49/latest/admin/sign-in/directory-password/) and
    [The directory](https://blanketfish.github.io/port49/latest/admin/directory/) have the blocks.

In `port49d.yaml`, set [`decision_log.local_usernames`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#decision_log-local_usernames) to name your devices' break-glass account, so that its logins are readable in the
[decision log](https://blanketfish.github.io/port49/latest/reference/decision-log/#usernames-port49d-doesnt-know):

```yaml title="/etc/port49/port49d.yaml"
decision_log: {local_usernames: [breakglass]}
```

`store-roles` in step 5 reads both files first and refuses a missing etcd identity, naming the key.

## 5. Apply port49's roles to etcd

[`port49d store-roles`](https://blanketfish.github.io/port49/latest/reference/commands/#port49d-store-roles) reads the two configs and prints the `etcdctl` commands that create port49's two roles and the
two users that hold them. Run them once per cluster as etcd's root (a directory with its own store prints two
sections). Do this on the port49d server, with a copy of both config files if the broker runs elsewhere. The last line it prints is a comment: until etcd authentication is enabled, the roles do nothing.

```sh title="On the port49d server"
port49d store-roles --config /etc/port49/port49d.yaml --broker-config /etc/port49/port49-broker.yaml > roles.sh
sh roles.sh        # with the ETCDCTL_* variables of step 2 set
```

To check, run `etcdctl role list`. It lists `port49_broker` and `port49_daemon`.

## 6. Make the issuing CA

Only when the broker issues certificates (OIDC and directory password do; x509 may). On one broker server, run [`port49-broker init-issuer`](https://blanketfish.github.io/port49/latest/reference/commands/#port49-broker-init-issuer):

```sh title="On the broker server"
sudo -u port49-broker port49-broker init-issuer
```

If the CA was lost later on, don't run this again. Restore the two files below from another broker or a
backup: certificates from the old CA don't work with a new one. Don't run [`port49-broker forget-issuer`](https://blanketfish.github.io/port49/latest/reference/commands/#port49-broker-forget-issuer)
either: it removes the store's record of the CA, and every certificate issued under it stops working.

Every other broker on the same etcd must hold the same CA, or it refuses to start. Copy
`issuing-ca.pem` and `issuing-ca.key` from `/var/lib/port49-broker/` to each other broker server, keeping them private:

```sh title="On the broker server"
install -o port49-broker -g port49-broker -m 0600 issuing-ca.pem issuing-ca.key /var/lib/port49-broker/
```

To check, run `sudo journalctl -u port49-broker -b` after step 8. The `issuing as ... (sha256:...)` line
has the same fingerprint on every broker.

## 7. Create the enrollment store

Only for directory password sign-in. Run it once, by hand, on one broker server before the first start ([`port49-broker init-enrollments`](https://blanketfish.github.io/port49/latest/reference/commands/#port49-broker-init-enrollments)):

```sh title="On the broker server"
sudo -u port49-broker port49-broker init-enrollments
```

Success prints `created the enrollment store; password sign-in is on`. A broker that is already running
finds the store within 30 seconds, and until then its sign-ins answer `enrollment_store_lost`.

!!! warning "Run this once, by hand. Never in the broker's unit."
    Do not put it in `ExecStartPre=`.

    1. It refuses when a store already exists, so every restart after the first would fail and the broker
       would never start again.
    2. A lost store would be hidden. A unit that creates the store would make an empty one, and every
       enrolled person would lose their authenticator. Without it, the broker says `enrollment_store_lost`
       and you restore with `port49 directory import`.

## 8. Start

On each port49d and broker server, check both configs first with [`port49d check-config`](https://blanketfish.github.io/port49/latest/reference/commands/#port49d-check-config) and [`port49-broker check-config`](https://blanketfish.github.io/port49/latest/reference/commands/#port49-broker-check-config). The check reads no secret and does not wait for etcd:

```sh title="On the port49d and broker servers"
sudo -u port49d port49d check-config
sudo -u port49-broker port49-broker check-config
```

Each ends `0 refusals, N not checked; the offline checks pass`. What it checks and what it leaves is in the
[configuration reference](https://blanketfish.github.io/port49/latest/reference/config/port49d/#checking-a-config-before-a-restart).
Then start, on the same servers:

```sh title="On the port49d and broker servers"
sudo systemctl enable --now port49d port49-broker
```

To check, run this on the same servers ([`healthcheck`](https://blanketfish.github.io/port49/latest/reference/commands/#port49d-healthcheck)):

```sh title="On the port49d and broker servers"
port49d healthcheck --ready && port49-broker healthcheck --ready
journalctl -u port49d -b | grep 'at or above the floor'
```

Both healthchecks exit 0. The port49d line names every etcd member and the floor (3.4.24, 3.5.8 or 3.6).
If a unit does not start, see [Troubleshoot systemd](https://blanketfish.github.io/port49/latest/operate/systemd/troubleshoot/).

## 9. Set up admin access

Until you do, every admin command (`port49 revoke`, `port49 directory ...`) is refused. Only the offline revoke
still works, with every broker stopped: [Break-glass](https://blanketfish.github.io/port49/latest/admin/revocation/#break-glass) has the commands. Each
admin needs a security key, so do this before you need it.

1. The broker's side is already done. The server package carries Yubico's certificates at
   `/usr/share/port49/yubico-piv-attestation-roots.pem`, and the shipped `port49-broker.yaml` names that file under
   `broker.identity.per_login_mfa.hardware_key_touch.attestation_roots_file`. They are how the broker checks that an
   admin's key is a genuine YubiKey. From the tarball, run
   `sudo install -D -o root -g root -m 0644 share/port49/yubico-piv-attestation-roots.pem /usr/share/port49/yubico-piv-attestation-roots.pem`
   from the unpacked folder. The file must be owned by root and not writable by anyone else, or the broker
   refuses to read it. `sudo -u port49-broker port49-broker check-config` warns if the file is missing or unusable.
2. Grant the `revoke_others` and `lift_revocations` rights to your admins in the policy.
3. On an admin's workstation, log in with the security key and run the harmless check below. It asks for a
   touch. Look for the answer `no such revocation is in force`:

    ```sh title="On your workstation"
    port49 login
    port49 revoke --lift --principal user:nobody@example.com
    ```

[Admin access](https://blanketfish.github.io/port49/latest/admin/admin-access/) has the policy lines, and how to
add other makers' certificates.

## 10. Enable the backups

Run this on each host of the kind named. The unit files are in
`/usr/share/doc/port49-server/examples/systemd/`.

On every etcd server, as root. It needs etcd's root client certificate, so put its paths in a drop-in. A
drop-in is a file, so no editor opens:

```sh title="On an etcd server"
cd /usr/share/doc/port49-server/examples/systemd
install -m 0644 port49-etcd-snapshot.service port49-etcd-snapshot.timer /etc/systemd/system/
mkdir -p /etc/systemd/system/port49-etcd-snapshot.service.d
tee /etc/systemd/system/port49-etcd-snapshot.service.d/etcd.conf >/dev/null <<'EOF'
[Service]
Environment=ETCDCTL_ENDPOINTS=https://etcd-1.example.com:2379
Environment=ETCDCTL_CACERT=/etc/etcd/pki/ca.pem
Environment=ETCDCTL_CERT=<root-client.pem>
Environment=ETCDCTL_KEY=<root-client-key.pem>
EOF
systemctl daemon-reload
systemctl start port49-etcd-snapshot.service
ls -l /var/backups/port49/
systemctl enable --now port49-etcd-snapshot.timer
```

`ls` shows one `etcd-<date>.db` file, mode 0600. The timer runs hourly and each run replaces that day's file, so
you keep one file per day for 14 days.

On every broker server that serves directory password sign-in, as root:

```sh title="On the broker server"
cd /usr/share/doc/port49-server/examples/systemd
install -m 0644 port49-enrollments-export.service port49-enrollments-export.timer /etc/systemd/system/
systemctl daemon-reload
systemctl start port49-enrollments-export.service
ls -l /var/backups/port49-broker/
systemctl enable --now port49-enrollments-export.timer
```

`ls` shows one `enrollments-<date>.json` file. To check both kinds of server, run this on each etcd server and each broker server:

```sh title="On an etcd server"
systemctl list-timers 'port49-*'
```

Each timer shows a next run. [Backup and restore](https://blanketfish.github.io/port49/latest/operate/backup-and-restore/)
says what else to keep.

## 11. First device and first login

Add the device to `/etc/port49/inventory.yaml`. If your devices are in NetBox or Nautobot, do
[First sync](https://blanketfish.github.io/port49/latest/operate/first-sync/) instead. Then log
in as a person ([Log in](https://blanketfish.github.io/port49/latest/use/login/)). To check, run this on your workstation:

```sh title="On your workstation"
port49 ssh <device> -- show version
```

The command prints the device's output, and the decision log holds a `redeem` record with
`verdict: permit`.

## Optional steps

- Devices from NetBox or Nautobot: [First sync](https://blanketfish.github.io/port49/latest/operate/first-sync/).
- TACACS+ over TLS on port 300: [TLS](https://blanketfish.github.io/port49/latest/operate/tls/).
- Alerts and scraping: [Monitoring](https://blanketfish.github.io/port49/latest/operate/monitoring/).
- Several regions: [Stores](https://blanketfish.github.io/port49/latest/operate/stores/#several-regions).
- The sealing key through `LoadCredential=`: [Secrets](https://blanketfish.github.io/port49/latest/operate/secrets/).

A distribution with no `.deb` or `.rpm` can unpack the release `.tar.gz`. It holds the same files the package
installs, and `.goreleaser.yaml` lists where each goes. Development work uses `make build`, not this page.
<!-- --8<-- [end:install] -->

Adding a device key version, and the order that avoids a crash-loop: [Key rotation](https://blanketfish.github.io/port49/latest/admin/key-rotation/#device-keys).

Rotating the `encryption:` key: [Key rotation](https://blanketfish.github.io/port49/latest/admin/key-rotation/).

Break-glass revoke ([`port49-broker revoke`](https://blanketfish.github.io/port49/latest/reference/commands/#port49-broker-revoke)) with every broker down ([Revoking access](https://blanketfish.github.io/port49/latest/admin/revocation/)),
on each broker server, as the broker's user:

```sh title="On the broker server"
sudo systemctl stop port49-broker         # on every broker host
sudo -u port49-broker port49-broker revoke --offline --principal user:bob@example.com
sudo systemctl start port49-broker
```

What the backup units do: [Backup and restore](https://blanketfish.github.io/port49/latest/operate/backup-and-restore/).

TACACS+ over TLS on port 300: [TLS](https://blanketfish.github.io/port49/latest/operate/tls/).

`LoadCredential=` for the encryption key: [Secrets](https://blanketfish.github.io/port49/latest/operate/secrets/).

<!-- --8<-- [start:upgrade] -->
Read the [release notes](https://github.com/blanketfish/port49/releases) and
[Versions and upgrades](https://blanketfish.github.io/port49/latest/operate/versions/) first. They say whether
the release changes the roles, the config or the sealing key.

## 1. Upgrade the package on one host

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
runs the old version. Run this on the inventory sync server ([`port49-inventory check-config`](https://blanketfish.github.io/port49/latest/reference/commands/#port49-inventory-check-config), [`healthcheck`](https://blanketfish.github.io/port49/latest/reference/commands/#port49-inventory-healthcheck)):

```sh title="On the inventory sync server"
systemctl is-enabled port49-inventory          # "enabled" means this host runs it
sudo -u port49-inventory port49-inventory check-config
sudo systemctl restart port49-inventory
port49-inventory --version
port49-inventory healthcheck --ready
```

The check ends `the offline checks pass`, the version is the new one, and the healthcheck exits 0. Logins go
on while the service restarts: port49d and the broker keep the devices they have.

## 2. Re-apply the roles when the release notes say so

Run `port49d store-roles` as in the install and run its output as etcd's root. port49d does not apply
roles for you. It refuses to start for some missing grants and names `port49d store-roles` in the line, for
example `the daemon's role cannot read meta/witness`. It does not check every grant, so do not wait for a
refusal.

## 3. Replace one group of servers at a time

Two groups that upgrade independently are two hosts, each with its own `listen`, `metrics_listen` and spool
directory. A second unit beside the first on one host needs its own three. Start the new group beside the
old, check it as in step 1, then stop the old one. Upgrade one host at a time within a group.

## 4. Change the policy or the inventory

Do this as a change of its own, not together with an upgrade. Edit `/etc/port49/policy.yaml` or
`/etc/port49/inventory.yaml` on every port49d and broker server, then run this on each:

```sh title="On the port49d and broker servers"
sudo systemctl reload port49d port49-broker
```

This restarts nothing. Both also read a changed file by themselves within seconds. To see
whether the policy is in force, look for its hash in the log, on each port49d and broker server:

```sh title="On the port49d and broker servers"
sha256sum /etc/port49/policy.yaml
for unit in port49d port49-broker; do
  sudo journalctl -u "$unit" -b | grep -E 'policy (and inventory )?reload|is the policy in force again' | tail -n 1
done
```

It prints one line for each process. `reloaded`, `in force again` or `unchanged ... in force` with that hash
means that it is. `refused` gives the reason. After a refusal,
the policy before it stays in force, logins go on, and the alert
[port49_policy_file_refused](https://blanketfish.github.io/port49/latest/reference/alerts/#port49_policy_file_refused)
fires after 5 minutes. For an inventory, look for `inventory reload` instead. Fix the file and reload again.
Don't restart port49d to push it through: at a start it doesn't compare the file with the one before, so it
can lock out every device that the file leaves out.

If your devices come from NetBox or Nautobot, the inventory file is not used: change the device there.
<!-- --8<-- [end:upgrade] -->

<!-- --8<-- [start:troubleshoot] -->
## port49d or the broker will not start

Commands in this section run on the port49d or broker server that fails.

1. To see why, read its log: `journalctl -u port49d -b`, or `journalctl -u port49-broker -b` for the broker.
   The error names the file, setting or key that is wrong.
2. Fix it. You do not need to restart the unit: it sets no start limit, so a failed start is tried again every
   ten seconds (`Restart=on-failure`, `RestartSec=10s`). A port49d whose etcd is down at boot comes back on its
   own when etcd does. journald rate-limits a repeated line.

!!! tip "See every problem at once"
    `sudo -u port49d port49d check-config` (and `sudo -u port49-broker port49-broker check-config`) lists every
    refusal in one run. It does not need etcd and does not touch the running service, so run it before you
    restart.

## When it will not start

| Refusal | The line | Where | Fix |
|---|---|---|---|
| A secret file missing or unreadable | `config: encryption.current.secret_ref (id "e1") file:/etc/port49/secrets/encryption.key: lstat ...` (missing) or `open ...` (unreadable); a key file: `config: keys.k version 1 secret_ref file:...: ...` | `journalctl -u port49d -b` | restore it from backup, owned and moded as the table in the install steps. For `encryption.key`, a copy from another port49 host on the same store works too, and every such host needs the same key. Make a new one only for a new installation: it cannot read what port49 has already stored |
| port49d refuses a key file because a directory above it is writable by a group or others | `...is mode drwxrwxr-x, writable by others than its owner; whoever can write it decides who gets access - chmod go-w it ...` | same | `chmod go-w` the directory the line names, or an ancestor of it |
| A key readable by a group the service is not in | `...is group-readable by gid N, which this process is not in (gid M); members of that group could read the secret too - chgrp it to the service's group ...` | same | `chgrp port49d` (or `port49-broker`) the file the line names. `chmod 0600` only if the service's user owns it: on the shipped `root:port49d 0440` file it leaves the key readable by root alone. A group such as Debian's `ssl-cert` is refused |
| A secret file's POSIX ACL names someone else | `...carries the ACL entry user:N:r--, a user that is neither this process's (uid M) nor root; it could read the secret too - remove it with setfacl -x u:N on the file (setfacl -b clears every extended entry)` | same | run the `setfacl` the line prints (`-x u:N` or `g:N` for a named entry; `-m g::-` or `-m o::-` for a base one) on the file it names, or `setfacl -b` it. port49d reads the ACL, not the mode's group bits (which are the ACL mask): a file with `group::---` and only port49d named is accepted |
| The issuing CA differs from the store's | `issuance: this broker's issuing CA (...) is not the one the store records (...)` | `journalctl -u port49-broker -b` | copy `issuing-ca.pem` and `.key` from a broker that holds it |
| Two brokers wrote the issuer record at once | `issuance: the store's issuing CA record kept changing under this start; start again` | `journalctl -u port49-broker -b` | start it again |
| A broker missed a CA rotation | `issuance: this broker's issuing CA (...) is behind a promotion: the store records ..., promoted from it by <broker> at <time>. Copy issuing-ca.pem, issuing-ca.key and issuing-ca-previous.pem from that broker into broker.state_dir, then start` | `journalctl -u port49-broker -b` | copy the three files from the broker the line names into `/var/lib/port49-broker/`, owned by the broker's user and mode 0600, then start it. Never run `init-issuer` or `forget-issuer` for this: [Key rotation](https://blanketfish.github.io/port49/latest/admin/key-rotation/#the-issuing-ca) |
| etcd below the floor | `etcd at <url> is version <v>, below the floor port49 needs (3.4.24, 3.5.8 or 3.6): ...` | `journalctl -u port49d -b` | upgrade the member |
| etcd unreachable at boot | a store refusal after `start_timeout` (30 s unless you set it), then the unit restarts | `journalctl -u port49d -b` | nothing: it retries every ten seconds; start etcd |
| port49-broker will not start: `state_dir` points outside `StateDirectory=`, or someone chowned it | `broker.state_dir <dir> cannot be written by this process (uid N): permission denied; the broker keeps its revocations and its certificate authority key there and cannot run without writing them: as root, run chown N:G <dir> and chmod 0700 <dir>` | `journalctl -u port49-broker -b` | chown the directory the line names, for example `sudo chown port49-broker: <dir> && sudo chmod 0700 <dir>`, or point `state_dir` back at `/var/lib/port49-broker`. A `read-only file system` line means the unit's sandbox (`ProtectSystem`) makes that path read-only: keep `state_dir` inside `StateDirectory=`. `port49-broker check-config` as the service user shows an ownership fault; a sandbox fault shows only under the unit |
| A key file is missing after a restart | `lstat ...: no such file` | `journalctl -u port49d -b` | restore the file under `/etc/port49/keys`, or take the policy line that names it out |

## port49-inventory or a backup timer fails

| You see | Look at | Cause and action |
|---|---|---|
| `port49-inventory healthcheck --ready` does not exit 0 | `journalctl -u port49-inventory -b` | It has no devices yet, because no sync has worked. The log says why, and the service tries again after 5 minutes. On a running install, logins go on. On a new one, port49d and the broker wait for it. |
| port49-inventory says it can't open its saved inventory | `journalctl -u port49-inventory -b` | Follow [If port49-inventory doesn't start](https://blanketfish.github.io/port49/latest/operate/inventory-keys/#service-does-not-start). Logins go on. |
| A backup timer's last run failed (`systemctl list-timers 'port49-*'`, `systemctl status port49-etcd-snapshot.service`) | `journalctl -u port49-etcd-snapshot.service` or `-u port49-enrollments-export.service` | The log has the command's own error: usually etcd's root certificate in the drop-in, or a full `/var/backups`. Fix it and run the service once by hand with `systemctl start`. |

## When an admin command is refused

| You see | Cause | Fix |
|---|---|---|
| `port49 <cmd>: admin operations need a press of your security key, and <reason>; nothing was sent`; exit 1 | The session key is not on a security key (TPM, Secure Enclave, file) | log in with a session key on the security key |
| `port49 <cmd>: the broker refused the touch: the touch slot's attestation does not verify: ...` | The attestation does not chain | copy `/usr/share/port49/yubico-piv-attestation-roots.pem` (a package upgrade replaces it) to `/etc/port49/broker/attestation-roots.pem`, add the missing root or intermediate to the copy, set `attestation_roots_file` to the copy, then `sudo systemctl restart port49-broker` (a reload reads only the path the broker started with; once the copy is the configured path, `reload` picks up later edits to it) |
| `port49 <cmd>: no attestation roots are loaded: ...; no admin call can run on this broker until its operator fixes attestation_roots_file ...` | The roots file is missing or unreadable (a tarball install that skipped `share/port49/`, or a path you changed) | put the file where `attestation_roots_file` says, then `sudo systemctl reload port49-broker`; if you changed that setting, `sudo systemctl restart port49-broker` instead |
| `hwkey: no touch within 15s; touch the key when it blinks and try again` | No touch in time | run it again |
| `port49 login --oidc` cannot sign in | Your certificate expired and the identity provider is down | another on-call admin revokes; break-glass only if none can |
| `503 store_unavailable` | The store is down | `revoke --offline` once the store is back but the brokers are not |

A provider outage alone changes nothing: your port49 certificate is still valid, so revoke as usual. The
words every refusal prints are in the [3am index](https://blanketfish.github.io/port49/latest/operate/troubleshooting/).
<!-- --8<-- [end:troubleshoot] -->

## More

- [Install overview](https://blanketfish.github.io/port49/latest/operate/deploy/)
- [Admin access](https://blanketfish.github.io/port49/latest/admin/admin-access/)
- [Deployment design](https://blanketfish.github.io/port49/latest/contributing/deployment-design/): why the
  units are hardened the way they are, and the smoke test

`make systemd-smoke` installs the package under systemd in a container and drives it. The smokes run in CI
(`.github/workflows/systemd.yml`). Locally they refuse to start on a host with a TPM or a security key
(`/dev/tpm0`, `/dev/tpmrm0`, a Yubico device on the USB bus), because the container holds `CAP_SYS_ADMIN`
and is not an isolation boundary.
