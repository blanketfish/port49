# port49 on systemd

port49 runs as two systemd units, `port49d` and `port49-broker`, on your own etcd. A third one, `port49-inventory`, is optional. The `port49-server`
package installs them.

<!-- --8<-- [start:install] -->
This page installs port49 on Linux hosts from the `.deb` or `.rpm` package. At the end `port49d` (the TACACS+ server) and
`port49-broker` (the program that signs people in) run on your own etcd, and both report healthy. Have your
[certificates ready](https://blanketfish.github.io/port49/latest/install/#the-certificates) first.

Before you start, read [Before you start](https://blanketfish.github.io/port49/latest/install/). It lists the servers, the
certificates and the choices you need. The package installs three units. None is enabled or started until you do it.

| Unit | Runs as | Does |
|---|---|---|
| `port49d.service` | `port49d` | TACACS+ on 49 (and, if you turn it on, TACACS+ over TLS on 300) |
| `port49-broker.service` | `port49-broker` | the login broker on 8443, the issuing CA, the directory |
| `port49-inventory.service` | `port49-inventory` | optional: reads your devices from NetBox or Nautobot |

The steps are the same, in the same order, as in the [containers](https://blanketfish.github.io/port49/latest/install/containers/)
and [Helm](https://blanketfish.github.io/port49/latest/install/helm/) guides.

## 1. Get the software

The package holds the programs, the three units, the users that run them and the example files for etcd. Do this on every `port49d`, broker and etcd server. The commands below are titled for the first two; run the same ones on each etcd server. An etcd server uses only the example files: its port49 units stay off.

1. Download the `.deb` or `.rpm` from the [GitHub release](https://github.com/blanketfish/port49/releases).
2. Check that the release workflow built it. This needs the `gh` CLI, logged in.
3. Install it.

```sh title="On the port49d and broker servers"
gh attestation verify port49-server_<version>_amd64.deb --repo blanketfish/port49
sudo apt install ./port49-server_<version>_amd64.deb      # or the .rpm, with your rpm tool
```

**You should see:** `Verification succeeded`. To check the install, run this on the same servers:

```sh title="On the port49d and broker servers"
systemctl list-unit-files 'port49*'
id port49d && id port49-broker && id port49-inventory
```

**You should see:** all three units `disabled`, and `id` printing the three users.

## 2. Set up etcd

etcd is the database port49 keeps its records in: revocations, people's second factors and open sessions. port49 needs its
own etcd cluster of three members, with the binary at `/usr/local/bin/etcd`. [Requirements](https://blanketfish.github.io/port49/latest/reference/requirements/#etcd) names the oldest version port49 accepts. The example files here are for etcd 3.6.15 or later, so download that from [etcd's releases](https://github.com/etcd-io/etcd/releases). Do all of this on each etcd server.

Unpack the archive and install the three programs in it. `etcd` is the server, `etcdctl` is what step 5 and the snapshot timer run, and `etcdutl` is what a [restore](https://blanketfish.github.io/port49/latest/operate/servers/restore/) runs:

```sh title="On an etcd server"
tar -xzf etcd-v3.6.15-linux-amd64.tar.gz
sudo install -m 0755 etcd-v3.6.15-linux-amd64/etcd etcd-v3.6.15-linux-amd64/etcdctl etcd-v3.6.15-linux-amd64/etcdutl /usr/local/bin/
```

!!! info "etcd's disk"
    etcd waits for the disk to confirm each write. That wait (etcd calls it WAL fsync p99) must stay under 10 ms. Use
    datacenter NVMe or a cloud SSD volume. A slow disk makes logins fail in bursts. See
    [Requirements](https://blanketfish.github.io/port49/latest/reference/requirements/#etcd-disk).

The example files are in `/usr/share/doc/port49-server/examples/systemd/` (`deploy/systemd/examples/` in a checkout).

1. Create etcd's user and directories:

    ```sh title="On an etcd server"
    cd /usr/share/doc/port49-server/examples/systemd
    sudo install -m 0644 sysusers-etcd.conf /usr/lib/sysusers.d/etcd.conf
    sudo install -m 0644 tmpfiles-etcd.conf /usr/lib/tmpfiles.d/port49-etcd.conf
    sudo systemd-sysusers etcd.conf && sudo systemd-tmpfiles --create port49-etcd.conf
    ```

    This makes `/var/lib/etcd` (0700) and `/etc/etcd/pki`.
2. Install the unit and this member's file. Use `etcd-2.yaml` on the second host, and so on:

    ```sh title="On an etcd server"
    sudo install -m 0644 etcd@.service /etc/systemd/system/
    sudo install -m 0644 etcd-1.yaml /etc/etcd/
    ```
3. Edit the member file for your host names. The examples turn on TLS, client-certificate login, compaction every 10 minutes
   and an 8 GiB size limit.
4. Put this member's certificates in `/etc/etcd/pki/`: etcd's CA as `ca.pem` (the openssl example in
   [Before you start](https://blanketfish.github.io/port49/latest/install/#the-certificates) calls it `etcd-ca.pem`, so rename it), `etcd-1.pem` and `etcd-1-key.pem`. etcd runs as the user `etcd`,
   so give the key `etcd:etcd` and mode 0400, and the certificates mode 0644.
5. Start the member:

    ```sh title="On an etcd server"
    sudo systemctl enable --now etcd@etcd-1       # etcd-2, etcd-3 on the others
    ```

To check, put etcd's `root` client certificate and key on one etcd server, in a folder only root can read, and run this there as root. Step 5 uses the same `ETCDCTL_*` variables again, and so does the snapshot timer in [Turn on backups](https://blanketfish.github.io/port49/latest/install/backups/):

```sh title="On an etcd server"
export ETCDCTL_ENDPOINTS=https://etcd-1.example.com:2379 ETCDCTL_CACERT=/etc/etcd/pki/ca.pem \
       ETCDCTL_CERT=<root-client.pem> ETCDCTL_KEY=<root-client-key.pem>
etcdctl endpoint health --cluster
```

**You should see:** three lines, each saying `is healthy`.

## 3. Make the secrets

Every secret is a file. No secret goes into a config file, an environment variable or a unit. Here is each file, what it is for, and
where it comes from:

| File | Owner and mode | What it is for | Where it comes from |
|---|---|---|---|
| `/etc/port49/keys/<name>` | `root:port49d` 0440 | the TACACS+ key: the shared secret that encrypts traffic between a device and `port49d`. You type it into each device. | `sudo port49d key device <name>` |
| `/etc/port49/secrets/encryption.key` | `port49d:port49d` 0400 | `port49d`'s sealing key: 32 bytes that encrypt what port49 stores in etcd | `sudo port49d key sealing` |
| `/etc/port49/secrets/broker-encryption.key` | `port49-broker:port49-broker` 0400 | the broker's copy of the same 32 bytes | the same command, which writes both files |
| `/etc/port49/etcd/ca.pem` | `root:root` 0644 | etcd's CA, so `port49d` and the broker trust etcd | your CA |
| `/etc/port49/etcd/port49d.pem` and `port49d-key.pem` | the key 0400, its process's own | `port49d`'s login to etcd | etcd's CA, common name `port49d` |
| `/etc/port49/etcd/port49-broker.pem` and `port49-broker-key.pem` | the key 0400, its process's own | the broker's login to etcd | etcd's CA, common name `port49-broker` |
| `/etc/port49/broker/broker.pem` and `broker-key.pem` | the key `port49-broker:port49-broker` 0400 | the broker's TLS certificate, which people's computers check | a CA your people's computers trust. Never etcd's CA. |
| `/etc/port49/broker/client-ca.pem` | `root:root` 0644 | the CA that issued your people's certificates. Skip it if nobody signs in with a certificate (step 4 says how to choose). | your client CA |

The two encryption files hold one value and sit outside `/etc/port49/keys`, which a policy may name files from.

With two brokers, give both one name: DNS with both addresses, or a TCP load balancer. Put that name in both brokers' certificates, in `broker:` of
every person's [client config](https://blanketfish.github.io/port49/latest/install/your-client/), and in the provider's logout URL. Any broker serves any person, because the sessions are in etcd.

1. Make the sealing key once, on one `port49d` and broker server ([`port49d key sealing`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-key-sealing)):

    ```sh title="On the port49d server"
    sudo port49d key sealing
    ```

    !!! warning "Keep a copy of `encryption.key` offline, before you go on"
        Everything port49 stores in etcd is sealed with this key, and every etcd snapshot too. If you lose it on all your port49d and broker
        servers, no snapshot can be read, and nobody can make the key again. Put a copy with your other secrets, in a secrets manager or on
        offline storage. Never keep it beside the snapshots: whoever has both can read them.
2. On every other `port49d` and broker server, copy one of the two files over a private channel and import it. A second
   `key sealing` would make a different key, and the hosts could not open each other's records. The command writes both files
   on every host, and a broker-only host uses only `broker-encryption.key`:

    ```sh title="On the port49d server"
    sudo cat /etc/port49/secrets/encryption.key | ssh host 'umask 077; cat > encryption.key'   # on the first host
    ssh -t host 'sudo port49d key sealing --import encryption.key && shred -u encryption.key'
    ```
3. Make the TACACS+ key. A group of devices can share one: the policy's `key_groups` say which devices use which. Run
   [`port49d key device`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-key-device). `example-v1` is the name the example policy's `secret_ref` uses:

    ```sh title="On the port49d server"
    sudo port49d key device example-v1
    ```

    The command creates `/etc/port49/keys/example-v1` and prints its path, never the key. To rotate, make a new file with a new name, such as `example-v2`, and add a policy line for
    it. Never overwrite a file that is in use. The command refuses a name that exists.

    With more than one `port49d` host, every one needs the same file under the same name, owned by `root:port49d` with mode 0440. The broker doesn't use it. Copy it from the first host over a private channel:

    ```sh title="On the port49d server"
    sudo cat /etc/port49/keys/example-v1 | ssh host 'umask 077; cat > example-v1'     # on the first host
    ssh -t host 'sudo install -o root -g port49d -m 0440 example-v1 /etc/port49/keys/example-v1 && shred -u example-v1'
    ```
4. Read the key that you type into each device. Every device in the group gets the same one.

    !!! warning "The key shows on your screen"
        Do this where nobody can see the screen, and clear the terminal afterwards.

    Then run:

    ```sh title="On the port49d server"
    sudo cat /etc/port49/keys/example-v1
    ```
5. Put the certificates and keys from the table in place, with the owners and modes shown. You made them on your CA machine ([Before you start](https://blanketfish.github.io/port49/latest/install/#the-certificates)), so copy them to each server first
   over a private channel, to a folder only you can read. Then run this on each server from that folder. A server that runs only the broker needs only the broker's lines:

    ```sh title="On the port49d and broker servers"
    sudo install -m 0644 etcd-ca.pem /etc/port49/etcd/ca.pem
    sudo install -m 0644 port49d.pem /etc/port49/etcd/port49d.pem
    sudo install -o port49d -g port49d -m 0400 port49d-key.pem /etc/port49/etcd/port49d-key.pem
    sudo install -m 0644 port49-broker.pem /etc/port49/etcd/port49-broker.pem
    sudo install -o port49-broker -g port49-broker -m 0400 port49-broker-key.pem /etc/port49/etcd/port49-broker-key.pem
    sudo install -m 0644 broker.pem /etc/port49/broker/broker.pem
    sudo install -o port49-broker -g port49-broker -m 0400 broker-key.pem /etc/port49/broker/broker-key.pem
    sudo install -m 0644 client-ca.pem /etc/port49/broker/client-ca.pem      # only if people sign in with a certificate
    ```

To check, run this on the port49d server:

```sh title="On the port49d server"
sudo ls -l /etc/port49/secrets /etc/port49/keys /etc/port49/etcd /etc/port49/broker
```

**You should see:** the files of the table, with its owners and modes.

## 4. Write the config

The config files tell `port49d` and the broker where etcd is, which devices exist and what people may do. Do this on every
`port49d` and broker server.

1. Copy the examples from `/usr/share/doc/port49-server/examples/config/` to `/etc/port49/`: `port49d.yaml`,
   `port49-broker.yaml`, `policy.yaml` and `inventory.yaml`. The example policy is a starting point. You write your own in a later Install step.
2. In both config files, list every etcd member's URL under `stores` ([`stores.directory.etcd.endpoints`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#stores-directory-etcd-endpoints)). Never use a load balancer or a VIP. Complete store blocks are in
   `examples/stores/single-site/` and `multi-region/`.
3. In `/etc/port49/policy.yaml`, replace the network `192.0.2.0/24` in [`key_groups`](https://blanketfish.github.io/port49/latest/reference/config/policy/#key_groups-match-cidr) with the one your devices connect from. Leave `devices: []` in
   `/etc/port49/inventory.yaml` as it is: each device is added at its own step. Until then `check-config` and the start print a warning that the file lists no devices, and the start says `0 devices admitted`. That is right. People can still sign in. The address that `port49d` sees must be the device's own,
   so a NAT or load balancer that rewrites it breaks logins ([Requirements](https://blanketfish.github.io/port49/latest/reference/requirements/#device-source-address)).
   If your devices are in NetBox or Nautobot, you set up the sync after the install, with [Tell port49 about your devices](https://blanketfish.github.io/port49/latest/install/devices/netbox-nautobot/).
4. In `port49d.yaml`, set [`decision_log.local_usernames`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#decision_log-local_usernames) to the name of your devices' break-glass account. That is the local account that works when port49 can't answer. Then its logins are readable in the
   [decision log](https://blanketfish.github.io/port49/latest/reference/decision-log/#usernames-port49d-doesnt-know):

    ```yaml title="/etc/port49/port49d.yaml"
    decision_log: {local_usernames: [breakglass]}
    ```
5. Choose how people sign in, as the next part says.

### How people sign in

Pick the way your people sign in, and set it up in `/etc/port49/port49-broker.yaml` now: a broker with the wrong choice won't start, and step 7
needs it. The provider's own side is on the page for each choice.

**Client certificates only.** Keep the file as shipped. Its `x509` line trusts the CA in `client-ca.pem` from step 3. See [Client certificates](https://blanketfish.github.io/port49/latest/install/sign-in/client-certificate/).

**OIDC only.** In `/etc/port49/port49-broker.yaml`:

1. Replace the whole `humans:` list with the one below. The `x509` line goes with it.
2. Add `issuance: {}`.
3. Delete the `certificate_status` line, which only certificates use.
4. Keep the `per_login_mfa:` lines.

You don't need `client-ca.pem`. The [OIDC page](https://blanketfish.github.io/port49/latest/install/sign-in/oidc/) has the provider's side.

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

The keys:

- [`issuer`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-issuer): your provider's issuer address
- [`client_id`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-client_id): a name you will register at the provider
- [`principal_claim`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-principal_claim): the token claim that names the person. Its value must be `name@domain`, with the domain in `principal_domains`. With Keycloak, use `email`: its `preferred_username` is a bare name, which every sign-in is refused for ([the OIDC page](https://blanketfish.github.io/port49/latest/install/sign-in/oidc/#what-a-provider-may-name)). For Microsoft Entra ID, use `preferred_username` ([why](https://blanketfish.github.io/port49/latest/install/sign-in/oidc/#set-it-up)).
- [`principal_domains`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-humans-principal_domains): the domains whose people may sign in

**Directory password only.** In `/etc/port49/port49-broker.yaml`:

1. Replace the whole `humans:` list with the one below.
2. Add [`issuance: {}`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#broker-identity-issuance-certificate_lifetime).
3. Delete the `certificate_status` line.
4. Add the `broker.directory` block from [Groups from your directory](https://blanketfish.github.io/port49/latest/install/sign-in/groups/).
5. The directory supplies usernames, so delete `username:` from every subject in `policy.yaml`.

You don't need `client-ca.pem` either. See [Directory password](https://blanketfish.github.io/port49/latest/install/sign-in/directory-password/).

```yaml title="/etc/port49/port49-broker.yaml"
broker:
  identity:
    humans:
      - type: directory_password
        second_factor: totp
        principal_domains: ["example.com"]
    issuance: {}
```

**More than one.** Keep one entry for each way under `humans:`. While the `x509` entry stays, so do `client-ca.pem` and `certificate_status`.

!!! warning "Before the first certificate sign-in"
    If your client CA has no OCSP responder (AD CS and step-ca often have none), set `certificate_status` to `crls:` first.
    The shipped setting refuses every certificate whose CA names no responder. Never set `disabled: true` outside a trial.
    See [Client certificates](https://blanketfish.github.io/port49/latest/install/sign-in/client-certificate/).

To check, run [`check-config`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-check-config) in step 6.

## 5. Give port49 its etcd roles

etcd decides who may read and write what with roles. port49 needs two. You make the commands that create them on a port49d server,
and run them as etcd's root on an etcd server.

- The broker's role can read and write every port49 key.
- The daemon's role can write only what a login needs. It can read the revocation marks but not write them, so a stolen
  `port49d` credential cannot lift a revocation.
- Until etcd's authentication is on, the roles do nothing, and `port49d` refuses to start. The fourth point below turns it on. `roles.sh` doesn't: its last lines are a comment.

1. Make the commands. [`port49d store-roles`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-store-roles) reads both configs and prints `etcdctl` commands. It changes nothing itself:

    ```sh title="On the port49d server"
    port49d store-roles --config /etc/port49/port49d.yaml --broker-config /etc/port49/port49-broker.yaml > roles.sh
    ```
2. Read `roles.sh`. The port49d server has no `etcdctl` and no etcd root certificate, so copy the file to an etcd server:

    ```sh title="On the port49d server"
    scp roles.sh <etcd-server>:
    ```
3. Run it once per etcd cluster, on an etcd server, as etcd's root, with the `ETCDCTL_*` variables of step 2 set. A directory with its own session store prints two sections, one for each cluster:

    ```sh title="On an etcd server"
    sh roles.sh
    ```
4. Turn etcd's authentication on, once per cluster, with the same variables. The user `root` has no password: etcd knows it by its
   certificate, so you keep signing in with the `root` certificate:

    ```sh title="On an etcd server"
    etcdctl user add root --no-password
    etcdctl user grant-role root root
    etcdctl auth enable
    ```

If `roles.sh` printed an error and no commands, see [`store-roles` refuses](https://blanketfish.github.io/port49/latest/fix/wont-start-systemd/#store-roles-refuses-and-prints-no-commands).

To check, run these with the same variables:

```sh title="On an etcd server"
etcdctl role list
etcdctl auth status
```

**You should see:** `port49_broker` and `port49_daemon`, then `Authentication Status: true`.

## 6. Start port49

Starting turns on `port49d` and the broker. Check the configs first, so a mistake shows up before a restart loop.

1. Check both configs with [`port49d check-config`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-check-config) and [`port49-broker check-config`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-check-config). The check reads no secret and does not wait for etcd. What it checks is in the
   [configuration reference](https://blanketfish.github.io/port49/latest/reference/config/port49d/#checking-a-config-before-a-restart):

    ```sh title="On the port49d and broker servers"
    sudo -u port49d port49d check-config
    sudo -u port49-broker port49-broker check-config
    ```

    **You should see:** `0 refusals` on the last line of each. On a new install there is also one warning, that the inventory lists no devices, and the line ends `a start would go on`. That is right until you add the first device.

    If a refusal names `client-ca.pem` and says `no such file`, the `x509` line is still in the broker config but the file is missing. Put the CA file in place, or delete the `x509` and `certificate_status` lines if nobody signs in with a certificate (step 4).
2. Start both:

    ```sh title="On the port49d and broker servers"
    sudo systemctl enable --now port49d port49-broker
    ```
3. Check that they are ready ([`port49d healthcheck`](https://blanketfish.github.io/port49/latest/reference/commands/port49d/#port49d-healthcheck), [`port49-broker healthcheck`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-healthcheck)):

    ```sh title="On the port49d and broker servers"
    port49d healthcheck --ready && port49-broker healthcheck --ready
    sudo journalctl -u port49d -b | grep 'at or above the floor'
    ```

**You should see:** both healthchecks exit 0, and a `port49d` line that names every etcd member and says each is at or above the floor.
If you chose OIDC or directory password, the broker's log also says its issuing CA is missing. That is right until step 7.

If a unit does not start, see [Fix: port49 won't start on systemd](https://blanketfish.github.io/port49/latest/fix/wont-start-systemd/).

## 7. Make the issuing CA

The issuing CA is a certificate authority inside the broker. It signs the short-lived certificates people get when they sign
in. Do this if you added `issuance: {}` in step 4, as OIDC and directory password need. With client certificates only, skip it.

!!! warning "Don't make a second CA"
    If the CA was lost later on, don't run `init-issuer` again. Restore the two files from another broker or a backup: certificates
    from the old CA don't work with a new one. Don't run [`port49-broker forget-issuer`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-forget-issuer) either: it removes the
    store's record of the CA, and every certificate issued under it stops working.

1. On one broker server, make the CA ([`port49-broker init-issuer`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-init-issuer)):

    ```sh title="On the broker server"
    sudo -u port49-broker port49-broker init-issuer
    ```
2. Every other broker on the same etcd must hold the same CA, or it refuses to start. The folder is private to the broker, so read it as root, copy `issuing-ca.pem` and `issuing-ca.key` over a private channel, and put them in place on each other broker server:

    ```sh title="On the broker server"
    sudo cat /var/lib/port49-broker/issuing-ca.pem | ssh host 'umask 077; cat > issuing-ca.pem'     # on the first broker
    sudo cat /var/lib/port49-broker/issuing-ca.key | ssh host 'umask 077; cat > issuing-ca.key'
    ssh -t host 'sudo install -o port49-broker -g port49-broker -m 0600 issuing-ca.pem issuing-ca.key /var/lib/port49-broker/ && shred -u issuing-ca.pem issuing-ca.key'
    ```
3. Restart each broker, so that it loads the CA:

    ```sh title="On the broker server"
    sudo systemctl restart port49-broker
    ```

To check, run `sudo journalctl -u port49-broker -b` on each broker server.

**You should see:** an `issuing as ... (sha256:...)` line, with the same fingerprint on every broker.

## 8. Create the enrollment store

The enrollment store holds each person's second factor (their authenticator) for directory password sign-in. Do this only for
directory password sign-in. Skip it otherwise.

!!! warning "Run this once, by hand. Never in the broker's unit."
    Do not put it in `ExecStartPre=`.

    1. It refuses when a store already exists, so every restart after the first would fail and the broker
       would never start again.
    2. A lost store would be hidden. A unit that creates the store would make an empty one, and every
       enrolled person would lose their authenticator. Without it, the broker says `enrollment_store_lost`
       and you restore with `port49 directory import`.

1. On one broker server, run [`port49-broker init-enrollments`](https://blanketfish.github.io/port49/latest/reference/commands/port49-broker/#port49-broker-init-enrollments) once, by hand:

    ```sh title="On the broker server"
    sudo -u port49-broker port49-broker init-enrollments
    ```

**You should see:** `created the enrollment store; password sign-in is on`. A running broker finds the store within 30 seconds. Until then its sign-ins answer `enrollment_store_lost`.

## What next

port49d and the broker run. Do these in order:

1. Finish how people sign in, with the provider's or directory's side: [OIDC](https://blanketfish.github.io/port49/latest/install/sign-in/oidc/), [client certificates](https://blanketfish.github.io/port49/latest/install/sign-in/client-certificate/) or [directory password](https://blanketfish.github.io/port49/latest/install/sign-in/directory-password/).
2. [Set up your own client](https://blanketfish.github.io/port49/latest/install/your-client/), and sign in once.
3. [Tell port49 about your devices](https://blanketfish.github.io/port49/latest/install/devices/netbox-nautobot/) from NetBox or Nautobot, or from a file.
4. [Write your first policy](https://blanketfish.github.io/port49/latest/install/first-policy/).
5. [Set up a device](https://blanketfish.github.io/port49/latest/install/device/).
6. [Set up admin access](https://blanketfish.github.io/port49/latest/install/admin-access/).
7. [Turn on backups](https://blanketfish.github.io/port49/latest/install/backups/), then [monitoring](https://blanketfish.github.io/port49/latest/install/monitoring/).

Optional: [several regions](https://blanketfish.github.io/port49/latest/install/several-regions/), [TLS for devices](https://blanketfish.github.io/port49/latest/install/tls/), and the sealing key through `LoadCredential=` ([Secrets](https://blanketfish.github.io/port49/latest/install/secret-managers/)).

A distribution with no `.deb` or `.rpm` can unpack the release `.tar.gz`. It holds the same files the package
installs, and `.goreleaser.yaml` lists where each goes. Development work uses `make build`, not this page.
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
