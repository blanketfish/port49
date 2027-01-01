---
title: "Oxidized: every case"
description: What the Oxidized example does in every case, what each exit code means, and what the lab measured.
---

# Oxidized: every case

The steps are in the [Oxidized guide](https://github.com/blanketfish/port49/blob/main/examples/oxidized/README.md). Here is every case, measured with step-ca 0.30.2
([L48](lab-register.md#l48)) and with Oxidized 0.37.0 on vEOS, Catalyst 8000V, Nexus 9300v, vJunos-router and vSRX ([L49](lab-register.md#l49)).

Oxidized backs up network devices over SSH with a username and password. port49 gives it a
short-lived token per device as that password, so no standing credential exists on the Oxidized
host. Three files fit together:

- `port49-oxidized-run` runs `port49 workload token`, writes Oxidized's `router.db`, and asks
  Oxidized to back each node up now.
- `config` is Oxidized's configuration. It reads `router.db`, and its own interval is set a week
  out so that its schedule tries as few nodes as possible with an expired token. A try with a
  spent token cost one authentication, refused `token_spent`, on each of the five platforms ([L49](lab-register.md#l49),
  phase B); how often Oxidized's own schedule still tries is not measured.
- `policy.yaml` is the port49 policy: a `config_backup` role for Arista and Cisco and a
  `config_backup_junos` role for Junos. Both confine the Oxidized host to `show` commands; on Junos
  they reach the device at login (see [5a](#5a-what-port49-policy-test-says-about-this-snippet)). A device on another platform gets no grant until
  you add its platform to a scope.

## 1. What runs where

Oxidized and `port49-oxidized-run` run on one host, under one user. The workload certificate and
its key are that user's files. The host has no other users: Oxidized's web interface listens on `127.0.0.1:8888` without a sign-in, so anyone on the host can read every backup through it. Cron runs the wrapper once per backup window:

```text title="crontab"
17 2 * * *  PORT49_BROKER=https://broker.example.com:8443 PORT49_BROKER_CA=... \
            PORT49_CERT=... PORT49_KEY=... /usr/local/bin/port49-oxidized-run
```

The wrapper's environment is documented at the top of the script. `OXIDIZED_NODES` is a file of
device names, one a line. `PORT49_SCOPE` names a policy scope in its place: the wrapper then asks
port49 for every device the scope selects that this host holds a grant on, page by page, and
reads no nodes file (policy engine spec §13 decision 42). A scope that selects nothing for this
host, and a scope name that does not exist, both exit 77 with one message. [L49](lab-register.md#l49) ran with a nodes
file; a sweep was not part of it.

## 2. Enrollment, once

Get a certificate whose one URI SAN is the host's SPIFFE ID (for example
`spiffe://corp.example.com/host/oxidized-01`) from your workload CA. step-ca 0.30.2 is one such
CA: a certificate requested with `--san spiffe://…` carries that ID as its one URI SAN, and a
renewal keeps the ID and the key ([L48](lab-register.md#l48), cells 1 and 2). Any CA that puts one URI SAN on a client
certificate works. Its key is readable by the Oxidized user alone. On step-ca, issue it under
`step-ca-workload.tpl` (§3 and §5).

## 3. The workload CA is the trust root

Whoever can get the workload CA to issue a certificate naming a SPIFFE ID *is* that workload to
port49. `spiffe_trust_domains` does not stop one workload impersonating another within a domain.
Restrict each provisioner to the host's own ID. On step-ca 0.30.2 a name policy cannot do it
([L48](lab-register.md#l48), cell 6):

- an x509 `allow` on a URI in the provisioner's `options` was ignored: another trust domain's ID
  was issued as asked;
- the authority's x509 `allow` takes a URI domain, not an ID: given the full SPIFFE ID, step-ca
  refused to start ("contains scheme (not supported yet)").

What does pin it is a provisioner x509 template with the ID fixed in `uris` in place of the
requested `sans`. It does not refuse another request: it issues the pinned ID instead. So give
each host its own provisioner, whose copy of `step-ca-workload.tpl` replaces the `sans` line with
`"uris": ["spiffe://corp.example.com/host/oxidized-01"]`, and keep the provisioner's credential
the host's alone. The fixed `uris` and the CRL distribution point work together in one template: we ran the steps in
[A certificate from step-ca](../install/script-identities.md#step-ca) with step-ca 0.30.2.

## 4. Renewal

Renewal is your CA's renewer's job (step's `step ca renew --daemon`, or its systemd timer;
`step ca renew --daemon` renewed a 15m certificate at 0.66 of its lifetime, [L48](lab-register.md#l48) cell 3). port49
needs nothing at a renewal. With the CA down, once under a quarter of the lifetime is left the
broker logs "its renewal is late" and `port49 workload` warns (first seen at 0.79 of it, polling
every 30s), and minting stops at expiry with exit 77 ([L48](lab-register.md#l48) cell 4). A late one shows in cron mail
and in `port49_workload_certificates_renewal_late_total`, which each broker replica counts once
per certificate a day. Alert on its increase.

## 5. The broker

```yaml title="port49-broker.yaml"
broker:
  identity:
    workloads:
      - type: certificate
        client_ca_file: /etc/port49/workload-ca.pem
        spiffe_trust_domains: [corp.example.com]
```

The anchor is the CA that issues the workload certificates (on step-ca, its intermediate, [L48](lab-register.md#l48)).

- **Its hierarchy.** The workload anchor and the human anchor must be in unrelated hierarchies.
  The start refuses one that signs the other directly. One further down is refused at every
  request whose chain shows it.
- **Its status.** `certificate_status` must cover it: name the CA's CRL in `crls`. An https CRL
  endpoint under a private root needs that root in the broker's trust store (`SSL_CERT_FILE`,
  [L48](lab-register.md#l48)), or sync the CRL to a `file:` source. With no source,
  every certificate is refused, and `port49 workload` exits 77, not 75. Turning status checking
  off for everyone is not the fix.
- **step-ca's CRL names a distribution point.** Its issuing distribution point names the CRL's
  own URL (in the lab, `https://<the CA's first DNS name>/1.0/crl`; `step crl inspect` shows
  yours), and port49 applies such
  a list only to a certificate whose CRL distribution points name that URL (spec, "Certificate
  status, as built"). step-ca's default leaf names none, so with the CRL configured it is refused
  503 `certificate_status_unavailable` and `port49 workload` exits 77, the detail saying which
  name it lacks. Issue workload certificates under `step-ca-workload.tpl`, with its
  `crlDistributionPoints` set to the name `step crl inspect` shows. Measured: a default leaf was
  refused; a templated one minted, and was refused `credential_revoked` 1m after
  `step ca revoke` ([L48](lab-register.md#l48) cell 5).

## 5a. What `port49 policy test` says about this snippet

Merged as shipped, `port49 policy test` prints the reports below for this user. None fails the run,
and all are true.

- **`fallback_exposure` on `arista_eos` and `cisco_nxos`.** `config_backup` is at `admin`, which
  those platforms render as `network-admin`. port49's rules confine the session to the permits in
  `policy.yaml`. But if port49 stops answering while a session is open, and the device's command
  method list falls back to `local`, the device authorizes that session by its role alone. [L22](lab-register.md#l22)
  measured that such a session could change the configuration on vEOS and the N9Kv
  (`tests/lab/results/L22-arista_eos.md`, `L22-cisco_nxos.md`). `admin` is the level spec §2
  gives a backup account so `show running-config` is reachable. Whether a lower level serves
  each Oxidized model is unmeasured: [L49](lab-register.md#l49) ran at `admin`. Until it is, the exposure belongs to
  whoever holds a session opened with this run's tokens. Keep `router.db` and the workload key the Oxidized
  user's alone, and keep `PORT49_TTL` to one sweep.
- **`projection` and `projection_netconf_closed` on `juniper_junos`**. port49 sends Junos the rules of `config_backup_junos` at
  login: every `show` command, and nothing else. The reply is 94 bytes, well under the 255 that
  [may lock a user out on Junos hardware](../install/device/juniper-junos.md#junos-reply-size).
  The user has no NETCONF session, which Oxidized does not need.

How a Junos backup runs with this role, tested on vJunos-router 23.4R2-S2.1 and vSRX 21.4R3.15 ([L101](lab-register.md#l101)):

- **Paging doesn't cut a backup short.** The role doesn't permit `set cli screen-length 0`, but Oxidized runs
  each command in an SSH channel of its own, where Junos doesn't page.
- **What Oxidized's `junos` model sends:** `show version`, `show chassis fabric reachability`,
  `show virtual-chassis`, `show chassis cluster status`, `show chassis hardware`, `show system license`,
  `show system license keys` and `show configuration | display omit`. **Keep `show **` in the role all the
  same.** With only these commands permitted, port49 doesn't send the right to read the configuration, and the
  backup would lack it.

## 5c. Secrets in a backup {#secrets-in-a-backup}

`config` sets `remove_secret: true` under `vars`, so Oxidized replaces the secrets it knows with `<secret hidden>` or
`<configuration removed>`. Measured with these roles, with the setting off and on ([L49](lab-register.md#l49)):

| Measured on | Bytes, of an unrestricted account's backup | Readable with it off | Readable with it on |
|---|---|---|---|
| vEOS-lab 4.31.2F | 1948 of 1948 | 1 TACACS+ key, 2 local passwords | **1 TACACS+ key** |
| Nexus 9300v 10.4(2)F | 5036 of 5036 | 1 TACACS+ key, 2 local passwords, 2 SNMP secrets | none |
| Catalyst 8000V 17.13.01a | 9044 of 9044 | 1 TACACS+ key, 2 local passwords, 1 enable password | none |
| vJunos-router 23.4R2-S2.1 | 13807 of 14209 | none | none |
| vSRX 21.4R3.15 | 12200 of 12423 | none | none |

- **"None" covers the forms that the test counts**, listed in the results notes. The lab's devices had no routing keys, private keys
  or certificates, and only the Nexus had SNMP secrets.
- **Arista:** Oxidized's `eos` model hides `tacacs-server key <n> ...`, and not the key on a `tacacs-server host` line.
- **Junos, with the setting on or off:** the two lines with the TACACS+ secret are missing with no mark, one under
  `tacplus-server` and one under `accounting`. The device itself masks the root password and the two local passwords as
  `/* SECRET-DATA */`. So on Junos nothing in the backup shows that the setting took effect.
- **Backups made before the setting was on** keep their secrets in the git history.
- **To restore a device,** put its secrets back first
  ([the steps](https://github.com/blanketfish/port49/blob/main/examples/oxidized/README.md#put-a-device-back-from-a-backup)). A restore isn't measured.

What the setting leaves readable for SNMP users on NX-OS. This comes from reading the filter in Oxidized 0.37.0; the lab's
device has only the first form:

| `snmp-server user` line | Still readable |
|---|---|
| names a cipher: `auth md5 <key> priv aes-128 <key> localizedV2key` | nothing |
| `priv` without a cipher: `auth md5 <key> priv <key> localizedkey` | both keys, or only the `priv` key if more text follows, such as `engineID` |
| `auth` alone: `auth md5 <key> localizedkey` | the `auth` key |

## 5b. A platform of your own

The script knows the models of `arista_eos`, `cisco_nxos`, `cisco_iosxe` and `juniper_junos`. If you give a
device any other platform, such as one of your own from `platforms:` in your policy, **the script skips the
device and it isn't backed up**. The run says so in one line for each device and exits 1. When it
reaches its end, its last line gives the number of devices skipped this way:

```text title="You should see"
port49-oxidized-run: srx1 is NOT backed up: this script has no Oxidized model for platform junos_trial. Add junos_trial=<model> to OXIDIZED_MODELS
port49-oxidized-run: 1 device(s) skipped and NOT backed up (no Oxidized model, or an unsafe name): see the lines above. Other lines may name more
```

So before you change a device's platform, set `OXIDIZED_MODELS` in the cron job's environment, next to
`PORT49_BROKER`. It is a list of `platform=model` entries, split by spaces, commas or lines. For a platform
`junos_trial` based on `juniper_junos`:

```text title="The environment of the wrapper"
OXIDIZED_MODELS="junos_trial=junos"
```

Several: `OXIDIZED_MODELS="junos_trial=junos srx_trial=junos"`. The entries are added to the four above; an entry
for one of those four replaces it. An entry that isn't `platform=model` stops the run before anything is
minted, with exit 2 and a line that gives the entry's position and the form to write; the entry's own text is never printed.
Oxidized keeps its last `router.db`.

The platform name is the one port49 has for the device. If your inventory comes from NetBox, it is the
platform's slug; from Nautobot, the platform's network driver (after any `platform_aliases` of the source). Set it
there, and add the same name here.

## 6. Check before cron

[`port49 workload identity`](../reference/commands/port49.md#port49-workload-identity) says whether port49 knows the job:

```sh title="Where your job runs"
port49 workload identity --broker https://broker.example.com:8443 \
  --broker-ca ca.pem --cert w.pem --key w-key.pem
```

prints the SPIFFE ID, the subject and the grants.

## 7. Under cron

Always `--out`, as the wrapper does: cron mails a job's stdout, tokens included. The wrapper gives
`--out` a fresh file each run, so a run that could not write it leaves the last `router.db` alone.
Size `PORT49_TTL` to the whole sweep, since the wrapper queues every node at once. A fleet larger
than one sweep's TTL mints in waves.

The wrapper never prints a token. If you edit it, do not add `set -x` or an `echo` of one.

## 7a. Host keys

Oxidized runs with `secure: true` and never `secure: false`. It has no accept-new of its own, and
the one setting it reads, `secure`, is a boolean (lab [L90](lab-register.md#l90), vEOS 4.31.2F, Oxidized 0.37.0): with
`secure: true` and no `known_hosts` entry it raises `Net::SSH::HostKeyUnknown` and sends no token; with
a changed key, `HostKeyMismatch` and no token; any other value of `secure`, `accept_new` included,
turns verification off, so a changed key is accepted. An entry OpenSSH's accept-new wrote, hashed or
not, is read and the backup runs.

So the wrapper saves a key for each node absent from `known_hosts` (`~/.ssh/known_hosts` of the user
Oxidized runs as; `OXIDIZED_KNOWN_HOSTS` moves it), once, with the line [L90](lab-register.md#l90) measured:
`ssh -F /dev/null -o UserKnownHostsFile=<known_hosts> -o StrictHostKeyChecking=accept-new -o
BatchMode=yes -o PreferredAuthentications=none -o PubkeyAuthentication=no -o IdentityAgent=none -o
IdentitiesOnly=yes -o ConnectTimeout=15 -- <address> exit`. The key is saved at key exchange, before
authentication, and the flags stop every method that would sign or send, so no credential leaves the
host. `-F /dev/null` means the sweep **does not read your ssh configuration**: a device reached only
through a jump host or a `ProxyCommand`, or one saved under a `HostKeyAlias`, is not reached by it. Add
that device's key with your own tooling (`ssh-keyscan`, or ssh with your config); the wrapper then finds
it listed and leaves it alone. Only IP literals are visited.

- **A node's key is filed under its name and its address.** An address that known_hosts has keys for
  is not visited. A node with no key under its name takes the keys of its address. That is how an
  installation whose entries are by address alone is taken over with no step: the first run files each
  under the node's name and believes what is saved for the address then, so a device given a false
  address by then has the false key filed. Compare the addresses with your records before that run.
  Every name is filed as `node+` and the name, such as `node+core1`. No device name can hold the `+`, so a device named like a real host (`git.example.com`) never gets that host's entry in the user's `known_hosts`.
- **A node that moves is checked against its own key.** With the same key it is backed up with no step.
  If the keys of the name and of the address share none, the script asks the device once more, for the
  key types filed under its name, into a file of its own. That finds a device with a new key type, and a
  device at an address that another device had. The visit has its own host-key budget, apart from the visits': a run can take twice `OXIDIZED_HOSTKEY_BUDGET`. A node nobody could ask for want of time is left out with a line that says so, and the next run asks it. A run that asked mints again afterwards, so that no token is old. If the key
  is still not the name's, the node gets no token and is left out of `router.db`, the address's entries
  are removed, and stderr says which node and gives the command for after a real replacement:
  `ssh-keygen -R node+<name> -f <known_hosts>`. The run exits 1. An address that does not answer files
  nothing: the node is named and tried at the next window. A changed key at a listed address is
  refused by Oxidized, and its log says `Net::SSH::HostKeyMismatch`; run `ssh-keygen -R` with `-f` for `node+<name>`
  and for the address after checking the change.
- **A file that can't be written** is said, the run exits 1, and the devices whose keys already match are
  backed up. No first contact is accepted that can't be saved. If the address's key of a refused node
  can't be removed, that node is left out with the reason from `ssh-keygen` (a line it can't read, or no
  permission), the others are backed up, and the run exits 1. If a refused node can't be taken out of
  `router.db`, the run exits 75 before any token is given out.
- **Names that differ only in case** count as one in `known_hosts`: the second device gets no token.
  With `PORT49_SCOPE`, a device renamed and moved in one step is a new name, so its first key is accepted as
  a first contact; a list in `OXIDIZED_NODES` prevents that.
- **The sweep is bounded.** The visits run `OXIDIZED_HOSTKEY_JOBS` at a time (default 32) and none
  starts after `OXIDIZED_HOSTKEY_BUDGET` seconds (default 600), nor runs past it. A node not reached is
  named on stderr, the run exits 1, and the node is tried again at the next window; this window its
  backup fails at the host key, with no token sent, and every node with a known key is backed up. A node
  whose key could not be saved (unreachable, blackholed) is named the same way and costs up to the
  budget each window until it is fixed.
- **Tokens do not age through it.** The addresses come from the mint, so the sweep follows a first mint
  and a run that visited any node mints again after it: the tokens Oxidized gets are minted after the
  sweep. A window with nothing to visit mints once. The first mint's tokens are never used and lapse at
  their TTL. A node that stays unreachable
  makes every window mint the whole fleet twice, which doubles the broker's mint load and audit records
  for that window: fix or remove the node. A node that first appears in the second mint is visited too.
- **Concurrency is unmeasured.** [L90](lab-register.md#l90) swept one device; up to 32 visits append to `known_hosts` at once,
  which OpenSSH does with one small append each. If a line is lost, the visit to that node fails safely: the node is named and tried
  again at the next window.
- **Needs** `ssh`, `ssh-keygen` and `timeout` on the wrapper's host. A missing one is named and the run
  exits 2 with `router.db` untouched.
- **Measured on vEOS only** (Oxidized 0.37.0). That Oxidized reads what OpenSSH saved for the host-key
  type it negotiated is unmeasured on NX-OS, IOS-XE and Junos.

## 8. On a bad day

- **Exit 75**: the broker or its store did not answer within the deadline, or the broker could not
  establish the certificate's revocation status (a CRL past its next update, an OCSP responder
  down: look at the CA, not the broker), the output could
  not be written, files could not be made beside `router.db`, another run holds the lock
  (`router.db.lock`), or Oxidized refused a request. The nodes minted before it are queued; with
  none, Oxidized kept its last `router.db` and was not reloaded. Try the next window.

    - **A partial run** replaces `router.db` with the minted nodes alone, so the unminted nodes are
      absent from Oxidized's list until a later run mints them. Their backup history in git is
      untouched.
    - **Oxidized refusing** (each request has a 10 second limit): a failed node prints its name and
      the rest are still queued. A failed reload prints that `router.db` was replaced but Oxidized
      was not reloaded.
    - **Just after a broker start**: a port49-broker's first start, or a start after a policy
      edit, refuses every mint with a retryable `503 store_unavailable` until its runner's
      takeover is done.

        How long that takes: up to the session store's `etcd.hold_ttl`/3
        (`stores.session.etcd.hold_ttl`, or `stores.directory.etcd.hold_ttl` when `stores.session`
        is omitted), which is 5s at the default 15s and 20s at 60s. Add the takeover itself, plus up
        to `hold_ttl` more when the last run's lease must expire first (a crash or a SIGKILL of the
        only broker: 80s or more at 60s).

        The takeover purges every unspent token, so the broker holds the mint rather than hand out a
        token that is about to be deleted. The cause is this start gate, not a store fault, so do not
        chase etcd.

        - `port49 workload` retries it within its deadline, so a run normally just takes longer; exit
          75 means the window outlasted the deadline.
        - `port49 token` retries it for up to 30 seconds. If it still fails, run it again.

        The broker's stderr says `mints wait for a takeover to judge bundle ...` and then
        `mints open: ...`, and `port49_broker_minting_paused` reads 1 meanwhile. `/readyz` stays
        200. A rolling restart on the same policy is never held.

        A broker whose policy file differs from that of the broker holding the region's records stays held until the files agree (its
        `port49_policy_matches_upkeep_broker` is 0). When that broker took over and could not check
        every context (the directory or the IdP unreachable), it says `N live context(s)
        left unjudged at the takeover`. Its own broker mints, and the other replicas stay held
        until its settle pass records the bundle.
- **Exit 77**: nothing was minted and running again will not change it: an expired certificate
  (said before anything connects), a revoked principal, every node denied, a certificate
  status nothing covers, or a TLS trust failure (the broker's certificate is not under
  `--broker-ca`, or the broker refused the workload's certificate: wrong CA, a clock off). Oxidized kept its last `router.db`. The stderr line says which.
- **Exit 1**: a node was not permitted, was not minted after a final refusal, or was left out
  because its output line would hold a control character. Its line on stderr says why; the rest
  are queued. A node whose platform has no Oxidized model in the script (add one in `OXIDIZED_MODELS`,
  section 5b), or whose name is outside `A-Z a-z 0-9 . _ -`, is skipped with a line and exits 1 the same
  way, as is a node whose key is not the one filed for its name (section 7a); when the run reaches its end, its last line says how many devices were skipped and not backed up, and other
  lines may name more. A run that stops before its end (75, 77, a fault) gives no number. A run that has both a
  node of this kind (1) and a failed queue or reload (75) exits 75: 75 takes precedence over 1,
  and the stderr lines name every node either way.
- **Exit 2**: an entry of `OXIDIZED_MODELS` is malformed (nothing was minted), or `ssh`, `ssh-keygen` or
  `timeout` is missing for the host-key step (`router.db` is untouched; the first mint was made).
- **To stop the workload**: `port49 revoke --principal spiffe://...`, and revoke the certificate
  at the CA.

The `config` sets `auth_methods` with `keyboard-interactive` for the `eos` model alone
(`models: eos: vars`). Arista EOS offers only `publickey` and `keyboard-interactive` over SSH, and
Oxidized's default list does not include the second, so without this line Oxidized never sends the
token to an EOS device ([L49](lab-register.md#l49), `L49-oxidized-arista_eos.md`). Do not change the EOS side to suit
it. It is not global: on NX-OS and IOS-XE, which also offer `password`, an [L49](lab-register.md#l49) run with it global
(at 0a6d546, superseded and not kept as a note) measured a stale token costing two
authentications (both denied as spent) instead of one, so those models keep Oxidized's default.
After a refused token net-ssh's `keyboard-interactive` asks a tty for a second password; under a
daemon or cron Oxidized logs `Errno::ENOTTY` for it (measured in the [L49](lab-register.md#l49) lab, which has no tty).
Run from a terminal in the foreground, it may stop at a password prompt instead; not measured.

## 9. What the lab measured, and what it did not

Measured on all five platforms (`tests/lab/results/L49-oxidized-<platform>.md`):

- the wrapper's REST calls answered 200, and the models `eos`, `ios`, `nxos` and `junos` loaded
  their nodes and backed them up;
- one authentication per run, and a stale token refused in one (`retries: 0`);
- the commands the `eos`, `ios` and `nxos` models send: `policy.yaml` permits every one port49 was asked about
  (`show vtp status` on IOS-XE and `show inventory all` on NX-OS were added from it);
- no token in Oxidized's log;
- the size of each backup, and the secrets in it ([5c](#secrets-in-a-backup)).

Not measured: whether a lower level than `admin` serves each model (§5a), how often Oxidized's own
schedule tries a node with an expired token, and models other than these four.
