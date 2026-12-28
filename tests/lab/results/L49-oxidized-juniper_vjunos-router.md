# L49 — juniper_vjunos-router

- **Date measured:** 2026-12-28
- **Run:** commit `2195ed8ae15e8dc584b9fc110ab37e4c2ed5985c-dirty`, `PORT49_LAB_PLATFORMS=vjunos`, `-run ^TestL49Oxidized$`
- **Platform:** juniper_vjunos-router
- **Image version:** vJunos-router 23.4R2-S2.1 (`vrnetlab/juniper_vjunos-router:23.4R2-S2.1`), Oxidized 0.37.0-101-g65125713 (image `oxidized/oxidized:latest@sha256:b58a2db261be348990a2345ad3cec8dba03b373ac817865ef1080bd7db7d2ccc`, oxidized/oxidized@sha256:b58a2db261be348990a2345ad3cec8dba03b373ac817865ef1080bd7db7d2ccc)
- **Capture:** `tests/lab/evidence/L49-oxidized-juniper_vjunos-router.json`
- **Credentials:** none here or in the evidence: tokens, keys and the provisioner password are never written; certificates are public.

## Claim

Oxidized as the day-one consumer of minted tokens (plan 8): the commands each model (`eos`, `nxos`, `ios`, `junos`) sends at login and during a backup, as port49 receives them; whether Oxidized reads a node's username and password from its CSV source at each `/reload` and uses them at the node's next run (`/node/next/<node>`); with a token past its TTL, how many authentications one node's run costs and what Oxidized records; that no token appears in Oxidized's log at its default level; and that a backup made with a minted token holds the device's configuration, the decision log naming the workload's principal.

## Observation

- **Device capture:** `tests/lab/evidence/L49-oxidized-juniper_vjunos-router.pcap` — 5252 packets to or from the device when this note was written (the finished file holds a few more: stopping the capture adds a probe pair), countable with `tcpdump -r tests/lab/evidence/L49-oxidized-juniper_vjunos-router.pcap -n 'net 172.100.100.0/24' | wc -l`. A redacted copy of this run's capture: credential bytes overwritten with `x`, everything else byte-identical, decodable with the lab key (`tests/lab/README.md`).
- **A. What Oxidized sends** (role `**`, `port49-oxidized-run` with `PORT49_TTL=15m`):
  - The example's `config` sets `auth_methods` with `keyboard-interactive` (which Oxidized's default list `none`, `publickey`, `password` lacks) for the `eos` model alone, under `models: eos: vars`. This device's sshd listed, for `none`: `publickey,password,keyboard-interactive`.
  - Oxidized's own startup run (with the setup run's token, before this phase's mark) ended, status `success`; authentications at port49d: 1 (permit/token_redeemed x1).
  - The run ended with status `success`; the wrapper exited 0.
  - The device sent no per-command authorization for Oxidized's commands (no authorize_command record).
  - Commands port49 received from `svc-oxidized`, in order, once each (0): ``.
  - Authentications (redeem records) for the run: 1 (permit/token_redeemed x1).
  - The mint record's principal: `spiffe://port49.lab/host/oxidized-01` (the workload's ID: yes).
  - The backup holds the device's own line `host-name srx1;`: yes; it is 14209 bytes (over 1 KiB: yes).
- **B. A stale token** (the example's role; `receipt_idle_ttl: 2m` in this stack's `port49d.yaml`, so a spent token's receipt lapses in minutes; the default is 15m):
  - Oxidized's own startup run (with the setup run's token, before this phase's mark) ended, status `success`; authentications at port49d: 1 (permit/token_redeemed x1).
  - A 60s token: the run ended with status `success`.
  - 3m later, `PUT /node/next/srx1` with no new mint: the run ended; Oxidized's status `no_connection` (a success would be `success`).
  - Authentications that one stale run cost: 1 redeem records for `svc-oxidized` between the mark taken just before the `PUT` and the settle after it (deny/token_spent x1); no other run was started in that span.
  - Oxidized's log for the stale run (class and message lines only):
    - `2026-12-28 03:48:54.762333 W [7:Job 'srx1'] Oxidized::Node -- 172.100.100.21 raised Net::SSH::AuthenticationFailed with msg "Authentication failed for user svc-oxidized@172.100.100.21"`
  - Node crashfiles in Oxidized's `crashes` directory: 0 written by the stale run (modified at or after the `PUT`), 0 in all; the process-crash file `crash` exists: no.
  - The wrapper again with a new 60s token (wrapper exit 0): the run ended with status `success`; Oxidized read the new credential at `/reload`: yes.
- **C. The example's role** (`examples/oxidized/policy.yaml`, the same stack):
  - The run ended with status `success`; 0 authorize_command records, 0 denied.
  - The device sent no per-command authorization for Oxidized's commands (no authorize_command record).
  - The backup holds a hostname line (`hostname` or `host-name`): yes; ACCESS-DENIED in it: 0 times; it is 13807 bytes, phase A's was 14209.
  - Every known top-level word of phase A's backup (5) is in this one.
  - 0 lines of this backup start with a word that is not in the list of known top-level words, and 0 of phase A's: those lines were counted and not compared.
  - Lines of phase A's backup that this one lacks: 2, of them the secret of a TACACS+ server: 2. Lines whose value the device masked in this backup: 3 (a configuration restored from it lacks those values).
  - Secrets in this backup, by kind: `tacacs_radius_key` 0 with a value, 0 masked or without one; `local_password` 0 with a value, 2 masked or without one; `enable_or_root_password` 0 with a value, 1 masked or without one; `snmp_secret` 0 with a value, 0 masked or without one; `routing_protocol_key` 0 with a value, 0 masked or without one; `private_key_or_certificate` 0 with a value, 0 masked or without one.
  - Counted are these forms only, so a 0 is a 0 of these forms and not of every secret a device may hold: `tacacs_radius_key`: Junos `secret` in a `tacplus-server` or `radius-server` block, also `ADDRESS secret ...;` on one line; `tacacs-server` and `radius-server` lines with `key`; `key` in a `tacacs server` or `radius server` block; `server-private ... key` in an `aaa group server`. `local_password`: Junos `encrypted-password` or `plain-text-password-value`; `username ... secret` or `username ... password`; `password` under `line vty`, `line con` or `line aux`. `enable_or_root_password`: Junos `root-authentication` password; `enable secret` or `enable password`. `snmp_secret`: Junos `community NAME {` in `snmp`; Junos `authentication-password`, `privacy-password`, `authentication-key`, `privacy-key` and `community-name` in `snmp`; `snmp-server community`; `snmp-server user ... auth|priv`; the community in `snmp-server host`. `routing_protocol_key`: `neighbor ... password`; `authentication-key` and `authentication key`, also `ip ospf` and `isis`; `message-digest-key ... md5`. `private_key_or_certificate`: a `-----BEGIN ... PRIVATE KEY-----` or `-----BEGIN CERTIFICATE-----` line; Junos `private-key`.
  - The lab's startup config has a value of these kinds: `tacacs_radius_key`, `local_password`, `enable_or_root_password` (the device also has a root password that the file does not hold). It has none of the others; the device may have more.
- **E. Oxidized's `remove_secret: true`** (the same stack and role as C; only Oxidized restarted with `vars: {remove_secret: true}`):
  - The run ended with status `success`.
  - The backup is 13807 bytes. Secrets in it, by kind (the forms counted are those of phase C): `tacacs_radius_key` 0 with a value, 0 masked or without one; `local_password` 0 with a value, 2 masked or without one; `enable_or_root_password` 0 with a value, 1 masked or without one; `snmp_secret` 0 with a value, 0 masked or without one; `routing_protocol_key` 0 with a value, 0 masked or without one; `private_key_or_certificate` 0 with a value, 0 masked or without one.
  - This backup is the same as phase C's.
  - On juniper_vjunos-router, Oxidized left a value of these kinds in: none.
  - No kind has fewer values in E than in C, so nothing in the backups shows that the setting took effect (not shown). What is known: the config file Oxidized's container reads holds `remove_secret: true`: yes; Oxidized was restarted after it was written.
- **D. No token in Oxidized's log** (`docker compose logs oxidized`, through the secrets check against every token minted in A to C and the workload's key):
  - A: Oxidized's log (992 bytes, default level) holds none of the 7 tokens minted so far and no compact JWS.
  - B and C: Oxidized's log (2931 bytes, default level) holds none of the 16 tokens minted so far and no compact JWS.

