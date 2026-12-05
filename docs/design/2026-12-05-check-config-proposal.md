# `check-config`: a pre-flight before a start

**Date:** 2026-12-05. **Status:** accepted 2026-12-05. The owner took every recommendation in §7: the
policy and device keys load before the store wait; `check-config` refuses at euid 0 and has `--as-root`; it
reads no secret contents, and the mismatched-pair gap is documented; each `env:` reference is a "not
checked" line.

## 1. What an operator sees today

A docs review found the systemd install making a device key `core-v1` while the example policy names
`file:/etc/port49/keys/example-v1`. Install step 8 (`systemctl enable --now`) then failed, and the only
place to learn why was the journal of a unit that systemd retries every ten seconds.

On an upgrade or a config edit the same fault costs more. The operator restarts, port49d stops serving,
and the start walks `runOnce` (`internal/port49d/main.go:855`) in this order: `config.Load`, the inventory
file, the metrics listener, `openStores`, which waits up to `start_timeout` for etcd, and only then
`loadPolicy` and the device keys (`liveKeys.build`). A missing key file is found after the store answers.
If etcd is also down, the operator sees store lines first and the key fault only once etcd is back. After
a store outage, `runLoop` repeats the whole start every 5 s with every listener closed, so a key file
deleted during the outage keeps TACACS+ closed after etcd returns. A pre-flight finds all of this while the old
process still serves.

## 2. What a start checks, and what can run offline

| Step | Code | Offline? | In `check-config` |
|---|---|---|---|
| Config shape, encryption keys | `config.load` (`internal/config/config.go:799`), secrets through `Resolver.Resolve` (`internal/secretref/secretref.go:129`) | yes, but it reads the key bytes | run; secrets checked by stat |
| Inventory file behind the fence | `fencedInventory` (`main.go:556`), `fence.Read` | yes | run |
| Inventory service | `config.VerifyKeys`, `inventory.NewClient` offline; `coldCopies` (`coldstart.go:196`) fetches | partly | files and the persisted copy (`readPersisted`, `coldstart.go:37`); the fetch is "not checked" |
| Store: floor, grants, witness, marks | `openStores` (`store.go:129`), `checkFloor` (`floor.go:22`), `checkRoles` (`store.go:1118`) | no, needs etcd | "not checked" |
| Restore floor, judged bundle | `restoreFloor.pass`, `guardAtStart` (`startguard.go:51`) | no, needs etcd | "not checked" |
| Accounting spool | `acct.NewSpool` opens with `O_CREATE` | writes | directory checked; nothing created |
| In-process broker | `buildBrokerAnchorWith` (`main.go:339`): TLS files, trust anchors, directory credentials | yes | run; private keys by stat |
| OIDC | `openOIDC` (`identity.go:58`) fetches nothing at start | yes | run |
| Policy | `loadPolicy` → `readPolicyFile` → `startPolicy` (admits none) → `parseBundle` (no `keys:` block), `main.go:508-597` | yes | run |
| Device keys | `liveKeys.build` (`livekeys.go:70`): allowance, then `fence.ReadSecret` (`fence_linux.go:144`) | yes, but reads the key | run by stat |
| Revocations file | `lockRevocationsWait`, `restoreRevocations` | yes | read without the lock, which a running port49d holds for life |
| RFC 9887 listener files | `tlsListenerOf` (`tlslistener.go:532`) | yes | run; key by stat |
| Binds | `net.Listen` for metrics, TACACS+, TLS, broker | no | "not checked" |
| port49-broker | `runBroker` (`brokerd.go:451`): `LoadBroker`, `fencedInventory`, `ownStateDir`, then `openBroker` and `checkIssuerRecord` (`issuerrecord.go:63`) on the store | first three yes | same split |

Every secret refusal in the troubleshooting table comes from `fence.ReadSecret`, whose checks run in
`readChecked` (`fence_linux.go:352`) before `io.ReadAll`. Stopping there gives the same words without the secret.

## 3. What exists, and how this relates

| Command | What it answers | Relation |
|---|---|---|
| `port49 policy test` | Does the policy do what its tests say? Runs in CI on any machine. | Keep. It reads with `os.ReadFile` and `policy.Env{}`, skipping the fence and the directory setting, and its `--config` help says it is "not a port49d.yaml validator". `check-config` runs no policy tests. |
| `port49d keys-diagnose` | Which key validates a captured packet | Reads keys; a later, different question. |
| `port49d store-roles` | The grants to apply | `check-config` names it on its "not checked: grants" line. |
| `healthcheck` | Is the running daemon live or ready? | Runs after the start; `check-config` runs before it. |

## 4. Design

```sh
sudo -u port49d port49d check-config [--config /etc/port49/port49d.yaml]
sudo -u port49-broker port49-broker check-config [--config /etc/port49/port49-broker.yaml]
```

It loads what a start loads, through the same functions, opens no listener and no store connection, and
reads no secret. Output is one line per refusal, the exact line the start would print, then what it could
not check, then a total:

```text
port49d: policy.file /etc/port49/policy.yaml: keys.example version 1 secret_ref file:/etc/port49/keys/example-v1: lstat /etc/port49/keys/example-v1: no such file or directory
port49d check-config: not checked (needs etcd): version floor, role grants (port49d store-roles), marks, restore floor, judged bundle
port49d check-config: not checked (needs a bind): metrics_listen :9049, listen :49
port49d check-config: 1 refusal; a start would fail
```

Exit 0 when every offline check passes, 1 on any refusal, 2 on usage, as `keys-diagnose` does. "Not
checked" lines never change the exit code.

Stages that feed each other stop at the first fault: no inventory, no policy compile. Within the last
stage every secret, TLS file and directory is independent, so all of them are reported, where the start
stops at the first.

The fence judges owner and group by euid (`ownedByUsOrRoot`, `groupIsOurs`). Run as root against the
shipped layout, the `root:port49d 0440` device key is refused as group-readable by a group root is not
in, and the `port49d:port49d 0400` encryption key as owned by someone other than root or the caller.
Every line would be wrong. So when euid is 0, `check-config` refuses and prints the line to run instead,
the way `init-revocations` does (`initOwner`, `initowner_linux.go:29`).

The broker gets the same command. It refuses on its own files (`broker.state_dir`, TLS key, issuing CA
files, directory bind credentials) as its own user, and the issuer record comparison is a "not checked"
line.

## 5. The refactor

1. `fence`: split `ReadSecret` and `Read` into a check and a read; the read calls the check. About 60 lines.
2. `secretref.Resolver` already takes its reader as a field; add a checking resolver whose reader is the
   fence check, and have `config.load` use `cfg.Secrets` for the encryption keys. The 32-byte rule
   becomes a size check (32, or 33 with a trailing newline).
3. `port49d`: extract `preflight(cfg, res) (startInputs, []error)` holding config, inventory, policy,
   device keys and TLS files. `runOnce` and `runBroker` get those values only from its return, so the
   compiler forbids a second path. This moves the policy and key load before `openStores`: a bad key is
   refused at once, before any store wait.
4. `liveKeys.build` and the TLS loads collect errors in check mode.
5. The two subcommands.

About 400 lines of code and 500 of tests: one plan of five or six tasks.

Two tests prove the paths cannot drift. A fixture table, one per refusal above, runs `runOnce` on the
memory store with listeners on `127.0.0.1:0` and `check-config` on the same tree, and asserts the start's
error line appears verbatim in the check's output; a clean tree must reach "listening" and exit 0. A
second test swaps the resolver's reader for one that fails the test if called, and runs `check-config`
on every fixture.

## 6. Where it goes in the docs

- Install step 8 (`deploy/systemd/README.md`): run both checks before `systemctl enable --now`.
- Upgrade step 1: install the package, run the new binary's `check-config`, then restart. Pre-beta,
  removed config keys are refused outright, and this is where an operator finds them.
- Policy and inventory edits: a refused reload keeps the old bundle serving and sets
  `port49_policy_file_refused`, but the bad file stays on disk for the next restart. Add a
  `check-config` step to "Checking a change" (`docs/site/admin/policy.md`).
- Config management: the guard before a restart handler. CI keeps `policy test`, since `check-config`
  needs the host's files and user.
- Kubernetes: one line, since a rolling update keeps old pods serving while a new one fails.

## 7. Open questions

1. **Move policy and key load before the store wait?** Recommend yes. It changes start order, and the
   only cost is that a store fault is reported after a policy fault rather than before.
2. **Root.** Recommend refusing at euid 0 with the `sudo -u` line, plus `--as-root` for a daemon that
   really runs as root, as some containers do.
3. **Read secret contents to check shape** (PEM parses, cert matches key)? Recommend no. A mismatched
   pair passes the check and fails the start; the fixture table documents it as the one known gap.
4. **`env:` references.** The shell's environment is not the unit's. Recommend a "not checked" line for
   each `env:` reference rather than a lookup.
