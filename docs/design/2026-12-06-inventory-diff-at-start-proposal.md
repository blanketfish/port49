# Diffing the bundle at a start (issue #86)

**Date:** 2026-12-06. **Status:** accepted 2026-12-06. The owner took every recommendation in §9, item 4 included: the start-time term only adds pages and weakens no alert.

## 1. What an operator sees today

Every `inventory_change` record comes from `reloader.after` (`internal/port49d/reload.go:1306`), which
runs `securityEvents` (`reload.go:1337`) on a `bundle.Diff` of the old and new bundle. Only a swap calls it.
A `helm upgrade` that moves device B's address onto device A changes the ConfigMap checksum, every pod
rolls onto the new file, and no process ever holds the old bundle beside the new one. The log has no
record, `port49_inventory_address_moved` never fires, and the spec says so (§10, "Source-of-truth write
access is privilege-granting"). An `inventory_file` edit and `systemctl restart` is the same.

The policy is half of the input. `Diff` reads admission, `key_ref`, transport and scope membership, which
the policy decides, so a key group edit across a restart is missed too. The fix should cover the whole bundle.

## 2. Where each process keeps state

| Process | systemd | compose | Helm |
|---|---|---|---|
| port49d | spool dir `/var/spool/port49d` (tmpfiles, 0700) | named volume `port49d-spool` | one PVC per replica at `/var/spool/port49d` (`port49d-statefulset.yaml:106`); everything else is ConfigMap, Secret or `emptyDir` |
| port49-broker | `broker.state_dir`, `StateDirectory=port49-broker` | one named volume per broker | one PVC per replica |

port49d already keeps a file beside its spool: the restore floor's `<accounting.spool_path>.restore.json`
(`restorefloor.go:440`). `accounting.spool_path` always has a value (default `/var/lib/port49/acct.jsonl`,
`config.go:752`), so that directory exists on every shape. The broker's equivalent is `broker.state_dir`.

## 3. The persisted copy is not enough

`readPersisted` (`coldstart.go:37`) is the last signed inventory document in force, and it exists only with
`inventory.service`. Its job is to be the start's inventory: `coldCopies` (`coldstart.go:196`) starts from
it, and the first poll that brings a newer document is an ordinary swap, diffed at `reload.go:993`. So the
service shape already sees an inventory change made while a process was down. It still misses a policy
change across a restart, a start from the mirror's newer copy, and every `inventory_file` deployment,
which is the systemd, compose and Helm default. It carries no policy, so it cannot be the baseline.

## 4. Store or local file

The store looks attractive because every replica shares it. `meta/judged` (`internal/store/etcd/meta.go:346`)
already holds the bundle ID and policy the broker last judged. Four things rule it out:

1. **Size.** A diff needs the old devices. The inventory file may be 64 MiB (`maxInventorySize`); etcd's
   request limit is 1.5 MiB, and `meta/judged` already drops a policy over 1 MiB (`meta.go:334`).
2. **Grants.** port49d may read only four `meta/` keys and write none (`roles.go:52`). A write grant for a
   report widens the daemon's role.
3. **Memory store.** It keeps nothing across a restart, so a single-process deployment would never diff.
4. **Failure.** With "one replica diffs" the replica that wins the compare-and-swap and then dies before its
   records are written loses the page, and the store being down at start makes the diff wait on etcd.

**Recommendation:** a local file per process, in the state each process already keeps.

## 5. Design

**The baseline** is a projection of the bundle in force, holding exactly what `Diff` reads: the bundle ID,
and for each device its name, platform, attributes, addresses, effective transport, `key_ref`, refusal and
quarantine end time; for each scope its name, `security_log`, and the devices it selected. With the
quarantine end time stored, admission is judged at the start's clock, so a quarantine that
expired during the outage is not reported as a change. Raw policy and inventory bytes would be smaller to
write and worse to read back: the old policy may no longer compile against today's keys and environment,
the failure `guardAtStart` already works around (`startguard.go:50`).

`bundle.Diff(old, new, now)` becomes `bundle.DiffFrom(BaselineOf(old), new, now)`, so a swap and a start
share one path. A test asserts the two give the same `Report` across the existing diff fixtures.

**Where:** `<accounting.spool_path>.bundle.json` for port49d, `<broker.state_dir>/bundle.json` for
port49-broker. 0600, written atomically, read through `fence.Read` like the persisted copy, since whoever
can write it decides what a start reports.

**When it is written:** after every swap's records (`after`), and at a start once the bundle is in force
and its records are written: port49d after `newReloader` (`main.go:1576`), the broker after
`passGuardAtStart` (`brokerd.go:635`), so a start the guard refused never moves the baseline. A crash
between the records and the write repeats the records at the next start, which is the safe direction.

**At a start** with a baseline whose bundle ID differs, port49d writes the same records a swap would, with
`from_bundle` the baseline's, then one line:

```text
port49d: inventory: bundle 3f2a… → 9c1d… across the restart: +0 device(s), -0, 2 changed; 1 security change(s) written as inventory_change records (spec §10)
```

**First start, missing or corrupt file:** one line, the baseline written, no record, and the start goes on.

```text
port49d: inventory: no earlier bundle at /var/spool/port49d/acct.jsonl.bundle.json (refused: <why>); this start is not compared with one
```

The diff never holds a start. A missing baseline costs a report; a held start costs every login.

**Replicas:** each process diffs its own baseline. That is what a swap does today: three port49d and two
brokers write five records for one edit. It is also the redundancy that matters at 3am: a new replica on a
fresh PVC, or a pod whose baseline was lost, is silent, and every other replica still pages. A Velero
restore brings back older baselines, so the first start after it reports changes since the backup again.

## 6. The alert misses a fresh series

`metrics.go:1102` notes that `increase()` over a series that first appears at 1 reads 0, which is why every
kind starts at 0. A start diff counts before the first scrape. On Helm the PodMonitor's `instance` is the
pod IP, which a rolled pod changes, so the series is new and the page never fires. Even with a stable
label, a process that counted one move before the restart and one at the start reads 1, 1. The fix is the
rule, using `process_start_time_seconds`, which the process collector already exports (`metrics.go:1162`):

```text
increase(port49_inventory_changes_total{kind="address_moved"}[15m]) > 0
or (port49_inventory_changes_total{kind="address_moved"} > 0
    and on(instance, job) (time() - process_start_time_seconds) < 900)
```

The same change applies to `port49_inventory_privilege_changes` with `[1h]` and 3600.

## 7. Spec and docs

No new kind, reason code or metric. Spec §5.7 (Events, "A sixteenth, `inventory_change`") and §10 change
"a bundle swap made" to "a bundle swap made, or a start onto a bundle other than the one this process last
had in force", and §10's "neither is one a restart applies" sentence is replaced with the first-start case.
The alert summaries in `deploy/alerts/port49.rules.yaml:514,520` and the chart copy drop the restart caveat.

## 8. Size

About 300 lines of code (baseline type and `DiffFrom` 150, file and fence 70, two start hooks 50, rules 30)
and 450 of tests, including an alert rule test of a fresh series. One plan of four tasks.

## 9. Open questions

1. **Where the copy lives.** Recommend beside the spool for port49d and in `broker.state_dir` for the
   broker, on every shape. No new config key.
2. **First start.** Recommend one line and no record. A first start has nothing to compare with.
3. **Each replica or one.** Recommend each, as a swap already does; it keeps a page when one replica's
   baseline is gone.
4. **The alert rule.** Recommend fixing both inventory alerts with the process start time, since a start
   diff without it does not page on Helm.
