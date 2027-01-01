---
title: What a restore does
description: What happens to revocations and tokens when etcd goes back to a snapshot, and how port49 defends against it.
---

# What a restore does

This page is for AI agents and for anyone who needs every case. For a task, use the menu.

It explains what happens when etcd is restored from a snapshot, and why port49 refuses some tokens afterwards. The steps it names are those of
[Restore from a backup](../operate/servers/restore.md), called "Restoring etcd from a snapshot" in log messages.

A restore puts the store back to the moment of its snapshot. Two things follow, and the steps undo them:

- **Revocations made since the snapshot are gone, and undos made since are lost: those revocations are in force again.** A revoked principal or
  certificate is admitted again until the revocation is put back.
- **Every single-use token redeemed since the snapshot is back, unspent.** It can be redeemed again until it
  expires (a token lives at most 15 minutes).

port49 defends against both on its own. It still asks you for steps, because some restores it cannot see.
The steps keep an order: the token delete comes before anything reaches the store, the revocations are
re-issued before any broker starts, and port49d starts after the first broker.

## What comes back, and what puts it right

| Since the snapshot | After the restore | What puts it right |
|---|---|---|
| A revocation by principal or certificate | gone | The first broker that starts puts back what its own `marks.json` (in `broker.state_dir`) holds and the store lacks, and names it. |
| The same, made while every broker was down | gone, and in no `marks.json` | Step 4: `port49-broker revoke --offline`. |
| A revocation of one device session, `--mine`, an OIDC session or a provider's logout | gone. It leaves no mark, so the session is live again until its idle limit | Revoke it again. |
| An undone revocation | in force again | `port49 revoke --undo` again. |
| `port49 directory forget` | the old link to the directory entry is back | Run it again. |
| A reset of a second factor | the old second factor works again | Reset the person again once one broker runs, before port49d starts. |
| An enrollment | gone, so the person has no second factor, and can enroll one if enrolling is open to them | They enroll again at once. |
| The issuing CA record | as it was at the snapshot. After a rotation since then, a broker refuses to start and names two fingerprints | [`forget-issuing-ca`](../operate/servers/restore.md#issuing-ca-changed), once every broker holds the CA you want. Put back nothing of a CA that leaked. |
| A redeemed token | unspent again | The delete in step 3, and the three defences below. |

A broker with an empty or new `broker.state_dir` that starts first puts nothing back and logs `had no marks.json at this start`. If no broker's
`state_dir` survived, step 4 must re-issue every revocation made since the snapshot.

Step 3 also deletes `meta/judged` and `meta/judged_bundle`. The policy check at the first broker's start then has nothing to compare with. It
logs `no bundle has been judged on this keyspace; this start is not judged against one`, and a policy file that it would have refused is not caught.

## Why a restored token is refused {#the-restore-floor}

An etcd restore can bring back a token that was redeemed after the snapshot. port49 refuses such a token in
three places, and the steps add a fourth, the delete.

!!! warning
    The delete is required in both cases where port49d cannot tell a restore: the restore also restored the
    spool directory or [`broker.state_dir`](../reference/config/port49d.md#broker-state_dir) (Velero, a volume snapshot), or port49d's spool directory is new or
    lost. A restored token is redeemed a second time with no line saying so.

??? info "How port49 refuses a restored token"
    1. **port49d's restore floor.** Every token records the store revision it was created at. port49d reads
       `meta/witness` once a second. When the witness or the store's revision is lower than its own record
       (`<accounting.spool_path>.restore.json`), the store was restored. The revision of that read becomes the
       floor: a token at or below it is refused with reason `token_spent`, once, and the user mints
       again. A token minted after the read is served. Each refusal adds one to
       `port49_redemption_restored_refused_total`.
    2. **The broker's purge.** The broker that currently owns the store's records for its region compares
       `meta/witness` with its own `broker.state_dir/witness.json`. A store below the record, or no record at
       all, makes it purge every unspent token and every once-only record (sign-in challenges, proofs, nonces).
    3. **The mint gate.** While a purge is owed, that broker mints nothing, so a token is not minted into a
       purge that would delete it.
    4. **The delete,** step 3 of the steps, before any port49d or broker reaches the restored store.

    port49d tells a restore only from a record that is newer than the restored store. A broker with no
    `witness.json` (an empty or new `broker.state_dir`) purges once the first time it takes over the store's
    records. That costs every user one new token, and is expected on a cold start of a whole fleet on new
    volumes.

??? info "When port49 cannot tell"
    A new or lost spool has no `restore.json`, so port49d takes the restored store's state as its first record. It logs
    `port49d: store: no restore record at <path>: a restore made before this port49d's first read of the store cannot be told; after a restore, delete the unspent tokens before this port49d reaches the store (step 3 of Restoring etcd from a snapshot)`.

## The revision bump and the 5-minute band {#the-revision-bump-and-the-5-minute-band}

Restore an etcd snapshot with `--bump-revision`. It raises the restored store's revision by a billion
(eleven days of writes at a thousand a second), so etcd never reuses a revision for another write. The floor
then needs no band: nothing is refused but the old tokens.

Without `--bump-revision` (a Velero restore cannot use it) the restored store climbs through the revisions
the old timeline already used. So port49d also refuses, for **5 minutes after its read**, every token minted
at a revision up to the old high mark, `token_spent`. Users see a failed login, and so does every retry until
the window ends. Tell them to mint a new token after the window. Break-glass is unaffected.

After a restore without `--bump-revision`, restart every port49d only after the first broker has logged its put-back line. Otherwise:

- a port49d restarted before then loads the restored marks, so it enforces none of the revocations that the restore lost;
- a port49d started after the restore writes its encrypted records below the revision that a port49d which ran across the restore knows. Its logins
  are denied `store_unavailable` until that process writes at the key.

The steps on [Restore from a backup](../operate/servers/restore.md) stop every port49d first and start it last, so neither happens there.

??? info "The band's log line and a token minted inside it"
    The log line names the time:
    `a token minted until <time> (5 minutes after this read) at a revision up to <N> is refused until <time>; restore with --bump-revision (step 2 of Restoring etcd from a snapshot) to end that`.
    A token minted inside the window keeps its mint time, so it stays refused until the band ends, 20
    minutes after the read, and pasting the same token again keeps failing.

## A superseded record that doesn't decode {#superseded-all}

If a login that sends the same token again fails `token_not_found`, and the log says
`etcd: superseded record "<prefix>v1/meta/superseded_all" does not decode`, delete that one key as etcd's root:

```sh title="On an etcd server"
etcdctl del /port49/v1/meta/superseded_all
```

The next purge writes it again. This fault only stops logins. It never lets anyone in.

## How we tested this

- The `--bump-revision` restore was measured on vEOS with etcd 3.6.15
  ([L35-restore-arista_eos.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L35-restore-arista_eos.md)).
- The container steps ran on the Compose stack with port49d and a broker on the restored store. A revocation made after the snapshot was missing from
  the store, and the first broker put it back.
- The systemd tab's etcd steps ran with the shipped `etcd-N.yaml` settings on three plain etcd 3.6.15 containers, including the switch of the
  client URLs to loopback and back. They did not run under systemd, or with port49d and a broker.
- There is no tested `etcdutl` restore of the Helm chart's example etcd.

## What each backup holds {#what-each-backup-holds}

[Turn on backups](../install/backups.md) says how to make them. This is what each file is for.

- **etcd:** the revocation marks, second factors, the links from principals to directory entries, and sessions. A snapshot holds
  the plaintext index (principal, device, username, certificate, `sid`). Each etcd cluster needs its own snapshot: the directory's, and each region's
  session etcd. Never copy a member's data volume instead.
- **`broker.state_dir`:** `marks.json` puts back the revocations a restore lost, and `witness.json` is how a broker tells a restore. When the
  broker issues certificates it also holds `issuing-ca.pem` and `issuing-ca.key`: whoever reads the backup can issue certificates your devices
  trust. With Helm the CA is the Secret `port49-issuing-ca`, which a backup of the namespace holds in the clear. Back it up with the broker's host. After a restore, the broker whose `state_dir` survived puts back the revocations the store lost, so it starts first.
- **port49d's spool directory:** accounting records, and `<accounting.spool_path>.restore.json`, port49d's record of the store's last state, so
  a restart still knows the store was restored. Two port49d with spools in one directory each keep their own record. The copies of the policy
  and the inventory (`.last_policy.yaml`, `.last_inventory.yaml`) and `.last_run.json` need no restore. port49d uses them only if the file on
  disk is one it refused, or to check the first inventory after a move to the inventory service. Whoever can write there as port49d's user can
  decide which policy port49d uses at its next start. port49d doesn't use copies that another user owns or can write.
- **port49-inventory's [`state_dir`](../reference/config/port49-inventory.md#state_dir)** (`/var/lib/port49-inventory`, the volume
  `inventory-state`, or the claim `data-<release>-inventory-0`): optional. It has the last inventory and the record of changes that the next sync is
  compared with. Without it, the service reads all devices again:
  [If port49-inventory doesn't start](../troubleshoot/inventory-key.md#service-does-not-start). After a restore, start the service only when it can read
  NetBox or Nautobot: [When port49 needs your approval](../operate/devices/held-changes.md#held-changes) says why.
- **port49-inventory's signing key:** port49d and the broker take only lists signed with it. Without a copy, a lost key means
  [a new one](../troubleshoot/inventory-key.md#new-signing-key). Keep it in another place than the key of the service's certificate, because whoever has
  both can give port49d other devices. The certificate's key needs no backup: you can issue a new certificate.
- **An enrollments export:** the second factors, sealed. The store it reads is made once by
  [`port49-broker init-enrollments`](../reference/commands/port49-broker.md#port49-broker-init-enrollments). The export seals only its
  envelope under the key current at export time: the records inside keep the key they were sealed with.
- **The memory store** (a trial without etcd): back up the directory holding [`broker.revocations_file`](../reference/config/port49d.md#broker-revocations_file).
  It has the marks, `enrollments.json` (the sealed enrollment store), the CRLs the broker verified, and `issuing-ca.pem` and `issuing-ca.key`
  (with `-next` or `-previous` copies during a CA rotation).

On Helm, a backup job that did not finish leaves `etcd-snapshot.new` (or `.new.part`) or `enrollments.new` on the volume, and every later run stops at
its first container until that file is a day old. The next run then removes it. To go on sooner, remove it yourself. [`port49_backup_job_failed`](../reference/alerts.md#port49_backup_job_failed) and [`port49_backup_unit_failed`](../reference/alerts.md#port49_backup_unit_failed) fire for a failed backup. Nothing warns about one that never ran.
