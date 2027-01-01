---
title: Back up with Velero
description: Back up a Helm release of port49 with Velero, without losing the keys or leaking them.
---

# Back up with Velero

Copy port49's volumes every night with Velero, a backup tool for Kubernetes. You need a [Helm install](helm.md) and a storage
bucket. Keep the [etcd snapshots](backups.md) too: they are the better way to restore etcd.

Run the commands **where you run kubectl and helm**.

## 1. Protect the bucket

!!! warning "Whoever reads the bucket gets every key"
    Velero stores Kubernetes Secrets unencrypted: the issuing CA's key (with it, anyone can issue certificates your devices trust), your TACACS+
    keys, the encryption key and the etcd certificates.

Turn on encryption in the bucket, and give access to Velero alone.

## 2. Make Velero's own key first

Velero encrypts the volumes with a password. If you don't set one before you install Velero, it uses one that everybody knows.

```sh title="Where you run kubectl and helm"
mkdir -p -m 0700 ~/port49-secrets
(umask 077; head -c 32 /dev/urandom | base64 > ~/port49-secrets/repository-password)
kubectl create namespace velero
kubectl -n velero create secret generic velero-repo-credentials \
  --from-file=repository-password="$HOME/port49-secrets/repository-password"
```

Keep a copy of `repository-password` outside the cluster: a restore into a new cluster needs it.

### If the password leaks {#repository-password}

Don't just change the Secret: Velero needs the old password for the backups it has already made. Take access to the bucket away from
everyone but Velero, and replace the secrets that were in the backups. We have no tested way to change the password.

## 3. Install Velero and its schedule

1. Install Velero with its node agent, as [Velero's guide](https://velero.io/docs/main/file-system-backup/) says. If Velero is already there with the
   default password and has made no backup, delete that Secret, make yours, and restart Velero.
2. Check that Velero can copy your volumes. It skips a volume of the type hostPath with only a warning:

    --8<-- "deploy/helm/port49/README.md:velero_hostpath"

    **You should see:** nothing. Move any volume it names to another storage class.
3. Apply port49's schedule, one backup each night, kept for 14 days. Then make a first backup:

    ```sh title="Where you run kubectl and helm"
    kubectl apply -f deploy/helm/port49/examples/velero/schedule.yaml
    velero backup create port49-first --from-schedule port49-daily --wait
    ```

## Check each backup

A backup can say `Completed` and still miss a volume. This lists the volumes that are missing from one:

--8<-- "deploy/helm/port49/README.md:velero_claims"

**You should see:** nothing.

## Before you need a restore

Read [the restore steps](https://github.com/blanketfish/port49/blob/main/deploy/helm/port49/examples/velero/README.md#restore) now. Their order matters:

- A restore brings back access that you revoked since the backup. The steps revoke it again before port49 starts.
- Second factors that you reset since the backup work again. The steps say when to reset them again.
- Never restore while port49 is scaled to 0 replicas. The restore never finishes.

We tested one backup and restore on a small, idle test cluster
([notes](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L89-kind.md)). We haven't tested a busy one.

**Next:** [Turn on monitoring](monitoring.md).
