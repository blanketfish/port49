# Velero, file-system backup of a release's volumes

Measured on kind (lab entry L89, `tests/lab/results/L89-kind.md`): the chart README's "Velero" section has the result. Velero skips a hostPath volume with only a warning: check every claim has a pod volume backup after each backup (chart README).

## What the backup holds

The backup holds the broker state and the accounting spool of each port49d.

The bucket alone holds more. Velero encrypts only the volume data, under the repository key. It stores
the namespaces' Secrets as it reads them, unencrypted: the Secret `port49-issuing-ca`, with `issuing-ca.key`,
the issuing CA's private key (whoever reads the bucket can issue certificates your devices trust), the TACACS+ keys, the store's encryption key, the
etcd CA and client identities, and the TLS key. Read access to the bucket is enough to take them. The
repository key protects the volumes and nothing else. Protect the bucket like the CA key.

## Requirements

1. The repository key is yours, from a Secret, created BEFORE Velero is installed and before the first
   backup. Velero's default repository password is a well-known static value, and Velero writes that
   Secret itself when it starts and finds none. A repository made under the default key keeps it, so a
   backup made first is encrypted with a key everyone knows. Generate the key and create the Secret from
   a file, never from a value on the command line:

    ```sh title="Where you run kubectl and helm"
    mkdir -p -m 0700 ~/port49-secrets
    (umask 077; head -c 32 /dev/urandom | base64 > ~/port49-secrets/repository-password)
    kubectl create namespace velero
    kubectl -n velero create secret generic velero-repo-credentials --from-file=repository-password="$HOME/port49-secrets/repository-password"
    velero install ...
    ```

    Keep a copy outside the cluster, and outside any repository: a restore into a new cluster needs it. If Velero already runs and
    has made no backup, delete the Secret Velero made, create yours, and restart the Velero deployment.

2. Apply `schedule.yaml` only after step 1.
3. The bucket must be encrypted at rest (server-side encryption in the object store).
4. Access to the bucket is limited to the backup's own credentials: no other principal, no public access,
   no credentials shared with another workload.

## Pinning the plugin

`velero install --plugins` cannot take an image by digest: Velero names the plugin's init container after
the reference, and a digest makes that name invalid. Give it the tag, then check the running pod's
`imageID` (`kubectl -n velero get pods -o jsonpath='{..initContainerStatuses[*].imageID}'`) against the
digest you reviewed, or mirror the plugin by tag into a registry you control.

## Restore

A Velero restore that includes `port49-etcd` is a store restore. It puts the store back to the moment of the
backup.

!!! warning "A restore brings back revoked access"
    - Revocations made since the backup are lost, so a revoked principal or certificate is admitted again
      until you re-issue the revocation.
    - Undos made since the backup are lost, so a person whose revocation you undid is blocked again.
    - Second factors you reset since the backup work again. Those enrolled since then are gone.
    - Tokens used since the backup work again until they expire.

    Step 2 deletes those tokens, step 8 re-issues the revocations, and step 10 the undos and the resets. No broker or port49d may
    reach the restored store before step 9, so steps 2 and 8 finish first. Step 2 is step 3 of
    [Restoring etcd from a snapshot](https://blanketfish.github.io/port49/latest/operate/servers/restore/).

Do not count on port49d or the broker noticing the restore. The backup also restores port49d's
`<accounting.spool_path>.restore.json` and the brokers' `witness.json`. port49d can tell the restore only if its
`restore.json` is newer than the etcd copy, which is usual on a store with writes in the backup window and not
on an idle one. A broker tells it on the same terms: its `witness.json` is then newer than the restored one.
When a broker tells it, it purges once more the first time it takes over the store's records, and says so.
When port49d tells it, it also arms the 5-minute window, because a Velero restore cannot use
`--bump-revision`: see "What you see after step 9" below. So make the restore in the order below, with nothing
reaching the store until the end.

Run step 2 in this directory (`deploy/helm/port49/examples/velero/`), which holds `restore-unspent.yaml`;
step 8 from the repository root. `<release>` is your Helm release name, `<backup>` the Velero backup,
`<brokers>` and `<port49d>` the `broker.replicas` and `port49d.replicas` you run, `<prefix>` the store
prefix (`/port49/` by default), and `<restore>` a name for the restore of `port49`, new each time you make
one (`port49-restore-1`, then `port49-restore-2`).

**Do not restore `port49` with its StatefulSets at 0 replicas** (a resource modifier setting
`/spec/replicas` to 0, as the `restore-scale-zero.yaml` of earlier versions of this page did). Velero's
file-system restore copies a volume through the pod that mounts it, and at 0 replicas there is none:
measured on kind in [L89](https://blanketfish.github.io/port49/latest/agents/lab-register/#l89) cell (c), run 42053716808, the restore stayed `InProgress` past 8 minutes with
every pod volume restore at `New` and its pod absent. It does not finish. If you started one, see
"Recovering from a restore at 0 replicas" below.

So the pods run for the restore, and etcd is held down while they do, so none of them reaches the store.

**First, silence the alerts for the restore's window.** This order keeps port49d away from the store for
longer than 5 minutes, so `port49_target_absent` (page, 5m) fires, and `port49_target_down` (page, 2m) fires
if step 4's pods crash-loop while etcd is held down. Silence both, and the etcd rules, in Alertmanager for
the length you expect the restore to take, and remove the silence after step 11. Expect
`port49_store_restore_detected` (ticket) afterwards; step 9 says why.

**Then, if a GitOps controller manages the release, suspend it for both namespaces.** These follow Argo
CD's and Flux's documented commands and are not measured in port49's lab ([L89](https://blanketfish.github.io/port49/latest/agents/lab-register/#l89) runs no GitOps controller).
Argo CD with
auto-sync or self-heal, or Flux, puts back what this order takes away: it re-creates the
HorizontalPodAutoscaler that step 4 leaves out and reverts step 6's scale to 0, so brokers and port49d
start before etcd is back or before step 8 re-issues the revocations.
**Skipping this can admit a revoked principal** until step 8 runs.

For each Argo CD Application that manages `port49` or `port49-etcd`, first note its sync policy: copy
the `.spec.syncPolicy.automated` object of `argocd app get <app> -o json` as it is (its `prune`,
`selfHeal`, `allowEmpty` and `enabled`), so step 11 restores exactly that. Suspend the parent too when
the app is managed by another (app-of-apps, or generated by an ApplicationSet): the parent's next sync
turns the child's sync back on. For a parent Application, suspend it the same way, first. For an
ApplicationSet, first suspend the Application that syncs the ApplicationSet itself, if one does (or it
puts the ApplicationSet back as Git has it), then keep the ApplicationSet from overwriting the child's
sync policy: add `.spec.syncPolicy` to its `spec.ignoreApplicationDifferences`
(`- jqPathExpressions: [.spec.syncPolicy]`), and remove that again after step 11 (first,
check your Argo CD version supports `ignoreApplicationDifferences`). Then:

```sh title="Where you run kubectl and helm"
argocd app set <app> --sync-policy none
```

Under Flux, suspend every HelmRelease and every Kustomization that applies `port49` or `port49-etcd`
(the etcd example is plain manifests, reconciled by a Kustomization):

```sh title="Where you run kubectl and helm"
flux suspend helmrelease <name> -n <namespace>
flux suspend kustomization <name> -n <namespace>
```

Then:

```sh title="Where you run kubectl and helm"
kubectl delete namespace port49 port49-etcd
```

1. etcd alone. No port49d or broker exists yet, so nothing reaches the store.

    <!-- l89:etcdrestore:begin -->
    ```sh title="Where you run kubectl and helm"
    velero restore create --from-backup <backup> --include-namespaces port49-etcd --wait
    kubectl -n port49-etcd wait --for=condition=Ready pod -l app.kubernetes.io/name=etcd --timeout=5m
    ```
    <!-- l89:etcdrestore:end -->

2. The token delete (step 3 of Restoring etcd from a snapshot), from a one-shot pod holding etcd's root client certificate (the
   Secret `port49-etcd-root`, as `etcd-init-job.yaml` uses it). Edit `PREFIX` in the file if your prefix is
   not `/port49/`.

    <!-- l89:deletejob:begin -->
    ```sh title="Where you run kubectl and helm"
    kubectl apply -f restore-unspent.yaml
    state=
    for i in $(seq 120); do
      state=$(kubectl -n port49-etcd get job/restore-unspent -o jsonpath='{.status.conditions[?(@.status=="True")].type}')
      case "$state" in *Complete*|*Failed*) break ;; esac
      sleep 2
    done
    kubectl -n port49-etcd logs job/restore-unspent --all-containers || true
    case "$state" in
      *Complete*) kubectl -n port49-etcd delete job/restore-unspent ;;
      *) echo "restore-unspent did not complete ($state): read its log above, and do not go on to step 3" >&2; exit 1 ;;
    esac
    ```
    <!-- l89:deletejob:end -->

    This ends when the Job completes or fails, and prints its log either way. If it did not complete, do not
    go on: the log says why. Each delete is its own container (`unspent`, `judged`, `judged-bundle`), so
    `kubectl -n port49-etcd logs job/restore-unspent -c unspent` shows one, and
    `kubectl -n port49-etcd describe job/restore-unspent` has its pods. Delete the Job before applying it
    again. The deletes need a quorum of etcd, not every member: one member not yet answering after the
    restore is fine as long as the Job completes. `context deadline exceeded` from every container means
    no quorum: bring etcd's members back before trying again. The Job runs etcdctl from etcd's own image,
    so it needs no egress.

3. Hold etcd down: `kubectl -n port49-etcd scale statefulset/etcd --replicas=0`.
4. Restore `port49`, without the HorizontalPodAutoscaler (the chart's `autoscaling.enabled`): a pod it
   added while the pods run would have a claim with no backup, and step 5 would find a pod with no line.
   Step 11 brings it back. Its pods start, so the node agent can restore their volumes, and with etcd down they
   cannot reach the store. The lab cannot hold its etcd down apart from the release (one namespace), so
   [L89](https://blanketfish.github.io/port49/latest/agents/lab-register/#l89) (d) runs this command with its etcd up.

    <!-- l89:restore:begin -->
    ```sh title="Where you run kubectl and helm"
    velero restore create <restore> --from-backup <backup> --include-namespaces port49 \
      --exclude-resources horizontalpodautoscalers.autoscaling --wait
    ```
    <!-- l89:restore:end -->

5. Check that the volumes came back, by the restore's name. This prints the restore's phase, then one
   line per pod volume restore:

    <!-- l89:volumes:begin -->
    ```sh title="Where you run kubectl and helm"
    kubectl -n velero get restore <restore> -o jsonpath='{.status.phase}{"\n"}'
    kubectl -n velero get podvolumerestores -l velero.io/restore-name=<restore> -o custom-columns=PHASE:.status.phase,POD:.spec.pod.name,VOLUME:.spec.volume
    ```
    <!-- l89:volumes:end -->

    The phase must be `Completed`, and there must be a `Completed` line with volume `data` for every
    broker pod (`<release>-broker-0`, `-1`, ...) and every port49d pod (`<release>-port49d-0`, ...). A
    pod with no line did not have its volume restored. A line still `New` or `InProgress` is still copying: run the
    check again. **Never go on to step 7 while the restore or any of these lines is not `Completed`.** A
    broker that starts on an empty `state_dir` puts back none of the revocations the store restore lost.
    If one is missing or `Failed`, stop: no broker or port49d has reached the store, so start over from
    the first command with a new `<restore>`.

6. Scale both StatefulSets to 0, and wait until no port49 pod is left.

    <!-- l89:scalezero:begin -->
    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 scale statefulset/<release>-broker statefulset/<release>-port49d --replicas=0
    kubectl -n port49 wait --for=delete pod -l app.kubernetes.io/name=port49 --timeout=3m
    ```
    <!-- l89:scalezero:end -->

7. Bring etcd back: `kubectl -n port49-etcd scale statefulset/etcd --replicas=3`, and wait for it as
   step 1 does.
8. Then, with no broker and no port49d running, re-issue the revocations made since the backup (step 4
   of Restoring etcd from a snapshot). The script leaves the brokers at the 0 it finds. Run it from the repository root.

    <!-- l89:revoke:begin -->
    ```sh title="Where you run kubectl and helm"
    deploy/helm/port49/scripts/revoke-offline.sh port49 <release> -- --principal user:bob@example.com
    ```
    <!-- l89:revoke:end -->

9. The brokers first, a broker whose `broker.state_dir` survived the restore first (the check in step 5
   showed every broker's volume restored, so any of them does); then port49d.

    <!-- l89:scaleup:begin -->
    ```sh title="Where you run kubectl and helm"
    kubectl -n port49 scale statefulset/<release>-broker --replicas=<brokers>
    kubectl -n port49 rollout status statefulset/<release>-broker --timeout=10m
    kubectl -n port49 scale statefulset/<release>-port49d --replicas=<port49d>
    kubectl -n port49 rollout status statefulset/<release>-port49d --timeout=10m
    ```
    <!-- l89:scaleup:end -->

    **What you see after step 9.** port49d usually logs `the session store was restored from a snapshot`
    (its `<accounting.spool_path>.restore.json` is newer than the etcd copy) and `port49_store_restore_detected` fires. This
    restore did not use `--bump-revision`, so for the 5 minutes after port49d's read **every token a user
    mints is refused `token_spent` (FAIL)**: the new timeline's revisions sit below the old `high_header`.
    Users see a failed login, and so does every retry until the window ends. The log line names the
    time (`a token minted until <time> (5 minutes after this read)`). Tell users to mint a new token after it: a
    token minted inside the window keeps its mint time, so it stays refused until the band ends (20 minutes
    after the read), and a user who pastes the same token again keeps failing. A fresh mint after the window
    is served. No restored token is accepted at any point. Break-glass is unaffected. The band itself lasts 20 minutes,
    but only tokens minted in its first 5 are refused.

10. [Reset the second factor](https://blanketfish.github.io/port49/latest/operate/people/reset-second-factor/) again of each person who was reset
    since the backup, and let those who enrolled since then enroll again at once. Step 4 of Restoring etcd from a snapshot lists them. Then undo again
    what you undid since (step 6 there).
11. Bring back what step 4 left out, and resume what you suspended first. With a GitOps controller,
    resuming it does both (unmeasured, as above). Under Argo CD, put back the `automated` object you
    noted, exactly, children first, then any parent and the Application that syncs an ApplicationSet:

    ```sh title="Where you run kubectl and helm"
    argocd app patch <app> --type merge -p '{"spec":{"syncPolicy":{"automated":<noted JSON>}}}'
    ```

    Under Flux, resume each one you suspended:

    ```sh title="Where you run kubectl and helm"
    flux resume helmrelease <name> -n <namespace>
    flux resume kustomization <name> -n <namespace>
    ```

    Without one, upgrade the release to the chart version it runs, which re-creates the
    HorizontalPodAutoscaler and changes nothing else:

    ```sh title="Where you run kubectl and helm"
    helm upgrade <release> <chart> --version <version> -n port49 --reuse-values
    ```

With the chart's `autoscaling.enabled`, the HPA is not restored (step 4) until step 11.

### Recovering from a restore at 0 replicas

A restore made with the StatefulSets at 0 replicas waits for pods that never start, and Velero restores
one at a time, so it holds up every restore after it. No broker or port49d ran, so nothing reached the
store. Restart Velero, delete that restore (`<restore>` here is its name), then start over from the first
command above with a new `<restore>`. Measured on kind in [L89](https://blanketfish.github.io/port49/latest/agents/lab-register/#l89) cell (d), run 42058930263, on (c)'s hung
restore: after these commands the restore was gone and no restore was `New` or `InProgress`.

<!-- l89:recover:begin -->
```sh title="Where you run kubectl and helm"
kubectl -n velero rollout restart deployment/velero
kubectl -n velero rollout status deployment/velero --timeout=5m
velero restore delete <restore> --confirm
kubectl -n velero wait --for=delete restore/<restore> --timeout=5m
```
<!-- l89:recover:end -->

Prefer restoring etcd from the `etcdctl snapshot` CronJob (`backup-cronjob.yaml`) with `--bump-revision`,
as Restoring etcd from a snapshot gives it, and use Velero for the other volumes. A file-system copy of a live etcd member is
crash-consistent at best, and the three members are copied at different moments; whether a busy member's
database survives that is unmeasured. [L89](https://blanketfish.github.io/port49/latest/agents/lab-register/#l89) measured one restore on an idle cluster.

The data-directory init containers refuse a volume whose files are not owned by uid 65532 (see the
chart README), so what a restore does to ownership, group and mode matters. [L89](https://blanketfish.github.io/port49/latest/agents/lab-register/#l89) (a) measured it on kind:
owner, group and mode of `state/`, `issuing-ca.key` and the spool directory were unchanged, and both
StatefulSets became ready with no refusal from the init containers' ownership check. That run kept the CA in
the volume. It is now a Secret, which Velero restores with the namespace: measured with the CA in the volume,
not yet with the Secret (the test now checks the CA by the fingerprint the brokers log and by a hash of the Secret's certificate).
