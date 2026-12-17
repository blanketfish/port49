---
title: Back up with Velero
description: Back up and restore a Helm release of port49 with Velero.
---

# Back up with Velero

A Velero restore that includes `port49-etcd` is a store restore, so the runbook below applies. It is the
repository's own file, so it matches the chart you run.

??? info "What was measured"
    On kind with Velero 1.18.4 and its node agent
    ([L89-kind.md](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L89-kind.md)):

    - A backup of both StatefulSets, a deleted namespace and a restore left both ready, with no refusal from
      the init containers' ownership check, the issuing CA unchanged, and a mint and a login working.
    - A restore with the StatefulSets at 0 replicas hung.
    - The restore order below, with the pods running and then scaled to 0, completed with `marks.json`, the CA
      and the spool intact.

--8<-- "deploy/helm/port49/examples/velero/README.md:5"
