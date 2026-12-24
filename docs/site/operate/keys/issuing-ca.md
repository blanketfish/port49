---
title: Rotate the issuing CA
description: Keep every broker on the same certificate authority, and replace it with an overlap so issued certificates stay valid.
---

# Rotate the issuing CA {#the-issuing-ca}

This page applies only when the broker issues certificates (`broker.identity.issuance` is set). At the end every broker issues
from the new CA, and certificates already issued kept working throughout.

## Every broker needs the same CA

Every broker on one store must issue from the same CA. It is two files in [`broker.state_dir`](../../reference/config/port49d.md#broker-state_dir), `issuing-ca.pem` and
`issuing-ca.key`. The store records the CA's fingerprint, never its key.

- Run `init-issuer` **once**, on one broker, at first install ([each install guide](../../install/index.md) has the step).
  Then copy both files to the others. Never run `init-issuer` on a second broker: it makes a different CA.
- If the CA was lost, don't run it either. Restore both files from another broker or a backup. Certificates from the old CA
  don't work with a new one.
- Each broker's start prints `issuing as <subject> (sha256:<fingerprint>), valid until <date>`. The fingerprints must match
  on every broker.

A broker whose CA doesn't match the record refuses to start. The line names what to do. Look for `issuance: this broker's issuing CA (...)` in the broker's journal or `kubectl logs`, and see [systemd](../../fix/wont-start-systemd.md) or
[Helm](../../fix/wont-start-helm.md).

!!! danger "Don't reach for `forget-issuer`"
    It is for one case only: every broker lost the CA and no copy exists. After it, every certificate the old CA issued
    stops working. Stop every broker on the store before starting one on another CA.

    Command reference: [`port49-broker forget-issuer`](../../reference/commands/port49-broker.md#port49-broker-forget-issuer).

    ```sh title="On the broker server"
    port49-broker forget-issuer --current sha256:<fingerprint>
    ```

## Rotate the CA {#rotate-issuer}

`rotate-issuer` replaces the CA with an overlap, so certificates already issued stay valid. Run it on **one** broker, twice,
with copies between:

1. **Stage.** Run `rotate-issuer`. It makes `issuing-ca-next.pem` and `issuing-ca-next.key`. Copy the **certificate only**
   (`issuing-ca-next.pem`) to every other broker and restart each, so every broker trusts it. The key stays on this broker,
   which loads the CA only at its start, so restart it too before it promotes.
2. **Promote.** Run `rotate-issuer` again on the same broker. The current certificate becomes `issuing-ca-previous.pem` and
   the staged pair becomes current. Copy `issuing-ca.pem`, `issuing-ca.key` and `issuing-ca-previous.pem` to every other
   broker, remove the staged `issuing-ca-next.pem` there, and restart each, and this one too. Each issues with the new CA
   and still trusts the previous one.
3. **Retire.** After [`certificate_lifetime`](../../reference/config/port49d.md#broker-identity-issuance-certificate_lifetime) has passed since the promotion, remove `issuing-ca-previous.pem` from every
   broker and restart each.

Step 1 before step 2 keeps anyone out. A broker that trusts the staged certificate can verify a certificate issued under it
the moment another broker promotes.

A promotion is refused while a previous CA from an earlier rotation is still there. An interrupted promotion, or an expired
CA, is recovered by running `rotate-issuer` again (twice for an expired CA), restarting every broker after each. The alerts
[port49_issuing_ca_expiring](../../reference/alerts.md#port49_issuing_ca_expiring) and
[port49_issuing_ca_missing](../../reference/alerts.md#port49_issuing_ca_missing) say when.
