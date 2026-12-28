---
title: Secrets in a secrets manager
description: Put port49's keys in a systemd credential, a Compose secret, Vault or External Secrets, and which of these port49 accepts.
---

# Secrets in a secrets manager

Let your secrets manager deliver port49's keys. You need a working [install](index.md). port49 reads
only files: the manager must write each secret to one, and the file must pass
[the secret-file rule](#the-secret-file-rule).

You change the config on **every port49d server**.

## Set it up

=== "systemd"

    systemd can hand port49d the encryption key so that no other user can read it. We tested this for port49d only, so leave the broker's key as it is.

    1. Run `sudo systemctl edit port49d` and add:

        ```ini title="/etc/systemd/system/port49d.service.d/override.conf"
        [Service]
        LoadCredential=encryption.key:/etc/port49/secrets/encryption.key
        ```
    2. Name the new place in [`secret_ref`](../reference/config/port49d.md#encryption-current-secret_ref):

        ```yaml title="/etc/port49/port49d.yaml"
        encryption:
          current: {id: e1, secret_ref: file:/run/credentials/port49d.service/encryption.key}
        ```
    3. Check the config and restart. Open sessions end. <a id="check-with-a-credential"></a>The credential exists only while the service runs, so a plain
       [`port49d check-config`](../reference/commands/port49d.md#port49d-check-config) refuses it, even if the key is fine. Don't restore a key because of that refusal. Check a copy of the
       config with the key's own path, the one in `LoadCredential=`, in its place:

        ```sh title="On the port49d server"
        sed 's#/run/credentials/port49d.service/#/etc/port49/secrets/#' /etc/port49/port49d.yaml | sudo tee /etc/port49/check.yaml >/dev/null
        sudo -u port49d port49d check-config --config /etc/port49/check.yaml &&
          sudo systemctl restart port49d
        sudo rm /etc/port49/check.yaml
        ```

    When you [rotate this key](../operate/keys/encryption-key.md), add a `LoadCredential=` line for the new file, and take out the old line before you delete the old file.

    Keep the TACACS+ keys in `/etc/port49/keys`. As credentials, each new one would need a restart.

=== "Containers"

    Compose's `secrets:` can carry the encryption key. The file on the host must belong to `root:65532` with mode 0440, because Compose ignores
    `uid`, `gid` and `mode`. We haven't tested this for the encryption key by itself.

    Keep the TACACS+ keys as the install made them. As Compose secrets, each new one would restart port49d.

=== "Helm"

    Use External Secrets. [The install](helm.md#3-make-the-secrets) has the steps, and the examples cover every Secret that the chart reads. What works:

    | Tool | TACACS+ keys | Encryption key |
    |---|---|---|
    | External Secrets | yes | yes |
    | Vault Agent injector | no: a new key needs new pods | yes, with `vault.hashicorp.com/agent-run-as-same-user: "true"` |
    | Secrets Store CSI driver | no | no: port49 refuses its files |

    !!! warning "Save the encryption key as base64"
        It is 32 raw bytes, and a secrets manager stores text. External Secrets decodes it (`decodingStrategy: Base64`). With Vault Agent, decode it in the template.
        `kubectl -n port49 describe secret port49-encryption` must show 32 bytes.

    **The issuing CA,** for OIDC and a directory password, is one Vault secret. `external-secret-install.yaml` copies all its fields to the Secret `port49-issuing-ca`. Make it once with
    [`port49d key issuing-ca new`](../reference/commands/port49d.md#port49d-key-issuing-ca-new). `-cas=0` refuses to overwrite a CA:

    ```sh title="Where you run kubectl and helm"
    port49d key issuing-ca new --json | vault kv put -mount=secret -cas=0 port49/issuing-ca -
    ```

    !!! warning "Don't use a ClusterSecretStore without `conditions`"
        It lets anyone who can create an ExternalSecret in any namespace read your TACACS+ keys. `external-secret-clusterstore.yaml`
        shows how to limit it.

    If you mount a Secret yourself, use `defaultMode: 0440` with `fsGroup: 65532`, and never `subPath`: such a file never updates.

**You should see:** port49d starts, and its log has no line that refuses the file.

## Rotate the issuing CA {#rotate-the-issuing-ca}

With External Secrets, rotate in the manager's copy, `port49/issuing-ca`, in three steps: [`stage`](../reference/commands/port49d.md#port49d-key-issuing-ca-stage), then
[`switch`](../reference/commands/port49d.md#port49d-key-issuing-ca-switch), a day later [`finish`](../reference/commands/port49d.md#port49d-key-issuing-ca-finish).
`-cas` refuses a write after another one. Run each step with its word in place of `stage`:

```sh title="Where you run kubectl and helm"
v=$(vault kv metadata get -mount=secret -field=current_version port49/issuing-ca) &&
  vault kv get -mount=secret -format=json -field=data port49/issuing-ca | port49d key issuing-ca stage | vault kv put -mount=secret -cas="$v" port49/issuing-ca - &&
  kubectl -n port49 annotate externalsecret port49-issuing-ca force-sync="$(date +%s)" --overwrite &&
  kubectl -n port49 describe secret port49-issuing-ca
```

Restart the brokers only when `describe` lists exactly these files; if not yet, run `describe` again:

| After | The Secret has |
|---|---|
| `stage` | `issuing-ca.pem`, `issuing-ca.key`, `issuing-ca-next.pem`, `issuing-ca-next.key` |
| `switch` | `issuing-ca.pem`, `issuing-ca.key`, `issuing-ca-previous.pem` |
| `finish` | `issuing-ca.pem`, `issuing-ca.key` |

```sh title="Where you run kubectl and helm"
kubectl -n port49 rollout restart statefulset/port49-broker &&
  kubectl -n port49 rollout status statefulset/port49-broker
```

If a block stops, run it again: a step that is done says so and changes nothing. After `finish`, a broker trusts the old CA until it restarts, and Vault's older versions hold
the old key: destroy them (`vault kv destroy`). We haven't run these lines against a real Vault.

## Who can read these Secrets {#who-can-read-these-secrets}

Whoever may read the Secrets in port49's namespace can sign in to every device as anyone. The Secret `port49-issuing-ca` holds the key that signs people's
certificates, and port49 doesn't ask the broker whether it issued a certificate it is shown. The same people also hold the TACACS+ keys and the etcd certificates.

- Give port49 a namespace of its own.
- Give `get`, `list` and `watch` on Secrets there to port49's admins only. The right to create pods there comes to the same.
- Turn on encryption of Secrets at rest in your cluster's etcd.
- A backup of the namespace holds the Secrets in the clear, unless you encrypt it or leave Secrets out ([Velero](velero.md)).
- If the key leaked, [rotate the CA](../operate/keys/issuing-ca.md#leaked) without the day's wait.

## How port49 reads secret files

A config or policy never holds a secret, only its place, as `secret_ref`:

- `file:/etc/port49/keys/core-v1` is a file. Prefer this.
- `env:PORT49_KEY_CORE_V1` is an environment variable. A new one needs a restart, and `docker inspect` shows it.

If you pasted a secret there by mistake, change that secret.

A policy can take keys only from [`key_secret_refs.file_dir`](../reference/config/port49d.md#key_secret_refs-file_dir), or from a variable that starts
with [`env_prefix`](../reference/config/port49d.md#key_secret_refs-env_prefix). So keep the encryption key outside that folder.

### The secret-file rule

port49 refuses a secret file that someone else could read or change. The file passes when:

- its owner is the user that port49 runs as, or root
- others have no access, and only the owner can write. 0400, 0440 and 0600 pass, 0644 doesn't.
- a group that can read it is one of port49's own. Debian's `ssl-cert` isn't.
- no access list (ACL) entry lets in anyone else
- no one but root or port49's user can write to any folder above it
- if it is a link, a TACACS+ key's real file is under `file_dir`

The log line that refuses a file names it and the fix. For example, `the directory /etc/port49 is mode drwxrwxr-x, writable by others than its
owner` means: run `chmod go-w /etc/port49`, and restart port49d.

### Adding a key file {#when-a-key-file-is-not-there-yet}

Put the new file in place first, then add the policy line that names it. Never change a file that is in use: port49d keeps what it read at its start, and the alert
[`port49_key_secret_files_changed`](../reference/alerts.md#port49_key_secret_files_changed) fires.

**Next:** [Rotate a TACACS+ key](../operate/keys/device-key.md).

When you need it: [every check on a secret file](../agents/servers.md#secret-file-checks), and how we tested [systemd and Compose](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L84-systemd-docker.md),
[External Secrets and `subPath`](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L82-kind.md), and
[Vault and the CSI driver](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L83-kind.md).
