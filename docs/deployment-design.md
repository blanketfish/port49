# Deployment design

The choices behind the three deployments, for someone changing the units, the Compose stack or the chart.

## systemd

The `port49-server` package gives three units. `port49d.service` runs as `port49d`,
`port49-broker.service` as `port49-broker` and the optional `port49-inventory.service` as
`port49-inventory`. The users are separate on purpose: no process holds both etcd identities, and only the
inventory service can read the key that signs the inventory. The package creates them with `sysusers.d`, and `tmpfiles.d` makes
`/etc/port49` and its `keys`, `secrets`, `etcd` and `broker` subdirectories.

`port49d` needs no file capability to bind port 49. The unit grants `CAP_NET_BIND_SERVICE` as an
ambient capability and bounds the process to it.

### ProtectSystem=true, not strict

port49 won't read a key or secret if any directory above it can be written by a group or by other
users, because they could replace the file. It skips this check for a directory above the one holding
the file when that directory is on a read-only mount, since nothing there can change. The directory
holding the file is never skipped, because a read-only bind of a host directory that others can write
is still writable on the host (`internal/fence/fence_linux.go:129`, `:383`). See [the secret-file rule](https://blanketfish.github.io/port49/latest/install/secret-managers/#the-secret-file-rule).

`ProtectSystem=strict` or `full`, or `ReadOnlyPaths=/etc`, would make `/etc` read-only inside the unit.
A group-writable `/etc/port49` on the host would then pass the check, and port49 would read keys from a
directory that others can write. `ProtectSystem=true` makes only `/usr`, `/boot` and `/efi` read-only.
The units also set `NoNewPrivileges=yes`, `PrivateTmp=yes`, `ProtectHome=yes` and a capability bound,
which leave `/etc` writable. The unit test in `tests/shapes` holds each of these.

## Helm: the volume root

The chart sets `fsGroup: 65532` with `fsGroupChangePolicy: OnRootMismatch`, and `fsGroup` also acts on a
PVC's root. Two rules meet there.

With `OnRootMismatch`, the kubelet walks the whole volume at a pod's start unless the root is group
65532, includes 0770 and has setgid. Its walk adds group write to everything it reaches. port49 refuses
to read a file under a group-writable directory, unless the directory is sticky and root-owned.

So the `data-dir` init container, running as root before the process starts, does three things:

1. It sets the volume root to `root:65532` mode 3770. The kubelet then never walks it again, and
   port49 accepts the sticky, root-owned directory.
2. It makes the data directory with an explicit `chmod 0700`.
3. It repairs everything below the data directory to owner-only, so a walk that happens anyway (a
   restore, or a driver that walks regardless) changes nothing the process sees.

The files port49 checks this way (policy, inventory, device keys, the sealing key) never live on a PVC.
A cluster that forbids root init containers needs a volume root provisioned 3770 `root:65532` instead.
If `data-dir` fails, the pod sits in `Init:` and `kubectl describe pod` says why, so nothing starts with
the wrong permissions. That the key Secret volume is readable under `fsGroup` was measured in
[L82](https://blanketfish.github.io/port49/latest/agents/lab-register/#l82).

## Helm: the Service and the pod's ports

The TLS listener's Service has the same traffic policy as the TACACS+ one. Its port was not dialled.
The pod sets `net.ipv4.ip_unprivileged_port_start` to 0 so the non-root process can bind 49, and a cluster
that forbids that sysctl needs a different arrangement, which the chart does not offer.

Host networking passed in the lab, on a namespace relabelled `privileged`. The chart offers none, because
its namespace runs at Pod Security `baseline`. Kubernetes also refuses a pod's
`net.ipv4.ip_unprivileged_port_start` sysctl on the host network, so a host-network pod needs that sysctl
removed. Binding port 49 as the non-root user then depends on the node's own value, which is 1024 on an
ordinary host: set it to 0 there or give the container a capability to bind. A kind node's value is
inferred to be 0, not read.

## Smoke tests

Each deployment has a smoke test that CI runs.

| Target | What it does |
|---|---|
| `make systemd-smoke` | Installs the package under systemd in a container and drives it. CI runs it from `.github/workflows/systemd.yml`. |
| `make compose-smoke` | Brings the Compose stack up on a fresh PKI, logs a device in, recreates every container with its volumes kept, and checks that the session, a token [minted](https://blanketfish.github.io/port49/latest/reference/words-we-use/) before the recreate and the broker's `broker.state_dir` survived. It also checks that port49d names all three etcd members at or above the version floor, that a device key version added by writing a file takes effect with no restart, that an admin revoke with no key press is refused, that the [break-glass](https://blanketfish.github.io/port49/latest/reference/words-we-use/) revoke and lift work, and that no secret is in any container's environment. CI runs it on every pull request. |
| `make kind-smoke`, `make kind-smoke-red` | Run the chart on a kind cluster, whose nodes are privileged containers. CI runs them from `.github/workflows/kind.yml`. |

`make kind-smoke` runs every cell of the kind smoke on one cluster, which takes about half an hour. CI
splits the cells into groups, each on its own cluster and at the same time: `make kind-smoke
KIND_GROUP=core`, `policy`, `inventory`, `issuer` or `eso`. The groups are listed in `tests/kind/groups.go`. A test fails
when a cell is in no group or in two, and when the workflow's jobs are not the groups. A new cell goes into
one group there. The check named `kind-smoke`, the one a pull request must pass, is a summary job. It is
green only when every group succeeded, so a failed, cancelled or skipped group turns it red.

The kind smoke checks the volume root against a real kubelet. Its two-generation cell uses a volume type
the kubelet applies `fsGroup` to (a `local` volume or csi-hostpath, never kind's default hostPath
class, which never applies it). It installs, deletes the pod, and checks that the broker starts again,
the root is `3770 root:65532`, and a sentinel file in `state/` (made by a debug pod, owned by 65532,
0600) is still 0600. Run first with the old 2755 root, the walk must give the sentinel group write
(0660), which proves the cell detects the fault. The issuing CA is a mounted Secret and not in `state/`,
so the broker's own files are not the probe.

The systemd and kind smokes refuse to start locally on a host with a TPM or a security key
(`/dev/tpm0`, `/dev/tpmrm0`, a Yubico device on the USB bus). Their container holds `CAP_SYS_ADMIN`
with no AppArmor profile and is not an isolation boundary. The refusal is one line that names the
device it found.

## The chart's checks

The chart's render checks run on a Go stand-in renderer (`make test`) and on real helm 3.22.0
(`make helm-test`, a CI job). The kind smoke installs the chart on a cluster with port49's own etcd
(green in CI, run 41155086403).

## How READMEs feed the site

The install, upgrade and troubleshoot pages of each deployment are sections of that deployment's
README under `deploy/`, so the README read on GitHub and the page read on the site cannot drift. A
section is marked in the README with `<!-- --8<-- [start:install] -->` and `[end:install]`, and a page
includes it with `--8<-- "deploy/systemd/README.md:install"` on a line of its own. Edit the README,
not the page.
