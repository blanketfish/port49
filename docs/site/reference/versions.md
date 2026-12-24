---
title: Versions
description: How port49 numbers its releases, what 0.x and 1.0.0 promise, and how to read the version of a running binary.
---

# Versions

port49 uses [Semantic Versioning](https://semver.org/).

| Version | What it means |
|---|---|
| `v0.1.0` | The beta. |
| `0.x` | A release may change the configuration. Its release notes say what to change, so read them before you upgrade. |
| `1.0.0` | The compatibility promise. From here on, only a new first number may break your setup. |

Everything in a release has the same version: the packages, the container image, the Helm chart, the Python package and the Ansible collection. Keep the
`port49` on your workstations at the version of your servers. We haven't tested a mix.

## Which version of these docs you are reading

| Address | What it is |
|---|---|
| `/latest/` | The newest release. Before the first release, it is the same as `/dev/`. |
| `/0.1/`, `/0.2/`, ... | One release line, with its latest fixes. |
| `/dev/` | Code that no release has yet. |

Pick yours with the version selector at the top of the page. If your server says `port49d 0.1.0`, read `/0.1/`.

## See which version you have

```sh title="On your workstation"
port49 --version
```

```sh title="On the port49d and broker servers"
port49d --version
port49-broker --version
```

```sh title="On the inventory sync server"
port49-inventory --version
```

Each prints its name and version, such as `port49d 0.1.0`. A program that you built from source prints a git description, or `dev`.

To upgrade, follow the page for [systemd](../operate/servers/upgrade/systemd.md), [containers](../operate/servers/upgrade/containers.md) or
[Helm](../operate/servers/upgrade/helm.md).
