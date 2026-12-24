---
title: Install the client
description: Install the port49 command-line client on the machine where you sign in, and set up a YubiKey module if you use one.
---

# Install the client

This page installs the `port49` command on a machine where people sign in. It takes about five minutes. At
the end, `port49 --version` prints the release version. Install it on the machines where people sign in,
not on the server. The Python library and the Ansible lookup both drive this command, so install it first.
Run every command on this page on that machine.

The release has two builds of `port49`. Pick one:

| Build | Where you get it | Reads |
|---|---|---|
| Client | the `port49` package and archive, for Linux and macOS on amd64 and arm64 | YubiKeys and smartcards (PKCS#11), the TPM on Linux, and file keys |
| Static | the `port49-server` package and archive, and the container image | the TPM and file keys only |

Use the client build if your key is on a YubiKey or a smartcard. The static build suits a server. Both
install as `/usr/bin/port49`, so no archive and no package holds both. On the static build, a key store set
to `pkcs11` is refused, and `auto` passes over the key and says so.

## 1. Download a release

Each release on [GitHub Releases](https://github.com/blanketfish/port49/releases) carries the client
archive for each system, `port49_<version>_<os>_<arch>.tar.gz`, and a `SHA256SUMS` file covering every
asset. Download both, check the archive against the sums, then unpack `port49`:

```sh title="On your workstation"
PORT49_VERSION=0.1.0
base="https://github.com/blanketfish/port49/releases/download/v${PORT49_VERSION}"
curl -fsSLO "${base}/port49_${PORT49_VERSION}_linux_amd64.tar.gz"
curl -fsSLO "${base}/SHA256SUMS"
sha256sum --ignore-missing -c SHA256SUMS
tar -xzf "port49_${PORT49_VERSION}_linux_amd64.tar.gz" port49
```

You should see the archive's name followed by `: OK`. On macOS, use `darwin` in the archive name and
`shasum -a 256 --ignore-missing -c SHA256SUMS`.

To check that the release workflow built the archive, run this on the same machine:

```sh title="On your workstation"
gh attestation verify port49_${PORT49_VERSION}_linux_amd64.tar.gz --repo blanketfish/port49
```

To build it from source instead, for a release that isn't published yet, run this in a checkout of the release you install. It needs Go. The
file it writes is the client, and step 2 installs it:

```sh title="In a checkout of the port49 repository"
go build -tags hwkey_dlopen -o port49 ./cmd/port49
```

## 2. Install it with mode 0755

Install `port49` with mode `0755`, owned by root, with no setgid bit and no file capabilities. The
packages and the image already do. If you copy the binary by hand, do the same:

```sh title="On your workstation"
sudo install -m 0755 port49 /usr/local/bin/port49
port49 --version
```

The second command should print `port49` and the release version.

!!! warning "Keep the mode exactly as shown"
    A setgid or capability-bearing binary makes every [`port49 ssh`](../reference/commands/port49.md#port49-ssh) login fail: `ssh` sends the device an
    empty password. The reason is that `port49 ssh` tells `ssh` to run `port49` itself as `SSH_ASKPASS`, by
    the path `/proc/<pid>/exe`, and that path can't be run for such a binary.

## 3. Set up PKCS#11 for a YubiKey

Skip this step if your key is a file or in a TPM. A YubiKey needs its PKCS#11 module, `libykcs11`.
[`port49 hwkey setup`](../reference/commands/port49.md#port49-hwkey-setup) and
[`port49 hwkey status`](../reference/commands/port49.md#port49-hwkey-status) find it in this order:

1. The `--module` flag.
2. The `module-path` of a key already in your config.
3. A probe of the system paths where a package installs it.

Install the package for your system, on your workstation:

- On Debian and Ubuntu the `ykcs11` package installs `libykcs11.so` under `/usr/lib/<multiarch>/`, which
  is probed.
- On Fedora and RHEL `yubico-piv-tool` installs `/usr/lib64/libykcs11.so.2`, which is probed.
- On macOS and Homebrew. No path is probed. Install `yubico-piv-tool`, find its `libykcs11.dylib`, and
  pass it:

  ```sh title="On your workstation"
  port49 hwkey status --module <path-to>/libykcs11.dylib
  ```

  Once the key is in your config, its `module-path` names the module.

port49 refuses a PKCS#11 module that another user could replace. On macOS it accepts write access held by
the `admin` group, which owns Homebrew's prefix, but no other group.

If no module is found, the command exits 2:

- On Linux it says `no libykcs11 found; install yubico-piv-tool or pass --module`.
- On macOS it says `no libykcs11 is probed on macOS: pass --module PATH, the libykcs11.dylib of your yubico-piv-tool install`.
- On the static build, `port49 hwkey` says it was built without PKCS#11 support. Install the client build.

[Hardware keys](hardware-keys.md) sets the key up.

## The Python library and the Ansible collection

Automation that drives `port49` has two more packages: the [Python library](../automate/python.md) and
the [Ansible collection](../automate/ansible.md).
