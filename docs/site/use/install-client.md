---
title: Install the client
description: Install the port49 command on a computer from a package or the archive, and check that the download is genuine.
---

# Install the client

Put the `port49` command on **your computer**, or on any computer where people sign in or scripts run. Linux and macOS work, on amd64 and arm64. On Windows, use
[WSL](hardware-keys.md#windows).

Get the files from the [releases page](https://github.com/blanketfish/port49/releases). Take the ones that start with `port49_`. The
`port49-server` files are for servers: their `port49` can't read a YubiKey, and the two packages can't be on one computer.

## Check who built it

Check each file you download before you install it. This shows that port49's release workflow built it. It needs GitHub's `gh` tool, logged in:

```sh title="On your computer"
gh attestation verify port49_<version>_amd64.deb --repo blanketfish/port49 \
  --signer-workflow blanketfish/port49/.github/workflows/release.yml --source-ref refs/tags/v<version>
```

**You should see** `Verification succeeded`.

## From a package

On Debian and Ubuntu, use the `.deb`. It also installs the [Python library](python.md) and the [Ansible collection](ansible.md):

```sh title="On your computer"
sudo apt install ./port49_<version>_amd64.deb
port49 --version
```

On Fedora and RHEL, use the `.rpm`, which has the collection but not the Python library:

```sh title="On your computer"
sudo dnf install ./port49_<version>_amd64.rpm
port49 --version
```

**You should see** the release version.

## From the archive {#from-the-archive}

Use this on a Mac, or on Linux without a package. On a Mac, write `darwin` for `linux`, and `shasum -a 256` for `sha256sum`:

```sh title="On your computer"
PORT49_VERSION=0.1.0
base="https://github.com/blanketfish/port49/releases/download/v${PORT49_VERSION}"
curl -fsSLO "${base}/port49_${PORT49_VERSION}_linux_amd64.tar.gz"
curl -fsSLO "${base}/SHA256SUMS"
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify "port49_${PORT49_VERSION}_linux_amd64.tar.gz" --repo blanketfish/port49 \
  --signer-workflow blanketfish/port49/.github/workflows/release.yml --source-ref "refs/tags/v${PORT49_VERSION}"
```

**You should see** the archive's name with `: OK`, and `Verification succeeded`. Then install it from the same shell:

```sh title="On your computer"
tar -xzf "port49_${PORT49_VERSION}_linux_amd64.tar.gz" port49
sudo install -m 0755 port49 /usr/local/bin/port49
port49 --version
```

**You should see** the release version.

!!! warning "Install it with mode `0755`, and no setgid bit or file capabilities"
    With either of those, every `port49 ssh` login fails, because `ssh` can't get the password from port49.

## Build it yourself

You need Go 1.26 or later. In **the `port49` folder**, build it. Without the tag, the client can't read a YubiKey:

```sh title="In the port49 folder"
go build -tags hwkey_dlopen -o port49 ./cmd/port49
```

Next: [Log in to a device](log-in.md).
