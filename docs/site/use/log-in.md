---
title: Log in to a device
description: Install the port49 client, sign in once, and get into a switch or router with port49 ssh.
---

# Log in to a device

Log in to a switch or router as yourself. You sign in once a day. After that `port49 ssh` makes a password for each login and types it for you.

You need:

- a Linux computer or a Mac, or [WSL on Windows](hardware-keys.md#windows)
- OpenSSH 8.5 or later (`ssh -V` prints the version)

Run the commands on **your computer**.

## 1. Install the client

Download the `port49` package from the [releases page](https://github.com/blanketfish/port49/releases) and install it. On a Mac, or
without a package, use [the archive](install-client.md#from-the-archive).

```sh title="On your computer"
sudo apt install ./port49_<version>_amd64.deb    # Debian, Ubuntu
sudo dnf install ./port49_<version>_amd64.rpm    # Fedora, RHEL
```

## 2. Get your settings {#2-put-the-two-files-in-place}

Whoever runs port49 gives you two files. They're the same for everyone: `config.yaml` (which broker to use and how you sign in) and
`broker-ca.pem` (how port49 checks that it's talking to the real broker).

**Already set up on your computer?** If `/etc/port49/config.yaml` exists, skip this step.

Run this in the folder that holds the two files. port49 refuses them if anyone else can change them:

```sh title="On your computer"
mkdir -p -m 700 ~/.port49
install -m 600 config.yaml broker-ca.pem ~/.port49/
```

**You run port49 yourself?** [Set up your own client](../install/your-client.md) shows how to write both.

## 3. Sign in {#sign-in}

This is [`port49 login`](../reference/commands/port49.md#port49-login):

```sh title="On your computer"
port49 login
```

What you see depends on how your company set it up:

- **Company login:** a browser opens. Sign in there as usual. On a remote host without a browser, port49 prints an address to open
  and says how to bring the answer back.
  On a computer that other people use too, run [`port49 login --no-browser`](../reference/commands/port49.md#port49-login): the address you open holds a value that anyone on that computer can read from the browser's command line while it opens, and with it they can finish your sign-in under their own account. Paste the address into a browser that is already open: starting a browser with it shows it again.
- **Directory password:** port49 asks for your directory username (not your e-mail address), your password and a code from your
  authenticator app. The first time, leave the code empty: port49 shows a QR code to scan with the app.
- **Certificate:** port49 uses your certificate. `config.yaml` says where its files must be. If your key is on a [YubiKey](hardware-keys.md), it asks for the PIN.

With your sign-in key on a YubiKey, the PIN comes last: after your password and code, right before the touch ([how](hardware-keys.md#log-in)).

**You should see:** `Signed in as <you> until 08:49 tomorrow (12h)`, in your local time. Until then you don't sign in again, in any terminal.

## 4. Connect {#connect-to-a-device}

Give [`port49 ssh`](../reference/commands/port49.md#port49-ssh) the device's name, not its address:

```sh title="On your computer"
port49 ssh core-sw01                    # a prompt on the device
port49 ssh core-sw01 -- show version    # one command
```

**You should see** the device's prompt, with no password to type. Some devices ask for a second factor first: touch your YubiKey when
port49 says so, or sign in again in the browser.

## If it doesn't work

| What you see | What to do |
|---|---|
| `no agent at ...` | Run `port49 login`. With `sudo`, in a container or in a cron job, port49 can't see your sign-in: run the command as yourself, in your own terminal. |
| `port49 ssh: core-sw01:`, a sentence, and a code in brackets | port49 refused the login, and the sentence says what to do. If it says to ask someone, send them the whole line. |
| `the broker at ... did not answer`, `is unreachable` or `connection refused` | Check your network or VPN. Try again in a few minutes, then tell whoever runs port49. Devices you are already on keep working for hours. |
| `Host key verification failed` | Read the next part first. |
| The device refuses a command | Your role doesn't allow it. Ask whoever manages the port49 policy. |

[`port49 explain --device core-sw01`](../reference/commands/port49.md#port49-explain) shows which access you have on a device, and why.

### The host key changed {#host-key}

The first time you connect, ssh saves the device's host key. If the device later shows another key, ssh stops before port49 sends
anything.

!!! warning "Check the new SSH host key before you remove the old one"
    Another machine may be answering at the device's address. Ask whoever runs the device whether its key changed, and compare the new
    key with the one on its console.

Then remove the old host key and connect again. The error message has the exact command:

```sh title="On your computer"
ssh-keygen -R core-sw01
```

## Use another SSH program {#other-ssh-program}

Anything that asks for a password works too, such as PuTTY or a console cable. [`port49 token`](../reference/commands/port49.md#port49-token)
gives you the password for one login. Paste it where the device asks for your password:

```sh title="On your computer"
port49 token core-sw01           # the password only
port49 token --json core-sw01    # also the user name, the address and when it expires
```

Use it right away: it expires within minutes. Anyone who gets hold of it can log in to that device as you, so don't save or send it.

## End your session

- **Stay signed in longer:** [`port49 refresh`](../reference/commands/port49.md#port49-refresh) extends your session and the devices you are on.
- **Sign out now:** [`port49 logout`](../reference/commands/port49.md#port49-logout). It stops your agent and deletes the certificate port49 issued
  you, so the next `port49 login` asks for your password again. Device sessions you have open stay until they time out: run
  `port49 revoke --mine` first to end them.
- **Lost your laptop or your YubiKey?** Tell whoever runs port49 right away. They can end your access everywhere.

When you need it: [Hardware keys](hardware-keys.md), [Python library](python.md), [Ansible collection](ansible.md).
