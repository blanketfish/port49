---
title: Hardware keys
description: Keep the session key on a YubiKey, check it with port49 hwkey, and meet a device's touch requirement.
---

# Hardware keys

This page sets up a YubiKey to hold your session key, so a stolen laptop can't copy it. A device's policy
can also require a touch on that key at login. At the end, [`port49 hwkey status`](../reference/commands/port49.md#port49-hwkey-status) ends with `ready`.

You need the client build of `port49` and its PKCS#11 module (`libykcs11`): [install the
client](install-client.md) first. The static build can't read a YubiKey. Run every command on this page on
your workstation, with the key plugged in.

## Two keys on one token

A device that accepts `hardware_key_touch` needs two keys on the same YubiKey:

| Key | Slot | Policy | Config key |
|---|---|---|---|
| The session key, which signs the login and each refresh | `9a`, or `9e` where a site keeps it | PIN once, touch never | [`issued_key`](../reference/config/client.md#issued_key) |
| The touch key, which signs a challenge from the broker for each device that asks | `9c` | touch always | [`touch_key`](../reference/config/client.md#touch_key) |

The broker checks that both attestations chain to Yubico's roots and name the same device. The config keys
are in the [client reference](../reference/config/client.md), and the broker's side is
`broker.identity.per_login_mfa` in the [port49d reference](../reference/config/port49d.md).

!!! warning "A file key can't meet a touch requirement"
    A session key in a file or the TPM can't satisfy `hardware_key_touch`. A policy that accepts only
    `hardware_key_touch` locks that person out.

## 1. Check the key

Run [`port49 hwkey status`](../reference/commands/port49.md#port49-hwkey-status) to see whether the key is ready.
It reads the token and reports. It opens no key with the PIN and writes nothing.

```sh title="On your workstation"
port49 hwkey status                 # human lines
port49 hwkey status --json          # one JSON object, for a script
port49 hwkey status --module <path-to>/libykcs11.so --token 1
```

You should see output that ends with `ready`:

```text title="You should see"
roots: from broker broker.example.com:8443
module: <path-to>/libykcs11.so.2 (found)
token: <masked label>
ok    session_slot
...
ready
```

The first line says which attestation roots it checks against. The roots are the broker's own, fetched over
TLS and checked against the [`broker_ca`](../reference/config/client.md#broker_ca) in your config. The line is `roots: from broker <host>`. It is
`roots: --roots <file>` when `--roots FILE` names a file instead, which is for offline use and wins over
the broker. `--broker URL` names a different broker to ask.

Each later line is a check, `ok` or `FAIL` with a reason. The names are `session_slot`, `touch_slot`,
`attestation_roots`, `session_attested`, `touch_attested`, `touch_policy` and `same_token`. `status` alone
also runs `config_issued_key`, `config_touch_key`, `issued_certificate`, `certificate_expiry` and `agent`.
A serial is always shown masked. The exit codes are in
[Client exit codes and JSON](../reference/commands/port49.md#exit-codes).

If the roots can't be fetched, the command exits 2 and names the way out:

- `the broker <host> is unreachable, so the attestation roots could not be fetched: retry, or pass
  --roots FILE`. The broker did not answer. That says nothing about the key.
- `the broker <host> did not present a certificate from the configured broker CA ...: check broker_ca, or
  pass --roots FILE`. This is a trust failure, not an outage. Find out why before you point `--roots` at
  any file.
- `no attestation roots: the broker <host> serves none ...`. The broker has no [`attestation_roots_file`](../reference/config/port49d.md#broker-identity-per_login_mfa-hardware_key_touch-attestation_roots_file)
  set, so it does not verify `hardware_key_touch`.

!!! warning "Take a `--roots` file from the broker's administrator"
    A wrong `--roots FILE` can make `status` say ready for a key the broker will refuse, or the reverse. It
    can't grant anything, because the broker applies its own roots. Don't take the file from the key.

## 2. Set the key up

Run [`port49 hwkey setup`](../reference/commands/port49.md#port49-hwkey-setup) to write the key into your config.
It runs the same checks. When all pass, it writes [`issued_key`](../reference/config/client.md#issued_key) and [`touch_key`](../reference/config/client.md#touch_key) into your own config file
and nothing else.

```sh title="On your workstation"
port49 hwkey setup
```

Then run [`port49 hwkey status`](../reference/commands/port49.md#port49-hwkey-status) again. You should see `ready`.

- If `issued_key` or `touch_key` already names another key, `setup` shows both values and asks at a
  terminal. With no terminal, it changes nothing and exits 1.
- A key from `/etc/port49/config.yaml` is reported, not edited.
- With more than one token present, `setup` lists them by number, model and masked label, and exits 2. Run
  it again with `--token N`.
- A session key in the TPM, a file or the Secure Enclave is reported as not on a token.

When a check fails, `setup` prints the commands to run. You make the key with `ykman`, which asks for the
management key. port49 never asks for it and never runs `ykman` itself.

!!! warning "Run `keys generate` only if the slot holds no key"
    It replaces any key already there. `libykcs11` lists a slot's key only when it has a certificate, so
    port49 can't tell an empty slot from a key with no certificate. It prints both lines, certificate
    first.

```text title="On your workstation"
# if 9a already holds a key, add its certificate (this replaces nothing):
ykman piv certificates generate --subject "CN=port49 9a" 9a port49-9a.pub.pem
# only if 9a holds no key, make one (this replaces any key already there):
ykman piv keys generate --algorithm ECCP256 --pin-policy ONCE --touch-policy NEVER 9a port49-9a.pub.pem
```

Slot `9c` prints the same lines with `--touch-policy ALWAYS`.

## 3. Log in with the key

Run [`port49 login`](../reference/commands/port49.md#port49-login). It asks for the key's PIN once, on the terminal, with echo off. The PIN is never on a
command line, in the environment, or in a log.

A wrong PIN is sent once and never retried. After the first wrong PIN the message says `fewer tries are
left`. After the second it says `one try is left before the key locks`. A blocked PIN is unblocked with the
PUK: `ykman piv access unblock-pin`.

When a device asks for a touch, [`port49 token`](../reference/commands/port49.md#port49-token) and [`port49 ssh`](../reference/commands/port49.md#port49-ssh) say `touch your key now`, and the key
blinks. If you don't touch it in about 15 seconds, the request ends with
`no touch within 15s; touch the key when it blinks and try again`. The key stays unlocked and no PIN try is
spent.

If the agent's connection drops, its reconnect is another use of the key and asks for the PIN or a touch
again ([the session](../how-it-works/tokens-receipts-contexts.md#the-session)).

!!! warning "A wrong PIN typed anywhere on the machine logs the agent off the key"
    A mistyped PIN in another process, such as a second terminal's `port49 login`, logs the running
    agent's session off the key. The agent's next refresh says `your key needs its PIN: run port49 login`,
    and its status reads `locked`. This is intended, so log in again with `port49 login`.

    Never let a script try a PIN on a token that an agent holds. It logs the agent off each time and spends
    the token's tries.

!!! warning "A lent key plus its PIN is the person's login"
    The PIN is the only thing between whoever holds the key and `port49 login` as that person. As soon as a
    key is lent, lost or taken, [revoke](../start/words-we-use.md) the certificate or the
    [principal](../start/words-we-use.md). Don't wait for the certificate to expire. See
    [Administer: revocation](../operate/people/revoke.md).

!!! warning "Unmeasured"
    - We haven't run [`port49 hwkey status`](../reference/commands/port49.md#port49-hwkey-status) and `setup` against a real YubiKey, so we don't know how they
      behave there. We also don't know whether `libykcs11` lists a slot's key when the slot holds no
      certificate ([L91](../reference/lab-register.md#l91), open). Read `ykman piv info` before and after.
    - We measured the touch timeout, the low-tries warnings and the wrong-PIN behavior on one YubiKey 5C
      Nano FIPS only. Other tokens, firmware and libykcs11 versions are unknown
      ([L60](../reference/lab-register.md#l60), open).
    - Also unknown ([L60](../reference/lab-register.md#l60)):
        - whether a `port49 login` to the running agent puts it back on the key after a wrong PIN typed in
          another process
        - whether `port49 token` still mints on the held connection after that
        - what other processes using the token do to the agent
        - whether parallel forks sharing one agent, such as Ansible workers, are asked for one touch or
          several when a device requires `hardware_key_touch`
    - How the macOS Secure Enclave key store behaves on a Mac is unknown
      ([L63](../reference/lab-register.md#l63), open). It is experimental and opt-in.
    - We haven't tested a YubiKey on a Mac. `port49` accepts a PKCS#11 module the `admin` group can write,
      because Homebrew's prefix is group-writable by `admin`. Without that rule a CI run refused
      Homebrew's `libykcs11.dylib`. We don't know whether a Homebrew Mac signs in end to end.

The agent [batches queued requests](connect.md#many-devices-at-once). A mint whose caller gave up after its
batch was sent still happens, and its token goes unused, so the person can revoke it. Before a play that
touches a device needing `hardware_key_touch`, run `port49 ssh <device>` once.

??? info "How we tested this"
    The touch timeout, the low-tries warnings and the wrong-PIN behavior were measured on one YubiKey 5C
    Nano FIPS, firmware 5.4.3, with libykcs11 2.7.2
    ([the lab note](https://github.com/blanketfish/port49/blob/main/tests/lab/results/L60-ser8.md)). An
    untouched request ended after 14.4 seconds, and a touch right after the timeout signed with no PIN.
    The hardware claims were measured on Linux.
