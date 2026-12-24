# port49.client

Device tokens from port49 for Ansible: the lookup `port49.client.token`. It drives the `port49`
CLI through the port49 Python library (`clients/python`), so a hardware key, its PIN, a touch and
`per_login_mfa` take the one path they take at a terminal.

## Install

``` title="On your workstation"
pip install ./clients/python                                   # on the controller: the library
ansible-galaxy collection install ./clients/ansible/ansible_collections/port49/client
```

Install the library and collection from the tree, as above, to match a checkout. From the first
release (`v0.1.0`) on, this project also publishes them as `port49` on PyPI and `port49.client` on
Galaxy: install the version `port49 --version` prints (`pip install port49==<version>`,
`ansible-galaxy collection install port49.client:==<version>`). No other package name is port49's.
Where ansible-core lives in a pipx venv, `pipx inject ansible-core ./clients/python`.

`port49` must be on the controller's `PATH` (or pass `port49=/opt/port49/bin/port49`), and
[`port49 login`](https://blanketfish.github.io/port49/latest/reference/commands/port49/#port49-login) must have started an agent. Needs ansible-core 2.16 or later.

## Use: mint once per host per play

Run the play on the controller, after [`port49 login`](https://blanketfish.github.io/port49/latest/reference/commands/port49/#port49-login). The first task asks port49 for one token for each
host. The other tasks use it as the device's password. To check, the play logs in to each device with no
password prompt.

```yaml title="play.yml"
- hosts: leaves
  gather_facts: false
  pre_tasks:
    - name: mint this host's token
      ansible.builtin.set_fact:
        port49: "{{ lookup('port49.client.token', inventory_hostname, field='all', enable=true) }}"
      no_log: true
  vars:
    ansible_connection: ansible.netcommon.network_cli
    ansible_network_os: arista.eos.eos
    ansible_user: "{{ port49.username | default(omit) }}"
    ansible_password: "{{ port49.login | default(omit) }}"
    ansible_become_password: "{{ port49.enable | default(omit) }}"
    ansible_look_for_keys: false
  tasks:
    - arista.eos.eos_facts:
```

`inventory_hostname` must be the name port49's inventory knows. A token is single-use and short lived.
Each call of the lookup is a mint.

Follow these rules, or the play fails or leaks the token:

- **Keep `| default(omit)` on the connection variables**, in the play's `vars` or in inventory. Under
  `network_cli`, ansible-core templates all three for every task, the mint's `set_fact` included, before
  the fact exists. Without the default, the mint itself fails with
  `Error processing keyword 'remote_user': 'port49' is undefined` (or `'password'`, `'become_pass'`).
  The `omit` lasts only until the `set_fact`. A host whose mint fails stops there, so no task connects
  without the token.
- **Keep `gather_facts: false`, and make the mint the first `pre_tasks` entry.** Anything that connects
  before the mint connects without the token. Fact gathering would log in as you, with your own
  credentials.
- **Keep `ansible_look_for_keys: false`.** It stops `network_cli` offering your own ssh keys ahead of the
  token.
- **Never put the lookup itself in `ansible_password`.** Ansible templates connection variables many times
  per task, so a ten-task play mints 10 tokens in its first 2 tasks. The ninth unspent token is refused
  `candidate_cap_reached` (port49's [`token.candidate_cap`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#token-candidate_cap), 8 by default), and the play fails at task 2.
  Mint once in a `set_fact` and point `ansible_password` at the fact.
- **Never `cacheable: true` on the mint.** It writes the token to the fact-cache backend (a jsonfile, or
  Redis in a real deployment).
- **Never enable `persistent_log_messages`** (`ANSIBLE_PERSISTENT_LOG_MESSAGES`). The persistent socket
  carries the connection's options, password included, to the connection process. With this setting the
  log file records the token in the clear. Ansible prints a warning saying so. `-vvv` and `-vvvv` output
  held no token.
- **Keep `no_log: true` on the mint.** The fact holds the token. With `no_log`, `-v`, `-vvv` and `-vvvvv`
  print `censored` for the task and nothing else.
- **Mint again before a long gap.** `network_cli` closes an idle persistent connection
  (`persistent_connect_timeout`, 30 s by default), and `meta: reset_connection` closes it too. The next task
  logs in again with the same token.
    - Inside the window, that works. port49 answers PASS `receipt_replayed` from the stored decision. The
      window is [`receipt_idle_ttl`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#receipt_idle_ttl) (15 m by default) from the last use and [`receipt_max_age`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#receipt_max_age) (2 h) from
      the first.
    - Past either limit, the login fails `token_spent`. The device reports an authentication error that
      points nowhere near port49.
    - So add a second `set_fact` before a gap that long. A play longer than `receipt_max_age` re-mints
      for the same reason.
- **A device that asks for `hardware_key_touch`** wants a touch per mint, and forks mint at once. So a
  person runs [`port49 ssh <one such device>`](https://blanketfish.github.io/port49/latest/reference/commands/port49/#port49-ssh) once before the play, and the agent's [`reuse_for`](https://blanketfish.github.io/port49/latest/reference/config/policy/#roles-per_login_mfa-reuse_for) covers the
  forks. That command logs in to the device. Exit at once.
- **`field`** is `login` (the default), `enable` (needs `enable=true`), `username`, `address`, `platform`
  or `all`, a dict of those plus `expires_at`.

??? info "How we tested this"
    Measured on ansible-core 2.21.4 with EOS, NX-OS, IOS-XE, vJunos-router and vSRX
    ([L66](https://blanketfish.github.io/port49/latest/reference/lab-register/#l66),
    `tests/lab/results/L66-<platform>.md`). The collection's real-ansible test runs this play.

    - With the lookup in `ansible_password` and `ansible_user`, a ten-task play minted 10 tokens for its
      first 2 tasks. With one `set_fact`, the same play minted once and logged in once for all ten tasks.
    - Both an idle gap and a `reset_connection` led to a second login, answered `receipt_replayed`.
    - The token was in the `persistent_log_messages` log in the clear.
    - The real-ansible test runs `-v`, `-vvv` and `-vvvvv` and searches the output for the token.

### A machine: workload mode

Give all of `broker`, [`broker_ca`](https://blanketfish.github.io/port49/latest/reference/config/client/#broker_ca), `cert` and `key` and the lookup drives [`port49 workload token`](https://blanketfish.github.io/port49/latest/reference/commands/port49/#port49-workload-token)
instead of your agent. It reads the certificate and key at every run.

```yaml title="play.yml"
lookup('port49.client.token', inventory_hostname, field='all',
       broker='https://broker.example.com:8443', broker_ca='/etc/port49/ca.pem',
       cert='/etc/port49/w.pem', key='/etc/port49/w.key')
```

[`touch_key`](https://blanketfish.github.io/port49/latest/reference/config/client/#touch_key) (a `pkcs11:` reference with a `pin-source`) and `deadline` (seconds) reach the CLI's
flags of those names. A workload run is never rerun by the library or the lookup, even when the
broker was unreachable: the page in flight may already be minted. Running the play again is yours
to decide.

## Errors

A failed lookup raises an Ansible error that names the device and port49's code, for example
`port49: leaf2: The policy gives you no access to this device. Check the name. If you should have access, ask whoever manages the port49 policy. (no_grants_matched)`: the sentence [`port49 token`](https://blanketfish.github.io/port49/latest/reference/commands/port49/#port49-token) prints, then the code. A code the library has no sentence for is shown as `port49: leaf2: deny <reason>: <detail>`. It never carries a token or the CLI's output.
The library's README lists the codes and what to do for each.

- **A refusal fails that host only.** A deny, a second factor the lookup cannot give (a person runs
  [`port49 ssh DEVICE`](https://blanketfish.github.io/port49/latest/reference/commands/port49/#port49-ssh) at a terminal first) or a device the broker cannot decide fails **that host
  only**. The play goes on for the others.
- **The message always ends in port49's code.** The code is in brackets when the detail does not
  already hold it: `port49: leaf2: the device has no platform [device_unconfigured]`.
- **On ansible-core 2.16 to 2.18, read the code in the warning.** Those versions censor the message
  of a failed `no_log` task and show only `censored`. So the lookup also raises the message as an
  Ansible warning, and the code appears in the `[WARNING]` line beside it. Measured on 2.16, 2.17
  and 2.18; 2.19 and later print the error itself, measured to 2.21.
- **A workload option given without the other three, or given empty** (an unset variable), is an
  error. The lookup never falls back to your agent.
- **The lookup retries nothing beyond what the library does for an agent:** a revocation sweep or a
  changed connection, three tries. A broker outage, a deny, a locked key and a lost session are
  never retried.

## Secrets

The token travels from the CLI's stdout to the lookup's return value and nowhere else: not argv,
not the environment, not a log, not an exception. The lookup prints nothing.

What Ansible does with the value is its own. It is in the task result of the `set_fact` (censored by
`no_log`) and in any later task that templates it. A `debug` of the fact, or a task without `no_log`
that receives `ansible_password`, prints or logs it at its own verbosity. Ansible has no way to mark one
value secret, so keep `no_log` on every task that templates the token.

## Host keys

port49 stores no host key. Ansible keeps them its own way, and `network_cli` files a device's key under
its address, not its port49 name. The normal case needs three things:

1. Run `network_cli` without `host_key_auto_add`.
   Never set `host_key_auto_add` with `ansible_network_cli_ssh_type: libssh`: it accepts a changed key,
   and the token goes to the wrong host.
2. File each device's key once, before the first play. On your workstation, run `port49 ssh <device>`, or
   file a key from `ssh-keyscan` after checking it on the device's console.
3. Where the connection runs OpenSSH (`ansible.builtin.ssh`), set this in your inventory:

    ```yaml title="group_vars/all.yml"
    ansible_ssh_extra_args: "-o HostKeyAlias={{ inventory_hostname }} -o StrictHostKeyChecking=accept-new"
    ```

    This files keys under the port49 name, as `port49 ssh` and the Python client do. Don't set
    `host_key_checking = False`: Ansible then passes `StrictHostKeyChecking=no`, which overrides
    `accept-new`, and a first contact is accepted unchecked.

Before it mints, the lookup compares the keys filed under the device's name with the keys filed under its
address in `~/.ssh/known_hosts`. If they differ, it mints nothing and fails with `host_key_changed`. The
message gives both fingerprints and the `ssh-keygen -R` command that clears the stale address. Check the
device's key on its console first, and run the command only if the address now belongs to this device.

When a device is re-keyed, remove both of its entries, on your workstation:

```sh title="On your workstation"
ssh-keygen -R leaf1
ssh-keygen -R 10.0.0.11
```

The other cases, and what was measured, are on
[Ansible host keys: every case](https://blanketfish.github.io/port49/latest/automate/ansible-host-keys/).

## Tests

``` title="In a checkout of the port49 repository"
make test-python                               # stdlib unittest; Ansible is stubbed, none needed
PORT49_TEST_ANSIBLE_PLAYBOOK=/path/to/venv/bin/ansible-playbook make test-python   # and real ansible-core
```

The real-ansible run includes the play above under `network_cli`, against a closed local port; it
needs `ansible.netcommon` and `arista.eos` (in that venv, or on a collections path named by
`PORT49_TEST_ANSIBLE_COLLECTIONS`) and is skipped without them.
