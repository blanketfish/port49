# port49.client

<!-- --8<-- [start:use] -->
Run Ansible against network devices with port49. At the start of a play, each host gets its own password for that run, so no device
password is in your inventory or vault.

You need ansible-core 2.16 or later and the [`port49` client](https://blanketfish.github.io/port49/latest/use/install-client/), on the computer that runs Ansible.

## Install

The `.deb` package of the client already has the collection and its Python library, and the `.rpm` has the collection. If Ansible runs
in a virtual environment, or you use the `.rpm` or macOS, install what is missing, in the version that `port49 --version` prints:

```sh title="On your computer"
pip install 'port49==<version>'        # with pipx: pipx inject ansible-core 'port49==<version>'
ansible-galaxy collection install 'git+https://github.com/blanketfish/port49.git#/clients/ansible/ansible_collections/port49/client,v<version>'
```

Before the first release, install `./clients/python` and `./clients/ansible/ansible_collections/port49/client` from a checkout of the
repository. No other package name is port49's.

## Write the play

The first task gets the password, and the variables below it hand it to the connection. `inventory_hostname` must be the name port49
knows the device by.

```yaml title="play.yml"
- hosts: leaves
  gather_facts: false
  pre_tasks:
    - name: get this host's password from port49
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

Sign in with [`port49 login`](https://blanketfish.github.io/port49/latest/reference/commands/port49/#port49-login), save each new device's host key
([below](#host-keys)), and run the play. It should reach each device without asking for a password.

## Keep these lines as they are

The play fails or leaks the password without them:

- **`no_log: true`**, on this task and on every other task whose text uses the password. Never `debug` the `port49` fact.
- **`gather_facts: false` and the password first.** A task that connects earlier logs in with your own credentials.
- **`ansible_look_for_keys: false`** stops Ansible from offering your own SSH keys.
- **`| default(omit)`.** Ansible reads these variables before the first task has set them.
- **Never put the lookup in `ansible_password`.** Ansible would ask for a new password many times in each task, until port49 refuses.
- **Never add `cacheable: true`.** It writes the password to Ansible's fact cache.
- **Never turn on `persistent_log_messages`** (`ANSIBLE_PERSISTENT_LOG_MESSAGES`). It writes the password to a log file.

## Long plays

Ansible closes an idle connection after 30 seconds and logs in again with the same password. port49 allows that for 15 minutes after the
last login, and for 2 hours in all ([`receipt_idle_ttl`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#receipt_idle_ttl),
[`receipt_max_age`](https://blanketfish.github.io/port49/latest/reference/config/port49d/#receipt_max_age)). After that the login fails with `token_spent` in port49's
log. Before a longer gap, repeat the first task.

## Run it as a job, with no person

A job signs in with its own certificate ([Script and workload identities](https://blanketfish.github.io/port49/latest/install/script-identities/)). Add these four options to the
lookup. It then runs [`port49 workload token`](https://blanketfish.github.io/port49/latest/reference/commands/port49/#port49-workload-token) and needs no `port49 login`:

```yaml title="play.yml"
lookup('port49.client.token', inventory_hostname, field='all',
       broker='https://broker.example.com:8443', broker_ca='/etc/port49/ca.pem',
       cert='/etc/port49/w.pem', key='/etc/port49/w.key')
```

## When it fails

A refusal stops that host only. The error says what to do and ends with port49's code. ansible-core 2.16 to 2.18 hide the error of a
`no_log` task, so read the `[WARNING]` line beside it.

If a device asks for a touch or a second sign-in, run [`port49 ssh <device>`](https://blanketfish.github.io/port49/latest/reference/commands/port49/#port49-ssh) once before the
play. That covers the play for as long as the policy's [`reuse_for`](https://blanketfish.github.io/port49/latest/reference/config/policy/#roles-per_login_mfa-reuse_for) says.

## Host keys

Before the first play, connect to each new device once with `port49 ssh <device>`. That saves its key, and the lookup copies it to the
place where Ansible looks.

Two settings can send a password to the wrong machine:

- Never set `host_key_auto_add` with `ansible_network_cli_ssh_type: libssh`. It accepts a changed key.
- Never set `host_key_checking = False`. It accepts any new key without a check.

If a device got a new key, the lookup stops with `host_key_changed`. Check the new key on the device's console first, then remove both
old entries, the name and the address:

```sh title="On your computer"
ssh-keygen -R leaf1
ssh-keygen -R 10.0.0.11
```

Every other case, all options and what we measured are on
[Ansible collection: every case](https://blanketfish.github.io/port49/latest/agents/ansible/).
<!-- --8<-- [end:use] -->

## Tests

```sh title="In the port49 folder"
make test-python                               # stdlib unittest; Ansible is stubbed, none needed
PORT49_TEST_ANSIBLE_PLAYBOOK=/path/to/venv/bin/ansible-playbook make test-python   # and real ansible-core
```

The real-ansible run includes the play above under `network_cli`, against a closed local port. It needs `ansible.netcommon` and
`arista.eos` (in that venv, or on a collections path named by `PORT49_TEST_ANSIBLE_COLLECTIONS`) and is skipped without them.
