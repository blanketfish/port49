# port49 for Python

Log in to network devices from a Python script with port49, with Netmiko or your own SSH library. No password is stored in the script:
the library runs the `port49` command, which gets a new password for each login.

You need Python 3.10 or later and the [`port49` client](https://blanketfish.github.io/port49/latest/use/install-client/) on the computer that runs the script.

## Install

The `.deb` package of the client already installed the library for the system's own Python. In a virtual environment, on macOS and with
the `.rpm`, install it with pip, in the version that `port49 --version` prints:

```sh title="On your computer"
pip install 'port49[netmiko]==<version>'
```

Leave out `[netmiko]` if you don't use Netmiko.

## Run a command on a device

Sign in first with [`port49 login`](https://blanketfish.github.io/port49/latest/reference/commands/port49/#port49-login). Then use the device's name as port49 knows it:

```python title="show_version.py"
from port49.netmiko import connect

with connect("leaf1") as conn:
    print(conn.send_command("show version"))
```

You should see the device's answer, with no password to type. `connect` returns an ordinary Netmiko connection. Other arguments go to
Netmiko, and `enable=True` also gets a password for the enable prompt, if your policy allows one.

`connect` works with Arista EOS, Cisco IOS XE and NX-OS, and Juniper Junos. For another platform, get the password and connect yourself.

## Use your own SSH library

```python title="get_token.py"
from port49 import Agent

tok = Agent().token("leaf1")
# connect to tok.address as tok.username, with tok.login as the password
```

For many devices, `Agent().tokens(["leaf1", "leaf2"])` returns `.tokens` and `.refused`, each by device name, so one refusal doesn't
stop the rest.

## Run it as a job, with no person

A backup job or a cron job signs in with its own certificate ([Script and service identities](https://blanketfish.github.io/port49/latest/install/script-identities/)). It needs no
`port49 login`:

```python title="backup.py"
from port49 import Workload
from port49.netmiko import connect

job = Workload(broker="https://broker.example.com:8443", broker_ca="/etc/port49/ca.pem",
               cert="/etc/port49/w.pem", key="/etc/port49/w.key")
with connect("leaf1", workload=job) as conn:
    print(conn.send_command("show version"))
```

`job.tokens(scope="backup")` gets a password for every device in that scope of the policy that the job may use. It runs
[`port49 workload token`](https://blanketfish.github.io/port49/latest/reference/commands/port49/#port49-workload-token).

## When it fails

Every error is a `Port49Error`. Its message says what happened, `.device` names the device and `.code` is for your program to check.

| Error | What to do |
|---|---|
| `NoAgent`, `SessionOver` | Run `port49 login`. |
| `Denied` | The policy refuses it, and `.reason` says why. Trying again doesn't help. |
| `MFARequired` | The device wants a second factor. Run [`port49 ssh <device>`](https://blanketfish.github.io/port49/latest/reference/commands/port49/#port49-ssh) yourself first. |
| `HostKeyError` | See Host keys, below. |
| `Temporary` | The broker didn't answer, or something changed on the way. Run the script again later. |

The library never repeats a job's run by itself, because the first run may already have made passwords. Every code, and what is
retried, is on [Client and Python library: every case](https://blanketfish.github.io/port49/latest/agents/client/#errors).

## Keep the passwords safe

- **Disconnect when you are done, and don't keep the connection.** The connection object holds the password as long as it exists, also after `disconnect()`. `with` only disconnects: the variable outlives the block.
- **Never print, log or pickle** a connection, a token, `.tokens`, or an error's `.results`.
- **Leave Netmiko's DEBUG log off in production.** It masks the password and writes everything else in the session.
- **Put no secret in `purpose=`.** It goes to port49's log.

## Host keys

`connect` uses your own `known_hosts` file, like `port49 ssh`. It saves a new device's key the first time, and refuses a changed key
before it sends the password. If your ssh config says `StrictHostKeyChecking yes`, the key must be there already.

If a key changed, check the new one on the device's console first: another machine may be answering at that address. Then remove the
old one:

```sh title="On your computer"
ssh-keygen -R leaf1 -f ~/.ssh/known_hosts
```

The other refusals are on [Client and Python library: every case](https://blanketfish.github.io/port49/latest/agents/client/#host-keys).
