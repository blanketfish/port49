# Back up device configurations with Oxidized

Let [Oxidized](https://github.com/ytti/oxidized) save the configuration of your Arista, Cisco and Juniper devices. port49 gives it a one-time password for each device and each run, so no
password for your devices is stored on the backup server. We tested Oxidized 0.37.0 on Arista EOS, Cisco IOS XE and NX-OS, and Junos.

You need:

- a **backup server**, a Linux server with Oxidized, `ssh` and the [`port49` client](https://blanketfish.github.io/port49/latest/use/install-client/)
- a certificate for it, `backup.pem` and `backup-key.pem`, and the broker set up to accept it ([Script and service identities](https://blanketfish.github.io/port49/latest/install/script-identities/#step-ca))

Do everything on the **backup server** as the user that Oxidized runs as, unless a step says something else.

The backup server must have no other users. Oxidized's web interface listens on `127.0.0.1:8888` without a sign-in, and anyone on the server can read every backup through it.

| File here | What it is |
|---|---|
| `policy.yaml` | the subject, roles, scopes and grants to add to your policy |
| `config` | Oxidized's configuration. It leaves secrets out of the backups |
| `port49-oxidized-run` | the script that cron runs. It gets the passwords and starts the backups |
| `step-ca-workload.tpl` | a certificate template for step-ca |

## 1. Allow it in the policy

On **your computer**, add the parts of `policy.yaml` to your own policy, and put the name from your certificate in `principal`. It has one role for each platform, with only what a backup needs. On Cisco IOS XE the job can also [write files](https://blanketfish.github.io/port49/latest/operate/policy/roles-scopes-grants/#what-readonly-allows) on the device. Then
[put the policy in place](https://blanketfish.github.io/port49/latest/operate/policy/put-in-place/).

`port49 policy test` prints `fallback_exposure` for this account. It means that if port49 can't answer, a device may let an open session run more than these commands.
([Every line it can print](https://blanketfish.github.io/port49/latest/agents/oxidized/#5a-what-port49-policy-test-says-about-this-snippet).)

## 2. Check that port49 knows the server

```sh
port49 workload identity --broker https://broker.example.com:8443 \
  --broker-ca broker-ca.pem --cert backup.pem --key backup-key.pem
```

**You should see** the name in the certificate, the subject and its grants.

## 3. Set Oxidized up

1. Copy `config` to `~/.config/oxidized/config`, and start Oxidized. Keep `secure: true`: with any other value, Oxidized accepts a device whose SSH host key changed.
2. Write the devices to back up in `/etc/port49/oxidized-nodes`, one name on each line, as port49 has them.
3. Copy `port49-oxidized-run` to `/usr/local/bin/`, with mode 0755.
4. Let only this user read Oxidized's folder: `chmod 700 ~/.config/oxidized`. Guard every copy of it the same way. The folder is then closed to other users, but Oxidized's web interface is not: it shows every backup to anyone on the server (see the top of this page).

**Secrets in the backups.** `config` has `remove_secret: true`, so Oxidized leaves out the secrets it knows: passwords, TACACS+ keys and SNMP secrets in their common forms. It doesn't know every form:

- **It doesn't hide the TACACS+ key on Arista** when the key is on a `tacacs-server host` line, as our [setup page](https://blanketfish.github.io/port49/latest/install/device/arista-eos/) writes it.
- After the first run, search one backup of each platform for your own keys and passwords.
- The setting changes only new backups. What is already in the git history stays there.

A device you restore needs its secrets again: [how to put them back](#put-a-device-back-from-a-backup). To keep them in the backups instead, set `remove_secret: false`, and protect the folder like the devices themselves. Junos
backups lack them either way.

## 4. Run it every night

Add this to the user's `crontab`, on one line:

```
17 2 * * *  PORT49_BROKER=https://broker.example.com:8443 PORT49_BROKER_CA=/etc/port49/broker-ca.pem PORT49_CERT=/etc/port49/backup.pem PORT49_KEY=/etc/port49/backup-key.pem /usr/local/bin/port49-oxidized-run
```

Run the same line once by hand. The first time it connects to a device, the script saves the device's SSH host key.

The script prints only problems, so cron sends mail only when something is wrong. All its settings are at the top of the script. Two you may need:

- `PORT49_TTL`: how long the passwords last, `15m` unless you set it. It must cover the whole run.
- `PORT49_SCOPE`: the name of a scope in your policy. The script then backs up every device in it, and reads no list.

## 5b. A platform of your own

The script knows `arista_eos`, `cisco_nxos`, `cisco_iosxe` and `juniper_junos`. A device with any other platform **is skipped and isn't backed up**, and the script says so. Name the Oxidized model for
it in the cron job's environment, next to `PORT49_BROKER`:

```
OXIDIZED_MODELS="junos_trial=junos"
```

Write several as `OXIDIZED_MODELS="junos_trial=junos srx_trial=junos"`. The name before `=` is the platform that port49 has for the device.

## Put a device back from a backup

The backup lacks the device's secrets, so put them in before you load it.

1. On **the backup server**, copy the last backup of the device, here `core1`, to a file that only you can read:

   ```sh
   (umask 077; git --git-dir ~/.config/oxidized/configs.git show HEAD:core1 > core1.restore)
   ```

2. In the copy, find each secret that is missing. Arista and Cisco: search for `hidden>` and `removed>`. Junos: search for `SECRET-DATA`, and add the lines for the TACACS+ keys, which are missing with no mark.
3. Put the real value in each place, or write the whole line again with a new password. These are the ones we found in our tests:

   | Platform | Set again |
   |---|---|
   | Arista EOS | the passwords of local users |
   | Cisco NX-OS | the TACACS+ key, the passwords of local users, the SNMP secrets |
   | Cisco IOS XE | the TACACS+ key, the passwords of local users, the enable password |
   | Junos | the `secret` of each server under `tacplus-server` and under `accounting`, the root password, the passwords of local users |

   Your devices may have others, such as SNMP or routing keys. Use the TACACS+ key that port49 has for this device: your policy says which one that is.
4. On **the backup server**, make the change under "First" in the table, if your platform has one. Then copy the file to **the device** over an encrypted connection,
   such as `scp`, because it holds your secrets now.
5. On **the device**, at its console, load it. This replaces the whole running configuration:

   | Platform | First | Load the file | Tested |
   |---|---|---|---|
   | Arista EOS | nothing | `configure replace flash:core1.restore` | yes, vEOS 4.31.2F |
   | Cisco NX-OS | nothing | `configure replace bootflash:core1.restore verbose` | yes, Nexus 9300v 10.4(2)F |
   | Cisco IOS XE | `sed -i '1,/^version /{/^version /!d}' core1.restore` | `configure replace flash:core1.restore force` | yes, Catalyst 8000V 17.13.01a |
   | Junos | nothing | in configuration mode: `load override /var/tmp/core1.restore`, `commit check`, `commit confirmed 5`. Log in again within five minutes, and `commit` | yes, vJunos-router 23.4R2-S2.1 and vSRX 21.4R3.15 |

   The change for IOS XE takes the comment lines at the top out of `core1.restore`, the copy you made, because `configure replace` refuses the file with them.
   If the file is empty afterwards, it wasn't an IOS XE backup: copy it again and look at it. `configure replace` ends with
   `Rollback aborted after 5 passes`. That's expected here: the router stores your passwords in another form than you typed, so it goes on trying.
   Check that both logins work.

6. Log in with your break-glass account, then through port49. Save the configuration only when both work. On Junos that is the last `commit`: without it,
   Junos goes back by itself after five minutes.
7. Delete the file on **the device**, and on **the backup server**: `rm core1.restore`.

In our tests, on virtual devices, the configuration was the same afterwards as before, line by line, and both logins worked. We copied the file to the
device another way than with `scp`.

## If a backup is missing

The script says which device and why. Its exit code says what to do:

| Exit code | Meaning | What to do |
|---|---|---|
| 1 | Some devices weren't backed up. | Read the line for each device. |
| 2 | A setting is wrong, or `ssh`, `ssh-keygen` or `timeout` is missing. | Correct it. |
| 75 | The broker or Oxidized didn't answer in time, or the list of devices can't be written. | Nothing: the next run tries again. If it stays, check the broker, and that the disk isn't full. |
| 77 | port49 refused the server, for example because its certificate expired. | Read the line, and renew the certificate or correct the policy. |

- **A device is left out, and the line says its key isn't the key at its address:** the script saves each device's SSH host key under its name and under its address. It asked the device again, and the key is not the one saved for the name. The address may belong to another device, so no password is given out for it. Check the address in your inventory. If the device was replaced on purpose, run the command the line gives, on **the backup server**. The next run saves the new key.
- **One device stops being backed up with no such line:** look in Oxidized's log for `Net::SSH::HostKeyMismatch`. The device's SSH host key changed. Find out why, then run on **the backup server**, with the name and the address of the device:

  ```sh
  ssh-keygen -R node+<name> -f ~/.ssh/known_hosts
  ssh-keygen -R <address> -f ~/.ssh/known_hosts
  ```

  The script files each device's keys as `node+` and its name, such as `node+core1`, so that a device named like a real host never gets that host's entry in your `known_hosts`.

- A device that gets a new address needs nothing, and neither does one that gets an additional kind of key. A device that no longer has its old kind of key, and has a new one, is left out at a new address: run the command the line gives.
- **The line says known_hosts can't be written:** give the user the script runs as write access to the file. Devices whose keys already match are still backed up; a new device isn't until its key can be saved.
- **The line says the key saved for an address can't be removed:** it gives the reason from `ssh-keygen`, such as a line in `known_hosts` that it can't read (a cut line, or an old `ssh-dss` key) or a file or folder you can't write. That device gets no password and is left out; the others are backed up and the run exits 1. Correct the file, and the next run tries again.
- **The run exits 75 and says a refused device can't be taken out of the list:** the disk is full, or the files beside `router.db` can't be written. Nobody was given a password, and nothing was changed. Correct it, and the next run tries again.

**The first run on a server that already has host keys** believes the key saved for each address, and saves it under the device's name. If somebody had given a device a false address by then, that key is the false address's. Before that run, compare the addresses in your inventory with your own records.

Two devices whose names differ only in case count as one: the second gets no password. With `PORT49_SCOPE`, a device that is renamed and moved to another address in one step is a new device, and its first key is accepted as a first contact; a list of names in `/etc/port49/oxidized-nodes` prevents that.

To stop the backups' access, run `port49 revoke --principal` with the name in the certificate, and revoke the certificate at your CA.

[Every case](https://blanketfish.github.io/port49/latest/agents/oxidized/) has the details and what we measured.
