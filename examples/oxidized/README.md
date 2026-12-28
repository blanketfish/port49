# Back up device configurations with Oxidized

Let [Oxidized](https://github.com/ytti/oxidized) save the configuration of your Arista, Cisco and Juniper devices. port49 gives it a one-time password for each device and each run, so no
password for your devices is stored on the backup server. We tested Oxidized 0.37.0 on Arista EOS, Cisco IOS XE and NX-OS, and Junos.

You need:

- a **backup server**, a Linux server with Oxidized, `ssh` and the [`port49` client](https://blanketfish.github.io/port49/latest/use/install-client/)
- a certificate for it, `backup.pem` and `backup-key.pem`, and the broker set up to accept it ([Script and machine identities](https://blanketfish.github.io/port49/latest/install/script-identities/#step-ca))

Do everything on the **backup server** as the user that Oxidized runs as, unless a step says something else.

| File here | What it is |
|---|---|
| `policy.yaml` | the subject, roles, scopes and grants to add to your policy |
| `config` | Oxidized's configuration |
| `port49-oxidized-run` | the script that cron runs. It gets the passwords and starts the backups |
| `step-ca-workload.tpl` | a certificate template for step-ca |

## 1. Allow it in the policy

On **your computer**, add the parts of `policy.yaml` to your own policy, and put the name from your certificate in `identity`. The role `config_backup` is for Arista and Cisco, and `config_backup_junos` for Junos. They allow only what a backup needs. Then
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

## If a backup is missing

The script says which device and why. Its exit code says what to do:

| Exit code | Meaning | What to do |
|---|---|---|
| 1 | Some devices weren't backed up. | Read the line for each device. |
| 2 | A setting is wrong, or `ssh`, `ssh-keygen` or `timeout` is missing. | Correct it. |
| 75 | The broker or Oxidized didn't answer in time. | Nothing: the next run tries again. If it stays, check the broker. |
| 77 | port49 refused the server, for example because its certificate expired. | Read the line, and renew the certificate or correct the policy. |

- **One device stops being backed up:** look in Oxidized's log for `Net::SSH::HostKeyMismatch`. The device's SSH host key changed. Find out why, then remove the old one with
  `ssh-keygen -R <address>`.
- **Two lines are missing from a Junos backup, the ones with the TACACS+ key.** That is right: port49 doesn't let the backup account read them. Save the TACACS+ keys somewhere else, because a device you restore
  needs them.

To stop the backups' access, run `port49 revoke --principal` with the name in the certificate, and revoke the certificate at your CA.

[Every case](https://blanketfish.github.io/port49/latest/agents/oxidized/) has the details and what we measured.
