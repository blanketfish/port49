---
title: A small pilot
description: Log in to one real switch through port49, beside your current TACACS+ server, on one Linux host, and go back when you are done.
---

# A small pilot

This page takes you from nothing to a login on one real switch through port49. It runs everything on one
Linux host with Docker, next to your current TACACS+ server, and it ends with the way back. Your other
switches stay on the old server the whole time.

The pilot uses the throwaway certificates of [Try it on your laptop](try-it.md). In this pilot they last
14 days, so go back or move to a real install before then. You log in as `alice`, the trial's person. Your own name and your
own sign-in come with a real [install](../install/index.md).

## What you need

- **One Linux host** with Docker and Compose, Go 1.26 or later, and git. You run every command here on it, so in
  this pilot the port49d server and your workstation are the same machine. It must reach the switch over SSH, and
  nothing on it may use TCP port 49 already. A host that runs your old TACACS+ server does.
- **A way to reach the host that doesn't go through the switch.** If something goes wrong, you get back into the
  switch by stopping a container on this host.
- **One switch** on a platform with a [setup page](../install/device/index.md): Arista EOS, Cisco IOS XE, IOS XR
  or NX-OS, Juniper Junos, or Nokia SR Linux. Pick one nobody else depends on today.
- **The switch's own address** that it sends TACACS+ from, such as its management interface. It must reach the
  host on TCP port 49 with no NAT in between: port49 knows a switch by that address.

!!! warning "Once port49 answers, the switch refuses its local account"
    The setup file makes the switch ask port49 for every login. It uses its own local accounts (break-glass) only
    when no port49 answers. While port49d runs, it answers, and it refuses any account it didn't issue a token for.
    It does this on purpose, so that everybody logs in under their own name. The accounts on your old TACACS+ server
    stop working on this switch too, because the switch no longer asks that server.

    **To get back in, stop port49d** on the host: `docker compose stop port49d` in the Compose folder. The switch
    then gets a refused connection and lets its local account in at once. Nothing else uses this port49d, so
    stopping it costs nothing.

    Before you change the switch: know its local account and password, and keep your current session on the switch
    open until you have logged in through port49.

## 1. Get port49 and the trial certificates

If you have run [Try it on your laptop](try-it.md) on this host, remove it first. Its stored keys don't match new
ones, and the start then stops with `setup: refusing: ... differs from /src/local/secrets/encryption.key`. In that
checkout, run `docker compose -f deploy/compose/compose.yaml down -v`.

1. Get the repository, make the certificates and keys, and build the client. The certificates protect nothing
   real and are valid for 14 days (336 hours). They are in `deploy/compose/local/`, which only you can read:

    ```sh title="On the port49d server"
    git clone https://github.com/blanketfish/port49.git && cd port49
    go run ./tests/compose/cmd/compose-pki -valid 336h
    go build -o port49 ./cmd/port49
    sudo install -m 0755 port49 /usr/local/bin/port49
    cd deploy/compose
    ```

    **You should see:** `compose-pki: wrote deploy/compose/local (valid 336h)`. Run every later command in this
    `deploy/compose` folder.

## 2. Tell port49 where the switch is

1. Publish port49's TACACS+ port on the host's own address, so the switch can reach it. Create the file `.env` in
   this folder, with your host's address in place of `192.0.2.10`:

    ```env title=".env"
    PORT49_TACACS_PUBLISH=192.0.2.10:49
    ```

    The broker, where you sign in, stays on `127.0.0.1`, because you sign in on this host. If your network uses
    `172.30.49.0/24`, add a line `PORT49_COMPOSE_SUBNET=` with a `/24` it doesn't use, for the containers.

    Docker opens a published port past the host's firewall (`ufw`, `firewalld`). The switch's key protects the
    traffic, but anyone on the network can reach the port.

2. In `config/policy.yaml`, change the network of [`key_groups`](../reference/config/policy.md#key_groups-match-cidr)
   to the switch's address, here `192.0.2.21`. port49d refuses a switch whose address is in no key group:

    ```yaml title="config/policy.yaml"
    key_groups: [{match: {cidr: 192.0.2.21/32}, key_ref: k}]
    ```

    Leave `config/inventory.yaml` as it is, with no device. The switch goes in at the step of its setup page that
    adds it.

## 3. Start port49

1. Build and start the containers:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose up -d --build
    ```

2. Wait a minute, then check:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose ps
    curl 127.0.0.1:9049/readyz
    ```

    **You should see:** `port49d` and `port49-broker` `healthy`, and `serving`. `docker compose logs port49d` says
    `0 devices admitted`, which is right until the switch is added.

3. Sign in as `alice` with the trial certificate, using [`port49 login`](../reference/commands/port49.md#port49-login):

    ```sh title="On your workstation"
    port49 login --broker https://127.0.0.1:8443 \
      --cert local/broker/client.pem --key local/broker/client-key.pem \
      --broker-ca local/broker/broker-ca.pem
    ```

    **You should see:** `Signed in as <you> until <time> (<hours>)`, in your local time. To end it, run
    [`port49 logout`](../reference/commands/port49.md#port49-logout).

## 4. Set up the switch

1. Save a copy of the switch's running configuration somewhere you can read without the switch. You put its AAA
   and TACACS+ lines back when you go back.
2. Open the setup page for your platform: [Arista EOS](../install/device/arista-eos.md),
   [Cisco IOS XE](../install/device/cisco-ios-xe.md), [Cisco IOS XR](../install/device/cisco-ios-xr.md),
   [Cisco NX-OS](../install/device/cisco-nx-os.md), [Juniper Junos](../install/device/juniper-junos.md) or
   [Nokia SR Linux](../install/device/nokia-sr-linux.md). Follow it from "Before you start" to "Check that it
   works", with these differences:
    - Use the plain TCP file, not TLS.
    - `<PORT49_1>` is the host's address from `.env`. You have one port49d, so delete the lines for `<PORT49_2>`,
      as the [placeholders table](../install/device/index.md#placeholders) says.
    - `<TACACS_KEY>` is the switch's key. Read it where nobody can see your screen, and clear the terminal afterwards:

        ```sh title="On the port49d server, in the Compose folder"
        cat local/keys/tacacs_v1
        ```

    - Leave the old server's lines on the switch. The file's login lists name only port49.
    - Where the page tells you to change the policy (IOS XR and SR Linux need a `platforms:` block), the policy is
      `config/policy.yaml`. Run `docker compose up -d` after the change.
    - You may skip `decision_log.local_usernames`. Without it, port49's log leaves the break-glass name out.
    - When the page adds the switch to the inventory, replace `config/inventory.yaml` with your switch's name,
      [platform](../reference/config/inventory.md#devices-platform) and address, then copy it in with
      `docker compose up -d`:

        ```yaml title="config/inventory.yaml"
        devices:
          - {name: sw1, platform: arista_eos, addresses: [192.0.2.21]}
        ```

        ```sh title="On the port49d server, in the Compose folder"
        docker compose up -d
        docker compose logs port49d | grep 'inventory reloaded'
        ```

        **You should see**, within about ten seconds: `inventory reloaded (inventory file changed): ... +1 device(s)`.
    - Log in with [`port49 ssh`](../reference/commands/port49.md#port49-ssh) on this host, with the name from the
      inventory: `port49 ssh sw1`. If it says your session ended, run the `port49 login` command again.
    - If the page tells you to take the switch out of the inventory, stop port49d instead, as the next part says.

3. Check that port49d saw your login:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose logs port49d | grep '"event":"redeem"'
    ```

    **You should see** a line with `"verdict":"permit"`, `"reason":"token_redeemed"` and your switch's name and address.

## If you are locked out {#locked-out}

The setup pages tell you to take the switch out of the inventory to get break-glass back. With one switch, that
doesn't work: port49d refuses an inventory with no device, keeps serving the switch, and logs `the new inventory
names no device; an empty inventory admits nothing, so it is never loaded; to take the last device off port49, stop port49d`. A restart doesn't help either: port49d
starts again with the switch it had.

Stop port49d instead:

```sh title="On the port49d server, in the Compose folder"
docker compose stop port49d
```

The switch now gets a refused connection and uses its local account at once. Log in
with break-glass, fix what went wrong, and start port49d again with `docker compose start port49d`.

While port49d is stopped, don't run `docker compose up`: it starts port49d again.

## Go back

1. Stop port49d, as above, and wait until the switch lets break-glass in.
2. Log in with break-glass. Follow "Turn it off again" on the switch's setup page, but skip its first step, which
   takes the switch out of the inventory: stopping port49d did that. Then put back the AAA and TACACS+ lines from
   the copy you saved, and check that your old login works over SSH and on the console before you close the session.
3. Run [`port49 logout`](../reference/commands/port49.md#port49-logout), which stops the client's agent:

    ```sh title="On your workstation"
    port49 logout
    ```

4. Remove the containers, their data and the trial certificates, and undo your changes to the files:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose down -v
    rm -rf local .env
    git checkout -- config
    ```

    **You should see** `docker compose ps` list nothing.

## What we tested

We followed this page from start to end with a virtual Arista switch (cEOS 4.36.3M) that still had an old TACACS+ server's lines. The login
through port49 worked, break-glass got in within seconds after port49d was stopped, and the way back left only the new enable password on the
switch. We haven't tested:

- this page with a hardware switch or another platform
- an old TACACS+ server that answers. Ours was switched off.
- what happens when the trial certificates end. To be safe, go back before then, or stop port49d.

Next: [Before you start](../install/index.md) the real install, with the servers, certificates and sign-in it needs.
