---
title: A small pilot
description: Log in to one real switch through port49, beside your current TACACS+ server, on one Linux host, and undo it all afterwards.
---

# A small pilot

**Log in to one real switch through port49, without touching the rest of your network.** It runs on one Linux host, next to your
current TACACS+ server. The last step shows how to undo it all.

The pilot uses test certificates that last 14 days, and you log in as a test user called `alice`. Your own name and company login come
with a real [install](../install/index.md).

## What you need

- **One Linux host** with Docker and Compose, Go 1.26 or later, and git. You run every command here on it, so in this pilot the
  port49d server and your computer are the same machine. It must reach the switch over SSH, and nothing on it may use TCP port 49
  already. A host that runs your old TACACS+ server does.
- **A way to reach the host that doesn't go through the switch.** If something goes wrong, you get back into the switch by stopping a
  container on this host.
- **One switch** on a platform with a [setup page](../install/device/index.md): Arista EOS, Cisco IOS XE, IOS XR or NX-OS, Juniper
  Junos, or Nokia SR Linux. Pick one nobody else depends on today.
- **The switch's own address** that it sends TACACS+ from, such as its management interface. It must reach the host on TCP port 49 with
  no NAT in between: port49 knows a switch by that address.

!!! warning "While port49 answers, the switch refuses its local accounts"
    That is on purpose, so that everybody logs in under their own name. The accounts on your old TACACS+ server stop working on this
    switch too, because it no longer asks that server.

    **To get back in, stop port49d** on the host: `docker compose stop port49d` in the Compose folder. The switch then takes its local
    account, which these pages call break-glass.

    Before you change the switch, know its local account and password, and keep your current session on it open until you have logged
    in through port49.

## 1. Get port49 and the test certificates

**Did you run [Try it on your laptop](try-it.md) on this host?** Remove it first. On **the port49d server**, go to the `port49` folder you used for it, and run:

```sh title="On the port49d server, in the port49 folder"
docker compose -f deploy/compose/compose.yaml down -v
```

Otherwise the pilot stops with an error that starts with `setup: refusing:`, because the keys from the trial are still there.

Get port49, make the certificates and keys, and build the client:

```sh title="On the port49d server"
git clone https://github.com/blanketfish/port49.git && cd port49
go run ./tests/compose/cmd/compose-pki -valid 336h
go build -o port49 ./cmd/port49
sudo install -m 0755 port49 /usr/local/bin/port49
cd deploy/compose
```

**You should see:** `compose-pki: wrote deploy/compose/local (valid 336h)`. The certificates protect nothing real. Run every later
command in this folder, `deploy/compose`. The pages call it the Compose folder.

## 2. Tell port49 where the switch is

1. Make port49's TACACS+ port reachable for the switch. Create the file `.env` in the Compose folder, with your host's address in place
   of `192.0.2.10`:

    ```env title=".env"
    PORT49_TACACS_PUBLISH=192.0.2.10:49
    ```

    If your network uses `172.30.49.0/24`, add a line `PORT49_COMPOSE_SUBNET=` with a `/24` it doesn't use, for the containers.

    Docker opens this port past the host's firewall (`ufw`, `firewalld`), so anyone on the network can reach it.

2. In **the Compose folder**, open `config/policy.yaml`. Change the network of [`key_groups`](../reference/config/policy.md#key_groups-match-cidr) to the switch's
   address, here `192.0.2.21`. It says which devices use the TACACS+ key you made in step 1:

    ```yaml title="config/policy.yaml"
    key_groups: [{match: {cidr: 192.0.2.21/32}, key_ref: k}]
    ```

You add the switch in step 4.

## 3. Start port49

1. In **the Compose folder**, build and start the containers:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose up -d --build
    ```

2. Wait a minute, then check:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose ps
    curl 127.0.0.1:9049/readyz
    ```

    **You should see:** `port49d` and `port49-broker` `healthy`, and `serving`. `docker compose logs port49d` says
    `0 devices admitted`, because you haven't added the switch yet. It also says `one_admin_person`: `alice` holds the
    right to end another person's access, so that the policy passes `port49 policy test`. Using it takes a YubiKey, which the pilot doesn't set up.
    A real install [sets up admin access](../install/admin-access.md).

3. Sign in as `alice`, using [`port49 login`](../reference/commands/port49.md#port49-login):

    ```sh title="On your computer"
    port49 login --broker https://127.0.0.1:8443 \
      --cert local/broker/client.pem --key local/broker/client-key.pem \
      --broker-ca local/broker/broker-ca.pem
    ```

    **You should see:** `Signed in as <you> until <time> (<hours>)`, in your local time.

## 4. Set up the switch

1. Save a copy of the switch's running configuration somewhere you can read without the switch. You need its AAA and TACACS+ lines to
   undo the pilot.
2. Open the setup page for your platform: [Arista EOS](../install/device/arista-eos.md),
   [Cisco IOS XE](../install/device/cisco-ios-xe.md), [Cisco IOS XR](../install/device/cisco-ios-xr.md),
   [Cisco NX-OS](../install/device/cisco-nx-os.md), [Juniper Junos](../install/device/juniper-junos.md) or
   [Nokia SR Linux](../install/device/nokia-sr-linux.md). Follow it from "Before you start" to "Check that it works", with these
   differences:

    - **Add your switch to port49.** Do this at the step of the setup page that adds the device. In **the Compose folder**, replace everything in
      `config/inventory.yaml` with the lines below, using your switch's name,
      [platform](../reference/config/inventory.md#devices-platform) and IP address:

        ```yaml title="config/inventory.yaml"
        devices:
          - {name: sw1, platform: arista_eos, addresses: [192.0.2.21]}
        ```

        Then load it:

        ```sh title="On the port49d server, in the Compose folder"
        docker compose up -d
        ```

        Wait about ten seconds, then check:

        ```sh title="On the port49d server, in the Compose folder"
        docker compose logs port49d | grep 'inventory reloaded'
        ```

        **You should see:** `inventory reloaded (inventory file changed): ... +1 device(s)`.

    - **Cisco IOS XR and Nokia SR Linux only:** the setup page gives you a `platforms:` block to add to the policy. In this pilot, the
      policy is the file `config/policy.yaml`. Add the block there, then load it with `docker compose up -d`.
    - **Fill in the configuration.** Use the plain TCP one. `<PORT49_1>` is the host's address from `.env`. You have one port49d, so
      delete the lines with `<PORT49_2>`. `<TACACS_KEY>` is the password the switch and port49 share. Step 1 made it on this server, and
      it's in no other copy of port49. To see it, run this where nobody else can see your screen:

        ```sh title="On the port49d server, in the Compose folder"
        cat local/keys/tacacs_v1
        ```

    - **Leave the old server's lines on the switch.** The new login lists name only port49.
    - **Log in** with [`port49 ssh sw1`](../reference/commands/port49.md#port49-ssh) on this host, with the name from
      `config/inventory.yaml`. If it says your session ended, run the `port49 login` command again.
    - **You may skip `decision_log.local_usernames`.** Without it, port49's log leaves the break-glass name out.

3. Check that port49d saw your login:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose logs port49d | grep '"event":"redeem"'
    ```

    **You should see** a line with `"verdict":"permit"`, `"reason":"token_redeemed"` and your switch's name and address.

## If you are locked out {#locked-out}

1. In **the Compose folder**, stop port49d:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose stop port49d
    ```

2. Log in to the switch with your break-glass password, and fix what went wrong.
3. Start port49d again:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose start port49d
    ```

## Undo it all {#go-back}

1. Stop port49d, as above, and wait until the switch lets break-glass in.
2. Log in with break-glass. Follow "Turn it off again" on the switch's setup page from its second step. Then put back the AAA and
   TACACS+ lines from the copy you saved, and check that your old login works over SSH and on the console before you close the session.
3. On **your computer**, sign out with [`port49 logout`](../reference/commands/port49.md#port49-logout):

    ```sh title="On your computer"
    port49 logout
    ```

4. Remove the containers, their data and the test certificates, and undo your changes to the files:

    ```sh title="On the port49d server, in the Compose folder"
    docker compose down -v
    rm -rf local .env
    git checkout -- config
    ```

    **You should see** `docker compose ps` list nothing.

## What we tested

We followed this page from start to end with a virtual Arista switch (cEOS 4.36.3M) that still had an old TACACS+ server's lines. The login
through port49 worked, break-glass got in within seconds after port49d was stopped, and undoing it left only the new enable password on the
switch. We haven't tested:

- this page with a hardware switch or another platform
- an old TACACS+ server that answers. Ours was switched off.
- what happens when the test certificates end. Undo the pilot before then, or stop port49d.

Next: [Before you start](../install/index.md) the real install, with the servers, certificates and sign-in it needs.
