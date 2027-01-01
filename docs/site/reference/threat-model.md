---
title: Threat model
description: What port49 protects, what an attacker gets from each part of it, and what you must protect yourself.
---

# Threat model

This page is for a security reviewer who doesn't know port49 yet. It says what port49 protects, what someone gets who breaks into one of its
parts, and what you must protect yourself.

port49 is a TACACS+ server. People sign in once with your company's sign-in. For each device they get a **token**, a password that works only on that
device. Your devices need nothing new. [How a login works](../start/how-a-login-works.md) has the steps.

## The parts and the lines between them {#parts}

<figure class="p49-diagram" markdown="0">
<svg viewBox="0 0 800 560" role="img" aria-labelledby="parts-title parts-desc" xmlns="http://www.w3.org/2000/svg">
<title id="parts-title">The parts of port49 and the numbered lines between them</title>
<desc id="parts-desc">1: the identity provider to the person and to the broker. 2: the broker to the directory. 3: the inventory service to NetBox or Nautobot. 4: the person or workload to the broker. 5: the broker and port49d to the inventory service. 6: the broker and port49d to etcd. 7: the person or workload to the device. 8: the device to port49d.</desc>
<rect class="zone" x="10" y="10" width="780" height="112" rx="10"/>
<text class="zone-name" x="24" y="32">What you already have</text>
<rect class="zone own" x="290" y="172" width="500" height="378" rx="10"/>
<text class="zone-name" x="728" y="194">port49</text>
<path class="line" d="M110 102 V232"/>
<path class="line" d="M200 88 L 330 232"/>
<path class="line" d="M400 102 V232"/>
<path class="line" d="M680 102 V232"/>
<path class="line" d="M200 262 H310"/>
<path class="line" d="M490 262 H590"/>
<path class="line" d="M680 292 V500 H490"/>
<path class="line" d="M400 292 V350"/>
<path class="line" d="M400 410 V470"/>
<path class="line" d="M110 292 V470"/>
<path class="line" d="M200 500 H310"/>
<rect class="part" x="20" y="42" width="180" height="60" rx="6"/>
<text class="name" x="110" y="78">Identity provider</text>
<rect class="part" x="310" y="42" width="180" height="60" rx="6"/>
<text class="name" x="400" y="69">Directory</text>
<text class="sub" x="400" y="88">LDAP or AD</text>
<rect class="part" x="590" y="42" width="180" height="60" rx="6"/>
<text class="name" x="680" y="78">NetBox or Nautobot</text>
<rect class="part" x="20" y="232" width="180" height="60" rx="6"/>
<text class="name" x="110" y="259">Person or workload</text>
<text class="sub" x="110" y="278">computer or script</text>
<rect class="part own" x="310" y="232" width="180" height="60" rx="6"/>
<text class="name" x="400" y="259">Broker</text>
<text class="sub" x="400" y="278">hands out tokens</text>
<rect class="part own" x="590" y="232" width="180" height="60" rx="6"/>
<text class="name" x="680" y="259">Inventory service</text>
<text class="sub" x="680" y="278">signs the device list</text>
<rect class="part own" x="310" y="350" width="180" height="60" rx="6"/>
<text class="name" x="400" y="377">etcd</text>
<text class="sub" x="400" y="396">tokens and sessions</text>
<rect class="part own" x="310" y="470" width="180" height="60" rx="6"/>
<text class="name" x="400" y="497">port49d</text>
<text class="sub" x="400" y="516">answers the devices</text>
<rect class="part" x="20" y="470" width="180" height="60" rx="6"/>
<text class="name" x="110" y="497">Device</text>
<text class="sub" x="110" y="516">router, switch, firewall</text>
<circle class="dot" cx="110" cy="167" r="13"/>
<text class="num" x="110" y="172">1</text>
<circle class="dot" cx="252" cy="146" r="13"/>
<text class="num" x="252" y="151">1</text>
<circle class="dot" cx="400" cy="147" r="13"/>
<text class="num" x="400" y="152">2</text>
<circle class="dot" cx="680" cy="147" r="13"/>
<text class="num" x="680" y="152">3</text>
<circle class="dot" cx="245" cy="262" r="13"/>
<text class="num" x="245" y="267">4</text>
<circle class="dot" cx="540" cy="262" r="13"/>
<text class="num" x="540" y="267">5</text>
<circle class="dot" cx="680" cy="396" r="13"/>
<text class="num" x="680" y="401">5</text>
<circle class="dot" cx="400" cy="321" r="13"/>
<text class="num" x="400" y="326">6</text>
<circle class="dot" cx="400" cy="440" r="13"/>
<text class="num" x="400" y="445">6</text>
<circle class="dot" cx="110" cy="381" r="13"/>
<text class="num" x="110" y="386">7</text>
<circle class="dot" cx="245" cy="500" r="13"/>
<text class="num" x="245" y="505">8</text>
</svg>
<figcaption>The numbers are the lines of the table below.</figcaption>
</figure>

The broker hands out tokens. port49d checks them and answers the devices. Each part is a trust boundary: it checks who is at the other end of
every line below.

| Line | Protocol | How the two ends know each other |
|---|---|---|
| 1. Identity provider, to the person and the broker | HTTPS | The person signs in in a browser (OpenID Connect with PKCE). The broker checks the signature on the provider's token |
| 2. Broker to the directory | LDAPS, or LDAP with StartTLS. Plain LDAP is refused | The directory's certificate. The broker signs in with a password, a keytab or a certificate |
| 3. Inventory service to NetBox or Nautobot | HTTPS | The source's certificate, and an API token |
| 4. Person, or workload (a script or a service), to the broker | HTTPS, TLS 1.3 only | The broker's certificate. A client certificate, or for a workload also a signed token from its platform |
| 5. port49d and the broker to the inventory service | HTTPS, TLS 1.2 or later | Certificates on both sides. The device list is also signed |
| 6. port49d and the broker to etcd | gRPC over TLS 1.2 or later | Certificates on both sides. Each program has its own etcd user |
| 7. Person or workload to the device | SSH, or what the device offers | The device's host key, and the token as the password |
| 8. Device to port49d | TACACS+ over TCP, or over TLS 1.3 ([RFC 9887](https://www.rfc-editor.org/rfc/rfc9887)) | TCP: the device's address and the TACACS+ key. TLS: certificates on both sides |

## What is secret, and where it is {#secrets}

[Keys and certificates](../operate/keys/index.md) lists every key, its place and how to replace it. These matter most:

| Secret | Who has it | How it is protected |
|---|---|---|
| A token | The person, the device, port49d and the broker | It works on one device, for one username, and for 15 minutes at most if nobody uses it. In etcd it is encrypted. The logs hold only its SHA-256 hash |
| A person's private key | Their computer, or their security key | In a file that only they can read, or in a YubiKey, a TPM or the Secure Enclave, which don't give it out. A certificate from port49 lasts 12 hours by default |
| The issuing CA's key | The broker | A file that only the broker's user can read. With Helm, a Secret |
| The TACACS+ keys | port49d and the devices | Files. The broker never reads them |
| The encryption key | port49d and the broker | A file. It is never in etcd |
| The inventory signing key | The inventory service | A file. port49d and the broker have only the public half |

port49 doesn't store anyone's password. With directory sign-in, the broker passes it to the directory and forgets it. The secrets of people's
authenticator apps are encrypted in etcd.

port49 refuses a private key file that other users can read. port49d, the broker and the inventory service each run as a user of their own, without
root ([systemd](../install/systemd.md), [containers](../install/containers.md)).

## If someone breaks into one part {#parts-broken-into}

"Revoke" is [`port49 revoke`](commands/port49.md#port49-revoke), and [this page](../operate/people/revoke.md) has the steps. Most signs below are
records in the [decision log](decision-log.md) or [alerts](alerts.md).

If two parts run on one server, someone with root there has both. port49d and the broker often share one.

### A person's computer {#a-persons-computer}

- **They can** log in to every device that the person may use, and copy a private key that is in a file. The copy works until the certificate ends.
- **They can't** copy a key that is on a YubiKey, or touch it. Admin commands that change something need a touch, and so do logins to devices where you
  [ask for one](../install/second-factor-per-login.md). But one touch can cover several logins for a time you set
  ([`reuse_for`](config/policy.md#scopes-per_login_mfa-reuse_for)), and a program on the computer can wait until the person touches the key.
- **You notice** logins in the decision log that the person didn't make. No alert tells you.
- **Do:** revoke the person, and close the sessions that the answer lists.

### A person's session {#a-persons-session}

The agent, a small program on the person's computer, holds the session. Only programs of that user, and root, can reach it.

- **They can** ask it for tokens, as the person can, until the session ends: 12 hours by default.
- **They can't** take the session to another computer through the agent. An admin command that changes something needs a touch,
  [except starting an inventory sync](../install/admin-access.md#rights).
- **You notice** the same as above. A failed touch on an admin command raises
  [`port49_admin_touch_refused`](alerts.md#port49_admin_touch_refused).
- **Do:** revoke the person.

### A token, seen on the network or on a device {#a-token}

- **They can** use it on that one device, under that username. Once used, it goes on working there for 15 minutes after its last use, and for 2 hours
  at most ([why](../start/background/tokens-and-sessions.md#why-a-used-token-still-works-for-a-while)).
- **They can't** use it on another device or for another name, or make another token from it.
- **You notice** `receipt_replayed` with an unknown address in the decision log. On another device, the refusal is `device_mismatch`.
- **Do:** ask an admin to revoke the person. `port49 revoke --mine`
  [isn't enough](../start/background/revocation.md#what-revocation-cannot-do).

### A device {#a-device}

- **They can** read every token that someone types into it, and its TACACS+ key. If other devices have the same key, they can also read those
  devices' TACACS+ traffic and answer in port49d's place, if they can get between them.
- **They can't** use the tokens elsewhere, or learn a company password from port49: it never sends one to a device.
- **You notice** little through port49. A login that port49 never saw raises
  [`port49_accounting_foreign`](alerts.md#port49_accounting_foreign), if the device still reports it.
- **Do:** [change its TACACS+ key](../operate/keys/device-key.md#leaked) everywhere it is used. Beforehand, give your most important devices
  [a key of their own](../operate/devices/protect.md), or TLS.

### port49d {#port49d}

- **They can** let anyone into every device, with any rights, also through your other port49d servers: they have the encryption key and may write logins and
  tokens to etcd. They have the TACACS+ keys too, and see each token as it is used.
- **They can't** get a certificate or a directory password from it, sign a device list, or undo a revocation of a person in etcd: port49d's etcd user
  may only read those.
- **You notice** logins on devices that have no matching `mint` record from the broker. Send the logs of the devices and of port49 to another
  server, because this one can no longer be trusted.
- **Do:** take the server out. Then replace the [TACACS+ keys](../operate/keys/device-key.md#leaked), the
  [encryption key](../operate/keys/encryption-key.md#leaked) and [etcd's certificates](../operate/keys/etcd-certificates.md#leaked).

### The broker {#the-broker}

- **They can** make a token for anyone, for every device. With the issuing CA's key they can make certificates in anyone's name, also later and
  elsewhere. They see the passwords that people type for directory sign-in.
- **They can't** get the TACACS+ keys, if port49d runs on another server.
- **You notice** `mint` records that nobody can explain, if the log is stored elsewhere.
- **Do:** replace the [issuing CA](../operate/keys/issuing-ca.md#leaked), the [encryption key](../operate/keys/encryption-key.md#leaked),
  the [broker's certificate](../operate/keys/broker-certificate.md#leaked), [etcd's certificates](../operate/keys/etcd-certificates.md#leaked)
  and [the login to the directory](../install/sign-in/groups.md#change-the-password).

### etcd, or a backup of it {#etcd}

- **With a copy, they can** read names: who uses which device, under which username, and who is revoked. They can also read your policy and the rules for the
  devices.
- **They can't** read tokens, sessions, group memberships or authenticator secrets without the encryption key. With it, they can read them all.
- **With write access, they can** delete records and put back older ones ([every case](../agents/etcd-access.md)). The worst they can do:
    - **Undo a revocation.** The person gets in again while their certificate is still valid.
    - **Bring back an old authenticator, or enroll a new one.** They need the person's directory password for it, and for a new one, enrollment must be open.
    - **Stop people from logging in.**
    - **Make `port49 keys status` show the wrong devices.** If you then remove a TACACS+ key that is still in use, logins on those devices fail. In doubt, read it
      [from port49d's logs](../agents/operate.md#keys-from-logs).
- **Even then they can't** make a token, a session or a certificate, move one to another person or device, or fake the second factor for a login (a touch, or a
  sign-in at your identity provider), without the encryption key. Each such record is encrypted for its own place, so a changed or moved one doesn't open.
- **You notice** alerts such as [`port49_crypt_context_open_failures`](alerts.md#port49_crypt_context_open_failures) if records were damaged. A stolen
  copy leaves no sign in port49.
- **Do:** [replace etcd's certificates](../operate/keys/etcd-certificates.md#leaked). Keep the encryption key
  [away from the backups](../install/backups.md#what-to-back-up).

### The inventory service, or NetBox and Nautobot {#inventory}

- **They can** change what port49 believes about a device: its address, site and role. The site and role can decide who gets in. If devices share a
  TACACS+ key, another box can pass for one of them. `port49 ssh` connects to the address in the list, but refuses a device whose host key changed.
- **Someone who only edits NetBox or Nautobot** can change who gets into a device: a new site or role applies at the next sync, on any number of devices, and you get a
  ticket. Many removed devices, other platforms, lost fields, lost addresses or new first addresses, and keys [wait for approval](../operate/devices/held-changes.md) and a
  touch. The limit of 3 devices an hour counts devices that stay in the list and lose an address or get another first one. A device that is removed and added again counts under the limit of 10% of a source an hour, with other platforms and lost fields. So give edit rights there only to people you would trust with those devices.
- **Someone who has the inventory service itself** gets past that limit, because port49d and the broker trust the lists it signs.
- **Neither can** give a device a TACACS+ key that your policy doesn't have: port49 refuses such a list. Up to 3 devices an hour that stay in the list can get a new first address, and `port49 ssh`
  sends a token to the address in the list the first time a person connects there, as any SSH client trusts a host key the first time.
- **You notice** [`port49_inventory_privilege_changes`](alerts.md#port49_inventory_privilege_changes) and
  [`port49_inventory_address_moved`](alerts.md#port49_inventory_address_moved).
- **Do:** undo the edit in the source. If the service itself was broken into, [replace its keys](../troubleshoot/inventory-key.md).

### The identity provider, or the directory {#identity-provider}

- **They can** sign in as anyone, admins too. With a genuine YubiKey of their own they can also run admin commands, because port49 checks that a
  key is real, not whose it is.
- **They can't** go past what the policy gives to the person or group they use.
- **You notice** `issue` records for sign-ins that people didn't make. Your provider's own log has more.
- **Do:** [stop the brokers and revoke](../operate/people/revoke.md#break-glass) the people concerned. Fix the provider before you start
  the brokers again.

### Someone who can change the policy {#policy}

- **They can** give themselves or anyone access to every device. The policy is a plain file, and port49 doesn't check who wrote it.
- **They can't** change it without a trace, if you keep it in Git and require a second person's review.
- **You notice** [`port49_policy_bundle_mismatch`](alerts.md#port49_policy_bundle_mismatch) if they changed it on some servers only.
- **Do:** [compare it](../operate/policy/test-and-review.md) with the last reviewed version, put that one back, and revoke.

### Only a certificate or a key {#only-a-key}

Someone copied one file, and has none of the servers. They also need to reach the port that it is for.

| Stolen private key or secret | What they can do with it |
|---|---|
| port49d's, for etcd | Read the names in etcd, stop logins by deleting tokens and sessions, make `port49 keys status` show the wrong devices, and read the device list from the inventory service. They can't undo a revocation |
| The broker's, for etcd. Also etcd's `root`, or an etcd member's | Everything that write access to etcd gives (above). The inventory service also takes the broker's as proof that a change was approved, without a touch. Its log then names whoever the caller says approved it, so compare that name with the broker's decision log |
| That of etcd's CA | Make each of the certificates above, `root` too |
| The broker's, for HTTPS | Pose as the broker, if they can also redirect people to their own server. They then see directory passwords with their codes, and workloads' sign-in tokens, and can use them at once. A person's OpenID Connect sign-in is useless to them, because it is tied to that person's key. A computer they fooled keeps the CA they sent in `~/.port49/broker_ca/` until the real broker answers it or the person deletes that folder: [after a leak, have everyone delete it](../operate/keys/broker-certificate.md#leaked-steps) |
| port49d's, for TLS devices | Pose as port49d to those devices, if they can redirect the devices' traffic: read tokens and let anyone in |
| A device's, for TLS | Pose as that device to port49d, from that device's address only |
| That of the CA of the devices' certificates | Pose as any device on TLS, from that device's address only |
| A TACACS+ key | Read the TACACS+ traffic of the devices that have it, and answer them in port49d's place, if they can get between them |
| The issuing CA's, or that of the CA of people's certificates | Sign in as anyone |
| The CA of workloads' certificates | Sign in as any workload that signs in with a certificate |
| A person's or a workload's own | Sign in as them, until the certificate ends or is revoked |
| The encryption key | Nothing alone. With a copy of etcd or a backup, read all of it. With port49d's or the broker's certificate for etcd too, make a login on any device for anyone |
| The inventory signing key | Sign a device list. port49d and the broker fetch lists only from the inventory service, so they need to pose as it too |
| The inventory service's, for HTTPS | Pose as the service, if they can also redirect port49 to their own server. They can hold back new lists, but not change one |
| The broker's login to the directory | What that account may do there. port49 only needs to read |
| The token for NetBox or Nautobot | What that token may do there. port49 only needs to read |
| The webhook secret | Start a sync, nothing more |

What to do about each one is in the last column of [Keys and certificates](../operate/keys/index.md).

## What you must do yourself {#your-part}

- **Protect the management network, or use TLS.** Over plain TCP, TACACS+ hides its content with MD5 and the TACACS+ key. That isn't encryption, as
  [RFC 8907, section 10](https://www.rfc-editor.org/rfc/rfc8907#section-10) says itself. Where a device can do it, [use TLS](../install/tls.md).
- **Close open sessions after a revocation.** Junos and SR Linux don't ask port49 about each command, so a session that is open goes on.
  `port49 revoke` [lists them](../operate/people/revoke.md#close-open-sessions).
- **Choose who runs the servers.** An administrator of the port49d or broker server, or of the Kubernetes namespace, can get into every device.
  [Limit who can read the Secrets](../install/secret-managers.md#who-can-read-these-secrets).
- **Know what a touch proves:** someone was there and touched a genuine YubiKey. It doesn't prove who. Keep the second factor at your identity provider.
- **Check new host keys.** The first time `port49 ssh` connects to a device, it accepts and saves the device's SSH key. After that, it refuses a changed one.
  To refuse unknown keys too, set `StrictHostKeyChecking yes` in your SSH config and hand out the keys yourself.
- **Guard write access to etcd like admin access:** it is [close to it](#etcd). Let only your port49 admins read the broker's certificate key for etcd and the
  key of etcd's `root`. After a [restore](../operate/servers/restore.md) or a leaked etcd key, reset again the second factors you had reset.
- **Watch the link between your regions.** While a region can't reach the directory etcd, a person revoked elsewhere still gets in there. The alert is
  [`port49_store_directory_unreachable`](alerts.md#port49_store_directory_unreachable).
- **Close etcd's ports.** Let only port49d, the brokers and your backup job reach port 2379, and open port 2380 only between the members. With an etcd of your
  own, also [name the members](../operate/servers/etcd.md#members-port): etcd's user rights don't apply on 2380.
- **Give etcd a CA of its own.** etcd and the inventory service know port49d, the broker and `root` by the common name in their certificate. Whoever can
  get such a name from that CA has their rights. The [install guide](../install/index.md) makes a CA for this alone.
- **Let only your devices reach ports 49 and 300.** Anyone who can connect there can use up the connections port49d keeps for addresses it doesn't know,
  and fill its log. Allow only the devices' addresses in the firewall.
- **Limit who reaches the broker and the inventory service.** Each holds a limited number of connections per address: 16 unfinished sign-ins on the broker's
  API, 64 on the inventory's API and for webhooks. Many people behind one address (a NAT or a jump host) or many webhook workers behind one proxy share
  those, and the next connection from that address is closed until one ends. Signed-in people don't count.
- **Close the metrics ports.** They have no login and no TLS. Admit [only Prometheus](../install/monitoring.md), and with Helm the kubelet, whose checks use
  them too. Start from the chart's `examples/network-policy.yaml`.
- **Protect the local accounts on the devices.** They work without port49 when it can't answer
  ([where to keep the passwords](../install/device/index.md#break-glass-password)).
- **Store the logs on another server.** They hold names, devices, addresses and commands. port49 blanks what looks like a password in a command, but
  it can't know every form.

## Cryptography and dependencies {#cryptography}

port49 uses the cryptography of Go's standard library.

| For | What port49 uses |
|---|---|
| Tokens | 24 random characters (about 143 bits) from the system's random source, after 6 that mark the device (HMAC-SHA-256) |
| Records in etcd | AES-256-GCM, with a random nonce for each record |
| The broker's API, and TACACS+ over TLS | TLS 1.3 only |
| etcd, the inventory service, the directory, the identity provider, NetBox and Nautobot | TLS 1.2 or later |
| TACACS+ over TCP | The MD5 method of RFC 8907. Packets that skip it are refused |
| Certificates that port49 issues | The issuing CA has an ECDSA P-256 key. People's keys can be ECDSA P-256 or P-384, Ed25519, or RSA |
| Sign-in tokens (OpenID Connect) | RS256 unless you choose others: PS256, ES256, ES384 or EdDSA. Unsigned tokens and shared-secret signatures are refused |
| The signed device list | Ed25519 |
| Authenticator codes | TOTP (RFC 6238), 6 digits, 30 seconds. Each code works once |
| Webhooks from NetBox and Nautobot | HMAC-SHA-512 |

- **Libraries:** [`go.mod`](https://github.com/blanketfish/port49/blob/main/go.mod) has every one with its version. The main ones are etcd's client, gRPC, go-ldap,
  gokrb5 (Kerberos), go-tpm and the Prometheus client.
- **Known vulnerabilities:** `make vulncheck` runs Go's `govulncheck` over the code that port49 uses. It runs on every pull request, and every day.
- **List of components (SBOM):** each release archive has one beside it, in SPDX 2.3 format, with the archive's name and `.spdx.json`. The container image carries its own.
- **Proof of where a release was built:** the release workflow makes a signed build attestation for the archives, the packages, the lists of components, the container image and the Helm chart. Check a
  file with GitHub's CLI:

    ```sh title="On your computer"
    gh attestation verify <file> --repo blanketfish/port49 \
      --signer-workflow blanketfish/port49/.github/workflows/release.yml --source-ref refs/tags/v<version>
    ```

## How port49 was tested {#testing}

**No outside company has reviewed port49's security, and nobody has done a penetration test yet.** AI agents reviewed the design and the code.

- Automatic tests run on every change, with Go's race detector too.
- Fuzz tests send random input to the code that reads TACACS+ packets, sign-in tokens and the policy's rules. We start them by hand.
- We tested logins, commands, outages and revocations against virtual images of the platforms we support, not on real network hardware. The
  [lab register](../agents/lab-register.md) says what was measured and what is open.

Found something? [Report it privately](https://github.com/blanketfish/port49/blob/main/SECURITY.md).
