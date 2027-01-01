---
title: "Write access to etcd: every case"
description: What someone can still do who can read and write port49's etcd but doesn't have the encryption key.
---

# Write access to etcd: every case

This page is the full list behind [etcd in the threat model](../reference/threat-model.md#etcd). It is for a security review and for AI agents.

It assumes someone who can read and write everything in port49's etcd, and doesn't have the encryption key. They may have a sign-in of their own.
They have this access with the broker's certificate for etcd, with etcd's `root`, or with a member's certificate.

They can't make up a token, a session, a certificate, a proof of a second factor or an authenticator, and they can't move one to another person or device.
Those records are encrypted, and each one opens only in its own place. But they can delete a record, or put back an older one.

**Tested** means that a test showed it. **Read** means that it follows from the code, and nobody has tried it.

## What they can get {#get}

| What they do | What they also need | What they get | How we know |
|---|---|---|---|
| Delete the revocation of a person or a certificate | A certificate or sign-in of that person that is still valid | New tokens and logins, until someone revokes again. Sessions that already ended stay ended while port49d runs | Tested for new tokens, read for the rest |
| Delete the record that someone signed out | That person's certificate or token, still valid | It is accepted again until it ends | Read |
| Put back a used token | The token itself, not expired | Another login on the same device as the same person, for 15 minutes at most | Read |
| Put back or extend the record that a token was used | That token, and the session it opened still live | The token is accepted again for that session, up to the limit that is encrypted in the record | Read |
| Put back an authenticator from before a reset | The person's directory password and the old authenticator | The old authenticator works again, with no time limit | Tested |
| Put back the record of a reset while the person may still enroll, or delete the person's authenticator while enrollment is open | The person's directory password | They enroll an authenticator of their own | Tested |
| Put back the authenticator's record from before a sign-in | The directory password and a code that was just used | The code works a second time while it is valid | Tested |
| Put back a used challenge or proof of a second factor | The person's connection or agent session, within five minutes of the challenge | One proof, such as a touch, counts once more at each other broker, or after a broker restarts | Tested |
| Delete the counts of wrong tries | A guess at a password or code | The waits in etcd are gone. Each broker also remembers a person's tries itself, for an hour after the last one or until it restarts, so a guesser gets about five tries an hour at each broker. An older unlock of the person that is put back gives five more tries at a broker that has restarted. A broker remembers an address that is past its limit until the window ends or it restarts | Tested for the waits, read for the rest |
| Delete the note that a sign-in at the identity provider was already used | That sign-in's ID token, still accepted, and the private key it was made for. Also the touch, where one is required | A second certificate for the same person and the same key | Read |
| Put back a session together with port49's record of the newest one | A login on that device under that username | At each port49d that starts afterwards, the older session counts as the current one: another person's rights under a shared username, or a session that its owner had ended. A revocation of the person or certificate still applies | Tested |
| Keep a session from ending because nobody uses it | The session | It lasts until the end that is encrypted in it, or without end where [`max_session_age`](../reference/config/policy.md#roles-max_session_age) is `never` | Read |
| Delete the lists that lead to a person's sessions | A live session | A sign-out or a change of the policy can miss it until port49 repairs the list. A revocation of the person or certificate still applies | Read |
| Change the note that says which policy was applied last | A token made under the older policy | The token may survive a change of the policy during a broker restart, until it ends. A check of a live session can come late | Read |
| Put back older groups of a person, or delete a stored refusal | A directory that doesn't answer | The older groups count, but only within [`grace`](../reference/config/port49d.md#broker-directory-grace) | Read |
| Delete the note that ties a name to an entry in the directory | Control of a directory entry that now has that name | That entry counts as the person | Read |
| Change the notes that show that etcd was restored | An etcd that was restored from a backup | port49 may not notice the restore, so tokens used since the backup work again until they end | Read |

## What gives them nothing more {#nothing}

All of this is read in the code.

- **A stored answer to a token request.** It opens only for the same person and the same request.
- **A stored proof of a second factor that covers more logins.** The time in it is encrypted, so it ends when
  [`reuse_for`](../reference/config/policy.md#scopes-per_login_mfa-reuse_for) says.
- **The note that old tokens were withdrawn.** Without it, a repeated request can get tokens that no device accepts any more.
- **The rules for a device's commands.** port49d compares them with their hash, which is encrypted in the session.

## What they can stop {#stop}

All of this is read in the code, except where it says tested.

- **Delete or damage any record:** people have to log in, prove or enroll again, or are refused.
- **Write revocations, long waits, refusals or session numbers for a name:** that person is refused, on one device or everywhere.
- **Damage a person's unlock:** `port49 directory unlock` can fail for that person until someone deletes the record from etcd. This one is tested.
- **Damage what port49 reads when it starts:** the broker or port49d may refuse to start, until someone deletes the key that its message names.
- **Give a sign-in to somebody else:** when that person signs out, port49 withdraws the wrong person's unused tokens.

## What they can make look different {#show}

All of this is read in the code.

- **The answer of `port49 keys status`:** which device uses which version of its TACACS+ key. If you remove a version that is still in use, logins on those
  devices fail. [port49d's logs](operate.md#keys-from-logs) give the same answer without etcd.
- **What the last start recorded:** the encryption keys, the policy and the issuing CA, which server is at work, and the notes on sessions from accounting.

## What they can read {#read}

All of this is read in the code.

- The names of people and devices, the usernames on the devices, the serial numbers of certificates, and the IDs of sign-ins.
- Who is revoked, who has an authenticator and since when, who failed to sign in, and from which range of addresses.
- The rules for the devices' commands, and the last policy file up to 1 MiB.

They can't read tokens, the secrets of authenticators, directory groups or what a session holds. Those are encrypted.

## With port49d's certificate only {#port49d}

port49d's user in etcd can write tokens, sessions, the lists that lead to them, the rules for commands, and which device uses which key. It can read revocations.
It can't write revocations, authenticators, challenges and proofs, counts of tries, groups or sign-outs. For those rows, someone needs the broker's certificate or
etcd's `root`.

This holds only while [`roles`](../reference/config/port49d.md#stores-session-etcd-roles) is `enforced`, as port49 ships, and while
[only the members can use port 2380](../operate/servers/etcd.md#members-port).
