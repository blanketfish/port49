---
title: Sign in with a directory password
description: Let people sign in with their Active Directory or LDAP password and a code from an authenticator app.
---

# Directory password

People sign in with their Active Directory or LDAP password and a six-digit code from an authenticator app. port49 then gives each of
them a certificate that lasts 12 hours. Choose this if you have no web sign-in page and no CA for people.

!!! tip "Highly recommended: require a YubiKey touch"
    With [`require_hardware_key_touch`](../../reference/config/port49d.md#broker-identity-issuance-require_hardware_key_touch) on, a stolen password or
    laptop alone can't create a certificate: port49 also asks for a touch on a real YubiKey. [Turn it on](which-one-is-yours.md#security-key).

You need:

- the directory connected: [Groups from your directory](groups.md)
- the issuing CA, from step 7 of your install guide
- the enrollment store, which keeps people's authenticators, from step 8
  ([systemd](../systemd.md#8-create-the-enrollment-store), [containers](../containers.md#8-create-the-enrollment-store),
  [Helm](../helm.md#8-create-the-enrollment-store))

## 1. Turn it on

```yaml title="port49-broker.yaml"
broker:
  identity:
    humans:
      - type: directory_password
        second_factor: totp
        principal_domains: ["example.com"]
        enrollment: {open_until: "2027-01-31T00:00:00Z"}
    issuance: {}
```

- [`principal_domains`](../../reference/config/port49d.md#broker-identity-humans-principal_domains) lists the domains whose people may sign in. A
  domain can't be here and in an `oidc` entry too.
- [`open_until`](../../reference/config/port49d.md#broker-identity-humans-enrollment-open_until) is the last moment people can add an
  authenticator. Without it, only people whose directory entry is less than 14 days old can, and everyone else is refused with `enrollment_closed`.

!!! warning "Until that date, the password alone is enough"
    Whoever signs in first with someone's password sets up the authenticator, and a thief can be first. Choose a date a few days
    away. Remove the line when everyone has signed in.

**Wrong passwords.** Your directory's own lockout rules apply: a wrong password at `port49 login` counts there, as it does anywhere else. port49 also makes you wait after 5 wrong tries, for 1 minute at first and up to 1 hour. An admin can clear that with [`port49 directory unlock`](../../reference/commands/port49.md#port49-directory-unlock). Logging in to a device never uses your directory password.

With Helm, put the block under `config.broker` in `values.yaml`. Then check the config
([`port49-broker check-config`](../../reference/commands/port49-broker.md#port49-broker-check-config)) and restart the broker:

--8<-- "docs/site/_snippets/restart-broker.md"

## 2. Add your authenticator {#enrolling-the-authenticator}

You do this on the next page, when you sign in for the first time:

1. [`port49 login --directory`](../../reference/commands/port49.md#port49-login) asks for your directory username (not your e-mail address), your password and a code.
2. Leave the code empty. port49 shows a QR code.
3. Scan it with your authenticator app, and type the code the app shows.

After the date has passed, a new colleague can do this for 14 days after their directory entry was made. For anyone else, an admin runs
[`port49 directory reset-second-factor <principal>`](../../reference/commands/port49.md#port49-directory-reset-second-factor), which opens it for
24 hours ([how](../../operate/people/reset-second-factor.md)).

## Keep the enrollment store safe {#the-enrollment-store}

If the store is lost, nobody can sign in with a password (`enrollment_store_lost`). [Back it up](../backups.md#what-to-back-up), and restore it with
[`port49 directory import`](../../reference/commands/port49.md#port49-directory-import).

!!! warning "Don't start with `reset-second-factor --all`"
    It throws away every authenticator that port49 can't read, for good, and lets everyone enroll again with the password alone. If the broker's log says that a key is missing, put
    the old key back as [`encryption.previous`](../../reference/config/port49d.md#encryption-previous) and restart the broker. Everything then works again.

When someone leaves your company, run [`port49 revoke`](../../reference/commands/port49.md#port49-revoke) too ([how](../../operate/people/revoke.md)). Disabling
their account stops the next sign-in, and their certificate works for up to 12 hours more.

Next: [Set up your own client](../your-client.md), and sign in.

When you need it: [every case](../../agents/sign-in.md#directory-password).
