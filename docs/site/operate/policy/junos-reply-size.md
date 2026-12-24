---
title: A Junos reply over 255 bytes
description: Why a long login reply can lock a user out of Junos hardware, how to check it, and how to shorten a role.
---

# A Junos reply over 255 bytes {#junos-reply-size}

On Junos hardware, a login reply over 255 bytes may lock the user out. This page shows how to find roles that are too long
and how to shorten them. At the end [`port49 policy test`](../../reference/commands/port49.md#port49-policy-test) reports no reply over 255 bytes.

`port49 policy test` prints the size of each reply to a device that gets its rules at login, such as `the reply is 272 bytes`.
It warns over 255. It takes very little: a role with `permit: ["show **"]` and `deny: ["show configuration **"]` is 272 bytes
on `1.3.0`. On `1.0.0` port49 sends nothing for it.

!!! warning "Unmeasured: a reply over 255 bytes on hardware"
    The limit comes from a production report on Junos hardware, and we don't know which total counts. port49 counts the whole
    body of the reply: 6 bytes, 1 for each attribute, and the attributes. We saw no lock-out on two virtual images
    ([L78](../../reference/lab-register.md#l78), open).

## Shorten the role

Replace the deny with a short list of permits. `permit: ["show version", "show interfaces **", "show route **"]` is 118
bytes. Don't only remove the deny: that also permits what it denied.

If you can't shorten it, try it apart from the live system, with its own broker and store, and one hardware device. Log in as
that user with another session open and the console at hand. If the login fails, don't deploy that policy. A second port49d
on the live store proves nothing, because the live broker decides what is sent.

## Reading the number

- `the reply is at least` means that a name is sent which `policy test` can't know, such as the user name of someone in a
  directory group. Add its length yourself.
- If your `port49d.yaml` lists `juniper_junos` or a Junos platform of your own under
  [`session.ceiling_warning_platforms`](../../reference/config/port49d.md#session-ceiling_warning_platforms), port49 adds a warning of up to 52 bytes in a login. It does that shortly before the session ends. Run `policy test` with `--config port49d.yaml`, and
  it counts the warning too. Junos didn't show that warning in our tests, so you lose nothing if you take Junos off that
  list.
- Someone who matches several subjects gets one reply made from all of them, and `policy test` can't add it up. To see its
  size, work on a scratch copy of the policy. Add one made-up subject with an `identity:` and a `username:` as long as that
  person's, copy every grant of those subjects to it, and run `policy test`. Don't deploy that copy.
