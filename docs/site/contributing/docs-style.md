---
title: Writing the docs
description: How port49's user and operator docs are written, and the words they avoid.
---

# Writing the docs

These rules apply to every page a person reads to install, run or use port49. Reference pages
and the lab register follow them too, but may carry more detail.

## Each page

1. **Give the task first.** A reader should get from the top of the page to a working result
   without reading the reasons. Reasons, mechanics and edge cases go in a collapsed box or on
   a reference page, one link away.
2. **Say where a command runs.** Before each command, say whether it runs on the server (where
   port49d runs) or on a workstation, and, for an admin command, what it needs (a hardware key,
   a reachable broker).
3. **Give each command in three parts:** why you'd run it, the command, and what to look for in
   its output.
4. **Use numbered steps for a process.** If a paragraph explains something that happens in
   order, it becomes a numbered list: what happens, how long, what happens next, who it
   doesn't affect, what can go wrong.
5. **Put anything that can hurt in a warning box.** Data loss, a lockout, a step that is easy
   to miss: `!!! warning`. Background that most readers skip: `??? info`.
6. **Group like things.** One home per topic. Per-deployment pages (systemd, containers, Helm)
   each have Install, Upgrade and Troubleshoot.
7. **Link config keys and commands** to their reference entry instead of explaining them again.

## Each sentence

1. **Say it plainly.** Use everyday words: "a used token keeps working", not "a presentation
   slides the window".
2. **Make the point.** A sentence that hints ("Alert on the metrics") gets its reason ("because
   the broker's `/readyz` stays 200 through an outage").
3. **Use a concrete example** when a rule is abstract: name the provider, the setting, the
   message the operator will see.
4. **Check every number and behavior you reword** against the code or a lab results note. A
   rewrite never changes a fact.
5. **Follow the humanizer rules:** no em dashes, no "not X but Y", no one-line closers, no bold
   label on every item, no inflated words.

## Messages the software prints

A finding, alert or error is read by someone with a problem, often at 3am. Each one says three
things in their words:

1. **What is on or wrong,** naming the actual service, setting or line.
2. **Why it matters** to the people using the device.
3. **What to do.**

Leave out spec vocabulary, decision numbers and lab IDs. Where a reference helps, put it at the end
in parentheses.

Before:

> a management service that runs RPCs is enabled, and no lab cell measured the reply's `junoscript`
> deny closing it: a session may reach RPCs through it past every deny port49 sends. Disable it, or
> pin a set that does not project Junos

After:

> J-Web (`web-management`) is turned on. port49 hasn't confirmed that its restrictions apply over
> J-Web, so a restricted user might get around them there. Check that you can manage the device over
> SSH, then turn J-Web off by deleting it: a deactivated service still counts.

Two more rules, because someone will do exactly what the message says:

- Advice that removes a login, a fallback or a service says what to check first, so nobody locks
  themselves out.
- When port49 matched only a word, say "this line contains the word", and cover the case where it is
  just a name.

## Words

Some words are port49's own terms. Each is defined once in the concepts glossary and linked on
first use per page. Other words are shorthand the code and the design use; the docs replace them.

### Defined terms (keep, link on first use)

| Term | Meaning |
|---|---|
| principal | The name port49 gives a person or workload after checking their credential, such as `user:alice@example.com` or `app:backup-job`. |
| mint | Issue a short-lived, single-use token for one device. |
| context | port49d's record of one open device session, which later commands are checked against. |
| receipt | A record that a token was used, so a reused token keeps working for that session only. |
| verifier | One configured way of checking a credential, such as your CA's certificates or your identity provider's tokens. |
| break-glass | The device's local account, used when port49 cannot answer. |
| revoke / lift | Stop someone's access everywhere / undo that. |
| directory store / session store | The etcd that holds people's records and revocations, shared by every region / the etcd that holds open sessions, one per region. |

### Shorthand (replace)

| Don't write | Write |
|---|---|
| cut, cut region | the directory is unreachable; a region that can't reach the directory |
| heal, on the heal | when the link comes back |
| goes dark | closes its listeners, so devices use their local login |
| circuit, circuit breaker | port49d stops sending that kind of request to the store for a short while |
| fence | name the check: "port49d refuses a key file that is a directory" |
| runner | name the job: "the process that forwards pending logouts" |
| witness record | port49d's record of the store's last state, which it uses to detect a restore |
| keyspace, takeover | the store's records for that region; when another process takes over |
| ceiling | the longest port49 will serve from a saved copy (`session.staleness_ceiling`, 4 hours) |
| pin, pinned (directory sense) | port49 ties the principal to the directory entry it first saw |
| holds the line | say what keeps working |
| fails closed / fails open | refuses / allows when it can't check |
