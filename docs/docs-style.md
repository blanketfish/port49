# Writing the docs

These rules apply to every page a person reads to install, run or use port49. Reference pages
and the lab register follow them too, but may carry more detail.

## Where a page goes

Ask one question: **when does the reader need it?** The answer decides the area, whatever the topic is.

| The reader | Tab |
|---|---|
| wants to know what port49 is, or try it | Start |
| sets port49 up, or adds an optional part | Install, in the order it is done, or under Optional |
| logs in to devices, or writes a script or a playbook that does | Use |
| changes, checks or renews something that already runs | Operate |
| has a problem right now | Troubleshoot, named by what they see |
| looks up one setting, command, metric or message | Reference |
| is an AI agent, or needs every case and every measurement | the agent area, `docs/site/agents` |

- **The areas are tabs.** A page shows only its own area's menu, so an area must make sense by itself.
- **A page is called what its menu entry is called.** The front matter's `title` may say more, for a browser tab and a search result.
- **The menu has two pages of the agent area,** its index and the lab register, at the end of Reference. The index leads to the rest, and
  `llms.txt` lists the area first. Measurements, rare cases and rules for an
  agent go there. Something that could lock a reader out, lose data or open a security hole stays on the page people read, too.
- **Reference is for looking things up.** No path leads through it.
- **Each topic has one home.** Other pages link to it. When you move a page, change every link to it. Don't leave a page behind
  that only points somewhere else.
- **An install step uses only what an earlier step made.** That goes for files, certificates, names and accounts.
- **No numbers in the menu.** Its order shows the sequence. Numbered lists are for steps inside a page.
- **Pages of a kind match.** systemd, containers and Helm offer the same things in the same order, and so do the platform
  pages. If one of them can't do something, it says so in the same place.

## Each page

A task page has at most 1,000 words. No page for people has more than 2,000. `tests/ci/docs_length_test.go` counts them as the reader
sees them, with includes. Text hidden in a box counts too. Cut or merge first, and polish second.

1. **Give the task first.** A reader should get from the top of the page to a working result
   without reading the reasons. Reasons, mechanics and edge cases go in a collapsed box or on
   another page, one link away.
2. **Say where every command runs,** in the title of its block: ```` ```sh title="On the port49d server" ````. The places are a
   fixed list (`internal/docgen/commandplaces.go`), so a reader learns them once. A file's block has the file's path as its
   title, and output has `You should see`. If a command needs a user, a right or a hardware key, the sentence before it says so.
3. **Give each command in three parts:** why you'd run it, the command, and what to look for in
   its output. Run it yourself before you write down what it prints.
4. **Link every setting and every command** to its reference entry, at the first mention in each section. Below a YAML example,
   list the settings that matter, linked, with a few words each. If the entry is missing or unclear, fix the reference.
5. **Use numbered steps for a process.** If a paragraph explains something that happens in
   order, it becomes a numbered list.
6. **Warn before the step, never after it.** Data loss, a lockout, a step that is easy
   to miss: `!!! warning`, above the command. Background that most readers skip: `??? info`.
7. **Don't assume that port49 works** on a page about a problem. Give the command that starts, stops or checks it, for all three ways
   to run it, and what it costs.
8. **End a page on the path with one next page.** The path goes from Home to the first login on a device, and on to backups and
   monitoring. A list of links makes the reader choose again; `Next:` and one link doesn't.
9. **Say what we haven't tested.** A claim about a device needs a lab result. Without one, write "We haven't tested this".

## Each sentence

1. **Say it plainly.** Use everyday words: "a used token keeps working", not "a presentation
   slides the window".
2. **Make the point.** A sentence that hints ("Alert on the metrics") gets its reason ("because
   the broker's `/readyz` stays 200 through an outage").
3. **Use a concrete example** when a rule is abstract: name the provider, the setting, the
   message the operator will see.
4. **Check every number and behavior you reword** against the code or a lab results note. A
   rewrite never changes a fact.
5. **Keep it short.** One thought per sentence, and at most about 60 words per paragraph.
6. **Follow the humanizer rules:** no em dashes, no "not X but Y", no one-line closers, no bold
   label on every item, no inflated words.

## What the checks do

`make test` runs these on every page, and each failure says what to do:

- every block has a title, and a command's title is one of the known places
- every port49 command in a block is linked to its reference entry on that page
- every link, also a full web address and a link to a file in this repository, leads somewhere
- the three install, upgrade and troubleshooting pages and the platform pages have the same sections in the same order
- the facts a page must keep are still there (`mustSay` in `tests/ci`): when you move a fact, move its line too
- no page for people is over its word limit. `stillOver` in that test lists the pages that are, and it may only shrink
- every page is called what its menu entry is called
- nothing a reader sees says "3am"
- no message port49 prints names an internal document

They can't tell whether a page makes sense. Before a release, give the pages to someone who doesn't know port49, with a job to do,
and fix the places where they get stuck.

## Messages the software prints

A finding, alert or error is read by someone with a problem, often in the middle of the night. Each one says three
things in their words:

1. **What is on or wrong,** naming the actual service, setting or line.
2. **Why it matters** to the people using the device.
3. **What to do.**

Leave out spec vocabulary, decision numbers and lab IDs. A link to a public lab result is fine, at the end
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

Some words are port49's own terms. Each is defined once on the page Glossary and linked on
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
| 3am | the situation: "in an outage", "when logins fail", "if someone is locked out" |
