package docgen

import (
	"fmt"
	"strings"

	"github.com/blanketfish/port49/internal/devicecert"
)

// dailyFields are the fields the page for people lists: the ones a person looks for by hand. The complete page has all of
// them. TestTheDailyFieldsAreFields holds each to the record.
var dailyFields = []string{"ts", "event", "verdict", "reason", "principal", "device.name", "device.address", "device.platform",
	"session.username", "session.ctx_id", "session.rem_addr", "session.priv_lvl", "request.vector", "server_msg",
	"policy.matched_deny.rule", "attribution", "record.vector", "task_id", "auth.credential_sha256", "unvalidated.source",
	"unvalidated.diagnosis", "change.kind"}

// findSection is on both pages of the decision log: the alerts link to it.
const findSection = "\n## Find a record\n\n" +
	"This shows every refusal on the device `leaf1`, with its time, event, username and reason. For containers and Helm, " +
	"and for the broker's records, see [Read port49's log](../troubleshoot/index.md#read-the-log).\n\n" +
	"```sh title=\"On the port49d server\"\nsudo journalctl -u port49d -b -o cat | " + findARecord + "\n```\n\n" +
	"Then look up the last word in the [reason codes](reason-codes.md).\n\n" +
	"To find every record of one kind, name its [event](#events):\n\n" +
	"```sh title=\"On the port49d server\"\nsudo journalctl -u port49d -b -o cat | " + findAnEvent + "\n```\n"

// findAnEvent prints each record of one event.
const findAnEvent = `jq -cR 'fromjson? | select(.event == "inventory_change")'`

// decisionLogForPeople is the decision log's page for people: how to find a record, the fields for that, and what the
// log can hold that is secret.
func decisionLogForPeople(events [][]string, desc map[string]Text) string {
	var b strings.Builder
	fmt.Fprintf(&b, "---\ntitle: Decision log\ndescription: %s\n---\n\n%s\n\n# Decision log\n\n%s\n\n"+
		"All fields, with every value they can have, are in the [complete entries](%s).\n",
		jsonString(oneLine(desc[descDescription].Full)), Header, strings.TrimSpace(desc[descIntro].ForPeople()), fullLink(decisionLogPage))

	b.WriteString(findSection)

	b.WriteString("\n## Fields you will use\n\n| Field | What it says |\n|---|---|\n")
	for _, f := range dailyFields {
		fmt.Fprintf(&b, "| `%s` | %s |\n", f, cell(desc[f].ForPeople()))
	}

	b.WriteString("\n## Events\n\n### Decisions\n\nThese have a `verdict` and a `reason`.\n\n" +
		"| Event | What it records |\n|---|---|\n")
	for _, r := range events {
		fmt.Fprintf(&b, "| %s | %s |\n", r[0], cell(desc[eventKey+strings.Trim(r[0], "` ")].ForPeople()))
	}
	b.WriteString("\n### Report events\n\nThese decide nothing, so they have no verdict.\n\n| Event | What it records |\n|---|---|\n")
	for _, r := range reportEvents {
		fmt.Fprintf(&b, "| `%s` | %s |\n", r[0], r[3])
	}

	b.WriteString("\n## Why a TLS connection was refused {#tls_outcome}\n\n" +
		"The value is in `unvalidated.tls_outcome` and in the `outcome` label of `port49_tls_handshakes_total`. " +
		"What to do about each is in [TLS problems](../troubleshoot/tls.md).\n\n| Value | What it means |\n|---|---|\n")
	for _, o := range devicecert.Outcomes {
		fmt.Fprintf(&b, "| `%s` | %s |\n", o, cell(desc[tlsOutcomeKey+string(o)].ForPeople()))
	}
	b.WriteString("\n`ok` and `resumed` are in the metric only: the device was let in.\n")
	b.WriteString(decisionLogPeopleEnd)
	return b.String()
}

// findARecord is the page's jq command. TestThePagesFindCommandFindsARefusal runs it.
const findARecord = `jq -Rr 'fromjson? | select(.device.name == "leaf1" and .verdict == "deny")
  | [.ts, .event, .session.username, .reason] | @tsv'`

const decisionLogPeopleEnd = `
## Accounting records can repeat {#accounting-at-least-once}

The same ` + "`account`" + ` record can be in the log twice, for example after a crash. To drop repeats, compare ` + "`task_id`" + `,
` + "`device.address`, `flags` and `record.raw`" + ` together. ` + "`task_id`" + ` alone is not enough: a device starts again at 1 with each login.

## What the log never holds

The log never has a token, a challenge, or what a person types at a password prompt. A token appears only as its hash,
` + "`credential_sha256`" + `.

There is one exception. A password of exactly 30 letters and digits looks like a token, so its hash is logged. For a random
password that is no problem. If you made one up yourself, such as for break-glass, choose another length.

!!! warning "If you ran a build of port49 from before December 2026"
    Those builds logged the hash of every password typed at a login or ` + "`enable`" + `, your break-glass password included. etcd's
    own log can have it too. Change the break-glass password, and keep the old logs secret wherever they were sent.

### Usernames port49d doesn't know {#usernames-port49d-doesnt-know}

People sometimes type their password at the username prompt. So port49d leaves out a username it doesn't know, and the
record says ` + "`session.username_unknown: true`" + `. It does know:

- a ` + "`username:`" + ` in your policy
- ` + "`admin`, `root`" + ` and the names in [` + "`decision_log.local_usernames`" + `](config/port49d.md#decision_log-local_usernames)
- anyone who has logged in or run a command since port49d started, or has a token or a session on that device

To find someone whose name is left out, ask when and where they tried, and look by time and device.

To see the names while you look for a fault, set
[` + "`decision_log.show_unknown_usernames_until`" + `](config/port49d.md#decision_log-show_unknown_usernames_until) and send port49d
SIGHUP. Keep those records secret: a name in them can be a password.

### Where a password can still end up

- **In a command or session start record,** as the username. port49d always logs that one. A device that lets people in without
  checking their name accepts a password there.
- **In a command,** if somebody types a password as one.
- **In etcd's own log.** It has the usernames as they were typed. Protect it like the decision log.
- **In the device's own log.**

If it happens:

1. Change the password everywhere it is used.
2. Find the record by the device and the time. Don't type the password into a command or a search field.
3. Until it is changed, keep the record secret, also wherever your logs are sent.
`
