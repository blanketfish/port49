package docgen

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strings"

	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/devicecert"
)

const (
	specPath        = "docs/design/2026-08-23-policy-engine-spec.md"
	decisionLogDesc = "internal/docgen/descriptions/decision_log.yaml"
	reasonPage      = "docs/site/reference/reason-codes.md"
	decisionLogPage = "docs/site/reference/decision-log.md"
	evidenceDir     = "docs/site/_snippets/evidence/"
	llmsPage        = "docs/site/llms.txt"
	tlsOutcomeKey   = "tls_outcome."
	reasonDesc      = "internal/docgen/descriptions/reason_codes.yaml"
	eventKey        = "events."
)

// specLabURL is the lab register in the spec on GitHub: a lab ID in a generated page links to it.
const specLabURL = "https://github.com/blanketfish/port49/blob/main/docs/design/2026-08-23-policy-engine-spec.md#15-lab-register"

var labIDRef = regexp.MustCompile(`\bL[0-9]+[a-z]?\b`)

// RenderLabIDs writes each lab ID in s as a link to its section of the lab register page with its status:
// "L4 (open)". base is the relative path from the generated page to that page (RegisterLinkFrom). An ID the
// register does not hold is an error. A code span that holds only the ID loses its backticks; an ID that is part
// of a path or a file name is left alone.
func RenderLabIDs(s string, reg map[string]LabRow, base string) (string, error) {
	var b strings.Builder
	last := 0
	for _, m := range labIDRef.FindAllStringIndex(s, -1) {
		start, end := m[0], m[1]
		if start > 0 && strings.ContainsRune("/-_.", rune(s[start-1])) {
			continue
		}
		if end < len(s) {
			next := s[end]
			if strings.ContainsRune("/-_", rune(next)) || (next == '.' && end+1 < len(s) && isAlnum(s[end+1])) {
				continue
			}
		}
		id := s[start:end]
		row, ok := reg[id]
		if !ok {
			return "", fmt.Errorf("lab ID %s is not in spec section 15", id)
		}
		status := "closed"
		if row.Open {
			status = "open"
		}
		if start > 0 && end < len(s) && s[start-1] == '`' && s[end] == '`' {
			start, end = start-1, end+1
		}
		b.WriteString(s[last:start])
		fmt.Fprintf(&b, "[%s (%s)](%s#%s)", id, status, base, strings.ToLower(id))
		last = end
	}
	b.WriteString(s[last:])
	return b.String(), nil
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// SpecTable is the first pipe table after the line equal to heading, without its header and rule rows.
// A cell is trimmed but otherwise as the spec writes it; an escaped pipe stays escaped.
func SpecTable(spec []byte, heading string) ([][]string, error) {
	lines := strings.Split(string(spec), "\n")
	i := 0
	for ; i < len(lines); i++ {
		if strings.TrimRight(lines[i], " \t\r") == heading {
			break
		}
	}
	if i == len(lines) {
		return nil, fmt.Errorf("spec has no heading %q", heading)
	}
	for i++; i < len(lines) && !strings.HasPrefix(lines[i], "|"); i++ {
		if strings.HasPrefix(lines[i], "#") {
			return nil, fmt.Errorf("spec has no table under %q", heading)
		}
	}
	var rows [][]string
	for ; i < len(lines) && strings.HasPrefix(lines[i], "|"); i++ {
		rows = append(rows, splitRow(lines[i]))
	}
	if len(rows) < 2 {
		return nil, fmt.Errorf("spec has no table under %q", heading)
	}
	return rows[2:], nil
}

// splitRow splits a table row at its unescaped pipes.
func splitRow(line string) []string {
	line = strings.TrimSpace(line)
	line = strings.TrimSuffix(strings.TrimPrefix(line, "|"), "|")
	var cells []string
	var cur strings.Builder
	for i := 0; i < len(line); i++ {
		switch {
		case line[i] == '\\' && i+1 < len(line) && line[i+1] == '|':
			cur.WriteString(`\|`)
			i++
		case line[i] == '|':
			cells = append(cells, strings.TrimSpace(cur.String()))
			cur.Reset()
		default:
			cur.WriteByte(line[i])
		}
	}
	return append(cells, strings.TrimSpace(cur.String()))
}

// ReasonPage is the reference page for the closed reason vocabulary in its two forms: one row per decision.Reasons(),
// in declared order, with the operator's text for it (reason_codes.yaml). It fails, naming them all, on a code
// with no row in spec §5.7's table or no text, and on a row or a text with no code.
func ReasonPage(spec []byte, desc map[string]Text) (Renders, error) {
	rows, err := SpecTable(spec, "#### Reason codes")
	if err != nil {
		return Renders{}, err
	}
	inSpec := map[string]bool{}
	var order []string
	for _, r := range rows {
		if len(r) < 2 {
			return Renders{}, fmt.Errorf("a reason row of the spec has %d cells, want 2: %q", len(r), r)
		}
		c := strings.Trim(r[0], "` ")
		if inSpec[c] {
			return Renders{}, fmt.Errorf("reason codes: %s appears twice in the spec's table", c)
		}
		inSpec[c] = true
		order = append(order, c)
	}
	var problems []string
	known := map[string]bool{}
	wanted := []string{descDescription, descIntro}
	for _, r := range decision.Reasons() {
		known[string(r)] = true
		wanted = append(wanted, string(r))
		if !inSpec[string(r)] {
			problems = append(problems, "no spec row for code "+string(r))
		}
	}
	for _, k := range wanted {
		if strings.TrimSpace(desc[k].Full) == "" {
			problems = append(problems, "no description for "+k)
		}
	}
	var extra []string
	for k := range desc {
		if !known[k] && k != descDescription && k != descIntro {
			extra = append(extra, "no code for description "+k)
		}
	}
	sort.Strings(extra)
	problems = append(problems, extra...)
	for _, c := range order {
		if !known[c] {
			problems = append(problems, "no code for spec row "+c)
		}
	}
	if len(problems) > 0 {
		return Renders{}, fmt.Errorf("reason codes: %s", strings.Join(problems, "; "))
	}
	var people, agents strings.Builder
	what := oneLine(desc[descDescription].Full)
	fmt.Fprintf(&people, "---\ntitle: Reason codes\ndescription: %s\n---\n\n%s\n\n# Reason codes\n\n%s\n\n"+
		"Where a code means something else on another event is in the [complete entries](%s), under the same anchor.\n\n"+
		"| Reason | What it means | What to do |\n|---|---|---|\n",
		jsonString(what), Header, strings.TrimSpace(desc[descIntro].ForPeople()), fullLink(reasonPage))
	agents.WriteString(agentsHead("Reason codes", reasonPage, what, desc[descIntro].Full) +
		"\n| Reason | Meaning | What to do |\n|---|---|---|\n")
	for _, r := range decision.Reasons() {
		d := desc[string(r)]
		fmt.Fprintf(&people, "| <a id=\"%s\"></a>`%s` | %s | %s |\n", r, r, cell(d.ForPeople()), cell(d.Do))
		fmt.Fprintf(&agents, "| <a id=\"%s\"></a>`%s` | %s | %s |\n", r, r, cell(d.Full), cell(d.Do))
	}
	return Renders{People: people.String(), Agents: agents.String()}, nil
}

// LoadDecisionLogDescriptions reads the decision log's descriptions file under root.
func LoadDecisionLogDescriptions(root string) (map[string]Text, error) {
	return loadText(root, decisionLogDesc)
}

// LoadReasonDescriptions reads the reason codes' descriptions file under root.
func LoadReasonDescriptions(root string) (map[string]Text, error) {
	return loadText(root, reasonDesc)
}

// Field is one JSON field of the decision record. Path is dotted: a map key is <name> and a list item is [].
type Field struct{ Path, Type string }

// RecordFields lists the JSON fields of decision.Record, recursive, in declared order.
func RecordFields() []Field {
	var out []Field
	walkJSON(reflect.TypeOf(decision.Record{}), "", map[reflect.Type]bool{}, &out)
	return out
}

var rawMessageType = reflect.TypeOf(json.RawMessage{})

func walkJSON(t reflect.Type, path string, active map[reflect.Type]bool, out *[]Field) {
	t = deref(t)
	switch {
	case path != "" && t == rawMessageType:
		*out = append(*out, Field{path, "object"})
		return
	case path != "" && isLeaf(t):
		*out = append(*out, Field{path, leafLabel(path, t)})
		return
	}
	switch t.Kind() {
	case reflect.Struct:
		if active[t] {
			return
		}
		active[t] = true
		defer delete(active, t)
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			name := strings.Split(f.Tag.Get("json"), ",")[0]
			if name == "-" {
				continue
			}
			if name == "" {
				name = f.Name
			}
			walkJSON(f.Type, join(path, name), active, out)
		}
	case reflect.Map:
		if e := deref(t.Elem()); e.Kind() == reflect.Struct && !isLeaf(e) {
			walkJSON(e, path+".<name>", active, out)
			return
		}
		*out = append(*out, Field{path, typeLabel(path, t)})
	case reflect.Slice, reflect.Array:
		if e := deref(t.Elem()); e.Kind() == reflect.Struct && !isLeaf(e) {
			walkJSON(e, path+".[]", active, out)
			return
		}
		*out = append(*out, Field{path, typeLabel(path, t)})
	default:
		*out = append(*out, Field{path, typeLabel(path, t)})
	}
}

// writtenBy names the process for the spec's "daemon" and "broker".
func writtenBy(s string) string {
	return strings.NewReplacer("daemon", "port49d", "broker", "port49-broker").Replace(s)
}

// reportEvents are the events that share the envelope and decide nothing, from the spec's prose after the
// events table (section 5.7). Which events the code has is checked against these and the spec table.
// The last cell is what the page for people says.
var reportEvents = [][4]string{
	{"account", "daemon", "What a device says it did, such as a command that was run. The details are in the `record` block.", "What a device says it did, such as a command that was run."},
	{"account_gap", "daemon", "Accounting records that port49 received but did not write to the log. The `gap` block says how many, since when and why. For that time, a command missing from the log may still have been run.", "Accounting records that port49 received and could not log. For that time, a command missing from the log may still have been run."},
	{"unvalidated", "daemon", "A packet that fits no TACACS+ key, or a connection port49d refused or closed. The `unvalidated` block says why. It holds at most the header fields, never the packet's body or a hash of it.", "A packet or connection that port49d refused. `unvalidated.diagnosis` says why."},
	{"inventory_change", "daemon and broker", "A change that can affect who gets access to a device, after port49 loaded a new policy or inventory. The `change` block says what changed, and the `device` block says on which device. `port49_inventory_changes_total{kind}` counts them, except for the scopes of a new or a removed device.", "A change of policy or inventory that can affect who gets access to a device."},
	{"forget_principal", "broker", "An operator ran `port49 directory forget` for a principal. port49 deleted its saved group membership and the record of which directory entry the principal belongs to. The `forget` block names that entry.", "Someone ran `port49 directory forget`."},
	{"reset_second_factor", "broker", "An operator reset a person's second factor (`port49 directory reset-second-factor`), or `port49-broker init-enrollments` created the enrollment store. The `reset_second_factor` block holds the cleared enrollment.", "Someone reset a person's second factor, or created the store for them."},
	{"unlock_sign_in", "broker", "An operator cleared a principal's failed-attempt count (`port49 directory unlock`). The `unlock_sign_in` block holds the count the broker held.", "Someone ran `port49 directory unlock`."},
	{"import_enrollments", "broker", "An operator ran `port49 directory import-enrollments`, which filled or replaced the enrollment store. The `import_enrollments` block holds the record count and the export time.", "Someone ran `port49 directory import-enrollments`."},
	{"generic_platform", "daemon", "port49 does not know the device's platform, so it uses its generic platform settings. port49d writes one record for each such device at start and after each change of policy or inventory.", "port49 doesn't know a device's platform and uses generic settings."},
}

// tlsOutcomes is every tls_outcome value: the two that admit a handshake, then every refusal.
func tlsOutcomes() []devicecert.Outcome {
	return append([]devicecert.Outcome{devicecert.OK, devicecert.Resumed}, devicecert.Outcomes...)
}

// DecisionLogPage is the reference page for the decision log in its two forms. The complete one has the events table of spec §5.7, every field of
// the record with its type and description, and the tls_outcome vocabulary. It fails, naming them all, if a
// field or an outcome has no description, a description has no field, or an entry is still a DRAFT.
func DecisionLogPage(spec []byte, desc map[string]Text) (Renders, error) {
	events, err := SpecTable(spec, "#### Events")
	if err != nil {
		return Renders{}, err
	}
	fields := RecordFields()
	have := map[string]bool{descDescription: true, descIntro: true}
	var problems []string
	check := func(key string) {
		have[key] = true
		d := strings.TrimSpace(desc[key].Full)
		switch {
		case d == "":
			problems = append(problems, "no description for "+key)
		case strings.HasPrefix(d, draftPrefix):
			problems = append(problems, key+" is still a DRAFT")
		}
	}
	for _, k := range []string{descDescription, descIntro} {
		check(k)
	}
	for _, f := range fields {
		check(f.Path)
	}
	for _, o := range tlsOutcomes() {
		check(tlsOutcomeKey + string(o))
	}
	for _, r := range events {
		if len(r) < 3 {
			problems = append(problems, fmt.Sprintf("an events row of the spec has %d cells, want 3", len(r)))
			continue
		}
		check(eventKey + strings.Trim(r[0], "` "))
	}
	var extra []string
	for k := range desc {
		if !have[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(extra)
	for _, k := range extra {
		problems = append(problems, "no field for description "+k)
	}
	if len(problems) > 0 {
		return Renders{}, fmt.Errorf("%s: %s", decisionLogDesc, strings.Join(problems, "; "))
	}

	var b strings.Builder
	what := oneLine(desc[descDescription].Full)
	b.WriteString(agentsHead("Decision log", decisionLogPage, what, desc[descIntro].Full))

	b.WriteString(findSection)
	b.WriteString("\n## Events\n\nA decision event records one decision, with a verdict and a reason. `blob` is the one exception.\n\n" +
		"| Event | Written by | What it records |\n|---|---|---|\n")
	for _, r := range events {
		fmt.Fprintf(&b, "| %s | %s | %s |\n", r[0], writtenBy(r[1]), cell(desc[eventKey+strings.Trim(r[0], "` ")].Full))
	}
	b.WriteString("\n### Report events\n\nA report event is not a decision, so it has no verdict.\n\n" +
		"| Event | Written by | What it records |\n|---|---|---|\n")
	for _, r := range reportEvents {
		fmt.Fprintf(&b, "| `%s` | %s | %s |\n", r[0], writtenBy(r[1]), r[2])
	}

	b.WriteString("\n## Fields\n\n| Field | Type | Description |\n|---|---|---|\n")
	for _, f := range fields {
		fmt.Fprintf(&b, "| `%s` | %s | %s |\n", f.Path, f.Type, cell(desc[f.Path].Full))
	}

	b.WriteString("\n## The tls_outcome values {#tls_outcome}\n\n" +
		"A record from the RFC 9887 (TACACS+ over TLS) listener carries `transport: \"tls\"`. An `unvalidated` " +
		"record with `diagnosis: tls_refused` carries the `tls_outcome` that says why the handshake was refused. " +
		"The handshake counter `port49_tls_handshakes_total` uses the same values as its `outcome` label. " +
		"Strike says whether the refusal counts against the source address, as a wrong key does.\n\n" +
		"| `tls_outcome` | Means | Strike |\n|---|---|---|\n")
	for _, o := range devicecert.Outcomes {
		strike := "no"
		if o.Struck() {
			strike = "yes"
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s |\n", o, cell(desc[tlsOutcomeKey+string(o)].Full), strike)
	}
	b.WriteString("\nTwo more values are never in a record. They are label values of `port49_tls_handshakes_total` only, " +
		"and both mean the device was admitted:\n\n")
	for _, o := range []devicecert.Outcome{devicecert.OK, devicecert.Resumed} {
		fmt.Fprintf(&b, "- `%s`: %s\n", o, cell(desc[tlsOutcomeKey+string(o)].Full))
	}

	b.WriteString("\n## packet_fields\n\n" +
		"A record for a validated request carries `packet_fields`: the request's header fields as names, " +
		"not numbers. These are `action` (authentication only), `authen_type`, `service`, `authen_method` " +
		"(authorization and accounting only) and `priv_lvl`. A value outside the protocol's list is written " +
		"`unknown_<n>`, where `<n>` is the header byte. A record for an unvalidated packet has no `packet_fields`; " +
		"it has the `unvalidated` block, which holds only cleartext header fields.\n")

	b.WriteString("\n## Accounting records can repeat {#accounting-at-least-once}\n\n" +
		"port49d writes each accounting record to its spool and forwards it to the decision log. The log can hold " +
		"the same `account` record twice: a crash between forwarding a record and removing it from the spool " +
		"forwards it again at the next start, and a record the log refuses is offered again.\n\n" +
		"**Dedupe on `task_id` together with `device.address`, `flags` and `record.raw`.** `task_id` alone is not unique, " +
		"because a device numbers its tasks within one login and the next login starts again at 1 (on Junos it is " +
		"the only per-record counter the device sends). `record.raw` keeps a start, a stop and a watchdog update of " +
		"one task distinct. Never drop a record because its `task_id` was seen once before.\n\n" +
		"`port49_accounting_spool_drops_total` is different: it counts records port49d discarded, the `stage` label " +
		"says where, and any rise pages ([port49_accounting_spool_drops](alerts.md#port49_accounting_spool_drops)).\n")

	b.WriteString("\n## What the log never holds\n\n" +
		"The log never contains a token, a challenge or a response, nor what a person types at a password prompt. " +
		"A credential appears only as `credential_sha256`. The body of an unvalidated packet is never logged, nor " +
		"a hash of it. A token typed as a username is left out, and `session.username_redacted` is `true`.\n\n" +
		"`credential_sha256` is there for port49 tokens only. A password can be guessed from its hash, so a login with " +
		"a password, such as a break-glass password, has `credential_unrecognized: true` instead. The one exception is " +
		"a password of exactly 30 letters and digits: it looks like a token, and its hash is logged. If a password " +
		"generator made it, that is no problem, because a random password of that length can't be guessed from its hash. " +
		"If you made it up yourself, choose another length.\n\n" +
		"**If you ran a build of `main` from before this change (December 2026):** port49d wrote the hash of every " +
		"password typed at a login or an `enable` to its log, your break-glass password included. If you use etcd, the " +
		"hash can be in etcd's own log too. Change the break-glass password, and treat the old logs as secret, also in " +
		"every system they were sent to.\n\n" +
		"### Usernames port49d doesn't know {#usernames-port49d-doesnt-know}\n\n" +
		"People sometimes type their password at the username prompt. So port49d leaves a username it doesn't know out " +
		"of the log, and the record has `session.username_unknown: true` instead. The time, the device, the source address " +
		"and the reason are still there.\n\n" +
		"port49d knows a username if:\n\n" +
		"- it is a `username:` in your policy\n" +
		"- it is in [`decision_log.local_usernames`](config/port49d.md), or is `admin` or `root`\n" +
		"- this port49d has let that person in, or a device has reported a session or a command of theirs, since port49d started\n" +
		"- port49 has a token or a session for that person on that device\n\n" +
		"A person whose name comes from your directory can be missing from a refused login if they haven't used this port49d " +
		"since it started. Ask them when and where they tried, and look for the record by time and device.\n\n" +
		"**To see the names while you look for a fault**, set `decision_log.show_unknown_usernames_until` in `port49d.yaml` to a " +
		"time at most 24 hours ahead, then send port49d SIGHUP (`systemctl reload port49d`). With Helm, set it under " +
		"`config.port49d`; the pods restart. The records written until then have the name and `username_unknown: true`. " +
		"Treat them as secret, because a name in them can be a password.\n\n" +
		"### Where a password can still end up\n\n" +
		"- **A username in a command or session start record.** port49d always logs it, so that you can see who typed the " +
		"command. A device that lets people in without checking their name (`authen_method` is `none`, `line` or `enable`) " +
		"accepts a password there too.\n" +
		"- **A command.** If somebody types a password as a command, it is in `request` or `record`.\n" +
		"- **etcd's own log.** The username as it was typed is part of the keys port49d reads, and etcd logs the keys of slow " +
		"requests. Protect etcd's log like the decision log.\n" +
		"- **The device's own log.**\n" +
		"- **Logs written before this change (December 2026)**, under `session.username`.\n\n" +
		"If that happens:\n\n" +
		"1. Change the password everywhere it is used.\n" +
		"2. Find the record by the device and the time of the login. A search for the password as it was typed can miss " +
		"it, because `session.username` is in lower case and has no `DOMAIN\\` prefix and no `@suffix`. Don't type the " +
		"password into a command or a search field: it would then be in your shell's history or in another log.\n" +
		"3. Until the password is changed, treat the record as a secret, also in every system your logs are sent to.\n")
	return Renders{People: decisionLogForPeople(events, desc), Agents: b.String()}, nil
}
