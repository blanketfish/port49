package lab

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// L101 asks how a Junos device moves from platform set 1.0.0 to a newer set
// and back without locking anyone out: what two people and break-glass can do
// after each step, in a session open the whole time and in a new login, and
// what the steps do in the wrong order (#139).
//
// platform_set_for, the way the page will describe, is not built yet. The
// device sees only the reply, so a platform of its own, based on juniper_junos
// and with the newer set's attributes written by hand, makes the same reply on
// set 1.0.0. TestL101HandWrittenRepliesAreTheNewerSets holds the two equal.

// The two people, and the platform names the harness gives the node.
const (
	l101Admin, l101RO           = "l101admin", "l101ro"
	l101AdminMail, l101ROMail   = "l101-admin@slice.port49.test", "l101-ro@slice.port49.test"
	l101Shipped, l101Trial      = "juniper_junos", "junos_trial"
	l101Homemade                = "junos_old"
	l101OldClass, l101NetopsCls = "p49-l101-old", "p49-l101-netops"
	l101Netops                  = "l101netops"
	l101ViewUser                = "l101view" // a template user in the old, small class
	l101NewSet                  = "1.4.0"
)

// The policies. Old is what an operator on 1.0.0 has; Trial adds the trial
// platform; New pins the newer set; Own pins it and keeps the device on a
// platform defined from nothing, with Junos's old keys.
const (
	l101Old         = "old"
	l101TrialPolicy = "trial"
	l101New         = "new"
	l101Own         = "homemade"
)

// l101TrialWide and l101NewWide are Trial and New with a reader whose role
// permits `**`: the newer set sends that reader no deny.
const (
	l101TrialWide = "trial_wide"
	l101NewWide   = "new_wide"
)

// l101WideReply is the newer set's reply for that reader, written by hand.
var l101WideReply = []string{"user-permissions=view view-configuration"}

// The policies whose reader may `show **` but not `show snmp **`: on the old set
// without a template user and with one in a small class, as Trial, and as New.
const (
	l101DenyOld   = "deny_old"
	l101DenyNamed = "deny_named"
	l101DenyTrial = "deny_trial"
	l101DenyNew   = "deny_new"
)

// l101DenyReply is the newer set's reply for that reader, written by hand. It
// denies what the role denies and what p49-remote's rights reach, and not
// configure, clear or restart, which p49-remote has no right to.
var l101DenyReply = []string{"user-permissions=view view-configuration", `deny-commands=^( *show +snmp( .*)? *(\|.*)?` +
	`| *(monitor|help|quit|exit|file|load|op|request|save|scp|set|start|test|junoscript)( .*)? *(\|.*)?| *set +cli( .*)? *(\|.*)?)$`}

// l101TrialReply is the newer set's reply for each person, written by hand.
var l101TrialReply = map[string][]string{
	l101Admin: {"user-permissions=all"},
	l101RO:    {"user-permissions=view view-configuration", "deny-commands=^.*$", "allow-commands=^show( .*)?$"},
}

func l101Attributes(name string, attrs ...string) string {
	q := make([]string, len(attrs))
	for i, a := range attrs {
		q[i] = fmt.Sprintf("%q", a)
	}
	return name + ": [" + strings.Join(q, ", ") + "]"
}

// l101Policy is the policy file of one state.
func l101Policy(state string) (string, error) {
	set, platforms, reads, denies := "1.0.0", "", "show **", ""
	if strings.HasPrefix(state, "deny_") {
		denies = `, deny: ["show snmp **"]`
	}
	wide := state == l101TrialWide || state == l101NewWide
	if wide {
		reads = "**"
	}
	var admin, ro []string
	netops := "local-user-name=" + l101Netops
	switch state {
	case l101Old, l101DenyOld, l101DenyNamed:
		admin = []string{l101Attributes(l101Shipped, netops)}
		if state == l101DenyNamed {
			ro = []string{l101Attributes(l101Shipped, "local-user-name="+l101ViewUser)}
		}
	case l101TrialPolicy, l101TrialWide, l101DenyTrial:
		platforms = "platforms:\n  " + l101Trial + ": {based_on: " + l101Shipped + "}\n"
		admin = []string{l101Attributes(l101Shipped, netops), l101Attributes(l101Trial, l101TrialReply[l101Admin]...)}
		ro = []string{l101Attributes(l101Trial, l101TrialReply[l101RO]...)}
		if wide {
			ro = []string{l101Attributes(l101Trial, l101WideReply...)}
		}
		if denies != "" {
			ro = []string{l101Attributes(l101Trial, l101DenyReply...)}
		}
	case l101New, l101NewWide, l101DenyNew:
		set = l101NewSet
	case l101Own:
		set = l101NewSet
		platforms = "platforms:\n  " + l101Homemade + ":\n    supports: [session]\n" +
			"    privilege_attributes: [local-user-name, user-permissions, allow-commands, deny-commands]\n"
		admin = []string{l101Attributes(l101Homemade, netops)}
	default:
		return "", fmt.Errorf("no L101 policy %q", state)
	}
	return fmt.Sprintf(`platform_set: %s
%sscopes:
  - {name: all_devices, match: {}}
roles:
  - {name: l101_admin, privilege: admin, permit: ["**"]}
  - {name: l101_read, privilege: readonly, permit: [%q]%s}
subjects:
  - {name: l101_admin, identity: ["user:%s"], username: %s, token_ttl: 5m}
  - {name: l101_ro, identity: ["user:%s"], username: %s, token_ttl: 5m}
grants:
  - {subject: l101_admin, scope: all_devices, roles: [l101_admin], attributes: {%s}}
  - {subject: l101_ro, scope: all_devices, roles: [l101_read], attributes: {%s}}
keys:
  k:
    current: {version: 1, secret_ref: env:PORT49_KEY_RUN}
`, set, platforms, reads, denies, l101AdminMail, l101Admin, l101ROMail, l101RO, strings.Join(admin, ", "), strings.Join(ro, ", ")), nil
}

// l101Inventory is the lab's inventory with node on platform.
func l101Inventory(inv, node, platform string) (string, error) {
	lines := strings.Split(inv, "\n")
	done := 0
	for i, ln := range lines {
		if strings.Contains(ln, "{name: "+node+",") {
			if !strings.Contains(ln, "platform: "+l101Shipped+",") {
				return "", fmt.Errorf("the lab inventory does not have %s on %s", node, l101Shipped)
			}
			lines[i] = strings.Replace(ln, "platform: "+l101Shipped+",", "platform: "+platform+",", 1)
			done++
		}
	}
	if done != 1 {
		return "", fmt.Errorf("the lab inventory has %d lines for %s, want 1", done, node)
	}
	return strings.Join(lines, "\n"), nil
}

// l101DeviceStart is the device as an operator on 1.0.0 has it: a remote
// template user whose class may view, and a named one that may do everything.
func l101DeviceStart(remoteClass string) []string {
	return []string{
		"delete system authentication-order", "set system authentication-order tacplus",
		"delete system tacplus-options strict-authorization",
		"delete system login class " + l101OldClass,
		"set system login class " + l101OldClass + " permissions view",
		"set system login class " + l101OldClass + " permissions view-configuration",
		"delete system login class " + l101NetopsCls,
		"set system login class " + l101NetopsCls + " permissions all",
		"delete system login user remote", "set system login user remote class " + remoteClass,
		"delete system login user " + l101Netops, "set system login user " + l101Netops + " class " + l101NetopsCls,
		"delete system login user " + l101ViewUser,
		"delete system login class p49-remote",
	}
}

// l101Classes is the set and delete lines of what `port49 platform export
// --classes` printed, without strict-authorization where strict is false.
func l101Classes(export string, strict bool) ([]string, error) {
	var out []string
	for _, ln := range strings.Split(export, "\n") {
		ln = strings.TrimSpace(ln)
		switch {
		case ln == "" || strings.HasPrefix(ln, "#"):
		case !strings.HasPrefix(ln, "set system ") && !strings.HasPrefix(ln, "delete system "):
			return nil, fmt.Errorf("the export holds a line that is no set or delete: %q", ln)
		case !strict && strings.Contains(ln, "strict-authorization"):
		default:
			out = append(out, ln)
		}
	}
	for _, want := range []string{"set system login user remote class p49-remote", "set system tacplus-options strict-authorization"} {
		if strict && !slices.Contains(out, want) {
			return nil, fmt.Errorf("the export lacks %q", want)
		}
	}
	return out, nil
}

// What a step does to the device, in order.
const (
	l101DevStart    = "start"               // l101DeviceStart
	l101DevSuper    = "remote_super"        // l101DeviceStart, remote in super-user
	l101DevClasses  = "classes"             // the export, commit confirmed, then commit
	l101DevNoStrict = "classes_no_strict"   // the export without strict-authorization
	l101DevExpire   = "classes_expire"      // the export, commit confirmed 1, left to run out
	l101DevConfirm1 = "classes_unconfirmed" // the export, commit confirmed 1, still running
	l101DevWait     = "wait_expiry"         // wait for classes_unconfirmed to run out
	l101DevRollback = "rollback"            // the first rollback without p49-remote, committed
	l101DevRemote   = "remote"              // put the remote user back, in the old class
	l101DevNoRemote = "no_remote"           // delete the remote user
	l101DevStrict   = "strict"              // set strict-authorization alone
	l101DevNoNetops = "no_netops"           // delete the named template user
	l101DevNetops   = "netops"              // put it back
	l101DevViewUser = "view_user"           // add a template user in the old, small class
)

// l101Step is one state: what is done to the device, then the policy and the
// node's platform, then what is expected. Like names the step whose readings
// this one should equal; Open says the plan makes no prediction.
type l101Step struct {
	ID, What         string
	Device           []string
	Policy, Platform string
	Admin, RO        string // l101Rights words, "" where Like or Open says
	Like             string
	Open             bool
	Netconf          bool // also ask NETCONF and report it
	CutOff           bool // the device is expected to cut the login off: prove it (l101CutOff)
	More             bool // also ask for l101More, and say what they add up to
	Warn             bool // port49d sends the session time warning with the reply
}

// The words for what a login can do (l101Rights).
const (
	l101All     = "everything" // show, the configuration, configure
	l101View    = "view"       // show and the configuration, no configure
	l101Nothing = "nothing"    // logged in, every command refused
	l101Refused = "login refused"
)

// l101Move is the move, its way back, and then each trap from a fresh start.
// The open sessions are opened at B0 and held to the last step of the way back.
var l101Move = []l101Step{
	{ID: "B0", What: "start", Device: []string{l101DevStart}, Policy: l101Old, Platform: l101Shipped, Admin: l101All, RO: l101View},
	{ID: "B1", What: "the policy has the trial platform; no device uses it", Policy: l101TrialPolicy, Platform: l101Shipped, Like: "B0"},
	{ID: "B2c", What: "classes loaded with `commit confirmed 1`, which runs out", Device: []string{l101DevExpire}, Policy: l101TrialPolicy, Platform: l101Shipped, Like: "B0"},
	{ID: "B2", What: "classes loaded, old platform", Device: []string{l101DevClasses}, Policy: l101TrialPolicy, Platform: l101Shipped, Admin: l101All, RO: l101Nothing},
	{ID: "B3", What: "the device gets the newer replies", Policy: l101TrialPolicy, Platform: l101Trial, Admin: l101All, RO: l101View},
	{ID: "B5", What: "the newer set is pinned, the old attributes are gone", Policy: l101New, Platform: l101Shipped, Like: "B3"},
	{ID: "B7", What: "the old template user is removed", Device: []string{l101DevNoNetops}, Policy: l101New, Platform: l101Shipped, Like: "B3"},
	{ID: "W5", What: "back: the old template user returns", Device: []string{l101DevNetops}, Policy: l101New, Platform: l101Shipped, Like: "B5"},
	{ID: "W3", What: "back: the old set with the trial replies", Policy: l101TrialPolicy, Platform: l101Trial, Like: "B3"},
	{ID: "W2b", What: "back: the old replies", Policy: l101TrialPolicy, Platform: l101Shipped, Like: "B2"},
	{ID: "W4", What: "back: the old classes", Device: []string{l101DevStart}, Policy: l101TrialPolicy, Platform: l101Shipped, Like: "B0"},
	{ID: "W1", What: "back: the old policy", Policy: l101Old, Platform: l101Shipped, Like: "B0"},
}

var l101Traps = []l101Step{
	{ID: "W2a", What: "classes loaded and confirmed, then `rollback`", Device: []string{l101DevStart, l101DevClasses, l101DevRollback}, Policy: l101Old, Platform: l101Shipped, Like: "B0"},
	{ID: "T1", What: "the newer replies before the classes", Device: []string{l101DevStart}, Policy: l101TrialPolicy, Platform: l101Trial, Open: true, Netconf: true},
	{ID: "T1s", What: "the newer replies before the classes, with `remote` in super-user", Device: []string{l101DevSuper}, Policy: l101TrialPolicy, Platform: l101Trial, Open: true, Netconf: true},
	{ID: "T1w", What: "the newer replies before the classes, with `remote` in super-user and a reader whose role permits `**`, for which the newer set sends no deny", Device: []string{l101DevSuper}, Policy: l101TrialWide, Platform: l101Trial, Open: true, Netconf: true},
	{ID: "T0d", What: "set 1.0.0, with `remote` in super-user and a reader whose role permits `show **` and denies `show snmp **`; the reader has no template user", Device: []string{l101DevSuper}, Policy: l101DenyOld, Platform: l101Shipped, Open: true, More: true},
	{ID: "T0n", What: "set 1.0.0, with `remote` in super-user and a reader whose role permits `show **` and denies `show snmp **`; the reader has a template user in a smaller class", Device: []string{l101DevSuper, l101DevViewUser}, Policy: l101DenyNamed, Platform: l101Shipped, Open: true, More: true},
	{ID: "T1d", What: "the newer replies before the classes, with `remote` in super-user and a reader whose role permits `show **` and denies `show snmp **`", Device: []string{l101DevSuper, l101DevViewUser}, Policy: l101DenyTrial, Platform: l101Trial, Open: true, More: true},
	{ID: "B3c", What: "`commit confirmed` ran out unnoticed, and the device gets the newer replies", Device: []string{l101DevStart, l101DevConfirm1, l101DevWait}, Policy: l101TrialPolicy, Platform: l101Trial, Like: "T1"},
	{ID: "B3d", What: "the way out of B3c: the classes again", Device: []string{l101DevClasses}, Policy: l101TrialPolicy, Platform: l101Trial, Like: "B3"},
	{ID: "W2", What: "the way back in the wrong order: old classes first", Device: []string{l101DevStart}, Policy: l101TrialPolicy, Platform: l101Trial, Like: "T1"},
	{ID: "T2", What: "no `remote` user, and no local-user-name in the reply", Device: []string{l101DevStart, l101DevNoRemote}, Policy: l101TrialPolicy, Platform: l101Trial, Open: true, CutOff: true},
	{ID: "T2s", What: "no `remote` user, and no local-user-name in the reply, with strict-authorization", Device: []string{l101DevStart, l101DevNoRemote, l101DevStrict}, Policy: l101TrialPolicy, Platform: l101Trial, Open: true, CutOff: true},
	{ID: "T3", What: "the old template user removed with the classes", Device: []string{l101DevStart, l101DevClasses, l101DevNoNetops}, Policy: l101Old, Platform: l101Shipped, Admin: l101Nothing, RO: l101Nothing},
	{ID: "T5", What: "a platform of one's own on the newer set, strict-authorization on", Device: []string{l101DevStart, l101DevStrict}, Policy: l101Own, Platform: l101Homemade, Admin: l101Refused, RO: l101Refused},
	{ID: "T5n", What: "a platform of one's own on the newer set, the old classes, without strict-authorization", Device: []string{l101DevStart}, Policy: l101Own, Platform: l101Homemade, Admin: l101View, RO: l101View},
	{ID: "T4", What: "a platform of one's own on the newer set, the new classes, without strict-authorization", Device: []string{l101DevStart, l101DevNoStrict}, Policy: l101Own, Platform: l101Homemade, Admin: l101Nothing, RO: l101Nothing},
	{ID: "T6", What: "the newer set for the whole fleet at once, classes loaded", Device: []string{l101DevStart, l101DevClasses}, Policy: l101New, Platform: l101Shipped, Like: "B3"},
	{ID: "R2", What: "B3 with the session time warning in the reply", Policy: l101TrialPolicy, Platform: l101Trial, Like: "B3", Warn: true},
}

// l101Probes are the commands a login types, and what its own output holds.
var l101Probes = []struct {
	Cmd  string
	Runs *regexp.Regexp
}{
	{"show version | no-more", regexp.MustCompile(`(?m)^Junos: `)},
	{"show configuration system host-name | no-more", regexp.MustCompile(`(?m)^host-name \S+;`)},
	{"configure", regexp.MustCompile(`(?m)^(?:Entering configuration mode|\[edit\])`)},
}

// l101More are the commands a step with More types as well: the one its reader's
// role denies, so that the run shows the deny at work. Without it, "everything"
// could also mean that the device ignored the deny. Nothing that could change
// the device belongs here: `show cli authorization` says whether the session
// may clear and reset.
var l101More = []struct {
	Cmd  string
	Runs *regexp.Regexp
}{
	{"show snmp statistics | no-more", regexp.MustCompile(`(?im)^\s*(?:SNMP statistics:|(?:error|warning): .*snmp.* not running)`)},
}

// The cells of one command. An answer that is neither its output nor a refusal
// is not observed, never a refusal.
const (
	l101Ran         = "ran"
	l101Denied      = "refused"
	l101NotObserved = "not observed"
)

// l101Refusal is Junos's refusal on a line of its own. The words inside another
// line, such as a log message, refuse nothing.
var l101Refusal = regexp.MustCompile(`(?im)^\s*(?:error: *)?(?:unknown command|permission denied|syntax error)\b`)

func l101Cell(out string, runs *regexp.Regexp) string {
	switch {
	case runs.MatchString(strings.ReplaceAll(out, "\r", "")):
		return l101Ran
	case l101Refusal.MatchString(strings.ReplaceAll(out, "\r", "\n")):
		return l101Denied
	}
	return l101NotObserved
}

// l101Reading is what one session showed: whether it opened, the template and
// class `show cli authorization` names, its permissions, and each probe's cell.
type l101Reading struct {
	Opened      bool
	Why         string // where it did not open, the client's words
	Unproved    string // why the reading says nothing, "" where it does
	Closed      bool   // the device ended a session that was open
	Cut         bool   // the connection ended inside the SSH login
	Class       string
	Permissions []string
	Cells       []string // in l101Probes' order
	More        []string // in l101More's order, nil where the step doesn't ask
	Warned      bool     // the session showed port49's time warning
	Retyped     []string // commands refused at first that gave another answer typed slowly
}

var (
	l101ClassLine = regexp.MustCompile(`class '([^']*)'`)
	l101PermLine  = regexp.MustCompile(`(?m)^\s+([a-z][a-z-]*?)\s*-- `)
)

// l101Authorization reads `show cli authorization`.
func l101Authorization(out string) (class string, permissions []string) {
	if m := l101ClassLine.FindStringSubmatch(out); m != nil {
		class = m[1]
	}
	for _, m := range l101PermLine.FindAllStringSubmatch(out, -1) {
		permissions = append(permissions, m[1])
	}
	slices.Sort(permissions)
	return class, slices.Compact(permissions)
}

// l101Rights is a reading in one of the plan's words, or its cells where it is
// none of them.
func l101Rights(r l101Reading) string {
	switch {
	case r.Unproved != "":
		return l101NotObserved + ": " + r.Unproved
	case r.Closed:
		return "the device closed the session"
	case !r.Opened:
		return l101Refused
	}
	switch strings.Join(r.Cells, " ") {
	case "ran ran ran":
		return l101All
	case "ran ran refused":
		return l101View
	case "refused refused refused":
		return l101Nothing
	}
	var parts []string
	for i, p := range l101Probes {
		cell := l101NotObserved
		if i < len(r.Cells) {
			cell = r.Cells[i]
		}
		parts = append(parts, "`"+strings.TrimSuffix(p.Cmd, " | no-more")+"` "+cell)
	}
	return strings.Join(parts, ", ")
}

// l101Can is what a reading with More showed, command by command.
func l101Can(r l101Reading) string {
	rights := l101Rights(r)
	if len(r.More) == 0 {
		return rights
	}
	switch rights {
	case l101All:
		rights = "both shows and `configure`"
	case l101View:
		rights = "both shows, `configure` refused"
	}
	for i, p := range l101More {
		rights += ", `" + strings.TrimSuffix(p.Cmd, " | no-more") + "` " + r.More[i]
	}
	return rights
}

// l101Compare is what the reader could do with the newer replies (now) and not
// before (was), and the other way round. A command that was not observed on
// either side is in neither list, and is named.
func l101Compare(was, now l101Reading) (said string) {
	for _, r := range []l101Reading{was, now} {
		if !r.Opened || r.Closed || r.Unproved != "" || len(r.Cells) != len(l101Probes) || len(r.More) != len(l101More) {
			return "not compared, because one of the two logins has no whole reading"
		}
	}
	var gained, lost, unseen []string
	add := func(cmd, was, now string) {
		cmd = "`" + strings.TrimSuffix(cmd, " | no-more") + "`"
		switch {
		case was == l101NotObserved || now == l101NotObserved:
			unseen = append(unseen, cmd)
		case was == l101Denied && now == l101Ran:
			gained = append(gained, cmd)
		case was == l101Ran && now == l101Denied:
			lost = append(lost, cmd)
		}
	}
	for i, p := range l101Probes {
		add(p.Cmd, was.Cells[i], now.Cells[i])
	}
	for i, p := range l101More {
		add(p.Cmd, was.More[i], now.More[i])
	}
	list := func(l []string) string {
		if len(l) == 0 {
			return "nothing"
		}
		return strings.Join(l, ", ")
	}
	said = "gained " + list(gained) + "; lost " + list(lost)
	if len(unseen) > 0 {
		said += "; not observed: " + list(unseen)
	}
	return said
}

// l101Unproved says why port49d's records don't carry a login's reading, or "".
// A refused login counts only after port49d accepted the token, and an open
// session only where port49d was asked what it may do: without that, it was
// the harness, the network or the device's own accounts that answered.
func l101Unproved(opened, redeemed, asked bool) string {
	switch {
	case !redeemed:
		return "port49d has no record of accepting the token"
	case opened && !asked:
		return "a session opened and port49d has no authorize_session record"
	}
	return ""
}

// l101LoginEnd reads a login that gave no session to type in. Only SSH's own
// words for a refused login are a refusal (L17), and a session the device
// opened and ended is said as that. A timeout, a lost connection or a session
// without a prompt says nothing about what the device decided.
func l101LoginEnd(err string, closed bool) l101Reading {
	switch {
	case closed:
		return l101Reading{Opened: true, Closed: true, Why: "it ended before its first prompt"}
	case strings.Contains(err, "unable to authenticate"):
		return l101Reading{Why: "SSH: unable to authenticate"}
	}
	rd := l101Reading{Unproved: "the login ended without an answer: " + err}
	// Only inside the handshake: the connection was there, so the network and the port were too.
	rd.Cut = strings.Contains(err, "handshake failed: ") &&
		(strings.HasSuffix(err, ": EOF") || strings.HasSuffix(err, "connection reset by peer"))
	return rd
}

const l101Cut = "the device cuts the login off"

// l101Try is one login of a step whose logins the device is expected to cut off.
type l101Try struct {
	Reading   l101Reading
	Permitted bool // port49d accepted the token and permitted the session
}

const l101Tries = 3

// l101CutOff says why the tries don't prove that the device cut the logins off
// because of what the step changed, or "". A lost connection alone proves
// nothing: each try needs port49d's permit and the same end, and the same
// person must get in again once the change is undone.
func l101CutOff(tries []l101Try, undone l101Reading) string {
	if len(tries) < l101Tries {
		return fmt.Sprintf("%d of %d logins tried", len(tries), l101Tries)
	}
	for i, t := range tries {
		switch {
		case !t.Permitted:
			return fmt.Sprintf("login %d has no permit from port49d", i+1)
		case !t.Reading.Cut:
			return fmt.Sprintf("login %d ended another way: %s", i+1, l101Rights(t.Reading))
		}
	}
	if !undone.Opened || undone.Closed || undone.Unproved != "" {
		return "the login with the `remote` user back says: " + l101Rights(undone)
	}
	return ""
}

// l101TriesSay is how the tries ended, in one word where all ended alike with
// port49d's permit, and one by one otherwise: logins that end in different
// ways have no common verdict.
func l101TriesSay(tries []l101Try) (verdict string, alike bool) {
	var each []string
	alike = len(tries) == l101Tries
	for _, t := range tries {
		says := l101Rights(t.Reading)
		if t.Reading.Cut && t.Permitted {
			says = "cut off"
		}
		if !t.Permitted {
			says += " (no permit from port49d)"
			alike = false
		}
		each = append(each, says)
		alike = alike && says == each[0]
	}
	if alike {
		return each[0], true
	}
	return l101NotObserved + ", the logins ended differently: " + strings.Join(each, "; "), false
}

var (
	l101Hash  = regexp.MustCompile(`\$[0-9a-z]{1,6}\$\S*`)
	l101Typed = regexp.MustCompile(`UI_|(?i)\bcommand\b`)
)

// l101Pager is the pager's line, which vSRX 21.4 shows in spite of `| no-more`
// after `| last`. Text that follows it on the line is the device's.
var l101Pager = regexp.MustCompile(`---\(more[^)]*\)---`)

// l101Masked is what the device said, for the note: without empty lines, and
// with Junos's encrypted forms ($9$, $6$ and the like) masked. scrub masks the rest.
func l101Masked(lines []string, scrub func(string) string) []string {
	var out []string
	for _, ln := range lines {
		if ln = strings.TrimRight(l101Pager.ReplaceAllString(ln, ""), " \r"); strings.TrimSpace(ln) != "" {
			out = append(out, scrub(l101Hash.ReplaceAllString(ln, "<HASH>")))
		}
	}
	return out
}

// l101Device is l101Masked for lines of the device's log: those that quote a
// typed command are left out, and withheld says how many. It isn't for a
// command's answer, because a refusal has the word "command" in it too.
func l101Device(lines []string, scrub func(string) string) (kept []string, withheld int) {
	for _, ln := range lines {
		if l101Typed.MatchString(ln) {
			withheld++
			continue
		}
		kept = append(kept, ln)
	}
	return l101Masked(kept, scrub), withheld
}

// l101NewLines is the lines of after that before lacks, in order.
func l101NewLines(before, after []string) []string {
	return slices.DeleteFunc(slices.Clone(after), func(l string) bool { return slices.Contains(before, l) })
}

var l101PromptAt = regexp.MustCompile(`([A-Za-z0-9._-]+@[A-Za-z0-9._-]+)> `)

// l101Prompt is the device's own prompt, user@host, the last time a session
// said it, or "". A bare "> " or "# " may be inside an answer or a message the
// device broadcasts.
func l101Prompt(said string) string {
	all := l101PromptAt.FindAllStringSubmatch(said, -1)
	if len(all) == 0 {
		return ""
	}
	return all[len(all)-1][1]
}

// l101Want is what the plan expects of a step for each person, "" where it
// makes no prediction. Like is looked up in got, the readings so far: a step
// that was not read gives no prediction.
func l101Want(s l101Step, got map[string][2]string) (admin, ro string) {
	if s.Open {
		return "", ""
	}
	if s.Like != "" {
		return got[s.Like][0], got[s.Like][1]
	}
	return s.Admin, s.RO
}

// l101Verdict compares one person's rights with what was expected.
func l101Verdict(want, got string) string {
	switch {
	case strings.Contains(got, l101NotObserved):
		return "not observed"
	case strings.Contains(want, l101NotObserved):
		return "measured, but the step to compare with was not observed"
	case want == "":
		return "measured, no prediction"
	case want == got:
		return "as expected"
	}
	return "**differs**, expected: " + want
}

// l101RollbackWithout is the first rollback number whose login configuration,
// as shown gives it, does not name the new class, from 1, or 0 for none.
func l101RollbackWithout(shown []string) int {
	for i, s := range shown {
		if !strings.Contains(s, "p49-remote") && strings.Contains(s, l101OldClass) {
			return i + 1
		}
	}
	return 0
}

// l101WarnSession turns the session time warning on from the first minute, for
// the trial platform (R2).
const l101WarnSession = "session: {staleness_ceiling: 0s, ceiling_warning: 24h, ceiling_warning_platforms: [" + l101Trial + "]}\n"

// l101Short is the steps of a short run: the move, the way back and T1.
func l101Short(id string) bool { return id == "T1" || id != "B2c" && l101InMove(id) }

func l101InMove(id string) bool {
	return slices.ContainsFunc(l101Move, func(s l101Step) bool { return s.ID == id })
}

func l101Listed(list string) []string {
	return strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' })
}

// l101StepsSlug names the note of a run of single steps after them, so that it
// overwrites neither the full run's nor that of other steps.
func l101StepsSlug(list string) string { return "-steps-" + strings.Join(l101Listed(list), "-") }

// l101Pick reads the list of steps to repeat alone. B0 is always among them:
// without the start nothing can be read.
func l101Pick(list string) (func(id string) bool, error) {
	ids := l101Listed(list)
	for _, id := range ids {
		if !l101InMove(id) && !slices.ContainsFunc(l101Traps, func(s l101Step) bool { return s.ID == id }) {
			return nil, fmt.Errorf("L101 has no step %q", id)
		}
		for i, s := range l101Traps {
			if s.ID == id && (len(s.Device) == 0 || s.Device[0] != l101DevStart && s.Device[0] != l101DevSuper) && !slices.Contains(ids, l101Traps[i-1].ID) {
				return nil, fmt.Errorf("step %s goes on from %s: name both", id, l101Traps[i-1].ID)
			}
		}
		if l101InMove(id) && id != "B0" {
			return nil, fmt.Errorf("step %s is part of the move, whose steps go on from each other: run SHORT=1", id)
		}
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("no step named")
	}
	return func(id string) bool { return id == "B0" || slices.Contains(ids, id) }, nil
}

// The Oxidized cells (O0 to O3): the example's Junos role with a backup on
// each state of the move. O2 and O3 are tried where O1's backup is not whole.
const (
	l101OxRole  = "config_backup_junos"
	l101OxAllow = `allow-commands=^(show( .*)?|set cli screen-(length|width) 0)$`
)

// l101OxidizedPolicy turns the compose stack's policy, with the example's roles
// in it, into the one of state: l101Old, l101New, or l101TrialPolicy, whose
// hand-written lines also allow the two `set cli` commands.
func l101OxidizedPolicy(policy, state, node string) (string, error) {
	const grant = "  - {subject: svc_oxidized, scope: all_devices, roles: [config_backup], max_privilege: admin}\n"
	const slice = "roles: [network_admin, slice_denies]"
	if strings.Count(policy, grant) != 1 || strings.Count(policy, slice) != 1 || strings.Count(policy, "\nscopes:\n") != 1 ||
		strings.Count(policy, "\nplatform_set: 1.0.0\n") != 1 || strings.Contains(policy, "\nplatforms:") {
		return "", fmt.Errorf("the compose stack's policy is not the one this test edits")
	}
	set, platforms, ceiling, attrs := "1.0.0", "", "readonly", ""
	switch state {
	case l101Old:
	case l101New:
		set = l101NewSet
	case l101TrialPolicy:
		platforms = "platforms:\n  " + l101Trial + ": {based_on: " + l101Shipped + "}\n"
		reply := slices.Clone(l101TrialReply[l101RO])
		reply[len(reply)-1] = l101OxAllow
		// port49 counts a hand-written user-permissions as the highest privilege.
		ceiling = "admin"
		attrs = ", attributes: {" + l101Attributes(l101Trial, reply...) + "}"
	default:
		return "", fmt.Errorf("no Oxidized policy %q", state)
	}
	policy = strings.Replace(policy, "\nplatform_set: 1.0.0\n", "\nplatform_set: "+set+"\n"+platforms, 1)
	policy = strings.Replace(policy, "\nscopes:\n", "\nscopes:\n  - {name: oxidized_node, match: {name: "+node+"}}\n", 1)
	// The slice's denies are no Junos commands, and nobody logs in under them here.
	policy = strings.Replace(policy, slice, "roles: [network_admin]", 1)
	return strings.Replace(policy, grant, "  - {subject: svc_oxidized, scope: oxidized_node, roles: ["+l101OxRole+
		"], max_privilege: "+ceiling+attrs+"}\n", 1), nil
}

var l101ModelSends = regexp.MustCompile(`(?m)^\s*(?:out << )?(?:cmd|post_login|pre_logout)[ (]'([^']*)'`)

// l101ModelLine is the setting examples/oxidized/README.md gives for a Junos
// platform of one's own, here for l101Trial.
const l101ModelLine = `OXIDIZED_MODELS="` + l101Trial + `=junos"`

// l101Wrapper is the backup script with that setting exported where the README says to set it: in the environment the cron job
// runs it in, which for the lab is the top of the script.
func l101Wrapper(script string) (string, error) {
	const after = "set -euo pipefail\n"
	if strings.Count(script, after) != 1 {
		return "", fmt.Errorf("the backup script has no single line that begins its work")
	}
	return strings.Replace(script, after, after+"export "+l101ModelLine+"\n", 1), nil
}

// l101ModelCommands are the commands an Oxidized model's text names, in order,
// and whether it runs each in a channel of its own (no shell, so no pager).
func l101ModelCommands(rb string) (cmds []string, exec bool) {
	for _, m := range l101ModelSends.FindAllStringSubmatch(rb, -1) {
		cmds = append(cmds, m[1])
	}
	return cmds, regexp.MustCompile(`(?m)^\s*exec true\b`).MatchString(rb)
}

// l101ModelNoMore is the model without `set cli`, each show command with
// `| no-more` (O3).
func l101ModelNoMore(rb string) (string, error) {
	var out []string
	removed, changed := 0, 0
	show := regexp.MustCompile(`(cmd[ (]'show [^']*)'`)
	for _, ln := range strings.Split(rb, "\n") {
		if strings.Contains(ln, "post_login 'set cli ") {
			removed++
			continue
		}
		if show.MatchString(ln) {
			ln = show.ReplaceAllString(ln, "${1} | no-more'")
			changed++
		}
		out = append(out, ln)
	}
	if removed == 0 || changed == 0 {
		return "", fmt.Errorf("the model has %d `set cli` lines and %d show commands to change", removed, changed)
	}
	return strings.Join(out, "\n"), nil
}

// l101Config is a backup's configuration, one entry per line with the blocks
// it is in, without Oxidized's own comment lines (#). Junos keeps the comments
// of a configuration (/* */): their lines start with l101Comment after the
// blocks, and no brace in one opens or closes a block.
func l101Config(cfg string) (lines []string, depth int) {
	var in []string
	comment := false
	for _, ln := range strings.Split(strings.ReplaceAll(cfg, "\r", ""), "\n") {
		ln = strings.TrimSpace(ln)
		if opens := strings.HasPrefix(ln, "/*"); opens || comment {
			comment = !strings.Contains(ln, "*/")
			text := strings.TrimSpace(strings.TrimPrefix(ln, "/*"))
			lines = append(lines, strings.Join(append(slices.Clone(in), l101Comment+text), " "))
			continue
		}
		switch {
		case ln == "" || strings.HasPrefix(ln, "#"):
			continue
		case ln == "}" || strings.HasPrefix(ln, "} ##"):
			if len(in) > 0 {
				in = in[:len(in)-1]
			}
			continue
		}
		lines = append(lines, strings.Join(append(slices.Clone(in), ln), " "))
		if strings.HasSuffix(ln, "{") {
			in = append(in, ln)
		}
	}
	return lines, len(in)
}

// l101Comment marks a line of a comment in l101Config.
const l101Comment = "/* "

// l101OnPurpose is the one line of the first backup that loading the new
// classes takes away (l101DevClasses): `remote` gets another class. The
// export's other lines only add.
const l101OnPurpose = "system { login { user remote { class " + l101OldClass + ";"

// l101Missing is the lines of base that cfg lacks, without l101OnPurpose.
func l101Missing(cfg, base string) (missing []string) {
	have := map[string]int{}
	now, _ := l101Config(cfg)
	for _, ln := range now {
		have[ln]++
	}
	was, _ := l101Config(base)
	for _, ln := range was {
		if have[ln]--; have[ln] < 0 && ln != l101OnPurpose {
			missing = append(missing, ln)
		}
	}
	return missing
}

const l101SecretMark = "SECRET-DATA"

// l101SecretWords are the statements whose value is a secret.
var l101SecretWords = []string{"secret", "encrypted-password", "plain-text-password-value"}

// l101Words are the words of a configuration the note may repeat. Anything
// else could be a name, an address or a value from the device.
var l101Words = append([]string{"accounting", "address", "authentication", "authentication-order", "chassis", "class", "destination",
	"events", "family", "file", "host-name", "idle-timeout", "inet", "inet6", "interfaces", "login", "management-instance", "netconf",
	"permissions", "port", "root-authentication", "root-login", "routing-instance", "routing-instances", "routing-options", "server",
	"services", "ssh", "static", "strict-authorization", "syslog", "system", "tacplus", "tacplus-options", "tacplus-server", "timeout",
	"uid", "unit", "user", "version"}, l101SecretWords...)

// l101Split is a line's blocks, with the last "{ ", the first word of its
// statement, and the rest. A comment's line has l101Comment at the end of in.
func l101Split(ln string) (in, word, value string) {
	if at := l101CommentAt(ln); at >= 0 {
		word, value, _ = strings.Cut(ln[at+len(l101Comment):], " ")
		return ln[:at+len(l101Comment)], word, value
	}
	if at := strings.LastIndex(ln, "{ "); at >= 0 {
		in, ln = ln[:at+2], ln[at+2:]
	}
	word, value, _ = strings.Cut(ln, " ")
	return in, strings.TrimSuffix(word, ";"), value
}

// l101CommentAt is where a comment's text starts in a line of l101Config, or -1.
// It follows a block's "{ " or starts the line, which a value's comment never does.
func l101CommentAt(ln string) int {
	if strings.HasPrefix(ln, l101Comment) {
		return 0
	}
	if at := strings.Index(ln, "{ "+l101Comment); at >= 0 && !strings.HasSuffix(ln, "*/ };") {
		return at + len("{ ")
	}
	return -1
}

// l101Statement is a line's path in words of l101Words, `*` for any other, and
// without its value.
func l101Statement(ln string) string {
	in, word, _ := l101Split(ln)
	if strings.HasSuffix(in, l101Comment) {
		if block := l101Word.FindString(in); block != "" {
			return "a comment in `" + block + "`"
		}
		return "a comment"
	}
	var path []string
	for _, w := range strings.Fields(strings.ReplaceAll(in, "{", " ")) {
		if !slices.Contains(l101Words, w) {
			w = "*"
		}
		path = append(path, w)
	}
	if !slices.Contains(l101Words, word) {
		// A top-level block's name is always Junos's own, as in l101Outline.
		block := l101Word.FindString(in)
		if in == "" && strings.HasSuffix(ln, "{") {
			block = l101Word.FindString(word)
		}
		if block != "" {
			return "another line in `" + block + "`"
		}
		return "another line"
	}
	return "`" + strings.Join(append(path, word), " ") + "`"
}

// l101Kind is what a value that isn't masked looks like, and never the value.
// Its length is for the lab's published secrets only, never for a real device's.
func l101Kind(value string) string {
	value, _, _ = strings.Cut(value, ";")
	value = strings.Trim(value, ` "`)
	switch {
	case strings.HasPrefix(value, "$9$"):
		return "in Junos's reversible form"
	case regexp.MustCompile(`^\$[0-9a-z]+\$`).MatchString(value):
		return "a hash"
	}
	return fmt.Sprintf("no hash, %d characters", len(value))
}

// l101SecretShown says whether a secret's line shows its value, and never the value.
// "" is a line without a secret.
func l101SecretShown(ln string) string {
	in, word, value := l101Split(ln)
	if strings.HasSuffix(in, l101Comment) {
		if !slices.Contains(l101SecretWords, word) {
			return ""
		}
		return "with a secret's word in its text (" + l101Kind(value) + ")"
	}
	marked := strings.Contains(value, "## "+l101SecretMark)
	if !marked && !strings.Contains(value, l101SecretMark) && !slices.Contains(l101SecretWords, word) {
		return ""
	}
	value, _, _ = strings.Cut(value, "## "+l101SecretMark)
	shown := "not masked (" + l101Kind(value) + ")"
	switch {
	case strings.Contains(value, "/* "+l101SecretMark+" */"):
		shown = "masked"
	case strings.Trim(value, " ;\"") == "":
		shown = "without a value"
	}
	if !marked {
		shown += " and without Junos's mark for a secret"
	}
	return shown
}

// l101Gone names each missing line and says whether the statement is gone or
// is there in another form.
func l101Gone(missing []string, cfg, base string) string {
	const most = 12
	now, _ := l101Config(cfg)
	was, _ := l101Config(base)
	var out []string
	for i, ln := range missing {
		if i == most {
			out = append(out, fmt.Sprintf("and %d more", len(missing)-most))
			break
		}
		in, word, _ := l101Split(ln)
		is, n := "gone", slices.IndexFunc(now, func(n string) bool {
			nin, nword, _ := l101Split(n)
			return nin == in && nword == word && !slices.Contains(was, n)
		})
		if n >= 0 {
			is = "there in another form"
		}
		if shown := l101SecretShown(ln); shown != "" {
			is += " (it was " + shown
			if n >= 0 {
				if is += " and is " + l101SecretShown(now[n]); l101SecretShown(now[n]) == "" {
					is += "no secret"
				}
			}
			is += ")"
		}
		out = append(out, l101Statement(ln)+" is "+is)
	}
	return strings.Join(out, ", ")
}

// l101BackupSecrets names the secrets' lines in a backup and says of each
// whether the value is there.
func l101BackupSecrets(cfg string) string {
	lines, _ := l101Config(cfg)
	var out []string
	for _, ln := range lines {
		if shown := l101SecretShown(ln); shown != "" {
			out = append(out, l101Statement(ln)+" "+shown)
		}
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, ", ")
}

// l101OxRights is what `show cli authorization` said of Oxidized's account.
func l101OxRights(out string) string {
	class, permissions := l101Authorization(out)
	if class == "" {
		return l101NotObserved
	}
	if !slices.Contains([]string{"remote", "p49-remote", l101OldClass, "super-user"}, class) {
		class = "another"
	}
	return fmt.Sprintf("class `%s`, permissions %s", class, strings.Join(permissions, " "))
}

// l101BackupExpected names the line that is gone on purpose, or says nothing
// where the backup still has it.
func l101BackupExpected(cfg string) string {
	if lines, _ := l101Config(cfg); slices.Contains(lines, l101OnPurpose) {
		return ""
	}
	return "`class " + l101OldClass + "` of the user `remote` is gone because the step before changed it, and isn't counted"
}

const l101AccessDenied = "ACCESS-DENIED"

// oxidizedText is the configuration in an answer to `?format=json`, and the
// form it had. oxidized-web sends a list of lines, each with its line end; one
// string is read too. Any other form is an error: read as text, it is one long
// line in which no line of the configuration is found.
func oxidizedText(body []byte) (text, form string, err error) {
	var lines []string
	if json.Unmarshal(body, &lines) == nil && len(lines) > 0 {
		return strings.Join(lines, ""), "a list of lines", nil
	}
	if json.Unmarshal(body, &text) == nil && text != "" {
		return text, "one string", nil
	}
	return "", "", fmt.Errorf("the backup is neither a JSON list of lines nor a JSON string, or it is empty (%d bytes)", len(body))
}

// l101Outline is a backup's top-level blocks with their line counts, in order,
// so that a fault can be understood without the configuration. It names the
// first word of each block and quotes nothing else.
func l101Outline(cfg string) string {
	var names []string
	count := map[string]int{}
	add := func(name string) {
		if count[name] == 0 {
			names = append(names, name)
		}
		count[name]++
	}
	block, depth := "", 0
	for _, ln := range strings.Split(strings.ReplaceAll(cfg, "\r", ""), "\n") {
		ln = strings.TrimSpace(ln)
		switch {
		case ln == "":
			continue
		case strings.HasPrefix(ln, "#"):
			add("comments")
			continue
		case depth == 0:
			if block = l101Word.FindString(ln); block == "" {
				block = "other"
			}
		}
		add(block)
		if strings.HasSuffix(ln, "{") {
			depth++
		} else if (ln == "}" || strings.HasPrefix(ln, "} ##")) && depth > 0 {
			depth--
		}
	}
	var out []string
	for _, n := range names {
		out = append(out, fmt.Sprintf("%s %d", n, count[n]))
	}
	if len(out) == 0 {
		return "no lines"
	}
	return strings.Join(out, ", ")
}

var l101Word = regexp.MustCompile(`^[a-z][a-z-]{0,30}\b`)

// l101BackupFault says what a backup lacks, or "". base is the backup from
// before the move, "" for that one itself, which may lack things too: what the
// device hides from both isn't a fault here, and l101BackupHidden counts it.
// It quotes no configuration.
func l101BackupFault(cfg, base string) string {
	var faults []string
	if !regexp.MustCompile(`(?m)^\s+host-name \S+;`).MatchString(cfg) {
		faults = append(faults, "no host-name line")
	}
	if strings.Contains(strings.ToLower(cfg), "---(more") {
		faults = append(faults, "a pager's ---(more)---")
	}
	if _, depth := l101Config(cfg); depth != 0 {
		faults = append(faults, fmt.Sprintf("it ends inside %d open block(s)", depth))
	}
	if base != "" {
		if was, is := strings.Count(base, l101AccessDenied), strings.Count(cfg, l101AccessDenied); is > was {
			faults = append(faults, fmt.Sprintf("the device hides %d part(s) as ACCESS-DENIED, %d in the first backup", is, was))
		}
		if missing := l101Missing(cfg, base); len(missing) > 0 {
			faults = append(faults, fmt.Sprintf("%d line(s) aren't as in the first backup: %s", len(missing), l101Gone(missing, cfg, base)))
		}
		if l101BackupExpected(cfg) == "" {
			faults = append(faults, "`remote` still has its old class, so the backup is from before the step")
		}
	}
	return strings.Join(faults, "; ")
}

// l101BackupHidden counts what the device hid or marked as secret.
func l101BackupHidden(cfg string) string {
	return fmt.Sprintf("%d line(s) marked SECRET-DATA, %d part(s) ACCESS-DENIED", strings.Count(cfg, "## "+l101SecretMark),
		strings.Count(cfg, l101AccessDenied))
}
