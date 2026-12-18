package platform

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// rpcServicesOff is whether a projected Junos device must run no management
// service but the CLI's (plan 5b Task 14, branch M). It is true: on both
// images a wire deny-commands did not bind a native NETCONF RPC, and the
// fail-closed reply refused the session before hello
// (tests/lab/results/L12-netconf-juniper_*.md), so a
// service that runs RPCs under the same TACACS+ login and reply would walk
// around every deny port49 sends: `<get-configuration>` past `deny show
// configuration **`.
//
// L59 measured it (2026-12-17, tests/lab/results/L59-cli-juniper_*.md): with
// `netconf ssh` deleted there was no listener on port 830, yet the control
// (same bits, no deny) still opened NETCONF from the CLI with `xml-mode
// netconf need-trailer` and read the configuration, so services-off alone is
// not sufficient. Under set 1.1.0 this is bounded by option C: no
// deny-guarded composition is sent, so the RPC reach is the bits'. With
// `netconf ssh` still configured, a projected CLI session opened NETCONF itself by typing
// `xml-mode netconf need-trailer` and ran a native RPC its deny did not name,
// within its bits (`view` without view-configuration got an empty
// `<configuration>`); `op url` was accepted; the fail-closed reply's
// `deny-commands .*` refused both (tests/lab/results/L26c-juniper_*.md).
// Whether a wire deny binds an RPC reached that way is unmeasured, so port49
// assumes a native RPC may reach whatever the bits reach (option C) and the
// projection fails closed on any composition whose safety beneath a
// permitted bit rests on a deny (internal/projection, FailRefusedShape naming
// RPC reach); this check closes only the services around the CLI. The
// NETCONF subsystem on port 22 was refused with `netconf ssh` deleted (L26c).
//
// Under a set whose adapter carries rpc_entry_denies (set 1.2.0) the reply's
// `junoscript` deny closes NETCONF, port 830 and the CLI's `xml-mode` for the
// session that carries it (tests/lab/results/L26c-junoscript-juniper_*.md),
// so the check there passes NETCONF, and the four services L59 measured the
// deny closing, and is a shorter allowlist: the services entryServices names,
// and the rpcPastEntryDeny words failing wherever they appear (decision 44
// ruling 6).
var rpcServicesOff = true

// RPCServicesChecked reports whether `port49 devices check-config` reads a
// device of d's management services (CheckServices): against cliServices
// under a set that sends no entry deny, against entryServices and
// rpcPastEntryDeny under one that does.
func RPCServicesChecked(d Dialect) bool {
	return rpcServicesOff && d.CommandProjection == ProjectionJunosRegex
}

// cliServices are the only services under `system services` a checked
// device may enable, the CLI's own transports, each with the only statements
// it may carry under it. Anything else under `system services`, a name this
// list does not know included, fails (plan 5b pre-flight C1: an allowlist,
// not a denylist). Whether a CLI session over one reaches RPCs regardless is
// rpcServicesOff's lab question. Only the word after the service is read:
// display set prints one statement a line, so any word after it is that
// statement's value.
var cliServices = map[string][]string{"ssh": sshOptions, "telnet": telnetOptions}

// sshOptions are the only statements under `system services ssh` a checked
// device may carry: the transport's own options — its algorithms, limits,
// port, login and forwarding refusals — none of which opens a channel but
// the CLI's. `sftp-server` opens a file-access subsystem no measured deny
// binds, `tcp-forwarding` a channel to any port, and a statement this list
// does not know, `authorized-keys-command` included, fails (plan 5b Task
// 13a ruling). scp rides the CLI's ssh and cannot be switched off apart
// from it; whether a deny binds it is a Task 19 lab row.
var sshOptions = []string{"ciphers", "client-alive-count-max", "client-alive-interval", "connection-limit",
	"fingerprint-hash", "hostkey-algorithm", "key-exchange", "log-key-changes", "macs",
	"max-pre-authentication-packets", "max-sessions-per-connection", "no-challenge-response", "no-passwords",
	"no-public-keys", "no-tcp-forwarding", "port", "protocol-version", "rate-limit", "rekey", "root-login"}

// telnetOptions are the only statements under `system services telnet` a
// checked device may carry: its limits and authentication order.
var telnetOptions = []string{"authentication-order", "connection-limit", "rate-limit"}

// rpcAnywhere are service names that run RPCs wherever in the hierarchy they
// appear: the REST API, J-Web, and JET/gRPC/gNMI.
var rpcAnywhere = []string{"rest", "web-management", "extension-service"}

// ConfigCapture is the one form check-config reads a projected Junos device's
// configuration in: set form, each configuration group's statements expanded
// under the levels they land on. Either pipe order expands the same, and
// neither prints a `set groups` or a `set apply-groups` line
// (tests/lab/results/L57-juniper_*.md), so a capture holding one was taken
// without `display inheritance` and is refused (groupSign; decision 44 ruling
// 7). The earlier `| except "^set groups "` tail removed nothing from it.
const ConfigCapture = `show configuration | display set | display inheritance`

// notInheritedWhy is why a capture with a group line is refused, after the
// line's number. It quotes nothing of the line.
const notInheritedWhy = "looks like it defines or applies a configuration group. A capture taken with `display " +
	"inheritance` never shows that, so this one was probably taken without it, and what each group adds was not " +
	"expanded where it lands, so check-config can't check it. If you did use `display inheritance`, the device " +
	"has a group application that is deactivated or protected. Check that no login you need, break-glass " +
	"included, comes from that group, then remove that application (if it's protected, unprotect it and remove " +
	"it), then capture again. If a value on this line is spelled apply-groups, display set prints it bare " +
	"and it reads the same way: rename it"

// groupSign reports whether a statement shows its capture was taken without
// `display inheritance`: a `set groups` line, a logical system's or tenant's
// included, or `apply-groups` as a keyword anywhere in it, at the top, under
// `system` or on a class. The inherited capture printed neither on either
// image, and it strips a class-level `apply-groups` as it strips the top-level
// ones (L57, 2026-10-12). `apply-groups-except` survived inheritance in the
// 2026-10-11 capture, which had no class-level `apply-groups`; both inherited
// forms strip it beside one (L57-juniper_*.md), so it is no sign. A line statementWords cannot split is read on
// whitespace with its quotes taken off, so a stray quote hides no group.
func groupSign(line string) bool {
	words, ok := statementWords(line)
	if !ok {
		words = nil
		for _, f := range strings.Fields(line) {
			words = append(words, word{text: strings.Trim(f, `"`)})
		}
	}
	if len(words) < 2 {
		return false
	}
	if slices.ContainsFunc(words[1:], func(w word) bool { return w.keyword("apply-groups") }) {
		return true
	}
	path := words[1:]
	for len(path) > 2 && (path[0].keyword("logical-systems") || path[0].keyword("tenants")) {
		path = path[2:]
	}
	return words[0].keyword("set") && path[0].keyword("groups")
}

// NetconfForbidden reports whether check-config fails a device of d for
// serving NETCONF: a checked device whose set sends no entry deny (set
// 1.1.0). Under set 1.2.0 the reply's `junoscript` deny closes NETCONF for
// the subject it is sent to, and the device keeps it for the rest (decision
// 44 rulings 1 and 6).
func NetconfForbidden(d Dialect) bool { return RPCServicesChecked(d) && len(d.RPCEntryDenies) == 0 }

// rpcPastEntryDeny are the services that run RPCs and that no lab cell
// measured set 1.2.0's entry deny closing, each a finding wherever its word
// appears. xnm-ssh is absent on both releases, and J-Web and JET/gRPC/gNMI
// have no cell, so they stay findings as unmeasured (decision 44 ruling 6).
// L59 measured the entry deny closing rest, xnm-clear-text, xnm-ssl and
// outbound-ssh on both images (tests/lab/results/L59-juniper_*.md), so those
// four pass wherever they are written: under `system services`, as NETCONF
// does (entryServices; ruling 6 as amended 2026-12-17), and elsewhere, since
// their words are not on this list.
var rpcPastEntryDeny = []string{"web-management", "extension-service", "xnm-ssh"}

// entryServices are the only services under `system services` a checked
// device may enable under a set whose adapter carries rpc_entry_denies (set
// 1.2.0), each with any statement beneath it. It is an allowlist, as
// cliServices is under set 1.1.0: a service no one listed fails, an RPC
// service no one thought of included (decision 44 ruling 6; plan 9b1
// controller ruling 6, on `service-deployment`, which speaks the JUNOScript
// XML API and passed a denylist). `netconf` is closed per subject by the
// reply's `junoscript` deny (tests/lab/results/L26c-junoscript-juniper_*.md),
// and so are `rest`, `xnm-clear-text`, `xnm-ssl` and `outbound-ssh`: on both
// images L59's entry-deny session logged in and got no configuration where
// the control read it (tests/lab/results/L59-juniper_*.md; decision 44 ruling
// 6 as amended 2026-12-17). On vSRX the `rest` cell rests on one clean run,
// web-api restarting in the others (the plans README carries it). `ssh` and
// `telnet` are the CLI's own transports; the lab's devices run
// `netconf ssh` and `ssh root-login allow` and nothing else there
// (tests/lab/configs/vjunos-startup.conf; testdata/l57-*.set). The rest are
// statements of Junos's `[edit system services]` hierarchy (Juniper's CLI
// reference, "services (System Services)",
// https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/statement/system-services.html,
// read 2026-10-12) that serve no management session: database-replication
// defines the subscriber session database replication process, whose only
// option is traceoptions (its own page, "database-replication (Subscriber
// Session Database)",
// .../statement/database-replication-edit-system-services.html, read
// 2026-10-12); dhcp and dhcp-local-server serve addresses; dns is a DNS
// proxy and dynamic-dns a client updating one; finger answers who is logged
// in; ftp serves files to a user who logs in; static-subscribers, subscriber-management and
// subscriber-management-helper run broadband subscriber sessions. L59
// measured /config unreadable over ftp, scp and sftp for a class holding
// `clear network trace view view-configuration`, with or without the deny,
// where break-glass read it (tests/lab/results/L59-files-juniper_*.md). The
// hierarchy's
// others stay off it: tftp-server serves files with no login, and
// service-deployment, outbound-https, grpc-tunnel, webapi, flow-tap-dtcp,
// jeb, http, netproxy, reverse, resource-monitor, bbe-stats-service and
// extensible-subscriber-services either run a management session or were
// not read closely enough to say they do not.
var entryServices = []string{"netconf", "rest", "xnm-clear-text", "xnm-ssl", "outbound-ssh", "ssh", "telnet",
	"database-replication", "dhcp", "dhcp-local-server", "dns", "dynamic-dns", "finger", "ftp", "static-subscribers",
	"subscriber-management", "subscriber-management-helper"}

// serviceNames are the plain names a finding gives the services port49
// knows, each with its configuration word where the name alone would not
// find it. A service with none is named by its word.
var serviceNames = map[string]string{
	"netconf":           "NETCONF",
	"rest":              "REST",
	"ssh":               "SSH",
	"telnet":            "Telnet",
	"web-management":    "J-Web (`web-management`)",
	"extension-service": "JET (`extension-service`)",
	"xnm-ssh":           "the XML API over SSH (`xnm-ssh`)",
	"xnm-ssl":           "the XML API over TLS (`xnm-ssl`)",
	"xnm-clear-text":    "the XML API in clear text (`xnm-clear-text`)",
	"outbound-ssh":      "Outbound SSH (`outbound-ssh`)",
}

// shortNames are how a finding names a service a second time, in its
// remedy, where serviceNames gives the word in parentheses.
var shortNames = map[string]string{
	"web-management": "J-Web", "extension-service": "JET", "xnm-ssh": "the XML API over SSH",
	"xnm-ssl": "the XML API over TLS", "xnm-clear-text": "the XML API in clear text", "outbound-ssh": "Outbound SSH",
}

// plainWord is a configuration word a finding may quote: a keyword's
// letters, digits and dashes. A value, or a word with anything else in it,
// is never quoted, so a finding prints nothing of the line beyond the
// service's name (the line itself is printed redacted beside it).
var plainWord = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)

// serviceName is w's plain name, and its name a second time, for a finding.
func serviceName(w word) (name, again string) {
	if w.value || !plainWord.MatchString(w.text) {
		return "the service on this line", "it"
	}
	k := strings.ToLower(w.text)
	if n, ok := serviceNames[k]; ok {
		if s, ok := shortNames[k]; ok {
			return n, s
		}
		return n, n
	}
	return "`" + w.text + "`", "`" + w.text + "`"
}

// upper is s with its first letter in upper case, for a sentence's start.
func upper(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	return string(unicode.ToUpper(r)) + s[n:]
}

// offSays is the remedy for a service that must go: the operator checks
// their own way in first, since the service may be it. A deactivated
// service's `set` line is printed too, and an activate turns it back on.
func offSays(again string) string {
	return " Check that you can manage the device over SSH, then turn " + again + " off by deleting it: a " +
		"deactivated service still counts."
}

// closedByTheEntryDeny are the services a set that sends the entry deny
// passes and set 1.1.0 does not: the lab measured the deny closing each
// (entryServices).
var closedByTheEntryDeny = []string{"netconf", "rest", "xnm-clear-text", "xnm-ssl", "outbound-ssh"}

// servicesSays is a finding under a set that sends no entry deny (set 1.1.0):
// only SSH and Telnet may be on. L12 measured that a command deny does not
// bind a NETCONF RPC, while the login class's permissions do
// (tests/lab/results/L12-netconf-juniper_*.md); any other service's reach is
// unmeasured.
func servicesSays(svc word) string {
	name, again := serviceName(svc)
	why := "port49 hasn't confirmed that its restrictions apply there, so a restricted user might get around them."
	if svc.keyword("netconf") {
		why = "port49's command denies don't apply there, so a restricted user can run what a deny should have " +
			"stopped, within their login class's permissions."
	}
	says := upper(name) + " is turned on. " + why + offSays(again) + " With the platform set this policy uses, only " +
		"SSH and Telnet may be on."
	if slices.ContainsFunc(closedByTheEntryDeny, svc.keyword) {
		// The command carries no backticks: the output redactor reads a
		// quoted span's words and hides the version (RedactQuoted).
		says += " To keep " + again + " on, move the policy to a newer platform set, where port49 closes it for " +
			"users whose command denies it would get around. On a workstation with the policy, port49 platform " +
			"upgrade --policy FILE --inventory FILE --to " + DefaultSet + " shows what changes. --write changes only the " +
			"policy file: review and deploy the policy, because the device is covered only after that. If a platforms: block sets rpc_entry_denies to [], take that out too."
	}
	return says
}

// optionSays is a finding for a statement under SSH or Telnet that is not
// one of its known options. Only the option goes: the service may be the
// operator's own way in.
func optionSays(svc, option word) string {
	name, _ := serviceName(svc)
	opt := "the " + name + " option on this line"
	if !option.value && plainWord.MatchString(option.text) {
		opt = name + " option `" + option.text + "`"
	}
	return upper(opt) + " is on. port49 allows only the " + name + " options it knows keep a session on the command " +
		"line, and this isn't one, so a restricted user might get around port49's restrictions through it. Delete " +
		"that option and leave " + name + " on, after checking that no login you need depends on it."
}

// entrySays is a finding under a set that sends the entry deny for a service
// no lab run measured it closing (rpcPastEntryDeny; decision 44 ruling 6).
func entrySays(svc word) string {
	name, again := serviceName(svc)
	return upper(name) + " is turned on. port49 hasn't confirmed that its restrictions apply over " + again +
		", so a restricted user might get around them there." + offSays(again)
}

// wordSays is a finding for a line outside `system services` that holds a
// service's word. Only the word was matched, and it may be a name the
// operator chose, a firewall filter's or a user's, so the finding says what
// each case needs and claims neither.
func wordSays(w word) string {
	k := strings.ToLower(w.text)
	name := serviceNames[k]
	if s, ok := shortNames[k]; ok {
		name = s
	}
	return "This line contains the word `" + k + "`, which can turn on " + name + ". port49 hasn't confirmed that " +
		"its restrictions apply there, so a restricted user might get around them. If this line turns " + name +
		" on, check that you can manage the device over SSH, then delete it. If it is only a name you chose, rename " +
		"it everywhere the configuration uses it: check-config can't tell the two apart."
}

// unlistedSays is a finding under a set that sends the entry deny for a
// service entryServices does not list (decision 44 ruling 6).
func unlistedSays(svc word) string {
	name, _ := serviceName(svc)
	return upper(name) + " is turned on, and port49 doesn't know whether its restrictions apply over it, so a " +
		"restricted user might get around them there." + offSays("it") + " If it carries no logins or management " +
		"sessions, open a port49 issue to add it to the allowed list."
}

// capitalized reports whether w is a word of allowed in capitals: the check
// compares exactly, as Junos prints it, so it fails closed on one.
func capitalized(w word, allowed []string) bool {
	return !w.value && !slices.Contains(allowed, w.text) && slices.ContainsFunc(allowed, w.keyword)
}

// editedSays is a finding for an allowed word spelled in capitals, which
// Junos never prints. The service itself is allowed, so the remedy is a new
// capture.
func editedSays(w word) string {
	return "This line spells `" + strings.ToLower(w.text) + "` as `" + w.text + "`. Junos never prints it with " +
		"capitals, so this capture was edited, and check-config can't rely on it. Leave the service as it is and " +
		"capture the configuration again with `" + ConfigCapture + "`."
}

// CheckServices reads a device's configuration, as ConfigCapture prints it,
// where RPCServicesChecked(d), a statement under a logical system, tenant or
// routing instance included, in any order (a service there is judged as at the
// top level). Under a set whose d sends no entry deny (set 1.1.0) every
// statement that enables a management service but the CLI's is a finding,
// since a deny does not bind the RPCs it serves. Under one that does (set
// 1.2.0) the `junoscript` deny closes NETCONF for the session that carries
// it, so a statement under `system services` is a finding where its service
// is not on entryServices, and the services no lab cell measured the deny
// closing are findings wherever their word appears (rpcPastEntryDeny;
// decision 44 ruling 6). It
// is an error where the input is not in that form, since then a service could
// be missed: a line that is not a set, deactivate or protect statement, a
// terminal's prompt or a ## line; a `set groups` line, or `apply-groups` as a
// word at any level, which the inherited capture never prints, so a group's
// services were not expanded where they land (groupSign; decision 44 ruling
// 7); a line it cannot split into words; or a capture without the top-level
// `set version` line a whole display set prints, since a capture of a subtree
// leaves every service outside it unread. An error names the line by number
// and quotes nothing from it. A capture cut off before its end cannot be told
// from a whole one in set form, since display set closes with no last line. A
// deactivate or protect enables nothing, and a service under one is still a
// finding, since an activate turns it on. Where d is not checked it reads
// nothing.
func CheckServices(d Dialect, config []byte) ([]ConfigFinding, error) {
	if !RPCServicesChecked(d) {
		return nil, nil
	}
	var findings []ConfigFinding
	var formErr error
	version := false
	refuse := func(n int, why string) {
		formErr = fmt.Errorf("line %d %s. Capture the configuration again with `%s`", n, why, ConfigCapture)
	}
	err := eachLine(config, func(n int, line string) {
		if formErr != nil {
			return
		}
		if !plainLine(line) {
			refuse(n, "has a character a set-form line never has (a control character, an unusual space or line "+
				"break, or bytes that aren't UTF-8), so check-config can't read it safely and might miss a service")
			return
		}
		trimmed := strings.Trim(line, " \t")
		if trimmed == "" || strings.HasPrefix(trimmed, "##") || prompt.MatchString(trimmed) {
			return
		}
		words, ok := statementWords(trimmed)
		if !ok {
			refuse(n, "has a quote that doesn't open or close where a word does, so check-config can't tell its "+
				"words apart and might miss a service")
			return
		}
		switch {
		case words[0].value || words[0].text != "set" && words[0].text != "deactivate" && words[0].text != "protect":
			refuse(n, "isn't a set, deactivate or protect statement, so this isn't the set-form capture "+
				"check-config reads, and it might miss a service")
			return
		case groupSign(trimmed):
			refuse(n, notInheritedWhy)
			return
		case words[0].text != "set":
			return // an inactive or protected statement enables nothing
		}
		if len(words) == 3 && words[1].keyword("version") && !words[2].value {
			version = true
		}
		path := words[1:]
		for len(path) > 2 && (path[0].keyword("logical-systems") || path[0].keyword("tenants") ||
			path[0].keyword("routing-instances")) {
			path = path[2:]
		}
		entry := !NetconfForbidden(d)
		underServices := len(path) >= 3 && path[0].keyword("system") && path[1].keyword("services")
		offList, badOption := false, false
		// edited is the allowed word the line spells in capitals, if any.
		var edited *word
		if underServices {
			if entry {
				offList = path[2].value || !slices.Contains(entryServices, path[2].text)
				if capitalized(path[2], entryServices) {
					edited = &path[2]
				}
			} else {
				options, ok := cliServices[path[2].text]
				offList = path[2].value || !ok
				badOption = !offList && len(path) >= 4 && (path[3].value || !slices.Contains(options, path[3].text))
				if capitalized(path[2], []string{"ssh", "telnet"}) {
					edited = &path[2]
				} else if badOption && capitalized(path[3], options) {
					edited = &path[3]
				}
			}
		}
		anywhere := rpcAnywhere
		if entry {
			anywhere = rpcPastEntryDeny
		}
		i := slices.IndexFunc(words, func(w word) bool { return slices.ContainsFunc(anywhere, w.keyword) })
		var says string
		switch {
		case edited != nil:
			says = editedSays(*edited)
		case entry && underServices && slices.ContainsFunc(anywhere, path[2].keyword):
			says = entrySays(path[2])
		case entry && offList:
			says = unlistedSays(path[2])
		case offList:
			says = servicesSays(path[2])
		case badOption:
			says = optionSays(path[2], path[3])
		case i >= 0:
			says = wordSays(words[i])
		default:
			return
		}
		findings = append(findings, ConfigFinding{Line: n, Text: joinWords(trimmed), Says: says})
	})
	if err != nil {
		return nil, err
	}
	if formErr != nil {
		return nil, formErr
	}
	if !version {
		return nil, errors.New("the capture has no top-level `set version` line, which every full display set " +
			"has, so it looks like only part of the configuration, and a service in the missing part would go " +
			"unchecked. Capture the whole configuration with `" + ConfigCapture + "`")
	}
	return findings, nil
}

// word is one word of a set statement: its text, unquoted, and whether it is
// a value — a quoted string that holds whitespace or nothing, such as a
// description — which is never a keyword.
type word struct {
	text  string
	value bool
}

// keyword reports whether w is the keyword k, in any case: Junos prints a
// keyword bare and lower-case, and a hand-edited capture that quotes or
// capitalizes one still names it.
func (w word) keyword(k string) bool { return !w.value && strings.EqualFold(w.text, k) }

// plainLine reports whether line holds only what a line of display set
// does: valid UTF-8 whose only whitespace and control characters are spaces
// and tabs, and no invisible formatting character. A vertical tab, a form
// feed, NEL or a Unicode line or paragraph separator would end one statement
// and start another within one line eachLine reads, and a zero-width
// character would hide a keyword inside a word (task 13a review I2).
func plainLine(line string) bool {
	if !utf8.ValidString(line) {
		return false
	}
	for _, r := range line {
		if r != ' ' && r != '\t' && (unicode.IsSpace(r) || unicode.IsControl(r) || unicode.In(r, unicode.Cf,
			unicode.Zl, unicode.Zp)) {
			return false
		}
	}
	return true
}

// separator reports whether r separates the words of a plainLine.
func separator(r rune) bool { return r == ' ' || r == '\t' }

// statementWords splits a plainLine into words, a quoted string, its
// \-escapes read, one word. It reports false where the line cannot be split
// with certainty — an unclosed quote, or a quote that opens or closes inside
// a word — since a keyword could then hide in a word the check misreads.
func statementWords(line string) ([]word, bool) {
	var words []word
	for i := 0; i < len(line); {
		r, size := utf8.DecodeRuneInString(line[i:])
		switch {
		case separator(r):
			i += size
		case r == '"':
			var b strings.Builder
			j := i + 1
			for ; j < len(line) && line[j] != '"'; j++ {
				if line[j] == '\\' {
					j++
					if j == len(line) {
						return nil, false
					}
				}
				b.WriteByte(line[j])
			}
			if j == len(line) {
				return nil, false
			}
			j++
			if next, _ := utf8.DecodeRuneInString(line[j:]); j < len(line) && !separator(next) {
				return nil, false
			}
			text := b.String()
			words = append(words, word{text: text, value: text == "" || strings.IndexFunc(text, separator) >= 0})
			i = j
		default:
			j := i
			for j < len(line) {
				r, size := utf8.DecodeRuneInString(line[j:])
				if separator(r) {
					break
				}
				if r == '"' {
					return nil, false
				}
				j += size
			}
			words = append(words, word{text: line[i:j]})
			i = j
		}
	}
	return words, len(words) > 0
}

// joinWords is line with each run of whitespace read as one space, as a
// finding quotes it.
func joinWords(line string) string { return strings.Join(strings.Fields(line), " ") }
