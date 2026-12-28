//go:build lab

package lab

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/internal/testpki"
	"github.com/blanketfish/port49/tests/lab/labcreds"
)

// L49 (policy engine spec §15): Oxidized as the day-one consumer of minted
// tokens. The claim is the row's text, word for word (a unit test holds the
// two equal).
const l49Claim = "Oxidized as the day-one consumer of minted tokens (plan 8): the commands each model (`eos`, `nxos`, " +
	"`ios`, `junos`) sends at login and during a backup, as port49 receives them; whether Oxidized reads a node's " +
	"username and password from its CSV source at each `/reload` and uses them at the node's next run " +
	"(`/node/next/<node>`); with a token past its TTL, how many authentications one node's run costs and what " +
	"Oxidized records; that no token appears in Oxidized's log at its default level; and that a backup made with a " +
	"minted token holds the device's configuration, the decision log naming the workload's principal."

const (
	// oxidizedBuild is what `oxidized --version` says of the pinned image; the
	// run asks the container and uses this only when it cannot.
	oxidizedBuild = "0.37.0-101-g65125713"
	// receiptIdleTTL is phase B's receipt window (the default is 15m).
	receiptIdleTTL = "2m"
)

// staleRunExcerpt is the lines of an Oxidized log that name what happened to a
// run: the exception class and message, and the crashfile line. Each is cut to
// 220 characters, and the excerpt is refused (empty, with an error) when it
// holds a registered secret or a compact JWS. Nothing else of the log is
// quoted.
func staleRunExcerpt(log string, secrets []string) (string, error) {
	var kept []string
	for _, ln := range strings.Split(log, "\n") {
		for _, m := range []string{"Errno::", "Net::SSH", "crashfile", " raised "} {
			if strings.Contains(ln, m) {
				// scrub the whole line, then cut it: a token across the cut
				// would leave its prefix
				if err := stepLeak(ln, secrets); err != nil {
					return "", err
				}
				kept = append(kept, oneLineMax(strings.TrimSpace(ln), 220))
				break
			}
		}
	}
	return strings.Join(kept, "\n"), nil
}

// oxidizedHostRoot is the host path of Oxidized's ROOT (config.rb:7:
// OXIDIZED_HOME, else ~/.config/oxidized), read from the overlay's environment
// and volumes so the two cannot drift. local is the stack's c.local. An error
// when ROOT is not a mount of ${PORT49_COMPOSE_LOCAL}.
func oxidizedHostRoot(overlay []byte, local string) (string, error) {
	var f struct {
		Services map[string]struct {
			Environment map[string]string `yaml:"environment"`
			Volumes     []string          `yaml:"volumes"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(overlay, &f); err != nil {
		return "", err
	}
	svc, ok := f.Services["oxidized"]
	if !ok {
		return "", errors.New("the overlay has no oxidized service")
	}
	rootDir := svc.Environment["OXIDIZED_HOME"]
	if rootDir == "" {
		if svc.Environment["HOME"] == "" {
			return "", errors.New("the overlay sets neither OXIDIZED_HOME nor HOME")
		}
		rootDir = svc.Environment["HOME"] + "/.config/oxidized"
	}
	const prefix = "${PORT49_COMPOSE_LOCAL}/"
	for _, v := range svc.Volumes {
		parts := strings.Split(v, ":")
		if len(parts) >= 2 && parts[1] == rootDir && strings.HasPrefix(parts[0], prefix) {
			return filepath.Join(local, strings.TrimPrefix(parts[0], prefix)), nil
		}
	}
	return "", fmt.Errorf("Oxidized's root %s is not a mount of ${PORT49_COMPOSE_LOCAL} in the overlay", rootDir)
}

// crashfilesSince are the node crashfiles under root whose mtime is at or
// after since. Oxidized names a crashfile by the device address, so a second
// failure overwrites the first: the name says nothing of when it was written.
func crashfilesSince(root string, since time.Time) []string {
	ents, err := os.ReadDir(filepath.Join(root, "crashes"))
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range ents {
		if !e.Type().IsRegular() {
			continue
		}
		if fi, err := e.Info(); err == nil && !fi.ModTime().Before(since) {
			names = append(names, e.Name())
		}
	}
	return names
}

// oxidizedDownWhy is why Oxidized is not serving after a run, or "" when its
// REST API answers (restErr nil). A process-crash file alone, with the API
// answering, is not down.
func oxidizedDownWhy(crashFile bool, restErr error) string {
	if restErr == nil {
		return ""
	}
	if crashFile {
		return "Oxidized's REST API does not answer and the process-crash file exists: the process crashed"
	}
	return "Oxidized's REST API does not answer (" + oneLineMax(restErr.Error(), 120) + ")"
}

// scrubWrapperSaid is the wrapper's stderr, or a line saying it was withheld
// because it holds a registered secret or a compact JWS.
func scrubWrapperSaid(said string, secrets []string) string {
	if err := stepLeak(said, secrets); err != nil {
		return "(withheld: " + err.Error() + ")"
	}
	return said
}

var offeredShape = regexp.MustCompile(`Permission denied \(([a-z,-]+)\)`)

// offeredMethods reads the authentication methods an sshd lists from the
// client's refusal of `none`: "Permission denied (publickey,...)".
func offeredMethods(stderr string) (string, bool) {
	m := offeredShape.FindStringSubmatch(stderr)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// deviceOffers asks the device's sshd which methods it lists, by trying `none`
// (the server refuses it locally; no TACACS+ authentication is attempted).
func (r *l49Run) deviceOffers() (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "ssh", "-o", "BatchMode=yes", "-o", "PreferredAuthentications=none",
		"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=15",
		"-o", "LogLevel=ERROR", "probe@"+r.l.p.addr, "true").CombinedOutput()
	return offeredMethods(string(out))
}

// authMethodsLine is phase A's note line about the example's auth_methods. It
// states what the example sets and what this device's sshd listed when asked;
// the EOS finding is cited only in the EOS note.
func authMethodsLine(platform, offered string, ok bool) string {
	s := "The example's `config` sets `auth_methods` with `keyboard-interactive` (which Oxidized's default list " +
		"`none`, `publickey`, `password` lacks) for the `eos` model alone, under `models: eos: vars`."
	if platform == "arista_eos" {
		s += " It is there for Arista EOS, which does not offer `password` (tests/lab/results/L4-error-arista_eos.md); net-ssh " +
			"skips a method the server does not list, so without it Oxidized never sends the token."
	}
	if ok {
		return s + " This device's sshd listed, for `none`: `" + offered + "`."
	}
	return s + " This device's sshd methods could not be read."
}

// authorizationLine is the note line for a run that produced no
// authorize_command record, which is a measurement: "" when n > 0. Junos
// sends no per-command TACACS+ authorization (its rules are sent at login),
// and the line says only what was seen.
func authorizationLine(platform string, n int) string {
	if n > 0 {
		return ""
	}
	return "The device sent no per-command authorization for Oxidized's commands (no authorize_command record)."
}

// processCrashed is whether ROOT/crash exists: the single file cli.rb writes
// when the whole Oxidized process crashes.
func processCrashed(root string) bool {
	fi, err := os.Stat(filepath.Join(root, "crash"))
	return err == nil && fi.Mode().IsRegular()
}

// crashfiles are the names of the node crashfiles Oxidized wrote under its
// ROOT (node.rb writes one per failed node to ROOT/crashes, named by the
// device address; config.rb:48).
func crashfiles(root string) []string {
	ents, err := os.ReadDir(filepath.Join(root, "crashes"))
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range ents {
		if e.Type().IsRegular() {
			names = append(names, e.Name())
		}
	}
	return names
}

// logSince is what Oxidized's followed output files hold past the offsets
// (fileSize before the step).
func logSince(c *composeStack, outOff, errOff int64) string {
	var b strings.Builder
	for _, f := range []struct {
		name string
		off  int64
	}{{"oxidized.out", outOff}, {"oxidized.err", errOff}} {
		raw, err := os.ReadFile(filepath.Join(c.dir, f.name))
		if err != nil || int64(len(raw)) <= f.off {
			continue
		}
		b.Write(raw[f.off:])
		b.WriteByte('\n')
	}
	return b.String()
}

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

// l49ResultName is the stem of a platform's note and evidence.
func l49ResultName(platform string) string { return "L49-oxidized-" + platform }

// withReceiptIdleTTL adds the top-level receipt_idle_ttl key to the stack's
// port49d.yaml (phase B needs a spent token's receipt to lapse in minutes).
func withReceiptIdleTTL(files map[string]string, ttl string) error {
	b, ok := files["port49d.yaml"]
	if !ok {
		return fmt.Errorf("the stack has no port49d.yaml")
	}
	if strings.Contains(b, "receipt_idle_ttl:") {
		return fmt.Errorf("port49d.yaml already sets receipt_idle_ttl")
	}
	if !strings.HasSuffix(b, "\n") {
		b += "\n"
	}
	files["port49d.yaml"] = b + "receipt_idle_ttl: " + ttl + "\n"
	return nil
}

// recordsFor are the decision-log records whose session names username.
func recordsFor(recs []map[string]any, username string) []map[string]any {
	var out []map[string]any
	for _, r := range recs {
		if str(sub(r, "session"), "username") == username {
			out = append(out, r)
		}
	}
	return out
}

// redeemSummary counts the redeem records, in all and by "verdict/reason".
func redeemSummary(recs []map[string]any) (int, map[string]int) {
	by := map[string]int{}
	n := 0
	for _, r := range recs {
		if str(r, "event") != "redeem" {
			continue
		}
		n++
		by[str(r, "verdict")+"/"+str(r, "reason")]++
	}
	return n, by
}

// mintPrincipals are the principals of the mint records, in order, once each.
func mintPrincipals(recs []map[string]any) []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range recs {
		if p := str(r, "principal"); str(r, "event") == "mint" && p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// commandVerdict is one authorize_command record: what was asked, what the
// daemon decided and why.
type commandVerdict struct {
	Command string `json:"command"`
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
}

// commandVerdicts are username's authorize_command records, in order.
func commandVerdicts(recs []map[string]any, username string) []commandVerdict {
	var out []commandVerdict
	for _, r := range recs {
		if str(r, "event") != "authorize_command" || str(sub(r, "session"), "username") != username {
			continue
		}
		out = append(out, commandVerdict{strings.Join(strs(sub(r, "request"), "vector"), " "), str(r, "verdict"), str(r, "reason")})
	}
	return out
}

// deniedCommands are the commands with a verdict other than permit, once each.
func deniedCommands(vs []commandVerdict) []string {
	var out []string
	seen := map[string]bool{}
	for _, v := range vs {
		if v.Verdict != "permit" && !seen[v.Command] {
			seen[v.Command] = true
			out = append(out, v.Command)
		}
	}
	return out
}

// hostnameLine is the first line of a device configuration that sets the
// hostname (`hostname x`, or Junos's `host-name x;`), trimmed; "" for none.
func hostnameLine(cfg string) string {
	for _, ln := range strings.Split(cfg, "\n") {
		if t := strings.TrimSpace(ln); strings.HasPrefix(t, "hostname ") || strings.HasPrefix(t, "host-name ") {
			return t
		}
	}
	return ""
}

// knownBlocks are the words a configuration of the lab's platforms starts a top-level line or block with. Only these
// are ever named in a note or a message; any other first word (the text of a banner, a value) is counted and not
// printed.
var knownBlocks = map[string]bool{
	// Junos
	"version": true, "system": true, "chassis": true, "interfaces": true, "snmp": true, "forwarding-options": true,
	"routing-options": true, "protocols": true, "policy-options": true, "security": true, "firewall": true, "services": true,
	"groups": true, "apply-groups": true, "class-of-service": true, "event-options": true, "vlans": true, "access": true,
	"routing-instances": true, "switch-options": true, "ethernet-switching-options": true, "applications": true,
	"schedulers": true, "accounting-options": true, "bridge-domains": true, "multi-chassis": true, "poe": true,
	// Arista EOS, Cisco NX-OS and IOS XE
	"hostname": true, "interface": true, "aaa": true, "username": true, "ip": true, "ipv6": true, "router": true, "vrf": true,
	"line": true, "logging": true, "snmp-server": true, "ntp": true, "spanning-tree": true, "vlan": true, "management": true,
	"tacacs-server": true, "radius-server": true, "enable": true, "boot": true, "service": true, "clock": true,
	"transceiver": true, "end": true, "no": true, "feature": true, "banner": true, "role": true, "control-plane": true,
	"mpls": true, "monitor": true, "errdisable": true, "platform": true, "event-handler": true, "daemon": true, "cdp": true,
	"lldp": true, "license": true, "boot-start-marker": true, "boot-end-marker": true, "ssh": true, "crypto": true,
	"multilink": true, "archive": true, "redundancy": true, "tacacs": true, "password": true, "mac": true, "terminal": true,
}

// backupBlocks are the known top-level words of a configuration, sorted and once each: the first word of every line
// that starts in column 0 (`system {` and `interfaces {` on Junos, `interface Ethernet1` and `aaa ...` on Arista and
// Cisco). Comments, closing braces and blank lines are not words. other counts the lines that start with a word not in
// knownBlocks; those words are never returned.
func backupBlocks(cfg string) (known []string, other int) {
	seen := map[string]bool{}
	for _, ln := range strings.Split(strings.ReplaceAll(cfg, "\r", ""), "\n") {
		if ln == "" || ln[0] == ' ' || ln[0] == '\t' || strings.ContainsRune("#!}{/", rune(ln[0])) {
			continue
		}
		w := strings.Fields(ln)
		if len(w) == 0 {
			continue
		}
		if knownBlocks[w[0]] {
			seen[w[0]] = true
		} else {
			other++
		}
	}
	return slices.Sorted(maps.Keys(seen)), other
}

// missingBlocks are the known words in base that cfg lacks.
func missingBlocks(base []string, cfg string) []string {
	have, _ := backupBlocks(cfg)
	var out []string
	for _, b := range base {
		if !slices.Contains(have, b) {
			out = append(out, b)
		}
	}
	return out
}

// configLines are the lines of a configuration that carry a setting, each as the path of blocks above it and its text,
// joined by a NUL: the key that two backups of one device are compared by. Blank lines, comments (`#`, `##`, `!`, `/*`,
// which is where the timestamps of Junos and IOS XE are) and the closing braces are left out. Junos is read by its
// braces, Arista and Cisco by their indentation.
func configLines(cfg string) []string {
	var out []string
	for _, st := range configStatements(cfg) {
		out = append(out, st.Key)
	}
	return out
}

// statement is one line of configLines with where it sits in the configuration: Idx is the index of its line among the lines of
// the text, after the carriage returns are taken out.
type statement struct {
	Idx int
	Key string
}

func configStatements(cfg string) []statement {
	type numbered struct {
		idx int
		ln  string
	}
	var lines []numbered
	for i, ln := range strings.Split(strings.ReplaceAll(cfg, "\r", ""), "\n") {
		if strings.TrimSpace(ln) != "" {
			lines = append(lines, numbered{i, ln})
		}
	}
	braces := isBraceFormat(cfg)
	type level struct {
		indent int
		text   string
	}
	var stack []level
	var out []statement
	pathOf := func() string {
		var p []string
		for _, l := range stack {
			p = append(p, l.text)
		}
		return strings.Join(p, "\x1f")
	}
	for _, nl := range lines {
		ln := nl.ln
		t := withoutSecretMark(ln)
		if t == "" {
			continue
		}
		if strings.ContainsRune("#!*", rune(t[0])) || strings.HasPrefix(t, "/*") ||
			strings.HasPrefix(t, "Building configuration") || strings.HasPrefix(t, "Current configuration") {
			continue
		}
		if braces {
			switch {
			case strings.HasPrefix(t, "}"):
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			case strings.HasSuffix(t, "{"):
				out = append(out, statement{nl.idx, pathOf() + "\x00" + t})
				stack = append(stack, level{0, strings.TrimSpace(strings.TrimSuffix(t, "{"))})
			default:
				out = append(out, statement{nl.idx, pathOf() + "\x00" + t})
			}
			continue
		}
		indent := len(ln) - len(strings.TrimLeft(ln, " \t"))
		for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}
		out = append(out, statement{nl.idx, pathOf() + "\x00" + t})
		stack = append(stack, level{indent, t})
	}
	return out
}

// underAccountingServer reports a path with `tacplus` and then `server` in it: `system accounting destination tacplus
// server ADDRESS`, whose secret is the accounting key.
func underAccountingServer(path string) bool {
	parts := strings.Split(path, "\x1f")
	for i := 0; i+1 < len(parts); i++ {
		if parts[i] == "tacplus" && (parts[i+1] == "server" || strings.HasPrefix(parts[i+1], "server ")) {
			return true
		}
	}
	return false
}

// isMasked reports a value that Junos replaced for this reader: `/* SECRET-DATA */` in its place. A line that ends in
// `## SECRET-DATA` is not masked: Junos writes that after every secret, with the value in front of it when the reader may
// see it.
func isMasked(text string) bool { return strings.Contains(text, "/* SECRET-DATA */") }

// withoutSecretMark is a line without the `## SECRET-DATA` that Junos puts after a secret: the comment is no difference
// between two backups.
func withoutSecretMark(text string) string {
	return strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(text), "## SECRET-DATA"))
}

// maskedKey names the statement of a masked line: its path and its first word, which is what both backups share.
func maskedKey(line string) string {
	path, text, _ := strings.Cut(line, "\x00")
	f, _, _ := strings.Cut(strings.TrimSpace(text), " ")
	return path + "\x00" + f
}

// isBraceFormat reports a Junos configuration: a line that ends in `{` and a line that is only `}`. A line that ends in
// `{` alone (a banner, a regular expression) does not make an Arista or Cisco configuration one.
func isBraceFormat(cfg string) bool {
	open, closed := false, false
	for _, ln := range strings.Split(strings.ReplaceAll(cfg, "\r", ""), "\n") {
		t := strings.TrimSpace(ln)
		open = open || strings.HasSuffix(t, "{")
		closed = closed || t == "}"
	}
	return open && closed
}

// oneLineSecret is Junos's `ADDRESS secret "...";` on one line.
var oneLineSecret = regexp.MustCompile(`^\S+\s+secret\s`)

// isTacacsSecret reports whether a line of configLines is the secret of a TACACS+ server: `secret` under a Junos
// `tacplus-server`, a `key` under an IOS XE or NX-OS `tacacs server`, or the `key` of a `tacacs-server` line.
func isTacacsSecret(line string) bool {
	path, text, _ := strings.Cut(line, "\x00")
	under := func(prefix string) bool {
		for _, p := range strings.Split(path, "\x1f") {
			if p == prefix || strings.HasPrefix(p, prefix+" ") {
				return true
			}
		}
		return false
	}
	switch {
	case (strings.HasPrefix(text, "secret ") || oneLineSecret.MatchString(text)) && (under("tacplus-server") || underAccountingServer(path)):
		return true
	case strings.HasPrefix(text, "key ") && (under("tacacs server") || under("tacacs-server host")):
		return true
	case strings.HasPrefix(text, "tacacs-server key "):
		return true
	case strings.HasPrefix(text, "tacacs-server host ") && strings.Contains(text, " key "):
		return true
	}
	return false
}

// missingLines compares two backups of one device line by line: how many lines base has that got lacks (a line that is
// in base twice and in got once is missing once), how many of them are the secret of a TACACS+ server, and how many
// lines of got hold a value that the device masked for this reader (`/* SECRET-DATA */` or `## SECRET-DATA`). A masked
// statement is compared by its path and first word only, in both backups: its value is not what the comparison is
// about, and a statement that is really gone still counts as missing. The known top-level words of the blocks the other
// missing lines are in are returned; other counts the missing lines whose block is not in knownBlocks. No line, path or
// value is returned.
func missingLines(base, got string) (missing, secrets, masked int, blocks []string, other int) {
	baseLines, gotLines := configLines(base), configLines(got)
	maskedKeys := map[string]bool{}
	for _, l := range append(slices.Clone(baseLines), gotLines...) {
		if _, text, _ := strings.Cut(l, "\x00"); isMasked(text) {
			maskedKeys[maskedKey(l)] = true
		}
	}
	mark := func(l string) string {
		if k := maskedKey(l); maskedKeys[k] {
			return k + " <masked>"
		}
		return l
	}
	have := map[string]int{}
	for _, l := range gotLines {
		if _, text, _ := strings.Cut(l, "\x00"); isMasked(text) {
			masked++
		}
		have[mark(l)]++
	}
	seen := map[string]bool{}
	for _, l := range baseLines {
		if m := mark(l); have[m] > 0 {
			have[m]--
			continue
		}
		missing++
		if isTacacsSecret(l) {
			secrets++
			continue
		}
		path, text, _ := strings.Cut(l, "\x00")
		top, _, _ := strings.Cut(path, "\x1f")
		if top == "" {
			top = text
		}
		if f := strings.Fields(top); len(f) > 0 && knownBlocks[f[0]] {
			seen[f[0]] = true
		} else {
			other++
		}
	}
	return missing, secrets, masked, slices.Sorted(maps.Keys(seen)), other
}

// accessDenied is how many times Junos wrote ACCESS-DENIED in a configuration: it keeps the name of a section whose
// content the login class may not read and writes that in its place (L26c, L68). A whole backup has none.
func accessDenied(cfg string) int { return strings.Count(cfg, "ACCESS-DENIED") }

// shorterByMoreThan reports whether got is more than percent percent smaller than base.
func shorterByMoreThan(base, got, percent int) bool { return base > 0 && got*100 < base*(100-percent) }

// startupFault is a setup fault in Oxidized's startup run, which logs in with
// the setup run's live token: a run that did not end, or one that put no
// authentication to port49d (Oxidized never offered the device the token).
// Either is INVALID; a run port49d heard from is measured, whatever its status.
func startupFault(status string, ended bool, redeems int) error {
	if !ended {
		return fmt.Errorf("Oxidized's startup run did not end (status %q) (INVALID, not a measured no)", status)
	}
	if redeems == 0 {
		return fmt.Errorf("Oxidized's startup run ended with status %q and no authentication reached port49d: Oxidized "+
			"never logged in to the device (INVALID, not a measured no)", status)
	}
	return nil
}

// wrapperFault is a wrapper run that did not mint and queue the node: its
// phase has nothing to measure, so it is INVALID, never a failed cell.
func wrapperFault(code int, said string) error {
	if code == 0 {
		return nil
	}
	return fmt.Errorf("port49-oxidized-run exited %d (INVALID, not a measured no): %s", code, oneLineMax(said, 400))
}

// endedWord says whether a run ended, for a note.
func endedWord(ended bool, within time.Duration) string {
	if ended {
		return "ended"
	}
	return "did not end within " + within.String()
}

// wantsEvents is a wait condition: every event has a record whose session
// names username.
func wantsEvents(username string, events ...string) func([]map[string]any) bool {
	return func(recs []map[string]any) bool {
		mine := recordsFor(recs, username)
		for _, ev := range events {
			found := false
			for _, r := range mine {
				if str(r, "event") == ev {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
		return true
	}
}

const (
	// settleQuiet and settleBound: a log is read once the wanted records are
	// in and it has been quiet this long, and in any case after the bound.
	settleQuiet = 5 * time.Second
	settleBound = 60 * time.Second
)

// settleRecordsFn polls read until want holds and the record count has not
// changed for quiet, or bound passes. ok is whether want held.
func settleRecordsFn(read func() []map[string]any, want func([]map[string]any) bool, quiet, bound time.Duration) ([]map[string]any, bool) {
	deadline := time.Now().Add(bound)
	poll := min(max(quiet/4, 10*time.Millisecond), 500*time.Millisecond)
	last, lastChange := -1, time.Now()
	for {
		recs := read()
		if len(recs) != last {
			last, lastChange = len(recs), time.Now()
		}
		met := want(recs)
		if met && time.Since(lastChange) >= quiet {
			return recs, true
		}
		if !time.Now().Before(deadline) {
			return recs, met
		}
		time.Sleep(poll)
	}
}

// settleRecords reads port49d's decision log from off (see settleRecordsFn).
func (l *lab) settleRecords(off int64, want func([]map[string]any) bool) ([]map[string]any, bool) {
	return settleRecordsFn(func() []map[string]any { return l.recordsSince(off) }, want, settleQuiet, settleBound)
}

// parseMintedLogin is the user and token of the first line of a
// `workload token --format tsv` output (node, ?, platform, user, token).
func parseMintedLogin(tsv string) (user, token string, err error) {
	for _, ln := range strings.Split(tsv, "\n") {
		if f := strings.Split(ln, "\t"); len(f) >= 5 && f[3] != "" && f[4] != "" {
			return f[3], f[4], nil
		}
	}
	return "", "", fmt.Errorf("the output holds no line with a user and a token")
}

// ---------------------------------------------------------------------------
// Oxidized's REST API, beyond Task 13's
// ---------------------------------------------------------------------------

// nextRequest is `PUT /node/next/<node>` with the wrapper's body, `{}`:
// oxidized-web parses the body as JSON and answers an empty one 500.
func nextRequest(node string) (*http.Request, error) {
	req, err := http.NewRequest(http.MethodPut, oxidizedREST+"/node/next/"+node+"?format=json", strings.NewReader("{}"))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return req, nil
}

// putNext is `PUT /node/next/<node>`: queue the node for its next run, as the
// wrapper does, but without a new mint.
func (o *oxidized) putNext(node string) (int, error) {
	req, err := nextRequest(node)
	if err != nil {
		return 0, err
	}
	resp, err := o.http.Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

// awaitRun waits for a run of node that ended at or after since (second
// resolution, as Oxidized writes it), and returns its status. ended is false
// when none did within the time, with the status last seen.
func (o *oxidized) awaitRun(node string, since time.Time, within time.Duration) (status string, ended bool) {
	deadline := time.Now().Add(within)
	for {
		if st, end, err := o.nodeStatus(node); err == nil && st != "" {
			status = st
			if !end.Before(since.Truncate(time.Second)) {
				return st, true
			}
		}
		if time.Now().After(deadline) {
			return status, false
		}
		time.Sleep(3 * time.Second)
	}
}

// ---------------------------------------------------------------------------
// The phases
// ---------------------------------------------------------------------------

// l49Run is one platform's TestL49Oxidized: the observation and evidence
// built by the phases, which each run on their own stack.
type l49Run struct {
	t       *testing.T
	l       *lab
	obs     strings.Builder
	ev      stepEvidence
	secrets []string // every token minted and the workload's key material, never printed
	logs    []string // phase D's findings, one line per stack
	version string
	startup string // the last stack's startup run, for the note
	edit    *oxidizedEdit
	// blocks, baseBytes: the known top-level words and the size of phase A's backup of this device. nil and 0: phase A
	// had no whole backup to compare with, and phase C is then INVALID.
	blocks     []string
	baseBytes  int
	baseCfg    string // phase A's backup, kept in memory for the line comparison and never printed
	baseOther  int    // lines of phase A's backup that start with a word outside knownBlocks
	baseDenied int
}

func (r *l49Run) say(format string, a ...any) { fmt.Fprintf(&r.obs, format+"\n", a...) }

// startStack brings the compose stack and Oxidized up. router.db holds live
// tokens, so it is removed when the stack is gone (this cleanup runs after the
// stack's own).
func (r *l49Run) startStack(t *testing.T, restricted bool, phase string) *oxidized {
	t.Helper()
	rdb := filepath.Join(root, "tests", "lab", "logs", composeDirName(r.l.p.name, phase), "local", "oxidized", "router.db")
	t.Cleanup(func() {
		_ = os.Remove(rdb)
		_ = os.Remove(rdb + ".lock")
	})
	o := startOxidized(t, r.l, restricted, phase, r.edit)
	if raw, err := os.ReadFile(filepath.Join(o.workload, testpki.WorkloadKey)); err == nil {
		o.secrets = append(o.secrets, keySecrets(raw)...)
	}
	o.awaitNode(r.l.p.node, 3*time.Minute)
	if r.version == "" {
		build := oxidizedBuild
		if out, err := o.c.run("--profile", "oxidized", "exec", "-T", "oxidized", "oxidized", "--version"); err == nil {
			if line, _, _ := strings.Cut(strings.TrimSpace(out), "\n"); line != "" && stepLeak(line, nil) == nil {
				build = oneLineMax(line, 80)
			}
		}
		r.version = fmt.Sprintf("%s (`%s`), Oxidized %s (image `%s`, %s)", r.l.p.version, r.l.p.image, build, oxidizedImage,
			imageID(oxidizedImage))
	}
	// Oxidized runs the node once at start, with the setup run's token. Let that
	// finish, so what a phase measures is its own run. Whether it succeeded is
	// recorded; whether it reached port49d at all is the setup's check. The
	// stack's decision log is new with the stack, so it is read from its start.
	st, ended := o.awaitRun(r.l.p.node, time.Time{}, 5*time.Minute)
	recs, _ := r.l.settleRecords(0, wantsEvents(oxidizedUser, "redeem"))
	n, by := redeemSummary(recordsFor(recs, oxidizedUser))
	if err := startupFault(st, ended, n); err != nil {
		t.Fatalf("%v\nOxidized's last output:\n%s", err, o.startupTail())
	}
	r.startup = fmt.Sprintf("Oxidized's own startup run (with the setup run's token, before this phase's mark) %s, status `%s`; "+
		"authentications at port49d: %d (%s).", endedWord(ended, 5*time.Minute), st, n, describeCounts(by))
	return o
}

// finish records the stack's tokens as secrets and checks Oxidized's log for
// them (phase D). The log stays on disk; a note quotes none of it here (phase B
// quotes a leak-checked excerpt of the stale run's class-and-message lines).
func (r *l49Run) finish(o *oxidized, stack string) {
	r.secrets = append(r.secrets, o.secrets...)
	out, err := o.c.run("--profile", "oxidized", "logs", "--no-color", "oxidized")
	if err != nil {
		r.logs = append(r.logs, fmt.Sprintf("%s: `docker compose logs` FAILED (%s); not checked.", stack, oneLineMax(err.Error(), 200)))
		return
	}
	if lerr := stepLeak(out, r.secrets); lerr != nil {
		r.logs = append(r.logs, fmt.Sprintf("%s: FAILED, Oxidized's log (%d bytes) holds a secret: %v. It stays on disk, unquoted.",
			stack, len(out), lerr))
		return
	}
	r.logs = append(r.logs, fmt.Sprintf("%s: Oxidized's log (%d bytes, default level) holds none of the %d tokens minted so far and no "+
		"compact JWS.", stack, len(out), len(r.secrets)))
}

// mintLogin is a login of the workload's own on the node, from a fresh token.
func (o *oxidized) mintLogin(t *testing.T, node, purpose string) (user, token string, err error) {
	out := filepath.Join(t.TempDir(), "login.tsv")
	cmd := exec.Command(filepath.Join(o.repo, "bin", "port49"), "workload", "token", "--broker", brokerPublished,
		"--broker-ca", filepath.Join(o.c.local, "broker", testpki.LabCA), "--cert", filepath.Join(o.workload, testpki.WorkloadCert),
		"--key", filepath.Join(o.workload, testpki.WorkloadKey), "--ttl", "5m", "--purpose", purpose, "--format", "tsv",
		"--out", out, node)
	var errb bytes.Buffer
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		return "", "", fmt.Errorf("%v: %s", err, oneLineMax(errb.String(), 400))
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		return "", "", err
	}
	o.secrets = append(o.secrets, routerDBSecrets(string(raw))...)
	return parseMintedLogin(string(raw))
}

// deviceHostname is the hostname line of the device's own configuration, read
// through a login with a token the workload mints for itself (the compose
// stack has no seeded logins, and port49d refuses the breakglass account on
// vEOS, N9Kv and IOS-XE). The role is `**`, so any command goes. It is taken
// before a phase's mark: its authentications are not the phase's. A device
// whose line cannot be read is t.Fatal (INVALID); the node's name is never
// stood in for it.
func (r *l49Run) deviceHostname(t *testing.T, o *oxidized) string {
	t.Helper()
	user, token, err := o.mintLogin(t, r.l.p.node, "hostname for L49")
	if err != nil {
		t.Fatalf("minting a login to read the hostname (INVALID, not a measured no): %v", err)
	}
	show := "show running-config"
	if strings.HasPrefix(r.l.p.name, "juniper") {
		show = "show configuration"
	}
	outs, err := r.l.loginWithin(user, token, 60*time.Second, show)
	if err != nil || len(outs) == 0 {
		t.Fatalf("reading the device's configuration for its hostname (INVALID, not a measured no): %v", err)
	}
	h := hostnameLine(outs[0])
	if h == "" {
		t.Fatalf("the device's %q output has no hostname line (INVALID, not a measured no)", show)
	}
	return h
}

func (r *l49Run) phaseA(t *testing.T) {
	o := r.startStack(t, false, "a")
	node := r.l.p.node
	// The hostname login's own records (its redeem and commands) are let land
	// before phase A's mark, so they are not counted as the phase's.
	pre := r.l.mark()
	hostname := r.deviceHostname(t, o)
	// Only the redeem is waited for: a device may send no per-command
	// authorization (Junos), and the quiet period takes one that is late.
	if _, ok := r.l.settleRecords(pre, wantsEvents(oxidizedUser, "redeem")); !ok {
		t.Fatalf("the hostname login's redeem did not reach the decision log within %s (INVALID, not a measured no)", settleBound)
	}
	mark, boff := r.l.mark(), fileSize(o.c.brokerLog)
	start := time.Now()
	if err := wrapperFault(o.runWrapper("15m")); err != nil {
		t.Fatalf("phase A: %v", err)
	}
	r.say("- **A. What Oxidized sends** (role `**`, `port49-oxidized-run` with `PORT49_TTL=15m`; Oxidized runs with `vars: {remove_secret: false}`, which the harness sets, because the example ships `true` and A to C compare whole backups; phase E runs the example as it ships):")
	offered, offeredOK := r.deviceOffers()
	r.say("  - %s", authMethodsLine(r.l.p.name, offered, offeredOK))
	r.ev.add("a_ssh_methods", map[string]any{"offered_for_none": offered, "read": offeredOK})
	r.say("  - %s", r.startup)
	status, ended := o.awaitRun(node, start, 5*time.Minute)
	recs, settled := r.l.settleRecords(mark, wantsEvents(oxidizedUser, "redeem"))
	// The mint is in the broker's log, not port49d's.
	brecs := waitRecordsOf(o.c.brokerLog, boff, 30*time.Second, func(rs []map[string]any) bool { return len(mintPrincipals(rs)) > 0 })
	mine := recordsFor(recs, oxidizedUser)
	cmds := oxidizedCommands(recs, oxidizedUser, "")
	n, by := redeemSummary(mine)
	principals := mintPrincipals(brecs)
	r.say("  - The run %s with status `%s`; the wrapper exited 0.", endedWord(ended, 5*time.Minute), status)
	if !settled {
		r.say("  - Only %d port49d records for `%s` arrived within %s: no redeem among them.",
			len(mine), oxidizedUser, settleBound)
	}
	if line := authorizationLine(r.l.p.name, len(oxidizedCommands(recs, oxidizedUser, ""))); line != "" {
		r.say("  - %s", line)
	}
	r.say("  - Commands port49 received from `%s`, in order, once each (%d): `%s`.", oxidizedUser, len(cmds), strings.Join(cmds, "`, `"))
	r.say("  - Authentications (redeem records) for the run: %d (%s).", n, describeCounts(by))
	if len(principals) == 0 {
		r.say("  - No mint record reached the broker's log within 30s.")
	} else {
		r.say("  - The mint record's principal: `%s` (the workload's ID: %s).", strings.Join(principals, "`, `"),
			yesNo(len(principals) == 1 && principals[0] == l48ID))
	}
	var cfg string
	if status != "success" {
		// fetchConfig is the latest stored backup, which may be an earlier run's.
		r.say("  - The run's status was `%s`, so `GET /node/fetch` (the latest stored backup) is not read as this run's.", status)
	} else if c, cerr := o.fetchConfig(node); cerr != nil {
		r.say("  - The backup: `GET /node/fetch` FAILED: %s", oneLineMax(cerr.Error(), 200))
	} else {
		cfg = c
		if hasOxidizedMark(cfg) {
			t.Errorf("phase A: the backup holds a mark of Oxidized although the harness set remove_secret to false: the setting is not as the note says")
		}
		r.baseDenied = accessDenied(cfg)
		if r.baseDenied == 0 {
			r.blocks, r.baseOther = backupBlocks(cfg)
			r.baseBytes = len(cfg)
			r.baseCfg = cfg
		} else {
			r.say("  - Phase A's backup holds ACCESS-DENIED %d times: it is no backup to compare phase C's with.", r.baseDenied)
		}
		r.say("  - The backup holds the device's own line `%s`: %s; it is %d bytes (over 1 KiB: %s).", hostname,
			yesNo(strings.Contains(cfg, hostname)), len(cfg), yesNo(len(cfg) > 1024))
	}
	r.ev.add("a_what_oxidized_sends", map[string]any{"status": status, "ended": ended, "commands": cmds, "redeem_count": n,
		"redeem_by_verdict_reason": by, "mint_principals": principals, "config_bytes": len(cfg), "hostname_checked": hostname,
		"settled": settled, "startup_run": r.startup, "command_verdicts": commandVerdicts(recs, oxidizedUser)})
	r.finish(o, "A")
}

func (r *l49Run) phasesBC(t *testing.T) {
	o := r.startStack(t, true, "bc")
	node := r.l.p.node

	// B. A stale token.
	r.say("- **B. A stale token** (the example's role; `receipt_idle_ttl: %s` in this stack's `port49d.yaml`, so a spent token's "+
		"receipt lapses in minutes; the default is 15m):", receiptIdleTTL)
	r.say("  - %s", r.startup)
	start := time.Now()
	if err := wrapperFault(o.runWrapper("60s")); err != nil {
		t.Fatalf("phase B: %v", err)
	}
	status, ended := o.awaitRun(node, start, 5*time.Minute)
	r.say("  - A 60s token: the run %s with status `%s`.", endedWord(ended, 5*time.Minute), status)
	time.Sleep(3 * time.Minute) // past the token's 60s and the receipt's 2m
	markB := r.l.mark()
	outOff, errOff := fileSize(filepath.Join(o.c.dir, "oxidized.out")), fileSize(filepath.Join(o.c.dir, "oxidized.err"))
	overlay, oerr := os.ReadFile(filepath.Join(root, "tests", "lab", "compose", "oxidized.yaml"))
	if oerr != nil {
		t.Fatal(oerr)
	}
	oxRoot, oerr := oxidizedHostRoot(overlay, o.c.local)
	if oerr != nil {
		t.Fatalf("phase B: %v (INVALID)", oerr)
	}
	putAt := time.Now()
	putCode, perr := o.putNext(node)
	if perr != nil || putCode != http.StatusOK {
		t.Fatalf("phase B: `PUT /node/next/%s` answered %d (%v) (INVALID, not a measured no)", node, putCode, perr)
	}
	staleStatus, staleEnded := o.awaitRun(node, putAt, 3*time.Minute)
	bRecs, bSettled := r.l.settleRecords(markB, wantsEvents(oxidizedUser, "redeem"))
	n, by := redeemSummary(recordsFor(bRecs, oxidizedUser))
	r.say("  - 3m later, `PUT /node/next/%s` with no new mint: the run %s; Oxidized's status `%s` (a success would be `success`).",
		node, endedWord(staleEnded, 3*time.Minute), staleStatus)
	r.say("  - Authentications that one stale run cost: %d redeem records for `%s` between the mark taken just before the "+
		"`PUT` and the settle after it (%s); no other run was started in that span.", n, oxidizedUser, describeCounts(by))
	if !bSettled {
		r.say("  - No redeem record for `%s` arrived within %s of the run's end.", oxidizedUser, settleBound)
	}
	// What Oxidized's own log says of the stale run: the class and message only,
	// leak-checked against every token so far. net-ssh's keyboard-interactive
	// asks a tty for a second password when the first is refused, so the
	// expected class is Errno::ENOTTY, not AuthenticationFailed.
	excerpt, xerr := staleRunExcerpt(logSince(o.c, outOff, errOff), append(append([]string{}, r.secrets...), o.secrets...))
	switch {
	case xerr != nil:
		r.say("  - Oxidized's log for the stale run is withheld: %v. It stays on disk, unquoted.", xerr)
	case excerpt == "":
		r.say("  - Oxidized's log for the stale run holds no exception or crashfile line.")
	default:
		r.say("  - Oxidized's log for the stale run (class and message lines only):")
		for _, ln := range strings.Split(excerpt, "\n") {
			r.say("    - `%s`", ln)
		}
	}
	// A crashfile is named by the device address, so a later failure overwrites
	// an earlier one: the stale run wrote one when a file's mtime is at or after
	// the PUT.
	crashAll, crashStale := crashfiles(oxRoot), crashfilesSince(oxRoot, putAt)
	processCrash := processCrashed(oxRoot)
	r.say("  - Node crashfiles in Oxidized's `crashes` directory: %d written by the stale run (modified at or after the `PUT`), "+
		"%d in all; the process-crash file `crash` exists: %s.", len(crashStale), len(crashAll), yesNo(processCrash))
	stale := map[string]any{"first_status": status, "stale_status": staleStatus, "stale_run_ended": staleEnded,
		"stale_redeem_count": n, "stale_redeem_by_verdict_reason": by, "receipt_idle_ttl": receiptIdleTTL,
		"oxidized_log_excerpt": excerpt, "crashfile_written_by_stale_run": len(crashStale) > 0, "crashfiles_total": len(crashAll),
		"process_crash_file": processCrash}
	// Oxidized itself gone after the stale token is a finding, not a setup
	// fault: it is recorded, and the rest of the phase cannot run.
	if why := oxidizedDownWhy(processCrash, o.awaitREST(20*time.Second)); why != "" {
		r.say("  - After the stale run: %s. The wrapper-again run and phase C were not run.", why)
		stale["oxidized_down"] = why
		r.ev.add("b_stale_token", stale)
		r.say("- **C. The example's role**: not run, Oxidized was down after phase B's stale run.")
		r.finish(o, "B")
		return
	}
	restart := time.Now()
	if err := wrapperFault(o.runWrapper("60s")); err != nil {
		t.Fatalf("phase B, the wrapper again: %v", err)
	}
	reStatus, reEnded := o.awaitRun(node, restart, 5*time.Minute)
	r.say("  - The wrapper again with a new 60s token (wrapper exit 0): the run %s with status `%s`; Oxidized read the new "+
		"credential at `/reload`: %s.", endedWord(reEnded, 5*time.Minute), reStatus, yesNo(reEnded && reStatus == "success"))
	stale["again_wrapper_exit"], stale["again_status"], stale["again_ended"] = 0, reStatus, reEnded
	r.ev.add("b_stale_token", stale)

	// C. The example's role.
	markC := r.l.mark()
	startC := time.Now()
	if err := wrapperFault(o.runWrapper("15m")); err != nil {
		t.Fatalf("phase C: %v", err)
	}
	r.say("- **C. The example's role** (`examples/oxidized/policy.yaml`, the same stack):")
	cStatus, cEnded := o.awaitRun(node, startC, 5*time.Minute)
	cRecs, cSettled := r.l.settleRecords(markC, wantsEvents(oxidizedUser, "redeem"))
	rows := commandVerdicts(cRecs, oxidizedUser)
	denied := deniedCommands(rows)
	r.say("  - The run %s with status `%s`; %d authorize_command records, %d denied.",
		endedWord(cEnded, 5*time.Minute), cStatus, len(rows), len(denied))
	if !cSettled {
		r.say("  - No redeem record for `%s` arrived within %s of the run's end.", oxidizedUser, settleBound)
	}
	if line := authorizationLine(r.l.p.name, len(rows)); line != "" {
		r.say("  - %s", line)
	} else if len(denied) == 0 {
		r.say("  - Every command was permitted.")
	} else {
		r.say("  - The snippet lacks: `%s`.", strings.Join(denied, "`, `"))
	}
	// A backup that ran is not a backup that holds the device's configuration: a role that is refused the command that
	// prints it can still end `success`, and Junos keeps the name of a section it refuses and writes ACCESS-DENIED in
	// its place. So phase C's backup is read as a whole: no ACCESS-DENIED, a hostname line, every known top-level word
	// of phase A's backup of the same device and not more than 10% smaller than it. Only names from knownBlocks, counts
	// and sizes are said, never content. Without a whole phase A backup there is nothing to compare with, and the phase is
	// INVALID. Where the run did not end `success`, nobody looked, and the evidence says so.
	var heldC map[string]secretCount // phase C's count, nil when its backup was not read
	var cBackup string               // phase C's backup, in memory for phase E and never printed
	cEv := map[string]any{"status": cStatus, "ended": cEnded, "command_verdicts": rows, "denied": denied, "backup_checked": false}
	if cStatus == "success" {
		cfg, cerr := o.fetchConfig(node)
		if cerr != nil {
			t.Fatalf("phase C: `GET /node/fetch` failed: %s (INVALID, not a measured no)", oneLineMax(cerr.Error(), 200))
		}
		if r.blocks == nil {
			t.Fatalf("phase C: phase A left no whole backup of this device (ACCESS-DENIED %d times in it, or none read), so phase C's "+
				"has nothing to be compared with (INVALID, not a measured yes)", r.baseDenied)
		}
		have, other := backupBlocks(cfg)
		denied := accessDenied(cfg)
		hasConfig := hostnameLine(cfg) != ""
		missing := missingBlocks(r.blocks, cfg)
		short := shorterByMoreThan(r.baseBytes, len(cfg), 10)
		r.say("  - The backup holds a hostname line (`hostname` or `host-name`): %s; ACCESS-DENIED in it: %d times; it is %d bytes, "+
			"phase A's was %d.", yesNo(hasConfig), denied, len(cfg), r.baseBytes)
		if len(missing) > 0 {
			r.say("  - Top-level words of phase A's backup that this one lacks: `%s`.", strings.Join(missing, "`, `"))
		} else {
			r.say("  - Every known top-level word of phase A's backup (%d) is in this one.", len(r.blocks))
		}
		// A platform whose words are missing from knownBlocks shows here as many lines that were not compared.
		r.say("  - %d lines of this backup start with a word that is not in the list of known top-level words, and %d of phase A's: "+
			"those lines were counted and not compared.", other, r.baseOther)
		cEv["backup_checked"], cEv["blocks_compared"] = true, true
		cEv["backup_has_hostname_line"], cEv["backup_bytes"], cEv["phase_a_bytes"] = hasConfig, len(cfg), r.baseBytes
		cEv["backup_access_denied"], cEv["backup_blocks_missing"], cEv["backup_blocks_other_lines"] = denied, missing, other
		cEv["phase_a_blocks_other_lines"] = r.baseOther
		cEv["backup_blocks"] = have
		// Line by line, each line with the blocks above it: what phase A's backup has and this one lacks. The note and the
		// evidence get the two numbers. On Junos only the secret of a TACACS+ server may be missing (the device writes
		// it for a reader who has the right, L68); another line fails the phase and names only its top-level block.
		lost, secrets, masked, lostBlocks, lostOther := missingLines(r.baseCfg, cfg)
		r.say("  - Lines of phase A's backup that this one lacks: %d, of them the secret of a TACACS+ server: %d. Lines whose value "+
			"the device masked in this backup: %d (a configuration restored from it lacks those values).", lost, secrets, masked)
		cEv["lines_missing"], cEv["lines_missing_secret"], cEv["lines_masked"] = lost, secrets, masked
		// What secrets the backup itself holds, by kind, and which kinds the lab's device has at all.
		held := secretCounts(cfg)
		heldC, cBackup = held, cfg
		if hasOxidizedMark(cfg) {
			t.Errorf("phase C: the backup holds a mark of Oxidized although the harness set remove_secret to false: the setting is not as the note says")
		}
		r.say("  - Secrets in this backup, by kind: %s.", secretsSentence(held))
		r.say("  - %s", secretFormsSentence())
		cEv["secrets_by_kind"] = secretsEvidence(held)
		if kinds, kerr := r.labConfigKinds(); kerr != nil {
			r.say("  - The kinds of secret in the lab device's own startup config were not read (%s), so a 0 above is not known to "+
				"mean \"left out\".", oneLineMax(kerr.Error(), 120))
		} else {
			rootNote := ""
			if strings.HasPrefix(r.l.p.name, "juniper") {
				rootNote = " (the device also has a root password that the file does not hold)"
			}
			r.say("  - The lab's startup config has a value of these kinds: %s%s. It has none of the others; the device may have more.",
				kindsSentence(kinds), rootNote)
			cEv["lab_config_kinds"] = kinds
		}
		junos := strings.HasPrefix(r.l.p.name, "juniper")
		if lost > secrets && junos {
			t.Errorf("phase C: the backup lacks %d lines of phase A's that are not a TACACS+ secret, in the blocks: %s (%d in a block "+
				"that is not in the list; content not printed)", lost-secrets, strings.Join(lostBlocks, ", "), lostOther)
		}
		switch {
		case denied > 0:
			t.Errorf("phase C: the backup holds ACCESS-DENIED %d times: the example's role is refused part of the configuration on %s "+
				"(content not printed)", denied, r.l.p.name)
		case !hasConfig:
			t.Errorf("phase C: the run ended `success` and the backup has no hostname line: the example's role does not reach the "+
				"device's configuration on %s (%d bytes; content not printed)", r.l.p.name, len(cfg))
		case len(missing) > 0:
			t.Errorf("phase C: the backup lacks top-level words that phase A's has on %s: %s (content not printed)",
				r.l.p.name, strings.Join(missing, ", "))
		case short:
			t.Errorf("phase C: the backup is %d bytes and phase A's %d, more than 10%% smaller, on %s (content not printed)",
				len(cfg), r.baseBytes, r.l.p.name)
		}
	}
	r.ev.add("c_example_role", cEv)
	r.phaseE(t, o, heldC, cBackup)
	r.finish(o, "B and C")
}

// phaseE is phase C's stack with the example's own `vars: {remove_secret: true}` (phases A to C ran with it false, set by the harness): one more backup, and the same count of
// secrets by kind. Oxidized's config is changed in the running stack and only Oxidized is restarted. It records what
// Oxidized leaves in and fails on nothing of that; a backup that did not run or came back empty is INVALID.
func (r *l49Run) phaseE(t *testing.T, o *oxidized, heldC map[string]secretCount, cBackup string) {
	t.Helper()
	node := r.l.p.node
	cfgPath := filepath.Join(o.dir, "config")
	example, err := os.ReadFile(filepath.Join(o.repo, "examples", "oxidized", "config"))
	if err != nil {
		t.Fatalf("phase E: %v (INVALID)", err)
	}
	// the example as it ships, with only the lab's REST port changed
	shipped, err := harnessOxidizedConfig(string(example), true)
	if err != nil {
		t.Fatalf("phase E: %v (INVALID)", err)
	}
	if err := os.WriteFile(cfgPath, []byte(shipped), 0o600); err != nil {
		t.Fatalf("phase E: %v (INVALID)", err)
	}
	restarted := time.Now()
	if out, err := o.c.run("--profile", "oxidized", "restart", "oxidized"); err != nil {
		t.Fatalf("phase E: restarting Oxidized: %v\n%s (INVALID)", err, tailOf(out, 500))
	}
	if err := o.awaitREST(3 * time.Minute); err != nil {
		t.Fatalf("phase E: Oxidized's REST API never answered after the restart: %v (INVALID)", err)
	}
	// Oxidized runs the node once at its start, with the token of phase C's run; let that end before this phase's own.
	o.awaitRun(node, restarted, 5*time.Minute)
	start := time.Now()
	if err := wrapperFault(o.runWrapper("15m")); err != nil {
		t.Fatalf("phase E: %v (INVALID)", err)
	}
	status, ended := o.awaitRun(node, start, 5*time.Minute)
	r.say("- **E. Oxidized's `remove_secret: true`** (the same stack and role as C; only Oxidized restarted, with `examples/oxidized/config` as it ships: `vars: {remove_secret: true}`. Phases A to C ran with `remove_secret: false`, which the harness sets, so that their backups are whole):")
	r.say("  - The run %s with status `%s`.", endedWord(ended, 5*time.Minute), status)
	if !ended || status != "success" {
		t.Fatalf("phase E: the backup did not run (status %q, ended %v) (INVALID, not a measured result)", status, ended)
	}
	cfg, cerr := o.fetchConfig(node)
	if cerr != nil {
		t.Fatalf("phase E: `GET /node/fetch` failed: %s (INVALID)", oneLineMax(cerr.Error(), 200))
	}
	if strings.TrimSpace(cfg) == "" {
		t.Fatal("phase E: the backup came back empty (INVALID)")
	}
	held := secretCounts(cfg)
	r.say("  - The backup is %d bytes. Secrets in it, by kind (the forms counted are those of phase C): %s.", len(cfg), secretsSentence(held))
	same := cBackup != "" && cBackup == cfg
	switch {
	case cBackup == "":
		r.say("  - Phase C's backup was not read, so whether this one differs from it is not known.")
	case same:
		r.say("  - This backup is the same as phase C's.")
	default:
		r.say("  - This backup differs from phase C's.")
	}
	if heldC != nil && settingDidNotAct(r.l.p.name, heldC, held) {
		t.Fatalf("phase E: phase C held a value of a kind that remove_secret should hide on %s, and no such kind has fewer values now: "+
			"the setting did not act, or this backup is not a new one (INVALID)", r.l.p.name)
	}
	still := kindsWithValue(held)
	r.say("  - On %s, Oxidized left a value of these kinds in: %s.", r.l.p.name, kindsSentence(still))
	// Whether the setting took effect. What the backups show: a kind that had values in C and has fewer in E. What else is
	// known: the file the container reads holds the setting, and Oxidized was restarted after it was written.
	inFile, fileWord := false, "could not be read in the container"
	if out, gerr := o.c.run("--profile", "oxidized", "exec", "-T", "oxidized", "grep", "-c", "remove_secret: true",
		"/oxhome/.config/oxidized/config"); gerr == nil {
		inFile = strings.TrimSpace(out) == "1"
		fileWord = yesNo(inFile)
	}
	dropped := heldC != nil && secretsDropped(heldC, held)
	switch {
	case heldC == nil:
		r.say("  - Phase C's backup was not counted, so the two cannot be compared; that the setting took effect is not shown.")
	case dropped:
		r.say("  - A kind had fewer values in E than in C: the setting took effect.")
	default:
		r.say("  - No kind has fewer values in E than in C, so nothing in the backups shows that the setting took effect (not shown). "+
			"What is known: the config file Oxidized's container reads holds `remove_secret: true`: %s; Oxidized was restarted after it "+
			"was written.", fileWord)
	}
	r.ev.add("e_remove_secret", map[string]any{"status": status, "backup_bytes": len(cfg), "secrets_by_kind": secretsEvidence(held),
		"kinds_with_value": still, "phase_c_counted": heldC != nil, "fewer_values_than_c": dropped, "same_as_phase_c": same, "setting_in_config_file": inFile})
}

// TestL49Oxidized measures L49 (policy engine spec §15) on each selected
// platform: the compose stack with Oxidized on it. Its phases are a
// measurement whatever they find; a fault in the setup is t.Fatal, INVALID,
// and no note is written for a run that failed.
func TestL49Oxidized(t *testing.T) {
	eachPlatform(t, func(t *testing.T, l *lab) {
		stop := l.capture(t, "L49-oxidized")
		defer stop()
		r := &l49Run{t: t, l: l}
		// Each phase has its own stack: the configs are copied into the stack's
		// volumes once, at `up`, so a different role is a different start.
		t.Run("a_what_oxidized_sends", r.phaseA)
		if t.Failed() {
			return
		}
		t.Run("b_and_c_stale_token_and_example_role", r.phasesBC)
		if t.Failed() {
			return
		}
		r.say("- **D. No token in Oxidized's log** (`docker compose logs oxidized`, through the secrets check against every " +
			"token minted in A to C and the workload's key):")
		for _, ln := range r.logs {
			r.say("  - %s", ln)
		}
		r.write(t, l.captureLine(t))
	})
}

// write writes the platform's note and evidence, or fails the test when either
// would hold a token, a key or a compact JWS.
func (r *l49Run) write(t *testing.T, captureLine string) {
	t.Helper()
	r.writeNote(t, "L49", l49ResultName(r.l.p.name), l49Claim, captureLine)
}

// writeNote writes the row's note and evidence under name (see write).
func (r *l49Run) writeNote(t *testing.T, row, name, claim, captureLine string) {
	t.Helper()
	evPath := filepath.Join("tests", "lab", "evidence", name+".json")
	body, err := r.ev.encode(r.secrets)
	if err != nil {
		t.Fatal(err)
	}
	obs := "- **Device capture:** " + captureLine + "\n" + r.obs.String()
	note := workloadNote(row, r.l.p.name, claim, obs, evPath, runLine(), r.version)
	if lerr := stepLeak(note, r.secrets); lerr != nil {
		t.Fatalf("the note is not written: %v", lerr)
	}
	for _, d := range []string{"evidence", "results"} {
		if err := os.MkdirAll(filepath.Join(root, "tests", "lab", d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, evPath), body, 0o644); err != nil {
		t.Fatal(err)
	}
	notePath := filepath.Join(root, "tests", "lab", "results", name+".md")
	if err := os.WriteFile(notePath, []byte(labcreds.RedactNote(note)), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %s and %s", notePath, filepath.Join(root, evPath))
}

// ---------------------------------------------------------------------------
// L90: Oxidized's host-key handling against accept-new
// ---------------------------------------------------------------------------

// l90Claim is the row's text (a unit test holds the two equal).
const l90Claim = "Oxidized's SSH host-key handling against accept-new, on one EOS device. (a) `secure: true` with no `known_hosts` entry: what Oxidized does. (b) `secure: true` with a changed key: PASS iff refused. (c) `secure: true` after ruling 9's `ssh … accept-new … PreferredAuthentications=none … exit` line wrote the entry: PASS iff the backup runs. (d) Any Oxidized input or `vars` setting that maps to net-ssh's `verify_host_key: :accept_new`: PASS iff an unknown key is saved and a changed key refused."

// l90PrepopulateArgs are ssh's arguments for ruling 9's line against addr: it
// saves the host key at key exchange and sends no credential and no
// signature. -F /dev/null and UserKnownHostsFile keep the operator's own ssh
// configuration and known_hosts out of the run; the rest is ruling 9's.
func l90PrepopulateArgs(addr, knownHosts string) []string {
	return []string{"-F", "/dev/null", "-o", "UserKnownHostsFile=" + knownHosts,
		"-o", "StrictHostKeyChecking=accept-new", "-o", "BatchMode=yes", "-o", "PreferredAuthentications=none",
		"-o", "PubkeyAuthentication=no", "-o", "IdentityAgent=none", "-o", "IdentitiesOnly=yes",
		"-o", "ConnectTimeout=15", "--", addr, "exit"}
}

// swapHostKeys is a keyscan's output with every key replaced by newKey(type),
// for a device whose host key "changed". Comment lines are dropped.
func swapHostKeys(scan string, newKey func(typ string) (string, error)) (string, error) {
	var out strings.Builder
	for _, ln := range strings.Split(scan, "\n") {
		f := strings.Fields(ln)
		if len(f) < 3 || strings.HasPrefix(ln, "#") {
			continue
		}
		k, err := newKey(f[1])
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&out, "%s %s %s\n", f[0], f[1], k)
	}
	if out.Len() == 0 {
		return "", errors.New("the scan holds no host key")
	}
	return out.String(), nil
}

// sshKeygenKey makes a fresh host key of the OpenSSH type typ and returns its
// base64 public part.
func sshKeygenKey(dir, typ string) (string, error) {
	args := map[string][]string{
		"ssh-ed25519":         {"-t", "ed25519"},
		"ssh-rsa":             {"-t", "rsa", "-b", "2048"},
		"ecdsa-sha2-nistp256": {"-t", "ecdsa", "-b", "256"},
		"ecdsa-sha2-nistp384": {"-t", "ecdsa", "-b", "384"},
		"ecdsa-sha2-nistp521": {"-t", "ecdsa", "-b", "521"},
	}[typ]
	if args == nil {
		return "", fmt.Errorf("no key generator for host key type %q", typ)
	}
	path := filepath.Join(dir, strings.ReplaceAll(typ, "/", "_"))
	_ = os.Remove(path)
	_ = os.Remove(path + ".pub")
	if out, err := exec.Command("ssh-keygen", append(args, "-q", "-N", "", "-f", path)...).CombinedOutput(); err != nil {
		return "", fmt.Errorf("ssh-keygen %s: %v: %s", typ, err, oneLineMax(string(out), 200))
	}
	pub, err := os.ReadFile(path + ".pub")
	if err != nil {
		return "", err
	}
	f := strings.Fields(string(pub))
	if len(f) < 2 {
		return "", errors.New("ssh-keygen wrote no public key")
	}
	return f[1], nil
}

// l90Refused is whether a run was refused at the host key: it did not
// succeed and no authentication reached port49d (the token was never sent).
func l90Refused(status string, redeems int) bool { return status != "success" && redeems == 0 }

// l90Verdict is PASS or FAIL for a cell's condition.
func l90Verdict(ok bool) string {
	if ok {
		return "PASS"
	}
	return "FAIL"
}

// l90Cell is one run of Oxidized against the device, with known_hosts as the
// cell set it.
type l90Cell struct {
	Status        string `json:"status"`
	Ended         bool   `json:"ended"`
	Redeems       int    `json:"redeems"`
	Records       int    `json:"port49d_records"`
	KnownHostsBy  int    `json:"known_hosts_lines_before"`
	KnownHostsAft int    `json:"known_hosts_lines_after"`
	Excerpt       string `json:"oxidized_log_excerpt"`
}

func (c l90Cell) String() string {
	return fmt.Sprintf("the run %s with status `%s`; %d authentications reached port49d (%d port49d records in all); "+
		"`known_hosts` held %d key line(s) before and %d after", endedWord(c.Ended, 5*time.Minute), c.Status, c.Redeems,
		c.Records, c.KnownHostsBy, c.KnownHostsAft)
}

func keyLines(path string) int {
	raw, _ := os.ReadFile(path)
	n := 0
	for _, ln := range strings.Split(string(raw), "\n") {
		if t := strings.TrimSpace(ln); t != "" && !strings.HasPrefix(t, "#") {
			n++
		}
	}
	return n
}

// l90Run sets known_hosts to kh (in place, so the container's file mount
// follows), then mints, reloads and queues the node through the wrapper and
// reads what happened. A setup fault is t.Fatal (INVALID).
func (r *l49Run) l90Run(t *testing.T, o *oxidized, kh string) l90Cell {
	t.Helper()
	khPath := filepath.Join(o.dir, "known_hosts")
	if err := os.WriteFile(khPath, []byte(kh), 0o600); err != nil {
		t.Fatal(err)
	}
	before := keyLines(khPath)
	mark := r.l.mark()
	start := time.Now()
	if err := wrapperFault(o.runWrapper("15m")); err != nil {
		t.Fatalf("%v", err)
	}
	status, ended := o.awaitRun(r.l.p.node, start, 5*time.Minute)
	recs, _ := r.l.settleRecords(mark, func([]map[string]any) bool { return true })
	n, _ := redeemSummary(recordsFor(recs, oxidizedUser))
	logs, _ := o.c.run("--profile", "oxidized", "logs", "--no-color", "--since", start.UTC().Format(time.RFC3339Nano), "oxidized")
	excerpt, xerr := staleRunExcerpt(logs, append(append([]string{}, r.secrets...), o.secrets...))
	if xerr != nil {
		excerpt = "(withheld: " + xerr.Error() + ")"
	}
	c := l90Cell{Status: status, Ended: ended, Redeems: n, Records: len(recs), KnownHostsBy: before,
		KnownHostsAft: keyLines(khPath), Excerpt: excerpt}
	if !ended {
		t.Fatalf("Oxidized's run did not end within 5m (INVALID, not a measured no)")
	}
	return c
}

func (r *l49Run) l90Say(name string, c l90Cell) {
	r.say("  - %s.", c)
	if c.Excerpt != "" {
		r.say("  - Oxidized's log for that run (class and message lines only):")
		for _, ln := range strings.Split(c.Excerpt, "\n") {
			r.say("    - `%s`", ln)
		}
	}
	r.ev.add(name, c)
}

// execIn runs argv in the Oxidized container, output cut to max lines.
func (o *oxidized) execIn(max int, argv ...string) (string, error) {
	out, err := o.c.run(append([]string{"--profile", "oxidized", "exec", "-T", "oxidized"}, argv...)...)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) > max {
		lines = lines[:max]
	}
	return strings.Join(lines, "\n"), err
}

// TestL90 measures L90 (policy engine spec §15) on vEOS: Oxidized's SSH host
// key handling under `secure: true` (cells a, b, c) and whether any setting
// reaches net-ssh's accept_new (cell d). A fault in the setup is t.Fatal,
// INVALID; each cell's verdict is a measurement whatever it is.
func TestL90(t *testing.T) {
	eachPlatform(t, func(t *testing.T, l *lab) {
		if l.p.name != "arista_eos" {
			t.Skipf("L90 is measured on one EOS device, not %s", l.p.name)
		}
		stop := l.capture(t, "L90-oxidized")
		defer stop()
		r := &l49Run{t: t, l: l}
		o := r.startStack(t, false, "l90")
		addr := l.p.addr
		scan, err := o.keyscan(addr, 90*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		// The wrapper's own pre-population (examples/oxidized, README 7a) would fill the
		// file a cell leaves empty: it is given a decoy that already lists the device.
		o.wrapperKnownHosts = filepath.Join(t.TempDir(), "wrapper_known_hosts")
		if err := os.WriteFile(o.wrapperKnownHosts, []byte(scan), 0o600); err != nil {
			t.Fatal(err)
		}
		r.say("- **Oxidized** `oxidized --version`: %s; `examples/oxidized/config` with `secure: true`. `known_hosts` is the run's "+
			"temp home's, mounted read-only at Oxidized's `~/.ssh/known_hosts`; nothing of the operator's `~/.ssh` is read or written.",
			strings.TrimPrefix(r.version[strings.Index(r.version, "Oxidized "):], "Oxidized "))

		// (a) no entry.
		r.say("- **(a) `secure: true`, no `known_hosts` entry:**")
		a := r.l90Run(t, o, "")
		r.l90Say("a_no_entry", a)
		r.say("  - Refused at the host key (no token sent): %s.", yesNo(l90Refused(a.Status, a.Redeems)))

		// (b) a changed key.
		keyDir := t.TempDir()
		changed, err := swapHostKeys(scan, func(typ string) (string, error) { return sshKeygenKey(keyDir, typ) })
		if err != nil {
			t.Fatalf("making a changed key (INVALID): %v", err)
		}
		r.say("- **(b) `secure: true`, a changed key** (the device's address with a fresh public key of each type it offers):")
		b := r.l90Run(t, o, changed)
		r.l90Say("b_changed_key", b)
		bPass := l90Refused(b.Status, b.Redeems)
		r.say("  - **(b) %s**: PASS iff refused; refused: %s.", l90Verdict(bPass), yesNo(bPass))

		// (c) the entry ruling 9's line wrote.
		khPath := filepath.Join(o.dir, "known_hosts")
		if err := os.WriteFile(khPath, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		cMark := l.mark()
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		out, serr := exec.CommandContext(ctx, "ssh", l90PrepopulateArgs(addr, khPath)...).CombinedOutput()
		cancel()
		exit := 0
		var ee *exec.ExitError
		if errors.As(serr, &ee) {
			exit = ee.ExitCode()
		} else if serr != nil {
			t.Fatalf("running ssh (INVALID): %v", serr)
		}
		offered, _ := offeredMethods(string(out))
		wrote := keyLines(khPath)
		if wrote == 0 {
			t.Fatalf("ruling 9's line wrote no entry (ssh exit %d, %s) (INVALID, not a measured no)", exit, oneLineMax(string(out), 200))
		}
		hashed := false
		if raw, _ := os.ReadFile(khPath); strings.HasPrefix(strings.TrimSpace(string(raw)), "|1|") {
			hashed = true
		}
		cRecs, _ := l.settleRecords(cMark, func([]map[string]any) bool { return true })
		r.say("- **(c) `secure: true`, after ruling 9's line wrote the entry:**")
		r.say("  - The line: `ssh %s`. It exited %d (a refusal of `none` is expected: methods listed `%s`); it wrote %d key line(s) "+
			"to `known_hosts` (hostnames hashed: %s); %d port49d records arrived during it (no credential sent).",
			strings.Join(l90PrepopulateArgs("<address>", "<known_hosts>"), " "), exit, offered, wrote, yesNo(hashed), len(cRecs))
		c := r.l90Run(t, o, mustRead(t, khPath))
		r.l90Say("c_entry_from_openssh", c)
		cPass := c.Status == "success"
		r.say("  - **(c) %s**: PASS iff the backup runs; status `%s`.", l90Verdict(cPass), c.Status)
		r.ev.add("c_prepopulate", map[string]any{"ssh_exit": exit, "key_lines_written": wrote, "hashed": hashed,
			"port49d_records_during": len(cRecs), "methods_listed": offered})

		// (c2) the same line under an ssh_config that hashes known_hosts (the
		// Debian and Ubuntu default): OpenSSH writes |1|salt|hash instead of the address.
		if err := os.WriteFile(khPath, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		hargs := l90PrepopulateArgs(addr, khPath)
		hargs = append(hargs[:len(hargs)-3:len(hargs)-3], "-o", "HashKnownHosts=yes", "--", addr, "exit")
		hctx, hcancel := context.WithTimeout(context.Background(), 60*time.Second)
		_, _ = exec.CommandContext(hctx, "ssh", hargs...).CombinedOutput()
		hcancel()
		if keyLines(khPath) == 0 {
			t.Fatal("the hashing variant of ruling 9's line wrote no entry (INVALID, not a measured no)")
		}
		hraw := mustRead(t, khPath)
		r.say("- **(c2) the same line with `-o HashKnownHosts=yes`:**")
		hc := r.l90Run(t, o, hraw)
		r.say("  - The entry's host field is hashed (`|1|`): %s.", yesNo(strings.HasPrefix(strings.TrimSpace(hraw), "|1|")))
		r.l90Say("c2_hashed_entry", hc)
		r.say("  - **(c2) %s**: the backup runs with a hashed entry; status `%s`.", l90Verdict(hc.Status == "success"), hc.Status)

		// (c3) the wrapper's own sweep: it finds the address absent from the (empty) known_hosts
		// Oxidized reads, saves the key with its own line, mints again, and the backup runs. The
		// known_hosts is the run's, never the operator's ~/.ssh.
		decoy := o.wrapperKnownHosts
		o.wrapperKnownHosts = ""
		r.say("- **(c3) the wrapper itself sweeps an empty `known_hosts`** (`port49-oxidized-run` with `OXIDIZED_KNOWN_HOSTS` the file Oxidized reads):")
		c3 := r.l90Run(t, o, "")
		r.l90Say("c3_wrapper_sweep", c3)
		c3Pass := c3.Status == "success" && c3.KnownHostsAft > 0
		r.say("  - **(c3) %s**: PASS iff the wrapper saved the key (lines after: %d) and the backup runs; status `%s`.",
			l90Verdict(c3Pass), c3.KnownHostsAft, c3.Status)
		o.wrapperKnownHosts = decoy

		// (d) a setting for accept_new.
		r.say("- **(d) A setting that maps to net-ssh's `verify_host_key: :accept_new`:**")
		srcRoot := "/var/lib/gems/3.3.0/gems/oxidized-0.37.0/lib"
		src, _ := o.execIn(12, "grep", "-rn", "-e", "verify_host_key", "-e", "must_secure", srcRoot)
		acc, aerr := o.execIn(12, "grep", "-rniE", "accept[-_]new", srcRoot)
		nsrc, _ := o.execIn(12, "sh", "-c", "grep -n 'accept_new\\|:never\\|:always' $(gem contents net-ssh | grep 'lib/net/ssh.rb$')")
		r.say("  - Oxidized's source (`%s`, `lib/oxidized/input/sshbase.rb`) sets `verify_host_key` once, from the one boolean "+
			"`secure`: `must_secure? ? :always : :never`. Lines naming `verify_host_key` or `must_secure` under `lib`:", "0.37.0 gem in the image")
		for _, ln := range strings.Split(strings.ReplaceAll(src, srcRoot+"/", ""), "\n") {
			r.say("    - `%s`", oneLineMax(ln, 200))
		}
		accSaid := strings.ReplaceAll(acc, srcRoot+"/", "")
		if aerr != nil && accSaid == "" {
			accSaid = "no line"
		}
		r.say("  - Lines naming `accept_new` or `accept-new` anywhere under Oxidized's `lib`: %s.", oneLineMax(strings.ReplaceAll(accSaid, "\n", " | "), 400))
		r.say("  - net-ssh's own `ssh.rb` (documentation of `verify_host_key`): `%s`.", oneLineMax(strings.ReplaceAll(nsrc, "\n", " | "), 500))
		// Live: the only value Oxidized reads is a boolean; try the string.
		cfgPath := filepath.Join(o.dir, "config")
		cfg := mustRead(t, cfgPath)
		if !strings.Contains(cfg, "    secure: true\n") {
			t.Fatal("the config has no `    secure: true` line (INVALID)")
		}
		if err := os.WriteFile(cfgPath, []byte(strings.Replace(cfg, "    secure: true\n", "    secure: accept_new\n", 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		restart := time.Now()
		if out, err := o.c.run("--profile", "oxidized", "restart", "oxidized"); err != nil {
			t.Fatalf("restarting Oxidized (INVALID): %v\n%s", err, tailOf(out, 500))
		}
		if err := o.awaitREST(3 * time.Minute); err != nil {
			t.Fatalf("Oxidized's REST API never answered after the restart (INVALID): %v", err)
		}
		o.awaitRun(l.p.node, restart, 5*time.Minute) // its own startup run
		r.say("  - Tried: `input: ssh: secure: accept_new` in `config` (Oxidized restarted).")
		d1 := r.l90Run(t, o, "")
		r.say("  - Unknown key (empty `known_hosts`):")
		r.l90Say("d_unknown_key", d1)
		d2 := r.l90Run(t, o, changed)
		r.say("  - Changed key:")
		r.l90Say("d_changed_key", d2)
		dPass := d1.Status == "success" && d1.KnownHostsAft > 0 && l90Refused(d2.Status, d2.Redeems)
		r.say("  - **(d) %s**: PASS iff an unknown key is saved (saved: %s) and a changed key refused (refused: %s).",
			l90Verdict(dPass), yesNo(d1.KnownHostsAft > 0), yesNo(l90Refused(d2.Status, d2.Redeems)))
		r.ev.add("verdicts", map[string]string{"b": l90Verdict(bPass), "c": l90Verdict(cPass), "c3": l90Verdict(c3Pass), "d": l90Verdict(dPass)})
		r.finish(o, "L90")
		r.say("- **Logs:** %s", strings.Join(r.logs, " "))
		r.writeNote(t, "L90", "L90-oxidized-"+l.p.name, l90Claim, l.captureLine(t))
	})
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
