package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/agent"
	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/cmdhelp"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/engine"
	"github.com/blanketfish/port49/internal/keyset"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/internal/replay"
	"github.com/blanketfish/port49/internal/secretref"
)

// policyFiles are the two files every policy tool reads: the policy and the
// inventory it is checked against (spec §10, §12). The tools run offline, as
// CI runs them; they never ask a broker.
type policyFiles struct{ policy, inventory string }

func (f *policyFiles) register(fs *flag.FlagSet) {
	fs.StringVar(&f.policy, "policy", "", "The policy file to read.")
	fs.StringVar(&f.inventory, "inventory", "", "The inventory file to read. If you run the inventory service, save one "+
		"with `port49 inventory export`.")
}

// missing reports a usage error: a policy tool needs both files.
func (f *policyFiles) missing() bool { return f.policy == "" || f.inventory == "" }

// load builds the bundle from the two files as port49d does (bundle.Load),
// so a bundle a tool names is the one port49d's records carry.
func (f *policyFiles) load() (*policy.Policy, error) {
	return bundle.Load(f.policy, f.inventory, policy.Env{})
}

// diffFault says which side of a diff failed to load, and which of its two
// files is at fault: an inventory fault names the inventory, not the policy.
func diffFault(side string, err error) string {
	var inv *bundle.InventoryError
	if errors.As(err, &inv) {
		return fmt.Sprintf("%s inventory %s: %v", side, inv.Path, inv.Err)
	}
	return fmt.Sprintf("%s: %v", side, err)
}

// explainCmd resolves a hypothetical decision and prints exactly one reason
// (spec §12). It exits 0 whether the answer is permit or deny: the answer is
// the output, and an error is a policy or a name that did not load.
func explainCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("port49 explain", flag.ContinueOnError)
	setHelp(fs, stderr)
	var files policyFiles
	files.register(fs)
	subject := fs.String("subject", "", "Who to ask about, by the subject's name in the policy. Use this or --principal. "+
		"It needs --policy and --inventory.")
	principal := fs.String("principal", "", "Who to ask about, as port49 names them, such as user:alice@example.com. "+
		"Default when asking the broker: yourself.")
	device := fs.String("device", "", "The device, by its name in the inventory.")
	command := fs.String("command", "", "One command to ask about, in quotes. Without it, you see whether they may log in "+
		"and what they get.")
	attrs := fs.Bool("show-attributes", false, "With --command: also show what port49d sends the device at login, and which "+
		"part of the policy each value comes from. Without --command you see that anyway. It needs --policy and "+
		"--inventory.")
	socket := agent.SocketPath()
	if err := cmdhelp.Parse(fs, args); err != nil {
		return 2
	}
	// With neither file it asks the broker, through the agent, from the policy
	// in force (POST /v1/explain; decision 34). --subject and the session
	// attributes are the offline form's alone.
	if files.policy == "" && files.inventory == "" {
		switch {
		case *subject != "":
			return cmdhelp.Wrong(fs, "--subject needs --policy and --inventory; over the broker name a --principal, or "+
				"nobody for yourself")
		case *attrs:
			return cmdhelp.Wrong(fs, "--show-attributes needs --policy and --inventory")
		case *device == "":
			return cmdhelp.Wrong(fs, "%s", cmdhelp.Missing(fs, "device"))
		case fs.NArg() != 0:
			return noWords(fs)
		}
		e, err := agent.NewClient(socket).Explain(context.Background(),
			api.ExplainRequest{Device: *device, Command: *command, Principal: *principal})
		var refused *agent.APIError
		switch {
		case errors.Is(err, agent.ErrNoAgent):
			fmt.Fprint(stderr, noAgentLine("port49 explain", socket, "give --policy and --inventory"))
			return 1
		case errors.As(err, &refused) && refused.Code == "api_right_missing" && *principal != "":
			fmt.Fprintln(stderr, "port49 explain: refused: explaining another principal needs the api: explain_others "+
				"right, which your subject does not declare")
			return 1
		case err != nil:
			fmt.Fprintln(stderr, "port49 explain:", unprefixed(err))
			return 1
		}
		fmt.Fprint(stdout, e.Text)
		return 0
	}
	if why := cmdhelp.Missing(fs, "policy", "inventory", "device"); why != "" {
		return cmdhelp.Wrong(fs, "%s", why)
	}
	switch {
	case *subject == "" && *principal == "":
		return cmdhelp.Wrong(fs, "say who to ask about with --subject or --principal")
	case *subject != "" && *principal != "":
		return cmdhelp.Wrong(fs, "use --subject or --principal, not both")
	case fs.NArg() != 0:
		return noWords(fs)
	}
	// What explain prints may be kept: every rule and command it names is
	// redacted as the daemon's records are (spec §5.8).
	out, errOut, flush := redactOutput(stdout, stderr)
	defer flush()
	stdout, stderr = out, errOut
	p, err := files.load()
	if err != nil {
		fmt.Fprintln(stderr, "port49 explain:", err)
		return 1
	}
	out.learn(p)
	errOut.learn(p)
	e, err := p.Explain(*subject, *principal, *device, *command, time.Now())
	if err != nil {
		fmt.Fprintln(stderr, "port49 explain:", err)
		return 1
	}
	e.Redacted(p.Redactions()).Render(stdout, *attrs)
	return 0
}

// policyTest is the CI gate (spec §11, §12): it loads the policy against the
// inventory — every load-time check is a failure here — prints what CI must
// report, the shadowed-deny report, then runs the file's tests. It exits 1 if
// the policy does not load, any test fails, a deny is shadowed and no test
// exercises it, a device is quarantined now or at a later expiry, a
// composition gets a projection's fail-closed reply (spec §8, "CI MUST refuse
// the policy"; §13 decision 26), admission refuses a device (spec §10), or,
// the policy declares no keys: block, a key group names a key_ref the block
// does not define, or a key's secret_ref is outside key_secret_refs (--port49d-config
// names a port49d.yaml whose key_secret_refs and session warning alone are
// read, no secret; with none the allowance is the default one).
func policyTest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("port49 policy test", flag.ContinueOnError)
	setHelp(fs, stderr)
	var files policyFiles
	files.register(fs)
	cfgPath := fs.String("port49d-config", "", "Your port49d.yaml. Two settings in it count here: key_secret_refs, which says where "+
		"key secrets may live (left out, it is the folder /etc/port49/keys), and the session warning, which can make a login reply "+
		"longer. Nothing else in it is checked: use `port49d check-config` for that.")
	if err := cmdhelp.Parse(fs, args); err != nil {
		return 2
	}
	if files.missing() {
		return needsFiles(fs)
	}
	if fs.NArg() != 0 {
		return noWords(fs)
	}
	// CI keeps what this prints: every rule and command it quotes is
	// redacted as the daemon's records are (spec §5.8).
	out, errOut, flush := redactOutput(stdout, stderr)
	defer flush()
	stderr = errOut
	allow := secretref.DefaultAllowance
	var env policy.Env
	if *cfgPath != "" {
		raw, err := os.ReadFile(*cfgPath)
		if err == nil {
			allow, err = config.KeySecretRefsOf(raw)
		}
		if err == nil {
			env.SessionWarning = &policy.SessionWarning{}
			env.SessionWarning.Within, env.SessionWarning.Platforms, err = config.SessionWarningOf(raw)
		}
		if err != nil {
			fmt.Fprintf(stderr, "port49 policy test: %s: %v\n", *cfgPath, err)
			return 1
		}
	}
	p, err := bundle.Load(files.policy, files.inventory, env)
	if err != nil {
		fmt.Fprintln(stderr, "port49 policy test:", err)
		return 1
	}
	out.learn(p)
	errOut.learn(p)
	stdout = out
	now := time.Now()
	// The set the policy renders with, first: a reviewer reading a rendering
	// change needs to know which adapters produced it (spec §8).
	fmt.Fprintf(stdout, "platform_set: %s\n", p.PlatformSet())
	for _, n := range []string{p.OlderSetNotice(files.policy, files.inventory), p.SessionWarningNotice()} {
		if n != "" {
			fmt.Fprintf(stdout, "notice: %s\n", n)
		}
	}
	// A letter that only looks like an ASCII one, or one nobody sees, loads and
	// decides nothing the author meant: the daemons log it and serve, and CI
	// fails it (spec §12).
	characterFaults := 0
	for _, c := range p.Characters() {
		if c.Note {
			fmt.Fprintf(stdout, "notice: characters: %s\n", c.Message)
			continue
		}
		characterFaults++
		fmt.Fprintf(stdout, "characters: %s\n", c.Message)
	}
	// A quarantined device fails the gate: the daemon still loads the policy
	// and serves the rest (decision 20), but CI refuses to ship one. An entry
	// an expiry will bring on fails it too, so CI sees it before it lands.
	// Counted by device, as the summary says, however many entries each has.
	quarantines := p.Quarantines(now)
	quarantined := len(quarantines)
	for _, q := range quarantines {
		for _, e := range q.Entries {
			fmt.Fprintf(stdout, "quarantine: %s (%s): %s\n", q.Device, q.Platform, quarantineLine(e, now))
		}
	}
	// Admission (spec §10). Every refused device fails the gate — a tie
	// (plan 6a owner decision 1), a device no group admits, and a key_ref
	// port49d.yaml defines no key for — since port49d serves none of them and
	// a policy edit that refuses the fleet must not pass CI (N1). A device in
	// an unexpected range is removed from the inventory, or given a group, in
	// review. port49d always assesses admission, so a bundle with no key
	// groups in either file admits only devices pinned on their records, and
	// its start and reloads refuse one that admits none (I1): CI judges it as
	// port49d does, --port49d-config or not. An inventory with no devices has
	// nothing to judge, as port49d's own check has not.
	admissionFails := 0
	refusals := p.AdmissionRefusals()
	if len(p.KeyGroups()) == 0 && len(p.Devices()) > 0 {
		line := "admission: neither the policy nor the inventory declares key_groups, so only a device pinned to a " +
			"key_ref on its inventory record is admitted"
		if len(refusals) == len(p.Devices()) {
			line += fmt.Sprintf("; port49d admits none of the %d device(s), and its start and every reload refuse "+
				"this bundle", len(p.Devices()))
		}
		fmt.Fprintln(stdout, line+"; add a key_groups block to the policy file")
	}
	for _, r := range refusals {
		admissionFails++
		fmt.Fprintf(stdout, "admission: %s (%s) refused: %s\n", r.Device.Name, r.Device.Platform, r.Refused)
	}
	keyFaults := 0
	if *cfgPath == "" && namesAReference(p) {
		// A fleet that narrows key_secret_refs would see CI green on a policy
		// every port49d refuses, so say which allowance this checked.
		fmt.Fprintf(stdout, "keys: checked against the default key_secret_refs (%s); pass --port49d-config to check "+
			"port49d.yaml's\n", allow)
	}
	for _, line := range keyReports(p, allow, now) {
		if strings.HasPrefix(line, "keys: ") {
			keyFaults++
		}
		fmt.Fprintln(stdout, line)
	}
	findings := p.Lint(now)
	// Nobody who can end another person's access fails the gate; one person alone is a warning (spec §12; decision 86).
	noAdmin := false
	for _, f := range findings {
		fmt.Fprintf(stdout, "report: %s: %s\n", f.Kind, f.Message)
		noAdmin = noAdmin || f.Kind == policy.FindingNoAdmin
	}
	refused := policy.ProjectionRefusals(findings)
	// An acknowledge: entry is the author's written word for a widening no
	// test can show (spec §12); review reads each one.
	for _, a := range p.Acknowledgments() {
		fmt.Fprintf(stdout, "acknowledge: %s: %s\n", ackName(out.values, a), a.Reason)
	}
	// The shadowed-deny report is what replaces the guarantee deny-overrides
	// gave (spec §12): every deny a more specific permit beats, for whom, and
	// by what, now and once any grant expires. One no policy test exercises
	// fails the gate; a possible one, which two regex or class terms decide,
	// is reported and does not, until a test proves the two meet.
	shadows := p.ShadowedDenies(now)
	unacknowledged := 0
	for _, s := range shadows {
		line := fmt.Sprintf("%s (%s) does not bind %s where %s (%s) is more specific, on %s", out.quote(s.Deny),
			s.DenyRole, s.Subject, out.quote(s.Permit), s.PermitRole, strings.Join(s.Platforms, ", "))
		switch {
		case s.Acknowledged:
			fmt.Fprintf(stdout, "shadowed: %s; a policy test exercises it\n", line)
		case s.Possible:
			fmt.Fprintf(stdout, "possibly shadowed: %s; two regex or class terms decide it, which is not "+
				"decidable cheaply\n", line)
		default:
			// The pair is judged alone: another deny may stop the permit on
			// every command it meets this one, and then no test can pass.
			unacknowledged++
			fmt.Fprintf(stdout, "shadowed: %s; no policy test exercises it: add one that expects permit on a "+
				"command where this permit wins, or narrow the permit (a permit another deny always stops "+
				"cannot win: narrow it)\n", line)
		}
	}
	results := p.RunTests(now)
	failed := 0
	for _, r := range results {
		who := r.Test.Subject
		if who == "" {
			who = r.Test.Principal
		}
		got := "deny"
		if r.Permit {
			got = "permit"
		}
		status := "PASS"
		if !r.Pass {
			status = "FAIL"
			failed++
		}
		line := fmt.Sprintf("%s %s on %s: %s -> %s %s", status, who, r.Test.Device, out.quote(r.Test.Command), got,
			r.Reason)
		if r.Test.Session() {
			line = fmt.Sprintf("%s %s on %s: session -> deny %s", status, who, r.Test.Device, r.Reason)
			if r.Ceiling != "" {
				line = fmt.Sprintf("%s %s on %s: session -> privilege %s, max_privilege %s, priv_lvl %s, enable %s", status,
					who, r.Test.Device, orNone(r.Level), r.Ceiling, r.PrivLvl, r.Enable)
			}
		} else if (r.Test.Privilege != "" || r.Test.MaxPrivilege != "" || r.Test.PrivLvl != "" || r.Test.Enable != "") &&
			r.Ceiling != "" {
			line += fmt.Sprintf(" at privilege %s, max_privilege %s, priv_lvl %s, enable %s", orNone(r.Level), r.Ceiling,
				r.PrivLvl, r.Enable)
		}
		if r.MintError != "" {
			line = fmt.Sprintf("%s %s on %s: %s -> deny: the broker refuses the mint, %s", status, who,
				r.Test.Device, out.quote(r.Test.Command), r.MintError)
		}
		if r.Err != nil {
			line = fmt.Sprintf("%s %s on %s: %s -> error: %v", status, who, r.Test.Device, out.quote(r.Test.Command),
				r.Err)
		} else if !r.Pass {
			var want []string
			if r.Test.Expect != "" {
				want = append(want, r.Test.Expect)
			}
			if r.Test.Reason != "" {
				want = append(want, r.Test.Reason)
			}
			if r.Test.Privilege != "" {
				want = append(want, "privilege "+r.Test.Privilege)
			}
			if r.Test.MaxPrivilege != "" {
				want = append(want, "max_privilege "+r.Test.MaxPrivilege)
			}
			if r.Test.PrivLvl != "" {
				want = append(want, "priv_lvl "+r.Test.PrivLvl)
			}
			if r.Test.Enable != "" {
				want = append(want, "enable "+r.Test.Enable)
			}
			if r.Test.AssertsReply {
				line += ", reply " + yamlList(out.values, r.Reply)
				want = append(want, "reply "+yamlList(out.values, r.Test.Reply))
			}
			if r.Test.AssertsAPI {
				line += ", api " + yamlList(out.values, r.API)
				want = append(want, "api "+yamlList(out.values, r.Test.API))
			}
			if r.Test.MFA != nil {
				line += ", per_login_mfa " + r.PerLoginMFA.String()
				want = append(want, "per_login_mfa "+r.Test.MFA.String())
			}
			line += ", want " + strings.Join(want, " ")
		}
		fmt.Fprintln(stdout, line)
		for _, c := range r.Caveats {
			fmt.Fprintf(stdout, "     note: %s\n", c)
		}
	}
	enableLimitNotes(stdout, p, now)
	fmt.Fprintf(stdout, "%d tests, %d failed; %d shadowed denies, %d unacknowledged; %d quarantined, %d "+
		"projection refusals\n", len(results), failed, len(shadows), unacknowledged, quarantined, refused)
	if admissionFails+keyFaults > 0 {
		fmt.Fprintf(stdout, "%d admission refusal(s), %d key fault(s)\n", admissionFails, keyFaults)
	}
	if characterFaults > 0 {
		fmt.Fprintf(stdout, "%d character fault(s): see the characters lines above\n", characterFaults)
	}
	if noAdmin {
		fmt.Fprintln(stdout, "no_admin: nobody can end another person's access; give someone api: [revoke_others], as the report above says")
	}
	if failed > 0 || unacknowledged > 0 || quarantined > 0 || refused > 0 || admissionFails > 0 || keyFaults > 0 || noAdmin || characterFaults > 0 {
		return 1
	}
	return 0
}

// namesAReference is whether the policy's keys: block holds any version.
func namesAReference(p *policy.Policy) bool {
	for _, s := range p.KeySets() {
		if len(s.All()) > 0 {
			return true
		}
	}
	return false
}

// keyReports is what CI owes the key sets (spec §10; decision 53): a policy
// port49d would refuse for declaring none, whatever else it holds; a key
// group naming an undefined key_ref; a reference outside the allowance; and
// each accept version's retire_after.
func keyReports(p *policy.Policy, allow secretref.Allowance, now time.Time) []string {
	if !p.KeysDeclared() {
		// Not only with key_groups: devices pinned in the inventory, or all on
		// TLS, are refused by port49d too, so CI must not go green on it.
		return []string{"keys: the policy declares no keys: block, so port49d and port49-broker refuse it; add the key sets beside key_groups, or `keys: {}` for a fleet all on TLS"}
	}
	sets := p.KeySets()
	var out []string
	for _, ref := range keyset.Sorted(sets) {
		for _, v := range sets[ref].All() {
			if r, err := secretref.Parse(v.SecretRef); err == nil && !allow.Allows(r) {
				out = append(out, fmt.Sprintf("keys: key %s version %d secret_ref %s is outside key_secret_refs "+
					"(%s), so port49d refuses the policy. %s, or pass --port49d-config with your port49d.yaml if that "+
					"allows this one", ref, v.Version, r.ForRefusal(), allow, capitalFirst(allow.Advice(r))))
			}
		}
	}
	for _, g := range p.KeyGroups() {
		if _, ok := sets[g.KeyRef]; !ok {
			out = append(out, fmt.Sprintf("keys: key group %s names key_ref %s, which the policy's keys: block does "+
				"not define; every device it matches fails closed", g, g.KeyRef))
		}
	}
	for _, ref := range keyset.Sorted(sets) {
		for _, v := range sets[ref].Accept {
			switch {
			case v.RetireAt.IsZero():
				out = append(out, fmt.Sprintf("report: key %s version %d has no retire_after; an indefinitely accepted "+
					"version is what rotation exists to prevent", ref, v.Version))
			case !now.Before(v.RetireAt):
				out = append(out, fmt.Sprintf("report: key %s version %d: retire_after %s has passed; it admits no "+
					"device", ref, v.Version, v.RetireAfter))
			default:
				out = append(out, fmt.Sprintf("report: key %s version %d: retire_after %s", ref, v.Version, v.RetireAfter))
			}
		}
	}
	return out
}

// refForRefusal is a secret_ref as a refusal prints it before the reference
// has passed an allowance or resolved: an env: name is never printed, since a
// secret pasted where a name goes parses as one, and this output is a CI
// gate's. Text that does not parse prints as nothing of it.
func refForRefusal(text string) string {
	r, err := secretref.Parse(text)
	if err != nil {
		return "a secret_ref that does not parse"
	}
	return r.ForRefusal()
}

// rekeyed is the versions the new policy gives another secret_ref than the
// old one does (decision 53 ruling 3): a version's secret never changes.
func rekeyed(before, after *policy.Policy) []string {
	old, now := before.KeySets(), after.KeySets()
	var out []string
	for _, ref := range keyset.Sorted(now) {
		was := map[int]string{}
		for _, v := range old[ref].All() {
			was[v.Version] = v.SecretRef
		}
		for _, v := range now[ref].All() {
			if w, ok := was[v.Version]; ok && w != v.SecretRef {
				out = append(out, fmt.Sprintf("%s version %d names secret_ref %s, and the old policy %s: a version's "+
					"secret never changes, so add a version", ref, v.Version,
					refForRefusal(v.SecretRef), refForRefusal(w)))
			}
		}
	}
	return out
}

// policyDiff is the effective-permission diff and the privilege-expansion
// gate (spec §12): both versions of a policy, loaded against one inventory,
// compared for every subject on every device over every command shape their
// rules distinguish, now and at every later grant expiry. It prints each
// change and exits 1 on a command the old version refused (by a deny, at a
// pipeline stage, or by quarantining the device) that the new version
// permits and no policy test in it exercises, on a level or ceiling raise no
// session test in it asserts, on a per_login_mfa weakening no session test in it
// asserts (spec §5.1.5), on a regex-constrained widening no policy test
// in it exercises, on a principal who gains a subject or a username change no
// principal session test in it asserts, on a device the new version quarantines for a
// new cause, on a subject whose mint the new version's
// broker refuses where the old did not, and on a composition it could not
// compare.
func policyDiff(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("port49 policy diff", flag.ContinueOnError)
	setHelp(fs, stderr)
	oldPath := fs.String("old", "", "The policy file before the change.")
	newPath := fs.String("new", "", "The policy file after the change.")
	inventory := fs.String("inventory", "", "The inventory file to check both with. If you run the inventory service, save "+
		"one with `port49 inventory export`.")
	cfgPath := fs.String("port49d-config", "", "Read from this port49d.yaml how many devices may get another TACACS+ key "+
		"(inventory.max_connection_changes). Default: 3 devices. No secret is read.")
	if err := cmdhelp.Parse(fs, args); err != nil {
		return 2
	}
	if why := cmdhelp.Missing(fs, "old", "new", "inventory"); why != "" {
		return cmdhelp.Wrong(fs, "%s", why)
	}
	if fs.NArg() != 0 {
		return noWords(fs)
	}
	// CI keeps what this prints: every rule and command it quotes is
	// redacted as the daemon's records are (spec §5.8).
	out, errOut, flush := redactOutput(stdout, stderr)
	defer flush()
	stderr = errOut
	limit := config.DefaultMaxConnectionChanges
	if *cfgPath != "" {
		raw, err := os.ReadFile(*cfgPath)
		var l config.InventoryLimits
		if err == nil {
			l, err = config.InventoryLimitsOf(raw)
		}
		if err != nil {
			fmt.Fprintf(stderr, "port49 policy diff: --port49d-config %s: %v\n", *cfgPath, err)
			return 1
		}
		limit = l.MaxConnectionChanges
	}
	before, err := bundle.Load(*oldPath, *inventory, policy.Env{})
	if err != nil {
		fmt.Fprintln(stderr, "port49 policy diff:", diffFault("--old", err))
		return 1
	}
	after, err := bundle.Load(*newPath, *inventory, policy.Env{})
	if err != nil {
		fmt.Fprintln(stderr, "port49 policy diff:", diffFault("--new", err))
		return 1
	}
	out.learn(before, after)
	errOut.learn(before, after)
	stdout = out
	now := time.Now()
	// The new file only: a file that holds such a character is the one in
	// force, and the change that removes it must pass.
	characterFaults := 0
	for _, c := range after.Characters() {
		if c.Note {
			fmt.Fprintf(stdout, "notice: characters: %s\n", c.Message)
			continue
		}
		characterFaults++
		fmt.Fprintf(stdout, "REFUSED: characters: %s\n", c.Message)
	}
	// First, before the lines about single changes: a change after which
	// nobody can log in to any device. The exit code is not touched by it.
	printLostAccess(stdout, before.SubjectsWithAccess(now), after.SubjectsWithAccess(now), len(after.Devices()))
	d := policy.Compare(before, after, now)
	// A key_groups edit that refuses devices the old policy admitted is the
	// edit port49d's reload bound catches (bundle.CheckAdmission): CI fails
	// it first, naming each.
	newlyRefused := bundle.NewlyRefused(before, after)
	if len(newlyRefused) > 0 && len(before.KeyGroups()) > 0 && len(after.KeyGroups()) == 0 {
		fmt.Fprintln(stdout, "REFUSED: admission: the key_groups block was removed, and the inventory declares "+
			"none, so port49d admits only devices pinned to a key_ref on their records; restore the block")
	}
	const shownRefused = 20 // a fleet's worth of lines buries the cause
	for i, r := range newlyRefused {
		if i == shownRefused {
			fmt.Fprintf(stdout, "REFUSED: admission: and %d more devices newly refused\n", len(newlyRefused)-i)
			break
		}
		fmt.Fprintf(stdout, "REFUSED: admission: %s (%s) is newly refused: %s\n", r.Device.Name, r.Device.Platform,
			r.Refused)
	}
	// A change that first holds at a later grant expiry says when.
	from := func(at time.Time) string {
		if at.After(now) {
			return " (from " + decision.FormatTime(at) + ")"
		}
		return ""
	}
	// A version's secret never changes (spec §10): a change that names
	// another reference for a version both files hold is caught here, since
	// across a restart port49d has nothing to compare it against.
	rekeys := rekeyed(before, after)
	for _, line := range rekeys {
		fmt.Fprintln(stdout, "REFUSED: keys: "+line)
	}
	moves := bundle.KeyMoves(bundle.ConnectionChanges(before, after, now), after, before.Acknowledgments())
	tooManyMoves := len(bundle.Uncovered(moves)) > limit
	printKeyMoves(stdout, moves, after.Acknowledgments(), limit, tooManyMoves)
	for _, v := range bundle.DroppedVersions(before, after, now) {
		fmt.Fprintf(stdout, "keys: %s no longer accepts version %d, and %s may still have it: their logins fail until you change "+
			"them. Right after a leak. Otherwise list the old version under accept first\n", v.KeyRef, v.Version, devicesText(v.Devices))
	}
	for _, u := range d.Unresolved {
		fmt.Fprintf(stdout, "UNRESOLVED: %s; the diff cannot vouch for it\n", u)
	}
	for _, q := range d.Quarantined {
		for _, e := range q.Entries {
			fmt.Fprintf(stdout, "QUARANTINES: %s (%s): %s\n", q.Device, q.Platform, quarantineLine(e, now))
		}
	}
	for _, r := range d.Refused {
		fmt.Fprintf(stdout, "REFUSED: %s on %s%s: the new version's broker refuses every mint there, %s (%s)\n",
			r.Subject, strings.Join(r.Devices, ", "), from(r.At), r.Code, r.Detail)
	}
	for _, r := range d.Released {
		fmt.Fprintf(stdout, "RELEASES: %s (%s)%s: the old version quarantines it, so every command the new one "+
			"permits there is an expansion\n", r.Device, r.Platform, from(r.At))
	}
	for _, a := range d.StaleAcknowledgments {
		fmt.Fprintf(stdout, "report: acknowledge_stale: %s (%s): no change in this diff is the one it names, so "+
			"it acknowledges nothing; delete it\n", ackName(out.values, a), a.Reason)
	}
	for _, a := range d.Adapters {
		change := fmt.Sprintf("%s %s -> %s", adapterKey(a), a.OldShown, a.NewShown)
		switch {
		case !a.Gated:
			fmt.Fprintf(stdout, "platform: %s\n", change)
		case a.Acknowledged:
			fmt.Fprintf(stdout, "platform (acknowledged: %s): %s\n", a.AcknowledgedBy, change)
		case a.Unused:
			fmt.Fprintf(stdout, "platform (no device in the inventory has this platform): %s\n", change)
		default:
			fmt.Fprintf(stdout, "PLATFORM: %s: the key changes what port49 decides or what this gate reads, so the "+
				"diff cannot vouch for it; add {platform: %s, field: %s, sha256: %s, reason: \"...\"} under acknowledge:\n", change, a.Platform, a.Field, a.Sha256)
		}
	}
	for _, p := range d.Principals {
		switch {
		case !p.Gated:
			fmt.Fprintf(stdout, "principal: %s no longer resolves to a subject (was %s)\n", p.Principal, p.OldSubject)
		case p.Acknowledged:
			fmt.Fprintf(stdout, "principal (a session test asserts it): %s now resolves to subject %s (was %s)\n",
				p.Principal, p.NewSubject, orNone(p.OldSubject))
		default:
			assert := "privilege: ..."
			if len(p.APIGained) > 0 {
				assert += ", api: " + yamlList(out.values, p.APIGained) + " (the subject's whole list)"
			}
			fmt.Fprintf(stdout, "PRINCIPAL: %s now resolves to subject %s (was %s): that person now holds %s's access; "+
				"no session test names the principal: add {principal: %q, device: <a device %s reaches>, %s}\n",
				p.Principal, p.NewSubject, orNone(p.OldSubject), p.NewSubject, p.Principal, p.NewSubject, assert)
		}
	}
	for _, s := range d.Subjects {
		if s.OldGroup != s.NewGroup || s.OldGroupKey != s.NewGroupKey {
			// Gated, as every group change is (internal/policy, principals).
			label, tail := "SUBJECT", "; a session test naming the subject acknowledges it"
			if s.Acknowledged {
				label, tail = "subject (a session test asserts it)", ""
			}
			fmt.Fprintf(stdout, "%s: %s's %s -> %s%s\n", label, s.Subject, groupSide(s.OldGroupKey, s.OldGroup),
				groupSide(s.NewGroupKey, s.NewGroup), tail)
		}
		if !slices.Equal(s.OldAPI, s.NewAPI) {
			label, tail := "api", ""
			switch {
			case len(s.APIGained) > 0 && s.Acknowledged:
				label = "api (a test asserts it)"
			case len(s.APIGained) > 0:
				label, tail = "API", fmt.Sprintf("; the new rights act on other people's sessions, and no test asserts "+
					"them: add {subject: %s, device: <any device>, api: %s}", s.Subject, yamlList(out.values, s.NewAPI))
			}
			fmt.Fprintf(stdout, "%s: subject %s's broker rights %s -> %s%s\n", label, s.Subject, yamlList(out.values, s.OldAPI),
				yamlList(out.values, s.NewAPI), tail)
		}
		if s.OldUsername == s.NewUsername {
			continue
		}
		label, tail := "USERNAME", "; no session test names one of its principals: add one"
		if s.Acknowledged {
			label, tail = "username (a session test asserts it)", ""
		}
		fmt.Fprintf(stdout, "%s: subject %s's username %s -> %s: what every device sees and logs for it%s\n", label,
			s.Subject, s.OldUsername, s.NewUsername, tail)
	}
	for _, a := range d.Access {
		verb := "loses"
		if a.Gained {
			verb = "gains"
		}
		fmt.Fprintf(stdout, "access: %s %s every grant on %s%s\n", a.Subject, verb, strings.Join(a.Devices, ", "),
			from(a.At))
	}
	for _, l := range d.Levels {
		label, tail := "privilege", ""
		switch {
		case l.Raise && l.Acknowledged:
			label = "raises (a session test asserts it)"
		case l.Raise:
			// The test that acknowledges it, on the first device, asserting
			// each value that rose.
			hint := "{subject: " + l.Subject + ", device: " + l.Devices[0]
			for _, field := range l.Raised {
				if field == "reply" {
					hint += ", reply: " + yamlList(out.values, l.NewReply)
					continue
				}
				hint += ", " + field + ": " + orNone(l.NewValue(field))
			}
			label, tail = "RAISES", "; no session test asserts it: add "+hint+"}"
			if slices.Contains(l.Raised, "max_privilege") {
				// The ceiling is how far enable may take the session.
				if l.NewEnable == "none" {
					tail += " (enable is none, so nobody can rise to the new highest privilege today; setting enable later would let them)"
				} else {
					tail += " (enable: " + l.NewEnable + " can now raise the session to the new highest privilege)"
				}
			}
		}
		reply := ""
		if !slices.Equal(l.OldReply, l.NewReply) {
			reply = ", reply " + yamlList(out.values, l.OldReply) + " -> " + yamlList(out.values, l.NewReply)
		}
		fmt.Fprintf(stdout, "%s: %s on %s%s: privilege %s -> %s, max_privilege %s -> %s, priv_lvl %s -> %s, enable %s -> %s%s%s\n",
			label, l.Subject, strings.Join(l.Devices, ", "), from(l.At), orNone(l.OldLevel), orNone(l.NewLevel),
			orNone(l.OldCeiling), orNone(l.NewCeiling), l.OldPrivLvl, l.NewPrivLvl, l.OldEnable, l.NewEnable, reply, tail)
	}
	for _, sc := range d.SessionCeilings {
		tail := ""
		switch {
		case sc.Lengthened && sc.New == "default":
			tail = " (may lengthen: to session.max_session_age_default)"
		case sc.Lengthened && sc.DependsOnDefault:
			tail = " (may lengthen: depends on session.max_session_age_default)"
		case sc.Lengthened:
			tail = " (lengthened: live sessions keep the shorter limit until they refresh)"
		}
		fmt.Fprintf(stdout, "longest session: %s on %d devices: %s -> %s%s%s\n", sc.Subject, len(sc.Devices), sc.Old, sc.New,
			from(sc.At), tail)
	}
	// A change to what a login is asked for (spec §5.1.5): a weakening no
	// session test asserts fails like a privilege raise, a tightening only
	// prints (decision 45 ruling 24).
	for _, m := range d.MFA {
		fmt.Fprintln(stdout, m.Line(from(m.At)))
	}
	for _, pc := range d.Projections {
		fmt.Fprintf(stdout, "projection: %s on %s%s: %s -> %s%s\n",
			pc.Subject, strings.Join(pc.Devices, ", "), from(pc.At), projectionText(pc.OldShape, pc.OldBits,
				pc.OldTemplate), projectionText(pc.NewShape, pc.NewBits, pc.NewTemplate),
			policy.ShortfallText(pc.Narrower, pc.Unreached))
	}
	// A warning the change brings (decision 44 ruling 4): reported, and the
	// exit code is not touched by it.
	for _, f := range d.ProjectionWarnings {
		fmt.Fprintf(stdout, "warning: %s: %s\n", f.Kind, f.Message)
	}
	widen, narrow := 0, 0
	for _, c := range d.Changes {
		on := c.Subject + " on " + strings.Join(c.Devices, ", ") + from(c.At)
		if !c.New.Permit {
			narrow++
			fmt.Fprintf(stdout, "narrows: %s: %s was permitted by %s (%s), now %s\n", on, out.command(c),
				out.quote(c.Old.Decided.Rule), roleAt(before, out, "permit", c.Old.Decided), c.New.Reason)
			continue
		}
		widen++
		permitted := fmt.Sprintf("now permitted by %s (%s)", out.quote(c.New.Decided.Rule), roleAt(after, out, "permit", c.New.Decided))
		if !c.Gated {
			fmt.Fprintf(stdout, "widens: %s: %s was %s, %s\n", on, out.command(c), c.Old.Reason, permitted)
			continue
		}
		label := "EXPANDS"
		if c.Acknowledged {
			label = "expands (a policy test exercises it)"
		}
		var was string
		switch {
		case c.OldRefused != "":
			was = "refused at the mint (" + c.OldRefused + ")"
		case c.Old.Reason == decision.DeviceQuarantined:
			was = "refused (device_quarantined)"
		case c.Old.Reason == decision.PipeStageDenied:
			was = fmt.Sprintf("refused at pipeline stage %d (pipe_stage_denied)", c.Old.Stage)
			permitted = "now permitted by the role's pipe entry " + out.quote(c.PipeEntry)
		default:
			was = fmt.Sprintf("denied by %s (%s)", out.quote(c.Old.Deny.Rule), roleAt(before, out, "deny", c.Old.Deny))
		}
		fmt.Fprintf(stdout, "%s: %s: %s was %s, %s\n", label, on, out.command(c), was, permitted)
	}
	if slices.ContainsFunc(d.Changes, func(c policy.Change) bool {
		return c.Old.Reason == decision.PipeStageDenied || c.New.Reason == decision.PipeStageDenied
	}) {
		fmt.Fprintln(stdout, "note: a role's pipe list changed. Where a platform has pipe_authorized: false, as every platform "+
			"port49 ships does, the device never sends port49 what follows the |, so this changes nothing there: the role's "+
			"privilege and the device decide which filters work")
	}
	for _, r := range d.Regex {
		on := r.Subject + " on " + strings.Join(r.Devices, ", ") + from(r.At)
		verb := "removed"
		if r.Added {
			verb = "added"
		}
		label, tail := "regex-constrained", ""
		switch {
		case r.Gated && r.AcknowledgedBy != "":
			label = "regex-constrained (acknowledged: " + r.AcknowledgedBy + ")"
		case r.Gated && r.Acknowledged:
			label = "regex-constrained (a policy test exercises it)"
		case r.Gated:
			label, tail = "REGEX-CONSTRAINED", ", and no policy test exercises it"
		}
		if r.Deny.Rule != "" {
			fmt.Fprintf(stdout, "%s: %s: permit %s (%s) meets deny %s (%s), which the change %s; "+
				"the commands they share are not enumerated%s\n", label, on, out.quote(r.Rule.Rule),
				r.Rule.Role, out.quote(r.Deny.Rule), r.Deny.Role, verb, tail)
			continue
		}
		fmt.Fprintf(stdout, "%s: %s: %s %s (%s) %s; the commands it matches are not "+
			"enumerated%s\n", label, on, r.Rule.Verdict, out.quote(r.Rule.Rule), r.Rule.Role, verb, tail)
	}
	// A fail-closed reply fails the diff whether or not the change brought
	// it: CI refuses a policy that ships one (spec §8; §13 decision 26).
	for _, f := range d.ProjectionRefusals {
		fmt.Fprintf(stdout, "REFUSED: %s: %s\n", f.Kind, f.Message)
	}
	printUnused(stdout, "", d, after)
	fmt.Fprintf(stdout, "%d commands changed: %d widen, %d narrow; %d unacknowledged expansions past a deny; "+
		"%d unacknowledged privilege raises; %d unacknowledged per_login_mfa weakenings; %d unacknowledged "+
		"regex-constrained widenings; %d unacknowledged "+
		"principal or username changes; %d devices newly quarantined, %d released; %d mints newly refused; "+
		"%d unresolved; %d unacknowledged platform edits; %d projection refusals; %d devices newly refused "+
		"admission\n", len(d.Changes), widen, narrow,
		d.Unacknowledged(), d.UnacknowledgedLevels(), d.UnacknowledgedMFA(), d.UnacknowledgedRegex(),
		d.UnacknowledgedPrincipals(),
		len(d.Quarantined), len(d.Released), len(d.Refused), len(d.Unresolved), d.UnacknowledgedAdapters(),
		len(d.ProjectionRefusals), len(newlyRefused))
	if d.Unacknowledged() > 0 || d.UnacknowledgedLevels() > 0 || d.UnacknowledgedRegex() > 0 ||
		d.UnacknowledgedMFA() > 0 || d.UnacknowledgedPrincipals() > 0 || len(d.Quarantined) > 0 || len(d.Refused) > 0 ||
		len(d.Unresolved) > 0 || d.UnacknowledgedAdapters() > 0 || len(d.ProjectionRefusals) > 0 || len(newlyRefused) > 0 ||
		len(rekeys) > 0 || tooManyMoves || characterFaults > 0 {
		return 1
	}
	return 0
}

// printLostAccess says first and plainly when the new policy gives no subject
// a grant on any device, and otherwise which subjects lose every grant they had.
func printLostAccess(w io.Writer, was, is []string, devices int) {
	if len(was) == 0 || devices == 0 {
		return
	}
	if len(is) == 0 {
		fmt.Fprintf(w, "NO ACCESS LEFT: after this change no subject has a grant on any of the %s in the inventory, "+
			"so nobody can log in to any device. %d subject(s) have access today. If that is not the intent, put "+
			"back the grants (or the scope or inventory match they use) that this edit removed\n", devicesText(devices), len(was))
		return
	}
	var gone []string
	for _, n := range was {
		if !slices.Contains(is, n) {
			gone = append(gone, n)
		}
	}
	if len(gone) > 0 {
		fmt.Fprintf(w, "LOSES ALL ACCESS: %d subject(s) have no grant on any device after this change: %s\n",
			len(gone), strings.Join(gone[:min(len(gone), 10)], ", "))
	}
}

func devicesText(n int) string {
	if n == 1 {
		return "1 device"
	}
	return fmt.Sprintf("%d devices", n)
}

// printKeyMoves prints each move of devices to another shared key, and the entries of acks that let none through.
func printKeyMoves(w io.Writer, moves []bundle.KeyMove, acks []policy.Acknowledgment, limit int, tooMany bool) {
	for _, m := range moves {
		what := fmt.Sprintf("%s another TACACS+ key: %s. Their logins fail until you change the devices", get(len(m.Changes)),
			m.Text())
		switch {
		case m.Covers():
			if n := len(m.Changes); m.Ack.Devices > 2*n {
				what += fmt.Sprintf(". The entry allows %d devices, and this edit moves %d", m.Ack.Devices, n)
			}
			fmt.Fprintf(w, "keys (acknowledged: %s): %s\n", m.Ack.Reason, what)
		case !tooMany:
			fmt.Fprintf(w, "keys: %s\n", what)
		default:
			fmt.Fprintf(w, "KEYS: %s. port49d refuses the policy if more than %d get one (inventory.max_connection_changes). %s. If this "+
				"undoes an edit of the last 24 hours, port49d takes it without an entry. If the devices already have the new key, their logins fail\n", what, limit, m.Remedy())
		}
	}
	for _, a := range acks {
		if a.KeyFrom != "" && !slices.ContainsFunc(moves, func(m bundle.KeyMove) bool { return m.Ack != nil && *m.Ack == a }) {
			fmt.Fprintf(w, "report: acknowledge_stale: %s (%s): this edit doesn't move a device between these keys, so the entry does "+
				"nothing. Delete it once every port49d has the edit it was for\n", ackName(nil, a), a.Reason)
		}
	}
}

func get(devices int) string {
	if devices == 1 {
		return "1 device gets"
	}
	return fmt.Sprintf("%d devices get", devices)
}

// yamlList is a list as a policy file writes it in flow style, each item
// quoted, so a RAISES hint can be pasted as a test. An item carries a reply's
// regex, which writes a word re-cased or escaped: its value prints redacted
// whole where it carries one of values, and every item is quoted with each
// of values redacted first, which %q would escape past the writer
// (platform.RegexShown, QuoteShown; task 12b review I1).
func yamlList(values, items []string) string {
	quoted := make([]string, len(items))
	for i, it := range items {
		if name, value, ok := strings.Cut(it, "="); ok {
			it = name + "=" + platform.RegexShown(values, value)
		}
		quoted[i] = platform.QuoteShown(values, it)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

// ackName is an acknowledge: entry as review reads it: the deny by role and
// rule, the adapter key by platform and field, or the two keys of a move.
func ackName(values []string, a policy.Acknowledgment) string {
	if a.Platform != "" {
		return "platforms." + a.Platform + "." + a.Field
	}
	if a.KeyFrom != "" {
		return fmt.Sprintf("key %s → %s, at most %s", a.KeyFrom, a.KeyTo, devicesText(a.Devices))
	}
	return a.Role + " " + platform.QuoteShown(values, a.Rule)
}

// quarantineLine is an entry after a label that already says quarantine:
// the cause for one in force now, and when for one an expiry brings on.
func quarantineLine(e policy.QuarantineEntry, now time.Time) string {
	if e.Current(now) {
		return e.Cause
	}
	return e.Message(now)
}

// groupSide is one side of a subject's group change: the key and the value it
// names, or "none" for a subject that is no group on that side.
func groupSide(key, value string) string {
	if key == "" {
		return "none"
	}
	return fmt.Sprintf("%s %q", key, value)
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// policyReplay re-evaluates a decision log against the blobs it carries
// (spec §5.7, "Replay"): an auditor's reconstruction, a regression check of a
// captured corpus against this build, and an integrity check of the log. It
// prints every record that did not agree and exits 1 if any did not; with
// --line it replays that one record and prints it either way. A record
// denied before policy ran is counted, by reason, and not replayed.
//
// Agreement is about the decision, not about who asked: a command's verdict
// does not depend on the username or principal, so an edit to either on a
// command record replays in agreement. The username, principal and device
// are checked only where they shaped the answer, a session's attributes.
func policyReplay(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("port49 policy replay", flag.ContinueOnError)
	setHelp(fs, stderr)
	only := fs.Int("line", 0, "Check only the record on this line of the log, and print it even if it agrees. Default: "+
		"every record.")
	var files policyFiles
	files.register(fs)
	if err := cmdhelp.Parse(fs, args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		return cmdhelp.Wrong(fs, "name the decision log to check, or - for standard input")
	}
	if fs.NArg() > 1 {
		return cmdhelp.Wrong(fs, "%s", cmdhelp.Extra(fs, 1))
	}
	var src replay.Source
	if files.policy != "" || files.inventory != "" {
		if files.missing() {
			return cmdhelp.Wrong(fs, "--policy and --inventory go together: give both, or neither")
		}
		// The files carry what a redacted blob event hid: every line is
		// redacted as explain's and policy test's are, beside replay never
		// printing the blob it rebuilds (spec §5.8).
		out, errOut, flush := redactOutput(stdout, stderr)
		defer flush()
		stdout, stderr = out, errOut
		p, err := files.load()
		if err != nil {
			fmt.Fprintln(stderr, "port49 policy replay:", err)
			return 1
		}
		out.learn(p)
		errOut.learn(p)
		src = blobSource(p)
	}
	in, closeLog, err := openLog(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, "port49 policy replay:", err)
		return 1
	}
	defer closeLog()
	results, err := replay.ReplayWith(in, *only, src)
	if errors.Is(err, replay.ErrNoRecords) {
		sayNoRecords(stderr, fs.Name(), fs.Arg(0))
	} else if err != nil {
		fmt.Fprintln(stderr, "port49 policy replay:", err)
		return 1
	}
	counts := map[replay.Status]int{}
	skipped := map[decision.Reason]int{}
	for _, r := range results {
		counts[r.Status]++
		if r.Status == replay.Skipped {
			skipped[r.Reason]++
		}
		if (r.Status != replay.Agree && r.Status != replay.Skipped) || *only != 0 {
			fmt.Fprintf(stdout, "line %d %s: %s %s\n", r.Line, r.Event, r.Status, r.Detail)
		}
	}
	summary := fmt.Sprintf("replayed %d records: %d agree, %d diverge, %d unverifiable; %d not replayed",
		counts[replay.Agree]+counts[replay.Diverge]+counts[replay.Unverifiable],
		counts[replay.Agree], counts[replay.Diverge], counts[replay.Unverifiable], counts[replay.Skipped])
	if len(skipped) > 0 {
		var by []string
		for reason, n := range skipped {
			by = append(by, fmt.Sprintf("%s %d", reason, n))
		}
		slices.Sort(by)
		summary += " (" + strings.Join(by, ", ") + ")"
	}
	fmt.Fprintln(stdout, summary)
	if *only != 0 && len(results) == counts[replay.Skipped] {
		fmt.Fprintf(stderr, "port49 policy replay: line %d is not an authorization record that consulted a blob\n", *only)
		return 1
	}
	if counts[replay.Diverge]+counts[replay.Unverifiable] > 0 {
		return 1
	}
	return 0
}

// loggedDevice is the device a record names. The log hides a secret pasted
// into a name, so a name the inventory does not hold is compared with each
// device's as the log writes it; two that read the same there are neither.
func loggedDevice(p *policy.Policy, name string) (admission.Device, bool) {
	if d, ok := p.Device(name); ok || !strings.Contains(name, platform.Redacted) {
		return d, ok
	}
	var found admission.Device
	n := 0
	for _, d := range p.Devices() {
		if platform.HideSecrets(d.Name) == name {
			found = d
			n++
		}
	}
	return found, n == 1
}

// blobSource recompiles a record's blob from the policy and inventory files,
// for the record's principal on its device at the time the blob was compiled
// (spec §5.8). It gives nothing where the files name another bundle: the blob
// is then not the one the record was decided by.
func blobSource(p *policy.Policy) replay.Source {
	return func(rec decision.Record, at time.Time) ([]byte, bool) {
		if rec.Policy == nil || rec.Policy.Bundle != p.Bundle || rec.Device == nil {
			return nil, false
		}
		d, ok := loggedDevice(p, rec.Device.Name)
		if !ok {
			return nil, false
		}
		// A record names the subjects its principal matched (the directory's
		// groups are not at hand to match again); one from before plan 7g
		// names neither, and resolves by identity.
		subjects := rec.Policy.Subjects
		if len(subjects) == 0 && rec.Policy.Subject != "" {
			subjects = []string{rec.Policy.Subject}
		}
		var res policy.Resolution
		var err error
		if len(subjects) > 0 {
			username := ""
			if rec.Session != nil {
				username = rec.Session.Username
			}
			res, err = p.ResolveSubjects(subjects, username, d, at)
		} else {
			res, err = p.Resolve(rec.Principal, d, at)
		}
		if err != nil {
			return nil, false
		}
		body, _, err := engine.Encode(res.Blob)
		if err != nil {
			return nil, false
		}
		return body, true
	}
}

// accessReview renders the flat grant table for one subject (spec §12): every
// row it appears in, with the scope's size against the inventory and the
// row's expiry. It is the report an access review signs, and `port49 grants
// remove` is what acts on it.
func accessReview(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("port49 access review", flag.ContinueOnError)
	setHelp(fs, stderr)
	var files policyFiles
	files.register(fs)
	subject := fs.String("subject", "", "The subject to list, by its name in the policy.")
	if err := cmdhelp.Parse(fs, args); err != nil {
		return 2
	}
	if why := cmdhelp.Missing(fs, "policy", "inventory", "subject"); why != "" {
		return cmdhelp.Wrong(fs, "%s", why)
	}
	if fs.NArg() != 0 {
		return noWords(fs)
	}
	p, err := files.load()
	if err != nil {
		fmt.Fprintln(stderr, "port49 access review:", err)
		return 1
	}
	now := time.Now()
	rows, err := p.Review(*subject, now)
	if err != nil {
		fmt.Fprintln(stderr, "port49 access review:", err)
		return 1
	}
	s, _ := p.Subject(*subject)
	who := s.GroupKey() + " " + s.Group
	if s.Group == "" {
		who = "identity " + strings.Join(s.Identity, ", ")
	}
	fmt.Fprintf(stdout, "%s (%s; %s)\n", *subject, s.Domain, who)
	if len(rows) == 0 {
		fmt.Fprintln(stdout, "no grant rows: the subject reaches no device; `port49 grants remove` deletes the block")
		return 0
	}
	// The per-login levels each row carries, shown only where some row has
	// one: where a requirement is written (spec §5.1.5). The effective
	// requirement is per device, and `port49 explain` prints it.
	withMFA := slices.ContainsFunc(rows, func(r policy.ReviewRow) bool { return len(r.PerLoginMFA) > 0 })
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	header := "SCOPE\tROLES\tMAX_PRIVILEGE\tEXPIRES\tDEVICES"
	if withMFA {
		header += "\tPER_LOGIN_MFA"
	}
	fmt.Fprintln(tw, header)
	for _, r := range rows {
		ceiling, expires := r.MaxPrivilege, "never"
		if ceiling == "" {
			ceiling = "-"
		}
		if !r.Expires.IsZero() {
			expires = r.Expires.UTC().Format(time.RFC3339)
			if r.Expired {
				expires += " (expired)"
			}
		}
		line := fmt.Sprintf("%s\t%s\t%s\t%s\t%d", r.Scope, strings.Join(r.Roles, " "), ceiling, expires, r.Devices)
		if withMFA {
			levels := make([]string, len(r.PerLoginMFA))
			for i, l := range r.PerLoginMFA {
				names := make([]string, len(l.Accept))
				for j, m := range l.Accept {
					names[j] = string(m)
				}
				levels[i] = fmt.Sprintf("%s [%s]", l.Level, strings.Join(names, " "))
			}
			line += "\t" + orNone(strings.Join(levels, "; "))
		}
		fmt.Fprintln(tw, line)
	}
	tw.Flush()
	return 0
}

// grantsRemove is the offboarding path for workload subjects and literal
// identities (spec §12): the policy file with every grant row naming the
// subject deleted, and the subject block with them. It prints the new file on
// stdout, or with --write replaces the file in place, or with --pr opens the
// pull request that carries it (removalPR); the result must load against the
// inventory before anything is written. What it removed goes to stderr.
func grantsRemove(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("port49 grants remove", flag.ContinueOnError)
	setHelp(fs, stderr)
	var files policyFiles
	files.register(fs)
	subject := fs.String("subject", "", "The subject to remove, by its name in the policy.")
	write := fs.Bool("write", false, "Change the policy file itself instead of printing the new one.")
	pr := fs.Bool("pr", false, "Push the change to a new branch and open a GitHub pull request for it. Your own files stay "+
		"as they are. It needs git and the gh command.")
	remote := fs.String("remote", "origin", "With --pr: the git remote to push the branch to.")
	base := fs.String("base", "main", "With --pr: the branch to merge into.")
	if err := cmdhelp.Parse(fs, args); err != nil {
		return 2
	}
	if why := cmdhelp.Missing(fs, "policy", "inventory", "subject"); why != "" {
		return cmdhelp.Wrong(fs, "%s", why)
	}
	if *write && *pr {
		return cmdhelp.Wrong(fs, "use --write or --pr, not both")
	}
	if fs.NArg() != 0 {
		return noWords(fs)
	}
	raw, err := os.ReadFile(files.policy)
	if err != nil {
		fmt.Fprintln(stderr, "port49 grants remove:", err)
		return 1
	}
	out, removed, err := policy.RemoveSubject(raw, *subject)
	if err != nil {
		fmt.Fprintln(stderr, "port49 grants remove:", err)
		return 1
	}
	inv, err := bundle.LoadInventory(files.inventory)
	if err != nil {
		fmt.Fprintln(stderr, "port49 grants remove:", err)
		return 1
	}
	after, err := bundle.Parse(out, inv, policy.Env{})
	if err != nil {
		fmt.Fprintf(stderr, "port49 grants remove: the policy without %s does not load, so nothing was written: %v\n",
			*subject, err)
		return 1
	}
	switch {
	case *pr:
		// The pull request and git's errors quote the policy; both are
		// redacted as `policy diff`'s output is (spec §5.8).
		url, err := removalPR(files.policy, *subject, out, removed, *remote, *base, after.Redactions())
		if url != "" {
			// Open, even if what followed failed: the error says what is
			// left to clear up.
			fmt.Fprintln(stdout, url)
		}
		if err != nil {
			errOut := &redacting{w: stderr}
			errOut.learn(after)
			fmt.Fprintln(errOut, "port49 grants remove:", err)
			return 1
		}
	case *write:
		if err := replaceFile(files.policy, out); err != nil {
			fmt.Fprintln(stderr, "port49 grants remove:", err)
			return 1
		}
	default:
		if _, err := stdout.Write(out); err != nil {
			fmt.Fprintln(stderr, "port49 grants remove:", err)
			return 1
		}
	}
	fmt.Fprintf(stderr, "port49 grants remove: %s: %d grant row(s), the subject block, and %d test(s) removed\n",
		*subject, removed.Grants, removed.Tests)
	return 0
}

// replaceFile writes data beside path and renames it over path, so a policy
// file is never left half-written: the data is synced before the rename and
// the directory after it, so a power cut leaves the old file or the new one.
// A symlinked path is followed, so the file it names is what changes, and the
// new file keeps the old one's mode and, where the caller may set them, its
// owner and group, so a daemon that reads it on reload still can.
func replaceFile(path string, data []byte) error {
	path, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := writeSynced(tmp, data, info); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("%s was replaced, but syncing its directory failed, so a power cut may still bring the "+
			"old file back; check it is on disk: %w", path, err)
	}
	return nil
}

// syncDir makes a rename in dir durable. A test swaps it to fail.
var syncDir = func(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// writeSynced writes data to tmp with old's mode and ownership and syncs it.
func writeSynced(tmp *os.File, data []byte, old os.FileInfo) error {
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Chmod(old.Mode().Perm()); err != nil {
		return err
	}
	if st, ok := old.Sys().(*syscall.Stat_t); ok && (int(st.Uid) != os.Geteuid() || int(st.Gid) != os.Getegid()) {
		if err := tmp.Chown(int(st.Uid), int(st.Gid)); err != nil {
			return fmt.Errorf("keeping %s's owner: %w", old.Name(), err)
		}
	}
	return tmp.Sync()
}

// redacting passes what is written through to w a line at a time, with every
// quoted value in each line redacted by rules (platform.RedactQuoted). Until
// a policy loads there are none: a load error quotes no rule text (policy.Parse
// names a rule by role, list and position), and the file's own patterns never
// loaded (spec §5.8).
type redacting struct {
	w     io.Writer
	rules []platform.Redaction
	// values are what the rules hide in the loaded policies' rules, redacted
	// wherever a line prints them: a report may derive text from a rule
	// beside quoting it (platform.RedactValues).
	values []string
	buf    []byte
}

// learn takes the redactions of each loaded policy and the values they hide
// in its rules.
func (r *redacting) learn(ps ...*policy.Policy) {
	r.rules, r.values = nil, nil
	for _, p := range ps {
		r.rules = append(r.rules, p.Redactions()...)
		r.values = append(r.values, p.HiddenValues()...)
	}
}

// quote is text derived from a rule or a command as a line quotes it, each
// value the loaded policies hide redacted first: %q escapes a `"` or `\` in
// one past the line's pass (platform.QuoteShown; task 12b review I1).
func (r *redacting) quote(s string) string { return platform.QuoteShown(r.values, s) }

// redact is one line as the writer prints it.
func (r *redacting) redact(line string) string {
	return platform.RedactValues(r.values, platform.RedactQuoted(r.rules, line))
}

func (r *redacting) Write(p []byte) (int, error) {
	r.buf = append(r.buf, p...)
	for {
		i := bytes.IndexByte(r.buf, '\n')
		if i < 0 {
			return len(p), nil
		}
		if _, err := io.WriteString(r.w, r.redact(string(r.buf[:i+1]))); err != nil {
			return 0, err
		}
		r.buf = r.buf[i+1:]
	}
}

// redactOutput wraps stdout and stderr in redacting writers; flush writes
// what is left of an unfinished line.
func redactOutput(stdout, stderr io.Writer) (out, errOut *redacting, flush func()) {
	out, errOut = &redacting{w: stdout}, &redacting{w: stderr}
	return out, errOut, func() {
		for _, r := range []*redacting{out, errOut} {
			if len(r.buf) > 0 {
				io.WriteString(r.w, r.redact(string(r.buf)))
				r.buf = nil
			}
		}
	}
}

// projectionText is one side of a projection change: its shape and what
// carries the bits, or none.
func projectionText(shape string, bits []string, template string) string {
	switch {
	case shape == "":
		return "none"
	case template != "":
		return shape + " (template " + template + ", bits " + strings.Join(bits, " ") + ")"
	case len(bits) == 0:
		return shape + " (no bits)"
	}
	return shape + " (bits " + strings.Join(bits, " ") + ")"
}

// command is a diff change's probed command as a line prints it. The whole
// vector is redacted first, the placeholder one element, so a keyword's
// reach holds across it; then the placeholder prints bare, outside the
// quotes (it is port49's text, and a word-level rule reads `cli` as an
// abbreviation of `client-secret` and would hide it; issue 20), and each run
// of other arguments is quoted together.
func (r *redacting) command(c policy.Change) string {
	if len(c.Shown) == 0 {
		return r.quote(c.Command)
	}
	vector := make([]string, len(c.Shown))
	for i, a := range c.Shown {
		if c.Vector[i] == engine.OtherArgument {
			a = engine.OtherArgument
		}
		vector[i] = a
	}
	red, _ := platform.RedactRule(r.rules, vector)
	// The old line redacted the whole command as prose, which reads words
	// the argument-level pass does not (`(password`, a positional `from:`
	// across the placeholder's three words). Run that pass over the same
	// text, and hide an element either pass hid; a hit on the placeholder's
	// own span is port49's text, never a secret.
	var text strings.Builder
	spans := make([][2]int, len(vector))
	for i, a := range vector {
		if i > 0 {
			text.WriteByte(' ')
		}
		spans[i][0] = text.Len()
		if c.Vector[i] == engine.OtherArgument {
			text.WriteString(policy.OtherArgumentText)
		} else {
			text.WriteString(policy.DisplayArg(a))
		}
		spans[i][1] = text.Len()
	}
	for i, h := range platform.RedactProseElements(r.rules, text.String(), spans) {
		if h && c.Vector[i] != engine.OtherArgument {
			red[i] = platform.Redacted
		}
	}
	var parts, run []string
	flush := func() {
		if len(run) > 0 {
			parts = append(parts, r.quote(strings.Join(run, " ")))
			run = nil
		}
	}
	for i, a := range red {
		if c.Vector[i] == engine.OtherArgument {
			flush()
			parts = append(parts, policy.OtherArgumentText)
			continue
		}
		run = append(run, policy.DisplayArg(a))
	}
	flush()
	return strings.Join(parts, " ")
}

// capitalFirst is s with its first letter in capitals, to start a sentence.
func capitalFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
