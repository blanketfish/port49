package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/cmdhelp"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/policy"
)

// adapters are the platforms a platform command reads: a built-in set, or,
// with --policy and --inventory, the policy's set with its blocks over it.
type adapters struct {
	files policyFiles
	set   string
}

func (a *adapters) register(fs *flag.FlagSet) {
	a.files.register(fs)
	fs.StringVar(&a.set, "set", "", "The version of port49's built-in platform definitions to read. Default: the newest. "+
		"Use --policy and --inventory instead to see your policy's own version and changes.")
}

// conflicting reports --set given with --policy or --inventory: the policy
// pins its own set, and the usage line offers one or the other.
func (a *adapters) conflicting() bool {
	return a.set != "" && (a.files.policy != "" || a.files.inventory != "")
}

// setOrFiles refuses a conflicting command line.
func setOrFiles(fs *flag.FlagSet) int {
	return cmdhelp.Wrong(fs, "use --set, or --policy and --inventory, not both")
}

// load returns the policy, nil without --policy, and a lookup for the
// adapters in force.
func (a *adapters) load() (*policy.Policy, map[string]platform.Dialect, error) {
	if a.files.policy == "" && a.files.inventory == "" {
		if a.set == "" {
			a.set = platform.DefaultSet
		}
		set, ok := platform.Set(a.set)
		if !ok {
			return nil, nil, fmt.Errorf("--set must be a version this port49 has: %s", strings.Join(platform.Sets(), ", "))
		}
		return nil, set, nil
	}
	if a.files.missing() {
		return nil, nil, fmt.Errorf("--policy and --inventory go together")
	}
	p, err := a.files.load()
	if err != nil {
		return nil, nil, err
	}
	out := map[string]platform.Dialect{}
	for _, name := range p.PlatformNames() {
		out[name] = p.Dialect(name)
	}
	return p, out, nil
}

// platformList prints one line per platform: where its adapter comes from,
// how it was verified, and what it authorizes, then one line per platform set,
// newest first, with which one is the newest and which one the policy uses. A built-in adapter an
// operator's block changed is not the one the lab verified, so it prints `—`.
func platformList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("port49 platform list", flag.ContinueOnError)
	setHelp(fs, stderr)
	var a adapters
	a.register(fs)
	if err := cmdhelp.Parse(fs, args); err != nil {
		return 2
	}
	if a.conflicting() {
		return setOrFiles(fs)
	}
	if fs.NArg() != 0 {
		return noWords(fs)
	}
	p, set, err := a.load()
	if err != nil {
		fmt.Fprintln(stderr, "port49 platform list:", err)
		return 1
	}
	tw := tabwriter.NewWriter(stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintln(tw, "PLATFORM\tSOURCE\tVERIFIED\tSUPPORTS")
	for _, name := range sortedNames(set) {
		d, source := set[name], "built-in"
		if p != nil {
			source = p.PlatformSource(name)
		}
		verified := d.Verified
		if verified == "" || source != "built-in" {
			verified = "—"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", name, source, verified, strings.Join(d.Supports, ","))
	}
	tw.Flush()
	// The sets, newest first, in a table of their own so that the columns above do not move.
	fmt.Fprintln(stdout)
	sw := tabwriter.NewWriter(stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintln(sw, "PLATFORM SET\tTHIS ONE IS\tWHAT IT CHANGED")
	all := platform.Sets()
	for i := len(all) - 1; i >= 0; i-- {
		var which []string
		if i == len(all)-1 {
			which = append(which, "the newest")
		}
		if p != nil && p.PlatformSet() == all[i] {
			which = append(which, "your policy's")
		}
		mark := "—"
		if len(which) > 0 {
			mark = strings.Join(which, ", ")
		}
		fmt.Fprintf(sw, "%s\t%s\t%s\n", all[i], mark, platform.SetChange(all[i]))
	}
	sw.Flush()
	if p != nil {
		if cmd := p.UpgradeCommand(a.files.policy, a.files.inventory); cmd != "" {
			fmt.Fprintf(stdout, "\nYour policy uses platform set %s. Nothing changes until you move. To see what would change, run:\n  %s\n",
				p.PlatformSet(), cmd)
		}
	}
	return 0
}

// platformShow prints one platform's adapter as a file writes it. `show`
// heads it with where it came from and follows it with the built-in
// redaction patterns, which are not part of a set; `export` prints the file
// alone, for an upstream pull request (spec §8), and with --all --dir writes
// one file per platform.
func platformShow(args []string, stdout, stderr io.Writer, export bool) int {
	name := "port49 platform show"
	if export {
		name = "port49 platform export"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	setHelp(fs, stderr)
	var a adapters
	a.register(fs)
	all := fs.Bool("all", false, "Write every platform, one file each, in the directory --dir names.")
	dir := fs.String("dir", "", "With --all: the directory to write to. It must exist and be empty.")
	classes := fs.Bool("classes", false, "Print the login classes to configure on the device instead, as set commands. The "+
		"explanation goes to standard error. Only for a platform that needs them, such as Junos.")
	cfgPath := fs.String("port49d-config", "", "With --classes: your port49d.yaml, for the session time limit to put in the "+
		"classes. No secret is read.")
	if err := cmdhelp.Parse(fs, args); err != nil {
		return 2
	}
	switch {
	case !export && (*all || *classes || *dir != "" || *cfgPath != ""):
		return cmdhelp.Wrong(fs, "--all, --dir, --classes and --port49d-config are for port49 platform export")
	case a.conflicting():
		return setOrFiles(fs)
	case *all && *classes:
		return cmdhelp.Wrong(fs, "use --all or --classes, not both")
	case *all && *dir == "":
		return cmdhelp.Wrong(fs, "--all needs --dir")
	case !*all && *dir != "":
		return cmdhelp.Wrong(fs, "--dir needs --all")
	case *classes && *cfgPath == "":
		return cmdhelp.Wrong(fs, "--classes needs --port49d-config")
	case !*classes && *cfgPath != "":
		return cmdhelp.Wrong(fs, "--port49d-config needs --classes")
	case *all && fs.NArg() != 0:
		return noWords(fs)
	case !*all && fs.NArg() == 0:
		return cmdhelp.Wrong(fs, "name the platform")
	case !*all && fs.NArg() > 1:
		return cmdhelp.Wrong(fs, "%s", cmdhelp.Extra(fs, 1))
	}
	p, set, err := a.load()
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return 1
	}
	// A block's device_config line or config check may carry a secret, and
	// what show and export print lands in terminals, CI logs and upstream pull
	// requests: each is redacted by every pattern that applies, and policy
	// test reports the lines (spec §5.8). A set's own print as written.
	patterns, secret := platform.AllRedactions(), map[string]bool{}
	if export {
		// What export writes is read back by port49 and loaded on a device, so
		// it is redacted by the list that decides what a device is sent (spec §8).
		patterns = platform.AllRuleRedactions()
	}
	if p != nil {
		patterns, secret = p.Redactions(), p.SecretClasses()
		if export {
			patterns, secret = p.RuleRedactions(), p.RuleSecretClasses()
		}
	}
	for platformName, d := range set {
		set[platformName] = platform.RedactAdapter(patterns, secret, d)
	}
	if *all {
		// A file already there would be read back as part of the set.
		if entries, err := os.ReadDir(*dir); err != nil || len(entries) != 0 {
			if err == nil {
				err = fmt.Errorf("%s is not empty; export --all writes a whole set into an empty directory", *dir)
			}
			fmt.Fprintf(stderr, "%s: %v\n", name, err)
			return 1
		}
		for _, platformName := range sortedNames(set) {
			body, err := adapterFile(platformName, set[platformName], exportSet)
			if err == nil {
				err = os.WriteFile(filepath.Join(*dir, platformName+".yaml"), body, 0o644)
			}
			if err != nil {
				fmt.Fprintf(stderr, "%s: %v\n", name, err)
				return 1
			}
		}
		return 0
	}
	platformName := fs.Arg(0)
	d, ok := set[platformName]
	if !ok {
		fmt.Fprintf(stderr, "%s: port49 has no settings for the platform %q; the platforms are %s\n", name, platformName,
			strings.Join(sortedNames(set), ", "))
		return 1
	}
	if *classes {
		var hidden map[int]bool
		if p != nil {
			if d.DeviceConfig, hidden, err = referenceDeviceConfig(p, platformName, patterns, secret); err != nil {
				fmt.Fprintf(stderr, "%s: %v\n", name, err)
				return 1
			}
		}
		return exportClasses(stdout, stderr, name, platformName, d, *cfgPath, a, p, hidden)
	}
	mode := exportShow
	if export {
		mode = exportBlock
	} else {
		// A shipped check's says prints in check-config's plain words. Export
		// keeps the set's own: it is read back, and a changed says would make
		// it a block's check.
		d.ConfigChecks = slices.Clone(d.ConfigChecks)
		for i, c := range d.ConfigChecks {
			d.ConfigChecks[i].Says = platform.PlainSays(c)
		}
	}
	body, err := adapterFile(platformName, d, mode)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return 1
	}
	if !export {
		source, setName := "built-in", a.set
		if p != nil {
			source, setName = p.PlatformSource(platformName), p.PlatformSet()
		}
		fmt.Fprintf(stdout, "# %s: %s, platform set %s\n", platformName, source, setName)
	}
	stdout.Write(body)
	if !export {
		fmt.Fprintln(stdout, "# built-in redaction, applied before any record is written and not part of a set:")
		// A variant's built-in redaction is its base's (spec §8).
		builtIn := platformName
		if p != nil {
			builtIn = p.WirePlatform(platformName)
		}
		for _, r := range platform.Redactions(builtIn) {
			fmt.Fprintf(stdout, "#   %s\n", redactionLine(r))
		}
		fmt.Fprintln(stdout, "# and a URL's password (scheme://user:password@host) and a credential in its query string "+
			"(X-Amz-Signature=, token=, access_token=, ...), in any word, whatever the patterns say")
	}
	return 0
}

// platformUpgrade moves a policy's platform_set pin and reports exactly what
// the move changes (spec §8, §12): every adapter key that differs between the
// two sets on a platform the inventory has, with the devices and subjects it
// reaches, and every key a `platforms:` block keeps its own value for while
// the built-in under it changes. The report is the output; --write also
// rewrites the pin in the file, and nothing else in it. `port49 policy diff`
// on the two files is the gate: this says what it will find, and prints the
// acknowledge: entries the gated keys need.
func platformUpgrade(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("port49 platform upgrade", flag.ContinueOnError)
	setHelp(fs, stderr)
	var files policyFiles
	files.register(fs)
	to := fs.String("to", "", "The platform set to move to, such as 1.4.0.")
	write := fs.Bool("write", false, "Also change platform_set in the policy file to that version. It writes even when the "+
		"report lists problems, and port49d uses the new version when it next loads the policy.")
	if err := cmdhelp.Parse(fs, args); err != nil {
		return 2
	}
	if why := cmdhelp.Missing(fs, "policy", "inventory", "to"); why != "" {
		return cmdhelp.Wrong(fs, "%s", why)
	}
	if fs.NArg() != 0 {
		return noWords(fs)
	}
	if _, ok := platform.Set(*to); !ok {
		fmt.Fprintf(stderr, "port49 platform upgrade: --to must be a version this port49 has: %s; nothing was written\n",
			strings.Join(platform.Sets(), ", "))
		return 1
	}
	// The report goes to CI logs as policy diff's does: every quoted value is
	// redacted, by the policy's patterns once it loads (spec §5.8; final
	// review I3).
	out, errOut, flush := redactOutput(stdout, stderr)
	defer flush()
	stdout, stderr = out, errOut
	inv, err := bundle.LoadInventory(files.inventory)
	if err != nil {
		fmt.Fprintln(stderr, "port49 platform upgrade:", err)
		return 1
	}
	raw, err := os.ReadFile(files.policy)
	if err != nil {
		fmt.Fprintln(stderr, "port49 platform upgrade:", err)
		return 1
	}
	before, err := bundle.Parse(raw, inv, policy.Env{})
	if err != nil {
		// A policy that names no set, or one port49 does not have, is refused here as everywhere: the error says
		// what to write, and a move needs a policy that loads to compare against.
		fmt.Fprintln(stderr, "port49 platform upgrade:", err)
		return 1
	}
	moved, err := policy.SetPlatformSet(raw, *to)
	if err != nil {
		fmt.Fprintln(stderr, "port49 platform upgrade:", err)
		return 1
	}
	after, err := bundle.Parse(moved, inv, policy.Env{})
	if err != nil {
		fmt.Fprintf(stderr, "port49 platform upgrade: the policy does not load on platform set %s, so nothing was "+
			"written: %v\n", *to, err)
		return 1
	}
	if after.PlatformSet() != *to {
		fmt.Fprintf(stderr, "port49 platform upgrade: the rewritten file pins %s, not %s, so nothing was written\n",
			after.PlatformSet(), *to)
		return 1
	}
	out.learn(before, after)
	errOut.learn(before, after)
	d := upgradeReport(stdout, before, after, time.Now())
	if *write {
		if err := replaceFile(files.policy, moved); err != nil {
			fmt.Fprintln(stderr, "port49 platform upgrade:", err)
			return 1
		}
		// Whoever reads the warning above has the new file already, and a
		// port49d that reads it loads it within seconds.
		if len(startsUnseen(d)) > 0 {
			undo := "put platform_set back to " + before.PlatformSet() + " now"
			fmt.Fprintf(stdout, "  %s is already changed. If you do have such devices and port49d reads this file, %s\n",
				platform.Name(files.policy), undo)
		}
	}
	return 0
}

// upgradeReport is what moving the pin from before's set to after's changes:
// each adapter key, with what it reaches and, where the gate reads it, the
// acknowledge: entry that clears it, ready to paste (spec §12: the entry names
// the new value's sha256, so it acknowledges this move and no later edit);
// each key a block keeps over a built-in that moved. The generic adapter's
// keys are among the changes, gated like any platform's. It returns the diff
// it reports.
func upgradeReport(w io.Writer, before, after *policy.Policy, now time.Time) policy.Diff {
	fmt.Fprintf(w, "platform_set %s -> %s\n", before.PlatformSet(), after.PlatformSet())
	d := policy.Compare(before, after, now)
	for _, a := range d.Adapters {
		devices, subjects := before.Reach(a.Platform, now)
		fmt.Fprintf(w, "  %s\n    %s -> %s\n    affects %d devices, %d subjects\n", adapterKey(a), a.OldShown,
			a.NewShown, devices, subjects)
		switch {
		case !a.Gated:
			fmt.Fprintln(w, "    reported")
		case a.Acknowledged:
			fmt.Fprintf(w, "    gated, acknowledged: %s\n", a.AcknowledgedBy)
		case a.Unused:
			fmt.Fprintln(w, "    no acknowledgement needed: no device in the inventory has this platform")
		default:
			fmt.Fprintf(w, "    gated: add {platform: %s, field: %s, sha256: %s, reason: \"...\"} under acknowledge:\n",
				a.Platform, a.Field, a.Sha256)
		}
	}
	for _, key := range after.ShadowedBuiltIns(before.PlatformSet()) {
		fmt.Fprintf(w, "  shadowed: %s: set %s changes the built-in value and the policy's block keeps its "+
			"own; compare the two\n", key, after.PlatformSet())
	}
	// What the move quarantines or fails closed, before anyone runs the
	// gate: each fails policy test (plan 5b pre-flight I10).
	for _, q := range after.Quarantines(now) {
		for _, e := range q.Entries {
			fmt.Fprintf(w, "  quarantine on %s: %s (%s): %s\n", after.PlatformSet(), q.Device, q.Platform,
				quarantineLine(e, now))
		}
	}
	for _, f := range after.Projections(now) {
		if f.Kind == policy.FindingProjectionRefused || f.Kind == policy.FindingProjectionOverflow ||
			f.Kind == policy.FindingProjectionReachDenyOverflow {
			fmt.Fprintf(w, "  %s on %s: %s\n", f.Kind, after.PlatformSet(), f.Message)
		}
	}
	printUnused(w, "  ", d, after)
	switch {
	case len(d.Adapters) == 0:
		fmt.Fprintln(w, "  no platform settings change")
	case d.UnacknowledgedAdapters() > 0:
		fmt.Fprintf(w, "  port49 policy diff fails on the move until every gated entry above is under acknowledge: in the policy file. It also shows the replies the move changes\n")
	default:
		fmt.Fprintln(w, "  port49 policy diff on the move also shows the replies it changes")
	}
	return d
}

// startsUnseen is each platform that no device in the inventory has and that
// the move starts sending its command rules to.
func startsUnseen(d policy.Diff) []string {
	var out []string
	for _, a := range d.Adapters {
		if a.Unused && a.StartsRules() {
			out = append(out, a.Platform)
		}
	}
	return out
}

// printUnused says what the inventory has where the gate let a change through
// because no device has the platform: a wrong or an old file can only be seen
// by a reader. Last comes the one move that can lock people out of a device
// missing from it.
func printUnused(w io.Writer, indent string, d policy.Diff, after *policy.Policy) {
	devices := after.Devices()
	if len(devices) == 0 {
		if d.UnacknowledgedAdapters() > 0 {
			fmt.Fprintln(w, indent+"inventory: it has no devices, so port49 asks about every platform. Check that it is the "+
				"right file")
		}
		return
	}
	starts := startsUnseen(d)
	if len(starts) == 0 && !slices.ContainsFunc(d.Adapters, func(a policy.AdapterChange) bool {
		return a.Gated && a.Unused && !a.Acknowledged
	}) {
		return
	}
	count := map[string]int{}
	for _, dev := range devices {
		count[dev.Platform]++
	}
	var on, meant []string
	for _, name := range slices.Sorted(maps.Keys(count)) {
		if name == "" {
			on = append(on, fmt.Sprintf("%d with no platform", count[name]))
			continue
		}
		on = append(on, fmt.Sprintf("%d %s", count[name], platform.Name(name)))
		if after.PlatformSource(name) == "generic" {
			if near := platform.Nearest(name, after.AdaptedPlatforms()); near != "" {
				meant = append(meant, fmt.Sprintf("port49 has no settings for %s. Did you mean %s?", platform.Name(name), near))
			}
		}
	}
	noun := "devices"
	if len(devices) == 1 {
		noun = "device"
	}
	line := fmt.Sprintf("inventory: %d %s: %s. Check that no platform you use is missing", len(devices), noun,
		strings.Join(on, ", "))
	fmt.Fprintln(w, indent+strings.Join(append([]string{line}, meant...), ". "))
	for _, name := range starts {
		fmt.Fprintf(w, "%sif you do have %s devices in use, don't deploy this policy: they are missing from this inventory, and the move can lock people "+
			"out of them. Use the inventory that port49d has now. If you run the inventory service, port49 inventory export "+
			"saves it. Then read %s\n", indent, name, policy.JunosClassesPage)
	}
}

// adapterKey is the key an adapter change is to, as policy diff and platform
// upgrade both name it: platforms.<p>.<key>, and generic.<key> for the
// generic adapter, which every device of a platform with no adapter receives
// and no block writes.
func adapterKey(a policy.AdapterChange) string {
	if a.Platform == "generic" {
		return "generic." + a.Field
	}
	return "platforms." + a.Platform + "." + a.Field
}

// exportMode is what adapterFile writes a block's fallback note as.
type exportMode int

const (
	// exportShow prints fallback and fallback_note, and unreachable and
	// unreachable_note, apart, as port49 holds them.
	exportShow exportMode = iota
	// exportBlock writes the note under fallback, where the block wrote it,
	// commented as the operator's, so the file pastes back as a block:
	// fallback_note is port49's own record, which a block may not set, and
	// the set's measured text a block cannot change goes with it. verified,
	// port49's claim about its lab, is left out for the same reason.
	exportBlock
	// exportSet writes a platform set, which carries only what the lab
	// measured: the note is dropped (spec §8).
	exportSet
)

// notMeasured is the comment on a fallback level exportBlock folded a note
// into.
const notMeasured = "operator note, not measured"

// operatorListed is the comment on an unreachable rule exportBlock folded
// back from the operator's list.
const operatorListed = "operator-listed, not measured"

// adapterFile is d as an adapter file: `platforms: {name: ...}`, with a
// block's fallback note written as mode says (spec §8, §12).
func adapterFile(name string, d platform.Dialect, mode exportMode) ([]byte, error) {
	spec := platform.SpecOf(d)
	if mode == exportBlock {
		spec.Verified = nil
	}
	// A block's unreachable rules the set did not measure go back under
	// unreachable, commented as the operator's, and a set carries none of
	// them (task 14 review M7).
	var listed map[string][]string
	if mode != exportShow && spec.UnreachableNote != nil {
		if mode == exportBlock {
			listed = *spec.UnreachableNote
			unreachable := map[string][]string{}
			if spec.Unreachable != nil {
				for level, rules := range *spec.Unreachable {
					unreachable[level] = slices.Clone(rules)
				}
			}
			for level, rules := range listed {
				unreachable[level] = append(unreachable[level], rules...)
			}
			spec.Unreachable = &unreachable
		}
		spec.UnreachableNote = nil
	}
	var folded []string
	if mode != exportShow && spec.FallbackNote != nil {
		if mode == exportBlock {
			fallback := map[string]string{}
			if spec.Fallback != nil {
				fallback = maps.Clone(*spec.Fallback)
			}
			for level, note := range *spec.FallbackNote {
				fallback[level] = note
				folded = append(folded, level)
			}
			spec.Fallback = &fallback
		}
		spec.FallbackNote = nil
	}
	var doc yaml.Node
	if err := doc.Encode(map[string]map[string]platform.Spec{"platforms": {name: spec}}); err != nil {
		return nil, err
	}
	if unreachable := mappingValue(mappingValue(mappingValue(&doc, "platforms"), name), "unreachable"); unreachable != nil {
		for level, rules := range listed {
			if v := mappingValue(unreachable, level); v != nil && v.Kind == yaml.SequenceNode {
				for _, item := range v.Content {
					if slices.Contains(rules, item.Value) {
						item.LineComment = operatorListed
					}
				}
			}
		}
	}
	if fallback := mappingValue(mappingValue(mappingValue(&doc, "platforms"), name), "fallback"); fallback != nil {
		for _, level := range folded {
			if v := mappingValue(fallback, level); v != nil {
				v.LineComment = notMeasured
			}
		}
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// mappingValue is the value under key in a mapping node, or nil.
func mappingValue(n *yaml.Node, key string) *yaml.Node {
	if n != nil && n.Kind == yaml.DocumentNode && len(n.Content) == 1 {
		n = n.Content[0]
	}
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

// redactionLine is a pattern as redact.yaml writes it.
func redactionLine(r platform.Redaction) string {
	words := make([]string, len(r.Match))
	for i, w := range r.Match {
		words[i] = "'" + w + "'"
	}
	if r.From != nil {
		return fmt.Sprintf("{match: [%s], from: %d}", strings.Join(words, ", "), *r.From)
	}
	return fmt.Sprintf("{match: [%s], after: %s}", strings.Join(words, ", "), r.After)
}

func sortedNames(set map[string]platform.Dialect) []string {
	out := make([]string, 0, len(set))
	for name := range set {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// exportClasses prints a projected platform's reference device configuration
// (spec §8): the configuration its replies rest on, the bitless `remote`
// template, and each level's template and class where the adapter sends one,
// every class carrying idle-timeout from the least ceiling of
// the sessions the policy lands in it, port49d.yaml's
// session.max_session_age_default standing in for a role that names none
// (spec §5.6; §13 decision 21, decision 55 ruling 14). Loading it
// clears what is written under each template, and not what reaches one from
// outside — a group applied from above, a deactivated or protected ancestor
// (platform.ReferenceClasses) — so the explanation says check-config is what
// proves the device. A compliance tool checks devices against it; port49
// never logs into one. The explanation goes to stderr: Junos answers
// `unknown command: #` to a comment line, so stdout holds none.
//
// A device_config line redaction changed — a block's `tacplus-server ...
// secret` — is the exception: it prints on stdout as a `#` comment, which
// `load set terminal` does not apply. Loaded, the marker would replace the
// device's TACACS+ secret, and every login would fall to local. stderr counts those lines, each one the
// operator writes by hand with its real value; check-config reads the
// unredacted floor, so it reports the line missing until the device carries
// it (task 13 re-review I4). hidden names them by index in d.DeviceConfig,
// and any line carrying the marker is one whatever hidden says.
func exportClasses(stdout, stderr io.Writer, name, platformName string, d platform.Dialect, cfgPath string, a adapters,
	p *policy.Policy, hidden map[int]bool) int {
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return 1
	}
	age, err := config.MaxSessionAge(raw)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %s: %v\n", name, cfgPath, err)
		return 1
	}
	ages := platform.ClassAges{Default: age}
	if p != nil {
		if ages, err = p.ClassAges(platformName, age, time.Now()); err != nil {
			fmt.Fprintf(stderr, "%s: %s: %v\n", name, platformName, err)
			return 1
		}
	}
	lines, err := platform.ReferenceClasses(d, ages)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %s: %v\n", name, platformName, err)
		return 1
	}
	setName := a.set
	if p != nil {
		setName = p.PlatformSet()
	}
	classes, _ := platform.ClassNames(d, ages)
	var each []string
	for _, class := range classes {
		switch got, ok := ages.ByClass[class]; {
		case p == nil:
			each = append(each, fmt.Sprintf("%s %s", class, ages.Default))
		case ok && got == 0:
			each = append(each, class+" never (every session in it is never: no idle-timeout line)")
		case ok:
			each = append(each, fmt.Sprintf("%s %s (the shortest max_session_age of the roles that land in it)", class, got))
		default:
			each = append(each, fmt.Sprintf("%s %s (session.max_session_age_default: no session lands in it)", class,
				ages.Default))
		}
	}
	says := fmt.Sprintf("each class's longest session in whole minutes (%s)", strings.Join(each, "; "))
	shared := ""
	switch {
	case p == nil:
		says = fmt.Sprintf("session.max_session_age_default in whole minutes for every class (%s)",
			strings.Join(each, "; "))
		shared = " No policy was read (no --policy), so every class carries the default; `port49 devices " +
			"check-config` holds each class to the policy's roles, so this reference fails it on every device " +
			"where a role is shorter: rerun with --policy."
	case d.BitDelivery != platform.BitDeliveryLocalUserName:
		shared = " Every " + platformName + " session lands in " + platform.RemoteClass + ", so this is the shortest " +
			"max_session_age of any role on any " + platformName + " device."
	}
	fmt.Fprintf(stderr, "%s: %s, platform set %s: load only the `set` and `delete` lines, with `load set terminal`. "+
		"Each class and user is deleted before it is set, which clears what was written under it. It does not clear "+
		"what reaches it from elsewhere: a configuration group applied from above still applies to the class, a "+
		"deactivated statement above it leaves the lines inactive, and a protected one fails the load. To check that "+
		"these classes and users hold exactly this on a device, run `port49 devices check-config --port49d-config` on its whole "+
		"`show configuration | display set`. idle-timeout is %s. The device doesn't ask port49 again after login, so "+
		"port49 can't end a session there. This timer ends an idle one.%s\n", name, platformName, setName, says, shared)
	held := 0
	for i, line := range lines {
		if i < len(d.DeviceConfig) && hidden[i] || strings.Contains(line, platform.Redacted) {
			held++
			line = "# " + strings.ReplaceAll(line, platform.Redacted, "<set this yourself: redacted>")
		}
		fmt.Fprintln(stdout, line)
	}
	if held > 0 {
		fmt.Fprintf(stderr, "%s: %s: %d device_config lines carry a secret, so each is printed as a # comment that "+
			"`load set terminal` does not apply: write each by hand with its real value; check-config reports it "+
			"MISSING until the device carries it\n", name, platformName, held)
	}
	return 0
}

// referenceDeviceConfig is the device_config floor check-config holds a
// device to (Policy.ConfigDialect), so the reference prints the same lines —
// one a `replace: true` block drops is still one the check reports missing —
// redacted, with the index of every line redaction changed.
func referenceDeviceConfig(p *policy.Policy, platformName string, patterns []platform.Redaction,
	secret map[string]bool) ([]string, map[int]bool, error) {
	floor, err := p.ConfigDialect(platformName)
	if err != nil {
		return nil, nil, err
	}
	shown := platform.RedactAdapter(patterns, secret, floor).DeviceConfig
	hidden := map[int]bool{}
	for i, line := range shown {
		if line != floor.DeviceConfig[i] {
			hidden[i] = true
		}
	}
	return shown, hidden, nil
}
