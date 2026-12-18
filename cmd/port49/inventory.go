package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/cmdhelp"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/edkey"
	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/policy"
)

// inventoryDiff is `port49 inventory diff` (spec §10, §12): what a change to
// the inventory does to the bundle — devices, addresses, keys, admission and
// scope membership, the security lines marked `!` as port49d writes them
// inventory_change records — and whether port49d would load it, by the
// checks its reload runs (bundle.Check and the limit on changed keys; with --new-policy,
// bundle.CheckAdmission for the policy's reload too). With --service it is
// the service's diff instead: from bundle --from to the one it publishes.
func inventoryDiff(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("port49 inventory diff", flag.ContinueOnError)
	setHelp(fs, stderr)
	polPath := fs.String("policy", "", "The policy file to check the inventories with.")
	newPol := fs.String("new-policy", "", "The policy file to check the new inventory with, when the policy changes too. "+
		"Default: --policy.")
	maxRemoved := fs.Int("max-removed-percent", 10, "Refuse a new inventory that takes more than this percent of "+
		"the devices out of service. port49d does the same, so use the number in your port49d.yaml "+
		"(inventory.max_removed_percent).")
	maxChanged := fs.Int("max-connection-changes", 3, "Refuse a new inventory that gives more than this many devices another "+
		"shared key, transport or address. port49d does the same, so use the number in your port49d.yaml (inventory.max_connection_changes).")
	cfgPath := fs.String("config", "", "Read both limits and inventory.allow_changes from this port49d.yaml instead. No secret is read.")
	svc := serviceFlags(fs)
	from := fs.Int64("from", 0, "With --service: the number of the older published inventory to compare with, 1 or more.")
	if err := cmdhelp.Parse(fs, args); err != nil {
		return 2
	}
	if svc.url != "" {
		for _, name := range []string{"policy", "new-policy", "max-removed-percent", "max-connection-changes", "config"} {
			if flagSet(fs, name) {
				return cmdhelp.Wrong(fs, "--%s doesn't go with --service", name)
			}
		}
		switch {
		case !svc.complete():
			return needsService(fs)
		case fs.NArg() != 0:
			return noWords(fs)
		case *from < 1:
			return cmdhelp.Wrong(fs, "--from must be 1 or more: the number of the older published inventory")
		}
		return serviceDiff(svc, *from, stdout, stderr)
	}
	for _, name := range []string{"ca", "cert", "key", "from"} {
		if fs.Lookup(name).Value.String() != "" && flagSet(fs, name) {
			return cmdhelp.Wrong(fs, "--%s needs --service", name)
		}
	}
	switch {
	case *polPath == "":
		return cmdhelp.Wrong(fs, "%s", cmdhelp.Missing(fs, "policy"))
	case fs.NArg() < 2:
		return cmdhelp.Wrong(fs, "name two inventory files, the old one and then the new one")
	case fs.NArg() > 2:
		return cmdhelp.Wrong(fs, "%s", cmdhelp.Extra(fs, 2))
	case *maxRemoved < 0 || *maxRemoved > 100:
		return cmdhelp.Wrong(fs, "--max-removed-percent must be between 0 and 100")
	case *maxChanged < 0:
		return cmdhelp.Wrong(fs, "--max-connection-changes must be 0 or more")
	}
	if *cfgPath != "" && flagSet(fs, "max-removed-percent") {
		return cmdhelp.Wrong(fs, "--config sets the bound from inventory.max_removed_percent; give one or the other")
	}
	if *cfgPath != "" && flagSet(fs, "max-connection-changes") {
		return cmdhelp.Wrong(fs, "--config sets the limit from inventory.max_connection_changes; give one or the other")
	}
	if *newPol == "" {
		*newPol = *polPath
	}
	// The policy's own keys: block names the keys; --config gives the limits.
	limits := config.InventoryLimits{MaxRemovedPercent: *maxRemoved, MaxConnectionChanges: *maxChanged}
	if *cfgPath != "" {
		raw, err := os.ReadFile(*cfgPath)
		if err != nil {
			fmt.Fprintln(stderr, "port49 inventory diff:", err)
			return 1
		}
		limits, err = config.InventoryLimitsOf(raw)
		if err != nil {
			fmt.Fprintf(stderr, "port49 inventory diff: %s: %v\n", *cfgPath, err)
			return 1
		}
	}
	bound := limits.MaxRemovedPercent
	env := policy.Env{}
	oldInv, newInv := fs.Arg(0), fs.Arg(1)
	old, err := bundle.Load(*polPath, oldInv, env)
	if err != nil {
		fmt.Fprintln(stderr, "port49 inventory diff: the bundle in force (--policy, OLD_INVENTORY):", loadFault(err))
		return 1
	}
	new, err := bundle.Load(*newPol, newInv, env)
	if err != nil {
		fmt.Fprintf(stdout, "refused: port49d would not load the new inventory: %s\n", loadFault(err))
		return 1
	}
	if !new.KeysDeclared() {
		// port49d refuses a policy with no keys: block, whatever the inventory says.
		fmt.Fprintln(stdout, "refused: port49d would not load the new bundle: the policy declares no keys: block "+
			"(decision 53 ruling 3); add the key sets beside key_groups, or `keys: {}` for a fleet all on TLS")
		return 1
	}
	now := time.Now()
	// check is what port49d's reload of the inventory alone refuses.
	check := func(old, new *policy.Policy) error {
		if err := bundle.Check(old, new, bound); err != nil {
			return err
		}
		changes := bundle.ConnectionChanges(old, new, now)
		id := bundle.ChangeID(changes)
		if len(changes) <= limits.MaxConnectionChanges || id == limits.AllowChanges {
			return nil
		}
		return fmt.Errorf("%s; those devices can't log in until each one is changed too; if that is planned, set "+
			"inventory.allow_changes: %s in port49d.yaml and send SIGHUP, and port49d takes exactly this change",
			bundle.TooManyConnectionChanges(changes, limits.MaxConnectionChanges), id)
	}
	if bytes.Equal(old.Raw(), new.Raw()) {
		// One file changed: one inventory reload, against the policy in force,
		// checked before the bundles are compared, as port49d does.
		rep := bundle.Diff(old, new, now)
		fmt.Fprintln(stdout, rep.Summary())
		if new.Bundle != old.Bundle {
			printChanges(stdout, rep, new)
		}
		if err := check(old, new); err != nil {
			fmt.Fprintf(stdout, "refused: %v\n", err)
			return 1
		}
		if new.Bundle == old.Bundle {
			fmt.Fprintf(stdout, "unchanged: the same inventory, respelled; bundle %s stays in force\n", old.Bundle)
			return 0
		}
		fmt.Fprintf(stdout, "ok: port49d would take the new inventory (inventory.max_removed_percent %d%%)\n", bound)
		return 0
	}
	// Both files changed: two reloads, each loading its file against the
	// other in force, bounded, and logged as its own swap. Each order is shown
	// step by step, as port49d would log it: a device that joins a scope in
	// one step and leaves it in the next is two inventory_change records.
	fmt.Fprintln(stdout, bundle.Diff(old, new, now).Summary())
	orders := []order{
		reloadOrder(stdout, now, old, new,
			func() (*policy.Policy, error) { return bundle.Load(*newPol, oldInv, env) },
			func(mid *policy.Policy) error { return redacted(bundle.CheckAdmission(old, mid, bound, now), old, mid) },
			func(mid *policy.Policy) error { return check(mid, new) },
			"policy", "inventory"),
		reloadOrder(stdout, now, old, new,
			func() (*policy.Policy, error) { return bundle.Load(*polPath, newInv, env) },
			func(mid *policy.Policy) error { return check(old, mid) },
			func(mid *policy.Policy) error { return redacted(bundle.CheckAdmission(mid, new, bound, now), mid, new) },
			"inventory", "policy"),
	}
	// An order whose first reload is taken and whose second is refused
	// leaves port49d on the bundle between: the refused file is tried again
	// only when the other file changes again (plan 6a, C3), and a SIGHUP
	// runs the same check on the same state. That fails the diff.
	stuck := false
	for _, o := range orders {
		if o.stuck != nil {
			stuck = true
			fmt.Fprintf(stdout, "refused: if the %s file lands first, port49d takes it, then refuses the %s file (%v) "+
				"and stays on that bundle until the %s file changes again\n", o.first, o.second, o.stuck, o.first)
		}
	}
	if stuck {
		return 1
	}
	// Otherwise an order refused is refused at its first reload, which swaps
	// nothing: the other file's reload runs next, as the other order.
	policyFirst, inventoryFirst := orders[0].err, orders[1].err
	switch {
	case policyFirst == nil && inventoryFirst == nil:
		fmt.Fprintf(stdout, "ok: port49d would take both, in either order (inventory.max_removed_percent %d%%)\n", bound)
	case policyFirst == nil || inventoryFirst == nil:
		first, then := "policy", "inventory"
		if policyFirst != nil {
			first, then = then, first
		}
		fmt.Fprintf(stdout, "ok: port49d would take both (inventory.max_removed_percent %d%%); if the %s file "+
			"lands first, its reload is refused until the %s file lands\n", bound, then, first)
	default:
		fmt.Fprintf(stdout, "refused: port49d would take both files in neither order\n")
		return 1
	}
	return 0
}

// redacted is err with every quoted value a rule of pols marks secret
// redacted (spec §5.8): the reload guard's causes quote policy text, and
// this output is a CI log (pre-flight I3).
func redacted(err error, pols ...*policy.Policy) error {
	if err == nil {
		return nil
	}
	line := err.Error()
	for _, p := range pols {
		line = platform.RedactQuoted(p.Redactions(), line)
	}
	return errors.New(line)
}

// order is one order of a two-file change's reloads: err is nil when both
// are taken, and stuck is the second reload's refusal when the first was
// taken, which leaves port49d on the bundle between.
type order struct {
	first, second string
	err, stuck    error
}

// reloadOrder prints two reloads in turn, first then second, as port49d runs
// them: the first file's loaded against the other in force (load) and
// bounded (firstCheck), then the second's (secondCheck). Each step taken is
// printed with its changes, the security ones marked as that swap's
// inventory_change records; a step refused swaps nothing and logs nothing.
// It ends with the order's verdict line.
func reloadOrder(w io.Writer, now time.Time, old, new *policy.Policy,
	load func() (*policy.Policy, error), firstCheck, secondCheck func(*policy.Policy) error,
	first, second string) order {
	heading := first + " file first"
	fmt.Fprintf(w, "%s:\n", heading)
	o := order{first: first, second: second}
	mid, err := load()
	var cerr error
	if err == nil {
		cerr = firstCheck(mid)
	}
	switch {
	case err != nil:
		o.err = fmt.Errorf("the %s reload is refused: port49d would not load it against the %s in force: %s",
			first, second, loadFault(err))
	case cerr != nil:
		o.err = fmt.Errorf("the %s reload is refused: %w", first, cerr)
	default:
		step(w, now, first, old, mid)
		if err := secondCheck(mid); err != nil {
			o.stuck = err
			o.err = fmt.Errorf("the %s reload after it is refused, and port49d stays on the bundle between: %w",
				second, err)
			break
		}
		step(w, now, second, mid, new)
	}
	if o.err != nil {
		fmt.Fprintf(w, "%s: %v\n", heading, o.err)
		return o
	}
	fmt.Fprintf(w, "%s: taken\n", heading)
	return o
}

// step prints one reload port49d takes: its summary line and its changes.
func step(w io.Writer, now time.Time, file string, from, to *policy.Policy) {
	rep := bundle.Diff(from, to, now)
	fmt.Fprintf(w, "the %s reload: %s\n", file, rep.Summary())
	printChanges(w, rep, to)
}

// printChanges is rep's changes, one per line, with to's addresses for an
// added device.
func printChanges(w io.Writer, rep bundle.Report, to *policy.Policy) {
	addresses := map[string]string{}
	for _, d := range to.Devices() {
		as := make([]string, len(d.Addresses))
		for i, a := range d.Addresses {
			as[i] = a.String()
		}
		addresses[d.Name] = strings.Join(as, ", ")
	}
	for _, c := range rep.Changes {
		fmt.Fprintln(w, c.Line(addresses[c.Device]))
	}
}

// loadFault is a load error with the file at fault named: an inventory
// fault names the inventory file, not the policy.
func loadFault(err error) string {
	var inv *bundle.InventoryError
	if errors.As(err, &inv) {
		return fmt.Sprintf("inventory %s: %v", inv.Path, inv.Err)
	}
	return err.Error()
}

// flagSet is whether name was given on the command line.
func flagSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) { set = set || f.Name == name })
	return set
}

// service is the flags that name the inventory service and the client's
// certificate for it.
type service struct{ url, ca, cert, key string }

func serviceFlags(fs *flag.FlagSet) *service {
	s := &service{}
	fs.StringVar(&s.url, "service", "", "The inventory service's address, https://HOST[:PORT].")
	fs.StringVar(&s.ca, "ca", "", "A PEM file with the CA that issued the service's certificate. Needed even for a "+
		"public CA.")
	fs.StringVar(&s.cert, "cert", "", "Your client certificate, a PEM file. The service must list its name: under "+
		"syncers for `port49 inventory sync`, under readers or syncers for the other commands.")
	fs.StringVar(&s.key, "key", "", "The private key of --cert, a PEM file. It is refused if every user on this computer "+
		"can read it.")
	return s
}

func (s *service) complete() bool { return s.url != "" && s.ca != "" && s.cert != "" && s.key != "" }

// needsService refuses a command line without every flag the service needs.
func needsService(fs *flag.FlagSet) int {
	return cmdhelp.Wrong(fs, "%s", cmdhelp.Missing(fs, "service", "ca", "cert", "key"))
}

// syncWait is how long `port49 inventory sync` waits for the service's
// answer: longer than the sync_timeout default, 5m, which bounds the sync
// itself (conflict scan F16). A variable for the test.
var syncWait = 6 * time.Minute

// inventorySync is `port49 inventory sync`: the service syncs now, as its
// timer would, and says what it did. syncCode has the exit codes.
func inventorySync(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("port49 inventory sync", flag.ContinueOnError)
	setHelp(fs, stderr)
	svc := serviceFlags(fs)
	showLeftOut := fs.Bool("show-left-out", false, "Also list every device that port49 can't serve: the ones it left out, "+
		"with the reason, and the ones with no address. Nothing is listed if the sync is refused.")
	dryRun := fs.Bool("dry-run", false, "Publish nothing. Show what a sync would change, and which new shared keys, "+
		"transports and addresses it would hold back.")
	allow := fs.String("allow-changes", "", "The ID of the held changes you looked at: sync, and let the ones on that list "+
		"through. Change the devices right after, because their logins fail until they match.")
	var devices stringsFlag
	fs.Var(&devices, "device", "With --allow-changes: let through only this device's change. Give the flag again for each "+
		"further device.")
	asJSON := fs.Bool("json", false, "Print the service's whole answer as JSON. `allow_id` in it is the ID for --allow-changes.")
	if err := cmdhelp.Parse(fs, args); err != nil {
		return 2
	}
	switch {
	case !svc.complete():
		return needsService(fs)
	case fs.NArg() != 0:
		return noWords(fs)
	case *dryRun && *allow != "":
		return cmdhelp.Wrong(fs, "give --dry-run or --allow-changes, not both")
	case flagSet(fs, "allow-changes") && !changeID.MatchString(*allow):
		return cmdhelp.Wrong(fs, "--allow-changes needs the ID that `port49 inventory sync --dry-run` prints, 8 digits and letters a to f")
	case len(devices) > 0 && *allow == "":
		return cmdhelp.Wrong(fs, "--device goes with --allow-changes")
	}
	c, err := inventory.NewClient(svc.url, svc.ca, svc.cert, svc.key)
	if err != nil {
		fmt.Fprintln(stderr, "port49 inventory sync:", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), syncWait)
	defer cancel()
	var res inventory.Result
	switch {
	case *dryRun:
		res, err = c.Preview(ctx)
	case *allow != "":
		res, err = c.Allow(ctx, *allow, devices)
	default:
		res, err = c.Sync(ctx)
	}
	if err != nil {
		// A connection never made asked for nothing. Only an ask sent and
		// not answered in time may still be running at the service.
		var ne net.Error
		switch {
		case errors.Is(err, inventory.ErrNoConnection):
			fmt.Fprintf(stderr, "port49 inventory sync: %v; no sync was asked for\n", err)
		case errors.Is(err, inventory.ErrUnknownChange):
			fmt.Fprintf(stderr, "port49 inventory sync: the service doesn't know change %s, so nothing was let through. A list is "+
				"kept for a day: run `port49 inventory sync --dry-run` again, look at the list and use its ID\n", *allow)
		case errors.Is(err, inventory.ErrNotOnList):
			fmt.Fprintf(stderr, "port49 inventory sync: a device you named is not on the list of change %s, so nothing was let "+
				"through. `port49 inventory sync --dry-run` shows the devices\n", *allow)
		case ctx.Err() == context.DeadlineExceeded || (errors.As(err, &ne) && ne.Timeout()):
			fmt.Fprintf(stderr, "port49 inventory sync: no answer within %v; the service may still finish the sync: "+
				"its log, or port49 inventory diff --service, says what it did\n", syncWait)
		default:
			fmt.Fprintln(stderr, "port49 inventory sync:", err)
		}
		return 1
	}
	if *allow != "" && len(res.Allowed) == 0 && len(res.StillHeld) == 0 && !*asJSON && (res.Outcome == "published" || res.Outcome == "unchanged") {
		fmt.Fprintf(stdout, "no device has a change of this list any more, so nothing was let through\n")
	}
	if *asJSON {
		if err := json.NewEncoder(stdout).Encode(res); err != nil {
			fmt.Fprintln(stderr, "port49 inventory sync:", err)
			return 1
		}
		return syncCode(res)
	}
	return printResult(stdout, res, *showLeftOut)
}

// changeID is the shape of an ID of held changes.
var changeID = regexp.MustCompile(`^[0-9a-f]{16}$`)

// syncCode is a sync's exit code: 0 for published and unchanged, 3 for the same without an answer from every source, 1 otherwise.
// It is 1 too for a dry run that would hold a change back, and if a change that was to be let through is held all the same.
func syncCode(res inventory.Result) int {
	if res.Outcome != "published" && res.Outcome != "unchanged" || res.DryRun && len(res.Held) > 0 || len(res.StillHeld) > 0 {
		return 1
	}
	if len(res.Unread) > 0 {
		return 3
	}
	return 0
}

// printUnread prints a line for each source whose devices are the ones published before, since it can't be read.
func printUnread(w io.Writer, res inventory.Result) {
	for _, u := range res.Unread {
		fmt.Fprintf(w, "  %s\n", inventory.Printable(u.Message))
	}
}

// printHeld prints what an operator let through, the devices that could not be held any longer, and what is held.
func printHeld(w io.Writer, res inventory.Result) {
	if len(res.Allowed) > 0 {
		fmt.Fprintf(w, "allowed: %s. Their logins fail until the devices match\n", inventory.Printable(bundle.ChangesText(res.Allowed)))
	}
	for _, l := range res.Released {
		fmt.Fprintf(w, "  %s\n", inventory.Printable(l))
	}
	if res.KeysReplaced != "" {
		fmt.Fprintf(w, "%s\n", inventory.Printable(res.KeysReplaced))
	}
	for _, l := range []string{res.StillHeldSummary, res.HeldSummary, res.ClaimsSummary} {
		if l != "" {
			fmt.Fprintf(w, "%s\n", inventory.Printable(l))
		}
	}
	if res.DryRun { // the summary names a few of them, and whoever allows the list has to see all
		for _, offTLS := range []bool{true, false} { // the moves off TLS first, as in the summary
			for _, c := range res.Held {
				if (c.From == "tls" && c.To != "tls") == offTLS {
					fmt.Fprintf(w, "  held: %s\n", inventory.Printable(c.Device+": "+c.Text()))
				}
			}
		}
		for _, c := range res.Claims {
			fmt.Fprintf(w, "  %s\n", inventory.Printable(c.Line()))
		}
	}
}

// diffWait is how long `port49 inventory diff --service` waits for the
// service's answer: a diff is a read, and the usage says so.
const diffWait = time.Minute

// serviceDiff is `port49 inventory diff --service`: what changed from bundle
// from to the one the service publishes, as the service judges it.
func serviceDiff(svc *service, from int64, stdout, stderr io.Writer) int {
	c, err := inventory.NewClient(svc.url, svc.ca, svc.cert, svc.key)
	if err != nil {
		fmt.Fprintln(stderr, "port49 inventory diff:", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), diffWait)
	defer cancel()
	d, err := c.Diff(ctx, from)
	if err != nil {
		fmt.Fprintln(stderr, "port49 inventory diff:", err)
		return 1
	}
	fmt.Fprintf(stdout, "bundle %d → %d: %s\n", d.From, d.To, inventory.Printable(d.Summary))
	for _, c := range d.Changes {
		fmt.Fprintln(stdout, inventory.Printable(c.Line("")))
	}
	return 0
}

// printResult is a sync's outcome as `port49 inventory sync` prints it, and
// its exit code (syncCode). Every string
// is the service's, so each is printed through inventory.Printable. full
// lists every device port49 can't serve, after the lines that sum them up.
func printResult(w io.Writer, res inventory.Result, full bool) int {
	switch res.Outcome {
	case "published":
		if res.DryRun {
			fmt.Fprintf(w, "dry run, nothing was published. A sync would publish: %s; %d quarantined\n",
				inventory.Printable(res.Summary), len(res.Quarantined))
		} else {
			fmt.Fprintf(w, "published bundle %d (%s): %s; %d quarantined\n", res.Sequence, inventory.Printable(res.Bundle),
				inventory.Printable(res.Summary), len(res.Quarantined))
		}
		printUnread(w, res)
		printHeld(w, res)
		for _, c := range res.Changes {
			fmt.Fprintln(w, inventory.Printable(c.Line("")))
		}
		for _, q := range res.Quarantined {
			fmt.Fprintf(w, "  device %s (%s) is quarantined against the service's policy: %s\n", inventory.Printable(q.Device),
				inventory.Printable(q.Platform), inventory.Printable(q.Cause))
		}
		for _, g := range res.Generic {
			fmt.Fprintf(w, "  %s\n", inventory.Printable(g.Line()))
		}
		for _, l := range res.LostDevices {
			fmt.Fprintf(w, "  %s\n", inventory.Printable(l))
		}
		printLeftOut(w, res, full)
		return syncCode(res)
	case "unchanged":
		switch {
		case res.DryRun && len(res.Held) > 0:
			fmt.Fprintf(w, "dry run, nothing was published. A sync would hold every change, and bundle %d stays\n", res.Sequence)
		case res.DryRun:
			fmt.Fprintf(w, "dry run: nothing would change, bundle %d is current\n", res.Sequence)
		default:
			fmt.Fprintf(w, "unchanged: bundle %d is current\n", res.Sequence)
		}
		printUnread(w, res)
		printHeld(w, res)
		for _, g := range res.Generic {
			fmt.Fprintf(w, "  %s\n", inventory.Printable(g.Line()))
		}
		printLeftOut(w, res, full)
		return syncCode(res)
	}
	still := "no bundle is published yet"
	if res.Sequence > 0 {
		still = fmt.Sprintf("still publishing bundle %d", res.Sequence)
	}
	switch {
	case res.DryRun && res.Outcome == "failed": // a sync may go on without a source that a dry run needs
		fmt.Fprint(w, "dry run, nothing was published. The dry run ")
	case res.DryRun:
		fmt.Fprint(w, "dry run, nothing was published. A sync would end like this: ")
	}
	fmt.Fprintf(w, "%s; %s: %s\n", inventory.Printable(res.Outcome), still, inventory.Printable(res.Reason))
	printUnread(w, res)
	return 1
}

// printLeftOut prints the lines that sum up the devices port49 can't serve and, with full, each one.
func printLeftOut(w io.Writer, res inventory.Result, full bool) {
	for _, l := range res.LeftOutSummary {
		fmt.Fprintf(w, "  %s\n", inventory.Printable(l))
	}
	if !full {
		return
	}
	for _, l := range res.LeftOut {
		fmt.Fprintf(w, "  left out: %s\n", inventory.Printable(l))
	}
	for _, l := range res.WithoutAddress {
		fmt.Fprintf(w, "  no address: %s\n", inventory.Printable(l))
	}
}

// stringsFlag is a flag given once per value.
type stringsFlag []string

func (f *stringsFlag) String() string     { return strings.Join(*f, ",") }
func (f *stringsFlag) Set(v string) error { *f = append(*f, v); return nil }

// inventoryExport is `port49 inventory export` (spec §12): the bundle the
// service publishes, or bundle --from from its history, opened against
// --verify-key as port49d opens it (decision 31), and its inventory written
// in inventory_file's schema — to --out, never over an existing file, or to
// standard output — so the offline tools keep an --inventory when no source
// is a file. A bundle that does not open writes nothing.
func inventoryExport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("port49 inventory export", flag.ContinueOnError)
	setHelp(fs, stderr)
	svc := serviceFlags(fs)
	var verify stringsFlag
	fs.Var(&verify, "verify-key", "The service's public key, signing.pub, to check the signature with. Give the flag "+
		"again for each further key.")
	from := fs.Int64("from", 0, "The number of an older published inventory to save, 1 or more. Default: the current one.")
	outPath := fs.String("out", "", "The file to write. It must not exist yet, and only you can read it. Default: "+
		"standard output.")
	if err := cmdhelp.Parse(fs, args); err != nil {
		return 2
	}
	// An explicit --from is a sequence, 1 or more: --from 0 is not "the
	// published bundle" by accident.
	switch {
	case !svc.complete():
		return needsService(fs)
	case len(verify) == 0:
		return cmdhelp.Wrong(fs, "it needs --verify-key")
	case flagSet(fs, "from") && *from < 1:
		return cmdhelp.Wrong(fs, "--from must be 1 or more: the number of an older published inventory")
	case fs.NArg() != 0:
		return noWords(fs)
	}
	var keys []ed25519.PublicKey
	for _, p := range verify {
		raw, err := os.ReadFile(p)
		var k ed25519.PublicKey
		if err == nil {
			k, err = edkey.ParseEd25519Public(raw, p)
		}
		if err != nil {
			fmt.Fprintln(stderr, "port49 inventory export: --verify-key:", err)
			return 1
		}
		keys = append(keys, k)
	}
	c, err := inventory.NewClient(svc.url, svc.ca, svc.cert, svc.key)
	if err != nil {
		fmt.Fprintln(stderr, "port49 inventory export:", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), diffWait)
	defer cancel()
	var raw []byte
	if *from > 0 {
		raw, err = c.BundleAt(ctx, *from)
	} else {
		raw, _, _, err = c.Bundle(ctx, "")
	}
	if err != nil {
		fmt.Fprintln(stderr, "port49 inventory export:", err)
		return 1
	}
	doc, inv, err := bundle.Open(raw, keys)
	if err != nil {
		fmt.Fprintf(stderr, "port49 inventory export: the service's bundle does not open under --verify-key: %s; "+
			"nothing is written\n", inventory.Printable(err.Error()))
		return 1
	}
	if *from > 0 && doc.Sequence != *from {
		// A genuine bundle, but not the one asked for (pre-flight M7).
		fmt.Fprintf(stderr, "port49 inventory export: the service answered bundle %d for --from %d; nothing is "+
			"written\n", doc.Sequence, *from)
		return 1
	}
	body, err := admission.EncodeFile(inv)
	if err != nil {
		fmt.Fprintln(stderr, "port49 inventory export:", err)
		return 1
	}
	// The service's scheme and host only: a path is the operator's text,
	// and the file is passed around.
	origin := "the service"
	if u, err := url.Parse(svc.url); err == nil {
		origin = inventory.Printable(u.Scheme + "://" + u.Host)
	}
	header := fmt.Sprintf("# port49 inventory export: bundle %d (%s), published %s, from %s.\n"+
		"# The inventory service's facts only: no key assignment (spec §13, decision 30).\n", doc.Sequence, doc.Bundle,
		doc.PublishedAt.Format(time.RFC3339), origin)
	body = append([]byte(header), body...)
	where := ""
	if *outPath == "" {
		// A short write is a truncated inventory that may still parse, as
		// part of the fleet: it fails the export.
		if _, err := stdout.Write(body); err != nil {
			fmt.Fprintln(stderr, "port49 inventory export: standard output:", err)
			return 1
		}
	} else {
		if err := writeNew(*outPath, body); err != nil {
			fmt.Fprintln(stderr, "port49 inventory export:", err)
			return 1
		}
		where = ", written to " + *outPath
	}
	fmt.Fprintf(stderr, "port49 inventory export: bundle %d, %d device(s)%s\n", doc.Sequence, len(inv.Devices), where)
	return 0
}

// writeNew writes body to path, which must not exist, 0600, and syncs it; a
// failure removes what it wrote. 0600: the fleet list and its addresses are
// not for the world, as plan 6b made the mirror 0640 (pre-flight M8).
func writeNew(path string, body []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			if fi, lerr := os.Lstat(path); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%s is a symbolic link; an export is never written through one", path)
			}
			return fmt.Errorf("%s exists; an export is written beside no old one", path)
		}
		return err
	}
	_, err = f.Write(body)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}
