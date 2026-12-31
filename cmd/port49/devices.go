package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/cmdhelp"
	daemonconfig "github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/internal/username"
)

// checkConfig is `port49 devices check-config` (spec §5.6, §6): a device's
// configuration, as `show running-config` prints it, read against the
// policy's adapter for its platform. A device-local account named as a
// username port49 serves on that device is a collision the spec forbids —
// such a session's commands arrive under the same username and are
// authorized at the level port49 granted that username there — each line
// the adapter's checks name is one the spec says the device must not carry,
// and each device_config line the configuration lacks is one the adapter's
// renderings depend on (IOS-XE's level-7 command method list, spec §6). The
// set's lines and checks are the floor under a `platforms:` block's
// (Policy.ConfigDialect). It exits 1 on any of them. port49 never logs into a
// device; this reads a file a compliance tool fetched (spec §8,
// "Verification").
//
// --batch is the CI form: each CONFIGFILE is read against the inventory device
// its file name names, as it is (Oxidized writes an FQDN) or less its last
// extension (srx-01.conf is srx-01), every file is checked whatever one before
// it found, and the exit is the worst any file's check exits, with a summary
// line of the files checked and failed (decision 44 ruling 8). Its --port49d-config
// is the whole run's: a projected device reads it (and without it exits 2), a
// device on a platform that projects nothing ignores it, so a mixed fleet
// passes in one run.
//
// On a projected platform it also reads the configuration, as
// platform.ConfigCapture prints it, groups' statements expanded where they
// land, against the reference `platform export --classes` writes, whose
// idle-timeouts come from the policy's roles and --port49d-config's port49d.yaml, which is then required:
// every reference line the device lacks, and every line under a template
// class or user the reference does not write and that is not harmless
// (checkRun.templateCheck; plan 5b pre-flight I8; decision 44 rulings 7 and 9). A
// class carrying more than the reference is every subject at that template
// running more than port49 proved, so it fails, as does a capture it cannot
// read or one taken without `display inheritance`. A management service
// whose RPCs a deny does not bind is a finding too, read from the same
// capture (platform.CheckServices).
//
// A device's configuration is full of secrets — communities, keys, enable
// secrets, a URL's password — so every line of it this prints is redacted by
// every pattern that applies under the policy, and a line that could not be
// read is never quoted (spec §5.8).
func checkConfig(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("port49 devices check-config", flag.ContinueOnError)
	setHelp(fs, stderr)
	var files policyFiles
	files.register(fs)
	device := fs.String("device", "", "The device the configuration file is from, by its name in the inventory. Use this "+
		"to check one file.")
	cfgPath := fs.String("port49d-config", "", "Your port49d.yaml. Needed for a platform whose login classes port49 checks, such "+
		"as Junos, and refused for any other unless you use --batch. Only its session time limit is used, and no "+
		"secret is read.")
	batch := fs.Bool("batch", false, "Check many files. Each must be named after its device: leaf1 or leaf1.conf for "+
		"leaf1.")
	if err := cmdhelp.Parse(fs, args); err != nil {
		return 2
	}
	switch {
	case files.missing():
		return needsFiles(fs)
	case *batch && *device != "":
		return cmdhelp.Wrong(fs, "use --device or --batch, not both")
	case *batch && fs.NArg() == 0:
		return cmdhelp.Wrong(fs, "name the configuration files to check")
	case !*batch && *device == "":
		return cmdhelp.Wrong(fs, "name the device with --device, or check many files with --batch")
	case !*batch && fs.NArg() == 0:
		return cmdhelp.Wrong(fs, "name the configuration file to check")
	case !*batch && fs.NArg() > 1:
		return cmdhelp.Wrong(fs, "%s; --batch checks more than one file", cmdhelp.Extra(fs, 1))
	}
	out, errOut, flush := redactOutput(stdout, stderr)
	defer flush()
	stdout, stderr = out, errOut
	p, err := files.load()
	if err != nil {
		fmt.Fprintln(stderr, "port49 devices check-config:", err)
		return 1
	}
	out.learn(p)
	errOut.learn(p)
	c := checkRun{p: p, files: files, cfgPath: *cfgPath, batch: *batch, stdout: stdout, stderr: stderr,
		ages: map[string]platform.ClassAges{}}
	if !*batch {
		return c.one(*device, fs.Arg(0))
	}
	// Every file is checked whatever one before it found (decision 44
	// ruling 8): a CI run reports the fleet, not its first failure.
	worst, checked := 0, 0
	var failed []string
	seen := map[string]bool{}
	for _, file := range fs.Args() {
		// A path given twice is one capture; two paths that name the same
		// device are two.
		if seen[file] {
			continue
		}
		seen[file] = true
		checked++
		// The name as it is where the inventory has it (Oxidized's files,
		// an FQDN), else less its last extension.
		asIs := filepath.Base(file)
		name := asIs
		if _, ok := p.Device(name); !ok {
			name = strings.TrimSuffix(asIs, filepath.Ext(asIs))
		}
		code := 0
		if _, ok := p.Device(name); !ok {
			tried := fmt.Sprintf("%q", asIs)
			if name != asIs {
				tried += fmt.Sprintf(" or %q", name)
			}
			fmt.Fprintf(stderr, "port49 devices check-config: %s: no inventory device %s. Under --batch a file is "+
				"named after its device (srx-01.conf for srx-01): rename the file or add the device to the inventory\n",
				file, tried)
			code = 1
		} else {
			code = c.one(name, file)
		}
		if code != 0 {
			failed = append(failed, file)
		}
		worst = max(worst, code)
	}
	fmt.Fprintf(stdout, "batch: %d configurations checked, %d failed\n", checked, len(failed))
	if len(failed) > 0 {
		fmt.Fprintf(stdout, "batch: failed: %s\n", strings.Join(failed, " "))
	}
	return worst
}

// checkRun is what every file of one check-config run is read against.
type checkRun struct {
	p              *policy.Policy
	files          policyFiles
	cfgPath        string
	batch          bool // --port49d-config is the run's, so a device that projects nothing ignores it
	stdout, stderr io.Writer
	// ages caches each platform's class ages for the run: they are the fleet's
	// policy read once, not per capture. onClassAges, when set, is called for
	// each platform computed, for a test to count.
	ages        map[string]platform.ClassAges
	onClassAges func(platformName string)
}

// classAges is platformName's template class ages, computed once per run: the
// default is cfgPath's session.max_session_age_default, decoded as strictly
// as the daemon decodes it with no key or secret resolved (config.
// MaxSessionAge; spec §13, decision 21), and each class takes the least
// ceiling of the sessions the policy lands in it (decision 55 ruling 14).
func (c checkRun) classAges(platformName string) (platform.ClassAges, error) {
	if ages, ok := c.ages[platformName]; ok {
		return ages, nil
	}
	raw, err := os.ReadFile(c.cfgPath)
	if err != nil {
		return platform.ClassAges{}, err
	}
	def, err := daemonconfig.MaxSessionAge(raw)
	if err != nil {
		return platform.ClassAges{}, fmt.Errorf("%s: %w", c.cfgPath, err)
	}
	if c.onClassAges != nil {
		c.onClassAges(platformName)
	}
	ages, err := c.p.ClassAges(platformName, def, time.Now())
	if err != nil {
		return platform.ClassAges{}, fmt.Errorf("%s: %w", c.cfgPath, err)
	}
	if c.ages != nil {
		c.ages[platformName] = ages
	}
	return ages, nil
}

// one checks file as device's configuration and prints its findings: 0 clean,
// 1 a finding or a file it could not read, 2 a usage or nothing-checked
// outcome, as a single check-config exits.
func (c checkRun) one(device, file string) int {
	p, stdout, stderr := c.p, c.stdout, c.stderr
	rules := p.Redactions()
	redact := func(line string) string { return platform.RedactConfigLine(rules, line) }
	d, ok := p.Device(device)
	if !ok {
		fmt.Fprintf(stderr, "port49 devices check-config: device %q is not in the inventory. Check the --device "+
			"name against the inventory\n", device)
		return 1
	}
	config, err := os.ReadFile(file)
	if err != nil {
		fmt.Fprintln(stderr, "port49 devices check-config:", err)
		return 1
	}
	// Under --batch every line about a file names it: in a CI log of a fleet
	// a line that does not is one nobody can place.
	who := "port49 devices check-config:"
	if c.batch {
		who += " " + file + ":"
	}
	served, groups, err := p.ServedUsernames(device, time.Now())
	if err != nil {
		fmt.Fprintln(stderr, who, err)
		return 1
	}
	dialect, err := p.ConfigDialect(d.Platform)
	if err != nil {
		fmt.Fprintln(stderr, who, err)
		return 1
	}
	switch {
	case dialect.Projected() && c.cfgPath == "":
		fmt.Fprintf(stderr, "%s on %s port49 sends each session's command rules at login, so check-config "+
			"compares the device's template login classes with port49's reference, whose idle timeouts need "+
			"port49d.yaml: pass --port49d-config with the path to your port49d.yaml\n", who, d.Platform)
		return 2
	case !dialect.Projected() && c.cfgPath != "" && !c.batch:
		fmt.Fprintf(stderr, "%s --port49d-config is only for a platform whose login classes port49 checks, and %s is not one. "+
			"Run this again without it\n", who, d.Platform)
		return 2
	}
	// An adapter with nothing to read a configuration against — the generic
	// one an unknown platform gets, as the daemon resolves it — would report
	// every device clean: at 3am "0 findings" reads as no collision, where
	// nothing was looked for (final review I4).
	if len(dialect.LocalAccounts) == 0 && len(dialect.DeviceConfig) == 0 && len(dialect.ConfigChecks) == 0 {
		fmt.Fprintf(stderr, "%s nothing checked: %s has no config checks, so port49 could not look for anything "+
			"on this device: it doesn't know how the configuration names a local account or which lines are unsafe. "+
			"Add local_accounts, device_config or config_checks for it in a platforms: block in the policy\n",
			who, d.Platform)
		return 2
	}
	accounts, findings, err := dialect.ReadConfig(config)
	if err != nil {
		fmt.Fprintf(stderr, "port49 devices check-config: %s: %v\n", file, err)
		return 1
	}
	missing, err := platform.Missing(config, dialect.DeviceConfig)
	if err != nil {
		fmt.Fprintf(stderr, "port49 devices check-config: %s: %v\n", file, err)
		return 1
	}
	var templateMissing []string
	var drift, services []platform.ConfigFinding
	if dialect.Projected() {
		if templateMissing, drift, err = c.templateCheck(dialect, d.Platform, file, config); err != nil {
			// The error leads with the file (or port49d.yaml), so it takes
			// no file prefix of its own.
			fmt.Fprintln(stderr, "port49 devices check-config:", err)
			return 1
		}
		// Where a deny does not bind the RPCs a management service serves,
		// every such service but the CLI's fails the device (plan 5b
		// Task 14, branch M).
		if services, err = platform.CheckServices(dialect, config); err != nil {
			fmt.Fprintf(stderr, "port49 devices check-config: %s: %v\n", file, err)
			return 1
		}
	}
	failed := 0
	for _, line := range templateMissing {
		failed++
		fmt.Fprintf(stdout, "TEMPLATE: %s: %s: the device is missing this line of port49's reference login "+
			"classes, so sessions on that template don't get exactly the access port49 checked. Load `port49 "+
			"platform export --classes`. %s\n", file, line, platform.LoadCare)
	}
	for _, f := range drift {
		failed++
		fmt.Fprintf(stdout, "TEMPLATE: %s:%d: %s: %s\n", file, f.Line, redact(f.Text), f.Says)
	}
	for _, f := range services {
		failed++
		fmt.Fprintf(stdout, "SERVICE: %s:%d: %s: %s\n", file, f.Line, redact(f.Text), f.Says)
	}
	for _, a := range accounts {
		// The daemon looks a context up by the canonical form of the username
		// the device sends (spec §2), so a local NOC, CORP\noc or noc@corp
		// reaches the port49 noc's context as a local noc would.
		if subject, ok := served[username.Canonical(strings.Trim(a.Name, `"`))]; ok {
			failed++
			fmt.Fprintf(stdout, "COLLISION: %s:%d: a device-local account %q has the same name port49 uses for "+
				"the user or service %s on %s, so a login to that local account may get port49's access for that name. "+
				"Rename the local account. If it is your break-glass account, create the new one and test it before "+
				"you delete the old one\n", file, a.Line, a.Name, subject, device)
		}
	}
	for _, f := range findings {
		failed++
		check := dialect.ConfigChecks[f.Check]
		if platform.ShippedConfigCheck(check) {
			// A set's check reads a method list or an authentication order:
			// the line is echoed, redacted.
			says := platform.PlainSays(check)
			if f.Absent && !hasHostname(config) {
				// The finding stands on a line the configuration lacks, and a capture with no hostname line may be
				// partial: it may have left that line out. That comes first, so a partial capture is read as one. The
				// line that opens the console is in the capture, so the finding still fails the run.
				says = "The capture has no hostname line, so it may be partial and have left the enable password " +
					"or secret out: capture the whole show running-config and check again. If it is the whole configuration, " + says
			}
			fmt.Fprintf(stdout, "CONFIG: %s:%d: %s: %s\n", file, f.Line, platform.EchoConfigLine(rules, f.Text), says)
			continue
		}
		// A block's check may match any line, and the patterns are
		// best-effort: the line is not echoed, and the check is named by its
		// key and index in the block's list. The operator has the file.
		key := fmt.Sprintf("platforms.%s.config_checks[%d]", d.Platform,
			slices.Index(p.Dialect(d.Platform).ConfigChecks, check))
		fmt.Fprintf(stdout, "CONFIG: %s:%d: %s: %s\n", file, f.Line, key,
			platform.RedactConfigCheck(rules, check).Says)
	}
	for _, line := range missing {
		failed++
		fmt.Fprintf(stdout, "MISSING: %s: %s: the device is missing this line, and port49's %s privilege levels "+
			"depend on it: without it a level doesn't give the access port49 expects. %s (%s)\n",
			file, redact(line), d.Platform, platform.AddSays(line), whereWritten(c.files, p.PlatformSet(), d.Platform, line))
	}
	// A partial capture, `| section aaa`, reads every line outside it as
	// missing (task 17 review, parked). A whole running-config names its
	// host; one that does not is said to be possibly partial.
	if len(missing)+len(templateMissing) > 0 && !hasHostname(config) {
		fmt.Fprintf(stdout, "note: the configuration has no hostname line, so it may be a partial capture (| section "+
			"...), and a MISSING line may be in the part left out. Check the whole show running-config\n")
	}
	// A policy pinned to an older set silently lacks the checks a newer set added.
	if sets := platform.Sets(); len(sets) > 0 {
		if newest := sets[len(sets)-1]; newest != p.PlatformSet() {
			older, _ := platform.Set(p.PlatformSet())
			newer, _ := platform.Set(newest)
			if slices.ContainsFunc(newer[d.Platform].ConfigChecks, func(c platform.ConfigCheck) bool {
				return !slices.Contains(older[d.Platform].ConfigChecks, c)
			}) {
				fmt.Fprintf(stdout, "note: platform set %s is older than %s, which has config checks for %s that this set "+
					"lacks: run port49 platform upgrade to see what moving the pin would change\n", p.PlatformSet(), newest, d.Platform)
			}
		}
	}
	// Half an adapter checks half: what it could not look for is said, so
	// the summary line is not read as covering it.
	if len(dialect.LocalAccounts) == 0 {
		fmt.Fprintf(stdout, "note: local-account collisions were not checked: port49 doesn't know how a %s "+
			"configuration names an account (no local_accounts for the platform)\n", d.Platform)
	}
	if len(dialect.DeviceConfig) == 0 && len(dialect.ConfigChecks) == 0 {
		fmt.Fprintf(stdout, "note: no configuration line was checked: port49 has no required or unsafe lines for %s "+
			"(no device_config or config_checks)\n", d.Platform)
	}
	for _, g := range groups {
		fmt.Fprintf(stdout, "note: the port49 group or service %s can log in to %s, but its usernames come from its directory entries, "+
			"so they were not checked for collisions\n", g, device)
	}
	fmt.Fprintf(stdout, "%d local accounts, %d usernames served on %s (%s), %d findings\n", len(accounts), len(served),
		device, d.Platform, failed)
	if failed > 0 {
		return 1
	}
	return 0
}

// templateCheck is check-config's reading of a projected platform's
// configuration against the reference (platform.TemplateDrift), at the class
// ages the run computed for the platform (classAges): the reference lines the
// device lacks, and the lines under a template it does not write. A device
// idle-timeout at or below a class's rendered one passes. Anything it cannot
// read is an error, never a clean device.
func (c checkRun) templateCheck(dialect platform.Dialect, platformName, configName string, config []byte) ([]string,
	[]platform.ConfigFinding, error) {
	ages, err := c.classAges(platformName)
	if err != nil {
		return nil, nil, err
	}
	missing, drift, err := platform.TemplateDrift(config, dialect, ages)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", configName, err)
	}
	return missing, drift, nil
}

// whereWritten is where a device_config line check-config requires can be
// read: a line the platform set holds the device to is in the set's adapter,
// which `platform show --policy` does not print where a block replaced its
// device_config; any other is the policy's block's (final review M7).
func whereWritten(files policyFiles, version, platformName, line string) string {
	if set, ok := platform.Set(version); ok {
		names := sortedNames(set)
		if i := slices.Index(names, platformName); i > 0 {
			names[0], names[i] = names[i], names[0]
		}
		for _, name := range names {
			if slices.Contains(set[name].DeviceConfig, line) {
				return fmt.Sprintf("the platform set's line: port49 platform show --set %s %s", version, name)
			}
		}
	}
	return fmt.Sprintf("the policy's platforms: block's line: port49 platform show --policy %s --inventory %s %s",
		files.policy, files.inventory, platformName)
}

// hasHostname reports whether config has a top-level hostname line, as a
// whole running-config on every platform with an adapter prints one set in
// the lab: `hostname leaf1`, or Junos's `host-name`.
func hasHostname(config []byte) bool {
	for _, line := range strings.Split(string(config), "\n") {
		f := strings.Fields(line)
		if len(f) > 0 && (f[0] == "hostname" || f[0] == "host-name" || len(f) > 3 && f[0] == "set" &&
			f[1] == "system" && f[2] == "host-name") {
			return true
		}
	}
	return false
}
