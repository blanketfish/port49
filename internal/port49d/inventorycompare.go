package port49d

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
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
	"github.com/blanketfish/port49/internal/invcompare"
	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/internal/secretref"
	"github.com/blanketfish/port49/internal/termstyle"
)

// The exit codes of `port49d inventory compare`.
const (
	compareOK      = 0 // nothing would stop, and port49d would accept the list
	compareFailed  = 1 // the lists could not be compared
	compareUsage   = 2 // the command line is wrong
	compareStopped = 3 // logins would stop, or port49d would refuse the list
)

// compareShown is how many devices of each kind a compare lists unless --all is given.
const compareShown = 20

// compareWait bounds the ask of the service: a compare is a read.
const compareWait = time.Minute

// compareEnv is what a compare writes to and how.
type compareEnv struct {
	out, err io.Writer
	style    termstyle.Style
	now      func() time.Time
}

func osCompareEnv() compareEnv {
	return compareEnv{out: os.Stdout, err: os.Stderr, style: termstyle.New(os.Stdout, os.Getenv), now: time.Now}
}

// inventoryCmd is `port49d inventory COMMAND`.
func inventoryCmd(args []string, env compareEnv) int {
	fs := flag.NewFlagSet("port49d inventory", flag.ContinueOnError)
	setHelp(fs, env.err)
	if len(args) > 0 && args[0] == "compare" {
		return inventoryCompare(args[1:], env)
	}
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "-help") {
		fs.Usage()
		return compareUsage
	}
	return cmdhelp.Wrong(fs, "say which command to run: compare")
}

// listFlag is a flag given once for each value.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// deviceLine is one device in a report.
type deviceLine struct {
	Device    string   `json:"device"`
	Platform  string   `json:"platform,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
}

// changeLine is one device whose key, transport, address or platform would change.
type changeLine struct {
	Device string `json:"device"`
	// Kind is connection (key, transport or address) or platform.
	Kind string `json:"kind"`
	From string `json:"from"`
	To   string `json:"to"`
	// Text is the change in words, such as "key prod_key → key lab_key".
	Text string `json:"text"`
	// Effect is what the change does, in a sentence.
	Effect string `json:"effect"`
}

type compareSide struct {
	Source  string `json:"source"`
	Devices int    `json:"devices"`
	List    int64  `json:"list,omitempty"`
}

// compareReport is what a compare found, as --json prints it.
type compareReport struct {
	Service         string       `json:"service"`
	Current         compareSide  `json:"current"`
	New             compareSide  `json:"new"`
	Same            bool         `json:"same"`
	Missing         []deviceLine `json:"missing"`
	Refused         []deviceLine `json:"refused"`
	Changed         []changeLine `json:"changed"`
	NoAccess        []string     `json:"no_access"`
	Added           []deviceLine `json:"added"`
	Other           []string     `json:"other_changes"`
	LoginsWouldStop bool         `json:"logins_would_stop"`
	Accepted        bool         `json:"accepted"`
	Refusal         string       `json:"refusal,omitempty"`
	Next            string       `json:"next"`
	Note            string       `json:"note,omitempty"`
}

// inventoryCompare is `port49d inventory compare URL`: it asks the inventory service for its list, checks the signature,
// and says what port49d would do with it in place of the list port49d has now. It writes and switches nothing.
func inventoryCompare(args []string, env compareEnv) int {
	fs := flag.NewFlagSet("port49d inventory compare", flag.ContinueOnError)
	setHelp(fs, env.err)
	cfgPath := fs.String("config", "/etc/port49/port49d.yaml", "The config file port49d starts with. It names the policy, the "+
		"inventory file, the limits, and the certificate and CA that port49d uses for etcd.")
	var verify listFlag
	fs.Var(&verify, "verify-key", "The inventory signing key's public file, signing.pub, to check the list with. Give the flag again for "+
		"each further file. Default: /etc/port49/inventory-signing.pub, or the keys in inventory.service.verify_key_files.")
	all := fs.Bool("all", false, "Print every device. Without it each list is cut after 20 devices, with the count that is left.")
	asJSON := fs.Bool("json", false, "Print the result as JSON with snake_case keys, for a script.")
	if cmdhelp.Parse(fs, args) != nil {
		return compareUsage
	}
	// The address may come before or after the flags.
	var rawURL string
	if fs.NArg() > 0 {
		rawURL = fs.Arg(0)
		if rest := fs.Args()[1:]; len(rest) > 0 {
			if cmdhelp.Parse(fs, rest) != nil {
				return compareUsage
			}
			if fs.NArg() > 0 {
				return cmdhelp.Wrong(fs, "give one address, and no other word")
			}
		}
	}
	if rawURL == "" {
		return cmdhelp.Wrong(fs, "give the address of the inventory service, such as https://HOST:8445")
	}
	if u, err := url.Parse(rawURL); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") ||
		u.RawQuery != "" || u.Fragment != "" {
		return cmdhelp.Wrong(fs, "the address is https://HOST[:PORT], with no user, path or query")
	}
	c := &comparison{env: env, rawURL: rawURL, cfgPath: *cfgPath, verify: verify, all: *all, asJSON: *asJSON}
	return c.run()
}

// comparison is one run of the command.
type comparison struct {
	env     compareEnv
	rawURL  string
	cfgPath string
	verify  []string
	all     bool
	asJSON  bool
}

func (c *comparison) fail(format string, a ...any) int {
	fmt.Fprintf(c.env.err, "port49d inventory compare: "+format+"\n", a...)
	return compareFailed
}

// origin is the service's scheme and host, which is what a line may say of its address.
func (c *comparison) origin() string {
	if u, err := url.Parse(c.rawURL); err == nil {
		return inventory.Printable(u.Scheme + "://" + u.Host)
	}
	return "the service"
}

func (c *comparison) run() int {
	// A checking resolver reads no secret: a compare needs none of port49d's keys.
	cfg, err := config.LoadWith(c.cfgPath, config.RoleDaemon, secretref.NewChecking())
	if err != nil {
		return c.fail("%v", err)
	}
	if cfg.Policy == nil {
		return c.fail("port49d.yaml has no policy: block, and without a policy there is no list of devices to compare. " +
			"Add the policy port49d runs with, then run this again")
	}
	creds, note, code := c.credentials(cfg)
	if code != 0 {
		return code
	}
	keys, code := c.verifyKeys(cfg)
	if code != 0 {
		return code
	}
	raw, err := readPolicyFile(cfg.Policy.File)
	if err != nil {
		return c.fail("%s %s: %v", policyKey(cfg), cfg.Policy.File, err)
	}
	// The list port49d has now.
	var oldInv admission.Inventory
	cur := compareSide{}
	if cfg.InventoryService != nil {
		p, err := readPersisted(cfg.InventoryService.StateDir, mustVerifyKeys(cfg))
		switch {
		case err != nil:
			return c.fail("the list port49d stored in %s can't be read: %v", cfg.InventoryService.StateDir, inventory.Printable(err.Error()))
		case p == nil:
			return c.fail("port49d has not stored a list yet in %s, so there is nothing to compare with. Start port49d and let it take "+
				"a list from %s first; then run this again", cfg.InventoryService.StateDir, inventory.Printable(cfg.InventoryService.URL))
		}
		oldInv = p.Inv
		cur = compareSide{Source: "the list port49d stored from the inventory service", List: p.Doc.Sequence}
	} else {
		inv, _, err := fencedInventory(cfg)
		if err != nil {
			return c.fail("port49d can't read the inventory file it uses now: %v. Compare needs that list; "+
				"set inventory_file in port49d.yaml to the file port49d reads", err)
		}
		oldInv = inv
		cur = compareSide{Source: "inventory file " + cfg.InventoryFile}
	}
	old, err := parseBundle(cfg, raw, oldInv)
	if err != nil {
		return c.fail("port49d would not start with the list it has now, so there is nothing to compare with: %v", err)
	}

	client, err := inventory.NewClient(c.rawURL, creds.ca, creds.cert, creds.key)
	if err != nil {
		return c.fail("%v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), compareWait)
	defer cancel()
	doc, newInv, err := invcompare.Fetch(ctx, client, keys, 0)
	if err != nil {
		return c.fail("%s", c.serviceFault(err, creds))
	}

	r := compareReport{Service: c.origin(), Current: cur, Note: note, Missing: []deviceLine{}, Refused: []deviceLine{},
		Changed: []changeLine{}, NoAccess: []string{}, Added: []deviceLine{}, Other: []string{}}
	r.Current.Devices = len(old.Devices())
	r.New = compareSide{Source: "the inventory service's list", Devices: len(newInv.Devices), List: doc.Sequence}

	// What port49d would do with the list: the load it makes of any list, then its reload's checks.
	now := c.env.now()
	var refusal string
	var next *policy.Policy
	loadCfg := cfg
	loadCfg.Inventory = newInv
	if loadCfg.InventoryService == nil {
		// After the move the list comes from the service, and a refusal says where to look for it.
		loadCfg.InventoryService = &config.InventoryServiceConfig{}
	}
	if next, err = startPolicy(loadCfg, raw, "the inventory service's list"); err != nil {
		refusal = fmt.Sprintf("port49d would not load the new list: %v", err)
	} else if err := invcompare.Check(old, next, cfg.InventoryLimits, now); err != nil {
		refusal = err.Error()
	}
	if next != nil {
		c.describe(&r, old, next, now)
	}
	if refusal != "" {
		r.Refusal = inventory.Printable(platform.RedactQuoted(old.Redactions(), refusal))
		if next != nil {
			r.Refusal = inventory.Printable(platform.RedactQuoted(next.Redactions(), r.Refusal))
		}
	}
	r.Accepted = refusal == ""
	r.LoginsWouldStop = len(r.Missing)+len(r.Refused)+len(r.NoAccess)+countConnection(r.Changed) > 0
	r.Same = next != nil && next.Bundle == old.Bundle
	r.Next = nextStep(r)
	if c.asJSON {
		enc := json.NewEncoder(c.env.out)
		enc.SetIndent("", "  ")
		_ = enc.Encode(r)
	} else {
		c.print(r)
	}
	if !r.Accepted || r.LoginsWouldStop {
		return compareStopped
	}
	return compareOK
}

func countConnection(cs []changeLine) int {
	n := 0
	for _, c := range cs {
		if c.Kind == "connection" {
			n++
		}
	}
	return n
}

// credentials are the files port49d shows the service and trusts it by.
type credentials struct{ ca, cert, key string }

// credentials is what port49d already has: the inventory.service block's, or the etcd certificate and CA. A file this user
// can't read is said now, before the service is asked.
func (c *comparison) credentials(cfg config.Config) (credentials, string, int) {
	var cr credentials
	var note string
	switch s := cfg.InventoryService; {
	case s != nil:
		cr = credentials{s.CAFile, s.TLSCertFile, s.TLSKeyFile}
		note = fmt.Sprintf("port49d.yaml already takes its devices from the inventory service (%s), so this compares the new "+
			"list with the one port49d has stored from it", inventory.Printable(s.URL))
	default:
		st := cfg.Stores.Directory
		if st.Backend != config.BackendEtcd || st.Etcd == nil {
			st = cfg.Stores.Session
		}
		if st.Backend != config.BackendEtcd || st.Etcd == nil {
			return cr, "", c.fail("port49d has no certificate to show the inventory service: its stores are in memory, so port49d.yaml " +
				"names no etcd certificate. Use `port49 inventory export` and `port49 inventory diff` with a certificate that " +
				"the service lists under readers")
		}
		cr = credentials{st.Etcd.CAFile, st.Etcd.Daemon.CertFile, st.Etcd.Daemon.KeyFile}
	}
	for _, f := range []string{cr.ca, cr.cert, cr.key} {
		fh, err := os.Open(f)
		switch {
		case err == nil:
			fh.Close()
		case errors.Is(err, fs.ErrPermission):
			return cr, "", c.fail("this user can't read %s. Run it as root or the user port49d runs as: "+
				"sudo port49d inventory compare %s", f, c.rawURL)
		case errors.Is(err, fs.ErrNotExist):
			return cr, "", c.fail("%s is not there. It is the CA or certificate that port49d.yaml names for talking to etcd; "+
				"compare uses the same ones for the inventory service", f)
		default:
			return cr, "", c.fail("%v", err)
		}
	}
	return cr, note, 0
}

// verifyKeys are the public keys the list must verify under.
func (c *comparison) verifyKeys(cfg config.Config) ([]ed25519.PublicKey, int) {
	files := c.verify
	if len(files) == 0 && cfg.InventoryService != nil {
		files = cfg.InventoryService.VerifyKeyFiles
	}
	if len(files) == 0 {
		def := config.Layout.InventoryVerifyKey()
		if _, err := os.Stat(def); err != nil {
			return nil, c.fail("there is no inventory signing key at %s, and the signature is always checked. Pass the public file of the "+
				"service's inventory signing key, signing.pub, with --verify-key FILE", def)
		}
		files = []string{def}
	}
	var keys []ed25519.PublicKey
	for _, p := range files {
		raw, err := os.ReadFile(p)
		var k ed25519.PublicKey
		if err == nil {
			k, err = edkey.ParseEd25519Public(raw, p)
		}
		if err != nil {
			return nil, c.fail("--verify-key: %v", err)
		}
		keys = append(keys, k)
	}
	return keys, 0
}

// mustVerifyKeys are the keys inventory.service names, which Load has already read.
func mustVerifyKeys(cfg config.Config) []ed25519.PublicKey {
	keys, _ := config.VerifyKeys(cfg.InventoryService.VerifyKeyFiles)
	return keys
}

// serviceFault says what is wrong when the service did not give a list, and what to do.
func (c *comparison) serviceFault(err error, cr credentials) string {
	var open *invcompare.OpenError
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	var invalid x509.CertificateInvalidError
	text := inventory.Printable(err.Error())
	switch {
	case errors.As(err, &open):
		return fmt.Sprintf("the list's signature does not match the inventory signing key you gave: %s. Use the signing.pub of this "+
			"service: --verify-key FILE. Nothing in the list was used", text)
	case errors.Is(err, inventory.ErrNoBundle):
		return fmt.Sprintf("the service at %s has not published a list yet. Start its first sync (`port49 inventory sync`), or "+
			"wait for it, then run this again", c.origin())
	case errors.As(err, &unknown), errors.As(err, &host), errors.As(err, &invalid):
		return fmt.Sprintf("the certificate of the service at %s was not issued by the CA %s, which is the CA of port49d's etcd "+
			"certificate (%s). Give the service a certificate from that CA, or use `port49 inventory export` and `port49 "+
			"inventory diff` with --ca for the CA that issued it", c.origin(), cr.ca, text)
	case strings.Contains(err.Error(), "tls: bad certificate"), strings.Contains(err.Error(), "tls: unknown certificate authority"),
		strings.Contains(err.Error(), "tls: certificate required"):
		return fmt.Sprintf("the service at %s does not trust the certificate %s: it was not issued by a CA the service accepts for "+
			"clients (%s). Use a certificate from client_ca_file of port49-inventory", c.origin(), cr.cert, text)
	case strings.Contains(err.Error(), "answered 403"), strings.Contains(err.Error(), "answered 401"):
		return fmt.Sprintf("the service at %s does not list this certificate (%s): add the certificate's name to readers in "+
			"port49-inventory.yaml and restart the service (%s)", c.origin(), cr.cert, text)
	case errors.Is(err, inventory.ErrNoConnection):
		return fmt.Sprintf("can't reach the inventory service at %s: %s. Check the address, that port 8445 (8443 on Kubernetes) is open "+
			"from this host, and that port49-inventory is running", c.origin(), text)
	}
	return text
}

// describe fills in what changes from old to next.
func (c *comparison) describe(r *compareReport, old, next *policy.Policy, now time.Time) {
	rep := bundle.Diff(old, next, now)
	addresses := map[string][]string{}
	for _, d := range next.Devices() {
		for _, a := range d.Addresses {
			addresses[d.Name] = append(addresses[d.Name], a.String())
		}
	}
	conns := bundle.ConnectionChanges(old, next, now)
	moved := map[string]bool{}
	for _, cc := range conns {
		moved[cc.Device] = true
		from, to := cc.From, cc.To
		if cc.FromAddress != "" || cc.ToAddress != "" {
			from, to = from+" at "+noneIfEmpty(cc.FromAddress), to+" at "+noneIfEmpty(cc.ToAddress)
		}
		r.Changed = append(r.Changed, changeLine{Device: inventory.Printable(cc.Device), Kind: "connection", From: inventory.Printable(tacacsWords(from)),
			To: inventory.Printable(tacacsWords(to)), Text: inventory.Printable(tacacsWords(cc.Text())), Effect: "can't log in until the device is changed too"})
	}
	comes := map[string]bool{}
	for _, ch := range rep.Changes {
		if ch.Kind == bundle.DeviceAdded || ch.Kind == bundle.DeviceRemoved {
			comes[ch.Device] = true
		}
	}
	for _, ch := range rep.Changes {
		switch ch.Kind {
		case bundle.DeviceRemoved:
			r.Missing = append(r.Missing, deviceLine{Device: inventory.Printable(ch.Device), Platform: inventory.Printable(ch.Platform)})
		case bundle.DeviceAdded:
			r.Added = append(r.Added, deviceLine{Device: inventory.Printable(ch.Device), Platform: inventory.Printable(ch.Platform),
				Addresses: printables(addresses[ch.Device])})
		case bundle.PlatformChanged:
			r.Changed = append(r.Changed, changeLine{Device: inventory.Printable(ch.Device), Kind: "platform", From: inventory.Printable(ch.From),
				To: inventory.Printable(ch.To), Text: "platform " + inventory.Printable(ch.From+" → "+ch.To),
				Effect: "its commands and privilege levels are read as the new platform's"})
		case bundle.KeyRefChanged, bundle.TransportChanged:
			// Said as the device's change of connection.
		case bundle.ScopeJoined, bundle.ScopeLeft:
			// A device that comes or goes joins or leaves its scopes with it.
			if !comes[ch.Device] {
				r.Other = append(r.Other, inventory.Printable(strings.TrimSpace(strings.TrimPrefix(ch.Line(""), "!"))))
			}
		case bundle.AddressAdded, bundle.AddressRemoved, bundle.AddressMoved:
			if !moved[ch.Device] {
				r.Other = append(r.Other, inventory.Printable(strings.TrimSpace(strings.TrimPrefix(ch.Line(""), "!"))))
			}
		default:
			r.Other = append(r.Other, inventory.Printable(strings.TrimSpace(strings.TrimPrefix(ch.Line(""), "!"))))
		}
	}
	for _, n := range rep.NoAccess {
		r.NoAccess = append(r.NoAccess, inventory.Printable(n))
	}
	// Devices that stay in the list and that the policy newly refuses are out of service too.
	for _, x := range bundle.NewlyRefused(old, next) {
		r.Refused = append(r.Refused, deviceLine{Device: inventory.Printable(x.Device.Name), Platform: inventory.Printable(x.Device.Platform)})
	}
}

// tacacsWords names the shared key by its kind where the bundle says only "key": it is the one a device shares with port49d.
func tacacsWords(s string) string { return keyWord.ReplaceAllString(s, "TACACS+ key ") }

var keyWord = regexp.MustCompile(`\bkey `)

func noneIfEmpty(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func printables(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = inventory.Printable(s)
	}
	return out
}

// nextStep is the one line that says what to do now.
func nextStep(r compareReport) string {
	switch {
	case !r.Accepted:
		return "Do what the refusal says, then run this command again."
	case r.LoginsWouldStop:
		return "Add the missing devices to NetBox or Nautobot, or fix the changes, then run this command again."
	}
	return "Nothing would stop. Point port49d at the service."
}

// plural is "1 device" or "N devices".
func plural(n int) string {
	if n == 1 {
		return "1 device"
	}
	return fmt.Sprintf("%d devices", n)
}

func (c *comparison) print(r compareReport) {
	w, st := c.env.out, c.env.style
	say := func(format string, a ...any) { fmt.Fprintf(w, format+"\n", a...) }
	say("Compared with the inventory service at %s (list %d).", r.Service, r.New.List)
	if r.Note != "" {
		say("%s.", r.Note)
	}
	say("")
	say("port49d has now:  %s (%s)", plural(r.Current.Devices), r.Current.Source)
	say("The new list has: %s", plural(r.New.Devices))
	say("")
	if r.Same {
		say("The new list is the same as the one port49d has now.")
		say("")
	}
	cut := func(n int) (int, string) {
		if c.all || n <= compareShown {
			return n, ""
		}
		return compareShown, fmt.Sprintf("  ... and %d more (--all prints every one)", n-compareShown)
	}
	if n := len(r.Missing) + len(r.Refused) + len(r.NoAccess); n > 0 {
		say("%s", st.Bold(st.Red(fmt.Sprintf("Logins would stop on %s:", plural(n)))))
		lines := []string{}
		for _, d := range r.Missing {
			lines = append(lines, fmt.Sprintf("  %s (%s): missing from the new list", d.Device, d.Platform))
		}
		for _, d := range r.Refused {
			lines = append(lines, fmt.Sprintf("  %s (%s): the policy does not admit it with the new list", d.Device, d.Platform))
		}
		for _, d := range r.NoAccess {
			lines = append(lines, fmt.Sprintf("  %s: no scope with a grant selects it any more", d))
		}
		show, more := cut(len(lines))
		for _, l := range lines[:show] {
			say("%s", l)
		}
		if more != "" {
			say("%s", more)
		}
		say("")
	}
	if len(r.Changed) > 0 {
		say("%s", st.Bold(st.Yellow(fmt.Sprintf("Would change on %s:", plural(len(r.Changed))))))
		show, more := cut(len(r.Changed))
		for _, d := range r.Changed[:show] {
			say("  %s: %s (%s)", d.Device, d.Text, d.Effect)
		}
		if more != "" {
			say("%s", more)
		}
		say("")
	}
	if len(r.Added) > 0 {
		say("New in the list: %s", plural(len(r.Added)))
		show, more := cut(len(r.Added))
		for _, d := range r.Added[:show] {
			say("  %s (%s) at %s", d.Device, d.Platform, strings.Join(d.Addresses, ", "))
		}
		if more != "" {
			say("%s", more)
		}
		say("")
	}
	if len(r.Other) > 0 {
		say("Other changes: %d", len(r.Other))
		show, more := cut(len(r.Other))
		for _, l := range r.Other[:show] {
			say("  %s", l)
		}
		if more != "" {
			say("%s", more)
		}
		say("")
	}
	if r.Accepted {
		say("%s port49d would accept this list.", st.Good())
	} else {
		say("%s port49d would refuse this list: %s", st.Bad(), r.Refusal)
	}
	say("Next: %s", r.Next)
}
