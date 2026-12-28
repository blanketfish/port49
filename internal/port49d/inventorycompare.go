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
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/advice"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/cmdhelp"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/edkey"
	"github.com/blanketfish/port49/internal/fence"
	"github.com/blanketfish/port49/internal/invcompare"
	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/internal/secretref"
	"github.com/blanketfish/port49/internal/termstyle"
)

// The exit codes of `port49d inventory compare`.
const (
	compareOK      = 0 // no login stops, and port49d would accept the list
	compareFailed  = 1 // the lists could not be compared
	compareUsage   = 2 // the command line is wrong
	compareStopped = 3 // a login would stop, or port49d would refuse the list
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

// The reasons a login stops, as --json says them, in the order a device is given one.
const (
	stopMissing    = "missing"
	stopNotServed  = "not_served"
	stopNoAddress  = "no_address"
	stopQuarantine = "quarantined"
	stopNoAccess   = "no_access"
	stopConnection = "key_transport_or_address"
	stopAddress    = "address_lost"
	stopScope      = "scope_lost"
)

// stopLine is a device on which a login would stop, with the one reason it is counted under.
type stopLine struct {
	Device   string `json:"device"`
	Platform string `json:"platform,omitempty"`
	Reason   string `json:"reason"`
	Detail   string `json:"detail,omitempty"`
}

// changeLine is a device whose platform would change, which stops nothing by itself.
type changeLine struct {
	Device string `json:"device"`
	Kind   string `json:"kind"`
	From   string `json:"from"`
	To     string `json:"to"`
	Text   string `json:"text"`
	Effect string `json:"effect"`
}

type compareSide struct {
	Source  string `json:"source"`
	Devices int    `json:"devices"`
	List    int64  `json:"list,omitempty"`
}

// compareReport is what a compare found, as --json prints it.
type compareReport struct {
	// Verdict is safe, dont_switch or refused; Answer is the first line of the text output.
	Verdict         string       `json:"verdict"`
	Answer          string       `json:"answer"`
	Service         string       `json:"service"`
	Current         compareSide  `json:"current"`
	New             compareSide  `json:"new"`
	Same            bool         `json:"same"`
	Accepted        bool         `json:"accepted"`
	Refusal         string       `json:"refusal,omitempty"`
	LoginsWouldStop bool         `json:"logins_would_stop"`
	DevicesStopping int          `json:"devices_stopping"`
	Stops           []stopLine   `json:"stops"`
	Changes         []changeLine `json:"changes"`
	Added           []deviceLine `json:"added"`
	Other           []string     `json:"other_changes"`
	Notes           []string     `json:"notes"`
	Next            string       `json:"next"`
}

// inventoryCompare is `port49d inventory compare URL`: it asks the inventory service for its list, checks the signature, and
// says what port49d would do with it in place of the list port49d has now. It writes and switches nothing.
func inventoryCompare(args []string, env compareEnv) int {
	fs := flag.NewFlagSet("port49d inventory compare", flag.ContinueOnError)
	setHelp(fs, env.err)
	cfgPath := fs.String("config", "/etc/port49/port49d.yaml", "The config file port49d starts with. It names the policy, the "+
		"inventory file, the limits, and the certificate and CA that port49d uses for etcd.")
	var verify listFlag
	fs.Var(&verify, "verify-key", "The inventory signing key's public file, signing.pub, to check the list with. Give the flag again for "+
		"each further file. Default: /etc/port49/inventory-signing.pub, or the files in inventory.service.verify_key_files.")
	all := fs.Bool("all", false, "Print every device. Without it each list is cut after 20 devices, with the count that is left.")
	asJSON := fs.Bool("json", false, "Print the result as JSON with snake_case keys, for a script.")
	asRoot := fs.Bool("as-root", false, "Allow this to run as root. Use it only if port49d itself runs as root: root is refused "+
		"files that another user owns.")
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
	c := &comparison{env: env, rawURL: rawURL, cfgPath: *cfgPath, verify: verify, all: *all, asJSON: *asJSON, asRoot: *asRoot}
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
	asRoot  bool
	// verifyFrom says where the verify keys came from, for a refusal that names a file.
	verifyFrom string
}

func (c *comparison) fail(format string, a ...any) int {
	fmt.Fprintf(c.env.err, "port49d inventory compare: "+format+"\n", a...)
	return compareFailed
}

// command is this command as the person typed it, as the user port49d runs as.
func (c *comparison) command() string {
	cmd := "sudo -u port49d port49d inventory compare"
	if c.cfgPath != "/etc/port49/port49d.yaml" {
		cmd += " --config " + c.cfgPath
	}
	for _, v := range c.verify {
		cmd += " --verify-key " + v
	}
	if c.all {
		cmd += " --all"
	}
	if c.asJSON {
		cmd += " --json"
	}
	return cmd + " " + c.rawURL
}

// origin is the service's scheme and host, which is what a line may say of its address.
func (c *comparison) origin() string {
	if u, err := url.Parse(c.rawURL); err == nil {
		return inventory.Printable(u.Scheme + "://" + u.Host)
	}
	return "the service"
}

func (c *comparison) run() int {
	// The key files are the user port49d runs as. The check that reads them refuses a file of another user as root, and a
	// person told to chown them to root would take them from port49d.
	if fence.Geteuid() == 0 && !c.asRoot {
		return c.fail("you are running this as root. port49d's key files belong to the user port49d runs as, and the check "+
			"that reads them refuses files of any other user, root included. Run it as that user: %s. If your port49d "+
			"itself runs as root, pass --as-root. Do not change who owns the files", c.command())
	}
	// A checking resolver reads no secret: a compare needs none of port49d's keys.
	cfg, err := config.LoadWith(c.cfgPath, config.RoleDaemon, secretref.NewChecking())
	if err != nil {
		return c.fail("%v", err)
	}
	if cfg.Policy == nil {
		return c.fail("port49d.yaml has no policy: block, and without a policy there is no list of devices to compare. " +
			"Add the policy port49d runs with, then run this again")
	}
	creds, code := c.credentials(cfg)
	if code != 0 {
		return code
	}
	keys, code := c.verifyKeys(cfg)
	if code != 0 {
		return code
	}
	have, side, notes, code := c.current(cfg)
	if code != 0 {
		return code
	}
	client, err := inventory.NewClient(c.rawURL, creds.ca, creds.cert, creds.key)
	if err != nil {
		return c.fail("%v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), compareWait)
	defer cancel()
	got, err := invcompare.Fetch(ctx, client, keys, 0)
	if err != nil {
		return c.fail("%s", c.serviceFault(err, creds))
	}
	now := c.env.now()
	j := judgeCompare(cfg, have, keys, got.Raw, now)
	r := compareReport{Service: c.origin(), Current: side, Notes: notes, Stops: []stopLine{}, Changes: []changeLine{},
		Added: []deviceLine{}, Other: []string{}}
	r.Current.Devices = len(have.old.Devices())
	r.New = compareSide{Source: "the inventory service's list", Devices: len(got.Inv.Devices), List: got.Doc.Sequence}
	if j.next != nil {
		c.describe(&r, have.old, j.next, now)
		r.Same = j.next.Bundle == have.old.Bundle
	}
	r.Accepted = j.refusal == nil
	if len(j.unchecked) > 0 {
		r.Notes = append(r.Notes, "Not checked: "+strconv.Itoa(len(j.unchecked))+" TACACS+ "+"key(s) of the policy come from an environment variable ("+
			strings.Join(j.unchecked, ", ")+"), and only the running port49d can tell if it is set. Check that each is set in the environment port49d runs in (its service file, container or pod).")
	}
	if j.refusal != nil {
		line := oneLine(quotesCut{j.refusal})
		line = platform.RedactQuoted(have.old.Redactions(), line)
		if j.next != nil {
			line = platform.RedactQuoted(j.next.Redactions(), line)
		}
		r.Refusal = strings.TrimSuffix(inventory.Printable(line), ".")
	}
	r.DevicesStopping = len(r.Stops)
	r.LoginsWouldStop = r.DevicesStopping > 0
	r.finish(have.firstFile)
	if c.asJSON {
		enc := json.NewEncoder(c.env.out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(r); err != nil {
			return c.fail("can't write the result: %v", err)
		}
	} else {
		c.print(r)
	}
	if !r.Accepted || r.LoginsWouldStop {
		return compareStopped
	}
	return compareOK
}

// credentials are the files port49d shows the service and trusts it by.
type credentials struct{ ca, cert, key string }

// credentials is what port49d already has: the inventory.service block's, or the etcd certificate and CA. A file this user
// can't read is said now, before the service is asked.
func (c *comparison) credentials(cfg config.Config) (credentials, int) {
	var cr credentials
	switch s := cfg.InventoryService; {
	case s != nil:
		cr = credentials{s.CAFile, s.TLSCertFile, s.TLSKeyFile}
	default:
		st := cfg.Stores.Directory
		if st.Backend != config.BackendEtcd || st.Etcd == nil {
			st = cfg.Stores.Session
		}
		if st.Backend != config.BackendEtcd || st.Etcd == nil {
			return cr, c.fail("port49d has no certificate to show the inventory service: its stores are in memory, so port49d.yaml " +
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
			return cr, c.fail("this user can't read %s. Run it as the user port49d runs as: %s", f, c.command())
		case errors.Is(err, fs.ErrNotExist):
			return cr, c.fail("%s is not there. It is the CA or certificate that port49d.yaml names for talking to etcd; "+
				"compare uses the same ones for the inventory service", f)
		default:
			return cr, c.fail("%v", err)
		}
	}
	return cr, 0
}

// verifyKeys are the public keys the list must verify under.
func (c *comparison) verifyKeys(cfg config.Config) ([]ed25519.PublicKey, int) {
	files, from := c.verify, "--verify-key"
	if len(files) == 0 && cfg.InventoryService != nil {
		files, from = cfg.InventoryService.VerifyKeyFiles, "inventory.service.verify_key_files in port49d.yaml"
	}
	if len(files) == 0 {
		def := config.Layout.InventoryVerifyKey()
		if _, err := os.Stat(def); err != nil {
			return nil, c.fail("there is no inventory signing key at %s, and the signature is always checked. Pass the public file of the "+
				"service's inventory signing key, signing.pub, with --verify-key FILE", def)
		}
		files, from = []string{def}, "the default place for the inventory signing key"
	}
	c.verifyFrom = from
	var keys []ed25519.PublicKey
	for _, p := range files {
		raw, err := os.ReadFile(p)
		var k ed25519.PublicKey
		if err == nil {
			k, err = edkey.ParseEd25519Public(raw, p)
		}
		if err != nil {
			return nil, c.fail("the inventory signing key file named by %s can't be used: %v", from, err)
		}
		keys = append(keys, k)
	}
	return keys, 0
}

// current is the list and the policy that port49d has now, as a reload judges against them.
func (c *comparison) current(cfg config.Config) (compareHave, compareSide, []string, int) {
	var have compareHave
	if s := cfg.InventoryService; s != nil {
		keys, err := config.VerifyKeys(s.VerifyKeyFiles)
		if err != nil {
			return have, compareSide{}, nil, c.fail("%v", err)
		}
		p, err := readPersisted(s.StateDir, keys)
		switch {
		case err != nil:
			return have, compareSide{}, nil, c.fail("the list port49d stored in %s can't be read: %v", s.StateDir, inventory.Printable(err.Error()))
		case p == nil:
			return have, compareSide{}, nil, c.fail("port49d has not stored a list yet in %s, so there is nothing to compare with. Start "+
				"port49d and let it take a list from %s first; then run this again", s.StateDir, inventory.Printable(s.URL))
		}
		raw, err := readPolicyFile(cfg.Policy.File)
		if err != nil {
			return have, compareSide{}, nil, c.fail("%s %s: %v", policyKey(cfg), cfg.Policy.File, err)
		}
		old, err := parseBundle(cfg, raw, p.Inv)
		if err != nil {
			return have, compareSide{}, nil, c.fail("port49d would not start with the list it has now, so there is nothing to compare with: %v", err)
		}
		have = compareHave{old: old, inForce: p}
		have.wentBack, _ = readWentBack(s.StateDir, p.Doc.Sequence)
		note := fmt.Sprintf("port49d.yaml already takes its devices from the inventory service (%s), so the list port49d has now is "+
			"the one it stored from it", inventory.Printable(s.URL))
		return have, compareSide{Source: "the list port49d stored from the inventory service", List: p.Doc.Sequence}, []string{note}, 0
	}

	// An inventory file: what port49d would start from at the switch is the file of its last run.
	disk, diskVersion, derr := fencedInventory(cfg)
	if derr != nil {
		return have, compareSide{}, nil, c.fail("port49d can't read the inventory file it uses now: %v. Compare needs that list; "+
			"set inventory_file in port49d.yaml to the file port49d reads", derr)
	}
	svcCfg := cfg
	svcCfg.InventoryService = &config.InventoryServiceConfig{StateDir: defaultServiceStateDir(cfg)}
	moved, ok, merr := lastFile(svcCfg)
	inv, source, notes := disk, "inventory file "+cfg.InventoryFile, []string(nil)
	switch {
	case ok:
		inv, source = moved.inv, "the copy of inventory file "+cfg.InventoryFile+" from port49d's last run"
		if diskVersion != moved.version {
			notes = append(notes, "The file "+cfg.InventoryFile+" on disk is not the one port49d uses: port49d refused an edit of it, "+
				"or it was changed after port49d read it. This compares with the copy port49d uses, which is what the switch starts from")
		}
	case merr != nil:
		notes = append(notes, "port49d can't use the copy of its last run ("+oneLine(quotesCut{merr})+"), so at the switch it takes the "+
			"service's list without the limits. This applies them to the file on disk")
	default:
		notes = append(notes, "port49d has no record of a last run on an inventory file, so at the switch it takes the service's "+
			"first list without the limits. This applies them to the file on disk")
	}
	pc := cfg
	pc.Inventory = inv
	if ok {
		if start := chooseStart(pc, []admission.Inventory{inv}); start.policy != nil {
			p := *pc.Policy
			p.Start = start.policy
			pc.Policy = &p
		}
	}
	old, err := loadPolicy(pc, "the inventory port49d has now")
	if err != nil {
		return have, compareSide{}, nil, c.fail("port49d would not start with the list it has now, so there is nothing to compare with: %v", err)
	}
	return compareHave{old: old, firstFile: true}, compareSide{Source: source}, notes, 0
}

// defaultServiceStateDir is inventory.service.state_dir where a config names none (config's serviceDefaults): beside the spool.
func defaultServiceStateDir(cfg config.Config) string {
	return filepath.Join(filepath.Dir(cfg.Accounting.SpoolPath), "inventory")
}

var (
	tlsRemote     = regexp.MustCompile(`remote error: tls: (bad certificate|unknown certificate authority|certificate required|expired certificate)`)
	answeredCode  = regexp.MustCompile(`answered ([0-9]{3})`)
	listNotInForm = []string{"does not parse", "names no key id", "does not parse as a port49 bundle", "not in the form port49 writes"}
)

// serviceFault says what is wrong when the service did not give a list, and what to do.
func (c *comparison) serviceFault(err error, cr credentials) string {
	var open *invcompare.OpenError
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	var invalid x509.CertificateInvalidError
	text := inventory.Printable(err.Error())
	where := c.origin()
	switch {
	case errors.As(err, &open):
		return c.openFault(open.Err, text)
	case errors.Is(err, inventory.ErrNoBundle):
		return fmt.Sprintf("the service at %s has not published a list yet. Start its first sync (`port49 inventory sync`), or "+
			"wait for it, then run this again", where)
	case errors.As(err, &unknown):
		return fmt.Sprintf("the certificate of the service at %s was not issued by the CA in %s, which is the CA of port49d's etcd "+
			"certificate. Give the service a certificate from that CA, or use `port49 inventory export` and `port49 inventory diff` "+
			"with --ca for the CA that issued it", where, cr.ca)
	case errors.As(err, &host):
		return fmt.Sprintf("the service at %s has a certificate for other names (%s). The CA is right, so use an address that is "+
			"in its certificate", where, text)
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return fmt.Sprintf("the certificate of the service at %s has expired, or is not valid yet (%s). Renew it, and check the "+
			"clock of this host", where, text)
	case errors.As(err, &invalid):
		return fmt.Sprintf("the certificate of the service at %s can't be used (%s). Give the service a new certificate from the CA in %s",
			where, text, cr.ca)
	case tlsRemote.MatchString(err.Error()):
		m := tlsRemote.FindStringSubmatch(err.Error())[1]
		if m == "expired certificate" {
			return fmt.Sprintf("the service at %s says the certificate %s has expired. Renew port49d's certificate for etcd, which "+
				"is the one used here (%s)", where, cr.cert, text)
		}
		return fmt.Sprintf("the service at %s does not trust the certificate %s: it was not issued by a CA the service accepts for "+
			"clients (%s). Use a certificate from client_ca_file of port49-inventory", where, cr.cert, text)
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Sprintf("the service at %s did not answer within %s. Check that it is running and not overloaded, and that "+
			"a firewall does not drop the connection after it is made", where, compareWait)
	case errors.Is(err, inventory.ErrNoConnection):
		return fmt.Sprintf("can't reach the inventory service at %s: %s. Check the address, that port 8445 (8443 on Kubernetes) is open "+
			"from this host, and that port49-inventory is running", where, text)
	}
	if m := answeredCode.FindStringSubmatch(err.Error()); m != nil {
		switch code := m[1]; {
		case code == "401" || code == "403":
			return fmt.Sprintf("the service at %s does not list this certificate (%s): add the certificate's name to readers in "+
				"port49-inventory.yaml and start the service again (%s)", where, cr.cert, text)
		case code == "404":
			return fmt.Sprintf("something answers at %s, but it is not the inventory service's API (%s). Check the address and "+
				"the port: the service listens on 8445, or 8443 on Kubernetes", where, text)
		case strings.HasPrefix(code, "3"):
			return fmt.Sprintf("%s sent a redirect (%s). The address must be the inventory service itself, not a proxy or a login "+
				"page in front of it", where, text)
		case strings.HasPrefix(code, "5"):
			return fmt.Sprintf("the service at %s failed (%s). Look at its log, then run this again", where, text)
		}
	}
	if strings.Contains(err.Error(), "sent more than") {
		return fmt.Sprintf("the service at %s sent more than a list can be (%s). Check that the address is the inventory service", where, text)
	}
	return text + ". Check the address, and the log of the service"
}

// openFault is why a list that came did not open, which is not always the key.
func (c *comparison) openFault(err error, text string) string {
	from := c.verifyFrom
	if from == "" {
		from = "--verify-key"
	}
	switch msg := err.Error(); {
	case errors.Is(err, bundle.ErrUnknownKey):
		return fmt.Sprintf("the list is signed by another inventory signing key than the one(s) named by %s. Use the signing.pub "+
			"of this service, and add it with --verify-key FILE (%s). Nothing in the list was used", from, text)
	case strings.Contains(msg, "does not verify"):
		return fmt.Sprintf("the list's signature does not match the inventory signing key named by %s: either that is not this "+
			"service's signing.pub, or the list was changed on the way (%s). Nothing in the list was used", from, text)
	case strings.Contains(msg, "is not in format"):
		return fmt.Sprintf("the list is in a format this port49d does not read (%s): the service and port49d are of different "+
			"versions. Update port49d to the service's version", text)
	case slices.ContainsFunc(listNotInForm, func(s string) bool { return strings.Contains(msg, s) }):
		return fmt.Sprintf("what came back is not an inventory list (%s). Check that the address is the inventory service, and not "+
			"a page of a proxy", text)
	}
	return fmt.Sprintf("the list does not open (%s). Nothing in it was used", text)
}

// describe fills in what the new list does to the devices.
func (c *comparison) describe(r *compareReport, old, next *policy.Policy, now time.Time) {
	rep := bundle.Diff(old, next, now)
	redact := func(s string) string {
		return inventory.Printable(platform.RedactQuoted(next.Redactions(), platform.RedactQuoted(old.Redactions(), s)))
	}
	platformOf := map[string]string{}
	for _, d := range old.Devices() {
		platformOf[d.Name] = d.Platform
	}
	for _, d := range next.Devices() {
		platformOf[d.Name] = d.Platform
	}
	stopped := map[string]bool{}
	stop := func(device, reason, detail string) {
		if stopped[device] {
			return
		}
		stopped[device] = true
		r.Stops = append(r.Stops, stopLine{Device: inventory.Printable(device), Platform: inventory.Printable(platformOf[device]),
			Reason: reason, Detail: detail})
	}
	addresses := map[string][]string{}
	for _, d := range next.Devices() {
		for _, a := range d.Addresses {
			addresses[d.Name] = append(addresses[d.Name], a.String())
		}
	}
	comes := map[string]bool{}
	for _, ch := range rep.Changes {
		switch ch.Kind {
		case bundle.DeviceRemoved:
			comes[ch.Device] = true
			stop(ch.Device, stopMissing, "")
		case bundle.DeviceAdded:
			comes[ch.Device] = true
			r.Added = append(r.Added, deviceLine{Device: inventory.Printable(ch.Device), Platform: inventory.Printable(ch.Platform),
				Addresses: printables(addresses[ch.Device])})
		}
	}
	for _, x := range bundle.NewlyRefused(old, next) {
		stop(x.Device.Name, stopNotServed, redact(x.Refused))
	}
	for _, n := range bundle.Unaddressed(old, next) {
		stop(n, stopNoAddress, "")
	}
	for _, q := range bundle.NewlyQuarantined(old, next, now) {
		stop(q.Device, stopQuarantine, redact(q.Cause))
	}
	for _, n := range rep.NoAccess {
		stop(n, stopNoAccess, "")
	}
	moved := map[string]bool{}
	for _, cc := range bundle.ConnectionChanges(old, next, now) {
		moved[cc.Device] = true
		stop(cc.Device, stopConnection, inventory.Printable(tacacsWords(cc.Text())))
	}
	for _, ch := range rep.Changes {
		switch ch.Kind {
		case bundle.AddressRemoved:
			if !comes[ch.Device] {
				stop(ch.Device, stopAddress, "address "+inventory.Printable(ch.Address)+" is gone")
			}
		case bundle.AddressMoved:
			stop(ch.From, stopAddress, "address "+inventory.Printable(ch.Address)+" now belongs to "+inventory.Printable(ch.To))
		}
	}
	for dev, scopes := range lostScopes(old, next, now) {
		stop(dev, stopScope, "no longer in "+inventory.Printable(strings.Join(scopes, ", ")))
	}
	slices.SortFunc(r.Stops, func(a, b stopLine) int {
		if i, j := slices.Index(stopOrder, a.Reason), slices.Index(stopOrder, b.Reason); i != j {
			return i - j
		}
		return strings.Compare(a.Device, b.Device)
	})
	changed := map[string]bool{}
	for _, ch := range rep.Changes {
		switch ch.Kind {
		case bundle.PlatformChanged:
			changed[ch.Device] = true
			r.Changes = append(r.Changes, changeLine{Device: inventory.Printable(ch.Device), Kind: "platform", From: inventory.Printable(ch.From),
				To: inventory.Printable(ch.To), Text: "platform " + inventory.Printable(ch.From+" → "+ch.To),
				Effect: "its commands and privilege levels are read as the new platform's"})
		}
	}
	for _, ch := range rep.Changes {
		if line := alsoChanged(ch, comes, moved); line != "" {
			r.Other = append(r.Other, inventory.Printable(line))
		}
	}
	r.Changes = slices.CompactFunc(r.Changes, func(a, b changeLine) bool { return a.Device == b.Device && a.Kind == b.Kind })
}

// stopOrder is the order that groups of devices are said in.
var stopOrder = []string{stopMissing, stopNotServed, stopNoAddress, stopQuarantine, stopNoAccess, stopConnection, stopAddress, stopScope}

// alsoChanged is a change that stops nothing, in plain words, or "" for one that is said elsewhere.
func alsoChanged(ch bundle.Change, comes, moved map[string]bool) string {
	switch ch.Kind {
	case bundle.AttributesChanged:
		return fmt.Sprintf("%s: its attributes changed (%s → %s)", ch.Device, ch.From, ch.To)
	case bundle.AddressAdded:
		return fmt.Sprintf("%s: new address %s", ch.Device, ch.Address)
	case bundle.AddressReused:
		return fmt.Sprintf("address %s of %s now belongs to the new device %s", ch.Address, ch.From, ch.To)
	case bundle.ScopeJoined:
		if comes[ch.Device] {
			return ""
		}
		return fmt.Sprintf("%s: now in scope %s", ch.Device, ch.Scope)
	case bundle.AdmissionChanged:
		if ch.To == "admitted" {
			return fmt.Sprintf("%s: port49d would serve it now (it was %s)", ch.Device, ch.From)
		}
	}
	return ""
}

// lostScopes is, by device kept in the list, the scopes of a grant that select it in old and no longer in next.
func lostScopes(old, next *policy.Policy, now time.Time) map[string][]string {
	grants := old.GrantScopes(now)
	was := map[string]admission.Device{}
	for _, d := range old.Devices() {
		was[d.Name] = d
	}
	later := map[string]*policy.Scope{}
	for _, s := range next.Scopes() {
		later[s.Name] = s
	}
	out := map[string][]string{}
	for _, d := range next.Devices() {
		o, ok := was[d.Name]
		if !ok {
			continue
		}
		for _, s := range old.Scopes() {
			if n := later[s.Name]; n != nil && grants[s.Name] && s.Selects(o) && !n.Selects(d) {
				out[d.Name] = append(out[d.Name], s.Name)
			}
		}
	}
	return out
}

// tacacsWords names the shared key by its kind where the bundle says only "key": it is the one a device shares with port49d.
func tacacsWords(s string) string { return keyWord.ReplaceAllString(s, "TACACS+ key ") }

var keyWord = regexp.MustCompile(`\bkey `)

func printables(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = inventory.Printable(s)
	}
	return out
}

// plural is "1 device" or "N devices".
func plural(n int) string {
	if n == 1 {
		return "1 device"
	}
	return fmt.Sprintf("%d devices", n)
}

// finish sets the verdict, the first line and the next step.
func (r *compareReport) finish(fromFile bool) {
	switch {
	case !r.Accepted:
		r.Verdict, r.Answer = "refused", "port49d would refuse this list: "+r.Refusal+"."
	case r.LoginsWouldStop:
		r.Verdict, r.Answer = "dont_switch", fmt.Sprintf("Don't switch yet: logins would stop on %s.", plural(r.DevicesStopping))
	default:
		r.Verdict, r.Answer = "safe", "Safe to switch: port49d would accept this list, and no login stops."
	}
	r.Next = r.nextStep(fromFile)
	if r.Accepted && !r.LoginsWouldStop && fromFile {
		r.Notes = append(r.Notes, "The broker checks the first list against its own limits, which this does not read")
	}
}

// nextStep is the one line that says what to do now, for the largest group of devices that stop.
func (r *compareReport) nextStep(fromFile bool) string {
	if !r.Accepted {
		return "Do what the reason says, then run this command again."
	}
	if !r.LoginsWouldStop {
		if fromFile {
			return "In port49d.yaml and port49-broker.yaml, replace inventory_file with the inventory.service block, then restart each " + advice.StoreFirst + "."
		}
		return "Nothing to do: port49d takes this list at its next poll."
	}
	count := map[string]int{}
	best := ""
	for _, s := range r.Stops {
		count[s.Reason]++
		if best == "" || count[s.Reason] > count[best] {
			best = s.Reason
		}
	}
	switch best {
	case stopMissing:
		return fmt.Sprintf("Add the %s that the list leaves out to NetBox or Nautobot, then run this command again.", plural(count[best]))
	case stopNotServed:
		return "Fix the key_groups in the policy, or the devices' attributes in NetBox or Nautobot, so that each device has a key, then run this command again."
	case stopNoAddress:
		return "Give the devices an address in NetBox or Nautobot, then run this command again."
	case stopQuarantine:
		return "Fix what the policy says is wrong with these devices (for example their platform or attributes in NetBox or Nautobot), then run this command again."
	case stopNoAccess, stopScope:
		return "Check the devices' platform and attributes in NetBox or Nautobot against the scopes in the policy, then run this command again."
	case stopAddress:
		return "Put the missing addresses back in NetBox or Nautobot, then run this command again."
	}
	return "Change the TACACS+ key, transport or address on those devices to match, or put the old values into NetBox or Nautobot, then run this command again."
}

// stopGroups names each group of devices, in the order they are said.
var stopGroups = map[string]string{
	stopMissing:    "Missing from the new list",
	stopNotServed:  "In the new list, but port49d would not serve them",
	stopNoAddress:  "In the new list with no address, so no connection can be matched to them",
	stopQuarantine: "In the new list, but the policy would take them out of service (quarantine)",
	stopNoAccess:   "In the new list, but no scope with a grant selects them any more, so no one could log in",
	stopConnection: "Would need the device changed too (another TACACS+ key, transport or address)",
	stopAddress:    "Would lose an address, so logins from it stop",
	stopScope:      "Would leave a scope that a grant uses, so some people would lose them",
}

func (c *comparison) print(r compareReport) {
	w, st := c.env.out, c.env.style
	say := func(format string, a ...any) { fmt.Fprintf(w, format+"\n", a...) }
	switch r.Verdict {
	case "safe":
		say("%s", st.Bold(st.Green(r.Answer)))
	case "dont_switch":
		say("%s", st.Bold(st.Yellow(r.Answer)))
	default:
		say("%s", st.Bold(st.Red(r.Answer)))
	}
	say("")
	say("port49d has now:  %s (%s)", plural(r.Current.Devices), r.Current.Source)
	say("The new list has: %s (the inventory service at %s, list %d)", plural(r.New.Devices), r.Service, r.New.List)
	for _, n := range r.Notes {
		say("%s.", strings.TrimSuffix(n, "."))
	}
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
	for _, reason := range stopOrder {
		var group []stopLine
		for _, s := range r.Stops {
			if s.Reason == reason {
				group = append(group, s)
			}
		}
		if len(group) == 0 {
			continue
		}
		say("%s", st.Bold(fmt.Sprintf("%s (%s):", stopGroups[reason], plural(len(group)))))
		show, more := cut(len(group))
		for _, s := range group[:show] {
			line := "  " + s.Device
			if s.Platform != "" {
				line += " (" + s.Platform + ")"
			}
			if s.Detail != "" {
				line += ": " + s.Detail
			}
			say("%s", line)
		}
		if more != "" {
			say("%s", more)
		}
		say("")
	}
	if len(r.Changes) > 0 {
		say("Also changed, and nothing stops: %s", plural(len(r.Changes)))
		show, more := cut(len(r.Changes))
		for _, d := range r.Changes[:show] {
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
		say("Other changes that stop nothing: %d", len(r.Other))
		show, more := cut(len(r.Other))
		for _, l := range r.Other[:show] {
			say("  %s", l)
		}
		if more != "" {
			say("%s", more)
		}
		say("")
	}
	say("Next: %s", r.Next)
}
