// Package inventory is port49-inventory (spec §10, "The inventory service"):
// its configuration, its sources, the syncer that bounds and publishes the
// signed bundle document, its state directory and mirror, and its mutual-TLS
// API; and the client port49d and the port49 tool read that API with.
package inventory

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/secretref"
	"github.com/blanketfish/port49/internal/sot"
	"github.com/blanketfish/port49/internal/yamlfault"
)

// SourceConfig is one entry of sync: (spec §10, "Connectors and sync
// cadence"): a file source (plan 6b), or a netbox or nautobot source (plan
// 6c, decision 31).
type SourceConfig struct {
	Name, Type, Path string
	// Interval is how often this source is synced (spec §10), default the
	// top-level interval.
	Interval          time.Duration
	MaxRemovedPercent int
	// The netbox and nautobot sources': where and how the source is read,
	// and, when it takes webhooks, the secret its deliveries are signed
	// with. Token and WebhookSecret print as <redacted>.
	URL, CAFile, Profile, API string
	PageSize                  int
	Token, WebhookSecret      sot.Secret
	Mapping                   sot.Mapping
	// TagIsDefault is whether Mapping.Filter.Tags is the default tag, because the config wrote no filter.tags.
	TagIsDefault bool
	// VMTagIsDefault is the same for the virtual machines' filter.
	VMTagIsDefault bool
	// VirtualMachines is the filter the source's virtual machines are read with, nil for none read.
	VirtualMachines *sot.Filter
}

// Config is port49-inventory.yaml. Every path is read at start; nothing in
// it is a secret — the TLS and signing keys are files read through keyfile.
type Config struct {
	// Listen is the API, mutual TLS on every path; MetricsListen serves
	// /metrics, /healthz and /readyz in plain HTTP, and no fleet data.
	Listen, MetricsListen                 string
	TLSCertFile, TLSKeyFile, ClientCAFile string
	// Paths are the files and folders the config uses, the ones it left to a default marked.
	Paths []config.PathUse
	// SyncerCAFile is the CA whose certificates may sync, as people and automation; empty is none (decision 69).
	SyncerCAFile string
	// WebhookListen is where NetBox's and Nautobot's deliveries arrive (plan
	// 6c, decision 31): TLS under the API's certificate, or under
	// WebhookTLSCertFile's, and no client certificate, since no product can
	// present one. Empty is no webhook.
	WebhookListen                         string
	WebhookTLSCertFile, WebhookTLSKeyFile string
	// Readers may read; Syncers may read and POST /v1/sync (design §17). Readers is DefaultReaders where the file has none.
	Readers, Syncers           []string
	SigningKeyFile, PolicyFile string
	// VerifyKeyFiles are further public keys the service accepts for its own
	// state_dir and mirror: the old signing key's, through a rotation, so the
	// sequence and the bound survive it (pre-flight M6). Its own signing key's
	// public half is always accepted.
	VerifyKeyFiles      []string
	StateDir, MirrorDir string
	// SyncTimeout bounds one sync: a source that hangs cannot hold the
	// syncer, the schedule or a shutdown (pre-flight minor 10).
	Interval, SyncTimeout time.Duration
	// MaxRemovedPercent is the bound a source without its own takes, and a
	// source no longer configured is held to. The sync allows no free device (bundle.OverLimit with oneFree false): it
	// runs unattended against the bundle it last published, so one device per sync would drain a fleet.
	MaxRemovedPercent int
	// MaxConnectionChanges is how many devices, of all sources together, may get another key or transport in one hour.
	MaxConnectionChanges int
	Sync                 []SourceConfig
}

type safetyYAML struct {
	MaxRemovedPercent    *int `yaml:"max_removed_percent"`
	MaxConnectionChanges *int `yaml:"max_connection_changes"`
}

// sourceSafetyYAML is a source's own safety:. Its changes of keys count with every other source's, since a key group
// doesn't ask where a device is from.
type sourceSafetyYAML struct {
	MaxRemovedPercent *int `yaml:"max_removed_percent"`
}

// sourceYAML is one entry of sync:. The keys after safety are a netbox or
// nautobot source's (plan 6c).
type sourceYAML struct {
	Name             string            `yaml:"name"`
	Type             string            `yaml:"type"`
	Path             string            `yaml:"path"`
	Interval         time.Duration     `yaml:"interval"`
	Safety           sourceSafetyYAML  `yaml:"safety"`
	URL              string            `yaml:"url"`
	CAFile           string            `yaml:"ca_file"`
	TokenSecretRef   string            `yaml:"token_secret_ref"`
	WebhookSecretRef string            `yaml:"webhook_secret_ref"`
	Profile          string            `yaml:"profile"`
	API              string            `yaml:"api"`
	PageSize         int               `yaml:"page_size"`
	Filter           *filterYAML       `yaml:"filter"`
	VirtualMachines  *machinesYAML     `yaml:"virtual_machines"`
	Map              map[string]string `yaml:"map"`
	Addresses        *addressesYAML    `yaml:"addresses"`
	PlatformAliases  map[string]string `yaml:"platform_aliases"`
	Transport        string            `yaml:"transport"`
	TransportField   string            `yaml:"transport_field"`
}

type filterYAML struct {
	Status       *stringList `yaml:"status"`
	Tags         []string    `yaml:"tags"`
	HasPrimaryIP bool        `yaml:"has_primary_ip"`
}

// machinesYAML is virtual_machines:. A source reads them only if the key is written.
type machinesYAML struct {
	Filter *filterYAML `yaml:"filter"`
}

type addressesYAML struct {
	Primary       *bool    `yaml:"primary"`
	Interfaces    []string `yaml:"interfaces"`
	AllInterfaces bool     `yaml:"all_interfaces"`
}

// stringList is a string or a list of them: spec §10's example writes
// `status: active`.
type stringList []string

func (l *stringList) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*l = []string{n.Value}
		return nil
	}
	var s []string
	if err := n.Decode(&s); err != nil {
		return err
	}
	*l = s
	return nil
}

type fileConfig struct {
	Listen             string        `yaml:"listen"`
	MetricsListen      string        `yaml:"metrics_listen"`
	WebhookListen      string        `yaml:"webhook_listen"`
	WebhookTLSCertFile string        `yaml:"webhook_tls_cert_file"`
	WebhookTLSKeyFile  string        `yaml:"webhook_tls_key_file"`
	TLSCertFile        string        `yaml:"tls_cert_file"`
	TLSKeyFile         string        `yaml:"tls_key_file"`
	ClientCAFile       string        `yaml:"client_ca_file"`
	SyncerCAFile       string        `yaml:"syncer_ca_file"`
	Readers            []string      `yaml:"readers"`
	Syncers            []string      `yaml:"syncers"`
	SigningKeyFile     string        `yaml:"signing_key_file"`
	VerifyKeyFiles     []string      `yaml:"verify_key_files"`
	SyncTimeout        time.Duration `yaml:"sync_timeout"`
	PolicyFile         string        `yaml:"policy_file"`
	StateDir           string        `yaml:"state_dir"`
	MirrorDir          string        `yaml:"mirror_dir"`
	Interval           time.Duration `yaml:"interval"`
	Safety             safetyYAML    `yaml:"safety"`
	Sync               []sourceYAML  `yaml:"sync"`
}

// MissingDefaults is a refusal for each default file or folder that is not there.
func (c Config) MissingDefaults() []error { return config.MissingDefaults(c.Paths) }

// DefaultListen is listen where the file has none: 8443 is the broker's port and 8444 the webhook's.
const DefaultListen = ":8445"

// DefaultMetricsListen is metrics_listen where the file has none: 9049 is port49d's, and 9050 the broker's.
const DefaultMetricsListen = "127.0.0.1:9051"

// DefaultReaders is port49d and port49-broker, by the common names of the certificates they have for etcd.
var DefaultReaders = []string{"cn:port49d", "cn:port49-broker"}

// identityShape is a caller as CallerOf names one: `user:` and an email, `cn:` and a common name, or a
// URI with a scheme; printable ASCII, no space, no control character, so a
// matched identity is safe to print.
var identityShape = regexp.MustCompile(`^(user:[!-?A-~]+@[!-?A-~]+|cn:[!-~]+|` + uriIdentity + `)$`)

// FileSchema is the zero value of the type Load strict-decodes port49-inventory.yaml into. It exists
// for the docs generator (internal/docgen), which reads the schema from its fields.
func FileSchema() any { return fileConfig{} }

// DecodeStrict is Load's decode of a port49-inventory.yaml's bytes without the checks on what it
// decoded: a removed key, an unknown key and a second document are refused.
func DecodeStrict(raw []byte) error {
	_, err := decodeFile(raw, "")
	return err
}

// decodeFile is Load's strict decode; path names the file in an error.
func decodeFile(raw []byte, path string) (fileConfig, error) {
	var f fileConfig
	if err := yamlfault.Replaced(raw, map[string]string{
		"token_secret_env":   "token_secret_ref (write token_secret_ref: env:NAME)",
		"webhook_secret_env": "webhook_secret_ref (write webhook_secret_ref: env:NAME)",
	}); err != nil {
		return f, fmt.Errorf("port49-inventory: %s: %w", path, err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && err != io.EOF {
		return f, fmt.Errorf("port49-inventory: %s: %w; %s", path, yamlfault.Of(err), yamlfault.Fix(err))
	}
	// virtual_machines: with nothing after it reads as if it weren't there, and whoever wrote it wants them read.
	var keys struct {
		Sync []map[string]yaml.Node `yaml:"sync"`
	}
	if yaml.Unmarshal(raw, &keys) == nil && len(keys.Sync) == len(f.Sync) {
		for i := range f.Sync {
			if _, ok := keys.Sync[i]["virtual_machines"]; ok && f.Sync[i].VirtualMachines == nil {
				f.Sync[i].VirtualMachines = &machinesYAML{}
			}
		}
	}
	// A second document after --- would be ignored silently: refused, in
	// fixed text, so none of it is echoed.
	if err := dec.Decode(new(yaml.Node)); err != io.EOF {
		return f, fmt.Errorf("port49-inventory: %s: holds more than one YAML document; "+
			"port49-inventory.yaml is one YAML document", path)
	}
	return f, nil
}

// Load reads port49-inventory.yaml as port49d reads its own: a regular file,
// bounded, strictly decoded, a decode error printed as its line and a
// category only.
func Load(path string) (Config, error) { return load(path, secretref.New()) }

// LoadChecking is Load for `check-config`: it makes Load's refusals without reading a secret. unread is the keys that hold an
// env: reference, which only the service's own environment has.
func LoadChecking(path string) (c Config, unread []string, err error) {
	res := secretref.NewChecking()
	c, err = load(path, res)
	return c, res.Unchecked(), err
}

func load(path string, res *secretref.Resolver) (Config, error) {
	raw, err := config.ReadConfigFile(path)
	if err != nil {
		return Config{}, err
	}
	f, err := decodeFile(raw, path)
	if err != nil {
		return Config{}, err
	}
	c := Config{Listen: f.Listen, MetricsListen: f.MetricsListen, WebhookListen: f.WebhookListen,
		WebhookTLSCertFile: f.WebhookTLSCertFile, WebhookTLSKeyFile: f.WebhookTLSKeyFile, TLSCertFile: f.TLSCertFile, TLSKeyFile: f.TLSKeyFile,
		ClientCAFile: f.ClientCAFile, SyncerCAFile: f.SyncerCAFile, Readers: f.Readers, Syncers: f.Syncers, SigningKeyFile: f.SigningKeyFile,
		VerifyKeyFiles: f.VerifyKeyFiles, PolicyFile: f.PolicyFile, StateDir: f.StateDir, MirrorDir: f.MirrorDir,
		Interval: f.Interval, SyncTimeout: f.SyncTimeout}
	if c.Readers == nil {
		c.Readers = DefaultReaders
	}
	if c.SyncTimeout == 0 {
		c.SyncTimeout = 5 * time.Minute
	}
	if c.SyncTimeout < 10*time.Second || c.SyncTimeout > time.Hour {
		return Config{}, fmt.Errorf("port49-inventory: sync_timeout must be between 10s and 1h; got %s", c.SyncTimeout)
	}
	if c.MetricsListen == "" {
		c.MetricsListen = DefaultMetricsListen
	}
	if c.Listen == "" {
		c.Listen = DefaultListen
	}
	if c.Interval == 0 {
		c.Interval = 10 * time.Minute
	}
	// The files the package lays out. Each is looked at when the service starts, and a default with nothing at it
	// stops the start (MissingDefaults).
	l := config.Layout
	var uses config.PathUses
	uses.Fill("tls_cert_file", &c.TLSCertFile, l.InventoryCert(), config.PathFile)
	uses.Fill("tls_key_file", &c.TLSKeyFile, l.InventoryKey(), config.PathFile)
	uses.Fill("client_ca_file", &c.ClientCAFile, l.EtcdCA(), config.PathFile)
	uses.Fill("signing_key_file", &c.SigningKeyFile, l.InventorySigningKey(), config.PathFile)
	uses.Fill("policy_file", &c.PolicyFile, l.PolicyFile(), config.PathFile)
	uses.Fill("state_dir", &c.StateDir, l.InventoryState, config.PathDir)
	c.Paths = uses.List()
	// Every path is absolute: a relative one resolves against the working
	// directory, which under systemd is /. The key is named, never the value.
	paths := []struct{ key, v string }{{"tls_cert_file", c.TLSCertFile}, {"tls_key_file", c.TLSKeyFile},
		{"client_ca_file", c.ClientCAFile}, {"signing_key_file", c.SigningKeyFile}, {"policy_file", c.PolicyFile},
		{"state_dir", c.StateDir}}
	if c.MirrorDir != "" {
		paths = append(paths, struct{ key, v string }{"mirror_dir", c.MirrorDir})
	}
	for _, p := range []struct{ key, v string }{{"syncer_ca_file", c.SyncerCAFile}, {"webhook_tls_cert_file", c.WebhookTLSCertFile},
		{"webhook_tls_key_file", c.WebhookTLSKeyFile}} {
		if p.v != "" {
			paths = append(paths, p)
		}
	}
	for i, v := range c.VerifyKeyFiles {
		paths = append(paths, struct{ key, v string }{fmt.Sprintf("verify_key_files[%d]", i), v})
	}
	for _, p := range paths {
		if !filepath.IsAbs(p.v) {
			return Config{}, fmt.Errorf("port49-inventory: %s must be an absolute path", p.key)
		}
	}
	if c.MirrorDir != "" && within(c.StateDir, c.MirrorDir) {
		return Config{}, fmt.Errorf("port49-inventory: mirror_dir must be outside state_dir; the mirror is a " +
			"separate copy, not a part of the state")
	}
	if c.MirrorDir != "" && within(c.MirrorDir, c.StateDir) {
		return Config{}, fmt.Errorf("port49-inventory: state_dir must be outside mirror_dir; the mirror is a " +
			"separate copy, and the state is not a part of it")
	}
	for _, l := range []struct{ key, v string }{{"listen", c.Listen}, {"metrics_listen", c.MetricsListen}} {
		if _, port, err := net.SplitHostPort(l.v); err != nil || port == "" {
			return Config{}, fmt.Errorf("port49-inventory: %s must be host:port, such as 127.0.0.1:8443 or :8443", l.key)
		}
	}
	if c.Interval < time.Minute || c.Interval > 24*time.Hour {
		return Config{}, fmt.Errorf("port49-inventory: interval must be between 1m and 24h; got %s", c.Interval)
	}
	if len(c.Readers)+len(c.Syncers) == 0 {
		return Config{}, fmt.Errorf("port49-inventory: readers or syncers must name someone; nobody could read the bundle")
	}
	for _, l := range []struct {
		key string
		ids []string
	}{{"readers", c.Readers}, {"syncers", c.Syncers}} {
		for i, id := range l.ids {
			if !identityShape.MatchString(id) {
				// The index, not the value: a list of names is where a
				// token gets pasted.
				return Config{}, fmt.Errorf("port49-inventory: %s[%d] is not an identity: `user:` and an email, "+
					"`cn:` and a certificate's common name, or its URI SAN such as spiffe://...", l.key, i)
			}
			// CallerOf lower-cases a caller's email, and a match is exact:
			// an entry with a capital would match nobody, silently.
			if strings.HasPrefix(id, "user:") && id != strings.ToLower(id) {
				return Config{}, fmt.Errorf("port49-inventory: %s[%d] has an upper-case letter; write a user: "+
					"address in lower case, as a caller's certificate email is matched in lower case", l.key, i)
			}
			person, cn := strings.HasPrefix(id, "user:"), strings.HasPrefix(id, "cn:")
			const local = "To start a sync or allow a held change without a certificate, run `port49-inventory sync` on this host"
			switch {
			case l.key == "syncers" && cn:
				return Config{}, fmt.Errorf("port49-inventory: syncers[%d] is a common name (cn:), which may only read. Name a "+
					"person (user:) or a URI. %s", i, local)
			case l.key == "syncers" && c.SyncerCAFile == "":
				return Config{}, fmt.Errorf("port49-inventory: syncers needs syncer_ca_file, the CA that issues these callers' "+
					"certificates. It can't be the CA in client_ca_file. %s, and leave syncers out", local)
			case person && c.SyncerCAFile == "":
				return Config{}, fmt.Errorf("port49-inventory: readers[%d] is a person (user:), who needs a certificate of "+
					"syncer_ca_file, and that isn't set. Set it to the CA that issues people's certificates, or remove the entry", i)
			}
		}
	}
	if c.MaxRemovedPercent, err = bound("safety.max_removed_percent", f.Safety.MaxRemovedPercent, 10); err != nil {
		return Config{}, err
	}
	c.MaxConnectionChanges = defaultConnectionChanges
	if n := f.Safety.MaxConnectionChanges; n != nil {
		if *n < 0 {
			return Config{}, fmt.Errorf("port49-inventory: safety.max_connection_changes must be 0 or more; got %d", *n)
		}
		c.MaxConnectionChanges = *n
	}
	if len(f.Sync) == 0 {
		return Config{}, fmt.Errorf("port49-inventory: sync must name at least one sync source")
	}
	seen := map[string]bool{}
	for i, s := range f.Sync {
		if !admission.KeyRefShape.MatchString(s.Name) || seen[s.Name] {
			return Config{}, fmt.Errorf("port49-inventory: sync[%d].name must be unique, lowercase letters, digits "+
				"and _, starting with a letter", i)
		}
		seen[s.Name] = true
		var conn SourceConfig
		switch s.Type {
		case "file":
			if s.Path == "" {
				return Config{}, fmt.Errorf("port49-inventory: sync[%d] (%s): path is required for a file source", i, s.Name)
			}
			if !filepath.IsAbs(s.Path) {
				return Config{}, fmt.Errorf("port49-inventory: sync[%d].path must be an absolute path", i)
			}
			if s.URL != "" || s.CAFile != "" || s.TokenSecretRef != "" || s.WebhookSecretRef != "" || s.Profile != "" ||
				s.API != "" || s.PageSize != 0 || s.Filter != nil || s.Map != nil || s.Addresses != nil ||
				s.PlatformAliases != nil || s.VirtualMachines != nil {
				return Config{}, fmt.Errorf("port49-inventory: sync[%d] (%s): url, ca_file, token_secret_ref, "+
					"webhook_secret_ref, profile, api, page_size, filter, virtual_machines, map, addresses and platform_aliases are for "+
					"netbox and nautobot sources", i, s.Name)
			}
			if s.Transport != "" || s.TransportField != "" {
				return Config{}, fmt.Errorf("port49-inventory: sync[%d] (%s): transport and transport_field are for "+
					"netbox and nautobot sources; each device in the file has its own transport", i, s.Name)
			}
		case "netbox", "nautobot":
			if conn, err = sotSource(res, i, s); err != nil {
				return Config{}, err
			}
		default:
			return Config{}, fmt.Errorf("port49-inventory: sync[%d] (%s): type must be file, netbox or nautobot", i, s.Name)
		}
		p, err := bound(fmt.Sprintf("sync[%d].safety.max_removed_percent", i), s.Safety.MaxRemovedPercent, c.MaxRemovedPercent)
		if err != nil {
			return Config{}, err
		}
		iv := s.Interval
		if iv == 0 {
			iv = c.Interval
		}
		if iv < time.Minute || iv > 24*time.Hour {
			return Config{}, fmt.Errorf("port49-inventory: sync[%d].interval must be between 1m and 24h; got %s", i, iv)
		}
		conn.Name, conn.Type, conn.Path, conn.Interval, conn.MaxRemovedPercent = s.Name, s.Type, s.Path, iv, p
		c.Sync = append(c.Sync, conn)
	}
	// Decision 31: a webhook secret needs a listener, and a listener a
	// source whose deliveries it can authenticate.
	for i, s := range c.Sync {
		if !s.WebhookSecret.Empty() && c.WebhookListen == "" {
			return Config{}, fmt.Errorf("port49-inventory: sync[%d] (%s): webhook_secret_ref is set, and webhook_listen "+
				"is not: no listener would take its deliveries", i, s.Name)
		}
	}
	if c.WebhookListen != "" {
		if len(c.WebhookSources()) == 0 {
			return Config{}, fmt.Errorf("port49-inventory: webhook_listen is set, and no source has webhook_secret_ref: " +
				"no delivery could be authenticated")
		}
		if _, port, err := net.SplitHostPort(c.WebhookListen); err != nil || port == "" {
			return Config{}, fmt.Errorf("port49-inventory: webhook_listen must be host:port, such as :8444")
		}
	}
	if (c.WebhookTLSCertFile == "") != (c.WebhookTLSKeyFile == "") {
		return Config{}, fmt.Errorf("port49-inventory: webhook_tls_cert_file and webhook_tls_key_file go together")
	}
	if c.WebhookTLSCertFile != "" && c.WebhookListen == "" {
		return Config{}, fmt.Errorf("port49-inventory: webhook_tls_cert_file is set, and webhook_listen is not")
	}
	return c, nil
}

// within reports whether dir is base or a directory under it.
func within(base, dir string) bool {
	rel, err := filepath.Rel(filepath.Clean(base), filepath.Clean(dir))
	return err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))))
}

// defaultConnectionChanges covers a redundant pair and one more (decision 64).
const defaultConnectionChanges = 3

func bound(key string, p *int, def int) (int, error) {
	if p == nil {
		return def, nil
	}
	if *p < 0 || *p > 100 {
		return 0, fmt.Errorf("port49-inventory: %s must be between 0 and 100; got %d", key, *p)
	}
	return *p, nil
}

// Intervals is each configured source's interval, by name.
func (c Config) Intervals() map[string]time.Duration {
	out := map[string]time.Duration{}
	for _, s := range c.Sync {
		out[s.Name] = s.Interval
	}
	return out
}

// Bounds is each configured source's bound, by name.
func (c Config) Bounds() map[string]int {
	out := map[string]int{}
	for _, s := range c.Sync {
		out[s.Name] = s.MaxRemovedPercent
	}
	return out
}

var (
	attrShape   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	statusShape = regexp.MustCompile(`^[a-z0-9][a-z0-9 _-]{0,63}$`)
)

// secretFrom reads the secret text names, at key key (sync[i].token_secret_ref),
// and holds it to the shape a source's secret has: min to max printable
// characters with no space, so it cannot split a header. Nothing of the value
// is quoted, and a malformed reference is named by key alone.
func secretFrom(res *secretref.Resolver, key, text string, min, max int) (sot.Secret, error) {
	if text == "" {
		// Pre-flight M12: absent, not malformed.
		return sot.Secret{}, fmt.Errorf("port49-inventory: %s is required", key)
	}
	if res.Checking() {
		ref, n, err := res.CheckText(key, text)
		if err != nil {
			return sot.Secret{}, fmt.Errorf("port49-inventory: %w", err)
		}
		if n >= 0 && (n < int64(min) || n > int64(max)+1) { // a file may end in a newline
			return sot.Secret{}, fmt.Errorf("port49-inventory: %s names a secret that is not %d to %d printable "+
				"characters without a space%s", key, min, max, newlineHint(ref))
		}
		return sot.NewSecret("not-read-by-check-config"), nil
	}
	ref, s, err := res.ResolveText(key, text)
	if err != nil {
		return sot.Secret{}, fmt.Errorf("port49-inventory: %w", err)
	}
	v := string(s.Bytes())
	if len(v) < min || len(v) > max || strings.IndexFunc(v, func(r rune) bool { return r < 0x21 || r > 0x7e }) >= 0 {
		return sot.Secret{}, fmt.Errorf("port49-inventory: %s names a secret that is not %d to %d printable "+
			"characters without a space%s", key, min, max, newlineHint(ref))
	}
	return sot.NewSecret(v), nil
}

// newlineHint is what a refusal of a file's secret adds: one trailing newline
// was dropped, as an echo adds one, and an editor's second counts. Fixed
// words, never the length.
func newlineHint(ref secretref.Ref) string {
	if ref.Scheme == secretref.SchemeFile {
		return "; a file's one trailing newline is dropped, and any more count"
	}
	return ""
}

// DefaultTag is the tag a device must carry when filter.tags is not written. Written as an empty list, nothing is required.
const DefaultTag = "port49"

// filterOf is f, the filter under key, with the statuses kept and the tag required by default.
func filterOf(f filterYAML, key string) (sot.Filter, error) {
	out := sot.Filter{Status: []string{"active"}, Tags: f.Tags, HasPrimaryIP: f.HasPrimaryIP}
	if f.Tags == nil {
		out.Tags = []string{DefaultTag}
	}
	if f.Status != nil {
		// Empty would keep every status, decommissioned and planned
		// included: whoever wants that lists them.
		if len(*f.Status) == 0 {
			return out, fmt.Errorf("%s.status is empty; name the statuses kept", key)
		}
		out.Status = nil
		for j, st := range *f.Status {
			if st = strings.ToLower(st); !statusShape.MatchString(st) {
				return out, fmt.Errorf("%s.status[%d] is not a status name", key, j)
			}
			out.Status = append(out.Status, st)
		}
	}
	for j, tag := range f.Tags {
		if !bundle.TextOK(tag) || tag == "" {
			return out, fmt.Errorf("%s.tags[%d] is not a tag", key, j)
		}
	}
	return out, nil
}

// sotSource is a netbox or nautobot entry's connection, secrets and mapping,
// with decision 31's defaults: api auto, page_size 500, filter status
// [active], addresses primary. An error names the key at fault; a value is
// quoted only once it has passed its shape.
func sotSource(res *secretref.Resolver, i int, s sourceYAML) (SourceConfig, error) {
	at := fmt.Sprintf("port49-inventory: sync[%d] (%s): ", i, s.Name)
	fail := func(format string, args ...any) (SourceConfig, error) {
		return SourceConfig{}, fmt.Errorf(at+format, args...)
	}
	if s.Path != "" {
		return fail("path is for a file source; a %s source reads url", s.Type)
	}
	if s.URL == "" {
		return fail("url is required")
	}
	if err := sot.CheckURL(s.URL); err != nil {
		return fail("%s", err)
	}
	if s.CAFile == "" || !filepath.IsAbs(s.CAFile) {
		return fail("ca_file is required, an absolute path: the CA bundle that issues the source's certificate (the " +
			"host's own bundle file for a public one)")
	}
	c := SourceConfig{URL: s.URL, CAFile: s.CAFile, Profile: s.Profile, API: s.API, PageSize: s.PageSize}
	var err error
	if c.Token, err = secretFrom(res, fmt.Sprintf("sync[%d].token_secret_ref", i), s.TokenSecretRef, 1, 512); err != nil {
		return SourceConfig{}, err
	}
	if s.WebhookSecretRef != "" {
		// 255 is the products' secret field (L27, L30).
		if c.WebhookSecret, err = secretFrom(res, fmt.Sprintf("sync[%d].webhook_secret_ref", i), s.WebhookSecretRef, 32,
			255); err != nil {
			return SourceConfig{}, err
		}
	}
	if c.Profile != "" && !sot.KnownProfile(s.Type, c.Profile) {
		return fail("profile must be %s, or left out", strings.Join(sot.ProfilesOf(s.Type), " or "))
	}
	switch c.API {
	case "":
		c.API = "auto"
	case "auto", "graphql", "rest":
	default:
		return fail("api must be auto, graphql or rest")
	}
	if c.PageSize == 0 {
		c.PageSize = 500
	}
	if c.PageSize < 1 || c.PageSize > 1000 {
		return fail("page_size must be between 1 and 1000")
	}
	m := sot.Mapping{Addresses: sot.Addresses{Primary: true}}
	c.TagIsDefault = s.Filter == nil || s.Filter.Tags == nil
	filter := filterYAML{}
	if s.Filter != nil {
		filter = *s.Filter
	}
	if m.Filter, err = filterOf(filter, "filter"); err != nil {
		return fail("%s", err)
	}
	if v := s.VirtualMachines; v != nil {
		vf := filterYAML{}
		if v.Filter != nil {
			vf = *v.Filter
		}
		c.VMTagIsDefault = v.Filter == nil || v.Filter.Tags == nil
		f, err := filterOf(vf, "virtual_machines.filter")
		if err != nil {
			return fail("%s", err)
		}
		c.VirtualMachines = &f
	}
	if s.Map != nil {
		keys := make([]string, 0, len(s.Map))
		for k := range s.Map {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, attr := range keys {
			if attr == "transport" {
				return fail("map can't set transport, it would only make a policy attribute: use transport for the " +
					"whole source, or transport_field for a custom field per device")
			}
			if !attrShape.MatchString(attr) || attr == "name" {
				return fail("map has a key that is not an attribute name (lowercase letters, digits and _, starting " +
					"with a letter; not name)")
			}
			if s.Map[attr] == sot.NoAttribute {
				if attr == "platform" {
					return fail("map.platform: platform can't be left out: port49 reads the device's platform from it. " +
						"Give the path to read it from, or remove the line to keep the built-in one")
				}
				if !sot.BuiltIn(attr) {
					return fail("map.%s: none leaves out a built-in attribute, and %s is not one (site, role, location): remove the line",
						attr, attr)
				}
				continue
			}
			if why := sot.RefusedPath(s.Map[attr]); why != "" {
				return fail("map.%s: %s", attr, why)
			}
			if !sot.ValidPath(s.Map[attr]) {
				return fail("map.%s names no path a profile reads (site.slug, role.slug, platform.slug, "+
					"tenant.slug, site.region.top, site.region.path, site.group.top, site.group.path, "+
					"platform.network_driver, location.name, location_type.<type>, role.name, platform.name, "+
					"tenant.name, status, custom_fields.<key>)", attr)
			}
		}
		m.Map = s.Map
	}
	if a := s.Addresses; a != nil {
		if a.Primary != nil {
			m.Addresses.Primary = *a.Primary
		}
		if a.AllInterfaces && len(a.Interfaces) > 0 {
			return fail("addresses names interfaces and all_interfaces: one or the other")
		}
		for j, n := range a.Interfaces {
			if n == "" || !bundle.TextOK(n) {
				return fail("addresses.interfaces[%d] is not an interface name", j)
			}
		}
		m.Addresses.Interfaces, m.Addresses.AllInterfaces = a.Interfaces, a.AllInterfaces
	}
	interfaces := len(m.Addresses.Interfaces) > 0 || m.Addresses.AllInterfaces
	if !m.Addresses.Primary && !interfaces {
		return fail("addresses gives no address: set primary: true, interfaces or all_interfaces")
	}
	if c.API == "rest" && interfaces {
		return fail("addresses names interfaces, which REST does not give in the device list: use api: auto or graphql")
	}
	for slug, name := range s.PlatformAliases {
		if !bundle.NameOK(slug) || !sot.PlatformNameShape.MatchString(name) {
			return fail("platform_aliases has an entry that is not slug: platform_name (a platform name is lowercase " +
				"letters, digits and _, as the policy writes one)")
		}
		if m.Aliases == nil {
			m.Aliases = map[string]string{}
		}
		// Two keys alike in lower case would land on one alias, and map
		// order would pick which, start to start.
		if _, dup := m.Aliases[strings.ToLower(slug)]; dup {
			return fail("platform_aliases has two entries for one slug, compared in lower case")
		}
		m.Aliases[strings.ToLower(slug)] = name
	}
	switch s.Transport {
	case "", admission.TransportTCP, admission.TransportTLS:
	default:
		return fail("transport must be tcp or tls")
	}
	if s.TransportField != "" && !sot.CustomField(s.TransportField) {
		return fail("transport_field must be custom_fields.<key>, the custom field a device's transport is read from")
	}
	m.Transport, m.TransportField = s.Transport, s.TransportField
	c.Mapping = m
	return c, nil
}

// WebhookSources is every source that takes webhooks, by name, sorted.
func (c Config) WebhookSources() []string {
	var out []string
	for _, s := range c.Sync {
		if !s.WebhookSecret.Empty() {
			out = append(out, s.Name)
		}
	}
	sort.Strings(out)
	return out
}

// WebhookSecrets is each webhook source's secret, the HMAC key its
// deliveries are checked with, each still a Secret, redacted however it is
// printed.
func (c Config) WebhookSecrets() map[string]sot.Secret {
	out := map[string]sot.Secret{}
	for _, s := range c.Sync {
		if !s.WebhookSecret.Empty() {
			out[s.Name] = s.WebhookSecret
		}
	}
	return out
}

// StateDirOf is state_dir in the config file at path, and nothing else of it. `port49-inventory sync` runs as root, who may not
// read a secret file that belongs to the service's user, and it has to work while someone edits another part of the file.
func StateDirOf(path string) (string, error) {
	raw, err := config.ReadConfigFile(path)
	if err != nil {
		return "", err
	}
	var f struct {
		StateDir string `yaml:"state_dir"`
	}
	if err := yaml.Unmarshal(raw, &f); err != nil {
		return "", fmt.Errorf("%s: %w; %s", path, yamlfault.Of(err), yamlfault.Fix(err))
	}
	if f.StateDir == "" {
		return config.Layout.InventoryState, nil
	}
	if !filepath.IsAbs(f.StateDir) {
		return "", fmt.Errorf("%s: state_dir must be an absolute path", path)
	}
	return f.StateDir, nil
}

// TagLines is what a netbox or nautobot source reads by tag, one line for its devices and one for its virtual machines if
// it reads them, and none for a file source: `check-config` and a dry run say it so that nobody has to work out which tag is
// in force.
func (c SourceConfig) TagLines() []string {
	if c.Type != "netbox" && c.Type != "nautobot" {
		return nil
	}
	line := func(what string, f sot.Filter, isDefault bool) string {
		switch {
		case len(f.Tags) == 0:
			return fmt.Sprintf("source %s reads every %s (filter.tags is [])", c.Name, what)
		case isDefault:
			return fmt.Sprintf("source %s reads the %ss that have the tag %q (the default; filter.tags changes it)", c.Name, what, f.Tags[0])
		}
		quoted := make([]string, len(f.Tags))
		for i, t := range f.Tags {
			quoted[i] = fmt.Sprintf("%q", t)
		}
		return fmt.Sprintf("source %s reads the %ss that have the tags %s", c.Name, what, strings.Join(quoted, " and "))
	}
	out := []string{line("device", c.Mapping.Filter, c.TagIsDefault)}
	if c.VirtualMachines != nil {
		out = append(out, line("virtual machine", *c.VirtualMachines, c.VMTagIsDefault))
	}
	return out
}
