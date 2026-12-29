package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/blanketfish/port49/internal/secretref"
)

// FileLayout is where the package and the image put the files a config may leave out. Each setting that
// has a default takes it from here, so a test can point the whole set at a folder of its own.
type FileLayout struct {
	// Etc is /etc/port49: policy.yaml, inventory.yaml, etcd/, broker/ and keys/.
	Etc string
	// BrokerState is broker.state_dir.
	BrokerState string
	// InventoryEtc is /etc/port49-inventory: the service's own certificate and signing key.
	InventoryEtc string
	// InventoryState is port49-inventory's state_dir.
	InventoryState string
	// Spool is port49d's spool folder, where the package and the image create it.
	Spool string
	// Share is /usr/share/port49: what the package ships and nobody edits.
	Share string
}

// Layout is the package's: the same paths every shipped systemd config used to write.
var Layout = FileLayout{
	Etc:            "/etc/port49",
	BrokerState:    "/var/lib/port49-broker",
	InventoryEtc:   "/etc/port49-inventory",
	InventoryState: "/var/lib/port49-inventory",
	Spool:          "/var/spool/port49d",
	Share:          "/usr/share/port49",
}

// UseLayout makes l the layout until the returned function is called. It is for tests, which have no
// /etc/port49 to read.
func UseLayout(l FileLayout) (restore func()) {
	old := Layout
	Layout = l
	return func() { Layout = old }
}

// The files a daemon takes from the layout, by the setting that names them.
func (l FileLayout) InventoryFile() string { return filepath.Join(l.Etc, "inventory.yaml") }
func (l FileLayout) PolicyFile() string    { return filepath.Join(l.Etc, "policy.yaml") }
func (l FileLayout) EtcdCA() string        { return filepath.Join(l.Etc, "etcd", "ca.pem") }

// EtcdCert and EtcdKey are the certificate and key of the program whose name is who: port49d or port49-broker.
func (l FileLayout) EtcdCert(who string) string { return filepath.Join(l.Etc, "etcd", who+".pem") }
func (l FileLayout) EtcdKey(who string) string  { return filepath.Join(l.Etc, "etcd", who+"-key.pem") }

func (l FileLayout) BrokerCert() string { return filepath.Join(l.Etc, "broker", "broker.pem") }
func (l FileLayout) BrokerKey() string  { return filepath.Join(l.Etc, "broker", "broker-key.pem") }

// The service's own files: its certificate, the key it signs the device list with, and its state folder.
func (l FileLayout) InventoryCert() string { return filepath.Join(l.InventoryEtc, "server.pem") }
func (l FileLayout) InventoryKey() string  { return filepath.Join(l.InventoryEtc, "server-key.pem") }
func (l FileLayout) InventorySigningKey() string {
	return filepath.Join(l.InventoryEtc, "signing", "signing.key")
}

// InventoryVerifyKey is where the install guides put the service's public signing key on a port49d host: what
// `port49d inventory compare` checks a list with when it is given no --verify-key.
func (l FileLayout) InventoryVerifyKey() string { return filepath.Join(l.Etc, "inventory-signing.pub") }

// SpoolFile is accounting.spool_path when the config names none.
func (l FileLayout) SpoolFile() string { return filepath.Join(l.Spool, "acct.jsonl") }

// AttestationRoots is the file of Yubico's PIV attestation roots that the package ships.
func (l FileLayout) AttestationRoots() string {
	return filepath.Join(l.Share, "yubico-piv-attestation-roots.pem")
}

// PathKind is what a PathUse names.
type PathKind int

const (
	// PathFile is a file that has to be there.
	PathFile PathKind = iota
	// PathDir is a folder that has to be there.
	PathDir
	// PathParent is a file the program creates, whose folder has to be there.
	PathParent
	// PathNote is a path that is only reported: nothing needs it to exist at start.
	PathNote
)

// PathUse is one path a config uses, for `check-config` to print and for the refusal when a default is not there.
type PathUse struct {
	// Setting is the key as the config writes it, such as policy.file.
	Setting string
	Path    string
	// Default is whether the config left the setting out, so the path is the one the package lays out.
	Default bool
	Kind    PathKind
}

// PathUses collects the paths a load used.
type PathUses struct{ uses []PathUse }

// Fill sets *v to def when the config left it empty, and records which of the two it is.
func (p *PathUses) Fill(setting string, v *string, def string, kind PathKind) {
	if *v == "" {
		*v = def
		p.uses = append(p.uses, PathUse{setting, def, true, kind})
		return
	}
	p.uses = append(p.uses, PathUse{setting, *v, false, kind})
}

// Note records a path the config wrote, or its default, without a default being filled in by Fill.
func (p *PathUses) Note(setting, path string, isDefault bool, kind PathKind) {
	p.uses = append(p.uses, PathUse{setting, path, isDefault, kind})
}

// List is the recorded uses, in the order they were made.
func (p *PathUses) List() []PathUse { return append([]PathUse(nil), p.uses...) }

// MissingDefaults is a refusal for each default path with nothing at it. A path the config wrote is not looked at
// here: what reads it says what is wrong. Each refusal names the path, says it is the default and names the setting
// that changes it.
func MissingDefaults(uses []PathUse) []error {
	var errs []error
	for _, u := range uses {
		if !u.Default || u.Kind == PathNote {
			continue
		}
		if err := missingDefault(u); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

func missingDefault(u PathUse) error {
	lead := fmt.Sprintf("config: %s is not set, so the default %s is used, and ", u.Setting, u.Path)
	tail := fmt.Sprintf(": put it there, or set %s to the one you use", u.Setting)
	switch u.Kind {
	case PathDir:
		fi, err := os.Stat(u.Path)
		switch {
		case err == nil && fi.IsDir():
			return nil
		case err == nil:
			return errors.New(lead + "it is not a folder" + tail)
		case errors.Is(err, fs.ErrNotExist):
			return errors.New(lead + "there is no folder there" + tail)
		}
		return fmt.Errorf("%s%s cannot be looked at: %s%s", lead, u.Path, pathErr(err), tail)
	case PathParent:
		dir := filepath.Dir(u.Path)
		fi, err := os.Stat(dir)
		switch {
		case err == nil && fi.IsDir():
			return nil
		case err == nil, errors.Is(err, fs.ErrNotExist):
			return fmt.Errorf("%sits folder %s is missing: create the folder, or set %s to a file in one that exists",
				lead, dir, u.Setting)
		}
		return fmt.Errorf("%sits folder %s cannot be looked at: %s: create it, or set %s to a file in one that exists",
			lead, dir, pathErr(err), u.Setting)
	}
	fi, err := os.Stat(u.Path)
	switch {
	case err == nil && fi.Mode().IsRegular():
		return nil
	case err == nil:
		return errors.New(lead + "it is not a regular file" + tail)
	case errors.Is(err, fs.ErrNotExist):
		return errors.New(lead + "there is no file there" + tail)
	}
	return fmt.Errorf("%s%s cannot be looked at: %s%s", lead, u.Path, pathErr(err), tail)
}

func pathErr(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

// applyDefaults fills the files a config may leave out, for the role that reads it, and records each use. It runs
// before anything reads f, so the rest of the load sees a written config. A default is applied only where leaving
// it out cannot change what the file means: the policy only without keys: of its own (the lab's mode), the
// inventory file only without inventory.service.
func applyDefaults(f *fileConfig, role Role, uses *PathUses) {
	l := Layout
	if f.InventoryOpts.Service == nil {
		uses.Fill("inventory_file", &f.InventoryFile, l.InventoryFile(), PathFile)
	}
	if role == RoleDaemon && f.Broker == nil && (f.Policy != nil || f.Keys == nil) {
		if f.Policy == nil {
			f.Policy = &policyYAML{}
		}
		uses.Fill("policy.file", &f.Policy.File, l.PolicyFile(), PathFile)
	}
	if b := f.Broker; b != nil {
		b.Listen = or(b.Listen, ":8443")
		uses.Fill("broker.tls_cert_file", &b.TLSCertFile, l.BrokerCert(), PathFile)
		uses.Fill("broker.tls_key_file", &b.TLSKeyFile, l.BrokerKey(), PathFile)
		if role == RoleBroker { // port49d with a broker block keeps revocations_file instead
			uses.Fill("broker.state_dir", &b.StateDir, l.BrokerState, PathDir)
		}
		uses.Fill("broker.policy_file", &b.PolicyFile, l.PolicyFile(), PathFile)
	}
	attestationRoots(f, uses)
	who := "port49d"
	if role == RoleBroker {
		who = "port49-broker"
	}
	for _, s := range []struct {
		at string
		y  *storeYAML
	}{{"stores.directory", f.Stores.Directory}, {"stores.session", f.Stores.Session}} {
		if s.y == nil || s.y.Backend != BackendEtcd || s.y.Etcd == nil {
			continue
		}
		e := s.y.Etcd
		uses.Fill(s.at+".etcd.ca_file", &e.CAFile, l.EtcdCA(), PathFile)
		id := &e.Port49d
		if role == RoleBroker {
			if e.Broker == nil {
				e.Broker = &EtcdIdentity{}
			}
			id = e.Broker
		}
		uses.Fill(s.at+".etcd."+idName(role)+".cert_file", &id.CertFile, l.EtcdCert(who), PathFile)
		uses.Fill(s.at+".etcd."+idName(role)+".key_file", &id.KeyFile, l.EtcdKey(who), PathFile)
	}
	if role == RoleDaemon {
		// The spool file is made by port49d: only its folder has to be there. The key folder is reported only.
		spoolDefault := f.Accounting.SpoolPath == ""
		uses.Note("accounting.spool_path", or(f.Accounting.SpoolPath, l.SpoolFile()), spoolDefault, PathParent)
		dirDefault := f.KeySecretRefs == nil || f.KeySecretRefs.FileDir == ""
		uses.Note("key_secret_refs.file_dir", or(keyDirOf(f.KeySecretRefs), secretref.DefaultAllowance.FileDir), dirDefault, PathNote)
	}
}

func idName(role Role) string {
	if role == RoleBroker {
		return "broker"
	}
	return "port49d"
}

func keyDirOf(a *secretref.Allowance) string {
	if a == nil {
		return ""
	}
	return a.FileDir
}

// DefaultsMissing is the refusal of a Load that stopped at a default file that is not there, which Load opens at once. It holds
// every default that is missing, not only the one that stopped the load, and every path in use, so check-config says them all in
// one run. Its text is the first missing default's, which is what a start stops at.
type DefaultsMissing struct {
	Missing []error
	Paths   []PathUse
}

func (e *DefaultsMissing) Error() string { return e.Missing[0].Error() }

// etcdDefaultFault is the refusal for a default etcd file that is not there, or nil. Load opens these at once, so it says so
// itself, in the words MissingDefaults uses, and with every other default that is missing beside it.
func etcdDefaultFault(uses *PathUses) error {
	early := false
	for _, u := range uses.uses {
		if u.Default && (strings.HasPrefix(u.Setting, "stores.") || u.Setting == "broker.state_dir") && missingDefault(u) != nil {
			early = true
		}
	}
	if !early {
		return nil
	}
	return &DefaultsMissing{Missing: MissingDefaults(uses.List()), Paths: uses.List()}
}

const rootsSetting = "broker.identity.per_login_mfa.hardware_key_touch.attestation_roots_file"

// attestationRoots gives a broker the Yubico roots the package ships, when the config names none: every broker
// takes admin calls and touches, so the file is the same everywhere. The default is a fault only where something
// needs the file: a hardware_key_touch block written out, or require_hardware_key_touch. Without it admin calls and
// touches are refused, as they always were when no roots were set.
func attestationRoots(f *fileConfig, uses *PathUses) {
	b := f.Broker
	if b == nil || b.IdentitySet == nil {
		return
	}
	id := b.IdentitySet
	m := id.PerLoginMFA
	if m != nil && m.HardwareKeyTouch == nil && m.IdPMFA == nil {
		return // an empty per_login_mfa is refused as it is written
	}
	needed := id.Issuance != nil && id.Issuance.RequireHardwareKeyTouch
	if m == nil {
		m = &perLoginMFAYAML{}
		id.PerLoginMFA = m
	}
	if m.HardwareKeyTouch != nil {
		needed = true
	} else {
		m.HardwareKeyTouch = &struct {
			AttestationRootsFile string `yaml:"attestation_roots_file"`
		}{}
	}
	kind := PathNote
	if needed {
		kind = PathFile
	}
	if m.HardwareKeyTouch.AttestationRootsFile == "" {
		m.rootsDefault = true
	}
	uses.Fill(rootsSetting, &m.HardwareKeyTouch.AttestationRootsFile, Layout.AttestationRoots(), kind)
}
