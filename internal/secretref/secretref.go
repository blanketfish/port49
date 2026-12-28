// Package secretref names and reads the secrets port49 holds (spec §13
// decision 53): `secret_ref: env:NAME` or `file:/path`. A reference is a
// name, so a file that carries one — the policy file, which CI and every
// operator read — carries no secret. A reference that does not parse is
// refused without being printed: it is most likely the secret, pasted where
// its name goes. A secret store reaches port49 as a file its own agent
// renders: port49 holds no secret-store client (ruling 5).
package secretref

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/blanketfish/port49/internal/fence"
)

const (
	SchemeEnv  = "env"
	SchemeFile = "file"
)

// envFix recommends a file first: `systemctl show` gives a unit's Environment= to any local user.
// It says the same secret, because a new encryption key cannot read what is stored.
const envFix = "use file:/absolute/path, naming a file that holds the same secret and that only the service can read, or " +
	"set the variable for the service. Any local user can read an Environment= line in a systemd unit"

// Ref is a parsed secret_ref. Name is the variable for env:, the absolute
// path for file:.
type Ref struct{ Scheme, Name string }

// String is the reference as port49 prints it.
func (r Ref) String() string { return r.Scheme + ":" + r.Name }

// ForRefusal is the reference as an error about a reference that is not
// allowed prints it: a file's path, which a pasted secret cannot be, and for
// env: no name, which a pasted secret can be.
func (r Ref) ForRefusal() string {
	if r.Scheme == SchemeEnv {
		return "an env: reference"
	}
	return r.String()
}

var (
	envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	// An env: error names no variable: a secret pasted where a name goes
	// parses as one, and the operator has the name in their own file, at the
	// key the caller puts first (plan 6a Task 15).
	errEnvUnset = errors.New("names an environment variable that is not set for this process; " + envFix)
	errEnvEmpty = errors.New("names an environment variable that is empty; " + envFix)
	errShape    = errors.New("is not a secret reference: write env:NAME or file:/absolute/path")
	maxRefLen   = 1024
)

// Parse reads s. Its error never quotes s.
func Parse(s string) (Ref, error) {
	scheme, rest, ok := strings.Cut(s, ":")
	if !ok || len(s) > maxRefLen || strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return Ref{}, errShape
	}
	switch scheme {
	case SchemeEnv:
		if envName.MatchString(rest) {
			return Ref{Scheme: SchemeEnv, Name: rest}, nil
		}
	case SchemeFile:
		if filepath.IsAbs(rest) && filepath.Clean(rest) == rest {
			return Ref{Scheme: SchemeFile, Name: rest}, nil
		}
	}
	return Ref{}, errShape
}

// Secret is a resolved secret. It prints as <redacted> under every fmt verb
// and in JSON; Bytes is the one way to the value, at the one place that uses
// it. The value sits behind two pointers, so a Secret reached through an
// unexported field, where fmt cannot call Format, prints as an address under
// every verb: fmt prints what one pointer to a slice points at under a verb it
// does not know (%s, %q), and stops at a pointer to a pointer.
type Secret struct{ p **[]byte }

func newSecret(b []byte) Secret {
	p := &b
	return Secret{&p}
}

// Of is a Secret holding a copy of b, for a holder that is given its value
// by something other than a Resolver (a keyring built from a test's fixture).
func Of(b []byte) Secret { return newSecret(bytes.Clone(b)) }

// Bytes is the value; nil for none.
func (s Secret) Bytes() []byte {
	if s.p == nil {
		return nil
	}
	return **s.p
}

func (Secret) Format(f fmt.State, _ rune)   { io.WriteString(f, "<redacted>") }
func (Secret) String() string               { return "<redacted>" }
func (Secret) GoString() string             { return "<redacted>" }
func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"<redacted>"`), nil }

// MarshalYAML withholds the value from yaml.Marshal.
func (Secret) MarshalYAML() (any, error) { return "<redacted>", nil }

// maxSecret bounds a file: read: a shared key or a token is far smaller.
const maxSecret = 1 << 20

// Resolver reads references: env: from the environment, file: through the
// write fence (fence.ReadSecret).
type Resolver struct {
	lookupEnv func(string) (string, bool)
	readFile  func(path, within string, max int64) ([]byte, error)

	// A checking resolver (NewChecking) judges a reference and reads nothing: a file by checkFile, an
	// env: reference not at all, only noted in unchecked.
	checkFile func(path, within string, max int64) (int64, error)
	checking  bool
	mu        sync.Mutex
	unchecked []string
}

// New is the process's resolver.
func New() *Resolver {
	return &Resolver{lookupEnv: os.LookupEnv, readFile: fence.ReadSecret}
}

// NewChecking is the resolver of `check-config`: it reads no secret, looks up no variable and calls
// fence.CheckSecret on a file: reference. Resolve refuses on it.
func NewChecking() *Resolver {
	return &Resolver{checkFile: fence.CheckSecret, checking: true}
}

// Checking reports whether r is a checking resolver.
func (r *Resolver) Checking() bool { return r != nil && r.checking }

// ErrCredentialOutsideUnit is the check of a file below /run/credentials/ run outside the service's unit: systemd makes that folder when the service
// starts and removes it when it stops, so the file is missing here although it is fine for the service.
var ErrCredentialOutsideUnit = errors.New("this file below /run/credentials/ exists only while the service runs, so it can't be checked from a shell. " +
	"Check it where it comes from: its path in LoadCredential= or SetCredential= in the unit, or run the check on a copy of the config with that path in place of this one")

// Check is Resolve for a checking resolver, with no read. A file: reference gets Resolve's refusals in
// its words (within defaulted as Resolve defaults it, an empty file refused) and its size. An env:
// reference is not looked up: at, the key that holds it, is recorded once, in first-seen order, and the
// size is -1.
func (r *Resolver) Check(at string, ref Ref, within string) (int64, error) {
	if !r.checking {
		return 0, errors.New("secretref: a resolving resolver checks nothing")
	}
	switch ref.Scheme {
	case SchemeEnv:
		r.mu.Lock()
		defer r.mu.Unlock()
		if !slices.Contains(r.unchecked, at) {
			r.unchecked = append(r.unchecked, at)
		}
		return -1, nil
	case SchemeFile:
		if within == "" {
			within = filepath.Dir(ref.Name)
		}
		n, err := r.checkFile(ref.Name, within, maxSecret)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) && strings.HasPrefix(ref.Name, "/run/credentials/") && os.Getenv("CREDENTIALS_DIRECTORY") == "" {
				return 0, fmt.Errorf("%s: %w", ref, ErrCredentialOutsideUnit)
			}
			return 0, fmt.Errorf("%s: %w", ref, err)
		}
		if n == 0 {
			return 0, fmt.Errorf("%s: the secret is empty", ref)
		}
		return n, nil
	default:
		return 0, errShape
	}
}

// CheckText is ResolveText over Check: the same parse, the same error prefixes.
func (r *Resolver) CheckText(at, text string) (Ref, int64, error) {
	ref, err := Parse(text)
	if err != nil {
		return Ref{}, 0, fmt.Errorf("%s %w", at, err)
	}
	n, err := r.Check(at, ref, "")
	if err != nil {
		return Ref{}, 0, fmt.Errorf("%s %w", at, err)
	}
	return ref, n, nil
}

// Unchecked is the keys that hold an env: reference Check was given, in first-seen order: a copy.
func (r *Resolver) Unchecked() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.unchecked)
}

// Resolve reads ref. A file: reference, followed through any links, must
// resolve to a file inside within, or inside its own directory when within is
// "". An env: value is taken exactly as set, with no trim: a variable is set
// on purpose, while a file loses one trailing newline (an echo's). An error
// names the reference and why, never a value; an env: error names no
// variable (see errEnvUnset).
func (r *Resolver) Resolve(ref Ref, within string) (Secret, error) {
	if r.checking {
		return Secret{}, errors.New("secretref: a checking resolver reads no secret")
	}
	var raw []byte
	switch ref.Scheme {
	case SchemeEnv:
		v, ok := r.lookupEnv(ref.Name)
		if !ok {
			return Secret{}, errEnvUnset
		}
		raw = []byte(v)
	case SchemeFile:
		if within == "" {
			within = filepath.Dir(ref.Name)
		}
		b, err := r.readFile(ref.Name, within, maxSecret)
		if err != nil {
			return Secret{}, fmt.Errorf("%s: %w", ref, err)
		}
		raw = trimOneNewline(b)
	default:
		return Secret{}, errShape
	}
	if len(raw) == 0 {
		if ref.Scheme == SchemeEnv {
			return Secret{}, errEnvEmpty
		}
		return Secret{}, fmt.Errorf("%s: the secret is empty", ref)
	}
	return newSecret(raw), nil
}

// ResolveText parses text and resolves it; every error begins with at, the
// key that holds it, and quotes text only once it has parsed.
func (r *Resolver) ResolveText(at, text string) (Ref, Secret, error) {
	ref, err := Parse(text)
	if err != nil {
		return Ref{}, Secret{}, fmt.Errorf("%s %w", at, err)
	}
	s, err := r.Resolve(ref, "")
	if err != nil {
		return Ref{}, Secret{}, fmt.Errorf("%s %w", at, err)
	}
	return ref, s, nil
}

// Allowance is where a policy's key references may point (decision 53
// ruling 12): port49d.yaml's key_secret_refs. A policy writer must not
// choose which of the host's secrets becomes a TACACS+ key.
type Allowance struct {
	EnvPrefix string `yaml:"env_prefix"`
	FileDir   string `yaml:"file_dir"`
}

// DefaultAllowance is the allowance a port49d.yaml that names none gets.
var DefaultAllowance = Allowance{EnvPrefix: "PORT49_KEY_", FileDir: "/etc/port49/keys"}

// WithDefaults fills what a is missing from DefaultAllowance.
func (a Allowance) WithDefaults() Allowance {
	if a.EnvPrefix == "" {
		a.EnvPrefix = DefaultAllowance.EnvPrefix
	}
	if a.FileDir == "" {
		a.FileDir = DefaultAllowance.FileDir
	}
	return a
}

// Check refuses an allowance too wide to bound anything: a prefix shorter
// than 4 characters, not a variable name's start, or not ending in "_" (a
// prefix PORT49_KEY would admit PORT49_KEYTAB_PASS, and HTTPS, HTTPS_PROXY), a
// directory not absolute and clean.
func (a Allowance) Check() error {
	if len(a.EnvPrefix) < 4 || !envName.MatchString(a.EnvPrefix) || !strings.HasSuffix(a.EnvPrefix, "_") {
		return fmt.Errorf("env_prefix %q must be at least 4 characters of an environment variable name and end in "+
			"_, so it names a family of variables and no neighbour", a.EnvPrefix)
	}
	if !filepath.IsAbs(a.FileDir) || filepath.Clean(a.FileDir) != a.FileDir || a.FileDir == "/" {
		return fmt.Errorf("file_dir %q must be an absolute, clean path below /", a.FileDir)
	}
	return nil
}

// Allows reports whether ref is inside a: an env: variable longer than the
// prefix and starting with it, or a file: path below the directory. A link
// inside the directory is held to it at the read (fence.ReadSecret).
func (a Allowance) Allows(ref Ref) bool {
	switch ref.Scheme {
	case SchemeEnv:
		return len(ref.Name) > len(a.EnvPrefix) && strings.HasPrefix(ref.Name, a.EnvPrefix)
	case SchemeFile:
		return strings.HasPrefix(ref.Name, a.FileDir+"/")
	}
	return false
}

// String is the allowance as a refusal names it.
func (a Allowance) String() string {
	return fmt.Sprintf("env: variables starting %s, file: under %s", a.EnvPrefix, a.FileDir)
}

// Advice is what to do about a reference that Allows refuses: the path is the likelier fault, since the key file is often
// in the folder already, so it is said first.
func (a Allowance) Advice(ref Ref) string {
	if ref.Scheme == SchemeEnv {
		return fmt.Sprintf("rename the variable in the policy to start with %s, or set it under that name", a.EnvPrefix)
	}
	return fmt.Sprintf("correct the path in the policy if the key file is already in %s; otherwise move the file there", a.FileDir)
}

// trimOneNewline drops one trailing LF or CRLF (decision 53 ruling 1).
func trimOneNewline(b []byte) []byte {
	if bytes.HasSuffix(b, []byte("\r\n")) {
		return b[:len(b)-2]
	}
	return bytes.TrimSuffix(b, []byte("\n"))
}
