// Package policy is the policy engine's authoring half (spec §2–§6, §11): it
// loads the policy file, resolves a principal on a device into the grants,
// roles and ceilings that apply (spec §5.1), and compiles the result into the
// blob internal/engine decides with. The broker mints from it; `port49
// explain`, `port49 policy test`, `port49 access review` and `port49 grants
// remove` read it offline. The daemon never does: it has the blob.
package policy

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/go-ldap/ldap/v3"
	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/directory"
	"github.com/blanketfish/port49/internal/engine"
	"github.com/blanketfish/port49/internal/k8sid"
	"github.com/blanketfish/port49/internal/keyset"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/spiffe"
	"github.com/blanketfish/port49/internal/token"
	"github.com/blanketfish/port49/internal/yamlfault"
)

// Env is what a policy is loaded against. The joint checks of spec §6 and §10
// — a class a platform does not define, a level it cannot render, `enable:
// auto` where the enable exchange carries no principal — are questions about
// the platforms actually present, so they run over the inventory.
type Env struct {
	// Devices is the inventory: the file inventory the daemon admits from,
	// until plan 6's bundle.
	Devices []admission.Device
	// InventoryKeyGroups are the key groups an inventory file still carries
	// (admission.Inventory.KeyGroups). They apply where this file has none,
	// with a notice; where it has its own, this file's win and the notice
	// names these ignored (plan 6a Decided 4).
	InventoryKeyGroups []admission.KeyGroup
	// Bundle names the bundle this policy is loaded into (bundle.ID), on
	// every blob and record (spec §5.7, §10). Empty is the policy file's own
	// sha256, as before plan 6a: a test, and a tool given one file.
	Bundle string
	// Dialects replaces platforms of the pinned set when non-nil: tests use
	// it to stand a platform up with other behaviour.
	Dialects map[string]platform.Dialect
	// Sets and Generics replace the built-in platform sets and their generic
	// adapters, by version, when Sets is non-nil: tests use them to stand up
	// a second set, since this build ships one. A set Generics leaves out
	// has the unpinned set's generic adapter.
	Sets     map[string]map[string]platform.Dialect
	Generics map[string]platform.Dialect
	// Directory is whether the process loading this policy resolves humans
	// through a directory (plan 7g, Ruling 16): its broker's, on or off. An
	// offline tool or the inventory service does not know, and checks no
	// human subject's username for it.
	Directory DirectoryMode
	// WorkloadDirectory is whether this process's workload verifier maps a
	// workload certificate through the directory (plan 8b; spec §13 decision
	// 41): on, off, or unknown to an offline tool, which then matches
	// machine_group subjects and asks a spiffe://-only subject for no username.
	WorkloadDirectory DirectoryMode
	// SessionWarning is port49d.yaml's session warning, which makes a login
	// reply longer; nil where the file was not read.
	SessionWarning *SessionWarning
	// Now is the present the joint checks start from: a grant already expired
	// by then is not checked. Zero is the clock at load; tests fix it.
	Now time.Time
}

// Policy is a loaded, validated policy file.
type Policy struct {
	// Bundle names the bundle this policy was loaded into, on every blob and
	// record (spec §5.7, §10): bundle.ID, or the policy file's sha256 where
	// the caller named none.
	Bundle string
	// Source is the policy file's own sha256, whatever bundle it is loaded
	// into: what port49d compares file versions by, and what a refresh reads
	// to tell an inventory-only swap from a policy edit (spec §5.1.3).
	Source string
	// raw is the file's bytes, so an inventory reload can load them again
	// against the new inventory (plan 6a).
	raw []byte
	// keys are the file's key sets (decision 53 ruling 3), nil when it has no
	// keys: block; keysDeclared tells `keys: {}` from none.
	keys         map[string]keyset.Set
	keysDeclared bool

	// set is the platform set the policy pins (spec §8), and adapters its
	// platforms: the built-in set, the file's `platforms:` blocks over it,
	// Env.Dialects over those. overrides are the blocks as written, for the
	// drift report. unpinned is a file that names no set.
	set       string
	unpinned  bool
	adapters  map[string]platform.Dialect
	overrides map[string]filePlatform
	// projected memoizes project, keyed by what a projection reads.
	projected sync.Map
	// permitsAlone memoizes wouldPermit's programs, keyed by platform: each
	// role's permits alone, compiled once per policy (a Policy is one
	// bundle, never changed once loaded), so a denied explain matches and
	// compiles nothing (spec §13 decision 34). The key is a device's
	// platform, a set the inventory bounds, never a caller's text.
	permitsAlone sync.Map
	// hiddenOnce and hiddenValues memoize HiddenValues, which runs every
	// redaction pattern over every rule: constant per policy, and read on
	// every explain that quotes a line (plan 7c review C1). It is first
	// read once roles and platforms are set.
	hiddenOnce   sync.Once
	hiddenValues []string

	// defaults is the level that applies on every device (spec §5.1.5).
	defaults struct{ PerLoginMFA *PerLoginMFA }

	levels  []string          // the declared ordering, lowest first
	parents map[string]string // level → parent, for rendering
	scopes  map[string]*Scope
	roles   map[string]*Role
	subs    map[string]*Subject
	byID    map[string]string // identity → subject
	grants  []*Grant
	// grantsOf is each subject's grants as indexes into grants, ascending
	// (file order), and scopeNames the scopes' names sorted: both built once
	// at load and never mutated, so compose reads a subject's grants and the
	// scopes in order without scanning or sorting every grant and scope for
	// every device.
	grantsOf   map[string][]int
	scopeNames []string
	scopeIdx   map[string]int // scope name → place in scopeNames
	tests      []Test
	acked      []Acknowledgment
	env        Env
	// quarantine is every device a joint check failed on, by name (Task 10).
	quarantine map[string]*Quarantine
	// devIndex is the inventory by name, filled first thing in Parse, so
	// every step — buildTests included — finds a device in O(1).
	devIndex map[string]admission.Device
	// sweepOnce and sweep memoize sweepIndex: every inventory name sorted,
	// and each declared scope's selection in that order, once per policy
	// (decision 42).
	sweepOnce sync.Once
	sweep     *sweepIndex
	// keyGroups assign each device its key_ref (spec §10), and admitted and
	// assigned are the answer for each inventory device, by name; trie
	// indexes admitted by address. notices are what a load says without
	// refusing (admit.go).
	keyGroups []admission.KeyGroup
	admitted  map[string]admission.Resolved
	assigned  map[string]admission.Assignment
	trie      *admission.Trie
	notices   []string
}

// Scope selects devices by their inventory attributes (spec §5.5).
type Scope struct {
	Name      string
	Match     map[string]matchValue
	OnMissing string // "include" | "exclude"
	// SecurityLog is whether a device joining or leaving the scope is a
	// security record. A scope with a match key that delivers a deny is logged
	// unless the file says security_log: false (spec §5.5).
	SecurityLog bool
	// securityLogOff is an explicit security_log: false, which lint reports on
	// a scope that delivers a deny.
	securityLogOff bool
	Attached       map[string][]string // "humans" | "machines" → roles
	res            map[string]*regexp.Regexp
	// onMissingDeclared is whether the file wrote on_missing rather than
	// taking the default, which a deny-bearing scope must (spec §5.5).
	onMissingDeclared bool
	// deliversDeny is whether the scope has a match key and attaches a role
	// carrying a deny, or a grant on it holds one.
	deliversDeny bool
	// PerLoginMFA is the scope's per-login requirement, nil for none (spec
	// §5.1.5).
	PerLoginMFA *PerLoginMFA
}

// Role is a named set of rules, an optional level, and attributes (spec §6).
type Role struct {
	Name       string
	Privilege  string
	Reason     string
	Permit     []string
	Deny       []string
	Pipe       []string // nil: the shipped default
	Attributes map[string][]string
	// MaxSessionAge is how long a session may run on one authentication
	// event under this role (spec §5.6): nil names none, and the role takes
	// session.max_session_age_default; zero is `never`.
	MaxSessionAge *time.Duration
	// PerLoginMFA is the role's per-login requirement, nil for none (spec
	// §5.1.5).
	PerLoginMFA *PerLoginMFA
}

// Subject addresses a set of principals (spec §2).
type Subject struct {
	Name string
	// Group is a group subject's group: or machine_group: value; Domain says
	// which (humans for group:, machines for machine_group:).
	Group    string
	Identity []string
	Domain   string // DomainHumans | DomainMachines, the key attached_roles uses
	Username string
	Enable   string
	TokenTTL time.Duration
	API      []string
	// groupDN is a group: given as a DN, in the directory package's canonical
	// form, parsed at load; empty for a group given as a name.
	groupDN string
}

// GroupKey is the key a group subject was written with: "group",
// "machine_group", or "" for an identity subject.
func (s *Subject) GroupKey() string {
	switch {
	case s.Group == "":
		return ""
	case s.Domain == DomainMachines:
		return "machine_group"
	}
	return "group"
}

// Grant is one flat row: subject × scope × roles (spec §13, decision 2).
type Grant struct {
	Subject      string
	Scope        string
	Roles        []string
	MaxPrivilege string
	Expires      time.Time // zero: never
	Attributes   map[string][]string
}

// Test is one `tests:` entry (spec §11, §12). With no Command it is a session
// test, which asserts Level, MaxPrivilege or both.
type Test struct {
	Subject, Principal, Device, Command, Expect, Reason string
	// Level is the level the roles compose to on the device, and
	// MaxPrivilege the ceiling the grants compose to there, `none` for no
	// ceiling; PrivLvl is the device privilege the session lands at, a
	// number or `none` (Policy.devicePrivLvl), and Enable the subject's
	// mechanism. Empty asserts nothing.
	Level, MaxPrivilege, PrivLvl, Enable string
	// Reply is the exact session reply, in order, with the placeholders
	// empty, where AssertsReply.
	Reply        []string
	AssertsReply bool
	// API is the subject's broker API rights, sorted, where AssertsAPI. A
	// test asserting them alone passes on any device: they do not depend on
	// one (spec §12).
	API        []string
	AssertsAPI bool
	// MFA is the per-login requirement the test asserts, nil asserting
	// nothing (spec §12).
	MFA *MFAAssertion
}

// Acknowledgment is one `acknowledge:` entry (spec §12): a removed or
// rewritten deny, named by its role and exact rule text, or an edited key of a
// platform's adapter, named by the platform, the key and the sha256 of the
// key's new value, that the author acknowledges in writing, with why. The
// digest binds the entry to the one edit it was written for: left in the
// file, it acknowledges no later edit to the same key (spec §12).
type Acknowledgment struct {
	Role     string `json:"role,omitempty"`
	Rule     string `json:"rule,omitempty"`
	Platform string `json:"platform,omitempty"`
	Field    string `json:"field,omitempty"`
	Sha256   string `json:"sha256,omitempty"`
	// KeyFrom and KeyTo name a move of at most Devices devices from one key_ref to another. It counts only in the edit that
	// brings it: a policy that replaces one with the same entry lets nothing through by it.
	KeyFrom string `json:"key_from,omitempty"`
	KeyTo   string `json:"key_to,omitempty"`
	Devices int    `json:"devices,omitempty"`
	Reason  string `json:"reason"`
}

// NoCeiling is how a test asserts that the grants compose to no ceiling.
const NoCeiling = "none"

// DefaultPipe is the output-modifier allowlist every role inherits unless it
// declares its own (spec §4).
var DefaultPipe = []string{"include **", "exclude **", "begin **", "section **", "json", "count", "no-more"}

// reservedLevels ship built in and cannot be renamed or removed (spec §6).
var reservedLevels = []string{"readonly", "operator", "admin"}

// The broker API rights a subject may declare (spec §2). revoke_others and
// explain_others unlock a broker endpoint, as do the five admin rights below
// (plan 12b; decision 54 ruling 15); sync, keys_show and replay are reserved:
// declared, reported by CI and the gate, and granting nothing until an
// endpoint they guard exists (spec §13 decision 34).
const (
	RightRevokeOthers  = "revoke_others"
	RightExplainOthers = "explain_others"
	RightSync          = "sync"
	RightKeysShow      = "keys_show"
	RightReplay        = "replay"

	RightLiftRevocations   = "lift_revocations"
	RightForgetPrincipals  = "forget_principals"
	RightResetSecondFactor = "reset_second_factor"
	RightUnlockSignIn      = "unlock_sign_in"
	RightImportEnrollments = "import_enrollments"
)

var apiRights = []string{RightRevokeOthers, RightExplainOthers, RightLiftRevocations, RightForgetPrincipals,
	RightResetSecondFactor, RightUnlockSignIn, RightImportEnrollments, RightSync, RightKeysShow, RightReplay}

// AdminRights are the admin-level rights (spec §2): each needs a security key
// press on top of the right (§5.1.6), so each is refused where no attestation
// roots are loaded.
var AdminRights = []string{RightRevokeOthers, RightLiftRevocations, RightForgetPrincipals, RightResetSecondFactor,
	RightUnlockSignIn, RightImportEnrollments}

// Design §8: device tokens live 30–900s.
const (
	minTokenTTL = 30 * time.Second
	MaxTokenTTL = 900 * time.Second
)

// Load reads and validates the policy file at path against env. Every error
// names the file and what to change.
func Load(path string, env Env) (*Policy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	p, err := Parse(raw, env)
	if err != nil {
		return nil, fmt.Errorf("policy: %s: %w", path, err)
	}
	return p, nil
}

// Parse validates a policy file's bytes against env.
func Parse(raw []byte, env Env) (*Policy, error) {
	f, err := decodeFile(raw)
	if err != nil {
		return nil, err
	}
	p := &Policy{Bundle: env.Bundle, Source: engine.HashOf(raw), raw: slices.Clone(raw), env: env}
	if p.Bundle == "" {
		p.Bundle = p.Source
	}
	p.devIndex = make(map[string]admission.Device, len(env.Devices))
	for _, d := range env.Devices {
		p.devIndex[d.Name] = d
	}
	for _, step := range []func(file) error{p.buildPlatforms, p.buildKeyGroups, p.buildKeys, p.admit, p.buildLevels, p.checkBlockOrder, p.buildDefaults, p.buildRoles, p.buildScopes, p.buildSubjects,
		p.buildGrants, p.checkMinters, p.buildTests, p.buildAcknowledgments} {
		if err := step(f); err != nil {
			return nil, err
		}
	}
	// An empty policy fails closed, but a truncated file or the wrong one would
	// go unnoticed until the first refused mint.
	if len(p.subs) == 0 {
		return nil, errors.New("declares no subjects, so nobody can mint; is this the right file?")
	}
	p.checkDevices()
	// Built here, with the load's other per-bundle work, so the first sweep
	// after a reload does not pay for it while others wait (decision 42).
	p.sweepIndex()
	return p, nil
}

// buildKeys checks the file's key sets (spec §10; decision 53 ruling 3). It
// reads no secret: port49d resolves each reference when it puts the policy
// in force.
func (p *Policy) buildKeys(f file) error {
	if f.Keys == nil {
		if bareKeys(p.raw) {
			return errors.New("keys: is empty; list your devices' shared keys there, or write `keys: {}` if every " +
				"device connects over TLS")
		}
		return nil // no keys: block
	}
	sets, err := keyset.Check(f.Keys, p.raw)
	if errors.Is(err, keyset.ErrBadRef) {
		// It may be the secret itself, pasted where its name goes: it is in
		// the policy repository now, and in CI's history.
		return fmt.Errorf("keys: %w; if what you wrote there is the secret, it is now in the policy "+
			"repository: rotate it (add a version with a new secret)", err)
	}
	if err != nil {
		return fmt.Errorf("keys: %w", err)
	}
	p.keys, p.keysDeclared = sets, true
	return nil
}

// bareKeys is whether the file has a keys key with no value.
func bareKeys(raw []byte) bool {
	var loose map[string]any
	if yaml.Unmarshal(raw, &loose) != nil {
		return false
	}
	v, ok := loose["keys"]
	return ok && v == nil
}

// KeySets are the policy's key sets, a copy; nil when it declares none.
func (p *Policy) KeySets() map[string]keyset.Set {
	if !p.keysDeclared {
		return nil
	}
	out := make(map[string]keyset.Set, len(p.keys))
	for ref, s := range p.keys {
		out[ref] = s.Clone()
	}
	return out
}

// KeysDeclared is whether the file has a keys: block, `keys: {}` included.
func (p *Policy) KeysDeclared() bool { return p.keysDeclared }

// FileSchema is the zero value of the type Parse strict-decodes a policy file into. It exists for the
// docs generator (internal/docgen), which reads the schema from its fields.
func FileSchema() any { return file{} }

// DecodeStrict is Parse's decode of a policy file's bytes without the validation that needs an
// Env: an unknown key, a key a later plan reads, a removed key and a second document are refused.
func DecodeStrict(raw []byte) error {
	_, err := decodeFile(raw)
	return err
}

// decodeFile is Parse's strict decode.
func decodeFile(raw []byte) (file, error) {
	var f file
	if err := refusedKeys(raw); err != nil {
		return f, err
	}
	// A block moved verbatim from port49d.yaml names its replacement, not an
	// unknown field.
	if err := yamlfault.Replaced(raw, map[string]string{
		"secret_env": "secret_ref (write secret_ref: env:NAME)",
	}); err != nil {
		return f, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && err != io.EOF {
		// A type error quotes the value it could not decode, and the value
		// may be a rule or a secret in it: the line and the kind of fault say
		// where (spec §5.8; yamlfault.Described builds them from an allowlist).
		return f, yamlfault.Described(err)
	}
	// A second document would be ignored by a single Decode, and an ignored
	// `---` followed by a `scopes:` block is a policy that reads as scoped and
	// is not.
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return f, errors.New("the policy file must be one YAML document; remove the `---` separator and " +
			"everything after it, or merge it into the first document")
	}
	return f, nil
}

// refusedKeys names the plan that reads a key this build does not, before the
// strict decode can say only that the field is unknown.
func refusedKeys(raw []byte) error {
	var loose struct {
		Roles     []map[string]any `yaml:"roles"`
		Scopes    []map[string]any `yaml:"scopes"`
		Defaults  map[string]any   `yaml:"defaults"`
		Platforms map[string]any   `yaml:"platforms"`
	}
	if err := yaml.Unmarshal(raw, &loose); err != nil {
		return nil // the strict decode reports it, with a line number
	}
	// A per_login_mfa key the file misspells, or writes as another word for
	// the same ask (`mfa: required`), is named: the strict decode says only
	// the type (spec §5.1.5; decision 45 ruling 10).
	for _, key := range sortedKeys(loose.Defaults) {
		if key != "per_login_mfa" {
			return fmt.Errorf("defaults: %q is not a key; defaults takes per_login_mfa alone, and a requirement is "+
				"never spelled mfa: required (spec §5.1.5)", key)
		}
	}
	if v, ok := loose.Defaults["per_login_mfa"]; ok {
		if err := checkMFAKeys("defaults", v); err != nil {
			return err
		}
	}
	for i, r := range loose.Roles {
		if v, ok := r["per_login_mfa"]; ok {
			if err := checkMFAKeys(fmt.Sprintf("roles[%d]", i), v); err != nil {
				return err
			}
		}
	}
	for i, s := range loose.Scopes {
		if v, ok := s["per_login_mfa"]; ok {
			if err := checkMFAKeys(fmt.Sprintf("scopes[%d]", i), v); err != nil {
				return err
			}
		}
	}
	// A block key written with no value, or null, decodes as unset and
	// inherits the set's value: it reads as set and means the opposite
	// (task 2 review minor 3). The key names are the file's identifiers.
	for _, name := range sortedKeys(loose.Platforms) {
		block, _ := loose.Platforms[name].(map[string]any)
		for _, key := range sortedKeys(block) {
			if block[key] == nil {
				return fmt.Errorf("platforms.%s.%s is null: give it a value, or remove the key to take the set's "+
					"(spec §8)", name, key)
			}
		}
	}
	// A null max_session_age decodes as none and takes port49d's default:
	// it reads as set and means the default.
	for i, r := range loose.Roles {
		if v, ok := r["max_session_age"]; ok && v == nil {
			role := fmt.Sprintf("roles[%d]", i)
			if name, ok := r["name"].(string); ok && name != "" {
				role = fmt.Sprintf("role %q", name)
			}
			return fmt.Errorf("%s: max_session_age is null: give it a duration or never, or remove the key to "+
				"take session.max_session_age_default (spec §5.6)", role)
		}
	}
	return nil
}

// checkMFAKeys refuses a per_login_mfa block that is null, which would read as
// set and mean no requirement, and any key it does not take.
func checkMFAKeys(at string, v any) error {
	if v == nil {
		return fmt.Errorf("%s: per_login_mfa is null: give it accept, or remove the key for no requirement (spec §5.1.5)", at)
	}
	block, ok := v.(map[string]any)
	if !ok {
		return nil // the strict decode reports it, with a line number
	}
	for _, key := range sortedKeys(block) {
		if key != "accept" && key != "reuse_for" && key != "applies_to_machines" {
			return fmt.Errorf("%s: per_login_mfa.%s is not a key; the keys are accept, reuse_for and "+
				"applies_to_machines (spec §5.1.5)", at, key)
		}
	}
	return nil
}

// buildDefaults reads the `defaults:` block, the per-login level that applies
// on every device (spec §5.1.5).
func (p *Policy) buildDefaults(f file) error {
	if f.Defaults == nil {
		return nil
	}
	m, err := parseMFA("defaults: per_login_mfa", f.Defaults.PerLoginMFA)
	p.defaults.PerLoginMFA = m
	return err
}

// buildPlatforms resolves the platform set the policy pins, or UnpinnedSet
// where it pins none (spec §8): a binary upgrade never changes what a policy
// renders, and a set this binary does not ship is refused by name. Each
// `platforms:` block then merges over the set per top-level key, or starts
// from another platform (`based_on:`) or from nothing (`replace: true`), and
// is validated exactly as a built-in is.
func (p *Policy) buildPlatforms(f file) error {
	p.set = f.PlatformSet
	if p.set == "" {
		p.set, p.unpinned = platform.UnpinnedSet, true
	}
	set, ok := p.builtinSet(p.set)
	if !ok {
		return fmt.Errorf("platform_set: %s is not a set this binary ships; it ships %s. Pin one of those, or run "+
			"a binary that ships %s (spec §8)", p.set, strings.Join(platform.Sets(), ", "), p.set)
	}
	builtin, _ := p.builtinSet(p.set)
	generic, _ := p.builtinGeneric(p.set)
	p.overrides = f.Platforms
	for _, name := range sortedKeys(f.Platforms) {
		b := f.Platforms[name]
		at := "platforms." + name
		_, shipped := builtin[name]
		var base platform.Dialect
		switch {
		case !platformNameShape.MatchString(name):
			return fmt.Errorf("%s: a platform name is lower case, digits and _, starting with a letter, as an "+
				"inventory's platform: field writes it", at)
		case name == "all" || name == "default":
			// `all` keys an attribute to every platform (§6) and `default` is
			// the redaction list of every platform with none (§5.8): a platform
			// of either name would be read as the other.
			return fmt.Errorf("%s: %s is reserved: attributes.all names every platform and the built-in redaction "+
				"table's default list every unlisted one; name the platform as the inventory does", at, name)
		case name == genericPlatform:
			// An acknowledge: entry names the generic adapter as platform
			// generic (§12), so a block of that name would be read as it.
			return fmt.Errorf("%s: generic is reserved: it names the generic adapter a platform with no adapter "+
				"gets, which a set ships and a block does not change; name the platform as the inventory does", at)
		case b.Verified != nil:
			return fmt.Errorf("%s: verified is port49's own claim about its lab (spec §8); an adapter written "+
				"here is unverified until it is contributed and measured, so remove the key", at)
		case b.UnreachableNote != nil:
			return fmt.Errorf("%s: unreachable_note is port49's own record of a block's unreachable rules the set "+
				"did not measure (spec §12); write the rules under unreachable", at)
		case b.FallbackNote != nil:
			return fmt.Errorf("%s: fallback_note is port49's own record of a block's fallback text over the set's "+
				"(spec §12); write the text under fallback", at)
		case b.Replace && b.BasedOn != "":
			return fmt.Errorf("%s: replace starts from nothing and based_on from another platform; use one", at)
		case b.BasedOn != "" && shipped:
			return fmt.Errorf("%s: based_on declares a variant under a new name, and %s is a platform this set "+
				"ships; set the keys to change on it directly, or name the variant", at, name)
		case b.BasedOn != "":
			d, ok := builtin[b.BasedOn]
			if !ok {
				return fmt.Errorf("%s: based_on %q is not a platform in set %s; it ships %s", at, b.BasedOn, p.set,
					strings.Join(sortedKeys(builtin), ", "))
			}
			base = d
		case b.Replace || !shipped:
			// A new platform, or one discarded whole, starts from what an
			// unmodeled device gets (spec §8, "Unknown platforms").
			base = generic
		default:
			base = builtin[name]
		}
		d := b.Spec.Over(base)
		// The lab verified the set's adapter, not this one: `platform show`
		// and `export` print the claim only where nothing changed it (spec §8).
		d.Verified = ""
		shippedAs := name
		if b.BasedOn != "" {
			shippedAs = b.BasedOn
		}
		// What the set measured the device refuses, and gives a session on
		// its own, the reports keep whatever the block says (spec §12); text
		// the block gives a level the set measured nothing for is the
		// operator's note, never read as a measurement.
		ref, measured := builtin[shippedAs]
		// Only a platform the pinned set projects is projected (spec §8,
		// command_projection): anywhere else nothing measured sets a floor
		// under a bit's reach or measures a carve-out, so an understated one
		// would send a deny as nothing (plan 5b pre-flight R-I1; Task 6 review
		// I3). keepsProjection holds a projected platform to the set's.
		if !(measured && ref.Projected()) {
			for _, k := range []struct {
				key string
				set bool
			}{{"command_projection", b.Spec.CommandProjection != nil}, {"bits", b.Spec.Bits != nil},
				{"carve_outs", b.Spec.CarveOuts != nil}, {"bit_delivery", b.Spec.BitDelivery != nil},
				{"local_user_names", b.Spec.LocalUserNames != nil}, {"rpc_entry_denies", b.Spec.RPCEntryDenies != nil},
				{"deny_reach_bits", b.Spec.DenyReachBits != nil}} {
				if k.set {
					return fmt.Errorf("%s.%s: platform set %s does not project %s, and only a platform the pinned set "+
						"projects is projected: nothing measured there sets a floor under a bit's reach or measures a "+
						"carve-out, so a deny could be sent as nothing; remove the key (spec §8, §15 L12)", at, k.key,
						p.set, shippedAs)
				}
			}
		}
		if measured {
			d = platform.KeepMeasured(d, ref)
		}
		// A block's unreachable rule the set did not measure is the
		// operator's word: kept apart, so the dead-rule report never cites a
		// lab note for it (task 14 review M7).
		if b.Spec.Unreachable != nil {
			for _, level := range sortedKeys(*b.Spec.Unreachable) {
				for _, rule := range (*b.Spec.Unreachable)[level] {
					if slices.Contains(ref.Unreachable[level], rule) {
						continue
					}
					d.Unreachable[level] = slices.DeleteFunc(d.Unreachable[level], func(r string) bool { return r == rule })
					if len(d.Unreachable[level]) == 0 {
						delete(d.Unreachable, level)
					}
					if d.UnreachableNote == nil {
						d.UnreachableNote = map[string][]string{}
					}
					if !slices.Contains(d.UnreachableNote[level], rule) {
						d.UnreachableNote[level] = append(d.UnreachableNote[level], rule)
					}
				}
			}
			if len(d.Unreachable) == 0 {
				d.Unreachable = nil
			}
		}
		if b.Spec.Fallback != nil {
			for _, level := range sortedKeys(*b.Spec.Fallback) {
				if ref.Fallback[level] == "" {
					if d.FallbackNote == nil {
						d.FallbackNote = map[string]string{}
					}
					d.FallbackNote[level] = d.Fallback[level]
					delete(d.Fallback, level)
				}
			}
			if len(d.Fallback) == 0 {
				d.Fallback = nil
			}
		}
		if err := platform.Validate(name, d); err != nil {
			return err
		}
		// What the set measured about the device is the lab's (spec §8): a
		// block tightens it and never loosens it, `replace: true` and
		// `based_on:` included, since the device behind the name is the same
		// device. A new platform has no measurement to keep, save that no
		// set's privilege attribute is inert anywhere.
		if err := inertBearsNoPrivilege(at, d); err != nil {
			return err
		}
		if measured {
			if err := keepsSetClaims(at, shippedAs, d, ref, p.set); err != nil {
				return err
			}
		}
		set[name] = d
	}
	for name, d := range p.env.Dialects {
		set[name] = d
	}
	p.adapters = set
	return nil
}

// inertBearsNoPrivilege refuses an inert attribute that any adapter port49
// ships lists as bearing privilege (task 7 review C1). Listed inert, a later
// change to it passes the diff ungated and takes a placeholder, so one
// acknowledged edit would blind the gate to it for good.
func inertBearsNoPrivilege(at string, d platform.Dialect) error {
	for _, n := range d.InertAttributes {
		if platform.ContainsName(platform.PrivilegeAttributeNames(), n) {
			return fmt.Errorf("%s.inert_attributes: %s bears privilege in a platform set port49 ships, so no block "+
				"may list it inert (spec §8)", at, n)
		}
	}
	return nil
}

// keepsSetClaims refuses a merged adapter that loosens what the set's
// adapter it stands for measured about the device (spec §8; task 7 review
// C1, I1): the attributes that bear privilege are a floor, the attributes the
// device takes and the capabilities it authorizes a ceiling; a normalization
// that makes a deny match more is kept, and a claim that makes a rule look
// enforced where the lab found it is not is refused; and the set's
// role_order keeps its order. A block may tighten each.
func keepsSetClaims(at, shippedAs string, d, ref platform.Dialect, version string) error {
	if err := keepsRoleOrder(at, d, ref, version); err != nil {
		return err
	}
	for _, n := range ref.PrivilegeAttributes {
		if !slices.Contains(d.PrivilegeAttributes, n) {
			return fmt.Errorf("%s.privilege_attributes: %s is missing, and platform set %s lists it as bearing "+
				"privilege on %s; a block may add to the list, not remove from it (spec §8)", at, n, version, shippedAs)
		}
	}
	if ref.AcceptedAttributes != nil {
		if d.AcceptedAttributes == nil {
			return fmt.Errorf("%s.accepted_attributes: platform set %s lists what %s takes (%s), and the device "+
				"refuses a session for any other; restate the list, or narrow it (spec §8)", at, version, shippedAs,
				strings.Join(ref.AcceptedAttributes, ", "))
		}
		for _, n := range d.AcceptedAttributes {
			if !slices.Contains(ref.AcceptedAttributes, n) {
				return fmt.Errorf("%s.accepted_attributes: %s is not in platform set %s's list for %s (%s); a block "+
					"may narrow it, not widen it (spec §8)", at, n, version, shippedAs,
					strings.Join(ref.AcceptedAttributes, ", "))
			}
		}
	}
	// A name the set does not hold inert bears privilege on the device, by
	// measurement or because nobody measured it (spec §6, §8; final review M5).
	for _, n := range d.InertAttributes {
		if !slices.Contains(ref.InertAttributes, n) {
			return fmt.Errorf("%s.inert_attributes: %s is not listed inert by platform set %s on %s, so it bears "+
				"privilege there; a block may drop a name from the list, not add one (spec §8)", at, n, version,
				shippedAs)
		}
	}
	if err := keepsProjection(at, shippedAs, d, ref, version); err != nil {
		return err
	}
	for _, c := range d.Supports {
		if !slices.Contains(ref.Supports, c) {
			return fmt.Errorf("%s.supports: %s is not a capability platform set %s measured on %s; a rule would read "+
				"as enforced where the device never asks (spec §8, §9)", at, c, version, shippedAs)
		}
	}
	// The token cuts a command into its stages before any rule reads it, so a
	// different one splits a deny's vector apart: the set measured what the
	// device sends, and there is no tighter value.
	if d.PipeToken != ref.PipeToken {
		return fmt.Errorf("%s.pipe_token: platform set %s measured %q on %s, and another token would split a "+
			"command where the device does not, walking it past a deny; a block may not change it (spec §8)", at,
			version, ref.PipeToken, shippedAs)
	}
	for _, f := range []struct {
		key           string
		set, is, weak bool
	}{
		// true claims a pipe rule or an abbreviation reaches port49 as typed
		{"pipe_authorized", ref.PipeAuthorized, d.PipeAuthorized, true},
		{"expands_abbreviations", ref.ExpandsAbbreviations, d.ExpandsAbbreviations, true},
		// false stops a deny matching the split name or the <cr>-ended vector
		{"splits_interface_names", ref.SplitsInterfaceNames, d.SplitsInterfaceNames, false},
		{"strip_cr", ref.StripCR, d.StripCR, false},
	} {
		if f.is != f.set && f.is == f.weak {
			return fmt.Errorf("%s.%s: platform set %s measured %v on %s, and %v would let a command past a deny "+
				"or a rule the device does not enforce; a block may not loosen it (spec §8)", at, f.key, version,
				f.set, shippedAs, f.is)
		}
	}
	return nil
}

// keepsProjection refuses a merged adapter that loosens what the set's
// projection rests on (spec §8): a projected platform stays projected by the
// set's projection, since without it the device's own template decides and
// no rule reaches the session; a bit's reach is a floor, since a reach that
// says less than the bit does lets the device run what port49 denies; and a
// carve-out is a ceiling, since one says the held bits reach less. A block may
// add to a bit's reach, an edit the diff gates like any adapter edit, drop a
// carve-out, and may not declare a bit the set did not measure.
func keepsProjection(at, shippedAs string, d, ref platform.Dialect, version string) error {
	if !ref.Projected() {
		return nil
	}
	if d.CommandProjection != ref.CommandProjection {
		return fmt.Errorf("%s.command_projection: platform set %s projects %s's rules as %s, and without it no rule "+
			"reaches a session there; a block may not remove or change it (spec §8)", at, version, shippedAs,
			ref.CommandProjection)
	}
	for _, bit := range sortedKeys(d.Bits) {
		if _, measured := ref.Bits[bit]; !measured {
			return fmt.Errorf("%s.bits.%s: platform set %s does not declare this bit on %s, so its reach is "+
				"unmeasured; a block may not add a bit (spec §8, §15 L12)", at, bit, version, shippedAs)
		}
	}
	// Every bit the set declares, read from the set's side: a `replace: true`
	// block that leaves one out would stop counting reach the device still
	// gives (the baseline's, every session's).
	for _, bit := range sortedKeys(ref.Bits) {
		for _, rule := range ref.Bits[bit] {
			if !slices.Contains(d.Bits[bit], rule) {
				return fmt.Errorf("%s.bits.%s: a rule platform set %s measured in this bit's reach is missing; a "+
					"block may add to a bit's reach, not take from it (spec §8)", at, bit, version)
			}
		}
	}
	for _, bit := range sortedKeys(d.CarveOuts) {
		for _, rule := range d.CarveOuts[bit] {
			if !slices.Contains(ref.CarveOuts[bit], rule) {
				return fmt.Errorf("%s.carve_outs.%s: platform set %s does not measure this carve-out on %s; a carve-out "+
					"says the held bits reach less, so a block may drop one, not add one (spec §8, §15 L12)", at, bit,
					version, shippedAs)
			}
		}
	}
	for i, bit := range d.DenyReachBits {
		if !slices.Contains(ref.DenyReachBits, bit) {
			return fmt.Errorf("%s.deny_reach_bits[%d]: platform set %s does not measure %s sent with its other "+
				"reach denied on %s; a block may drop one, not add one (spec §8, §15 L68)", at, i, version, bit,
				shippedAs)
		}
	}
	// Both faults are reported in one error: a block that adds an entry and
	// omits one would otherwise need two load runs to fix.
	var faults []string
	for i, rule := range d.RPCEntryDenies {
		if !slices.Contains(ref.RPCEntryDenies, rule) {
			faults = append(faults, fmt.Sprintf("%s.rpc_entry_denies[%d]: platform set %s does not measure this deny "+
				"closing an RPC entry point on %s; a block may keep the whole list or drop it, not add one "+
				"(spec §8, §15 L26c)", at, i, version, shippedAs))
		}
	}
	// The whole list or none: a partial list leaves an RPC entry open (`op url`
	// reaches past the `junoscript` deny, L26c-scripts), and the reply would
	// still close the rest and call itself closed.
	if len(d.RPCEntryDenies) > 0 {
		var left []string
		for _, rule := range ref.RPCEntryDenies {
			if !slices.Contains(d.RPCEntryDenies, rule) {
				left = append(left, rule)
			}
		}
		if len(left) > 0 {
			faults = append(faults, fmt.Sprintf("%s.rpc_entry_denies: entries left out: %s; a partial list leaves an "+
				"RPC entry open, so keep platform set %s's whole list or write `[]` (the platform then renders as set "+
				"1.1.0 does: a deny beneath a sent bit fails closed, and check-config requires NETCONF off) "+
				"(spec §8, §15 L26c)", at, strings.Join(left, ", "), version))
		}
	}
	if len(faults) > 0 {
		return errors.New(strings.Join(faults, "; "))
	}
	return nil
}

// keepsRoleOrder refuses a merged adapter that ranks two values of a role
// attribute the other way round from the set's adapter it stands for: the
// diff gate reads a move down role_order as a lowering (spec §12), so a
// reversed order would pass a raise as one.
func keepsRoleOrder(at string, d, set platform.Dialect, version string) error {
	for _, attr := range sortedKeys(set.RoleOrder) {
		ranked := set.RoleOrder[attr]
		for i, lower := range ranked {
			for _, higher := range ranked[i+1:] {
				rl, okl := d.RoleRank(attr, lower)
				rh, okh := d.RoleRank(attr, higher)
				if okl && okh && rl > rh {
					return fmt.Errorf("%s.role_order.%s: %s is ranked above %s, and platform set %s ranks it below "+
						"(its lab note); a block may rank a value the set does not, not reorder the set's (spec §8)",
						at, attr, lower, higher, version)
				}
			}
		}
	}
	return nil
}

// mapKeys is a block map's keys, sorted; none where the block leaves it out.
func mapKeys[V any](m *map[string]V) []string {
	if m == nil {
		return nil
	}
	return sortedKeys(*m)
}

// genericPlatform is the name the diff and an acknowledge: entry give the
// generic adapter (spec §12).
const genericPlatform = "generic"

// builtinSet is a built-in platform set by version, copied: the environment's
// where it gives sets, the binary's otherwise.
func (p *Policy) builtinSet(version string) (map[string]platform.Dialect, bool) {
	if p.env.Sets == nil {
		return platform.Set(version)
	}
	set, ok := p.env.Sets[version]
	if !ok {
		return nil, false
	}
	out := make(map[string]platform.Dialect, len(set))
	for name, d := range set {
		out[name] = d
	}
	return out, true
}

// builtinGeneric is a set's generic adapter by version: the environment's
// where it gives sets, and there the unpinned set's where it gives no generic
// for the version, so a test's second set changes the generic adapter only
// where it says so; the binary's otherwise.
func (p *Policy) builtinGeneric(version string) (platform.Dialect, bool) {
	if p.env.Sets == nil {
		return platform.Generic(version)
	}
	if d, ok := p.env.Generics[version]; ok {
		return d, true
	}
	if _, ok := p.env.Sets[version]; !ok {
		return platform.Dialect{}, false
	}
	return platform.Generic(platform.UnpinnedSet)
}

// platformNameShape is how an inventory writes a platform.
var platformNameShape = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// PlatformSet is the platform set the policy renders with.
func (p *Policy) PlatformSet() string { return p.set }

// PlatformNames is every platform the policy renders, sorted: its set's, its
// `platforms:` blocks', and each inventory platform neither adapts, which the
// daemon renders with the set's generic adapter (dialect).
func (p *Policy) PlatformNames() []string {
	names := map[string]bool{}
	for name := range p.adapters {
		names[name] = true
	}
	for _, d := range p.env.Devices {
		if d.Platform != "" {
			names[d.Platform] = true
		}
	}
	return sortedKeys(names)
}

// AdaptedPlatforms is every platform the policy has an adapter for, sorted: its
// set's and its `platforms:` blocks'.
func (p *Policy) AdaptedPlatforms() []string { return sortedKeys(p.adapters) }

// PlatformSource says where a platform's adapter comes from, as `port49
// platform list` prints it: `built-in`, `overridden` (a block over a built-in,
// or one that replaced it), `variant` (based_on), `local` (a platform the set
// does not ship), or `generic` (an inventory platform nothing adapts, rendered
// with the set's generic adapter).
func (p *Policy) PlatformSource(name string) string {
	b, written := p.overrides[name]
	builtin, _ := p.builtinSet(p.set)
	_, shipped := builtin[name]
	_, adapted := p.adapters[name]
	switch {
	case !adapted:
		return "generic"
	case !written:
		return "built-in"
	case b.BasedOn != "":
		return "variant"
	case shipped:
		return "overridden"
	}
	return "local"
}

func (p *Policy) buildLevels(f file) error {
	p.parents = map[string]string{}
	if len(f.PrivilegeLevels) == 0 {
		p.levels = append([]string(nil), reservedLevels...)
		return nil
	}
	seen := map[string]bool{}
	for i, l := range f.PrivilegeLevels {
		switch {
		case l.Name == "":
			return fmt.Errorf("privilege_levels[%d]: name is required", i)
		case seen[l.Name]:
			return fmt.Errorf("privilege level %q is declared twice", l.Name)
		case l.Parent != "" && slices.Contains(reservedLevels, l.Name):
			return fmt.Errorf("privilege level %q is reserved and has no parent: it is what a parent chain ends at", l.Name)
		}
		seen[l.Name] = true
		p.levels = append(p.levels, l.Name)
		if l.Parent != "" {
			p.parents[l.Name] = l.Parent
		}
	}
	for _, r := range reservedLevels {
		if !seen[r] {
			return fmt.Errorf("privilege_levels must list %s: readonly, operator and admin are reserved and cannot "+
				"be removed, so every shipped platform keeps working (spec §6); put them where they belong in the order", r)
		}
	}
	// The reserved levels keep their relative order, or "higher" would mean
	// one thing in the shipped adapters and another in this file (spec §6).
	for i := 1; i < len(reservedLevels); i++ {
		if slices.Index(p.levels, reservedLevels[i-1]) > slices.Index(p.levels, reservedLevels[i]) {
			return fmt.Errorf("privilege_levels: the reserved levels keep their order: readonly, then operator, then " +
				"admin; custom levels may go anywhere their parent allows (spec §6)")
		}
	}
	for name, parent := range p.parents {
		if !seen[parent] {
			return fmt.Errorf("privilege level %q: parent %q is not declared", name, parent)
		}
	}
	for name := range p.parents {
		cur, hops := name, 0
		for p.parents[cur] != "" {
			cur = p.parents[cur]
			if hops++; hops > len(p.levels) {
				return fmt.Errorf("privilege level %q: its parent chain is a cycle", name)
			}
		}
	}
	// A child ordered below its parent renders higher than levels the
	// max-join ranks above it, so the join stops being monotone in what it
	// renders (spec §6).
	for name, parent := range p.parents {
		if slices.Index(p.levels, name) < slices.Index(p.levels, parent) {
			return fmt.Errorf("privilege level %q must be listed after its parent %q in privilege_levels (spec §6)",
				name, parent)
		}
	}
	return nil
}

// checkBlockOrder refuses a `platforms:` block whose merged adapter does not
// render monotone in the policy's level order (platform.Monotone), which is
// known only once the levels are built. The pinned set's own adapters are
// monotone as shipped; a block is the operator's word, and the diff gate's
// lowering exemption rests on it.
func (p *Policy) checkBlockOrder(file) error {
	for _, name := range sortedKeys(p.overrides) {
		// An entry for a level nobody declared renders nothing: a typo that
		// reads as a change and runs as none (task 7 review I2).
		b := p.overrides[name].Spec
		for _, entries := range []struct {
			key    string
			levels []string
		}{{"privilege", mapKeys(b.Privilege)}, {"ceiling_levels", mapKeys(b.CeilingLevels)},
			{"unreachable", mapKeys(b.Unreachable)}, {"fallback", mapKeys(b.Fallback)},
			{"local_user_names", mapKeys(b.LocalUserNames)}} {
			for _, l := range entries.levels {
				if !slices.Contains(p.levels, l) {
					return fmt.Errorf("platforms.%s.%s.%s: level %s is not declared; the levels are %s", name,
						entries.key, l, l, strings.Join(p.levels, ", "))
				}
			}
		}
		if err := platform.Monotone(name, p.adapters[name], p.levels); err != nil {
			return err
		}
		if err := platform.MonotoneBits(name, p.adapters[name], p.levels); err != nil {
			return err
		}
	}
	return nil
}

func (p *Policy) checkLevel(name string) error {
	if name == "" || slices.Contains(p.levels, name) {
		return nil
	}
	return fmt.Errorf("%q is not a privilege level; the levels are %s", name, strings.Join(p.levels, ", "))
}

func (p *Policy) buildRoles(f file) error {
	p.roles = map[string]*Role{}
	for i, r := range f.Roles {
		if r.Name == "" {
			return fmt.Errorf("roles[%d]: name is required", i)
		}
		if slices.Contains(platform.ReservedRoleNames, r.Name) {
			return fmt.Errorf("role %q: the name is reserved for port49's own rules; rename the role", r.Name)
		}
		if _, dup := p.roles[r.Name]; dup {
			return fmt.Errorf("role %q is declared twice", r.Name)
		}
		if err := p.checkLevel(r.Privilege); err != nil {
			return fmt.Errorf("role %q: privilege: %w", r.Name, err)
		}
		role := &Role{Name: r.Name, Privilege: r.Privilege, Reason: r.Reason, Attributes: r.Attributes}
		if r.MaxSessionAge != nil {
			age, err := parseSessionAge(*r.MaxSessionAge)
			if err != nil {
				return fmt.Errorf("role %q: max_session_age: %w", r.Name, err)
			}
			role.MaxSessionAge = &age
		}
		// A rule is named by its list and position, never quoted: a refusal
		// goes to logs, and the refused file's own redaction patterns never
		// loaded (spec §5.8).
		for _, list := range []struct {
			name string
			in   []string
			out  *[]string
			deny bool
		}{{"permit", r.Permit, &role.Permit, false}, {"deny", r.Deny, &role.Deny, true}} {
			for i, rule := range list.in {
				if err := checkRule(rule, list.deny); err != nil {
					return fmt.Errorf("role %q: %s #%d: %w", r.Name, list.name, i+1, err)
				}
				if err := p.checkClasses(rule); err != nil {
					return fmt.Errorf("role %q: %s #%d: %w", r.Name, list.name, i+1, err)
				}
				if list.deny {
					if err := p.checkDenyClasses(rule); err != nil {
						return fmt.Errorf("role %q: %s #%d: %w", r.Name, list.name, i+1, err)
					}
				}
				*list.out = append(*list.out, engine.CanonicalRule(rule))
			}
		}
		if r.Pipe != nil {
			role.Pipe = []string{}
			for i, rule := range r.Pipe.Permit {
				if err := checkRule(rule, false); err != nil {
					return fmt.Errorf("role %q: pipe #%d: %w", r.Name, i+1, err)
				}
				if err := p.checkClasses(rule); err != nil {
					return fmt.Errorf("role %q: pipe #%d: %w", r.Name, i+1, err)
				}
				role.Pipe = append(role.Pipe, engine.CanonicalRule(rule))
			}
		}
		if err := p.checkAttributes(r.Attributes); err != nil {
			return fmt.Errorf("role %q: %w", r.Name, err)
		}
		var err error
		if role.PerLoginMFA, err = parseMFA(fmt.Sprintf("role %q: per_login_mfa", r.Name), r.PerLoginMFA); err != nil {
			return err
		}
		p.roles[r.Name] = role
	}
	return nil
}

// parseSessionAge reads a role's max_session_age: `never` (zero), or a
// duration of at least a minute (spec §5.6; decision 33). A shorter one
// would expire a session between two commands.
func parseSessionAge(s string) (time.Duration, error) {
	if s == "never" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < time.Minute {
		return 0, fmt.Errorf("must be a duration of at least 1m, or never; got %q", s)
	}
	return d, nil
}

// checkRule parses a rule and refuses a regex that buys specificity by how it
// is written rather than by what it constrains (spec §4; §14, "Rank lint"):
// one equivalent to `*` ranks 2 where `*` ranks 1, and one equivalent to a
// literal ranks 2 where the word ranks 3. In a deny it also refuses a regex
// that turns case-insensitivity off anywhere in it (spec §3 rule 3, §4): a
// differently-cased command would walk past it. A permit may opt out, since
// that only narrows what it permits.
func checkRule(rule string, deny bool) error {
	terms, err := engine.ParseRule(rule)
	if err != nil {
		return err
	}
	for i, t := range terms {
		if t.Kind != engine.Regex {
			continue
		}
		if deny && caseSensitive(t.Text) {
			return fmt.Errorf("term %d turns case-insensitivity off; port49 matches case-insensitively, and a "+
				"case-sensitive deny could be walked past by changing case (spec §4)", i+1)
		}
		if simpler, ok := rankLint(t.Text); ok {
			if simpler != anyTerm {
				// The word itself is the term's text: not quoted.
				return fmt.Errorf("term %d is a regex that is one word; write the word instead (spec §4)", i+1)
			}
			return fmt.Errorf("term %d is a regex that is %s; write that instead (spec §4)", i+1, simpler)
		}
	}
	return nil
}

// checkAttributes validates an attribute block: keyed by `all` or by a
// platform port49 ships or the inventory names, each attribute structurally
// valid (engine.CheckAttribute). Keys are read in name order, so a block with
// two bad keys names the same one every run (final review M10).
func (p *Policy) checkAttributes(attrs map[string][]string) error {
	for _, key := range sortedKeys(attrs) {
		list := attrs[key]
		if _, adapted := p.adapters[key]; key != "all" && !adapted && !p.inInventory(key) {
			return fmt.Errorf("attributes: %q is neither `all` nor a platform port49 ships or the inventory names", key)
		}
		for i, a := range list {
			at := fmt.Sprintf("attributes.%s[%d]", key, i)
			if err := engine.CheckAttribute(a); err != nil {
				return fmt.Errorf("%s: %w", at, err)
			}
			if err := p.checkProjected(at, key, a); err != nil {
				return err
			}
			if err := p.checkPlaceholder(at, key, a); err != nil {
				return err
			}
			if err := p.checkInertOnProjected(at, key, a); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkProjected refuses an attribute a projection renders, under a
// projected platform's key or under `all` where any platform is projected:
// beside the projection it would be a second instance the device drops or
// keeps first, and over it a regex nothing proved (spec §8, "Generator
// constraints" 1, 4 and 6). A name is caught in every case and numbered
// variant the device reads (allow-commands2, User-Permissions), and every
// name the adapter lists as bearing privilege (Dialect.ProjectionOwns).
func (p *Policy) checkProjected(at, key, a string) error {
	name := engine.AttributeName(a)
	for _, plat := range sortedKeys(p.adapters) {
		d := p.adapters[plat]
		if (key == plat || key == "all") && d.ProjectionOwns(name) {
			return fmt.Errorf("%s: %s is rendered by %s's projection from the rules (command_projection: %s), so no "+
				"role or grant sets it there; write the rule instead (spec §8)", at, name, plat, d.CommandProjection)
		}
	}
	return nil
}

// checkPlaceholder allows a placeholder only in an attribute listed inert on
// its platform key, or under `all` on every platform port49 ships and the
// inventory names (spec §6). Anywhere else the device would get whatever the
// mint fills in, which no review tool sees: a level, or a principal's text in
// a session-only device's own allow-list.
func (p *Policy) checkPlaceholder(at, key, a string) error {
	if !slices.ContainsFunc(engine.Placeholders, func(v string) bool { return strings.Contains(a, v) }) {
		return nil
	}
	name := a[:strings.IndexAny(a, "=*")]
	if platform.ContainsName(engine.NumericAttributes, name) {
		return fmt.Errorf("%s: %s is a number and takes no placeholder: a mint fills in an identity, which is "+
			"never a value the device takes, and on IOS-XE a refused session locks out SSH (spec §6)", at, name)
	}
	if platform.ContainsName(platform.PrivilegeAttributeNames(), name) || slices.ContainsFunc(sortedKeys(p.adapters),
		func(n string) bool { return platform.ContainsName(p.adapters[n].PrivilegeAttributes, name) }) {
		return fmt.Errorf("%s: %s carries privilege and takes no placeholder: the device would get "+
			"whatever the mint fills in, which no review tool can see (spec §6)", at, name)
	}
	platforms := []string{key}
	if key == "all" {
		platforms = sortedKeys(p.platforms())
		for _, d := range p.env.Devices {
			if !slices.Contains(platforms, d.Platform) {
				platforms = append(platforms, d.Platform)
			}
		}
	}
	for _, name2 := range platforms {
		if p.dialect(name2).BearsPrivilege(name) {
			return fmt.Errorf("%s: %s is not listed inert on %s, so it takes no placeholder: only an "+
				"attribute an adapter holds to carry no privilege may (spec §6)", at, name, platformName(name2))
		}
	}
	return nil
}

// checkInertOnProjected refuses, under a projected platform's key or under
// `all` where the pinned set or the inventory has a projected platform, an
// attribute that platform's adapter does not list inert: whether the device
// reads a name outside the projection's (`shell:allow-commands`, `foo-bar`) is
// unmeasured, and one it read would stand beside what the projection proved
// (spec §8, "Generator constraints" 7; plan 5b pre-flight R-M3). A name is
// read as written, so a case or numbered variant is refused too. Under `all`,
// classIdle's names are left off a projected platform instead (leftOff).
//
// Under `all` it reads the whole pinned set as well as the inventory, as
// checkProjected does: the pin is where the policy meets the projection, and
// a refusal there is CI's, where one at the first inventory sync that adds an
// SRX is the reload's (Task 6 re-review N1).
func (p *Policy) checkInertOnProjected(at, key, a string) error {
	name := engine.AttributeName(a)
	platforms := []string{key}
	if key == "all" {
		if slices.Contains(classIdle, name) {
			return nil
		}
		platforms = nil
		for plat := range p.platforms() {
			platforms = append(platforms, plat)
		}
		for _, d := range p.env.Devices {
			if !slices.Contains(platforms, d.Platform) {
				platforms = append(platforms, d.Platform)
			}
		}
		slices.Sort(platforms)
	}
	for _, plat := range platforms {
		if d := p.dialect(plat); d.Projected() && d.BearsPrivilege(name) {
			return fmt.Errorf("%s: %s is not listed inert on %s, whose reply is its projection's: whether the "+
				"device reads it is unmeasured, and one it read would stand beside what the projection proved, so "+
				"only an attribute the adapter lists inert is set there (spec §8)", at, name, plat)
		}
	}
	return nil
}

func (p *Policy) inInventory(platformName string) bool {
	for _, d := range p.env.Devices {
		if d.Platform == platformName {
			return true
		}
	}
	return false
}

// pinnedByName reports whether name is a scope's only match key.
func pinnedByName(match map[string]matchValue) bool {
	_, ok := match["name"]
	return ok && len(match) == 1
}

func (p *Policy) buildScopes(f file) error {
	p.scopes = map[string]*Scope{}
	for i, s := range f.Scopes {
		if s.Name == "" {
			return fmt.Errorf("scopes[%d]: name is required", i)
		}
		if _, dup := p.scopes[s.Name]; dup {
			return fmt.Errorf("scope %q is declared twice", s.Name)
		}
		sc := &Scope{Name: s.Name, Match: s.Match, OnMissing: s.OnMissing, SecurityLog: s.SecurityLog != nil && *s.SecurityLog,
			securityLogOff: s.SecurityLog != nil && !*s.SecurityLog,
			Attached:       map[string][]string{"humans": s.AttachedRoles.Humans, "machines": s.AttachedRoles.Machines},
			res:            map[string]*regexp.Regexp{}, onMissingDeclared: s.OnMissing != ""}
		// Keys and comparisons in a fixed order, so a scope with several
		// faults is refused for the same one on every load.
		for _, key := range sortedKeys(s.Match) {
			v := s.Match[key]
			if key == "" {
				return fmt.Errorf("scope %q: a match key is empty", s.Name)
			}
			if key == "name" && v.Cmp != nil {
				return fmt.Errorf("scope %q: match.name pins devices by inventory name: list them, as a string "+
					"or a list, not a comparison (spec §10)", s.Name)
			}
			if v.Equal == nil && v.Cmp == nil {
				return fmt.Errorf("scope %q: match.%s: a match value is a string, a list or a comparison", s.Name, key)
			}
			for _, op := range sortedKeys(v.Cmp) {
				bound := v.Cmp[op]
				if op == "re" {
					re, err := regexp.Compile(bound)
					if err != nil {
						return fmt.Errorf("scope %q: match.%s.re does not compile: %s", s.Name, key,
							platform.RegexpProblem(err))
					}
					sc.res[key] = re
				} else if bound == "" {
					return fmt.Errorf("scope %q: match.%s.%s needs a version to compare against", s.Name, key, op)
				}
			}
		}
		deny := false
		for _, domain := range []string{DomainHumans, DomainMachines} {
			for _, r := range sc.Attached[domain] {
				role, ok := p.roles[r]
				if !ok {
					return fmt.Errorf("scope %q: attached_roles.%s: role %q is not declared", s.Name, domain, r)
				}
				deny = deny || len(role.Deny) > 0
				// An include scope hands its attached roles to a device the
				// inventory could not describe, so they may only restrict.
				if s.OnMissing == "include" && len(s.Match) > 0 && !pinnedByName(s.Match) {
					if why := widens(role); why != "" {
						return fmt.Errorf("scope %q: attached_roles.%s: role %q %s, and the scope is on_missing: include, "+
							"so a device the inventory cannot describe would get it; an include scope attaches only roles "+
							"with no permit, privilege or attributes (put this one on an exclude scope; spec §5.5)",
							s.Name, domain, r, why)
					}
				}
			}
		}
		if deny && len(s.Match) > 0 {
			sc.deliversDeny = true
		}
		switch s.OnMissing {
		case "include", "exclude":
		case "":
			// A deny-bearing scope that silently excludes a device with no
			// version data lifts a mitigation on a broken sync (spec §5.5), so
			// the direction has to be written down, not defaulted. A scope with
			// no match key selects every device and has nothing to miss.
			// buildGrants checks the other way a scope carries a deny.
			if deny && len(s.Match) > 0 {
				return fmt.Errorf("scope %q attaches a deny: declare on_missing (include assumes a device with no "+
					"data for the match is affected, which is the safe direction for a mitigation; spec §5.5)", s.Name)
			}
			sc.OnMissing = "exclude"
		default:
			return fmt.Errorf("scope %q: on_missing is include or exclude", s.Name)
		}
		var err error
		if sc.PerLoginMFA, err = parseMFA(fmt.Sprintf("scope %q: per_login_mfa", s.Name), s.PerLoginMFA); err != nil {
			return err
		}
		// A requirement on devices chosen by an attribute is lifted by whoever
		// edits the attribute: on_missing is a restriction, read as a deny is
		// (spec §5.5), and security_log says so. A scope pinned by name alone
		// has neither problem: name is always present, and a scope with no
		// match selects every device (decision 45 ruling 11).
		if sc.PerLoginMFA != nil && len(s.Match) > 0 && !pinnedByName(s.Match) {
			switch {
			case !sc.onMissingDeclared:
				return fmt.Errorf("scope %q carries per_login_mfa: declare on_missing (a restriction, read as a deny "+
					"is: a device with no value for the match is, with include, held to it; spec §5.5)", s.Name)
			case s.SecurityLog == nil || !*s.SecurityLog:
				return fmt.Errorf("scope %q carries per_login_mfa: declare security_log: true, so the log says who "+
					"edits an attribute that lifts the requirement (spec §5.1.5)", s.Name)
			}
		}
		p.scopes[s.Name] = sc
	}
	p.scopeNames = sortedKeys(p.scopes)
	p.scopeIdx = make(map[string]int, len(p.scopeNames))
	for i, name := range p.scopeNames {
		p.scopeIdx[name] = i
	}
	return nil
}

// identityDomain classifies an identity string by its form (spec §2), which is
// how CI tells a human from a machine without a verifier to ask. A string in
// no recognized form is itself a load error.
func identityDomain(id string) (string, error) {
	if strings.IndexFunc(id, func(r rune) bool { return r < 0x21 || r > 0x7e }) >= 0 {
		return "", fmt.Errorf("identity %q must be printable ASCII with no spaces", id)
	}
	switch {
	case strings.HasPrefix(id, "user:") && len(id) > len("user:"):
		email := strings.TrimPrefix(id, "user:")
		if !strings.Contains(email, "@") {
			return "", fmt.Errorf("identity %q: a human principal is `user:<email>`, as the x509 and OIDC "+
				"verifiers give it (spec §2)", id)
		}
		if lower := strings.ToLower(email); lower != email {
			return "", fmt.Errorf("identity %q must be lower-case, because certificate identities are compared "+
				"lower-case: write \"user:%s\"", id, lower)
		}
		return DomainHumans, nil
	case strings.HasPrefix(strings.ToLower(id), spiffe.Scheme):
		// A workload certificate's principal (plan 8): checked here as the
		// verifier checks it, so a policy naming one it can never give
		// fails CI rather than minting for no one (decision 40 ruling 4).
		if _, err := spiffe.ParseWorkload(id); err != nil {
			return "", fmt.Errorf("identity %q: a workload certificate's principal is its SPIFFE ID, "+
				"spiffe://<trust domain>/<path>, verbatim (spec §2; §13 decision 40): %w", id, err)
		}
		return DomainMachines, nil
	case strings.HasPrefix(strings.ToLower(id), k8sid.Prefix):
		// A cluster's service account (plan 10): checked as the verifier
		// checks it, so a policy naming one no cluster can give fails CI
		// (decision 49 ruling 8).
		if _, err := k8sid.Parse(id); err != nil {
			return "", fmt.Errorf("identity %q: a service account's principal is "+
				"system:serviceaccount:<namespace>:<name>, as its cluster names it (spec §2; §13 decision 49): %w", id, err)
		}
		return DomainMachines, nil
	case strings.HasPrefix(id, "app:") && len(id) > len("app:"):
		return DomainMachines, nil
	}
	return "", fmt.Errorf("identity %q is in no recognized form: user:<email>, spiffe://…, "+
		"system:serviceaccount:<namespace>:<name>, or app:<client_id> (spec §2)", id)
}

func (p *Policy) buildSubjects(f file) error {
	p.subs, p.byID = map[string]*Subject{}, map[string]string{}
	users := map[string]string{}
	for i, s := range f.Subjects {
		if s.Name == "" {
			return fmt.Errorf("subjects[%d]: name is required", i)
		}
		if _, dup := p.subs[s.Name]; dup {
			return fmt.Errorf("subject %q is declared twice", s.Name)
		}
		sub := &Subject{Name: s.Name, Group: cmp.Or(s.Group, s.MachineGroup), Identity: s.Identity,
			Username: s.Username, Enable: s.Enable, TokenTTL: s.TokenTTL, API: s.API}
		switch {
		case s.Group != "" && s.MachineGroup != "":
			return fmt.Errorf("subject %q: group names people and machine_group names workloads; a subject is one "+
				"trust domain, so give each its own subject (spec §2; §13 decision 41 ruling 5)", s.Name)
		case sub.Group != "" && len(s.Identity) > 0:
			return fmt.Errorf("subject %q: a subject is a group or a list of identities, not both (spec §2)", s.Name)
		case sub.Group == "" && len(s.Identity) == 0:
			return fmt.Errorf("subject %q: give it a group or an identity list (spec §2)", s.Name)
		case sub.Group != "":
			// A group: is resolved through the directory, whose members are
			// people, each username from the same query (spec §2). A
			// machine_group: is resolved through the workload mapping, whose
			// members are workloads (decision 41 ruling 5). Neither declares a
			// username: one name would be every member's.
			key := "group"
			sub.Domain = DomainHumans
			if s.MachineGroup != "" {
				sub.Domain, key = DomainMachines, "machine_group"
			}
			if strings.Contains(sub.Group, "=") {
				if _, err := ldap.ParseDN(sub.Group); err != nil {
					return fmt.Errorf("subject %q: %s %q holds = but is not a DN", s.Name, key, sub.Group)
				}
				sub.groupDN = directory.CanonicalDN(sub.Group)
			}
			switch {
			case s.Username != "" && key == "group":
				return fmt.Errorf("subject %q: a group's usernames come from the directory, one per member; "+
					"remove username", s.Name)
			case s.Username != "":
				return fmt.Errorf("subject %q: a machine_group's members take the username their identity subject "+
					"declares, or their entry's (§13 decision 41 ruling 4); remove username", s.Name)
			}
		}
		for _, id := range s.Identity {
			domain, err := identityDomain(id)
			if err != nil {
				return fmt.Errorf("subject %q: %w", s.Name, err)
			}
			if sub.Domain != "" && sub.Domain != domain {
				return fmt.Errorf("subject %q lists a human and a machine identity; trust domains must stay "+
					"distinguishable, so give each its own subject (spec §2)", s.Name)
			}
			sub.Domain = domain
			if other, dup := p.byID[id]; dup {
				if other == s.Name {
					return fmt.Errorf("identity %q is listed twice in subject %q; list it once", id, s.Name)
				}
				return fmt.Errorf("identity %q is listed by both subject %q and subject %q; a principal must "+
					"resolve to one subject", id, other, s.Name)
			}
			p.byID[id] = s.Name
			if domain == DomainHumans && s.Username != "" && p.env.Directory == DirectoryOn {
				return fmt.Errorf("subject %q: the directory supplies human usernames (spec §2; decision 38); "+
					"remove username", s.Name)
			}
		}
		// Whether a username is required depends on whether a grant names the
		// subject, which checkMinters settles once the grants are read.
		if len(s.Identity) > 0 && s.Username != "" {
			if token.ReservedUsername(s.Username) {
				return fmt.Errorf("subject %q: username %q is reserved: `remote`, every p49-* name and every "+
					"platform's system user are the device's own accounts, and a session under one lands in that "+
					"account's class whatever the reply says (spec §8, §13 decision 26)", s.Name, s.Username)
			}
			if !token.CanonicalUsername(s.Username) {
				return fmt.Errorf("subject %q: username %q must be printable ASCII and already canonical — lower "+
					"case, no DOMAIN\\ prefix, no @suffix — because the daemon looks tokens up by the canonical form "+
					"of what the device sends (spec §2)", s.Name, s.Username)
			}
			if other, dup := users[s.Username]; dup {
				return fmt.Errorf("subjects %q and %q both claim username %q; usernames must be unique across "+
					"subjects, or two principals share one (nas, username) context (spec §2)", other, s.Name, s.Username)
			}
			users[s.Username] = s.Name
		}
		switch s.Enable {
		case "":
			sub.Enable = "none"
		case "none", "token", "auto":
		default:
			return fmt.Errorf("subject %q: enable must be none, auto or token (spec §7)", s.Name)
		}
		if s.TokenTTL != 0 && (s.TokenTTL < minTokenTTL || s.TokenTTL > MaxTokenTTL) {
			return fmt.Errorf("subject %q: token_ttl must be between %s and %s (design §8); got %s",
				s.Name, minTokenTTL, MaxTokenTTL, s.TokenTTL)
		}
		for i, r := range s.API {
			if !slices.Contains(apiRights, r) {
				return fmt.Errorf("subject %q: api[%d] is not a right; the rights are %s", s.Name, i,
					strings.Join(apiRights, ", "))
			}
		}
		p.subs[s.Name] = sub
	}
	return nil
}

// parseExpires reads a grant's `expires`: a date is the start of that day,
// UTC — the grant has stopped matching by the time the day begins — and a
// full RFC 3339 time is exact.
func parseExpires(s string) (time.Time, error) {
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t, nil
	}
	return time.Parse(time.RFC3339, s)
}

// widens says how a role can widen access, "" for one that cannot: it
// carries a permit, a privilege or attributes.
func widens(r *Role) string {
	switch {
	case len(r.Permit) > 0:
		return "carries a permit"
	case r.Privilege != "":
		return "carries a privilege"
	case len(r.Attributes) > 0:
		return "carries attributes"
	}
	return ""
}

func (p *Policy) buildGrants(f file) error {
	p.grantsOf = map[string][]int{}
	seen := map[string]int{} // subject, scope and sorted roles → first row
	for i, g := range f.Grants {
		// Grants have no name, and an index alone means counting rows by hand
		// in a file of hundreds; the row names what it grants.
		row := fmt.Sprintf("grants[%d] (subject %s, scope %s)", i, g.Subject, g.Scope)
		if _, ok := p.subs[g.Subject]; !ok {
			return fmt.Errorf("%s: subject %q is not declared", row, g.Subject)
		}
		if _, ok := p.scopes[g.Scope]; !ok {
			if g.Scope == "all_devices" {
				return fmt.Errorf("%s: scope all_devices is not declared; it is an ordinary scope since "+
					"plan 4 (spec §5.5) — add `scopes: [{name: all_devices, match: {}}]`", row)
			}
			return fmt.Errorf("%s: scope %q is not declared", row, g.Scope)
		}
		if len(g.Roles) == 0 {
			return fmt.Errorf("%s: a grant needs at least one role", row)
		}
		for j, r := range g.Roles {
			if _, ok := p.roles[r]; !ok {
				return fmt.Errorf("%s: role %q is not declared", row, r)
			}
			if slices.Contains(g.Roles[:j], r) {
				return fmt.Errorf("%s: role %q is listed twice; list it once", row, r)
			}
		}
		if err := p.checkLevel(g.MaxPrivilege); err != nil {
			return fmt.Errorf("%s: max_privilege: %w", row, err)
		}
		if g.MaxPrivilege != "" && !p.numberedAnywhere(g.MaxPrivilege) {
			return fmt.Errorf("%s: max_privilege %s has no priv-lvl number on any platform, so no token "+
				"could carry it; use a level a platform numbers (spec §5.3, §6)", row, g.MaxPrivilege)
		}
		// A deny reaches a scope through a grant as surely as through
		// attached_roles, and a broken sync that drops the device from the
		// scope lifts it the same way (spec §5.5).
		if sc := p.scopes[g.Scope]; len(sc.Match) > 0 {
			for _, r := range g.Roles {
				if len(p.roles[r].Deny) > 0 {
					sc.deliversDeny = true
				}
				if len(p.roles[r].Deny) > 0 && !sc.onMissingDeclared {
					return fmt.Errorf("%s: role %q carries a deny onto scope %q: declare on_missing on the "+
						"scope (include assumes a device with no data for the match is affected, the safe direction "+
						"for a mitigation; exclude says the grant must be earned by data: write exclude for a grant; "+
						"put a mitigation's deny in attached_roles on an include scope; spec §5.5)", row, r, g.Scope)
				}
			}
		}
		// A grant is what lets a login reach a device, even with roles that
		// only deny, and access's safe direction is exclude: on an include
		// scope a device the inventory could not describe would get a session
		// from the grant alone. A scope that cannot miss, or is pinned by
		// name, has nothing to include (spec §5.5, decision 56 ruling 5).
		if sc := p.scopes[g.Scope]; sc.OnMissing == "include" && len(sc.Match) > 0 && !pinnedByName(sc.Match) {
			admits := ""
			for _, r := range g.Roles {
				if why := widens(p.roles[r]); why != "" {
					admits = fmt.Sprintf("role %q %s", r, why)
					break
				}
			}
			switch {
			case admits != "":
			case g.MaxPrivilege != "":
				admits = "the grant sets max_privilege"
			case len(g.Attributes) > 0:
				admits = "the grant carries attributes"
			default:
				admits = "a grant lets a login reach a device even when its roles only deny"
			}
			return fmt.Errorf("%s: scope %q is on_missing: include and %s, so a device the inventory cannot "+
				"describe would get a session from this grant; put the grant on a separate scope with the same "+
				"match and on_missing: exclude, and put a mitigation's deny in the include scope's attached_roles "+
				"(spec §5.5)", row, g.Scope, admits)
		}
		// Roles are kept sorted, so nothing a grant reports — the mint
		// record, explain, access review — depends on how the file lists them.
		roles := slices.Clone(g.Roles)
		slices.Sort(roles)
		// Two grants that differ only in ceiling, expiry or attributes would
		// leave file order to decide which one an attribute comes from, and
		// reordering grants must not change a decision (spec §5.4).
		key := g.Subject + "\x00" + g.Scope + "\x00" + strings.Join(roles, "\x00")
		if first, dup := seen[key]; dup {
			return fmt.Errorf("%s repeats grants[%d]: the same subject, scope and roles; merge the two rows "+
				"into one", row, first)
		}
		seen[key] = i
		grant := &Grant{Subject: g.Subject, Scope: g.Scope, Roles: roles, MaxPrivilege: g.MaxPrivilege,
			Attributes: g.Attributes}
		if g.Expires != "" {
			t, err := parseExpires(g.Expires)
			if err != nil {
				return fmt.Errorf("%s: expires is a date (2026-12-01) or an RFC 3339 time", row)
			}
			grant.Expires = t
		}
		if err := p.checkAttributes(g.Attributes); err != nil {
			return fmt.Errorf("%s: %w", row, err)
		}
		p.grantsOf[g.Subject] = append(p.grantsOf[g.Subject], len(p.grants))
		p.grants = append(p.grants, grant)
	}
	// Whoever edits an attribute that lifts a deny lifts it, so a scope that
	// delivers one is a security record unless the file says otherwise.
	for _, sc := range p.scopes {
		if sc.deliversDeny && !sc.securityLogOff {
			sc.SecurityLog = true
		}
	}
	return nil
}

// checkMinters requires what minting needs of every subject a grant names: a
// username for an identity-list subject, which has no directory to derive one
// from, and a token_ttl. A subject no grant names mints nothing — spec §2's
// API-only subjects — and needs neither.
func (p *Policy) checkMinters(file) error {
	for _, g := range p.grants {
		s := p.subs[g.Subject]
		needsName := len(s.Identity) > 0 && s.Username == "" && (s.Domain == DomainMachines || p.env.Directory == DirectoryOff)
		// A workload certificate's entry gives its username where the
		// verifier maps it (decision 41 ruling 4); an offline tool does not
		// know, and asks for none. An app: identity has no entry.
		if needsName && s.Domain == DomainMachines && p.env.WorkloadDirectory != DirectoryOff && allSPIFFE(s.Identity) {
			needsName = false
		}
		if needsName {
			// A machine has no directory entry, so it declares its username
			// (spec §2). A human identity declares one too when no directory
			// supplies it (plan 7g, Ruling 16).
			return fmt.Errorf("subject %q: username is required: a grant names it, and an identity-list subject "+
				"has no directory to derive one from (spec §2; §14, \"Username resolution\")", s.Name)
		}
		if s.TokenTTL == 0 {
			return fmt.Errorf("subject %q: token_ttl is required: a grant names it, so it mints device tokens, "+
				"which live %s to %s (design §8)", s.Name, minTokenTTL, MaxTokenTTL)
		}
	}
	return nil
}

// allSPIFFE reports whether every identity is a workload certificate's.
func allSPIFFE(ids []string) bool {
	return !slices.ContainsFunc(ids, func(id string) bool { return !strings.HasPrefix(id, spiffe.Scheme) })
}

func (p *Policy) buildTests(f file) error {
	for i, t := range f.Tests {
		who := "subject " + t.Subject
		if t.Subject == "" {
			who = "principal " + t.Principal
		}
		// The command is operator text and is never quoted: a test exercising
		// a secret-bearing command is the test the shadow gate asks for
		// beside such a deny (spec §5.8). The index finds it.
		row := fmt.Sprintf("tests[%d] (%s, device %s)", i, who, t.Device)
		switch {
		case (t.Subject == "") == (t.Principal == ""):
			return fmt.Errorf("%s: name a subject or a principal, one of the two", row)
		case t.Subject != "" && p.subs[t.Subject] == nil:
			return fmt.Errorf("%s: subject %q is not declared", row, t.Subject)
		case t.Device == "":
			return fmt.Errorf("%s: device is required", row)
		case strings.TrimSpace(t.Command) == "" && t.Level == "" && t.MaxPrivilege == "" && t.PrivLvl == "" &&
			t.Enable == "" && t.Reply == nil && t.API == nil && t.PerLoginMFA == nil:
			return fmt.Errorf("%s: command is required, or a session test's level, max_privilege, priv_lvl, enable, "+
				"reply, api or per_login_mfa", row)
		case strings.TrimSpace(t.Command) == "" && (t.Expect != "" || t.Reason != ""):
			return fmt.Errorf("%s: a session test takes no expect or reason: it passes where the subject is "+
				"minted a token with the level and ceiling it names", row)
		case strings.TrimSpace(t.Command) != "" && t.Expect != "permit" && t.Expect != "deny":
			return fmt.Errorf("%s: expect is permit or deny", row)
		case t.Reason != "" && !decision.Known(decision.Reason(t.Reason)):
			return fmt.Errorf("%s: the reason is not in spec §5.7's vocabulary", row)
		}
		// A principal no verifier could produce resolves to no subject, and
		// an `expect: deny` test on it passes without testing anything.
		if t.Principal != "" {
			if _, err := identityDomain(t.Principal); err != nil {
				return fmt.Errorf("%s: principal: %w", row, err)
			}
		}
		if err := p.checkLevel(t.Level); err != nil {
			return fmt.Errorf("%s: level: %w", row, err)
		}
		if t.MaxPrivilege != NoCeiling {
			if err := p.checkLevel(t.MaxPrivilege); err != nil {
				return fmt.Errorf("%s: max_privilege: %w", row, err)
			}
		}
		if n, err := strconv.Atoi(t.PrivLvl); t.PrivLvl != "" && t.PrivLvl != NoCeiling && (err != nil || n < 0 || n > 15) {
			return fmt.Errorf("%s: priv_lvl is a number from 0 to 15, or none", row)
		}
		if t.Enable != "" && t.Enable != "none" && t.Enable != "auto" && t.Enable != "token" {
			return fmt.Errorf("%s: enable is none, auto or token", row)
		}
		test := Test{Subject: t.Subject, Principal: t.Principal, Device: t.Device, Command: t.Command,
			Expect: t.Expect, Reason: t.Reason, Level: t.Level, MaxPrivilege: t.MaxPrivilege, PrivLvl: t.PrivLvl,
			Enable: t.Enable, AssertsReply: t.Reply != nil}
		if t.Reply != nil {
			test.Reply = append([]string{}, (*t.Reply)...)
		}
		if t.API != nil {
			for j, r := range *t.API {
				if !slices.Contains(apiRights, r) {
					return fmt.Errorf("%s: api[%d] is not a right; the rights are %s", row, j, strings.Join(apiRights, ", "))
				}
			}
			test.API, test.AssertsAPI = slices.Clone(*t.API), true
			slices.Sort(test.API)
		}
		if t.PerLoginMFA != nil {
			test.MFA = &MFAAssertion{None: t.PerLoginMFA.None}
			if !t.PerLoginMFA.None {
				m, err := parseMFA(row+": per_login_mfa", &t.PerLoginMFA.fileMFA)
				if err != nil {
					return err
				}
				test.MFA.Accept, test.MFA.ReuseFor = m.Accept, m.ReuseFor
			}
		}
		p.tests = append(p.tests, test)
	}
	return nil
}

func (p *Policy) buildAcknowledgments(f file) error {
	for i, a := range f.Acknowledge {
		byRule, byAdapter := a.Role != "" || a.Rule != "", a.Platform != "" || a.Field != "" || a.Sha256 != ""
		byKey := a.KeyFrom != "" || a.KeyTo != "" || a.Devices != 0
		kinds := 0
		for _, is := range []bool{byRule, byAdapter, byKey} {
			if is {
				kinds++
			}
		}
		switch {
		case kinds != 1:
			return fmt.Errorf("acknowledge[%d]: name a deny by role and rule, an adapter edit by platform, field and sha256, "+
				"or a move to another key by key_from, key_to and devices, one of the three", i)
		case byKey && (a.KeyFrom == "" || a.KeyTo == "" || a.KeyFrom == a.KeyTo):
			return fmt.Errorf("acknowledge[%d]: key_from and key_to are required, and name two different key sets", i)
		case byKey && a.Devices < 1:
			return fmt.Errorf("acknowledge[%d]: devices is required: the most devices that may move, 1 or more", i)
		case byKey && slices.ContainsFunc(p.acked, func(b Acknowledgment) bool { return b.KeyFrom == a.KeyFrom && b.KeyTo == a.KeyTo }):
			return fmt.Errorf("acknowledge[%d]: another entry names the same key_from and key_to; keep one", i)
		case byRule && (a.Role == "" || a.Rule == ""):
			return fmt.Errorf("acknowledge[%d]: role and rule are required: the entry names the exact deny it "+
				"acknowledges (spec §12)", i)
		case byAdapter && (a.Platform == "" || !slices.Contains(platform.SpecKeys(), a.Field)):
			return fmt.Errorf("acknowledge[%d]: platform and field are required, and field is one of an adapter's "+
				"keys: %s (spec §8, §12)", i, strings.Join(platform.SpecKeys(), ", "))
		case byAdapter && !sha256Hex.MatchString(a.Sha256):
			return fmt.Errorf("acknowledge[%d]: sha256 is required: the digest `port49 policy diff` prints for the "+
				"key's new value, 64 lower-case hex digits, so the entry acknowledges that edit and no later one "+
				"(spec §12)", i)
		case strings.TrimSpace(a.Reason) == "":
			return fmt.Errorf("acknowledge[%d]: reason is required: review reads it beside the change it "+
				"acknowledges (spec §12)", i)
		}
		p.acked = append(p.acked, Acknowledgment(a))
	}
	return nil
}

// sha256Hex is the shape of an adapter acknowledgment's digest.
var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// hasDeny reports whether any role in the policy denies rule as written:
// an acknowledge: entry naming it removed nothing (spec §12).
func (p *Policy) hasDeny(rule string) bool {
	for _, r := range p.roles {
		if slices.Contains(r.Deny, rule) {
			return true
		}
	}
	return false
}

// Acknowledgments returns the file's acknowledge: entries.
func (p *Policy) Acknowledgments() []Acknowledgment { return p.acked }

// acknowledgment is the entry naming a deny, if any.
func (p *Policy) acknowledgment(role, rule string) (Acknowledgment, bool) {
	for _, a := range p.acked {
		if a.Role == role && a.Rule == rule {
			return a, true
		}
	}
	return Acknowledgment{}, false
}

func (p *Policy) device(name string) (admission.Device, bool) {
	d, ok := p.devIndex[name]
	return d, ok
}

// platforms is every dialect this policy can meet: its pinned set, the
// environment's own table over it. The map is the policy's own; callers read
// it and never write it.
func (p *Policy) platforms() map[string]platform.Dialect { return p.adapters }

// checkClasses refuses a rule naming a class no platform defines. That is
// the policy's own error, a typo, rather than a device's: no inventory could
// make it compile. A class some platforms define and others do not is a joint
// check, and quarantines the devices on the others (Task 10; spec §10).
func (p *Policy) checkClasses(rule string) error {
	terms, err := engine.ParseRule(rule)
	if err != nil {
		return err
	}
	for i, t := range terms {
		if t.Kind != engine.Class {
			continue
		}
		defined := false
		for _, d := range p.platforms() {
			if _, ok := d.EntityClasses[t.Text]; ok {
				defined = true
			}
		}
		if !defined {
			return fmt.Errorf("term %d names a class which no platform defines; a class is a platform's (spec §4, §8)",
				i+1)
		}
	}
	return nil
}

// checkDenyClasses refuses a deny naming a class whose pattern turns
// case-insensitivity off on any platform: a class pattern is compiled
// case-insensitively (engine.compileTerm), and one that opts out lets a
// differently-cased interface name walk past the deny (spec §3 rule 3, §4).
// A deny's own regex term is checkRule's; a class's patterns are an
// adapter's, the operator's since plan 5, so they are checked here where the
// adapters are known. A permit may opt out, since that only narrows it.
func (p *Policy) checkDenyClasses(rule string) error {
	terms, err := engine.ParseRule(rule)
	if err != nil {
		return err
	}
	for i, t := range terms {
		if t.Kind != engine.Class {
			continue
		}
		for _, name := range sortedKeys(p.adapters) {
			for _, pattern := range p.adapters[name].EntityClasses[t.Text] {
				if caseSensitive(pattern) {
					return fmt.Errorf("term %d names a class whose pattern on %s turns case-insensitivity off; "+
						"port49 matches case-insensitively, and a differently-cased name would walk past the deny "+
						"(spec §4); remove the (?-i) from that class under platforms.%s.entity_classes", i+1, name,
						name)
				}
			}
		}
	}
	return nil
}

// normalizeFor is the part of a platform's dialect a blob carries (spec
// §5.1.2). A platform port49 has a dialect for that declares no command
// authorization is session-only (Junos: L18, decision 21), and no command
// rule is widened for it; the generic adapter's `session` alone is assumed,
// not measured, so an unknown platform is not.
func (p *Policy) normalizeFor(name string) engine.Normalize {
	d := p.dialect(name)
	_, known := p.platforms()[name]
	return engine.Normalize{PipeToken: d.PipeToken, PipeAuthorized: d.PipeAuthorized,
		StripCR: d.StripCR, ExpandsAbbreviations: d.ExpandsAbbreviations, SplitsInterfaceNames: d.SplitsInterfaceNames,
		SessionOnly: known && !d.Authorizes("commands")}
}

// numberedAnywhere reports whether some platform gives level a priv-lvl
// number above 0, following the parent chain: a ceiling none can number is the
// policy's own error, like a class none defines.
func (p *Policy) numberedAnywhere(level string) bool {
	for _, d := range p.platforms() {
		// The token reads priv-lvl 0 as no ceiling (resolve), so 0 numbers nothing.
		if n, ok := p.privLvl(d, level); ok && n > 0 {
			return true
		}
	}
	return false
}

// privLvl is the priv-lvl number a platform gives a level, following the
// level's parent chain to the first level the platform numbers (spec §6,
// `parent:`).
func (p *Policy) privLvl(dialect platform.Dialect, level string) (uint8, bool) {
	for l := level; l != ""; l = p.parents[l] {
		if n, ok := dialect.PrivLvl(l); ok {
			return n, true
		}
	}
	return 0, false
}

// dialect is the platform's dialect in this policy's set, or that set's
// generic adapter for a platform it has none for (spec §8, "Unknown
// platforms").
func (p *Policy) dialect(name string) platform.Dialect {
	if d, ok := p.adapters[name]; ok {
		return d
	}
	d, _ := p.builtinGeneric(p.set)
	return d
}

// ConfigDialect is the adapter `port49 devices check-config` holds a device of
// the platform to: the policy's, over the set's adapter the platform stands
// for — its own, or the one its block is based_on — as the floor
// (platform.ConfigFloor). A block's device_config is what `platform show`
// prints, and a block that rewrote a set line to end in `none` would
// otherwise have the check require the unsafe line; the set's lines and
// checks apply whatever the block says. A platform no set ships has no floor.
// A set that cannot be read is an error, never an adapter without its floor.
func (p *Policy) ConfigDialect(platformName string) (platform.Dialect, error) {
	d := p.dialect(platformName)
	shippedAs := platformName
	if b, ok := p.overrides[platformName]; ok && b.BasedOn != "" {
		shippedAs = b.BasedOn
	}
	builtin, ok := p.builtinSet(p.set)
	if !ok {
		return platform.Dialect{}, fmt.Errorf("platform set %s cannot be read, so the lines and checks it holds a "+
			"device to are unknown", p.set)
	}
	if ref, ok := builtin[shippedAs]; ok {
		return platform.ConfigFloor(d, ref), nil
	}
	return d, nil
}

// SubjectOf names the subject a principal resolves to, by its identity lists.
// A group subject is matched through a Member (SubjectsOf).
func (p *Policy) SubjectOf(principal string) (string, bool) {
	name, ok := p.byID[principal]
	return name, ok
}

// HasRight reports whether the subject principal resolves to declares right
// in its api: list (spec §2). A principal no subject names holds none. A
// group subject's members are resolved through the directory, which a bare
// principal has not been through, so here a right is held through an identity
// list alone (HasRightOf takes the directory's answer).
func (p *Policy) HasRight(principal, right string) bool {
	return p.HasRightOf(MemberOf(principal), right)
}

// Subject returns a declared subject.
func (p *Policy) Subject(name string) (*Subject, bool) {
	s, ok := p.subs[name]
	return s, ok
}

// Grants returns the grant rows naming subject, in file order.
func (p *Policy) Grants(subject string) []*Grant {
	var out []*Grant
	for _, g := range p.grants {
		if g.Subject == subject {
			out = append(out, g)
		}
	}
	return out
}

// Devices is the inventory the policy was loaded against.
func (p *Policy) Devices() []admission.Device { return p.env.Devices }

// Tests returns the file's tests.
func (p *Policy) Tests() []Test { return p.tests }

// sortedKeys is a map's keys in order, for walking a map where the order can
// show: which of several faults is reported.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// caseSensitive reports whether a regex term, compiled the way the matcher
// compiles it, has any literal or character class that does not fold case
// and holds a rune that has another case: what a `(?-i)` or any flag group
// clearing `i` leaves behind, however it is spelled. A rune with no other
// case has nothing to fold, which is what `[.]` or `[_]` is rewritten to.
func caseSensitive(body string) bool {
	re, err := syntax.Parse("(?i)"+body, syntax.Perl)
	if err != nil {
		return false // ParseRule has already refused it
	}
	var walk func(*syntax.Regexp) bool
	walk = func(re *syntax.Regexp) bool {
		if re.Flags&syntax.FoldCase == 0 {
			switch re.Op {
			case syntax.OpLiteral:
				if slices.ContainsFunc(re.Rune, cased) {
					return true
				}
			case syntax.OpCharClass:
				for i := 0; i+1 < len(re.Rune); i += 2 {
					for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
						if cased(r) {
							return true
						}
					}
				}
			}
		}
		return slices.ContainsFunc(re.Sub, walk)
	}
	return walk(re)
}

// cased reports whether r has another case to fold to.
func cased(r rune) bool { return unicode.SimpleFold(r) != r }
