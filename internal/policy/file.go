package policy

import (
	"fmt"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/internal/keyset"
	"github.com/blanketfish/port49/internal/platform"
)

// The policy file's schema (spec §11), snake_case throughout. Every key is
// declared: the decoder refuses one it does not know rather than ignoring it,
// because an ignored key is a policy that reads one way and runs another.
type file struct {
	PlatformSet     string                  `yaml:"platform_set"`
	Defaults        *fileDefaults           `yaml:"defaults"`
	Platforms       map[string]filePlatform `yaml:"platforms"`
	PrivilegeLevels []fileLevel             `yaml:"privilege_levels"`
	Scopes          []fileScope             `yaml:"scopes"`
	Roles           []fileRole              `yaml:"roles"`
	Subjects        []fileSubject           `yaml:"subjects"`
	Grants          []fileGrant             `yaml:"grants"`
	Tests           []fileTest              `yaml:"tests"`
	Acknowledge     []fileAck               `yaml:"acknowledge"`
	KeyGroups       []fileKeyGroup          `yaml:"key_groups"`
	// Keys are the key sets (decision 53 ruling 3): names, versions, dates and
	// references, never a secret.
	Keys map[string]keyset.Set `yaml:"keys"`
}

// filePlatform is one block under `platforms:` (spec §8, "User-editable, day
// one"): the adapter keys of platform.Spec, merged per key over the pinned
// set's adapter of that name, or over another's with based_on, or over
// nothing with replace.
type filePlatform struct {
	platform.Spec `yaml:",inline"`
	Replace       bool   `yaml:"replace"`
	BasedOn       string `yaml:"based_on"`
}

// fileAck is one acknowledge: entry (spec §12): the author's written word for
// a removed or rewritten deny no test can flip, or for an edit to a
// platform's adapter the gate reads (Diff.Adapters), or for a move of devices
// to another shared key (bundle.KeyMove).
type fileAck struct {
	Role     string `yaml:"role"`
	Rule     string `yaml:"rule"`
	Platform string `yaml:"platform"`
	Field    string `yaml:"field"`
	Sha256   string `yaml:"sha256"`
	KeyFrom  string `yaml:"key_from"`
	KeyTo    string `yaml:"key_to"`
	Devices  int    `yaml:"devices"`
	Reason   string `yaml:"reason"`
}

// fileKeyGroup is one key_groups entry (spec §10): which device name, CIDR or
// attribute pattern maps to which key_ref. Key assignment is reviewed policy, so it
// lives here and not in the inventory (plan 6a).
type fileKeyGroup struct {
	Match struct {
		Name       string            `yaml:"name"`
		CIDR       string            `yaml:"cidr"`
		Attributes map[string]string `yaml:"attributes"`
	} `yaml:"match"`
	KeyRef string `yaml:"key_ref"`
}

type fileLevel struct {
	Name   string `yaml:"name"`
	Parent string `yaml:"parent"`
}

type fileScope struct {
	Name          string                `yaml:"name"`
	Match         map[string]matchValue `yaml:"match"`
	OnMissing     string                `yaml:"on_missing"`
	SecurityLog   *bool                 `yaml:"security_log"`
	AttachedRoles fileAttached          `yaml:"attached_roles"`
	PerLoginMFA   *fileMFA              `yaml:"per_login_mfa"`
}

type fileAttached struct {
	Humans    []string `yaml:"humans"`
	Workloads []string `yaml:"workloads"`
}

type fileRole struct {
	Name       string              `yaml:"name"`
	Privilege  string              `yaml:"privilege"`
	Reason     string              `yaml:"reason"`
	Permit     []string            `yaml:"permit"`
	Deny       []string            `yaml:"deny"`
	Pipe       *filePipe           `yaml:"pipe"`
	Attributes map[string][]string `yaml:"attributes"`
	// MaxSessionAge is a pointer, so an absent key (nil) is told from an
	// explicit empty one, which is refused.
	MaxSessionAge *string  `yaml:"max_session_age"`
	PerLoginMFA   *fileMFA `yaml:"per_login_mfa"`
}

type filePipe struct {
	Permit []string `yaml:"permit"`
}

type fileSubject struct {
	Name          string        `yaml:"name"`
	Group         string        `yaml:"group"`
	WorkloadGroup string        `yaml:"workload_group"`
	Principal     stringList    `yaml:"principal"`
	Username      string        `yaml:"username"`
	Enable        string        `yaml:"enable"`
	TokenTTL      time.Duration `yaml:"token_ttl"`
	API           []string      `yaml:"api"`
}

type fileGrant struct {
	Subject      string              `yaml:"subject"`
	Scope        string              `yaml:"scope"`
	Roles        []string            `yaml:"roles"`
	MaxPrivilege string              `yaml:"max_privilege"`
	Expires      string              `yaml:"expires"`
	Attributes   map[string][]string `yaml:"attributes"`
}

type fileTest struct {
	Subject   string `yaml:"subject"`
	Principal string `yaml:"principal"`
	Device    string `yaml:"device"`
	Command   string `yaml:"command"`
	Expect    string `yaml:"expect"`
	Reason    string `yaml:"reason"`
	// Level and MaxPrivilege are a session test's assertions (spec §12,
	// "Policy tests"); MaxPrivilege `none` asserts no ceiling.
	Privilege    string `yaml:"privilege"`
	MaxPrivilege string `yaml:"max_privilege"`
	// PrivLvl is a number 0-15 or `none`; Enable is none, auto or token.
	PrivLvl string `yaml:"priv_lvl"`
	Enable  string `yaml:"enable"`
	// Reply is the exact session reply, in order, placeholders empty; nil
	// asserts nothing and an empty list asserts an empty reply.
	Reply *[]string `yaml:"reply"`
	// API is the subject's broker API rights, in any order.
	API *[]string `yaml:"api"`
	// PerLoginMFA is the effective per-login requirement on the device:
	// `none`, or {accept, reuse_for} (spec §5.1.5).
	PerLoginMFA *fileTestMFA `yaml:"per_login_mfa"`
}

func (m *fileTestMFA) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		if n.Value != "none" {
			return fmt.Errorf("line %d: per_login_mfa is none or {accept: [...], reuse_for: ...}", n.Line)
		}
		m.None = true
		return nil
	}
	var keys map[string]any
	if err := n.Decode(&keys); err != nil {
		return err
	}
	for key := range keys {
		if key != "accept" && key != "reuse_for" {
			return fmt.Errorf("line %d: a per_login_mfa assertion takes accept and reuse_for", n.Line)
		}
	}
	return n.Decode(&m.fileMFA)
}

// stringList is a YAML scalar or a sequence of scalars: spec §11 writes one
// identity as a string and spec §2 writes several as a list.
type stringList []string

func (s *stringList) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*s = stringList{n.Value}
		return nil
	}
	var list []string
	if err := n.Decode(&list); err != nil {
		return err
	}
	*s = list
	return nil
}

// matchValue is one scope match term (spec §5.5): a scalar is equality, a
// sequence is any one of its values, and a mapping is a comparison — `lt`,
// `lte`, `gt`, `gte` against a version with the generic comparator, or `re`
// against an RE2 pattern. Several comparisons in one mapping must all hold.
type matchValue struct {
	Equal []string
	Cmp   map[string]string
}

func (m *matchValue) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		// A null would otherwise match the literal string "null".
		if n.ShortTag() == "!!null" {
			return fmt.Errorf("line %d: a match value is a string, a list or a comparison, not null", n.Line)
		}
		m.Equal = []string{n.Value}
	case yaml.SequenceNode:
		if err := n.Decode(&m.Equal); err != nil {
			return err
		}
		if len(m.Equal) == 0 {
			return fmt.Errorf("line %d: an empty list matches no device", n.Line)
		}
	case yaml.MappingNode:
		if err := n.Decode(&m.Cmp); err != nil {
			return err
		}
		if len(m.Cmp) == 0 {
			return fmt.Errorf("line %d: an empty comparison matches no device", n.Line)
		}
		for op := range m.Cmp {
			switch op {
			case "lt", "lte", "gt", "gte", "re":
			default:
				return fmt.Errorf("line %d: a key is not a comparison; use lt, lte, gt, gte or re", n.Line)
			}
		}
	default:
		return fmt.Errorf("line %d: a match value is a string, a list or a comparison", n.Line)
	}
	return nil
}
