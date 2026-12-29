// Package renames holds the one table of names that port49 has renamed, old to new, and what a person is told when they use an
// old one. There is no alias: the old name never works, it only explains itself, in one form everywhere:
//
//	`identity` is now called `principal`
//
// A loader that refuses an unknown key, a command that refuses an unknown flag or word, and a policy that refuses an unknown right
// asks this package first. The spec's decision for each rename holds the same table, and a test keeps the two equal and keeps
// the old names out of the tree (see consistency_test.go).
package renames

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Entry is one renamed name.
//
// Scope says where the name was used, so that one word can be renamed in one place and stay in another (the broker's own
// identity: block is not a policy subject's identity:). For a YAML key it is the Go type that yaml prints in its error
// ("policy.fileSubject"); for a flag it is the command as a person types it ("port49 revoke"); for a command word it is the
// program ("port49-broker"); for anything else (a right, a reason, a JSON field, a metric) it is the name of the thing that
// holds it ("policy rights"). Old and New are as written: a flag keeps its dashes.
//
// Search and Allow are for the tree search of the consistency test. Search is a regular expression for the old name in
// files; it defaults to the old name as a whole word. Allow lists path prefixes where the old name is still right (the
// broker's identity: block).
type Entry struct {
	Scope, Old, New string
	Search          string
	Allow           []string
}

// table is every rename, in the order they were made. Each step of the renames adds its rows here and, in the same commit, the
// spec's `Renamed names:` table of its decision.
var table = []Entry{
	// decision 87: the policy's names
	{Scope: "policy.fileSubject", Old: "identity", New: "principal", Search: `(^|[\s{,-])identity: +(\[|"|\\"|(user|app|spiffe|system|group):)|^\s*- identity:\s*$`, Allow: []string{"internal/policy/renamed_names_test.go"}},
	{Scope: "policy.fileTest", Old: "level", New: "privilege", Search: `\blevel: *(readonly|operator|admin)\b`, Allow: []string{"internal/policy/renamed_names_test.go"}},
	{Scope: "policy rights", Old: "forget_principals", New: "forget_principal", Allow: []string{"internal/policy/renamed_names_test.go"}},
	{Scope: "policy rights", Old: "lift_revocations", New: "undo_revocations", Allow: []string{"internal/policy/renamed_names_test.go"}},
	// decision 88: the decision log's and the metrics' names
	{Scope: "decision log events", Old: "directory_forget", New: "forget_principal"},
	{Scope: "decision log events", Old: "second_factor_reset", New: "reset_second_factor"},
	{Scope: "decision log events", Old: "sign_in_unlock", New: "unlock_sign_in"},
	{Scope: "decision log events", Old: "enrollments_import", New: "import_enrollments"},
	{Scope: "decision log blocks", Old: "forget", New: "forget_principal", Search: `\["forget"\]|\\?"forget\\?": *\{|\bforget\.(entry_id|dn|verified_at|refused|origin)\b`},
}

// Entries is a copy of the table.
func Entries() []Entry { return append([]Entry(nil), table...) }

// Lookup finds the entry for an old name in a scope.
func Lookup(scope, old string) (Entry, bool) {
	for _, e := range table {
		if e.Scope == scope && e.Old == old {
			return e, true
		}
	}
	return Entry{}, false
}

// Message is what a person is told about an old name.
func (e Entry) Message() string { return fmt.Sprintf("`%s` is now called `%s`", e.Old, e.New) }

var yamlUnknown = regexp.MustCompile(`^(line \d+: )?field (\S+) not found in type (\S+)$`)

// YAMLHint rewrites the unknown-key errors of a strict yaml decode that are old names, so that they say the new one, with the
// line. Other errors are kept as they are. It returns err itself when nothing in it is an old name.
func YAMLHint(err error) error {
	var te *yaml.TypeError
	if !errors.As(err, &te) {
		return err
	}
	changed := false
	lines := make([]string, 0, len(te.Errors))
	for _, l := range te.Errors {
		if m := yamlUnknown.FindStringSubmatch(l); m != nil {
			if e, ok := Lookup(m[3], m[2]); ok {
				lines = append(lines, m[1]+e.Message())
				changed = true
				continue
			}
		}
		lines = append(lines, l)
	}
	if !changed {
		return err
	}
	return errors.New(strings.Join(lines, "; "))
}

// HintEntry is the message for one entry of a yaml.TypeError, such as `line 5: field identity not found in type policy.fileSubject`,
// when it names an old key. The key is looked up, never printed from the file: only a name of the table is ever shown.
func HintEntry(entry string) (string, bool) {
	m := yamlUnknown.FindStringSubmatch(entry)
	if m == nil {
		return "", false
	}
	e, ok := Lookup(m[3], m[2])
	if !ok {
		return "", false
	}
	return m[1] + e.Message(), true
}

var flagUnknown = regexp.MustCompile(`^flag provided but not defined: -{1,2}([^\s=]+)$`)

// FlagHint rewrites the error of the flag package for a flag of command that was renamed. Other errors are returned as they are.
func FlagHint(command string, err error) error {
	if err == nil {
		return nil
	}
	if m := flagUnknown.FindStringSubmatch(err.Error()); m != nil {
		if e, ok := Lookup(command, "--"+m[1]); ok {
			return errors.New(e.Message())
		}
	}
	return err
}

// CommandHint is the message for a word that program no longer has as a command, and false for any other word.
func CommandHint(program, word string) (string, bool) {
	if e, ok := Lookup(program, word); ok {
		return e.Message(), true
	}
	return "", false
}
