package renames

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"testing"
)

// The table is kept equal to the spec's decisions, and its old names are kept out of the tree. A decision that renames
// something says so in a table under a line that is exactly `Renamed names:`, one row per name:
//
//	| scope | old | new |
//
// with the scope as Entry describes it. This test reads every such table of the spec.

const specFile = "../../docs/design/2026-08-23-policy-engine-spec.md"

// specRenames are the rows of the `Renamed names:` tables in text, as entries without a search.
func specRenames(text string) []Entry {
	var out []Entry
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) != "Renamed names:" {
			continue
		}
		rows := 0
		for i++; i < len(lines); i++ {
			l := strings.TrimSpace(lines[i])
			if l == "" && rows == 0 {
				continue
			}
			if !strings.HasPrefix(l, "|") {
				break
			}
			rows++
			if rows <= 2 { // the header and its rule
				continue
			}
			cells := strings.Split(strings.Trim(l, "|"), "|")
			if len(cells) != 3 {
				continue
			}
			for j := range cells {
				cells[j] = strings.Trim(strings.TrimSpace(cells[j]), "`")
			}
			out = append(out, Entry{Scope: cells[0], Old: cells[1], New: cells[2]})
		}
	}
	return out
}

func key(e Entry) string { return e.Scope + "\x00" + e.Old + "\x00" + e.New }

func TestTheTableIsWellFormed(t *testing.T) {
	problems := tableProblems(table)
	for _, p := range problems {
		t.Error(p)
	}
}

// tableProblems says what is wrong with a table: an empty field, an old name equal to the new, a name renamed twice in a scope,
// a chain (the new name is itself an old one in that scope), a search that does not compile, a flag that loses its dashes.
func tableProblems(entries []Entry) []string {
	var out []string
	seen := map[string]bool{}
	for _, e := range entries {
		id := fmt.Sprintf("%s: %s -> %s", e.Scope, e.Old, e.New)
		switch {
		case e.Scope == "" || e.Old == "" || e.New == "":
			out = append(out, id+": scope, old and new are all needed")
		case e.Old == e.New:
			out = append(out, id+": the old name is the new one")
		case strings.HasPrefix(e.Old, "-") != strings.HasPrefix(e.New, "-"):
			out = append(out, id+": a flag is renamed to a flag, with its dashes")
		}
		if seen[e.Scope+"\x00"+e.Old] {
			out = append(out, id+": renamed twice in one scope")
		}
		seen[e.Scope+"\x00"+e.Old] = true
		if e.Search != "" {
			if _, err := regexp.Compile(e.Search); err != nil {
				out = append(out, id+": search does not compile")
			}
		}
	}
	for _, e := range entries {
		if seen[e.Scope+"\x00"+e.New] {
			out = append(out, fmt.Sprintf("%s: %s -> %s: the new name is an old one in the same scope", e.Scope, e.Old, e.New))
		}
	}
	return out
}

func TestTheSpecAndTheTableAgree(t *testing.T) {
	raw, err := os.ReadFile(specFile)
	if err != nil {
		t.Fatal(err)
	}
	var spec, code []string
	for _, e := range specRenames(string(raw)) {
		spec = append(spec, key(e))
	}
	for _, e := range table {
		code = append(code, key(e))
	}
	slices.Sort(spec)
	slices.Sort(code)
	if !slices.Equal(spec, code) {
		t.Errorf("the spec's `Renamed names:` tables hold %d names and internal/renames %d, and they differ: add each rename to both, with the same scope, old and new name",
			len(spec), len(code))
	}
}

func TestTheSpecTableIsRead(t *testing.T) {
	text := "Intro.\n\nRenamed names:\n\n| scope | old | new |\n|---|---|---|\n| `policy.fileSubject` | `identity` | `principal` |\n| port49 revoke | --lift | --undo |\n\nAfter.\n| a | b | c |\n"
	got := specRenames(text)
	want := []Entry{{Scope: "policy.fileSubject", Old: "identity", New: "principal"}, {Scope: "port49 revoke", Old: "--lift", New: "--undo"}}
	if len(got) != 2 || key(got[0]) != key(want[0]) || key(got[1]) != key(want[1]) {
		t.Errorf("read %v", got)
	}
}

func TestTheTableCheckSeesEachFault(t *testing.T) {
	for name, entries := range map[string][]Entry{
		"empty":      {{Scope: "a", Old: "x"}},
		"same":       {{Scope: "a", Old: "x", New: "x"}},
		"twice":      {{Scope: "a", Old: "x", New: "y"}, {Scope: "a", Old: "x", New: "z"}},
		"chain":      {{Scope: "a", Old: "x", New: "y"}, {Scope: "a", Old: "y", New: "z"}},
		"dashes":     {{Scope: "a", Old: "--x", New: "y"}},
		"bad search": {{Scope: "a", Old: "x", New: "y", Search: "("}},
	} {
		if len(tableProblems(entries)) == 0 {
			t.Errorf("%s: no problem seen", name)
		}
	}
	if p := tableProblems([]Entry{{Scope: "a", Old: "x", New: "y"}, {Scope: "b", Old: "x", New: "z"}, {Scope: "a", Old: "--p", New: "--q"}}); len(p) != 0 {
		t.Errorf("a good table: %v", p)
	}
}

// What the search does not look in: history that stays as written (the lab's results, the spec's earlier decisions, the plans),
// other checkouts, build output, the chart's list of the old keys it refuses (it names them on purpose, and tests/helm keeps it
// equal to the table), and files that are never read (secrets).
var skipDirs = []string{".git", ".worktrees", ".superpowers", "node_modules", "bin", "vendor", "tests/lab/results", "tests/lab/evidence",
	"tests/lab/logs", "tests/lab/captures", "docs/design", "docs/superpowers", "internal/renames", "deploy/helm/port49/files/renamed-keys.yaml", "docs/site/_build", "site"}

func skipped(rel string) bool {
	for _, d := range skipDirs {
		if rel == d || strings.HasPrefix(rel, d+"/") {
			return true
		}
	}
	base := filepath.Base(rel)
	// A test of an old name's message has to write the old name: it is called renamed_names_test.go.
	return base == "renamed_names_test.go" || base == "realm.json" || strings.HasSuffix(base, ".env") || strings.HasSuffix(base, "-key.pem") || strings.HasSuffix(base, ".keytab")
}

// oldNamesIn lists "path:line: old name" for every old name of entries found in a text file under root, outside skipDirs and the
// entry's own Allow prefixes. It never returns the text of a line.
func oldNamesIn(root string, entries []Entry) ([]string, error) {
	// A file that holds none of the text an entry needs is left alone; in a file that does, each line is searched with the
	// entry's own pattern, so the hits are those of a search by line.
	type search struct {
		e    Entry
		line *regexp.Regexp
		lits []string // a match holds one of these; nil when no such text is known
	}
	var searches []search
	for _, e := range entries {
		pat := e.Search
		if pat == "" {
			pat = `\b` + regexp.QuoteMeta(e.Old) + `\b`
			if strings.HasPrefix(e.Old, "-") {
				pat = `(^|[^\w-])` + regexp.QuoteMeta(e.Old) + `\b`
			}
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, err
		}
		tree, err := syntax.Parse(pat, syntax.Perl)
		if err != nil {
			return nil, err
		}
		searches = append(searches, search{e, re, mustHold(tree)})
	}
	var hits []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if rel != "." && skipped(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil || len(raw) > 4<<20 || bytes.IndexByte(raw, 0) >= 0 {
			return nil
		}
		body := string(raw)
		var candidates []search
		for _, s := range searches {
			if allowed(rel, s.e.Allow) {
				continue
			}
			if s.lits != nil && !containsAny(body, s.lits) {
				continue
			}
			candidates = append(candidates, s)
		}
		if len(candidates) == 0 {
			return nil
		}
		for n, line := range strings.Split(body, "\n") {
			for _, s := range candidates {
				if (s.lits == nil || containsAny(line, s.lits)) && s.line.MatchString(line) {
					hits = append(hits, fmt.Sprintf("%s:%d: %s", rel, n+1, s.e.Old))
				}
			}
		}
		return nil
	})
	return hits, err
}

// containsAny is whether body holds one of lits.
func containsAny(body string, lits []string) bool {
	for _, l := range lits {
		if strings.Contains(body, l) {
			return true
		}
	}
	return false
}

// mustHold is texts of which every match of re holds at least one, found without running it, or nil when re has no such text (it
// may match nothing but a class of characters, or hold its text under a flag that ignores case). It lets the tree search leave a
// file alone with one scan for plain text, where the regular expression would take a scan of its own for each of the entries.
func mustHold(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		if re.Flags&syntax.FoldCase != 0 || len(re.Rune) == 0 {
			return nil
		}
		return []string{string(re.Rune)}
	case syntax.OpCapture, syntax.OpPlus:
		return mustHold(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return mustHold(re.Sub[0])
		}
	case syntax.OpConcat:
		var best []string
		bestLen := 0
		for _, sub := range re.Sub {
			if l := mustHold(sub); l != nil {
				n := len(l[0])
				for _, x := range l {
					n = min(n, len(x))
				}
				if n > bestLen {
					best, bestLen = l, n
				}
			}
		}
		return best
	case syntax.OpAlternate:
		var all []string
		for _, sub := range re.Sub {
			l := mustHold(sub)
			if l == nil {
				return nil
			}
			all = append(all, l...)
		}
		return all
	}
	return nil
}

func allowed(rel string, prefixes []string) bool {
	for _, p := range prefixes {
		if rel == p || strings.HasPrefix(rel, strings.TrimSuffix(p, "/")+"/") {
			return true
		}
	}
	return false
}

func TestNoOldNameIsLeftInTheTree(t *testing.T) {
	if len(table) == 0 {
		t.Skip("no name has been renamed yet")
	}
	hits, err := oldNamesIn("../..", table)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hits {
		t.Errorf("an old name is still here (%s): change it, or, where it is still right, list the path in the entry's Allow", h)
	}
}

func TestTheTreeSearchFindsAnOldNameAndNothingElse(t *testing.T) {
	root := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a/policy.yaml", "subjects:\n  - identity: x\n")
	write("a/broker.yaml", "identity:\n  x: 1\n")
	write("a/other.md", "the identityless case\nport49 revoke --lift ID\nport49 revoke --lifted\n")
	write("tests/lab/results/L1.md", "identity: x\n")
	write("docs/design/spec.md", "identity: x\n")
	write("x/secrets.env", "identity: x\n")
	write("x/image.bin", "identity: x\x00")
	entries := []Entry{
		{Scope: "policy.fileSubject", Old: "identity", New: "principal", Search: `^\s+- identity:`},
		{Scope: "port49 revoke", Old: "--lift", New: "--undo"},
	}
	hits, err := oldNamesIn(root, entries)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"a/other.md:2: --lift", "a/policy.yaml:2: identity"}
	slices.Sort(hits)
	if !slices.Equal(hits, want) {
		t.Errorf("hits %v, want %v", hits, want)
	}
	// Allow keeps a path where the old name is still right
	entries[0].Allow = []string{"a/policy.yaml"}
	hits, _ = oldNamesIn(root, entries)
	if len(hits) != 1 || hits[0] != "a/other.md:2: --lift" {
		t.Errorf("with Allow: %v", hits)
	}
}
