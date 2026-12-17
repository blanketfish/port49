package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/internal/docgen"
)

// The docs name config keys and commands in code spans, and the mkdocs hook (docs/hooks/links.py) links
// each to its reference entry. These tests keep the names true: a span that reads like a config key, or a
// command, and is not one fails here, so a renamed or misspelled name is found before a reader is sent to
// nothing.

var (
	inlineSpanRE = regexp.MustCompile("(?:^|[^`])`([^`\n]+)`(?:[^`]|$)")
	fenceRE      = regexp.MustCompile("^\\s*(```+|~~~+)")
	keyShapeRE   = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$`)
	wordRE       = regexp.MustCompile(`^[a-z][a-z-]*$`)
)

// docSpans is every inline code span of a page outside the fenced blocks, with its line number.
func docSpans(t *testing.T, page string) (spans []string, lines []int) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(docsRoot, filepath.FromSlash(page)))
	if err != nil {
		t.Fatal(err)
	}
	fence := ""
	for i, line := range strings.Split(string(b), "\n") {
		if m := fenceRE.FindStringSubmatch(line); m != nil {
			switch {
			case fence == "":
				fence = m[1]
			case m[1][0] == fence[0] && len(m[1]) >= len(fence):
				fence = ""
			}
			continue
		}
		if fence != "" {
			continue
		}
		// Overlapping matches share their delimiter, so scan again from the end of each.
		rest := line
		for {
			m := inlineSpanRE.FindStringSubmatchIndex(rest)
			if m == nil {
				break
			}
			spans = append(spans, rest[m[2]:m[3]])
			lines = append(lines, i+1)
			rest = rest[m[3]+1:]
		}
	}
	return spans, lines
}

// notAKey are the last segments that make a dotted name a file or a host, not a key.
var notAKey = map[string]bool{"yaml": true, "yml": true, "md": true, "json": true, "go": true, "pem": true, "key": true,
	"crt": true, "com": true, "org": true, "net": true, "io": true, "txt": true, "log": true, "sh": true, "py": true,
	"toml": true, "conf": true, "service": true, "example": true, "local": true, "cfg": true, "env": true, "sock": true,
	"pub": true, "html": true, "svg": true, "png": true, "tar": true, "gz": true, "zip": true, "rules": true, "ini": true}

// otherDottedNames are the dotted names the docs use that are not keys of a port49 config file but share a first
// segment with one: the fields of the decision log (`session.ctx_id`, `policy.bundle`), and the Helm chart's
// values (`broker.site`).
func otherDottedNames(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	desc, err := docgen.LoadDecisionLogDescriptions(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	for k := range desc {
		if !strings.HasPrefix(k, "_") {
			out[strings.ReplaceAll(k, ".[]", "")] = true
		}
	}
	raw, err := os.ReadFile(filepath.Join(repoRoot, "deploy", "helm", "port49", "values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var values map[string]any
	if err := yaml.Unmarshal(raw, &values); err != nil {
		t.Fatal(err)
	}
	var walk func(prefix string, v map[string]any)
	walk = func(prefix string, v map[string]any) {
		for k, x := range v {
			out[prefix+k] = true
			if m, ok := x.(map[string]any); ok {
				walk(prefix+k+".", m)
			}
		}
	}
	walk("", values)
	return out
}

// A dotted name whose first segment is a top-level key of a config file, and that reads like a key, is
// a key of that file or the start of one.
func TestEveryDottedConfigKeyTheDocsNameIsInASchema(t *testing.T) {
	known, prefix, top := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, s := range docgen.Schemas() {
		for _, k := range docgen.Keys(s.Root) {
			p := strings.ReplaceAll(k.Path, ".[]", "")
			known[p] = true
			segs := strings.Split(p, ".")
			top[segs[0]] = true
			for i := 1; i <= len(segs); i++ {
				prefix[strings.Join(segs[:i], ".")] = true
			}
		}
	}
	other := otherDottedNames(t)
	if len(known) < 100 {
		t.Fatalf("read %d config keys, want many more: the schema walk is broken", len(known))
	}
	checked := 0
	for _, page := range sitePages(t) {
		spans, lines := docSpans(t, page)
		for i, sp := range spans {
			sp = strings.ReplaceAll(sp, "[]", "")
			sp = strings.ReplaceAll(sp, "..", ".")
			if !keyShapeRE.MatchString(sp) {
				continue
			}
			segs := strings.Split(sp, ".")
			if !top[segs[0]] || notAKey[segs[len(segs)-1]] {
				continue
			}
			checked++
			if !prefix[sp] && !other[sp] {
				t.Errorf("%s:%d: `%s` reads like a config key and is not in any schema; is it renamed, or misspelled?",
					page, lines[i], sp)
			}
		}
	}
	if checked < 50 {
		t.Errorf("checked only %d dotted key names; the scan is broken", checked)
	}
}

// commandFlags is each command's flags from docgen: the flag sets' own, and every flag its usage names.
func commandFlags(t *testing.T) (words map[string]bool, flags map[string]map[string]bool) {
	t.Helper()
	cs, err := docgen.Commands(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	words, flags = map[string]bool{}, map[string]map[string]bool{}
	flagRE := regexp.MustCompile(`(?:^|[\s\[(|])(--?[A-Za-z][A-Za-z0-9-]*)`)
	for _, c := range cs {
		fl := map[string]bool{}
		for _, f := range c.Flags {
			fl["-"+f.Name], fl["--"+f.Name] = true, true
		}
		for _, m := range flagRE.FindAllStringSubmatch(c.Usage, -1) {
			fl[m[1]] = true
		}
		flags[c.Name] = fl
		words[strings.Fields(c.Name)[0]] = true
	}
	return words, flags
}

// A code span that is a whole command and then flags (`port49 revoke --list`) may give it only flags it has.
// That the command exists is TestEveryCommandTheDocsNameExists.
func TestEveryFlagTheDocsGiveACommandExists(t *testing.T) {
	programs, flags := commandFlags(t)
	checked := 0
	for _, page := range sitePages(t) {
		spans, lines := docSpans(t, page)
		for i, sp := range spans {
			f := strings.Fields(sp)
			if len(f) < 3 || !programs[f[0]] {
				continue
			}
			// the longest command name the span starts with
			name, rest := "", []string(nil)
			for n := 2; n >= 1; n-- {
				if n <= len(f) {
					if _, ok := flags[strings.Join(f[:n], " ")]; ok {
						name, rest = strings.Join(f[:n], " "), f[n:]
						break
					}
				}
			}
			if name == "" || (name == f[0] && len(f) > 1 && wordRE.MatchString(f[1])) {
				continue
			}
			fl := flags[name]
			for _, w := range rest {
				w, _, _ = strings.Cut(w, "=")
				if !strings.HasPrefix(w, "-") || len(w) < 2 || w == "--" {
					continue
				}
				checked++
				if !fl[w] {
					t.Errorf("%s:%d: `%s` gives %s a flag it does not have: %s", page, lines[i], sp, name, w)
				}
			}
		}
	}
	if checked < 20 {
		t.Errorf("checked only %d flags; the scan is broken", checked)
	}
}

// The hook links a span only when its whole text is a full key or starts with a command, and never inside a
// fenced block, a heading or an existing link. It runs under python3 -I on a page it is handed.
func TestTheLinkHookLinksOnlyWhatItShould(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed; the docs job runs this")
	}
	script := `
import importlib.util, sys, types
spec = importlib.util.spec_from_file_location("links", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
m.on_config({})
page = types.SimpleNamespace(file=types.SimpleNamespace(src_path="admin/x.md"))
sys.stdout.write(m.on_page_markdown(sys.stdin.read(), page, {}, None))
`
	in := strings.Join([]string{
		"Set `broker.certificate_status.on_unavailable` and run `port49 revoke --list`.",
		"A bare word `broker` or `allow_weak` is not linked, nor `port49` or `port49d`.",
		"A fragment `certificate_status.on_unavailable` is not linked.",
		"# Heading with `port49 revoke`",
		"```",
		"port49 revoke --list and `broker.certificate_status.on_unavailable`",
		"```",
		"Already [`port49 revoke`](other.md) stays one link.",
		"!!! warning \"Run `port49 login`\"",
		"``says: run `port49 revoke --cert` ``.",
	}, "\n")
	hook, err := filepath.Abs(filepath.Join(repoRoot, "docs", "hooks", "links.py"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(py, "-I", "-c", script, hook)
	cmd.Stdin = strings.NewReader(in)
	cmd.Dir = t.TempDir()
	b, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the hook failed: %v\n%s", err, b)
	}
	lines := strings.Split(string(b), "\n")
	if len(lines) != 10 {
		t.Fatalf("the hook returned %d lines, want 10:\n%s", len(lines), b)
	}
	want := []string{
		"[`broker.certificate_status.on_unavailable`](../reference/config/port49d.md#broker-certificate_status-on_unavailable)",
		"[`port49 revoke --list`](../reference/commands.md#port49-revoke)",
	}
	for _, w := range want {
		if !strings.Contains(lines[0], w) {
			t.Errorf("line 1 lacks %s:\n%s", w, lines[0])
		}
	}
	// every other line comes back as it went in
	src := strings.Split(in, "\n")
	for i := 1; i < len(src); i++ {
		if lines[i] != src[i] {
			t.Errorf("line %d was changed:\n  was %s\n  now %s", i+1, src[i], lines[i])
		}
	}
}
