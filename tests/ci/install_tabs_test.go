package ci

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A page that explains something once per way to run port49 does it in tabs. Every such tab set has the
// three tabs, in one order, so a reader on any of the three finds their own. A set may leave one out only
// when the line above it says why:
//
//	<!-- no-tab: helm, because the chart has no such setting -->

// installTabs are the tab labels, in the order every set has them.
var installTabs = []string{"systemd", "Containers", "Helm"}

var (
	tabLine   = regexp.MustCompile(`^(\s*)=== "([^"]+)"\s*$`)
	noTabLine = regexp.MustCompile(`^\s*<!--\s*no-tab:\s*([^>]*?)\s*-->\s*$`)
)

type tabSet struct {
	line   int      // of its first tab
	labels []string // in page order
	excuse string   // the no-tab line above it, or ""
}

// tabSetsIn finds the tab sets of a page. Tabs at one indent with only deeper or blank lines between them
// are one set.
func tabSetsIn(text string) []tabSet {
	var sets []tabSet
	lines := strings.Split(text, "\n")
	indent, open := 0, false
	for i, l := range lines {
		if m := tabLine.FindStringSubmatch(l); m != nil {
			if open && len(m[1]) == indent {
				sets[len(sets)-1].labels = append(sets[len(sets)-1].labels, m[2])
				continue
			}
			excuse := ""
			for j := i - 1; j >= 0; j-- {
				if strings.TrimSpace(lines[j]) == "" {
					continue
				}
				if noTabLine.MatchString(lines[j]) {
					excuse = lines[j]
				}
				break
			}
			sets = append(sets, tabSet{line: i + 1, labels: []string{m[2]}, excuse: excuse})
			indent, open = len(m[1]), true
			continue
		}
		if open && strings.TrimSpace(l) != "" && len(l)-len(strings.TrimLeft(l, " ")) <= indent {
			open = false
		}
	}
	return sets
}

// excused reads a no-tab line: the tabs it names, and whether it gives a reason.
func excused(line string) (tabs map[string]bool, reason bool) {
	tabs = map[string]bool{}
	m := noTabLine.FindStringSubmatch(line)
	if m == nil {
		return tabs, false
	}
	names, why, found := strings.Cut(m[1], "because")
	for _, n := range strings.FieldsFunc(names, func(r rune) bool { return r == ',' || r == ' ' }) {
		tabs[strings.ToLower(n)] = true
	}
	return tabs, found && strings.TrimSpace(why) != ""
}

// installTabFindings says what is wrong with the install tab sets of one page, one line per fault.
func installTabFindings(page, text string) []string {
	var out []string
	for _, s := range tabSetsIn(text) {
		has := map[string]bool{}
		var order []string
		for _, l := range s.labels {
			for _, want := range installTabs {
				if l == want {
					has[want] = true
					order = append(order, want)
				}
			}
		}
		if len(has) == 0 {
			continue // tabs for something else, such as the sign-in backends
		}
		where := fmt.Sprintf("%s:%d", page, s.line)
		left, reason := excused(s.excuse)
		if s.excuse != "" && !reason {
			out = append(out, fmt.Sprintf("%s: the no-tab line above this tab set gives no reason. Write it as "+
				"<!-- no-tab: helm, because ... --> so the next editor knows why the tab is not there.", where))
		}
		var wantOrder []string
		for _, want := range installTabs {
			switch {
			case has[want] && left[strings.ToLower(want)]:
				out = append(out, fmt.Sprintf("%s: the tab set has a %q tab, and the no-tab line above it says it "+
					"has none. Remove the name from that line.", where, want))
			case !has[want] && !left[strings.ToLower(want)]:
				out = append(out, fmt.Sprintf("%s: the tab set has the tabs %s and no %q tab, so a reader who runs "+
					"port49 that way finds nothing here. Add the tab (the label must be exactly %q). If it truly does not "+
					"apply, put <!-- no-tab: %s, because ... --> on the line above the first tab.",
					where, quoted(s.labels), want, want, strings.ToLower(want)))
			}
			if has[want] {
				wantOrder = append(wantOrder, want)
			}
		}
		if strings.Join(order, ",") != strings.Join(wantOrder, ",") {
			out = append(out, fmt.Sprintf("%s: the tabs are in the order %s. Every tab set has them in the order %s, "+
				"so the same tab is in the same place on every page. Reorder them.", where, quoted(order), quoted(wantOrder)))
		}
	}
	return out
}

func quoted(labels []string) string {
	q := make([]string, len(labels))
	for i, l := range labels {
		q[i] = fmt.Sprintf("%q", l)
	}
	return strings.Join(q, ", ")
}

func TestInstallTabFindings(t *testing.T) {
	three := "=== \"systemd\"\n\n    a\n\n=== \"Containers\"\n\n    b\n\n=== \"Helm\"\n\n    c\n"
	cases := []struct {
		name, text string
		want       []string // a part of each finding, in order
	}{
		{"all three", three, nil},
		{"all three, nested in a list", "1. Step\n\n    === \"systemd\"\n\n        a\n\n    === \"Containers\"\n\n        b\n\n    === \"Helm\"\n\n        c\n\n2. Next\n", nil},
		{"other tabs", "=== \"OIDC\"\n\n    a\n\n=== \"Directory password\"\n\n    b\n", nil},
		{"Helm missing", "=== \"systemd\"\n\n    a\n\n=== \"Containers\"\n\n    b\n\ntext\n", []string{`p.md:1: the tab set has the tabs "systemd", "Containers" and no "Helm" tab`}},
		{"another label for Helm", "=== \"systemd\"\n\n    a\n\n=== \"Containers\"\n\n    b\n\n=== \"Kubernetes\"\n\n    c\n", []string{`no "Helm" tab`}},
		{"two sets, the second short", three + "\ntext\n\n=== \"Helm\"\n\n    c\n", []string{`p.md:15: the tab set has the tabs "Helm" and no "systemd" tab`, `p.md:15: the tab set has the tabs "Helm" and no "Containers" tab`}},
		{"left out with a reason", "<!-- no-tab: helm, because the chart has no such setting -->\n\n=== \"systemd\"\n\n    a\n\n=== \"Containers\"\n\n    b\n", nil},
		{"two left out with a reason", "<!-- no-tab: systemd, containers, because only the chart has it -->\n=== \"Helm\"\n\n    c\n", nil},
		{"left out with no reason", "<!-- no-tab: helm -->\n=== \"systemd\"\n\n    a\n\n=== \"Containers\"\n\n    b\n", []string{"gives no reason"}},
		{"the reason names the wrong tab", "<!-- no-tab: containers, because x -->\n=== \"systemd\"\n\n    a\n\n=== \"Containers\"\n\n    b\n", []string{`has a "Containers" tab, and the no-tab line`, `no "Helm" tab`}},
		{"a no-tab line further up does not count", "<!-- no-tab: helm, because x -->\n\ntext\n\n=== \"systemd\"\n\n    a\n\n=== \"Containers\"\n\n    b\n", []string{`no "Helm" tab`}},
		{"wrong order", "=== \"Helm\"\n\n    c\n\n=== \"systemd\"\n\n    a\n\n=== \"Containers\"\n\n    b\n", []string{`the tabs are in the order "Helm", "systemd", "Containers"`}},
	}
	for _, c := range cases {
		got := installTabFindings("p.md", c.text)
		if len(got) != len(c.want) {
			t.Errorf("%s: %d findings, want %d:\n%s", c.name, len(got), len(c.want), strings.Join(got, "\n"))
			continue
		}
		for i := range got {
			if !strings.Contains(got[i], c.want[i]) {
				t.Errorf("%s: finding %d is\n%s\nwant it to contain\n%s", c.name, i+1, got[i], c.want[i])
			}
		}
	}
}

func TestEveryInstallTabSetHasAllThreeTabs(t *testing.T) {
	pages := 0
	for _, root := range []string{docsRoot, filepath.Join(repoRoot, "deploy")} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || filepath.Ext(path) != ".md" {
				return err
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(repoRoot, path)
			if strings.Contains(string(b), `=== "`) {
				pages++
			}
			for _, f := range installTabFindings(filepath.ToSlash(rel), string(b)) {
				t.Error(f)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if pages == 0 {
		t.Fatal("no page with a tab set was found under the docs site or deploy/: the check read nothing")
	}
}
