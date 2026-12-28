package ci

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/policy"
)

// mergedPolicies are the files a reader merges into a policy of their own, whose platform_set stands: the key
// here would be there twice, and the merged file refused.
var mergedPolicies = map[string]bool{"examples/oxidized/policy.yaml": true}

// wantPolicies are policies the search must find, so that one that finds nothing does not pass.
var wantPolicies = []string{"deploy/compose/config/policy.yaml", "deploy/helm/port49/examples/policy.yaml", "deploy/systemd/config/policy.yaml",
	"docs/site/install/first-policy.md", "docs/site/operate/policy/examples.md", "docs/site/use/ai-agents.md"}

var fencedYAML = regexp.MustCompile("(?ms)^([ \t]*)```ya?ml[^\n]*\n(.*?)^[ \t]*```")

// wholePolicies is the top level of each document of a YAML text that is a whole policy: it has roles and grants.
// A Helm values file holds the policy as text.
func wholePolicies(text string) ([]map[string]any, error) {
	var out []map[string]any
	for dec := yaml.NewDecoder(strings.NewReader(text)); ; {
		var doc any
		if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
			return out, nil
		} else if err != nil {
			return out, err
		}
		top, _ := doc.(map[string]any)
		if _, roles := top["roles"]; roles && top["grants"] != nil {
			out = append(out, top)
		}
		if s, isText := top["policy"].(string); isText {
			in, err := wholePolicies(s)
			if out = append(out, in...); err != nil {
				return out, fmt.Errorf("policy: %w", err)
			}
		}
	}
}

// A file that is not YAML is an error, so that a broken policy is never passed over.
func TestABrokenPolicyIsNotPassedOver(t *testing.T) {
	for name, text := range map[string]string{
		"a file":            "roles: [\ngrants: []\n",
		"a second document": "a: 1\n---\nroles: [\n",
		"a Helm value":      "policy: |\n  roles: [\n",
	} {
		if _, err := wholePolicies(text); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if got, err := wholePolicies("a: 1\n---\nroles: []\ngrants: []\n"); err != nil || len(got) != 1 {
		t.Errorf("a policy in a second document: %v %v", got, err)
	}
}

// shippedPolicies is each whole policy port49 ships or shows, by file, with the line it starts on in a page. A
// Helm template is no YAML until Helm renders it.
func shippedPolicies(t *testing.T) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	add := func(at, text string) {
		got, err := wholePolicies(text)
		if err != nil {
			t.Errorf("%s is not valid YAML: %v", at, err)
		}
		for i, top := range got {
			if i > 0 {
				at += " (another)"
			}
			out[at] = top
		}
	}
	for _, root := range []string{"deploy", "examples", "docs/site", "README.md"} {
		err := filepath.WalkDir(filepath.Join(repoRoot, root), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			ext := filepath.Ext(p)
			if ext != ".yaml" && ext != ".yml" && ext != ".md" || filepath.Base(filepath.Dir(p)) == "templates" {
				return nil
			}
			raw, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(repoRoot, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if ext != ".md" {
				add(rel, string(raw))
				return nil
			}
			for _, m := range fencedYAML.FindAllStringSubmatchIndex(string(raw), -1) {
				indent, body := string(raw[m[2]:m[3]]), string(raw[m[4]:m[5]])
				line := 1 + strings.Count(string(raw[:m[0]]), "\n")
				add(rel+":"+strconv.Itoa(line), strings.ReplaceAll("\n"+body, "\n"+indent, "\n"))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// Every policy a reader can start from names the newest platform set. One that names none gets the oldest, which
// sends a Junos device no command rules. A new set fails this until the starters move to it.
func TestEveryShippedPolicyNamesTheNewestPlatformSet(t *testing.T) {
	sets := platform.Sets()
	newest := sets[len(sets)-1]
	if platform.DefaultSet != newest {
		t.Errorf("platform.DefaultSet is %s, and the newest set is %s", platform.DefaultSet, newest)
	}
	found := shippedPolicies(t)
	for at, top := range found {
		set, named := top["platform_set"]
		switch {
		case mergedPolicies[at]:
			if named {
				t.Errorf("%s is merged into a policy that names its own platform_set, so it must name none", at)
			}
		case !named:
			t.Errorf("%s names no platform_set; add platform_set: %s", at, newest)
		case set != newest:
			t.Errorf("%s has platform_set: %v, and the newest set is %s", at, set, newest)
		}
	}
	for _, want := range wantPolicies {
		ok := false
		for at := range found {
			ok = ok || at == want || strings.HasPrefix(at, want+":")
		}
		if !ok {
			t.Errorf("no whole policy found in %s", want)
		}
	}
}

// The messages that tell people to load the login classes first link to sections that are there.
func TestTheJunosMessagesLinkToSectionsThatAreThere(t *testing.T) {
	_, anchor, _ := strings.Cut(policy.JunosClassesPage, "#")
	if anchor != "junos-classes-first" || !strings.HasPrefix(policy.JunosClassesPage, "https://blanketfish.github.io/port49/latest/install/device/juniper-junos/#") {
		t.Fatalf("JunosClassesPage is %s", policy.JunosClassesPage)
	}
	text, err := os.ReadFile(filepath.Join(docsRoot, "install", "device", "juniper-junos.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{anchor, "junos-reply-size"} {
		if !strings.Contains(string(text), "{#"+id+"}") {
			t.Errorf("install/device/juniper-junos.md has no anchor %q", id)
		}
	}
}
