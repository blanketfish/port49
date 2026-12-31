package docgen

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/config"
	"gopkg.in/yaml.v3"
)

const repoRoot = "../.."

// Every key of a broker.identity verifier is classified as the humans list's
// alone, the workloads list's alone, or both lists'. internal/config/identity.go
// refuses the other list's keys inline, per type, so a new verifier field that
// is in no set, or in two, fails here rather than showing under the wrong
// list (#57).
func TestEveryIdentityVerifierKeyIsClassified(t *testing.T) {
	var all []Key
	walk(reflect.TypeOf(config.FileSchema()), "", map[reflect.Type]bool{}, refusedNames(), &all)
	seen := map[string]bool{}
	for _, k := range all {
		for _, list := range []string{"broker.identity.humans.[].", "broker.identity.workloads.[]."} {
			if rest, ok := strings.CutPrefix(k.Path, list); ok {
				first, _, _ := strings.Cut(rest, ".")
				seen[first] = true
			}
		}
	}
	if len(seen) == 0 {
		t.Fatal("no broker.identity verifier keys: the schema walk changed")
	}
	sets := map[string]map[string]bool{"humansOnlyKeys": humansOnlyKeys, "workloadsOnlyKeys": workloadsOnlyKeys,
		"sharedIdentityKeys": sharedIdentityKeys}
	for key := range seen {
		var in []string
		for name, set := range sets {
			if set[key] {
				in = append(in, name)
			}
		}
		if len(in) != 1 {
			t.Errorf("verifier key %q is in %v: classify it in exactly one, from internal/config/identity.go's refusals", key, in)
		}
	}
	for name, set := range sets {
		for key := range set {
			if !seen[key] {
				t.Errorf("%s names %q, which no verifier has", name, key)
			}
		}
	}
}

type fixtureDur time.Duration

func (*fixtureDur) UnmarshalYAML(*yaml.Node) error { return nil }

type fixtureInner struct {
	C string `yaml:"c"`
}

type fixtureMapped struct {
	D int `yaml:"d"`
}

type fixtureItem struct {
	E bool `yaml:"e"`
}

type fixtureRoot struct {
	A      string                   `yaml:"a"`
	Hidden string                   `yaml:"-"`
	B      *fixtureInner            `yaml:"b"`
	M      map[string]fixtureMapped `yaml:"m"`
	L      []fixtureItem            `yaml:"l"`
	U      fixtureDur               `yaml:"u"`
}

func TestKeysWalksTheYAMLTags(t *testing.T) {
	got := Keys(reflect.TypeOf(fixtureRoot{}))
	want := []Key{{"a", "string"}, {"b.c", "string"}, {"m.<name>.d", "integer"}, {"l.[].e", "boolean"}, {"u", "duration"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Keys = %v, want %v", got, want)
	}
}

type fixtureNames struct {
	Plain     string        `yaml:"plain"`
	SecretRef string        `yaml:"secret_ref"`
	PwRef     string        `yaml:"password_secret_ref"`
	Wait      time.Duration `yaml:"wait"`
	Words     []string      `yaml:"words"`
	Labels    map[string]string
	Refused   time.Duration `yaml:"receipt_ttl"`
	Embedded  fixtureInner  `yaml:",inline"`
	Percent   *int          `yaml:"percent"`
}

func TestKeysTypesAndNames(t *testing.T) {
	got := Keys(reflect.TypeOf(fixtureNames{}))
	want := []Key{{"plain", "string"}, {"secret_ref", "secret reference"}, {"password_secret_ref", "secret reference"},
		{"wait", "duration"}, {"words", "list of string"}, {"labels", "map of string"}, {"c", "string"}, {"percent", "integer"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Keys = %v, want %v", got, want)
	}
}

// humans and workloads share one verifier struct, but the loader refuses the other list's keys by name
// (internal/config/identity.go), so each list shows only its own.
func TestKeysShowEachIdentityListItsOwnKeys(t *testing.T) {
	var s Schema
	for _, c := range Schemas() {
		if c.Descriptions != "" && strings.HasSuffix(c.Descriptions, "port49d.yaml") {
			s = c
			break
		}
	}
	keys := map[string]bool{}
	for _, k := range Keys(s.Root) {
		keys[k.Path] = true
	}
	const h, m = "broker.identity.humans.[].", "broker.identity.workloads.[]."
	for _, tail := range []string{"type", "client_ca_file", "issuer", "algorithms", "ca_file"} {
		if !keys[h+tail] || !keys[m+tail] {
			t.Errorf("both lists take %s: humans %v, workloads %v", tail, keys[h+tail], keys[m+tail])
		}
	}
	for _, tail := range []string{"client_id", "principal_claim", "principal_domains", "scopes", "second_factor", "filter",
		"enrollment.open_until", "rate_limits.window", "totp_label"} {
		if !keys[h+tail] || keys[m+tail] {
			t.Errorf("%s is humans-only: humans %v, workloads %v", tail, keys[h+tail], keys[m+tail])
		}
	}
	for _, tail := range []string{"spiffe_trust_domains", "audience", "clients.[].client_id", "clients.[].sub", "cluster", "jwks",
		"namespaces", "directory.kind", "directory.issuers"} {
		if keys[h+tail] || !keys[m+tail] {
			t.Errorf("%s is workloads-only: humans %v, workloads %v", tail, keys[h+tail], keys[m+tail])
		}
	}
}

func TestEveryKeyHasADescriptionAndEveryDescriptionAKey(t *testing.T) {
	for _, s := range Schemas() {
		desc, err := LoadDescriptions(repoRoot, s)
		if err != nil {
			t.Fatalf("%s: %v", s.File, err)
		}
		if _, err := ConfigPage(s, desc); err != nil {
			t.Errorf("%s: %v", s.File, err)
		}
	}
}

func TestConfigPageNamesWhatIsMissingAndWhatIsExtra(t *testing.T) {
	s := Schema{File: "fixture.yaml", Title: "Fixture", Page: "reference/config/fixture.md", Root: reflect.TypeOf(fixtureRoot{})}
	desc := texts("a", "the a", "b.c", "the c", "m.<name>.d", "the d", "l.[].e", "DRAFT: the e", "gone", "no key")
	_, err := ConfigPage(s, desc)
	if err == nil {
		t.Fatal("ConfigPage accepted a page with a missing key, a stale description and a draft")
	}
	for _, want := range []string{"no description for u", "no key for description gone", "l.[].e is still a DRAFT"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not say %q", err, want)
		}
	}
}

// Every key row carries an id, and no two rows of one page share one, so a link to a key lands on it.
func TestEveryKeyRowHasItsOwnAnchor(t *testing.T) {
	pages, err := Pages(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range Schemas() {
		page := pages[s.Page]
		seen := map[string]string{}
		for _, k := range Keys(s.Root) {
			id := KeyAnchor(k.Path)
			if prev, dup := seen[id]; dup {
				t.Errorf("%s: %q and %q share the anchor %q", s.Page, prev, k.Path, id)
			}
			seen[id] = k.Path
			if !strings.Contains(page, `<a id="`+id+`"></a>`+"`"+k.Path+"`") {
				t.Errorf("%s: no row anchor %q for %s", s.Page, id, k.Path)
			}
		}
	}
	if got := KeyAnchor("broker.identity.humans.[].type"); got != "broker-identity-humans-type" {
		t.Errorf("KeyAnchor = %q", got)
	}
}

func TestTheCommittedPagesAreTheGenerated(t *testing.T) {
	pages, err := Pages(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range pages {
		got, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(path)))
		if err != nil {
			t.Errorf("%s is missing: run make docs (%v)", path, err)
			continue
		}
		if string(got) != want {
			t.Errorf("%s is stale: run make docs", path)
		}
	}
}

// The deploy trees ship a file for each schema; each must decode under its own loader, so the schema
// the pages are written from is the one that reads what operators are handed.
func TestSchemasDecodeTheShippedExamples(t *testing.T) {
	dirs := []string{"deploy/compose/config", "deploy/systemd/config", "deploy/examples/stores/single-site",
		"deploy/examples/stores/multi-region"}
	checked := 0
	for _, s := range Schemas() {
		for _, dir := range dirs {
			raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(dir), s.File))
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			checked++
			if err := s.Decode(raw); err != nil {
				t.Errorf("%s/%s does not decode: %v", dir, s.File, err)
			}
		}
	}
	// Files whose name is not their schema's.
	for _, f := range []struct{ schema, path string }{
		{"policy.yaml", "deploy/device-aaa/policy-platforms.yaml"},
		{"config.yaml", "packaging/client/config.yaml"},
	} {
		for _, s := range Schemas() {
			if s.File != f.schema {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(f.path)))
			if err != nil {
				t.Fatal(err)
			}
			checked++
			if err := s.Decode(raw); err != nil {
				t.Errorf("%s does not decode as %s: %v", f.path, f.schema, err)
			}
		}
	}
	if checked < 12 {
		t.Errorf("decoded only %d shipped files; the deploy trees moved", checked)
	}
}

// The loader spells two refusals `keys:` and `policy:`; the reference table names keys, not error text.
func TestTheBrokerRefusalTableNamesKeysWithoutColons(t *testing.T) {
	for _, line := range strings.Split(BrokerSection(), "\n") {
		if strings.HasPrefix(line, "| `") && strings.Contains(strings.SplitN(line, "|", 3)[1], ":`") {
			t.Errorf("a refused key is written with a colon: %s", line)
		}
	}
}

func TestNoGeneratedPageIsUnlisted(t *testing.T) {
	pages, err := Pages(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	site := filepath.Join(repoRoot, "docs", "site")
	err = filepath.WalkDir(site, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".md") {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if !strings.Contains(string(b), Header) {
			return nil
		}
		rel, err := filepath.Rel(repoRoot, p)
		if err != nil {
			return err
		}
		if _, ok := pages[filepath.ToSlash(rel)]; !ok {
			t.Errorf("%s carries the generated header but Pages does not list it", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A reader who copies from a reference page has to know where the text goes or runs: every code block on
// the pages under docs/site/reference has a title (a place, a file name, "Usage" or "You should see").
func TestEveryCodeBlockOnTheReferenceHasATitle(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(repoRoot, "docs/site/reference/*.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"reference/config", "agents/reference", "agents/reference/config", "agents/reference/commands"} {
		more, err := filepath.Glob(filepath.Join(repoRoot, "docs/site", dir, "*.md"))
		if err != nil || len(more) == 0 {
			t.Fatalf("%s has no page: %v", dir, err)
		}
		files = append(files, more...)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		open := false
		for n, l := range strings.Split(string(data), "\n") {
			l = strings.TrimSpace(l)
			if !strings.HasPrefix(l, "```") {
				continue
			}
			if open {
				open = false
				continue
			}
			open = true
			if !strings.Contains(l, ` title="`) {
				t.Errorf("%s:%d: a code block with no title: %s", f, n+1, l)
			}
		}
	}
}
