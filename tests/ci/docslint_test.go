package ci

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/internal/docgen"
	"github.com/blanketfish/port49/internal/port49d"
	"github.com/blanketfish/port49/tests/alerts"
)

const repoRoot = "../.."

// A finding names the file, the line and the rule, never the text it matched: a failure of the lint
// must not print a secret.
func report(t *testing.T, fs []Finding) {
	t.Helper()
	for _, f := range fs {
		t.Errorf("%s:%d: %s", f.File, f.Line, f.Rule)
	}
}

// fixture reads testdata/docslint/<name>.md. A fixture never holds a real-looking secret (the
// pre-commit gitleaks hook would stop the commit), so it spells one as {{a|b}} and the test joins the
// halves at run time.
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "docslint", name+".md"))
	if err != nil {
		t.Fatal(err)
	}
	join := regexp.MustCompile(`\{\{([^|{}]*)\|([^{}]*)\}\}`)
	return join.ReplaceAll(b, []byte("${1}${2}"))
}

func TestEachLintRuleCatchesItsFixture(t *testing.T) {
	rules := []string{"token_shaped", "jwt", "pem_block", "totp_seed", "long_hex", "home_path", "lab_host",
		"session_link", "device_secret", "removed_name"}
	for _, rule := range rules {
		fs := LintText(rule+".md", fixture(t, rule))
		if len(fs) != 1 || fs[0].Rule != rule {
			t.Errorf("%s fixture: got %d findings %v, want exactly one %s", rule, len(fs), fs, rule)
		}
	}
	report(t, LintText("clean.md", fixture(t, "clean")))
}

// A results note's path carries a host name past the lint only when the note exists in the repository.
func TestLabResultPathExemptionNeedsTheNoteToExist(t *testing.T) {
	existing := "see tests/lab/results/load-beehive-ram.md."
	if fs := LintText("a.md", []byte(existing)); len(fs) != 0 {
		t.Errorf("a path to an existing note: got findings %v", fs)
	}
	// A ".." segment can reach an existing file from a path that is not a results note's.
	climbing := "see tests/lab/results/../results/load-beehive-ram.md."
	if fs := LintText("a.md", []byte(climbing)); len(fs) != 1 || fs[0].Rule != "lab_host" {
		t.Errorf("a path with a .. segment: got %v, want one lab_host", fs)
	}
	invented := "see tests/lab/results/load-beehive-invented.md."
	if fs := LintText("a.md", []byte(invented)); len(fs) != 1 || fs[0].Rule != "lab_host" {
		t.Errorf("a path to a note that does not exist: got %v, want one lab_host", fs)
	}
}

// A results note's file name is a file name, not a host, wherever it is written: as a path, as the text of a
// link to the note (the lab register page lists notes so), or as the bare text the built-site lint reads
// once the tags are gone. Only a note that exists carries the exemption, and only the name does.
func TestAnExistingNotesFileNameCarriesAHostNamePastTheLint(t *testing.T) {
	const url = "https://github.com/blanketfish/port49/blob/main/tests/lab/results/"
	for name, text := range map[string]string{
		"a link":         "[load-beehive-ram.md](" + url + "load-beehive-ram.md)",
		"an anchor":      `<a href="` + url + `load-beehive-ram.md">load-beehive-ram.md</a>`,
		"the bare name":  "Results notes: load-beehive-ram.md, load-beehive.md.",
		"the bare name2": "Results notes: L62-ser8.md",
	} {
		if fs := LintText("a.md", []byte(text)); len(fs) != 0 {
			t.Errorf("%s: got %v", name, fs)
		}
	}
	for name, text := range map[string]string{
		"a note that does not exist": "[load-beehive-invented.md](" + url + "load-beehive-invented.md)",
		"text with more than a name": "[the beehive load-beehive-ram.md](" + url + "load-beehive-ram.md)",
		"a name with a host in it":   "see the beehive-ram.md file",
	} {
		if fs := LintText("a.md", []byte(text)); len(fs) == 0 || fs[0].Rule != "lab_host" {
			t.Errorf("%s: got %v, want lab_host", name, fs)
		}
	}
}

func TestThePagesPassTheLint(t *testing.T) {
	pages, err := DocSources(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) == 0 {
		t.Fatal("no page sources found")
	}
	for _, name := range sortedKeys(pages) {
		report(t, LintText(name, pages[name]))
	}
}

func TestTheBuiltSitePassesTheLint(t *testing.T) {
	dir := builtSiteDir(t)
	site, err := BuiltSite(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(site) == 0 {
		t.Fatalf("no *.html under %s", dir)
	}
	for _, name := range sortedKeys(site) {
		report(t, LintText(name, site[name]))
	}
}

// BuiltSite strips the tags and unescapes the entities, so a snippet the build expanded is read as a
// reader sees it.
func TestBuiltSiteStripsTagsAndEntities(t *testing.T) {
	dir := t.TempDir()
	html := `<html><head><script>var secret_env = 1</script></head><body><p>a<span>b</span> &lt;c&gt; &amp; d</p></body></html>`
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte(html), 0o644); err != nil {
		t.Fatal(err)
	}
	site, err := BuiltSite(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := string(site["index.html"])
	if want := "ab <c> & d\u00b6"; got != want {
		t.Errorf("BuiltSite = %q, want %q", got, want)
	}
}

// The lint's device_secret rule is every [[rules]] regex in .gitleaks.toml, read at run time: a rule
// added to the file is in the lint at once, and one that Go's regexp cannot compile is a failure here,
// not a silent gap.
func TestTheLintMirrorsGitleaks(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot, ".gitleaks.toml"))
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	inRules := false
	for _, line := range strings.Split(string(b), "\n") {
		switch {
		case strings.HasPrefix(line, "[["):
			inRules = strings.TrimSpace(line) == "[[rules]]"
		case inRules && strings.HasPrefix(line, "id = "):
			ids = append(ids, strings.Trim(strings.TrimPrefix(line, "id = "), `" `))
		}
	}
	rules, err := GitleaksRules()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rules {
		got = append(got, r.ID)
		if r.Re == nil {
			t.Errorf("rule %s has no compiled regex", r.ID)
		}
	}
	sort.Strings(ids)
	sort.Strings(got)
	if len(ids) < 2 || strings.Join(ids, ",") != strings.Join(got, ",") {
		t.Errorf(".gitleaks.toml has rules %v, the lint has %v", ids, got)
	}
}

// The docs' name for the key that a device and port49d share is also how a line with a key begins. The words that may follow it are
// listed in .gitleaks.toml. A value after it, and a device's own key lines, must still be found.
func TestTheNameTACACSKeyHidesNoKey(t *testing.T) {
	b := make([]byte, 9)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	name, line := "TACACS+ "+"key", "tacacs-server "+"key" // joined here, or the pre-commit hook takes this file for a config
	value := "Zq" + base64.RawURLEncoding.EncodeToString(b)
	fires := func(text string) bool {
		return slices.ContainsFunc(LintText("p.md", []byte(text)), func(f Finding) bool { return f.Rule == "device_secret" })
	}
	for _, text := range []string{
		"tacacs-server host 192.0.2.10 key " + value, line + " " + value,
		"The " + name + " " + value, "The " + name + " " + value + " that", name + " 7 " + value, name + " 0 " + value,
		line + " 7 " + value, " key 0 " + value,
		name + " that" + value, name + " " + value + "from", line + " that",
	} {
		if !fires(text + "\n") {
			t.Errorf("not found: %s", strings.ReplaceAll(text, value, "<value>"))
		}
	}
	for _, text := range []string{"A " + name + " that no other device has.", "Read the " + name + " from its file."} {
		if fires(text + "\n") {
			t.Errorf("a sentence of the docs is taken for a key: %s", text)
		}
	}
}

// metricName is a port49_ word; one followed by "-" is a compose volume (port49_port49d-keys).
var metricName = regexp.MustCompile(`\bport49_[a-z0-9_]+`)

func TestEveryMetricTheDocsNameIsRegistered(t *testing.T) {
	names, err := alerts.RegisteredNames()
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	for _, n := range names {
		known[n] = true
	}
	raw, err := os.ReadFile(filepath.Join(repoRoot, "deploy", "alerts", "port49.rules.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var rules struct {
		Groups []struct {
			Rules []struct {
				Alert string `yaml:"alert"`
			} `yaml:"rules"`
		} `yaml:"groups"`
	}
	if err := yaml.Unmarshal(raw, &rules); err != nil {
		t.Fatal(err)
	}
	for _, g := range rules.Groups {
		for _, r := range g.Rules {
			if r.Alert != "" {
				known[r.Alert] = true
			}
		}
	}
	// The two etcd role names `port49d store-roles` prints. They are not metrics, but the install page shows
	// that output as it is.
	known["port49_daemon"], known["port49_broker"] = true, true
	known["port49_admins"] = true // the example subject of the admin pages
	if len(known) < 10 {
		t.Fatalf("only %d registered names: the list is broken", len(known))
	}
	pages, err := DocSources(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range sortedKeys(pages) {
		text := string(pages[name])
		for _, m := range metricName.FindAllStringIndex(text, -1) {
			if m[1] < len(text) && text[m[1]] == '-' {
				continue
			}
			if !metricKnown(known, strings.TrimRight(text[m[0]:m[1]], "_")) {
				report(t, []Finding{{File: name, Line: 1 + strings.Count(text[:m[0]], "\n"), Rule: "unknown_metric"}})
			}
		}
	}
}

func metricKnown(known map[string]bool, n string) bool {
	if known[n] || known[n+"_total"] {
		return true
	}
	for _, suffix := range []string{"_bucket", "_sum", "_count", "_total"} {
		if base, ok := strings.CutSuffix(n, suffix); ok && (known[base] || known[base+"_total"]) {
			return true
		}
	}
	return false
}

// dispatch is what port49 accepts: its first words, and for each that needs one, the second words.
type dispatch struct {
	top map[string]bool
	sub map[string]map[string]bool
}

// tableKeys is the keys of the map called name in dir's main.go: the table its commands run from.
func tableKeys(t *testing.T, dir, name string) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(repoRoot, dir, "main.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	ast.Inspect(f, func(n ast.Node) bool {
		v, ok := n.(*ast.ValueSpec)
		if !ok || v.Names[0].Name != name || len(v.Values) != 1 {
			return true
		}
		table, ok := v.Values[0].(*ast.CompositeLit)
		if !ok {
			return true
		}
		for _, e := range table.Elts {
			if kv, ok := e.(*ast.KeyValueExpr); ok {
				if s, ok := strLit(kv.Key); ok {
					keys = append(keys, s)
				}
			}
		}
		return false
	})
	if len(keys) == 0 {
		t.Fatalf("no table %s in %s/main.go: the scan is broken", name, dir)
	}
	return keys
}

func strLit(e ast.Expr) (string, bool) {
	l, ok := e.(*ast.BasicLit)
	if !ok || l.Kind != token.STRING {
		return "", false
	}
	return strings.Trim(l.Value, "\"`"), true
}

func portDispatch(t *testing.T) dispatch {
	t.Helper()
	d := dispatch{top: map[string]bool{}, sub: map[string]map[string]bool{}}
	for _, name := range tableKeys(t, "cmd/port49", "commands") {
		top, sub, two := strings.Cut(name, " ")
		d.top[top] = true
		if two {
			if d.sub[top] == nil {
				d.sub[top] = map[string]bool{}
			}
			d.sub[top][sub] = true
		}
	}
	if len(d.top) < 10 {
		t.Fatalf("found %d top-level port49 commands: the scan is broken", len(d.top))
	}
	return d
}

func inventoryDispatch(t *testing.T) map[string]bool {
	t.Helper()
	return set(tableKeys(t, "cmd/port49-inventory", "subcommands"))
}

var (
	binaries = map[string]bool{"port49": true, "port49d": true, "port49-broker": true, "port49-inventory": true}
	wordRe   = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	spanRe   = regexp.MustCompile("`([^`\n]+)`")
	shellLng = map[string]bool{"": true, "sh": true, "bash": true, "shell": true, "console": true, "zsh": true, "session": true}
)

// commandRefs is every command a page names, as the binary and up to two words: each `<binary> <word>
// [<word>]` code span, and each line that starts a fenced shell block (after a "$ " or "sudo ") and is
// not the continuation of the line before.
func commandRefs(text string) []struct {
	line   int
	fields []string
} {
	var refs []struct {
		line   int
		fields []string
	}
	add := func(n int, s string) {
		f := strings.Fields(s)
		if len(f) > 0 && binaries[f[0]] {
			refs = append(refs, struct {
				line   int
				fields []string
			}{n, f})
		}
	}
	inFence, shell, cont := false, false, false
	for i, line := range strings.Split(text, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "```") {
			if inFence {
				inFence = false
			} else {
				inFence = true
				lang, _, _ := strings.Cut(strings.TrimLeft(trim, "`"), " ")
				shell = shellLng[strings.ToLower(lang)]
			}
			cont = false
			continue
		}
		if inFence {
			if shell && !cont && !strings.HasPrefix(trim, "#") {
				s := strings.TrimPrefix(strings.TrimPrefix(trim, "$ "), "sudo ")
				add(i+1, s)
			}
			cont = strings.HasSuffix(trim, `\`)
			continue
		}
		for _, m := range spanRe.FindAllStringSubmatch(line, -1) {
			add(i+1, m[1])
		}
	}
	return refs
}

func TestEveryCommandTheDocsNameExists(t *testing.T) {
	port := portDispatch(t)
	inv := inventoryDispatch(t)
	daemon, broker := set(port49d.DaemonSubcommands()), set(port49d.BrokerSubcommands())
	pages, err := DocSources(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range sortedKeys(pages) {
		for _, ref := range commandRefs(string(pages[name])) {
			bin, f := ref.fields[0], ref.fields[1:]
			if len(f) == 0 || !wordRe.MatchString(f[0]) {
				continue
			}
			ok := true
			switch bin {
			case "port49":
				ok = port.top[f[0]]
				if ok && port.sub[f[0]] != nil && len(f) > 1 && wordRe.MatchString(f[1]) {
					ok = port.sub[f[0]][f[1]]
				}
			case "port49d":
				ok = daemon[f[0]]
			case "port49-broker":
				ok = broker[f[0]]
			case "port49-inventory":
				ok = inv[f[0]]
			}
			if !ok {
				report(t, []Finding{{File: name, Line: ref.line, Rule: "unknown_command"}})
			}
		}
	}
}

// The scan has to find the commands it is meant to find, or a broken scan would pass every page.
func TestTheCommandScanReadsTheDispatch(t *testing.T) {
	port := portDispatch(t)
	for top, sub := range map[string]string{"policy": "test", "platform": "list", "devices": "check-config",
		"access": "review", "grants": "remove", "keys": "status", "hwkey": "setup", "inventory": "sync", "directory": "forget"} {
		if !port.top[top] || !port.sub[top][sub] {
			t.Errorf("the scan does not find port49 %s %s", top, sub)
		}
	}
	for _, bad := range []string{"trust", "start", "store"} {
		if port.top[bad] {
			t.Errorf("the scan finds port49 %s", bad)
		}
	}
	// These two run on the broker host: the CLI has no such command, and the scan must not accept one.
	for _, sub := range []string{"init-enrollments", "export"} {
		if port.sub["directory"][sub] {
			t.Errorf("the scan accepts port49 directory %s, which the CLI refuses", sub)
		}
	}
	if port.sub["policy"]["lint"] {
		t.Error("the scan finds port49 policy lint")
	}
	text := "Run `port49 policy test` or\n```sh\n$ port49d keys-diagnose \\\n  port49d nope\nport49-broker forget-issuing-ca --x\n```\n"
	got := fmt.Sprint(commandRefs(text))
	want := "[{1 [port49 policy test]} {3 [port49d keys-diagnose \\]} {5 [port49-broker forget-issuing-ca --x]}]"
	if got != want {
		t.Errorf("commandRefs = %s, want %s", got, want)
	}
}

func set(names []string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return m
}

var repoLink = regexp.MustCompile("https://github\\.com/blanketfish/port49/(?:blob|tree)/main/([^\\s)\"'<>#?`\\]]+)")

func TestRepoLinksNameTrackedFiles(t *testing.T) {
	cmd := exec.Command("git", "ls-files", "-z")
	cmd.Dir = repoRoot
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	tracked := map[string]bool{}
	dirs := map[string]bool{}
	for _, f := range strings.Split(string(out), "\x00") {
		if f == "" {
			continue
		}
		tracked[f] = true
		for d := filepath.Dir(f); d != "."; d = filepath.Dir(d) {
			dirs[d] = true
		}
	}
	pages, err := DocSources(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range sortedKeys(pages) {
		text := string(pages[name])
		for _, m := range repoLink.FindAllStringSubmatchIndex(text, -1) {
			p := strings.TrimRight(text[m[2]:m[3]], ".,;:")
			if !tracked[p] && !dirs[strings.TrimSuffix(p, "/")] {
				report(t, []Finding{{File: name, Line: 1 + strings.Count(text[:m[0]], "\n"), Rule: "dead_repo_link"}})
			}
		}
	}
}

func sortedKeys(m map[string][]byte) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// A configuration example on a page is a fenced yaml block titled with the file it is for:
//
//	```yaml title="/etc/port49/port49d.yaml"
//
// The test below decodes each one with that file's own loader, so a page cannot show a key the
// loader refuses.
var exampleFence = regexp.MustCompile("^(\\s*)```ya?ml\\s+title=\"([^\"]+)\"")

type configExample struct {
	File string
	Line int
	Body []byte
}

func configExamples(text string) []configExample {
	var out []configExample
	var cur *configExample
	var indent string
	var body []string
	for i, line := range strings.Split(text, "\n") {
		switch {
		case cur == nil:
			// A .yml title names a file that is not port49 configuration, such as an Ansible play.
			if m := exampleFence.FindStringSubmatch(line); m != nil && !strings.HasSuffix(m[2], ".yml") {
				cur, indent, body = &configExample{File: path.Base(m[2]), Line: i + 1}, m[1], nil
			}
		case strings.TrimSpace(line) == "```":
			cur.Body = []byte(strings.Join(body, "\n") + "\n")
			out = append(out, *cur)
			cur = nil
		default:
			body = append(body, strings.TrimPrefix(line, indent))
		}
	}
	return out
}

func decodeExample(ex configExample) error {
	for _, s := range docgen.Schemas() {
		if s.File == ex.File {
			return s.Decode(ex.Body)
		}
	}
	return fmt.Errorf("%s is not a file with a schema; the title is one of the six config file names", ex.File)
}

func TestTheExampleScannerFindsTitledBlocks(t *testing.T) {
	text := "text\n```yaml title=\"policy.yaml\"\nscopes: []\n```\n\n!!! note\n    ```yaml title=\"config.yaml\"\n    broker: b\n    ```\n```yaml\nplain: 1\n```\n"
	got := configExamples(text)
	if len(got) != 2 || got[0].File != "policy.yaml" || got[0].Line != 2 || string(got[0].Body) != "scopes: []\n" ||
		got[1].File != "config.yaml" || string(got[1].Body) != "broker: b\n" {
		t.Fatalf("configExamples = %+v", got)
	}
	if err := decodeExample(configExample{File: "policy.yaml", Body: []byte("not_a_key: 1\n")}); err == nil {
		t.Error("an example with an unknown key decoded")
	}
	if err := decodeExample(configExample{File: "other.yaml"}); err == nil {
		t.Error("an example titled with no schema decoded")
	}
}

// The titles port49d.yaml and port49-broker.yaml are two files of one schema, told apart by the role
// each is read under. These fixtures go through decodeExample, so they prove Schemas wires each title
// to its own role's decode, not only that the decodes refuse.
func TestTheConfigExamplesAreHeldToTheirFilesRole(t *testing.T) {
	for _, tc := range []struct {
		file, body string
		ok         bool
	}{
		// Split, so the repository's scan for a config that still sets the removed key (adminsocket_test.go)
		// does not read the fixture as one.
		{"port49d.yaml", "admin_" + "socket: /run/x\n", false},
		{"port49-broker.yaml", "admin_" + "socket: /run/x\n", false},
		{"port49-broker.yaml", "listen: \":49\"\n", false},
		{"port49d.yaml", "broker:\n  state_dir: /x\n", false},
		{"port49d.yaml", "tls_listener:\n", false},
		{"port49-broker.yaml", "tls_listener:\n", false},
		{"port49d.yaml", "listen: \":49\"\n", true},
		{"port49-broker.yaml", "broker:\n  state_dir: /x\n", true},
	} {
		err := decodeExample(configExample{File: tc.file, Body: []byte(tc.body)})
		switch {
		case tc.ok && err != nil:
			t.Errorf("%s: %q was refused: %v", tc.file, tc.body, err)
		case !tc.ok && err == nil:
			t.Errorf("%s: %q was accepted", tc.file, tc.body)
		}
	}
}

// notPort49Config are files an example may be titled with that are not one of port49's config files, so
// there is no loader to decode them with: the Helm chart's values, Prometheus's own config, a Compose file and entries of the ExternalSecret examples.
var notPort49Config = map[string]bool{"values.yaml": true, "prometheus.yml": true, "compose.override.yaml": true,
	"external-secret.yaml": true, "external-secret-install.yaml": true, "external-secret-inventory.yaml": true}

func TestEveryConfigExampleDecodes(t *testing.T) {
	pages, err := DocSources(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range sortedKeys(pages) {
		for _, ex := range configExamples(string(pages[name])) {
			// an include of a shipped file, which its own tests decode
			if notPort49Config[ex.File] || strings.HasPrefix(string(ex.Body), "--8<--") {
				continue
			}
			if err := decodeExample(ex); err != nil {
				t.Errorf("%s:%d: the %s example does not decode: %v", name, ex.Line, ex.File, err)
			}
		}
	}
}
