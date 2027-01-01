package docgen

import (
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"
)

// texts is a descriptions file from pairs of key and complete entry.
func texts(kv ...string) map[string]Text {
	out := map[string]Text{}
	for i := 0; i+1 < len(kv); i += 2 {
		out[kv[i]] = Text{Full: kv[i+1]}
	}
	return out
}

// generatedPages is every generated page, or the test ends.
func generatedPages(t *testing.T) map[string]string {
	t.Helper()
	pages, err := Pages(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	return pages
}

// renderedPages is each generated page for people of the reference that has a complete one.
func renderedPages(t *testing.T, pages map[string]string) []string {
	t.Helper()
	var out []string
	for p := range pages {
		if strings.HasPrefix(p, peopleDir) {
			if _, ok := pages[agentsPage(p)]; !ok {
				t.Errorf("%s has no complete page %s", p, agentsPage(p))
				continue
			}
			out = append(out, p)
		}
	}
	slices.Sort(out)
	if len(out) < 14 {
		t.Fatalf("found only %d generated pages of the reference: %v", len(out), out)
	}
	return out
}

var notAWord = regexp.MustCompile(`[^A-Za-z0-9_]+`)

// plain is the words of s, so that a text compares equal however the page breaks its lines, escapes a pipe or writes
// the address of a link.
func plain(s string) string {
	s = mdLink.ReplaceAllString(s, "] ")
	s = strings.NewReplacer("<br><br>", " ", `\|`, "|").Replace(s)
	return " " + strings.ToLower(strings.TrimSpace(notAWord.ReplaceAllString(s, " "))) + " "
}

// Nothing that a source says may be in neither form of the page. The complete page has every complete entry, the page for
// people every short one, and both have what to do.
func TestNoFactIsInNeitherRender(t *testing.T) {
	pages := generatedPages(t)
	checked := 0
	on := func(page, key, text string) {
		t.Helper()
		if strings.TrimSpace(text) == "" {
			return
		}
		checked++
		if !strings.Contains(plain(pages[page]), plain(text)) {
			t.Errorf("%s does not say what the source says about %s: %.80q", page, key, text)
		}
	}
	both := func(page, key, text string) { on(page, key, text); on(agentsPage(page), key, text) }
	entries := func(page, file string) {
		t.Helper()
		desc, err := loadText(repoRoot, file)
		if err != nil {
			t.Fatal(err)
		}
		for k, d := range desc {
			switch {
			case k == descDescription:
				continue // the front matter
			case strings.HasPrefix(k, groupKey):
				both(page, k, d.Full)
				continue
			case page == decisionLogPage && d.Short == "" && !slices.Contains(dailyFields, k):
				// The page for people lists only the fields a person looks for.
			default:
				on(page, k, d.ForPeople())
			}
			on(agentsPage(page), k, d.Full)
			both(page, k, d.Do)
			both(page, k, d.Dont)
		}
	}
	for _, s := range Schemas() {
		entries(s.Page, s.Descriptions)
	}
	entries(reasonPage, reasonDesc)
	entries(decisionLogPage, decisionLogDesc)
	entries(helmChartPage, helmDescription)
	for _, r := range reportEvents {
		on(agentsPage(decisionLogPage), r[0], r[2])
		on(decisionLogPage, r[0], r[3])
	}

	ms, err := Metrics()
	if err != nil {
		t.Fatal(err)
	}
	short, err := loadText(repoRoot, metricsDesc)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		if !strings.HasPrefix(m.Name, "process_") {
			on(agentsPage(metricsPage), m.Name, m.Help)
			on(metricsPage, m.Name, short[m.Name].Full)
		}
	}

	rules, err := os.ReadFile(filepath.Join(repoRoot, "deploy/alerts/port49.rules.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	as, err := Alerts(rules)
	if err != nil {
		t.Fatal(err)
	}
	desc, err := loadText(repoRoot, alertsDesc)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range as {
		on(agentsPage(alertsPage), a.Name, a.Summary)
		on(alertsPage, a.Name, desc[a.Name].Short)
		both(alertsPage, a.Name, a.Expr)
		both(alertsPage, a.Name, desc[a.Name].Do)
		both(alertsPage, a.Name, desc[a.Name].Dont)
	}
	for k, d := range desc {
		on(alertsPage, k, d.Full)
	}

	cs, err := Commands(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		page := commandsPage(c.Binary)
		for _, s := range []string{c.Purpose, c.Usage, c.Notes, c.Example} {
			both(page, c.Name, s)
		}
		for _, f := range c.Flags {
			both(page, c.Name+" --"+f.Name, strings.TrimSuffix(strings.TrimSpace(f.Usage), "."))
		}
	}
	if checked < 2000 {
		t.Errorf("checked only %d texts: the scan is broken", checked)
	}
}

var pageAnchor = regexp.MustCompile(`<a id="([^"]+)"></a>|\{\s*#([A-Za-z0-9_.-]+)\s*\}`)

func anchorsOf(text string) []string {
	var out []string
	for _, m := range pageAnchor.FindAllStringSubmatch(text, -1) {
		out = append(out, m[1]+m[2])
	}
	return out
}

// An entry has the same anchor on both pages, so a link to one can be turned into a link to the other, and no page has
// an anchor twice.
func TestBothRendersHaveTheSameAnchors(t *testing.T) {
	pages := generatedPages(t)
	for _, p := range renderedPages(t, pages) {
		people, agents := anchorsOf(pages[p]), anchorsOf(pages[agentsPage(p)])
		for name, list := range map[string][]string{p: people, agentsPage(p): agents} {
			seen := map[string]bool{}
			for _, a := range list {
				if seen[a] {
					t.Errorf("%s has the anchor %q twice", name, a)
				}
				seen[a] = true
			}
		}
		for _, a := range people {
			// The complete alerts page has its families as plain headings, whose ids Markdown makes from the same words.
			if !slices.Contains(agents, a) && !isFamily(a) {
				t.Errorf("%s has no #%s, which the page for people has", agentsPage(p), a)
			}
		}
		for _, a := range agents {
			if !slices.Contains(people, a) {
				t.Errorf("%s has no #%s, which the complete page has", p, a)
			}
		}
	}
}

func isFamily(a string) bool {
	return slices.ContainsFunc(alertFamilyTitles, func(f [2]string) bool { return f[0] == a })
}

// The software, the alerts and docs/hooks/links.json lead people to these anchors, so each is on the page for people.
func TestWhatLeadsToTheReferenceArrivesOnThePageForPeople(t *testing.T) {
	pages := generatedPages(t)
	checked := 0
	has := func(from, page, anchor string) {
		t.Helper()
		checked++
		text, ok := pages[page]
		if !ok || !slices.Contains(anchorsOf(text), anchor) {
			t.Errorf("%s leads to %s#%s, which is not there", from, page, anchor)
		}
	}
	link := regexp.MustCompile(`"((?:reference/)[^"#]+)#([^"]+)"`)
	for _, m := range link.FindAllStringSubmatch(pages[LinksPath], -1) {
		has(LinksPath, "docs/site/"+m[1], m[2])
	}
	url := regexp.MustCompile(`https://blanketfish\.github\.io/port49/latest/(reference/[a-z0-9/-]+)/#([A-Za-z0-9_-]+)`)
	// These pages are written by hand.
	hand := []string{"docs/site/reference/log-lines", "docs/site/reference/requirements", "docs/site/reference/health-checks", "docs/site/reference/threat-model"}
	for _, dir := range []string{"deploy", "internal", "cmd", "clients", "packaging"} {
		err := filepath.WalkDir(filepath.Join(repoRoot, dir), func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !slices.Contains([]string{".go", ".yaml", ".md", ".py", ".tpl", ".txt"}, filepath.Ext(p)) ||
				strings.HasSuffix(p, "_test.go") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, m := range url.FindAllStringSubmatch(string(b), -1) {
				if !slices.Contains(hand, "docs/site/"+m[1]) {
					has(p, "docs/site/"+m[1]+".md", m[2])
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// Pages of the site link to these.
	for page, anchors := range map[string][]string{
		alertsPage:             {"keys-and-the-issuing-ca", "directory-and-password-sign-in", "inventory", "connections", "stores"},
		decisionLogPage:        {"tls_outcome", "accounting-at-least-once", "usernames-port49d-doesnt-know"},
		commandsPage("port49"): {"port49-revoke"},
	} {
		for _, a := range anchors {
			has("a page of the site", page, a)
		}
	}
	if checked < 400 {
		t.Errorf("checked only %d links: the scan is broken", checked)
	}
}

const (
	// maxShortWords is the most words of a short entry. A page for people is for looking up one thing.
	maxShortWords = 60
	// maxPeopleWords is the most words all generated pages for people may have together.
	maxPeopleWords = 40000
)

// seenWords is the words a reader sees: without link addresses, ids and the marks of a table.
func seenWords(text string) int {
	_, text, _ = strings.Cut(text, Header)
	text = pageAnchor.ReplaceAllString(mdLink.ReplaceAllString(text, "]"), "")
	n := 0
	for _, w := range strings.Fields(text) {
		if strings.ContainsFunc(w, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }) {
			n++
		}
	}
	return n
}

func TestAShortEntryIsShort(t *testing.T) {
	files := []string{reasonDesc, decisionLogDesc, helmDescription, alertsDesc, metricsDesc}
	for _, s := range Schemas() {
		files = append(files, s.Descriptions)
	}
	for _, f := range files {
		desc, err := loadText(repoRoot, f)
		if err != nil {
			t.Fatal(err)
		}
		for k, d := range desc {
			if strings.HasPrefix(k, "_") || (d.Short == "" && f == decisionLogDesc && !slices.Contains(dailyFields, k)) {
				continue
			}
			if n := words(d.ForPeople()); n > maxShortWords {
				t.Errorf("%s: %s has %d words for people, and the most is %d: give it a shorter `short`", f, k, n, maxShortWords)
			}
		}
	}
	total := 0
	pages := generatedPages(t)
	for _, p := range renderedPages(t, pages) {
		total += seenWords(pages[p])
	}
	if total > maxPeopleWords {
		t.Errorf("the generated pages for people have %d words, and the most is %d", total, maxPeopleWords)
	}
}

// A short entry is the complete one in fewer words. A name or a number that only the short one has is a slip, or a fact that
// is missing from the complete entry.
func TestAShortEntrySaysNothingThatTheCompleteOneDoesNot(t *testing.T) {
	code := regexp.MustCompile("`([^`]+)`")
	number := regexp.MustCompile(`\b[0-9][0-9:.]*[a-z%]*\b`)
	known := func(key string, full string) string {
		return full + " " + key + " " + strings.ReplaceAll(key, ".", " ")
	}
	files := []string{reasonDesc, decisionLogDesc, helmDescription}
	for _, s := range Schemas() {
		files = append(files, s.Descriptions)
	}
	checked := 0
	for _, f := range files {
		desc, err := loadText(repoRoot, f)
		if err != nil {
			t.Fatal(err)
		}
		for k, d := range desc {
			// "As `other.key`": the entry of a block that is written twice.
			if d.Short == "" || strings.HasPrefix(k, "_") || strings.HasPrefix(d.Short, "As [`") {
				continue
			}
			short := mdLink.ReplaceAllString(d.Short, "]")
			full := known(k, d.Full)
			for _, m := range append(code.FindAllStringSubmatch(short, -1), number.FindAllStringSubmatch(short, -1)...) {
				w := m[len(m)-1]
				checked++
				if !strings.Contains(full, w) && !slices.Contains(shortOnly[k], w) {
					t.Errorf("%s: the short entry of %s names %q, which the complete one does not", f, k, w)
				}
			}
		}
	}
	if checked < 300 {
		t.Errorf("checked only %d names: the scan is broken", checked)
	}
}

// shortOnly are names that only a short entry has: an example, or a pointer to where the reader goes on.
var shortOnly = map[string][]string{
	"principal":      {"user:alice@example.com"},
	"events.blob":    {"port49 policy replay"},
	"metrics_listen": {"/metrics"},
	"tls_listener.certificate_status.crls.[].name": {"corp_ca"},
	"policy_watch_interval":                        {"mv"},
	"broker.identity.workloads.[].client_ca_file":  {"humans"},
	"platforms.<name>.inert_attributes":            {"{device}"},
	"roles.[].privilege":                           {"privilege_levels"},
	"scopes.[].match":                              {"site: ams1"},
	"touch_key":                                    {"port49 hwkey setup"},
}

// Every example under a group's heading is one the loader's own decoder takes.
func TestTheExamplesOfAGroupDecode(t *testing.T) {
	block := regexp.MustCompile("(?s)```yaml title=\"([^\"]+)\"\n(.*?)```")
	byFile := map[string]Schema{}
	for _, s := range Schemas() {
		byFile[s.File] = s
	}
	checked := 0
	for _, s := range Schemas() {
		desc, err := LoadDescriptions(repoRoot, s)
		if err != nil {
			t.Fatal(err)
		}
		groups := map[string]bool{}
		for _, k := range Entries(s) {
			groups[groupOf(k.Path)] = true
		}
		for g := range groups {
			if desc[groupKey+g].Full == "" {
				t.Errorf("%s: the group %q has no text: say what it is for (%s%s)", s.Descriptions, g, groupKey, g)
			}
		}
		for k, d := range desc {
			if !strings.HasPrefix(k, groupKey) {
				continue
			}
			for _, m := range block.FindAllStringSubmatch(d.Full, -1) {
				checked++
				if err := byFile[m[1]].Decode([]byte(m[2])); err != nil {
					t.Errorf("%s %s: the example does not decode as %s: %v", s.Descriptions, k, m[1], err)
				}
			}
		}
	}
	if checked < 25 {
		t.Errorf("checked only %d examples", checked)
	}
}

func TestDefaultsAreReadFromTheCompleteEntry(t *testing.T) {
	for full, want := range map[string]string{
		"How long. Default `10s`; `1s` to `30s`. Needs a restart.":       "`10s`",
		"New ones. Default `336h` (14 days); `0s` turns it off.":         "`336h`",
		"What to do: `refuse` (default) refuses, `allow` accepts.":       "`refuse`",
		"The certificate. Required. Read once, at start.":                "required",
		"Set it. Required when `x` is present.":                          "",
		"Set it. Required, with `y`, for a weak kind.":                   "",
		"Who may read. Default: `cn:port49d` and `cn:port49-broker`. A.": "",
	} {
		if got := defaultOf(Text{Full: full}); got != want {
			t.Errorf("defaultOf(%q) = %q, want %q", full, got, want)
		}
	}
	if got := defaultOf(Text{Full: "Default `1`.", Default: "`2`"}); got != "`2`" {
		t.Errorf("an explicit default is not used: %q", got)
	}
}

// Every link of a page for people still leads to the same place from its complete page, or to that page's complete one.
func TestRelocateKeepsEachLinksTarget(t *testing.T) {
	hasFull := func(p string) bool { return p == "docs/site/reference/alerts.md" }
	got := relocate("[a](../../install/tls.md#x) [b](../alerts.md#y) [c](#z) [d](https://e.example/f.md) [g](port49d.md)",
		"docs/site/reference/config/port49d.md", hasFull)
	want := "[a](../../../install/tls.md#x) [b](../alerts.md#y) [c](#z) [d](https://e.example/f.md) [g](../../../reference/config/port49d.md)"
	if got != want {
		t.Errorf("relocate =\n%s\nwant\n%s", got, want)
	}
	for _, p := range []string{alertsPage, port49dPage} {
		if path.Join(path.Dir(p), fullLink(p)) != agentsPage(p) {
			t.Errorf("fullLink(%s) = %s", p, fullLink(p))
		}
	}
}

// The complete pages are for agents: llms.txt lists them and the menu does not.
func TestTheCompletePagesAreInLLMsTxtAndNotInTheMenu(t *testing.T) {
	pages := generatedPages(t)
	mk, err := os.ReadFile(filepath.Join(repoRoot, "mkdocs.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(mk), "agents/reference/") {
		t.Error("the menu shows a page of agents/reference")
	}
	for _, p := range renderedPages(t, pages) {
		url := "/latest/" + strings.TrimSuffix(strings.TrimPrefix(agentsPage(p), "docs/site/"), ".md") + "/)"
		if !strings.Contains(pages[llmsPage], url) {
			t.Errorf("llms.txt does not list %s", url)
		}
	}
}

func TestTheDailyFieldsAreFields(t *testing.T) {
	for _, f := range dailyFields {
		if !slices.ContainsFunc(RecordFields(), func(r Field) bool { return r.Path == f }) {
			t.Errorf("%s is no field of the record", f)
		}
	}
}

// The command under "Find a record" prints a refusal and nothing else.
func TestThePagesFindCommandFindsARefusal(t *testing.T) {
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("no jq")
	}
	cmd := exec.Command("sh", "-c", findARecord)
	cmd.Stdin = strings.NewReader("port49d: ready\n" +
		`{"ts":"T1","event":"redeem","verdict":"deny","reason":"token_spent","device":{"name":"leaf1"},"session":{"username":"alice"}}` + "\n" +
		`{"ts":"T2","event":"redeem","verdict":"permit","reason":"token_redeemed","device":{"name":"leaf1"}}` + "\n" +
		`{"ts":"T3","event":"redeem","verdict":"deny","reason":"token_spent","device":{"name":"leaf2"}}` + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil || string(out) != "T1\tredeem\talice\ttoken_spent\n" {
		t.Errorf("got %q, %v", out, err)
	}
}

// The alerts send people to "Find a record" on both pages. Its second command prints the records of one event and nothing else.
func TestBothDecisionLogPagesSayHowToFindAnEvent(t *testing.T) {
	pages, err := Pages(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, page := range []string{decisionLogPage, agentsPage(decisionLogPage)} {
		if n := strings.Count(pages[page], "\n## Find a record\n"); n != 1 || !strings.Contains(pages[page], findAnEvent) {
			t.Errorf("%s has the section \"Find a record\" %d times, or lacks its second command", page, n)
		}
	}
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("no jq")
	}
	want := `{"event":"inventory_change","change":{"kind":"address_moved"}}` + "\n"
	cmd := exec.Command("sh", "-c", findAnEvent)
	cmd.Stdin = strings.NewReader("port49d: ready\n" + want + `{"event":"redeem","verdict":"deny"}` + "\n")
	if out, err := cmd.CombinedOutput(); err != nil || string(out) != want {
		t.Errorf("got %q, %v", out, err)
	}
}
