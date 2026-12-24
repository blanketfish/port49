package docgen

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fakeReadme = `# Rules

<!-- --8<-- [start:intro] -->
Intro text.
<!-- --8<-- [end:intro] -->

## The rules

Each rule is a statement. **Edit in the safe direction.** Preamble end.

| Statement | Alert | Severity | for | Why this threshold |
|---|---|---|---|---|
| a statement | ` + "`first_alert`" + ` | page | 2m | Because of two minutes. With a ` + "`x{a=~\"b|c\"}`" + ` pipe. |
| second statement | ` + "`second_alert`" + ` | ticket | none | Because. |

## Notes

**A restart is not evidence.** Read the decision log.
`

// alertTexts is an entry for each name, all in the family stores.
func alertTexts(names ...string) map[string]Text {
	out := map[string]Text{}
	for _, n := range names {
		out[n] = Text{Family: "stores", Short: "Means " + n + ".", Do: "Fix " + n + ".", Dont: "Restart it."}
	}
	return out
}

func TestAlertsPageHasOneAnchoredSectionPerRuleInOrder(t *testing.T) {
	as := []Alert{
		{Name: "first_alert", Severity: "page", For: "2m", Expr: "up == 0", Summary: "First is down."},
		{Name: "second_alert", Severity: "ticket", Expr: "x > 1", Summary: "Second."},
	}
	r, err := AlertsPage(as, []byte(fakeReadme), alertTexts("first_alert", "second_alert"))
	if err != nil {
		t.Fatal(err)
	}
	page := r.Agents
	i, j := strings.Index(page, "### first_alert {#first_alert}"), strings.Index(page, "### second_alert {#second_alert}")
	if i < 0 || j < i {
		t.Fatalf("sections missing or out of order (%d, %d):\n%s", i, j, page)
	}
	for _, want := range []string{Header, "Intro text.", "```promql title=\"expr in port49.rules.yaml\"\nup == 0\n```", "First is down.", "Because of two minutes.",
		"**Severity:** page", "**For:** 2m", "**For:** none", `x{a=~"b|c"}`,
		"**Why this threshold:** Because of two minutes.",
		"**Edit in the safe direction.** Preamble end.", "## Notes", "**A restart is not evidence.** Read the decision log."} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q:\n%s", want, page)
		}
	}
	if strings.Contains(page, "start:intro") || strings.Contains(page, "what to do") || strings.Contains(page, "What it answers") {
		t.Errorf("the page carries a marker or promises an action the README does not give:\n%s", page)
	}
}

// The person who is paged lands on the entry: what it means and what to do come first, and the expression last.
func TestAnAlertStartsWithWhatToDoAndEndsWithItsExpression(t *testing.T) {
	as := []Alert{{Name: "first_alert", Severity: "page", For: "2m", Expr: "up == 0", Summary: "First is down."}}
	r, err := AlertsPage(as, []byte(fakeReadme), alertTexts("first_alert"))
	if err != nil {
		t.Fatal(err)
	}
	inOrder := func(name, page string, want ...string) {
		_, entry, ok := strings.Cut(page, "### first_alert {#first_alert}")
		if !ok {
			t.Fatalf("%s: no entry", name)
		}
		at := 0
		for _, w := range want {
			i := strings.Index(entry[at:], w)
			if i < 0 {
				t.Fatalf("%s: %q is not there or not in its place:\n%s", name, w, entry)
			}
			at += i + len(w)
		}
	}
	inOrder("people", r.People, "**page**, after 2m. Means first_alert.", "**Do:** Fix first_alert.", "**Don't:** restart it.", "```promql", "up == 0")
	inOrder("agents", r.Agents, "First is down.", "**Do:** Fix first_alert.", "**Don't:** restart it.", "**Why this threshold:** Because of two minutes.",
		"```promql", "up == 0")
}

// The table of families is on the complete page, and it is written from the entries.
func TestTheTableOfFamiliesHoldsEachAlertOnce(t *testing.T) {
	desc := alertTexts("first_alert")
	r, err := AlertsPage([]Alert{{Name: "first_alert"}}, []byte(fakeReadme), desc)
	if err != nil {
		t.Fatal(err)
	}
	if want := `--8<-- "` + alertFamilies + `"`; !strings.Contains(r.Agents, want) {
		t.Errorf("the complete page does not include the table of families, %q", want)
	}
	pages, err := Pages(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := os.ReadFile(filepath.Join(repoRoot, "deploy/alerts/port49.rules.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	as, err := Alerts(rules)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range as {
		if n := strings.Count(pages[alertFamilies], "(#"+a.Name+")"); n != 1 {
			t.Errorf("the table of families has %s %d times", a.Name, n)
		}
	}
}

func TestAlertsPageNamesARuleWithNoEntryAndAnEntryWithNoRule(t *testing.T) {
	desc := alertTexts("first_alert", "gone_alert")
	desc["second_alert"] = Text{Family: "nowhere", Short: "s", Do: "d"}
	_, err := AlertsPage([]Alert{{Name: "first_alert"}, {Name: "second_alert"}, {Name: "third_alert"}}, []byte(fakeReadme), desc)
	if err == nil {
		t.Fatal("accepted")
	}
	for _, want := range []string{"no rule for description gone_alert", `"nowhere"`, "does not say what third_alert means"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want %q", err, want)
		}
	}
}

// The guidance the README holds outside the table (its text above the table and its Notes) reaches the page
// whole, so an edit to the README cannot drop it.
func TestAlertsPageCarriesTheReadmesGuidance(t *testing.T) {
	readme, err := os.ReadFile(filepath.Join(repoRoot, "deploy/alerts/README.md"))
	if err != nil {
		t.Fatal(err)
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
	r, err := AlertsPage(as, readme, desc)
	if err != nil {
		t.Fatal(err)
	}
	page := r.Agents
	text := string(readme)
	pre := text[strings.Index(text, "## The rules")+len("## The rules") : strings.Index(text, "\n| Statement")]
	notes := text[strings.Index(text, "## Notes")+len("## Notes"):]
	// A long paragraph is cut after a sentence on the page, so compare the words and not the line breaks.
	flat := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	for _, want := range []string{pre, notes} {
		if want = flat(want); !strings.Contains(flat(page), want) {
			t.Errorf("the page lacks the README text %.60q...", want)
		}
	}
	for _, want := range []string{"A lower setting can silence its alert", "A key retirement alert that stops after a restart proves nothing"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
}

func TestAlertsPageNeedsTheGuidanceSections(t *testing.T) {
	for _, readme := range []string{
		strings.Replace(fakeReadme, "## Notes", "## Other", 1),
		strings.Replace(fakeReadme, "## The rules", "## Rules", 1),
	} {
		if _, err := AlertsPage([]Alert{{Name: "first_alert"}}, []byte(readme), alertTexts("first_alert")); err == nil {
			t.Error("a README without its Notes or rules heading was accepted")
		}
	}
}

func TestAlertsPageNamesARuleWithNoReadmeRow(t *testing.T) {
	as := []Alert{{Name: "first_alert"}, {Name: "orphan_alert"}}
	_, err := AlertsPage(as, []byte(fakeReadme), alertTexts("first_alert", "orphan_alert"))
	if err == nil || !strings.Contains(err.Error(), "orphan_alert") || strings.Contains(err.Error(), "first_alert") {
		t.Errorf("err = %v, want one naming only orphan_alert", err)
	}
}

func TestAlertsPageNeedsTheIntroMarkers(t *testing.T) {
	if _, err := AlertsPage([]Alert{{Name: "first_alert"}}, []byte("| s | `first_alert` | page | 1m | why |\n"), alertTexts("first_alert")); err == nil {
		t.Error("a README with no intro section was accepted")
	}
}

func TestAlertsPageIsCurrent(t *testing.T) {
	pages, err := Pages(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := pages[alertsPage]
	if !ok {
		t.Fatalf("Pages has no %s", alertsPage)
	}
	b, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(alertsPage)))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != got {
		t.Errorf("%s is stale: run make docs", alertsPage)
	}
}
