package docgen

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

const (
	alertsPage = "docs/site/reference/alerts.md"
	// alertsDesc is what the page for people says about each rule.
	alertsDesc = "internal/docgen/descriptions/alerts.yaml"
	// alertFamilies is the table of the alerts by family, which the complete page includes.
	alertFamilies = "docs/site/_snippets/alert-families.md"
	// familyKey names the text under a family's heading on the page for people.
	familyKey = "_family."
)

// alertFamilyTitles are the groups of alerts, in the page's order: the id of the heading, and the heading.
var alertFamilyTitles = [][2]string{
	{"scrape-and-process", "Scrape and process"}, {"connections", "Connections"}, {"keys-and-the-issuing-ca", "Keys and the issuing CA"},
	{"policy-mint-and-admin-calls", "Policy, mint and admin calls"}, {"stores", "Stores"}, {"tls-rfc-9887", "TLS (RFC 9887)"}, {"broker-certificates", "Broker certificates"},
	{"identity-providers-and-restores", "Identity providers and restores"},
	{"directory-and-password-sign-in", "Directory and password sign-in"},
	{"accounting-and-the-decision-log", "Accounting and the decision log"}, {"inventory", "Inventory"}, {"backups", "Backups"}, {"etcd", "etcd"},
}

// AlertFamilies is the table of alertFamilies: each family with the alerts that page and the ones that open a ticket.
func AlertFamilies(as []Alert, desc map[string]Text) string {
	var b strings.Builder
	b.WriteString("| Family | Page alerts | Ticket alerts |\n|---|---|---|\n")
	for _, f := range alertFamilyTitles {
		by := map[string][]string{}
		for _, a := range as {
			if desc[a.Name].Family == f[0] {
				by[a.Severity] = append(by[a.Severity], fmt.Sprintf("[%s](#%s)", a.Name, a.Name))
			}
		}
		fmt.Fprintf(&b, "| [%s](#%s) | %s | %s |\n", f[1], f[0], strings.Join(by["page"], ", "), strings.Join(by["ticket"], ", "))
	}
	return b.String()
}

// alertProblems says what is wrong between the rules and desc: a rule with no entry, an entry for no rule, and an entry
// that does not say what the alert means, what to do and its family.
func alertProblems(as []Alert, desc map[string]Text) []string {
	families, known := map[string]bool{}, map[string]bool{descIntro: true}
	for _, f := range alertFamilyTitles {
		families[f[0]] = true
		known[familyKey+f[0]] = true
	}
	var out []string
	for _, a := range as {
		known[a.Name] = true
		d := desc[a.Name]
		switch {
		case d.Short == "" || d.Do == "":
			out = append(out, alertsDesc+" does not say what "+a.Name+" means (short) and what to do about it (do)")
		case !families[d.Family]:
			out = append(out, fmt.Sprintf("%s: %s is in the family %q, which alertFamilyTitles does not have", alertsDesc, a.Name, d.Family))
		}
	}
	for k := range desc {
		if !known[k] {
			out = append(out, "no rule for description "+k)
		}
	}
	sort.Strings(out)
	return out
}

// alertsForPeople is the page a paged person lands on: the alerts by family, each with what it means and what to do
// first, and its expression last.
func alertsForPeople(as []Alert, desc map[string]Text) string {
	var b strings.Builder
	fmt.Fprintf(&b, "---\ntitle: Alerts\ndescription: %s\n---\n\n%s\n\n# Alerts\n\n%s\n\n"+
		"Why each threshold is what it is, and every rare case, is in the [complete entries](%s), under the same anchor.\n",
		jsonString("What each port49 alert means and what to do about it."), Header, strings.TrimSpace(desc[descIntro].Full), fullLink(alertsPage))
	for _, f := range alertFamilyTitles {
		fmt.Fprintf(&b, "\n## %s {#%s}\n", f[1], f[0])
		if t := desc[familyKey+f[0]].Full; t != "" {
			fmt.Fprintf(&b, "\n%s\n", strings.TrimSpace(t))
		}
		for _, a := range as {
			d := desc[a.Name]
			if d.Family != f[0] {
				continue
			}
			fmt.Fprintf(&b, "\n### %s {#%s}\n\n**%s**%s. %s\n\n**Do:** %s\n", a.Name, a.Name, a.Severity, after(a.For), d.Short, d.Do)
			if d.Dont != "" {
				fmt.Fprintf(&b, "\n**Don't:** %s\n", lowerFirst(d.Dont))
			}
			fmt.Fprintf(&b, "\n```promql title=\"expr in port49.rules.yaml\"\n%s\n```\n", strings.TrimSpace(a.Expr))
		}
	}
	return b.String()
}

// after is a rule's "for" in words: ", after 2m".
func after(d string) string {
	if d == "" {
		return ", at once"
	}
	return ", after " + d
}

// lowerFirst starts s in lower case, unless its first word is a name.
func lowerFirst(s string) string {
	if strings.HasPrefix(s, "port49") || s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

const (
	introStart = "<!-- --8<-- [start:intro] -->"
	introEnd   = "<!-- --8<-- [end:intro] -->"
)

// readmeAlertRow is a row of deploy/alerts/README.md's table: statement, alert, severity, for, why. The
// statement and the why may hold a pipe inside backticks, so the alert cell anchors the match.
var readmeAlertRow = regexp.MustCompile("^\\| (.*?) \\| `([a-z0-9_]+)` \\| (?:page|ticket) \\| [^|]+ \\| (.*) \\|$")

// AlertsPage is the reference page for the shipped alert rules in its two forms, with one section per rule, anchored by
// the alert's name so a rule's runbook_url can name it. The complete one has the README's introduction and notes, then the
// rules in the file's order. Each starts with what the alert means and what to do, and ends with its expression.
// It fails, naming them all, if a rule has no row in the README, and fails if the README lacks its intro
// section, its "## The rules" or "## Notes" heading, or its table.
func AlertsPage(as []Alert, readme []byte, desc map[string]Text) (Renders, error) {
	if p := alertProblems(as, desc); len(p) > 0 {
		return Renders{}, fmt.Errorf("%s", strings.Join(p, "; "))
	}
	text := string(readme)
	start := strings.Index(text, introStart)
	end := strings.Index(text, introEnd)
	if start < 0 || end < start {
		return Renders{}, fmt.Errorf("deploy/alerts/README.md has no intro section between %s and %s", introStart, introEnd)
	}
	intro := strings.TrimSpace(text[start+len(introStart) : end])

	// The guidance the README holds outside the table: the text between "## The rules" and the table, and
	// the Notes section to its end or the next "## " heading. Both reach the page whole.
	const rulesHeading, notesHeading = "\n## The rules\n", "\n## Notes\n"
	ri, ni := strings.Index(text, rulesHeading), strings.Index(text, notesHeading)
	if ri < 0 || ni < 0 {
		return Renders{}, fmt.Errorf("deploy/alerts/README.md needs a \"## The rules\" and a \"## Notes\" heading")
	}
	table := strings.Index(text[ri:], "\n| Statement")
	if table < 0 {
		return Renders{}, fmt.Errorf("deploy/alerts/README.md: no table (a line starting \"| Statement\") after \"## The rules\"")
	}
	thresholds := strings.TrimSpace(text[ri+len(rulesHeading) : ri+table])
	notes := text[ni+len(notesHeading):]
	if next := strings.Index(notes, "\n## "); next >= 0 {
		notes = notes[:next]
	}
	notes = strings.TrimSpace(notes)

	type row struct{ statement, why string }
	rows := map[string]row{}
	for _, l := range strings.Split(text, "\n") {
		if m := readmeAlertRow.FindStringSubmatch(l); m != nil {
			rows[m[2]] = row{statement: m[1], why: m[3]}
		}
	}
	var missing []string
	for _, a := range as {
		if _, ok := rows[a.Name]; !ok {
			missing = append(missing, a.Name)
		}
	}
	if len(missing) > 0 {
		return Renders{}, fmt.Errorf("deploy/alerts/README.md has no table row for: %s", strings.Join(missing, ", "))
	}

	var b strings.Builder
	b.WriteString(agentsHead("Alerts", alertsPage, "Every shipped alert rule: its severity, its expression and why its threshold is what it is.", intro))
	fmt.Fprintf(&b, "\nEach alert below carries a `runbook_url` annotation that points at its section on the page for people. "+
		"The metrics each rule reads are in the [metrics reference](metrics.md).\n\n"+
		"## Which family is your alert in?\n\n"+
		"An alert that has just fired: find it here, then read the do and don't of its family.\n\n"+
		"--8<-- \""+alertFamilies+"\"\n\n"+
		"## Thresholds and defaults\n\n%s\n\n## Notes {#notes}\n\n%s\n\n## The rules\n", thresholds, notes)
	titles := map[string]string{}
	for _, f := range alertFamilyTitles {
		titles[f[0]] = f[1]
	}
	for _, a := range as {
		d := desc[a.Name]
		forDur := a.For
		if forDur == "" {
			forDur = "none"
		}
		fmt.Fprintf(&b, "\n### %s {#%s}\n\n**Severity:** %s. **For:** %s. **Family:** [%s](#%s).\n\n%s\n\n**Do:** %s\n",
			a.Name, a.Name, a.Severity, forDur, titles[d.Family], d.Family, strings.TrimSpace(a.Summary), d.Do)
		if d.Dont != "" {
			fmt.Fprintf(&b, "\n**Don't:** %s\n", lowerFirst(d.Dont))
		}
		fmt.Fprintf(&b, "\n**Why this threshold:** %s\n\n```promql title=\"expr in port49.rules.yaml\"\n%s\n```\n",
			strings.TrimSpace(rows[a.Name].why), strings.TrimSpace(a.Expr))
	}
	return Renders{People: alertsForPeople(as, desc), Agents: b.String()}, nil
}
