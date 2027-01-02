package ci

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/docgen"
)

// The page about keys and certificates says for each one what warns the reader, and "nothing" for a date they must keep themselves. A wrong "nothing" costs them
// a calendar entry, and a wrong alert costs them a day without logins. So its alerts exist, with the days they really give, and every alert about a key, a
// certificate or a CA is on it.

var (
	keyAlertLink  = regexp.MustCompile("\\[`(port49_[a-z0-9_]+)`\\]\\([^)]*alerts\\.md#([a-z0-9_]+)\\)(,? [^|.;\\[]*)?")
	anyAlertLink  = regexp.MustCompile(`alerts\.md#([a-z0-9_]+)`)
	keyAlertWords = regexp.MustCompile(`(^|_)(certs?|certificates?|ca|keys?)(_|$)`)
	alertDays     = regexp.MustCompile(`- time\(\) < (\d+) \* 86400`)
)

// notInKeysTable is each alert with such a word in its name that the page leaves out, and why.
var notInKeysTable = map[string]string{
	"port49_tls_cert_status_unavailable":      "port49d can't tell whether a certificate was revoked; no certificate ends",
	"port49_broker_cert_status_unavailable":   "the broker can't tell whether a certificate was revoked; no certificate ends",
	"port49_broker_cert_status_recheck_stale": "the broker's pass over the certificates in use got no answer; no certificate ends",
}

// keysTableFindings is what is wrong with the page text, given each alert's expression.
func keysTableFindings(text string, rules, except map[string]string) (out []string) {
	linked := map[string]bool{}
	for _, m := range anyAlertLink.FindAllStringSubmatch(text, -1) {
		linked[m[1]] = true
		if _, ok := rules[m[1]]; !ok {
			out = append(out, m[1]+" is no alert of port49")
		}
	}
	named := map[string]bool{}
	for _, m := range keyAlertLink.FindAllStringSubmatch(text, -1) {
		named[m[2]] = true
		if m[1] != m[2] {
			out = append(out, fmt.Sprintf("the link says %s and goes to %s", m[1], m[2]))
		}
		if d := alertDays.FindStringSubmatch(rules[m[2]]); d != nil && !strings.HasPrefix(m[3], ", "+d[1]+" days before") {
			out = append(out, fmt.Sprintf("%s warns %s days before, and the page says %q", m[2], d[1], m[3]))
		}
	}
	for a := range linked {
		if !named[a] {
			out = append(out, "the link to "+a+" doesn't have the alert's name as its text")
		}
	}
	for a := range rules {
		_, left := except[a]
		switch {
		case !strings.HasPrefix(a, "port49_") || !keyAlertWords.MatchString(a):
			if left {
				out = append(out, a+" needs no exception")
			}
		case left && linked[a]:
			out = append(out, a+" is on the page, so it needs no exception")
		case !left && !linked[a]:
			out = append(out, a+" is about a key, a certificate or a CA, and no row names it")
		}
	}
	for a := range except {
		if _, ok := rules[a]; !ok {
			out = append(out, "the exception "+a+" is no alert of port49")
		}
	}
	return out
}

func alertExprs(t *testing.T) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot, "deploy", "alerts", "port49.rules.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	as, err := docgen.Alerts(raw)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, a := range as {
		out[a.Name] = a.Expr
	}
	return out
}

func TestTheKeysTableHasEveryAlertAboutAKey(t *testing.T) {
	rules := alertExprs(t)
	days := 0
	for _, e := range rules {
		if alertDays.MatchString(e) {
			days++
		}
	}
	if len(rules) < 60 || days < 7 {
		t.Fatalf("%d alerts, %d of them some days before an end: the scan is broken", len(rules), days)
	}
	for _, f := range keysTableFindings(readFile(t, filepath.Join(docsRoot, "operate", "keys", "index.md")), rules, notInKeysTable) {
		t.Error(f)
	}
}

func TestTheKeysTableCheckFindsAWrongTable(t *testing.T) {
	rules := map[string]string{
		"port49_a_cert_expiring": "port49_a_end - time() < 30 * 86400",
		"port49_b_ca_status":     "x == 0",
		"port49_other_down":      "y == 0",
	}
	except := map[string]string{"port49_b_ca_status": "why"}
	link := func(name, to string) string { return "[`" + name + "`](../../reference/alerts.md#" + to + ")" }
	good := "| A | " + link("port49_a_cert_expiring", "port49_a_cert_expiring") + ", 30 days before |\n"
	if got := keysTableFindings(good, rules, except); len(got) != 0 {
		t.Errorf("a good table: %q", got)
	}
	for name, bad := range map[string]string{
		"no row":          "| A | **nothing** |",
		"wrong days":      strings.Replace(good, "30 days", "90 days", 1),
		"no days":         strings.Replace(good, ", 30 days before", "", 1),
		"no such alert":   good + link("port49_gone", "port49_gone"),
		"another target":  good + link("port49_a_cert_expiring", "port49_other_down"),
		"no name in link": good + "[an alert](../../reference/alerts.md#port49_other_down)",
		"both ways":       good + link("port49_b_ca_status", "port49_b_ca_status"),
	} {
		if len(keysTableFindings(bad, rules, except)) == 0 {
			t.Errorf("%s: not found", name)
		}
	}
	if len(keysTableFindings(good, rules, map[string]string{"port49_b_ca_status": "why", "port49_other_down": "why"})) == 0 {
		t.Error("an exception that is not needed: not found")
	}
}
