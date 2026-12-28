package ci

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Someone who is paged has read nothing else. So the first sentence of every alert's "Do" is a command, or links to the page that
// has it. A link to a setting doesn't count: it says what a value means, not what to run.

var (
	alertEntry   = regexp.MustCompile(`(?m)^### ((?:port49|etcd)_[a-z0-9_]+) \{#`)
	alertCommand = regexp.MustCompile("`(?:sudo )?(?:port49|port49d|port49-broker|port49-inventory|kubectl|docker|journalctl|systemctl|etcdctl|curl|chronyc|df|ss|openssl) [^`]+`")
	alertLink    = regexp.MustCompile(`\]\(([^)]+)\)`)
)

// startsWithAStep is whether the first sentence of do has a command, or a link to a page with one.
func startsWithAStep(do string) bool {
	first, _, _ := strings.Cut(do, ". ")
	if alertCommand.MatchString(first) {
		return true
	}
	for _, m := range alertLink.FindAllStringSubmatch(first, -1) {
		if !strings.HasPrefix(m[1], "config/") {
			return true
		}
	}
	return false
}

// alertsWithoutAStep is each alert of the page whose "Do" is missing or starts with neither, and how many alerts there are.
func alertsWithoutAStep(page string) (out []string, alerts int) {
	at := alertEntry.FindAllStringSubmatchIndex(page, -1)
	for i, m := range at {
		end := len(page)
		if i+1 < len(at) {
			end = at[i+1][0]
		}
		_, do, _ := strings.Cut(page[m[1]:end], "\n**Do:** ")
		do, _, _ = strings.Cut(do, "\n")
		if !startsWithAStep(do) {
			out = append(out, page[m[2]:m[3]]+": "+do)
		}
	}
	return out, len(at)
}

func TestEveryAlertStartsWithACommandOrItsPage(t *testing.T) {
	bad, n := alertsWithoutAStep(readFile(t, filepath.Join(docsRoot, "reference", "alerts.md")))
	if n < 90 {
		t.Fatalf("%d alerts on the page: want 90 or more", n)
	}
	for _, b := range bad {
		t.Errorf("the first sentence of \"Do\" has no command and no link to the page that has it: %s", b)
	}
	if len(bad) > 0 {
		t.Logf("%d of %d alerts; the texts are in internal/docgen/descriptions/alerts.yaml", len(bad), n)
	}
}

func TestTheAlertStepCheckFindsAnAlertWithoutOne(t *testing.T) {
	entry := func(do string) string {
		return "### port49_x {#port49_x}\n\n**page**, at once. X.\n\n" + do + "\n\n```promql\nx\n```\n"
	}
	for name, good := range map[string]string{
		"a command": "**Do:** Run `df -h` on the server. Then more.",
		"a page":    "**Do:** [Make room in etcd](../troubleshoot/etcd.md#etcd-make-room).",
	} {
		if bad, n := alertsWithoutAStep(entry(good)); len(bad) != 0 || n != 1 {
			t.Errorf("%s: %q of %d", name, bad, n)
		}
	}
	for name, do := range map[string]string{
		"neither":               "**Do:** Check that it runs.",
		"a setting":             "**Do:** Raise [`limits.max_connections`](config/port49d.md#limits-max_connections).",
		"a name, not a command": "**Do:** Check that the job is named `port49-broker`.",
		"in the second place":   "**Do:** Fix it. Then run `df -h`.",
		"no Do":                 "**Don't:** Run `df -h`.",
	} {
		if bad, _ := alertsWithoutAStep(entry(do)); len(bad) != 1 {
			t.Errorf("%s: not found", name)
		}
	}
	// An entry's step doesn't count for the one before it.
	if bad, _ := alertsWithoutAStep(entry("Nothing.") + entry("**Do:** Run `df -h`.")); len(bad) != 1 {
		t.Errorf("two entries: %q, want the first", bad)
	}
}
