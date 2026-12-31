package ci

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/docgen"
)

// A command that filters /metrics shows nothing when its pattern has a name that port49 doesn't use, and the reader takes the silence for an answer. So each
// alternative of the pattern has a metric, and each metric that the text below asks for is one the command shows.

var (
	metricsGrep = regexp.MustCompile(`/metrics"?[^|\n]*\|\s*grep\s+(.*)$`)
	grepPattern = regexp.MustCompile(`'([^']+)'`)
	codeFence   = regexp.MustCompile("^ *```")
	mdHeading   = regexp.MustCompile(`^#+ `)
	linkedAlert = regexp.MustCompile("\\[`?port49_[a-z0-9_]+`?\\]\\([^)]*alerts\\.md#[^)]*\\)") // the link's text is an alert, also when a metric has the same name
)

// metricCommandFindings is what is wrong with text's commands that filter /metrics, and how many it has.
func metricCommandFindings(text string, metrics []string) (out []string, commands int) {
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		if strings.HasSuffix(l, "|") && i+1 < len(lines) {
			l += " " + strings.TrimSpace(lines[i+1]) // the command goes on in the next line
		}
		m := metricsGrep.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		commands++
		var shown []*regexp.Regexp
		for _, p := range grepPattern.FindAllStringSubmatch(m[1], -1) {
			for _, alt := range strings.Split(p[1], "|") {
				re, err := regexp.Compile(alt)
				if err != nil {
					out = append(out, fmt.Sprintf("line %d: the pattern %q can't be read: %v", i+1, alt, err))
					continue
				}
				if !slices.ContainsFunc(metrics, re.MatchString) {
					out = append(out, fmt.Sprintf("line %d: %q is in no metric of port49, so the command shows nothing for it", i+1, alt))
				}
				shown = append(shown, re)
			}
		}
		if len(shown) == 0 {
			out = append(out, fmt.Sprintf("line %d: no pattern in single quotes after grep", i+1))
			continue
		}
		// The text below is all up to the next heading, without the blocks of commands in it.
		code := true
		for j := i + 1; j < len(lines); j++ {
			if codeFence.MatchString(lines[j]) {
				code = !code
				continue
			}
			if code {
				continue
			}
			if mdHeading.MatchString(lines[j]) {
				break
			}
			for _, name := range metricName.FindAllString(linkedAlert.ReplaceAllString(lines[j], ""), -1) {
				if slices.Contains(metrics, name) && !slices.ContainsFunc(shown, func(re *regexp.Regexp) bool { return re.MatchString(name) }) {
					out = append(out, fmt.Sprintf("line %d asks for %s, which the command on line %d doesn't show", j+1, name, i+1))
				}
			}
		}
	}
	return out, commands
}

func TestEveryMetricsCommandShowsWhatThePageAsksFor(t *testing.T) {
	ms, err := docgen.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, m := range ms {
		names = append(names, m.Name)
	}
	pages, err := DocSources(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	commands := 0
	for _, name := range sortedKeys(pages) {
		found, n := metricCommandFindings(string(pages[name]), names)
		commands += n
		for _, f := range found {
			t.Errorf("%s: %s", name, f)
		}
	}
	if commands < 10 {
		t.Fatalf("only %d commands that filter /metrics: the scan is broken", commands)
	}
}

func TestTheMetricsCommandCheckFindsAWrongPattern(t *testing.T) {
	names := []string{"port49_a_total", "port49_b_total"}
	page := func(pattern, below string) string {
		return "# T\n\n```sh\ncurl -s 127.0.0.1:9050/metrics | grep " + pattern + "\n```\n\n" + below + "\n\n## Next\n\n`port49_b_total`\n"
	}
	for name, c := range map[string]struct {
		text string
		want int
	}{
		"right":                 {page("-E '^port49_a|port49_b'", "`port49_a_total` and `port49_b_total`"), 0},
		"an old name":           {page("-E 'pins_|port49_b'", "`port49_b_total`"), 1},
		"not shown":             {page("'^port49_a'", "`port49_a_total` and `port49_b_total`"), 1},
		"the next section":      {page("'^port49_a'", "`port49_a_total`"), 0},
		"no quotes":             {page("port49_a", "x"), 1},
		"two -e, one old":       {page("-e '^port49_a' -e '^port49_old'", "x"), 1},
		"an alert of that name": {page("'^port49_a'", "[`port49_b_total`](../alerts.md#port49_b_total)"), 0},
		"in the next line":      {strings.Replace(page("'^port49_old'", "x"), "| grep", "|\n  grep", 1), 1},
	} {
		if got, n := metricCommandFindings(c.text, names); len(got) != c.want || n != 1 {
			t.Errorf("%s: %d commands and %q, want one and %d findings", name, n, got, c.want)
		}
	}
}
