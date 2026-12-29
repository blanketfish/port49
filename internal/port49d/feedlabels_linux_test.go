package port49d

import (
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

// feedSeries reads port49_store_feed_up from a /metrics address: the feed label of each series and its value.
func feedSeries(t *testing.T, addr string) map[string]string {
	t.Helper()
	resp, err := http.Get("http://" + addr + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^port49_store_feed_up\{feed="([^"]+)"\} (\S+)$`).FindAllStringSubmatch(string(raw), -1) {
		out[m[1]] = m[2]
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// The feeds the two programs report are the ones the metrics page lists and the alerts name. A feed that reports under another word than the
// page's, or a feed the page lists that nobody reports, leaves port49_store_feed_up at 0 for an alert that fires for nothing, or never.
func TestEveryFeedLabelTheProgramsExportIsOneThePageAndTheAlertsName(t *testing.T) {
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	f := splitFleet(t)
	f.twoStores(t)
	f.judged(t)
	startSplitDaemon(t, f.daemon, &out, 1)
	brokerAt, _ := startBrokerNoWait(t, f.broker, &out, 1)
	daemonAt := regexp.MustCompile(`port49d: metrics on (127\.0\.0\.1:\d+)`).FindStringSubmatch(out.String())
	if daemonAt == nil {
		t.Fatalf("port49d says no metrics address: %s", out.String())
	}

	// Each program's feeds are running when every series it reports reads 1.
	exported := map[string]bool{}
	for deadline := time.Now().Add(40 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		exported = map[string]bool{}
		allUp := true
		for _, addr := range []string{daemonAt[1], brokerAt} {
			series := feedSeries(t, addr)
			if len(series) == 0 {
				allUp = false
			}
			for feed, v := range series {
				exported[feed] = true
				if v != "1" {
					allUp = false
				}
			}
		}
		if allUp {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the feeds never all reported 1: port49d %v, port49-broker %v", feedSeries(t, daemonAt[1]), feedSeries(t, brokerAt))
		}
	}

	// The metrics page lists them: "(feed): contexts, revocations, directory_entries or logouts."
	page, err := os.ReadFile("../../docs/site/reference/metrics.md")
	if err != nil {
		t.Fatal(err)
	}
	row := regexp.MustCompile("`port49_store_feed_up`[^\n]*?\\(feed\\): ([a-z_, ]+)\\.").FindStringSubmatch(string(page))
	if row == nil {
		t.Fatal("docs/site/reference/metrics.md has no `(feed): a, b or c.` list for port49_store_feed_up")
	}
	listed := map[string]bool{}
	for _, w := range strings.FieldsFunc(strings.ReplaceAll(row[1], " or ", ","), func(r rune) bool { return r == ',' || r == ' ' }) {
		listed[w] = true
	}
	if strings.Join(sortedKeys(listed), " ") != strings.Join(sortedKeys(exported), " ") {
		t.Errorf("the programs report the feeds %v and the metrics page lists %v", sortedKeys(exported), sortedKeys(listed))
	}

	// The alerts, and the tests of the alerts, name only feeds that exist.
	for _, file := range []string{"../../deploy/alerts/port49.rules.yaml", "../../deploy/alerts/port49.rules.test.yaml"} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`feed=\\?"([a-z_]+)\\?"`).FindAllStringSubmatch(string(raw), -1) {
			if !exported[m[1]] {
				t.Errorf("%s names feed=%q, which no program reports (they report %v)", file, m[1], sortedKeys(exported))
			}
		}
	}
}
