package ci

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// A new push to a pull request cancels the older push's unfinished checks, in these workflows. Each
// only tests, on a GitHub-hosted runner that is thrown away with whatever the job started, so a killed
// job leaves nothing behind.
var cancelsSuperseded = map[string]bool{"compose.yml": true, "hwkeys.yml": true, "kind.yml": true, "python.yml": true,
	"qual.yml": true, "systemd.yml": true, "test.yml": true}

// And never in these, which have no concurrency of their own. A workflow in neither list fails the test:
// decide which it is.
var neverCancelled = map[string]string{
	"docs.yml":       "it deploys the site",
	"release.yml":    "it publishes a release",
	"galaxy.yml":     "it publishes the Ansible collection",
	"lab-free.yml":   "it measures, on a release tag or by hand",
	"lab-hosted.yml": "it measures, and adding any label to the pull request starts a run, which would cancel it",
	"lab-kind.yml":   "it measures, and adding any label to the pull request starts a run, which would cancel it",
	"vuln.yml":       "the daily run is no push or pull request, and the job is short",
	"leaks.yml":      "editing the pull request's title starts a run on the same commit, and the job is short",
}

// supersededGroup is one group per workflow and pull request. Any other run is alone in its group: GitHub
// cancels a run that waits in a shared group even with cancel-in-progress false, so two quick merges to
// main must not share one.
const (
	supersededGroup  = "${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}"
	supersededCancel = "${{ github.event_name == 'pull_request' }}"
)

// hostedRunner is a label of GitHub's own runners, such as ubuntu-24.04, or ubuntu-24.04-arm on arm64. GitHub
// lists both as standard runners for public repositories:
// https://docs.github.com/en/actions/reference/runners/github-hosted-runners
// A larger runner has a name its organization chose, so no other ending passes, and neither does a group
// or a list of labels, which can mean a runner somebody keeps.
var hostedRunner = regexp.MustCompile(`^ubuntu-\d\d\.\d\d(-arm)?$`)

// concurrencyProblems is what is wrong with the concurrency of the workflow named name.
func concurrencyProblems(name string, raw []byte) []string {
	var w struct {
		On          yaml.Node      `yaml:"on"`
		Concurrency map[string]any `yaml:"concurrency"`
		Jobs        map[string]struct {
			RunsOn      any `yaml:"runs-on"`
			Concurrency any `yaml:"concurrency"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &w); err != nil {
		return []string{name + ": " + err.Error()}
	}
	var p []string
	add := func(format string, a ...any) { p = append(p, name+": "+fmt.Sprintf(format, a...)) }
	if !cancelsSuperseded[name] {
		if neverCancelled[name] == "" {
			add("is in neither list of this test: say whether a new push may cancel it")
		}
		if w.Concurrency != nil {
			add("has a concurrency group, and it must never be cancelled: %s", neverCancelled[name])
		}
		return p
	}
	if len(w.Concurrency) != 2 || w.Concurrency["group"] != supersededGroup || w.Concurrency["cancel-in-progress"] != supersededCancel {
		add("concurrency is %v, want group %s and cancel-in-progress %s", w.Concurrency, supersededGroup, supersededCancel)
	}
	if got := strings.Join(triggers(w.On), " "); got != "pull_request push" {
		add("runs on %s: only a workflow that runs on pull_request and push may cancel", got)
	}
	for id, j := range w.Jobs {
		if r, _ := j.RunsOn.(string); !hostedRunner.MatchString(r) {
			add("job %s runs on %v: a cancelled job leaves things behind on a runner that is kept", id, j.RunsOn)
		}
		if j.Concurrency != nil {
			add("job %s has a concurrency group of its own", id)
		}
	}
	return p
}

func TestANewPushCancelsOnlyThePullRequestsOldChecks(t *testing.T) {
	files, err := filepath.Glob("../../.github/workflows/*.y*ml")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		seen[filepath.Base(f)] = true
		for _, p := range concurrencyProblems(filepath.Base(f), raw) {
			t.Error(p)
		}
	}
	for name := range cancelsSuperseded {
		if !seen[name] || neverCancelled[name] != "" {
			t.Errorf("%s: no such workflow, or it is in both lists", name)
		}
	}
	for name := range neverCancelled {
		if !seen[name] {
			t.Errorf("%s: no such workflow", name)
		}
	}
}

func TestTheConcurrencyRulesCatchEachMistake(t *testing.T) {
	good := "on:\n  push: {branches: [main]}\n  pull_request:\nconcurrency:\n  group: " + supersededGroup +
		"\n  cancel-in-progress: " + supersededCancel + "\njobs:\n  a:\n    runs-on: ubuntu-24.04\n"
	if p := concurrencyProblems("test.yml", []byte(good)); len(p) != 0 {
		t.Fatalf("the good fixture: %v", p)
	}
	if p := concurrencyProblems("test.yml", []byte(strings.Replace(good, "ubuntu-24.04", "ubuntu-24.04-arm", 1))); len(p) != 0 {
		t.Fatalf("GitHub's arm64 runner: %v", p)
	}
	for _, c := range []struct{ name, file, old, new, want string }{
		{"main cancelled too", "test.yml", supersededCancel, "true", "cancel-in-progress"},
		{"main's runs in one group", "test.yml", "github.run_id", "github.ref", "want group"},
		{"a release trigger", "test.yml", "  pull_request:\n", "  pull_request:\n  workflow_dispatch:\n", "only a workflow"},
		{"a runner that is kept", "test.yml", "ubuntu-24.04", "self-hosted", "leaves things behind"},
		{"a larger runner named like GitHub's", "test.yml", "ubuntu-24.04", "ubuntu-24.04-arm-big", "leaves things behind"},
		{"a runner that only ends in -arm", "test.yml", "ubuntu-24.04", "my-arm", "leaves things behind"},
		{"a runner group", "test.yml", "ubuntu-24.04", "{group: ours}", "leaves things behind"},
		{"a group with GitHub's label", "test.yml", "ubuntu-24.04", "{group: ours, labels: ubuntu-24.04-arm}", "leaves things behind"},
		{"a list of labels", "test.yml", "ubuntu-24.04", "[self-hosted, ubuntu-24.04-arm]", "leaves things behind"},
		{"the release", "release.yml", "", "", "must never be cancelled: it publishes"},
		{"the docs deploy", "docs.yml", "", "", "must never be cancelled: it deploys"},
		{"a new workflow", "new.yml", "", "", "neither list"},
	} {
		if p := strings.Join(concurrencyProblems(c.file, []byte(strings.Replace(good, c.old, c.new, 1))), "\n"); !strings.Contains(p, c.want) {
			t.Errorf("%s: want %q, got %q", c.name, c.want, p)
		}
	}
}
