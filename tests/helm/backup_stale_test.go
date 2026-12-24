package helm

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// staleCheckScripts is the stale-check init container's shell of each backup job: the etcd snapshot
// example and the chart's enrollments export, keyed by the file name each job leaves behind.
func staleCheckScripts(t *testing.T) map[string]string {
	t.Helper()
	find := func(cj doc) string {
		for _, c := range list(at(cj, "spec", "jobTemplate", "spec", "template", "spec", "initContainers")) {
			if str(at(c, "name")) == "stale-check" {
				return str(at(c, "command", 2))
			}
		}
		t.Fatal("no stale-check init container")
		return ""
	}
	var etcd doc
	if err := yaml.Unmarshal([]byte(read(t, "deploy/helm/port49/examples/backup-cronjob.yaml")), &etcd); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{"etcd-snapshot": find(etcd)}
	for _, d := range render(t, goRender, enrollmentsOn) {
		if kindOf(d) == "CronJob" {
			out["enrollments"] = find(d)
		}
	}
	if out["enrollments"] == "" {
		t.Fatal("the chart rendered no enrollments CronJob")
	}
	return out
}

// A leftover `<name>.new` blocks every later run, unless it is over a day old: then the stale-check
// removes it and goes on. A younger one still fails the job, and a finished (dated) backup is never
// touched, however old. The script runs for real, with /backup moved to a temporary folder.
func TestTheStaleCheckRemovesOnlyALeftoverOlderThanADay(t *testing.T) {
	for name, script := range staleCheckScripts(t) {
		t.Run(name, func(t *testing.T) {
			leftovers := []string{name + ".new"}
			if name == "etcd-snapshot" {
				leftovers = append(leftovers, name+".new.part")
			}
			dated := name + "-20200101T000000Z.db"
			if name == "enrollments" {
				dated = "enrollments-20200101T000000Z.json"
			}
			run := func(dir string) (string, error) {
				cmd := exec.Command("sh", "-c", strings.ReplaceAll(script, "/backup", dir))
				out, err := cmd.CombinedOutput()
				return string(out), err
			}
			age := func(path string, d time.Duration) {
				t.Helper()
				if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
				at := time.Now().Add(-d)
				if err := os.Chtimes(path, at, at); err != nil {
					t.Fatal(err)
				}
			}
			exists := func(p string) bool { _, err := os.Stat(p); return err == nil }

			for _, leftover := range leftovers {
				// Over a day old: removed, the job goes on, a finished backup stays.
				dir := t.TempDir()
				age(filepath.Join(dir, leftover), 25*time.Hour)
				age(filepath.Join(dir, dated), 400*24*time.Hour)
				out, err := run(dir)
				if err != nil {
					t.Errorf("%s over a day old stopped the job: %v\n%s", leftover, err, out)
				}
				if exists(filepath.Join(dir, leftover)) {
					t.Errorf("%s over a day old was not removed", leftover)
				}
				if !exists(filepath.Join(dir, dated)) {
					t.Errorf("the finished backup %s was removed", dated)
				}
				if !strings.Contains(out, leftover+" is left from a run that did not finish and is over a day old: removing it") {
					t.Errorf("the log does not say what was removed and why:\n%s", out)
				}

				// Under a day old: the job fails, loudly, and nothing is removed.
				dir = t.TempDir()
				age(filepath.Join(dir, leftover), 2*time.Hour)
				out, err = run(dir)
				if err == nil {
					t.Errorf("%s two hours old did not stop the job", leftover)
				}
				if !exists(filepath.Join(dir, leftover)) {
					t.Errorf("%s two hours old was removed", leftover)
				}
				if !strings.Contains(out, leftover+" is left from a run that did not finish") {
					t.Errorf("the failure does not name the file:\n%s", out)
				}
			}

			// Nothing left over: the job goes on, and old dated backups are not this step's to prune.
			dir := t.TempDir()
			age(filepath.Join(dir, dated), 400*24*time.Hour)
			if out, err := run(dir); err != nil {
				t.Errorf("a clean folder stopped the job: %v\n%s", err, out)
			}
			if !exists(filepath.Join(dir, dated)) {
				t.Errorf("the finished backup %s was removed", dated)
			}
		})
	}
}
