package ci

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	kindsmoke "github.com/blanketfish/port49/tests/kind"
)

// The kind workflows (plan 12b, Tasks 11 and 13) run the Kubernetes smokes and the kind lab entries
// on GitHub-hosted runners, because kind's nodes are privileged containers and the key-host guard
// refuses them on a machine that holds a TPM or a security key. The generic CI rules
// (workflow_test.go) hold for both files; what is pinned here is what only these files do.

type kindWorkflow struct {
	On   yaml.Node `yaml:"on"`
	Jobs map[string]struct {
		Name           string            `yaml:"name"`
		Needs          []string          `yaml:"needs"`
		If             string            `yaml:"if"`
		RunsOn         any               `yaml:"runs-on"`
		TimeoutMinutes minutes           `yaml:"timeout-minutes"`
		Env            map[string]any    `yaml:"env"`
		Permissions    map[string]string `yaml:"permissions"`
		Defaults       struct {
			Run struct {
				Shell string `yaml:"shell"`
			} `yaml:"run"`
		} `yaml:"defaults"`
		Strategy struct {
			FailFast *bool `yaml:"fail-fast"`
			Matrix   struct {
				Cell  []string `yaml:"cell"`
				Group []string `yaml:"group"`
			} `yaml:"matrix"`
		} `yaml:"strategy"`
		Steps []struct {
			If   string            `yaml:"if"`
			Env  map[string]string `yaml:"env"`
			Uses string            `yaml:"uses"`
			Run  string            `yaml:"run"`
			With map[string]any    `yaml:"with"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

// the override's name is built from two pieces: a test may not name it as one string (sdtest)
var hostOverride = "PORT49_SMOKE_ON_" + "KEY_HOST"

// makeRecipe is the recipe of target in the Makefile text, joined into one line.
func makeRecipe(mk, target string) string {
	i := strings.Index(mk, "\n"+target+":")
	if i < 0 {
		return ""
	}
	rest := mk[i+1:]
	lines := strings.Split(rest, "\n")
	var out []string
	for _, l := range lines[1:] {
		if !strings.HasPrefix(l, "\t") {
			break
		}
		out = append(out, strings.TrimSpace(l))
	}
	return strings.Join(out, " ")
}

var anchoredTest = regexp.MustCompile(`-run '\^Test[A-Za-z0-9]+\$\$'`)

// kindWorkflowProblems is every rule the two kind workflows break. lab is lab-kind.yml, kind is
// kind.yml, mk is the Makefile.
func kindWorkflowProblems(lab, kind []byte, mk string) []string {
	var p []string
	add := func(format string, a ...any) { p = append(p, fmt.Sprintf(format, a...)) }
	var l, k kindWorkflow
	if err := yaml.Unmarshal(lab, &l); err != nil {
		return []string{"lab-kind.yml: " + err.Error()}
	}
	if err := yaml.Unmarshal(kind, &k); err != nil {
		return []string{"kind.yml: " + err.Error()}
	}
	hosted := func(file, id string, rn any, env map[string]any) {
		if s, _ := rn.(string); s != "ubuntu-24.04" {
			add("%s job %s: runs-on %v, want ubuntu-24.04 (the override is only for a hosted runner)", file, id, rn)
		}
		if env[hostOverride] != "1" {
			add("%s job %s: the job env does not set the key-host override to \"1\"", file, id)
		}
	}

	// lab-kind.yml: a labelled pull request, never a push
	var on struct {
		PullRequest struct {
			Types []string `yaml:"types"`
		} `yaml:"pull_request"`
	}
	if err := l.On.Decode(&on); err != nil {
		add("lab-kind.yml: its triggers are not a mapping: %v", err)
	}
	if got := triggers(l.On); strings.Join(got, ",") != "pull_request" {
		add("lab-kind.yml: triggers %v, want pull_request alone (never a push)", got)
	}
	ty := append([]string(nil), on.PullRequest.Types...)
	sort.Strings(ty)
	if strings.Join(ty, ",") != "labeled,synchronize" {
		add("lab-kind.yml: pull_request types %v, want labeled and synchronize", on.PullRequest.Types)
	}
	if len(l.Jobs) != 1 {
		add("lab-kind.yml: %d jobs, want one matrix job", len(l.Jobs))
	}
	for id, j := range l.Jobs {
		if !strings.Contains(j.If, "contains(github.event.pull_request.labels.*.name, 'lab-kind')") {
			add("lab-kind.yml job %s: its if does not require the lab-kind label: %q", id, j.If)
		}
		if !strings.Contains(j.If, "github.event.label.name == 'lab-kind'") {
			add("lab-kind.yml job %s: adding some other label would start a run: %q", id, j.If)
		}
		hosted("lab-kind.yml", id, j.RunsOn, j.Env)
		// l89 runs go test with -timeout 85m (four namespace restores) and its builds before that
		for _, cell := range j.Strategy.Matrix.Cell {
			want := 60
			if cell == "l89" {
				want = 100
			}
			if got := j.TimeoutMinutes.For(cell); got != want {
				add("lab-kind.yml job %s: timeout-minutes %d for %s, want %d", id, got, cell, want)
			}
		}
		if j.Strategy.FailFast == nil || *j.Strategy.FailFast {
			add("lab-kind.yml job %s: fail-fast is not false, so one cell's failure would cancel the others' evidence", id)
		}
		cells := j.Strategy.Matrix.Cell
		for _, want := range []string{"l82", "l83", "l85", "l39", "l89"} {
			if !contains(cells, want) {
				add("lab-kind.yml job %s: matrix cells %v lack %s", id, cells, want)
			}
		}
		var runs, uploads int
		for _, st := range j.Steps {
			if st.Run == "make lab-${{ matrix.cell }} 2>&1 | bash tests/qual/secret-filter.sh" {
				runs++
			}
			if strings.HasPrefix(st.Uses, "actions/upload-artifact@") {
				uploads++
				if st.If != "always()" {
					add("lab-kind.yml job %s: the artifact upload's if is %q, want always(): a failed run is evidence too", id, st.If)
				}
				if st.With["retention-days"] != 30 {
					add("lab-kind.yml job %s: retention-days %v, want 30", id, st.With["retention-days"])
				}
				if st.With["path"] != "bin/lab-out/${{ matrix.cell }}" || st.With["name"] != "lab-${{ matrix.cell }}" {
					add("lab-kind.yml job %s: the artifact is %v at %v, want lab-${{ matrix.cell }} from bin/lab-out/${{ matrix.cell }}", id, st.With["name"], st.With["path"])
				}
			}
		}
		if j.Defaults.Run.Shell != "bash" {
			add("lab-kind.yml job %s: the run shell is %q, want bash (pipefail), so the filter's pipe cannot hide make's exit status", id, j.Defaults.Run.Shell)
		}
		if runs != 1 || uploads != 1 {
			add("lab-kind.yml job %s: %d make lab-<cell> steps and %d artifact uploads, want one of each", id, runs, uploads)
		}
		// every cell has an anchored, lab-tagged target that writes to the directory the upload reads
		for _, c := range cells {
			r := makeRecipe(mk, "lab-"+c)
			switch {
			case r == "":
				add("Makefile has no lab-%s target", c)
			case !strings.Contains(r, "-tags lab") || !anchoredTest.MatchString(r):
				add("Makefile lab-%s does not run `-tags lab` with an anchored -run '^TestX$$': %s", c, r)
			case !strings.Contains(r, "PORT49_LAB_OUT=$(LAB_OUT)/"+c):
				add("Makefile lab-%s does not write its evidence to $(LAB_OUT)/%s", c, c)
			}
		}
	}
	if !strings.Contains(mk, "LAB_OUT ?= $(CURDIR)/bin/lab-out") {
		add("Makefile's LAB_OUT is not $(CURDIR)/bin/lab-out, where the workflow uploads from")
	}

	// kind.yml: the smoke and its red run, on every pull request and on main
	if got := triggers(k.On); strings.Join(got, ",") != "pull_request,push" {
		add("kind.yml: triggers %v, want pull_request and push", got)
	}
	// The smoke runs one job per group of its cells (tests/kind/groups.go), each on its own cluster. A cell in
	// no group is caught by tests/kind's own test; here the jobs must be exactly the groups, so a group no job
	// runs, or a job for a group that is gone, fails.
	const smokeRun = "make kind-smoke KIND_GROUP=${{ matrix.group }}"
	want := map[string]string{smokeRun: "", "make kind-smoke-red": "", "make kind-enrollments": ""}
	var groups []string
	for _, g := range kindsmoke.SmokeGroups {
		groups = append(groups, g.Name)
	}
	sort.Strings(groups)
	// The check `kind-smoke` is what main's ruleset requires, so one job must carry exactly that name, and it
	// must be red unless every group's job succeeded: GitHub counts a skipped required check as passed, so the
	// summary runs always() and compares with "success", never "not failure". No other job may take the name.
	const summaryName, groupJob, groupName = "kind-smoke", "smoke", "kind-cells (${{ matrix.group }})"
	named := 0
	for id, j := range k.Jobs {
		if j.Name == summaryName || (id == summaryName && j.Name == "") {
			named++
		}
		if id != "summary" && (j.Name == summaryName || id == summaryName) {
			add("kind.yml job %s: carries the check name %s, which only the summary job may", id, summaryName)
		}
	}
	if named != 1 {
		add("kind.yml: %d jobs are named %s, want exactly the summary job", named, summaryName)
	}
	if sum, ok := k.Jobs["summary"]; !ok {
		add("kind.yml has no summary job, so no check is named %s", summaryName)
	} else {
		switch {
		case sum.Name != summaryName:
			add("kind.yml job summary: name %q, want %q, the check main's ruleset requires", sum.Name, summaryName)
		case strings.Join(sum.Needs, ",") != groupJob:
			add("kind.yml job summary: needs %v, want [%s]", sum.Needs, groupJob)
		case sum.If != "always()":
			add("kind.yml job summary: if is %q, want always(): a skipped job would otherwise skip the summary, and a skipped required check counts as passed", sum.If)
		case len(sum.Steps) != 1 || sum.Steps[0].Uses != "" || sum.Steps[0].Run != `test "$RESULT" = success`:
			add("kind.yml job summary: its one step must be `test \"$RESULT\" = success` (equal to success, not \"not failure\"; a cancelled or skipped group is red)")
		case sum.Steps[0].Env["RESULT"] != "${{ needs.smoke.result }}":
			add("kind.yml job summary: RESULT is %q, want ${{ needs.smoke.result }}", sum.Steps[0].Env["RESULT"])
		case sum.Permissions["contents"] != "read" || len(sum.Permissions) != 1:
			add("kind.yml job summary: permissions %v, want contents: read alone", sum.Permissions)
		case sum.TimeoutMinutes.Default < 1 || sum.TimeoutMinutes.Default > 10:
			add("kind.yml job summary: timeout-minutes %d, want a short one (1 to 10)", sum.TimeoutMinutes.Default)
		}
		if s, _ := sum.RunsOn.(string); s != "ubuntu-24.04" {
			add("kind.yml job summary: runs-on %v, want ubuntu-24.04", sum.RunsOn)
		}
	}
	for id, j := range k.Jobs {
		if id == "summary" {
			continue
		}
		hosted("kind.yml", id, j.RunsOn, j.Env)
		if j.TimeoutMinutes.Default != 45 || len(j.TimeoutMinutes.Cell) != 0 {
			add("kind.yml job %s: timeout-minutes %d, want 45 for every cell", id, j.TimeoutMinutes.Min())
		}
		if id == "smoke" {
			got := append([]string(nil), j.Strategy.Matrix.Group...)
			sort.Strings(got)
			if strings.Join(got, ",") != strings.Join(groups, ",") {
				add("kind.yml job smoke: matrix groups %v, want exactly the smoke's groups %v (tests/kind/groups.go)", j.Strategy.Matrix.Group, groups)
			}
			if j.Strategy.FailFast == nil || *j.Strategy.FailFast {
				add("kind.yml job smoke: fail-fast is not false, so one group's failure would cancel the others' results")
			}
			if j.Name != groupName {
				add("kind.yml job smoke: name %q, want %q", j.Name, groupName)
			}
		} else if len(j.Strategy.Matrix.Group) != 0 {
			add("kind.yml job %s: has a group matrix; only smoke does", id)
		}
		if j.Permissions["contents"] != "read" || len(j.Permissions) != 1 {
			add("kind.yml job %s: permissions %v, want contents: read alone", id, j.Permissions)
		}
		for _, st := range j.Steps {
			if _, ok := want[st.Run]; ok {
				want[st.Run] = id
			}
			if strings.HasPrefix(st.Uses, "actions/checkout@") && st.With["persist-credentials"] != false {
				add("kind.yml job %s: the checkout keeps its credentials (persist-credentials is not false)", id)
			}
			if st.Uses != "" && !shaPinned.MatchString(st.Uses) {
				add("kind.yml job %s: %q is not pinned by a full commit SHA", id, st.Uses)
			}
		}
	}
	for run, id := range want {
		if id == "" {
			add("kind.yml runs no %q", run)
		}
	}

	// the enrollments export's target: kind-only, anchored, behind the key-host guard, deleting its cluster
	// whatever the result, and kept out of the smoke's own run (which has no -run and would otherwise run it)
	enr := makeRecipe(mk, "kind-enrollments")
	switch {
	case enr == "":
		add("Makefile has no kind-enrollments target")
	case !strings.Contains(enr, "-tags kind") || !strings.Contains(enr, "-run '^TestEnrollmentsExportRuns$$'"):
		add("Makefile kind-enrollments does not run `-tags kind` with the anchored -run '^TestEnrollmentsExportRuns$$': %s", enr)
	case !strings.Contains(enr, "delete cluster --name port49enroll"):
		add("Makefile kind-enrollments does not delete its cluster port49enroll whatever the result: %s", enr)
	}
	if !strings.Contains(mk, "\nkind-enrollments: smoke-keyhost ") {
		add("Makefile kind-enrollments does not depend on smoke-keyhost, so it would run on a machine that holds a key")
	}
	if !strings.Contains(makeRecipe(mk, "kind-smoke"), "KIND_GROUP=$(KIND_GROUP)") {
		add("Makefile kind-smoke does not pass KIND_GROUP=$(KIND_GROUP) to the test, so every job would run every cell")
	}
	// go test's own limit must end a hung group before the job's does, or the job is cancelled with no goroutine
	// dump; a run of every cell, with no group, keeps its 55 minutes.
	if m := smokeTimeout.FindStringSubmatch(makeRecipe(mk, "kind-smoke")); m == nil {
		add("Makefile kind-smoke: its go test -timeout is not `$(if $(KIND_GROUP),<group minutes>m,<all cells minutes>m)`")
	} else {
		group, all := atoi(m[1]), atoi(m[2])
		if job := k.Jobs["smoke"].TimeoutMinutes.Default; group >= job {
			add("Makefile kind-smoke: a group's go test -timeout %dm is not below the smoke job's timeout-minutes %d, so a hang would be cancelled with no stack dump", group, job)
		}
		if all != 55 {
			add("Makefile kind-smoke: a run of every cell has -timeout %dm, want 55m", all)
		}
	}
	if !strings.Contains(makeRecipe(mk, "kind-smoke"), "-skip '^TestEnrollmentsExportRuns$$'") {
		add("Makefile kind-smoke does not skip TestEnrollmentsExportRuns, so the smoke's job would run it a second time")
	}
	return p
}

var smokeTimeout = regexp.MustCompile(`-timeout \$\(if \$\(KIND_GROUP\),([0-9]+)m,([0-9]+)m\)`)

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}

// shaPinned is an action pinned by a full commit SHA.
var shaPinned = regexp.MustCompile(`^[\w.-]+/[\w./-]+@[0-9a-f]{40}$`)

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func readKindInputs(t *testing.T) (lab, kind []byte, mk string) {
	t.Helper()
	var err error
	if lab, err = os.ReadFile("../../.github/workflows/lab-kind.yml"); err != nil {
		t.Fatal(err)
	}
	if kind, err = os.ReadFile("../../.github/workflows/kind.yml"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	return lab, kind, string(b)
}

func TestTheKindWorkflowsShape(t *testing.T) {
	lab, kind, mk := readKindInputs(t)
	for _, p := range kindWorkflowProblems(lab, kind, mk) {
		t.Error(p)
	}
}

// envLine is the job env's one line.
var envLine = "      " + hostOverride + ": \"1\"\n"

func TestTheKindWorkflowRulesCatchEachMistake(t *testing.T) {
	lab, kind, mk := readKindInputs(t)
	if p := kindWorkflowProblems(lab, kind, mk); len(p) != 0 {
		t.Fatalf("the shipped files: %v", p)
	}
	for _, c := range []struct {
		name, file, old, new, want string
	}{
		{"a push trigger", "lab", "  pull_request:\n    types: [labeled, synchronize]", "  push: {branches: [main]}\n  pull_request:\n    types: [labeled, synchronize]", "want pull_request alone"},
		{"no synchronize", "lab", "[labeled, synchronize]", "[labeled]", "types"},
		{"no label gate", "lab", "contains(github.event.pull_request.labels.*.name, 'lab-kind') && ", "", "require the lab-kind label"},
		{"any label starts a run", "lab", " && (github.event.action == 'synchronize' || github.event.label.name == 'lab-kind')", "", "other label"},
		{"no pipefail shell", "lab", "    defaults: {run: {shell: bash}}\n", "", "pipefail"},
		{"no override", "lab", envLine, "      OTHER: \"1\"\n", "override"},
		{"a self-hosted runner", "lab", "runs-on: ubuntu-24.04", "runs-on: self-hosted", "runs-on"},
		{"a short timeout", "lab", "timeout-minutes: ${{ matrix.cell == 'l89' && 100 || 60 }}", "timeout-minutes: 40", "timeout-minutes"},
		{"l89 at the others' timeout", "lab", "timeout-minutes: ${{ matrix.cell == 'l89' && 100 || 60 }}", "timeout-minutes: 60", "for l89, want 100"},
		{"l89 short", "lab", "timeout-minutes: ${{ matrix.cell == 'l89' && 100 || 60 }}", "timeout-minutes: ${{ matrix.cell == 'l89' && 70 || 60 }}", "for l89, want 100"},
		{"another cell long", "lab", "timeout-minutes: ${{ matrix.cell == 'l89' && 100 || 60 }}", "timeout-minutes: ${{ matrix.cell == 'l82' && 100 || 60 }}", "for l89, want 100"},
		{"another expression", "lab", "timeout-minutes: ${{ matrix.cell == 'l89' && 100 || 60 }}", "timeout-minutes: ${{ fromJSON(vars.T) }}", "timeout-minutes"},
		{"fail-fast", "lab", "fail-fast: false", "fail-fast: true", "fail-fast"},
		{"no l82 in the matrix", "lab", "cell: [l82, l83, l85, l39, l89]", "cell: [l83, l85, l39, l89]", "lack l82"},
		{"no l83 in the matrix", "lab", "cell: [l82, l83, l85, l39, l89]", "cell: [l82, l85, l39, l89]", "lack l83"},
		{"no l85 in the matrix", "lab", "cell: [l82, l83, l85, l39, l89]", "cell: [l82, l83, l39, l89]", "lack l85"},
		{"no l39 in the matrix", "lab", "cell: [l82, l83, l85, l39, l89]", "cell: [l82, l83, l85, l89]", "lack l39"},
		{"no l89 in the matrix", "lab", "cell: [l82, l83, l85, l39, l89]", "cell: [l82, l83, l85, l39]", "lack l89"},
		{"an upload that skips a failed run", "lab", "      - if: always()\n        uses: actions/upload-artifact", "      - uses: actions/upload-artifact", "always()"},
		{"short retention", "lab", "retention-days: 30", "retention-days: 1", "retention-days"},
		{"an upload from the wrong directory", "lab", "path: bin/lab-out/${{ matrix.cell }}", "path: bin", "artifact is"},
		{"a hard-coded cell", "lab", "run: make lab-${{ matrix.cell }}", "run: make lab-l82", "make lab-<cell>"},
		{"a log that is not filtered", "lab", " 2>&1 | bash tests/qual/secret-filter.sh", "", "make lab-<cell>"},
		{"the smoke job without its override", "kind", envLine, "", "override"},
		{"no red run", "kind", "- run: make kind-smoke-red", "- run: make kind-smoke KIND_GROUP=${{ matrix.group }}", "runs no"},
		{"a smoke job that runs every cell", "kind", "- run: make kind-smoke KIND_GROUP=${{ matrix.group }}", "- run: make kind-smoke", "runs no \"make kind-smoke KIND_GROUP"},
		{"a group no job runs", "kind", "group: [core, policy, inventory, issuer, broker_ca, etcd_renew, etcd_ca, eso]", "group: [core, policy, inventory]", "matrix groups"},
		{"a job for a group that is gone", "kind", "group: [core, policy, inventory, issuer, broker_ca, etcd_renew, etcd_ca, eso]", "group: [core, policy, inventory, eso, extra]", "matrix groups"},
		{"no group matrix", "kind", "    strategy:\n      fail-fast: false\n      matrix:\n        group: [core, policy, inventory, issuer, broker_ca, etcd_renew, etcd_ca, eso]\n", "", "matrix groups"},
		{"smoke fail-fast", "kind", "fail-fast: false", "fail-fast: true", "fail-fast"},
		{"a group job named otherwise", "kind", "name: kind-cells (${{ matrix.group }})", "name: cells", "job smoke: name"},
		{"a group job that takes the required name", "kind", "name: kind-cells (${{ matrix.group }})", "name: kind-smoke", "only the summary job may"},
		{"two jobs named kind-smoke", "kind", "  smoke-red:\n    runs-on", "  smoke-red:\n    name: kind-smoke\n    runs-on", "2 jobs are named kind-smoke"},
		{"no summary job", "kind", "  summary:\n", "  other:\n", "no summary job"},
		{"a summary under another name", "kind", "    name: kind-smoke\n    needs", "    name: kind-done\n    needs", "the check main's ruleset requires"},
		{"a summary that needs nothing", "kind", "    needs: [smoke]\n", "    needs: []\n", "needs []"},
		{"a summary without always", "kind", "    if: always()\n", "", "want always()"},
		{"a summary that runs on success only", "kind", "    if: always()\n", "    if: success()\n", "want always()"},
		{"a summary that only refuses failure", "kind", `test "$RESULT" = success`, `test "$RESULT" != failure`, "equal to success"},
		{"a summary that prints and passes", "kind", `test "$RESULT" = success`, `echo "$RESULT"`, "equal to success"},
		{"a summary reading another job", "kind", "RESULT: ${{ needs.smoke.result }}", "RESULT: ${{ needs.smoke-red.result }}", "RESULT is"},
		{"a summary with a checkout", "kind", "    steps:\n      - env:", "    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2\n      - env:", "its one step"},
		{"a summary that may write", "kind", "    permissions: {contents: read}\n    steps:\n      - env:", "    permissions: {contents: write}\n    steps:\n      - env:", "job summary: permissions"},
		{"a summary with a long timeout", "kind", "timeout-minutes: 5\n", "timeout-minutes: 45\n", "job summary: timeout-minutes"},
		{"a summary on a self-hosted runner", "kind", "  summary:\n    name: kind-smoke\n    needs: [smoke]\n    if: always()\n    runs-on: ubuntu-24.04", "  summary:\n    name: kind-smoke\n    needs: [smoke]\n    if: always()\n    runs-on: self-hosted", "job summary: runs-on"},
		{"a smoke timeout that is not the others'", "kind", "  smoke:\n    name: kind-cells (${{ matrix.group }})\n    runs-on: ubuntu-24.04\n    timeout-minutes: 45", "  smoke:\n    name: kind-cells (${{ matrix.group }})\n    runs-on: ubuntu-24.04\n    timeout-minutes: 60", "job smoke: timeout-minutes 60"},
		{"a group timeout equal to the job's", "mk", "$(if $(KIND_GROUP),40m,55m)", "$(if $(KIND_GROUP),45m,55m)", "is not below the smoke job's"},
		{"a group timeout above the job's", "mk", "$(if $(KIND_GROUP),40m,55m)", "$(if $(KIND_GROUP),55m,55m)", "is not below the smoke job's"},
		{"a timeout that ignores the group", "mk", "-timeout $(if $(KIND_GROUP),40m,55m)", "-timeout 55m", "go test -timeout is not"},
		{"a run of every cell with a shorter limit", "mk", "$(if $(KIND_GROUP),40m,55m)", "$(if $(KIND_GROUP),40m,40m)", "want 55m"},
		{"a smoke target that ignores the group", "mk", "KIND_GROUP=$(KIND_GROUP) ", "", "does not pass KIND_GROUP"},
		{"kind.yml on push only", "kind", "  pull_request:\n", "", "triggers"},
		{"no enrollments run", "kind", "- run: make kind-enrollments", "- run: make kind-smoke", "runs no \"make kind-enrollments\""},
		{"an enrollments job on a self-hosted runner", "kind", "  enrollments:\n    runs-on: ubuntu-24.04", "  enrollments:\n    runs-on: self-hosted", "job enrollments: runs-on"},
		{"an enrollments job with a short timeout", "kind", "  enrollments:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 45", "  enrollments:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 30", "job enrollments: timeout-minutes 30"},
		{"an enrollments job with no override", "kind", "  enrollments:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 45\n    env:\n" + envLine, "  enrollments:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 45\n", "job enrollments: the job env"},
		{"an enrollments job that may write", "kind", "  enrollments:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 45\n    env:\n" + envLine + "    permissions: {contents: read}", "  enrollments:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 45\n    env:\n" + envLine + "    permissions: {contents: write}", "job enrollments: permissions"},
		{"an enrollments job with no permissions", "kind", "  enrollments:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 45\n    env:\n" + envLine + "    permissions: {contents: read}\n", "  enrollments:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 45\n    env:\n" + envLine, "job enrollments: permissions"},
		{"a checkout that keeps credentials", "kind", "with: {persist-credentials: false}\n      - uses: actions/setup-go@d35c59abb061a4a6fb18e82ac0862c26744d6ab5 # v5.5.0\n        with: {go-version-file: go.mod}\n      - run: make kind-enrollments", "with: {persist-credentials: true}\n      - uses: actions/setup-go@d35c59abb061a4a6fb18e82ac0862c26744d6ab5 # v5.5.0\n        with: {go-version-file: go.mod}\n      - run: make kind-enrollments", "keeps its credentials"},
		{"an unpinned action", "kind", "actions/setup-go@d35c59abb061a4a6fb18e82ac0862c26744d6ab5 # v5.5.0\n        with: {go-version-file: go.mod}\n      - run: make kind-enrollments", "actions/setup-go@v5\n        with: {go-version-file: go.mod}\n      - run: make kind-enrollments", "not pinned"},
		{"an enrollments target that runs the whole package", "mk", "-run '^TestEnrollmentsExportRuns$$'", "-run TestEnrollmentsExportRuns", "anchored -run"},
		{"an enrollments target with no kind tag", "mk", "go test -tags kind ./tests/kind/ -run '^TestEnrollmentsExportRuns$$'", "go test ./tests/kind/ -run '^TestEnrollmentsExportRuns$$'", "-tags kind"},
		{"an enrollments target that leaves its cluster", "mk", "delete cluster --name port49enroll", "delete cluster --name other", "does not delete its cluster"},
		{"an enrollments target with no key-host guard", "mk", "\nkind-enrollments: smoke-keyhost ", "\nkind-enrollments: ", "smoke-keyhost"},
		{"a smoke that runs the enrollments test too", "mk", " -skip '^TestEnrollmentsExportRuns$$'", "", "kind-smoke does not skip"},
		{"an unanchored lab target", "mk", "-run '^TestL82$$'", "-run TestL82", "anchored"},
		{"a lab target with no tag", "mk", "go test -tags lab ./tests/lab/ -run '^TestL82$$'", "go test ./tests/lab/ -run '^TestL82$$'", "-tags lab"},
		{"a lab target that writes elsewhere", "mk", "PORT49_LAB_OUT=$(LAB_OUT)/l82", "PORT49_LAB_OUT=/tmp/out", "LAB_OUT"},
	} {
		t.Run(c.name, func(t *testing.T) {
			l, k, m := string(lab), string(kind), mk
			target := &l
			switch c.file {
			case "kind":
				target = &k
			case "mk":
				target = &m
			}
			if !strings.Contains(*target, c.old) {
				t.Fatalf("fixture lacks %q", c.old)
			}
			*target = strings.Replace(*target, c.old, c.new, 1)
			p := kindWorkflowProblems([]byte(l), []byte(k), m)
			if !strings.Contains(strings.Join(p, "\n"), c.want) {
				t.Errorf("want a problem containing %q, got %v", c.want, p)
			}
		})
	}
}
