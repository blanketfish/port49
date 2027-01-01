package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The release workflow's own rules (plan 12b, Task 12), on top of the rules every workflow keeps
// (workflow_test.go): what runs it, who holds a token, what the publishing jobs may do, and
// that the release binary is the pinned one. Nothing here runs a workflow.

type step struct {
	ID   string            `yaml:"id"`
	Name string            `yaml:"name"`
	Uses string            `yaml:"uses"`
	Run  string            `yaml:"run"`
	If   string            `yaml:"if"`
	With map[string]any    `yaml:"with"`
	Env  map[string]string `yaml:"env"`

	ContinueOnError any `yaml:"continue-on-error"`
}

type job struct {
	Name string `yaml:"name"`
	If   string `yaml:"if"`

	ContinueOnError any               `yaml:"continue-on-error"`
	Env             map[string]string `yaml:"env"`
	Needs           any               `yaml:"needs"`
	Outputs         map[string]string `yaml:"outputs"`
	Concurrency     any               `yaml:"concurrency"`
	Environment     any               `yaml:"environment"`
	Permissions     map[string]any    `yaml:"permissions"`
	Steps           []step            `yaml:"steps"`
}

type flow struct {
	On          yaml.Node      `yaml:"on"`
	Permissions map[string]any `yaml:"permissions"`
	Concurrency any            `yaml:"concurrency"`
	Jobs        map[string]job `yaml:"jobs"`
}

func load(t *testing.T, path string) (flow, string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f flow
	if err := yaml.Unmarshal(raw, &f); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return f, string(raw)
}

func release(t *testing.T) (flow, string) { return load(t, "../../.github/workflows/release.yml") }

func allWorkflows(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, g := range []string{"*.yml", "*.yaml"} {
		files, _ := filepath.Glob("../../.github/workflows/" + g)
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			out[filepath.Base(f)] = string(b)
		}
	}
	if len(out) < 8 {
		t.Fatalf("found %d workflows, want the seven and release.yml", len(out))
	}
	return out
}

func TestReleaseRunsOnTagsOnly(t *testing.T) {
	f, _ := release(t)
	if f.On.Kind != yaml.MappingNode || len(f.On.Content) != 2 || f.On.Content[0].Value != "push" {
		t.Fatalf("release.yml's on is not exactly push: %v", triggers(f.On))
	}
	var push struct {
		Tags     []string `yaml:"tags"`
		Branches []string `yaml:"branches"`
	}
	if err := f.On.Content[1].Decode(&push); err != nil {
		t.Fatal(err)
	}
	if len(push.Tags) != 1 || push.Tags[0] != "v*" || len(push.Branches) != 0 {
		t.Errorf("push is tags %v branches %v, want exactly tags: ['v*']", push.Tags, push.Branches)
	}
}

func TestOnlyThePublishersHoldIDToken(t *testing.T) {
	for name, text := range allWorkflows(t) {
		f, _ := load(t, "../../.github/workflows/"+name)
		if !readOnly(f.Permissions) {
			t.Errorf("%s: top-level permissions are %v, want exactly contents: read", name, f.Permissions)
		}
		if strings.Contains(text, "write-all") {
			t.Errorf("%s: write-all", name)
		}
		for _, tr := range triggers(f.On) {
			if tr == "pull_request_target" {
				t.Errorf("%s: pull_request_target", name)
			}
		}
		for id, j := range f.Jobs {
			holds := j.Permissions["id-token"] != nil
			may := name == "release.yml" && (id == "pypi" || id == "goreleaser" || id == "image" || id == "chart")
			if holds && !may {
				t.Errorf("%s: job %s holds id-token", name, id)
			}
			if may && j.Permissions["id-token"] != "write" {
				t.Errorf("release.yml: job %s does not hold id-token: write", id)
			}
			if j.Permissions["pages"] != nil {
				t.Errorf("%s: job %s holds pages", name, id)
			}
		}
	}
	f, _ := release(t)
	for id, want := range map[string]string{"pypi": "pypi", "goreleaser": "release", "image": "release", "chart": "release"} {
		if f.Jobs[id].Environment != want {
			t.Errorf("job %s has environment %v, want %s", id, f.Jobs[id].Environment, want)
		}
	}
	for id, j := range f.Jobs {
		if _, named := map[string]bool{"pypi": true, "goreleaser": true, "image": true, "chart": true}[id]; !named && j.Environment != nil {
			t.Errorf("job %s names an environment (%v)", id, j.Environment)
		}
	}
	gf := galaxy(t)
	for id, j := range gf.Jobs {
		if want := map[bool]any{true: "galaxy", false: nil}[id == "galaxy"]; j.Environment != want {
			t.Errorf("galaxy.yml job %s has environment %v, want %v", id, j.Environment, want)
		}
	}
	// no job names github-pages: the docs deploy pushes the gh-pages branch, and Pages builds that
	// through GitHub's own pages-build job, which needs no environment and no OIDC token
	for name := range allWorkflows(t) {
		wf, _ := load(t, "../../.github/workflows/"+name)
		for id, j := range wf.Jobs {
			if j.Environment == nil {
				continue
			}
			var env string
			switch e := j.Environment.(type) {
			case string:
				env = e
			case map[string]any:
				env, _ = e["name"].(string)
			}
			if env == "github-pages" {
				t.Errorf("%s: job %s names environment %q", name, id, env)
			}
		}
	}
	// GALAXY_API_KEY is read once, in the galaxy job's publish step's env, and nowhere else
	for name, text := range allWorkflows(t) {
		n := strings.Count(text, "secrets.GALAXY_API_KEY")
		if want := map[bool]int{true: 1, false: 0}[name == "galaxy.yml"]; n != want {
			t.Errorf("%s names secrets.GALAXY_API_KEY %d times, want %d", name, n, want)
		}
	}
	for id, j := range gf.Jobs {
		for _, s := range j.Steps {
			for _, v := range s.Env {
				if strings.Contains(v, "GALAXY_API_KEY") && !(id == "galaxy" && strings.Contains(s.Run, "ansible-galaxy collection publish")) {
					t.Errorf("job %s: %s outside galaxy's publish step", id, v)
				}
			}
		}
	}
}

func envNames(m map[string]string) []string {
	var n []string
	for k := range m {
		n = append(n, k)
	}
	return n
}

func hasUses(j job, prefix string) bool {
	for _, s := range j.Steps {
		if strings.HasPrefix(s.Uses, prefix) {
			return true
		}
	}
	return false
}

func TestPublishJobsBuildNothing(t *testing.T) {
	f, _ := release(t)
	gf := galaxy(t)
	for id, j := range map[string]job{"pypi": f.Jobs["pypi"], "galaxy": gf.Jobs["galaxy"]} {
		if hasUses(j, "actions/checkout@") {
			t.Errorf("%s has a checkout", id)
		}
	}
	py := f.Jobs["pypi"]
	if len(py.Steps) != 2 || !strings.HasPrefix(py.Steps[0].Uses, "actions/download-artifact@") ||
		!strings.HasPrefix(py.Steps[1].Uses, "pypa/gh-action-pypi-publish@") {
		t.Errorf("pypi's steps are not exactly a download-artifact and the publish action: %+v", py.Steps)
	} else if py.Steps[1].With["skip-existing"] != true || py.Steps[1].With["packages-dir"] != "dist" {
		t.Errorf("pypi's publish options are %v, want packages-dir dist and skip-existing", py.Steps[1].With)
	}
	gx := gf.Jobs["galaxy"]
	if len(gx.Steps) != 4 || !strings.HasPrefix(gx.Steps[0].Uses, "actions/download-artifact@") ||
		!strings.HasPrefix(gx.Steps[1].Uses, "actions/setup-python@") || gx.Steps[2].Run == "" || gx.Steps[3].Run == "" {
		t.Fatalf("galaxy is not a download-artifact, a setup-python, a pip step and the publish step: %+v", gx.Steps)
	}
	if len(gx.Env) != 0 {
		t.Errorf("galaxy has job-level env %v (names only): the token env belongs on the publish step", envNames(gx.Env))
	}
	if gx.Steps[2].Run != "pip install --require-hashes -r requirements-release.txt" || len(gx.Steps[2].Env) != 0 {
		t.Errorf("galaxy's pip step is %q with env %v", gx.Steps[2].Run, envNames(gx.Steps[2].Env))
	}
	pub := gx.Steps[3]
	// the token reaches ansible-galaxy through its server config in the environment, never argv
	for _, bad := range []string{"--token", "--api-key", "GALAXY_API_KEY", "pip"} {
		if strings.Contains(pub.Run, bad) {
			t.Errorf("galaxy's publish text names %s", bad)
		}
	}
	if !strings.HasPrefix(pub.Run, "set +e\nansible-galaxy collection publish port49-client-*.tar.gz > publish.log 2>&1\n") {
		t.Errorf("galaxy's publish text is %q", pub.Run)
	}
	if pub.Env["ANSIBLE_GALAXY_SERVER_LIST"] != "public" ||
		pub.Env["ANSIBLE_GALAXY_SERVER_PUBLIC_URL"] != "https://galaxy.ansible.com/" ||
		pub.Env["ANSIBLE_GALAXY_SERVER_PUBLIC_TOKEN"] != "${{ secrets.GALAXY_API_KEY }}" || len(pub.Env) != 3 {
		t.Errorf("galaxy's publish env is %v (names only)", envNames(pub.Env))
	}
	// no step but the publish holds the token, and no step that holds it runs pip
	for id, j := range gf.Jobs {
		for i, s := range j.Steps {
			if _, held := s.Env["ANSIBLE_GALAXY_SERVER_PUBLIC_TOKEN"]; held && !(id == "galaxy" && i == 3) {
				t.Errorf("job %s step %d holds the Galaxy token", id, i)
			}
		}
	}
	for id, j := range map[string]job{"build-python": f.Jobs["build-python"], "build-galaxy": gf.Jobs["build-galaxy"]} {
		if j.Permissions["id-token"] != nil || j.Environment != nil {
			t.Errorf("%s holds a token or an environment", id)
		}
		installs := 0
		for _, s := range j.Steps {
			for _, ln := range strings.Split(s.Run, "\n") {
				if strings.Contains(ln, "pip install") {
					installs++
					if ln != "pip install --require-hashes -r packaging/requirements-release.txt" {
						t.Errorf("%s installs with %q", id, ln)
					}
				}
			}
		}
		if installs != 1 {
			t.Errorf("%s has %d pip installs, want the one hash-pinned", id, installs)
		}
	}
	// the galaxy build hands its requirements file on with the tarball
	found := false
	for _, s := range gf.Jobs["build-galaxy"].Steps {
		found = found || strings.Contains(s.Run, "cp packaging/requirements-release.txt galaxy-dist/")
	}
	if !found {
		t.Error("build-galaxy does not put requirements-release.txt in its artifact")
	}
}

func TestCheckoutsKeepNoCredentials(t *testing.T) {
	f, _ := release(t)
	jobs := map[string]job{}
	for id, j := range f.Jobs {
		jobs[id] = j
	}
	for id, j := range galaxy(t).Jobs {
		jobs["galaxy.yml "+id] = j
	}
	for id, j := range jobs {
		for _, s := range j.Steps {
			if !strings.HasPrefix(s.Uses, "actions/checkout@") {
				continue
			}
			if s.With["persist-credentials"] != false {
				t.Errorf("job %s: checkout persist-credentials is %v, want false (GoReleaser takes GITHUB_TOKEN from env)", id, s.With["persist-credentials"])
			}
		}
	}
}

func TestGoReleaserIsThePinnedBinary(t *testing.T) {
	for name, text := range allWorkflows(t) {
		if strings.Contains(text, "goreleaser/goreleaser-action") {
			t.Errorf("%s uses goreleaser-action", name)
		}
	}
	f, _ := release(t)
	// a draft release, then the attestation over the real artifacts; the undraft is the publish job's
	var order []string
	for _, s := range f.Jobs["goreleaser"].Steps {
		switch {
		case strings.TrimSpace(s.Run) == "make release-packages":
			order = append(order, "release")
			if s.Env["GITHUB_TOKEN"] != "${{ secrets.GITHUB_TOKEN }}" {
				t.Error("make release-packages does not take GITHUB_TOKEN from env")
			}
		case strings.HasPrefix(s.Uses, "actions/attest-build-provenance@"):
			order = append(order, "attest")
		case strings.Contains(s.Run, "--draft=false"):
			t.Error("the goreleaser job undrafts the release before the image, chart and PyPI have published")
		case s.Run != "":
			t.Errorf("the goreleaser job runs %q", s.Run)
		}
	}
	if strings.Join(order, ",") != "release,attest" {
		t.Errorf("the goreleaser job's order is %v, want release, attest", order)
	}
	gr, _ := os.ReadFile("../../.goreleaser.yaml")
	if !regexp.MustCompile(`(?m)^release:\n  draft: true$`).Match(gr) {
		t.Error(".goreleaser.yaml does not create a draft release")
	}
	mk, _ := os.ReadFile("../../Makefile")
	if !strings.Contains(string(mk), "\nrelease-packages: bin/goreleaser-$(GORELEASER_VERSION)\n"+
		"\ttest -s \"packaging/release-notes/$${GITHUB_REF_NAME:?}.md\"\n"+
		"\tbin/goreleaser-$(GORELEASER_VERSION) release --clean --release-notes \"packaging/release-notes/$${GITHUB_REF_NAME:?}.md\"\n\n") {
		t.Error("make release-packages is not the pinned binary's release --clean with the release notes of its tag")
	}
	if !regexp.MustCompile(`(?m)^bin/goreleaser-\$\(GORELEASER_VERSION\):\n(.*\n)*?\techo "\$\(GORELEASER_SHA256_\$\(GORELEASER_ARCH\)\)  bin/goreleaser.tar.gz" \| sha256sum -c -\n\ttar `).Match(mk) {
		t.Error("the binary is extracted before its sha256 is checked, or not checked")
	}
}

func TestEveryActionIsPinnedBySHA(t *testing.T) {
	sha := regexp.MustCompile(`@[0-9a-f]{40}( |$)`)
	for name, text := range allWorkflows(t) {
		for i, ln := range strings.Split(text, "\n") {
			tl := strings.TrimSpace(ln)
			if strings.HasPrefix(tl, "#") {
				continue
			}
			if _, after, ok := strings.Cut(tl, "uses:"); ok && !sha.MatchString(after) {
				t.Errorf("%s:%d: %s", name, i+1, tl)
			}
		}
	}
}

// The image job's builder and SBOM scanner are images that Docker's tools would take by a tag. Both are named by digest, and the
// Dockerfile names no frontend image and no base image without one.
func TestTheImageBuildIsPinnedByDigest(t *testing.T) {
	f, _ := release(t)
	pinned := regexp.MustCompile(`^(image|generator)=[a-z/-]+:v?[0-9.]+@sha256:[0-9a-f]{64}$`)
	found := 0
	for _, s := range f.Jobs["image"].Steps {
		for action, input := range map[string]string{"docker/setup-buildx-action@": "driver-opts", "docker/build-push-action@": "sbom"} {
			if !strings.HasPrefix(s.Uses, action) {
				continue
			}
			found++
			if v, _ := s.With[input].(string); !pinned.MatchString(v) {
				t.Errorf("%s: %s is %v, want an image with a version and a digest", s.Uses, input, s.With[input])
			}
		}
	}
	if found != 2 {
		t.Errorf("the image job has %d of the builder and the build steps, want 2", found)
	}
	stages := map[string]bool{"scratch": true}
	for i, l := range strings.Split(readRepo(t, "Dockerfile"), "\n") {
		if strings.HasPrefix(l, "# syntax=") {
			t.Errorf("Dockerfile:%d names a frontend image: the one in BuildKit is enough", i+1)
		}
		w := strings.Fields(l)
		if len(w) < 2 || w[0] != "FROM" {
			continue
		}
		if strings.HasPrefix(w[1], "--") {
			w = w[1:]
		}
		if !stages[w[1]] && !regexp.MustCompile(`@sha256:[0-9a-f]{64}$`).MatchString(w[1]) {
			t.Errorf("Dockerfile:%d: %s has no digest", i+1, w[1])
		}
		stages[w[len(w)-1]] = true
	}
}

func TestNoWorkflowTracesShell(t *testing.T) {
	for name, text := range allWorkflows(t) {
		for _, bad := range []string{"set -x", "ACTIONS_STEP_DEBUG", "ACTIONS_RUNNER_DEBUG"} {
			for _, ln := range strings.Split(text, "\n") {
				if !strings.HasPrefix(strings.TrimSpace(ln), "#") && strings.Contains(ln, bad) {
					t.Errorf("%s names %s", name, bad)
				}
			}
		}
	}
}

// The image's tags: :latest only when the tag has no hyphen, and the digest that is attested is
// the one the build pushed.
func TestTheImageJobTagsAndAttests(t *testing.T) {
	f, _ := release(t)
	j := f.Jobs["image"]
	var tags, build, attest *step
	for i, s := range j.Steps {
		switch {
		case strings.Contains(s.Run, "port49:latest"):
			tags = &j.Steps[i]
		case strings.HasPrefix(s.Uses, "docker/build-push-action@"):
			build = &j.Steps[i]
		case strings.HasPrefix(s.Uses, "actions/attest-build-provenance@"):
			attest = &j.Steps[i]
		}
	}
	if tags == nil || build == nil || attest == nil {
		t.Fatal("the image job lacks its tags step, build or attestation")
	}
	if !strings.Contains(tags.Run, `case "$version" in *-*) ;; *) echo "ghcr.io/blanketfish/port49:latest" ;; esac`) {
		t.Error("the :latest tag is not withheld from a pre-release")
	}
	if build.With["target"] != "port49" || build.With["platforms"] != "linux/amd64,linux/arm64" || build.With["push"] != true {
		t.Errorf("the build's options are %v", build.With)
	}
	if attest.With["subject-digest"] != "${{ steps.build.outputs.digest }}" || attest.With["push-to-registry"] != true {
		t.Errorf("the attestation's options are %v", attest.With)
	}
	// image and chart push after goreleaser's draft and attestation succeeded
	for _, id := range []string{"image", "chart"} {
		got := false
		if need, ok := f.Jobs[id].Needs.([]any); ok {
			for _, n := range need {
				got = got || n == "goreleaser"
			}
		}
		if !got {
			t.Errorf("%s does not need goreleaser", id)
		}
	}
	// the jobs that publish wait for every check and build, and PyPI publishes last
	for _, id := range []string{"pypi"} {
		need, _ := f.Jobs[id].Needs.([]any)
		got := map[string]bool{}
		for _, n := range need {
			got[n.(string)] = true
		}
		for _, w := range []string{"goreleaser", "image", "chart"} {
			if !got[w] {
				t.Errorf("%s does not wait for %s", id, w)
			}
		}
	}
}

// jobNeeds is the job's needs as a list; an entry that is not a string fails the test.
func jobNeeds(t *testing.T, id string, j job) []string {
	t.Helper()
	switch n := j.Needs.(type) {
	case string:
		return []string{n}
	case []any:
		var out []string
		for _, x := range n {
			s, ok := x.(string)
			if !ok {
				t.Fatalf("release.yml job %s has a needs entry that is not a string: %T", id, x)
			}
			out = append(out, s)
		}
		return out
	}
	return nil
}

// Every publishing job waits for check, and check refuses a tag that is not on main and a tag
// that disagrees with the version files: a release from an unreviewed commit never publishes.
func TestEveryPublishingJobWaitsForTheCheck(t *testing.T) {
	f, _ := release(t)
	for id, j := range f.Jobs {
		if id == "check" {
			continue
		}
		needs := jobNeeds(t, id, j)
		found := false
		for _, n := range needs {
			found = found || n == "check"
		}
		if !found {
			t.Errorf("job %s does not need check (needs %v)", id, needs)
		}
	}
	var runs []string
	for _, s := range f.Jobs["check"].Steps {
		if s.Run != "" {
			runs = append(runs, strings.TrimSpace(s.Run))
		}
		if strings.HasPrefix(s.Uses, "actions/checkout@") && s.With["fetch-depth"] != 0 {
			t.Errorf("check's checkout has fetch-depth %v, want 0 (the ancestor test needs main)", s.With["fetch-depth"])
		}
	}
	for _, want := range []string{
		`go run ./tests/ci/cmd/versioncheck -tag "$GITHUB_REF_NAME"`,
		`make yubico-roots-check`,
		`git merge-base --is-ancestor "$GITHUB_SHA" origin/main || { echo "tag is not on main"; exit 1; }`,
	} {
		found := false
		for _, r := range runs {
			found = found || r == want
		}
		if !found {
			t.Errorf("check does not run %q", want)
		}
	}
}

// The publish step's exit status, run for real with a stub ansible-galaxy: success, a refusal
// that is not "already exists", the anchored refusal, and the phrase on a line that is not
// Galaxy's error. Only the first and the third pass.
func TestTheGalaxyPublishStepPassesOnlyOnSuccessOrAnExistingVersion(t *testing.T) {
	f := galaxy(t)
	run := f.Jobs["galaxy"].Steps[3].Run
	const existing = "[ERROR]: GalaxyError: Error when publishing collection to public (https://galaxy.ansible.com/api/) (HTTP Code: 400, Message: Collection version already exists Code: conflict)\n"
	for _, c := range []struct {
		name, out string
		rc        int
		pass      bool
	}{
		{"success", "published\n", 0, true},
		{"unrelated failure", "[ERROR]: GalaxyError: Error when publishing collection to public (https://galaxy.ansible.com/api/) (HTTP Code: 401, Message: Invalid token Code: unauthorized)\n", 1, false},
		{"existing version", existing, 1, true},
		{"phrase off the error line", "note: the thing already exists\n", 1, false},
		{"phrase after an unanchored prefix", "x " + existing, 1, false},
		{"a 400 that says exists but not already", "[ERROR]: GalaxyError: Error when publishing collection to public (https://galaxy.ansible.com/api/) (HTTP Code: 400, Message: Namespace exists but you do not own it Code: forbidden)\n", 1, false},
		{"another server's refusal", "[ERROR]: GalaxyError: Error when publishing collection to other (https://example.invalid/) (HTTP Code: 400, Message: Collection version already exists Code: conflict)\n", 1, false},
		{"the configured URL without /api/", "[ERROR]: GalaxyError: Error when publishing collection to public (https://galaxy.ansible.com/) (HTTP Code: 400, Message: Collection version already exists Code: conflict)\n", 1, false},
		{"no output at all", "", 1, false},
	} {
		dir := t.TempDir()
		stub := "#!/bin/sh\nprintf '%s' \"$STUB_OUT\"\nexit $STUB_RC\n"
		if err := os.WriteFile(filepath.Join(dir, "ansible-galaxy"), []byte(stub), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "port49-client-1.0.0.tar.gz"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("bash", "-eo", "pipefail", "-c", run)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin", "STUB_OUT=" + c.out, "STUB_RC=" + strconv.Itoa(c.rc)}
		err := cmd.Run()
		if (err == nil) != c.pass {
			t.Errorf("%s: step passed=%v, want %v", c.name, err == nil, c.pass)
		}
	}
}

// Every `make X` a workflow runs is a target the Makefile defines: release.yml once ran `make bin/helm`,
// which did not exist, and only a tag would have shown it. A target that carries a make variable is
// not checked here, and neither is a `make lab-...` in a comment.
func TestEveryMakeTargetAWorkflowRunsExists(t *testing.T) {
	mk, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	defined := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^([A-Za-z0-9_./-]+):`).FindAllStringSubmatch(string(mk), -1) {
		defined[m[1]] = true
	}
	for _, m := range regexp.MustCompile(`(?m)^\.PHONY:(.*)$`).FindAllStringSubmatch(string(mk), -1) {
		for _, w := range strings.Fields(m[1]) {
			defined[w] = true
		}
	}
	ran := 0
	for name := range allWorkflows(t) {
		f, _ := load(t, "../../.github/workflows/"+name)
		for jn, j := range f.Jobs {
			for _, s := range j.Steps {
				for _, line := range strings.Split(s.Run, "\n") {
					line = regexp.MustCompile(`\$\{\{[^}]*\}\}`).ReplaceAllString(line, "$$X")
					line = regexp.MustCompile(`\d?>&?\d*`).ReplaceAllString(line, " ")
					for _, m := range regexp.MustCompile(`(?:^|[\s;&|(])make\s+((?:[A-Za-z0-9_./$=-]+\s*)+)`).FindAllStringSubmatch(line, -1) {
						for _, target := range strings.Fields(m[1]) {
							if strings.ContainsAny(target, "=$") {
								continue
							}
							ran++
							if !defined[target] {
								t.Errorf("%s job %s runs `make %s`, which the Makefile does not define", name, jn, target)
							}
						}
					}
				}
			}
		}
	}
	if ran < 10 {
		t.Errorf("found %d make targets in the workflows, want many more", ran)
	}
}

// The release leaves draft last: a draft is the one thing a user can see, and a re-run after a failed
// publisher must find it still a draft. The final job waits for every publisher and holds the one write.
func TestTheReleaseLeavesDraftOnlyAfterEveryPublisher(t *testing.T) {
	f, _ := release(t)
	j, ok := f.Jobs["publish"]
	if !ok {
		t.Fatal("release.yml has no publish job")
	}
	var needs []string
	if n, ok := j.Needs.([]any); ok {
		for _, x := range n {
			needs = append(needs, x.(string))
		}
	}
	sort.Strings(needs)
	if got, want := strings.Join(needs, ","), "chart,check,goreleaser,image,pypi"; got != want {
		t.Errorf("publish needs %s, want %s", got, want)
	}
	if len(j.Permissions) != 1 || j.Permissions["contents"] != "write" {
		t.Errorf("publish permissions are %v, want exactly contents: write", j.Permissions)
	}
	var edits int
	for _, s := range j.Steps {
		if strings.TrimSpace(s.Run) == `gh release edit "$GITHUB_REF_NAME" --draft=false` {
			edits++
			if s.Env["GH_TOKEN"] != "${{ secrets.GITHUB_TOKEN }}" || s.Env["GH_REPO"] != "${{ github.repository }}" {
				t.Error("the undraft step lacks GH_TOKEN or GH_REPO in env")
			}
		} else if s.Run != "" || s.Uses != "" {
			t.Errorf("publish runs more than the undraft: %q %q", s.Run, s.Uses)
		}
	}
	if edits != 1 {
		t.Errorf("publish undrafts %d times, want 1", edits)
	}
	for id, other := range f.Jobs {
		if id == "publish" {
			continue
		}
		for _, s := range other.Steps {
			if strings.Contains(s.Run, "--draft=false") {
				t.Errorf("job %s undrafts the release", id)
			}
		}
	}
}

// A re-run after a later job failed must not trip over the first run's draft or its assets.
func TestGoReleaserReplacesItsOwnDraftOnARerun(t *testing.T) {
	gr, err := os.ReadFile("../../.goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Release map[string]any `yaml:"release"`
	}
	if err := yaml.Unmarshal(gr, &cfg); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]any{"draft": true, "replace_existing_draft": true, "replace_existing_artifacts": true, "prerelease": "auto"} {
		if cfg.Release[k] != want {
			t.Errorf("release.%s is %v, want %v", k, cfg.Release[k], want)
		}
	}
	_, text := release(t)
	if !strings.Contains(text, "replace_existing") || strings.Contains(text, "GoReleaser's own rules") {
		t.Error("release.yml's re-run comment still says the release is replaced by GoReleaser's own rules, not by the settings that do it")
	}
}

// `make lab` runs every test under tests/lab, and the kind and compose labs (L82 to L85) belong to CI
// and to their own targets: a harness that boots clusters must not start on the lab machine because a
// platform run walked past it. Each skips unless its variable is 1, as TestL69 does, and only its own
// make target sets it.
func TestTheCIOnlyLabsAreOptIn(t *testing.T) {
	mk, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"82", "83", "84", "85"} {
		v := "PORT49_LAB_L" + n
		src, err := os.ReadFile("../../tests/lab/l" + n + "_test.go")
		if err != nil {
			t.Fatal(err)
		}
		fn := regexp.MustCompile(`(?s)func TestL` + n + `\(t \*testing\.T\) \{\n\tif os\.Getenv\("` + v + `"\) != "1" \{\n\t\tt\.Skip\(`)
		if !fn.Match(src) {
			t.Errorf("TestL%s does not skip first unless %s=1", n, v)
		}
		set := regexp.MustCompile(`(?m)^lab-l` + n + `:.*\n(?:\t.*\n)*?[^\n]*` + v + `=1[^\n]*-run '\^TestL` + n + `\$\$'`)
		if !set.Match(mk) {
			t.Errorf("make lab-l%s does not set %s=1 on the go test that runs TestL%s", n, v, n)
		}
	}
}

// The chart's helm-tagged checks run on real helm in CI; `make test` never builds them.
func TestTheHelmTestRunsInCI(t *testing.T) {
	f, _ := load(t, "../../.github/workflows/test.yml")
	j, ok := f.Jobs["helm"]
	if !ok {
		t.Fatal("test.yml has no helm job")
	}
	found := false
	for _, s := range j.Steps {
		found = found || strings.TrimSpace(s.Run) == "make helm-test"
	}
	if !found {
		t.Error("the helm job does not run make helm-test")
	}
}

// The chart is attested like the image: the attestation names the digest helm pushed, read from its own
// output, and the registry gets the provenance (a chart pulled by tag alone could otherwise be anything).
func TestTheChartJobAttestsThePushedDigest(t *testing.T) {
	_, text := release(t)
	i := strings.Index(text, "\n  chart:")
	j := strings.Index(text, "\n  build-python:")
	if i < 0 || j < i {
		t.Fatal("cannot find the chart job")
	}
	job := text[i:j]
	for _, want := range []string{"actions/attest-build-provenance@", "subject-name: ghcr.io/blanketfish/charts/port49",
		"subject-digest: ${{ steps.push.outputs.digest }}", "push-to-registry: true", "sed -n 's/^Digest: //p'"} {
		if !strings.Contains(job, want) {
			t.Errorf("the chart job lacks %q", want)
		}
	}
}

// lab-hosted.yml runs L84's systemd cells on a hosted runner (plan 12c, Task 14). It is opt-in by label,
// holds no id-token, and builds the three images TestL84 refuses to run without (it pulls and builds
// nothing itself), the etcd one by digest.
func TestLabHostedIsLabelGatedAndHoldsNoIDToken(t *testing.T) {
	f, raw := load(t, "../../.github/workflows/lab-hosted.yml")
	var on struct {
		PullRequest struct {
			Types []string `yaml:"types"`
		} `yaml:"pull_request"`
	}
	if err := f.On.Decode(&on); err != nil {
		t.Fatalf("triggers are not a mapping with pull_request alone (never a push): %v", err)
	}
	if strings.Join(on.PullRequest.Types, ",") != "labeled,synchronize" {
		t.Errorf("pull_request types %v, want labeled and synchronize", on.PullRequest.Types)
	}
	if v, ok := f.Permissions["contents"]; !ok || v != "read" || len(f.Permissions) != 1 {
		t.Errorf("workflow permissions %v, want contents: read alone", f.Permissions)
	}
	if len(f.Jobs) != 1 {
		t.Fatalf("%d jobs, want one", len(f.Jobs))
	}
	for id, j := range f.Jobs {
		if len(j.Permissions) != 1 || j.Permissions["contents"] != "read" {
			t.Errorf("job %s permissions %v, want contents: read alone", id, j.Permissions)
		}
		// Built from two pieces: only the guard and its test may name the override
		// (sdtest's TestTheKeyHostEscapeIsOnlyOnHostedRunners).
		keyHost := "PORT49_SMOKE_" + "ON_KEY_HOST"
		if j.Env[keyHost] != "1" {
			t.Errorf("job %s does not set the key-host override to \"1\"", id)
		}
	}
	if regexp.MustCompile(`id-token`).MatchString(raw) {
		t.Error("lab-hosted.yml mentions id-token")
	}
	for id, j := range f.Jobs {
		for _, want := range []string{
			"contains(github.event.pull_request.labels.*.name, 'lab-hosted')",
			"github.event.label.name == 'lab-hosted'",
		} {
			if !strings.Contains(j.If, want) {
				t.Errorf("job %s: its if lacks %q: %q", id, want, j.If)
			}
		}
	}
	// the order matters: the images exist before TestL84 looks for them
	var runs []string
	for _, j := range f.Jobs {
		for _, s := range j.Steps {
			if s.Run != "" {
				runs = append(runs, s.Run)
			}
		}
	}
	at := func(re string) int {
		for i, r := range runs {
			if regexp.MustCompile(re).MatchString(r) {
				return i
			}
		}
		t.Errorf("no run step matches %s", re)
		return -1
	}
	img := at(`(?m)^make image\b`)
	setup := at(`docker build --target setup -t port49-setup:dev \.`)
	pull := at(`docker pull gcr\.io/etcd-development/etcd:v3\.6\.15@sha256:[0-9a-f]{64}\b`)
	tag := at(`docker tag gcr\.io/etcd-development/etcd:v3\.6\.15@sha256:[0-9a-f]{64} gcr\.io/etcd-development/etcd:v3\.6\.15$`)
	sys := at(`make lab-l84-systemd CELLS_OUT=bin/lab-out/l84/cells\.json .*secret-filter\.sh`)
	host := at(`make lab-l84-host CELLS_OUT=bin/lab-out/l84/cells\.json .*secret-filter\.sh`)
	merge := at(`make lab-l84 L84_NOTE="\$GITHUB_WORKSPACE/bin/lab-out/l84/L84-systemd-docker\.md" A_CELLS=bin/lab-out/l84/cells\.json .*secret-filter\.sh`)
	if img >= 0 && setup >= 0 && pull >= 0 && tag >= 0 && sys >= 0 && host >= 0 && merge >= 0 {
		if tag < pull || max(img, setup, tag) > sys || sys > host || host > merge {
			t.Errorf("order is image %d, setup %d, pull %d, tag %d, systemd %d, host %d, merge %d; want the three images (pull before tag), then the container's cells, then the host cells (they add to the same cells.json), then lab-l84", img, setup, pull, tag, sys, host, merge)
		}
	}
	// the host cells and the note still run when the container step fails: they are the register's answer
	for _, j := range f.Jobs {
		for _, s := range j.Steps {
			if strings.Contains(s.Run, "make lab-l84-host") || strings.Contains(s.Run, "make lab-l84 ") {
				if s.If != "always() && !cancelled()" {
					t.Errorf("step %q: its if is %q, want always() && !cancelled()", s.Run, s.If)
				}
			}
		}
	}
	// the note is written where the artifact picks it up (an absolute path: go test runs in tests/lab)
	mk, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?m)^L84_NOTE \?= \$\(CURDIR\)/tests/lab/results/L84-systemd-docker\.md$`).Match(mk) ||
		!regexp.MustCompile(`(?m)^\tPORT49_L84_NOTE=\$\(abspath \$\(L84_NOTE\)\) `).Match(mk) {
		t.Error("the Makefile does not make the L84 note path overridable with ?= and pass it as PORT49_L84_NOTE")
	}
	// go test runs in tests/lab and tests/systemd, so a relative path would land in the wrong directory
	for _, want := range []string{
		`PORT49_L84_NOTE=$(abspath $(L84_NOTE))`,
		`PORT49_L84_A_CELLS=$(abspath $(A_CELLS))`,
		`PORT49_L84_CELLS_OUT=$(abspath $(CELLS_OUT))`,
	} {
		if !strings.Contains(string(mk), want) {
			t.Errorf("the Makefile does not pass %s", want)
		}
	}
	if !strings.Contains(raw, "path: bin/lab-out/l84") {
		t.Error("the artifact is not bin/lab-out/l84")
	}
}

// galaxy is galaxy.yml, which publishes the Ansible collection by hand after a release.
func galaxy(t *testing.T) flow {
	t.Helper()
	f, _ := load(t, "../../.github/workflows/galaxy.yml")
	return f
}

// The release never waits for Ansible Galaxy: it names it in no job, and galaxy.yml starts only by hand, on a release tag of main.
func TestGalaxyIsNoPartOfTheRelease(t *testing.T) {
	rel, _ := release(t)
	for id, j := range rel.Jobs {
		if strings.Contains(id, "galaxy") || j.Environment == "galaxy" {
			t.Errorf("release.yml job %s publishes to Galaxy: an outage there would hold the release", id)
		}
		for _, s := range j.Steps {
			if strings.Contains(s.Run, "galaxy") {
				t.Errorf("release.yml job %s runs %q", id, s.Run)
			}
		}
	}
	f := galaxy(t)
	if got := triggers(f.On); len(got) != 1 || got[0] != "workflow_dispatch" {
		t.Errorf("galaxy.yml starts on %v, want workflow_dispatch alone", got)
	}
	var runs []string
	for _, s := range f.Jobs["check"].Steps {
		runs = append(runs, s.Run)
	}
	all := strings.Join(runs, "\n")
	for _, w := range []string{`"$GITHUB_REF_TYPE" = tag`, `git merge-base --is-ancestor "$GITHUB_SHA" origin/main`, `versioncheck -tag "$GITHUB_REF_NAME"`} {
		if !strings.Contains(all, w) {
			t.Errorf("galaxy.yml's check does not run %s", w)
		}
	}
	if got := jobNeeds(t, "build-galaxy", f.Jobs["build-galaxy"]); strings.Join(got, ",") != "check" {
		t.Errorf("build-galaxy needs %v, want check", got)
	}
	if got := jobNeeds(t, "galaxy", f.Jobs["galaxy"]); strings.Join(got, ",") != "check,build-galaxy" {
		t.Errorf("galaxy needs %v, want check and build-galaxy", got)
	}
}

// attest-build-provenance reads the registry's sign-in from Docker's config alone, and helm registry login writes Helm's own: v0.1.0's
// chart was pushed and could not be attested.
func TestAJobThatPushesAnAttestationSignsInWithDocker(t *testing.T) {
	f, _ := release(t)
	n := 0
	for id, j := range f.Jobs {
		signedIn := false
		for _, s := range j.Steps {
			if strings.HasPrefix(s.Uses, "docker/login-action@") && s.With["registry"] == "ghcr.io" {
				signedIn = true
			}
			if !strings.HasPrefix(s.Uses, "actions/attest-build-provenance@") || s.With["push-to-registry"] != true {
				continue
			}
			n++
			if !signedIn {
				t.Errorf("release.yml job %s pushes an attestation to the registry with no docker/login-action before it", id)
			}
		}
	}
	if n < 2 {
		t.Fatalf("%d jobs push an attestation, want the image's and the chart's", n)
	}
}
