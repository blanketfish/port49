package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const page = "sudo apt install ./port49_<version>_amd64.deb\nPORT49_VERSION=0.1.0\n  PORT49_VERSION: \"0.1.0\"   # raise it\ngit checkout v<old-version>\n" +
	"[a](https://github.com/blanketfish/port49/blob/main/CONTRIBUTING.md) https://raw.githubusercontent.com/blanketfish/port49/main/deploy/alerts/port49.rules.yaml\n" +
	"[c](https://github.com/other/thing/blob/main/a.md)\n"

func TestVersionFor(t *testing.T) {
	tags := []string{"v1.3.0-rc1", "v1.2.0", "v1.1.0"}
	for ref, want := range map[string]struct {
		version string
		release bool
	}{
		"refs/tags/v1.1.0":     {"1.1.0", true},
		"refs/heads/main":      {"1.2.0", false},
		"refs/pull/7/merge":    {"1.2.0", false},
		"refs/tags/v1.3.0-rc1": {"1.2.0", false},
	} {
		if v, r := versionFor(ref, tags); v != want.version || r != want.release {
			t.Errorf("%s: %q %v, want %q %v", ref, v, r, want.version, want.release)
		}
	}
	if v, _ := versionFor("refs/heads/main", nil); v != "" {
		t.Errorf("before the first release: %q", v)
	}
}

func TestTheReleaseIsWrittenIntoThePages(t *testing.T) {
	root := t.TempDir()
	write := func(p string) {
		p = filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(page), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	files := []string{"docs/site/use/a.md", "docs/site/agents/a.md", "deploy/systemd/README.md", "deploy/compose/README.md", "deploy/helm/port49/README.md", "deploy/device-aaa/README.md"}
	for _, args := range [][]string{{"init", "-q"}, {"-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "--allow-empty", "-m", "x"}} {
		if out, err := exec.Command("git", append([]string{"-C", root, "-c", "core.hooksPath=/dev/null"}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git: %v %s", err, out)
		}
	}
	try := func(ref string) string {
		for _, f := range files {
			write(f)
		}
		v, err := run(root, ref)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	read := func(p string) string {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(p)))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if v := try("refs/heads/main"); v != "" || read(files[0]) != page {
		t.Errorf("before the first release a page was changed (%q)", v)
	}
	if out, err := exec.Command("git", "-C", root, "-c", "tag.gpgsign=false", "tag", "v2.3.4").CombinedOutput(); err != nil {
		t.Fatalf("git tag: %v %s", err, out)
	}
	try("refs/tags/v2.3.4")
	for _, f := range files {
		got, agents := read(f), strings.Contains(f, "agents")
		for _, want := range []string{"port49/blob/v2.3.4/CONTRIBUTING.md", "port49/v2.3.4/deploy/alerts/port49.rules.yaml", "other/thing/blob/main/a.md", "v<old-version>"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s lacks %q:\n%s", f, want, got)
			}
		}
		if strings.Contains(got, "<version>") != agents || strings.Contains(got, "PORT49_VERSION=2.3.4\n") == agents || strings.Contains(got, `PORT49_VERSION: "2.3.4"`) == agents {
			t.Errorf("%s: the version is wrong:\n%s", f, got)
		}
	}
	try("refs/heads/main")
	if got := read(files[0]); !strings.Contains(got, "port49_2.3.4_amd64") || !strings.Contains(got, "port49/blob/main/CONTRIBUTING.md") {
		t.Errorf("main has the newest release in its commands and links to main:\n%s", got)
	}
}
