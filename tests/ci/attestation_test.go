package ci

import (
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

const (
	signerFlag = "--signer-workflow blanketfish/port49/.github/workflows/release.yml"
	noLoose    = "packaging/release-notes/v0.1.0.md" // a released text stays as it is
)

var (
	verifyCommand = regexp.MustCompile("gh attestation verify(?:[^\n`\\\\]|\\\\[^\n]|\\\\\n|[^\n`]\n  +--)*")
	tagFlag       = regexp.MustCompile(`--source-ref "?refs/tags/v(<version>|\$\{PORT49_VERSION\})`)
)

// looseVerifies are the attestation checks in text that accept a build from another workflow, or from anything but the release's tag.
func looseVerifies(text string) (loose []string, all int) {
	for _, c := range verifyCommand.FindAllString(text, -1) {
		all++
		if !strings.Contains(c, "--repo blanketfish/port49") || !strings.Contains(c, signerFlag) || !tagFlag.MatchString(c) {
			loose = append(loose, c)
		}
	}
	return loose, all
}

// Every attestation check that a page or README shows names the release workflow and the release's tag.
func TestEveryAttestationCheckNamesTheWorkflowAndTheTag(t *testing.T) {
	out, err := exec.Command("git", "-C", "../..", "ls-files", "-co", "--exclude-standard", "*.md", "deploy/*.yaml").Output()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, f := range strings.Fields(string(out)) {
		if f == noLoose || strings.HasPrefix(f, "docs/design/") || strings.HasPrefix(f, "docs/superpowers/") {
			continue
		}
		text := readRepo(t, f)
		if v, ok := strings.CutPrefix(f, "packaging/release-notes/v"); ok {
			// A release's own text names its own version, and no other.
			text = strings.ReplaceAll(text, "refs/tags/v"+strings.TrimSuffix(v, ".md")+"\n", "refs/tags/v<version>\n")
		}
		loose, n := looseVerifies(text)
		seen[f] = n
		for _, c := range loose {
			t.Errorf("%s: %q accepts more than port49's release: add %s and --source-ref refs/tags/v<version>", f, c, signerFlag)
		}
	}
	for f, n := range map[string]int{"deploy/systemd/README.md": 2, "deploy/compose/README.md": 2, "deploy/helm/port49/README.md": 4,
		"docs/site/reference/threat-model.md": 1, "docs/site/use/install-client.md": 2, "docs/site/operate/policy/test-and-review.md": 1} {
		if seen[f] < n {
			t.Errorf("%s shows %d attestation checks, want %d", f, seen[f], n)
		}
	}

	good := "gh attestation verify x.deb --repo blanketfish/port49 \\\n  " + signerFlag + " --source-ref refs/tags/v<version>\n"
	if loose, n := looseVerifies(good); n != 1 || len(loose) != 0 {
		t.Errorf("a strict check is refused: %q", loose)
	}
	for _, bad := range []string{
		"gh attestation verify x.deb --repo blanketfish/port49\necho " + signerFlag + " --source-ref refs/tags/v<version>\n",
		strings.Replace(good, signerFlag, "", 1),
		strings.Replace(good, "--source-ref refs/tags/v<version>", "", 1),
		strings.Replace(good, "refs/tags/v<version>", "refs/heads/main", 1),
		"Run `gh attestation verify FILE --repo blanketfish/port49`.",
	} {
		if loose, _ := looseVerifies(bad); len(loose) != 1 {
			t.Errorf("a loose check passes: %q", bad)
		}
	}
}
