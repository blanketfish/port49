package ci

import (
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// A person reads one page to do one thing. A task page has at most 1,000 words and no page for people has more than
// 2,000, counted as the reader sees it: with its includes, and without link addresses. The reference is for looking
// things up and docs/site/agents is for agents, so neither has a limit.
const (
	taskWords = 1000
	pageWords = 2000
)

// ownLimit are the task pages that get more than taskWords. A server is installed from one page, a device page holds the
// whole configuration with what keeps people from being locked out, and a restore, a lost inventory key or the inventory sync has the commands of three
// deployments on one page. On a page about a start that fails, a person reads the one entry that has their log line.
var ownLimit = map[string]int{
	"install/systemd.md":                     1800,
	"install/containers.md":                  1800,
	"install/helm.md":                        2250, // the Secrets two ways: External Secrets, and by hand; the issuing CA is one of them
	"install/device/arista-eos.md":           1350,
	"install/device/cisco-ios-xe.md":         1610,
	"install/device/cisco-ios-xr.md":         1360,
	"install/device/cisco-nx-os.md":          1300,
	"install/device/juniper-junos.md":        1350,
	"operate/servers/restore.md":             2200, // what to do when a step refuses is beside the step; the issuing CA after a rotation, for all three installs
	"install/secret-managers.md":             1090,
	"operate/keys/etcd-certificates.md":      1370, // renewal, a new CA, and a leak, for all three installs; Helm by hand has its own command for step 1
	"operate/keys/device-key.md":             1300, // the version number, a leak, and External Secrets
	"operate/keys/encryption-key.md":         1530, // External Secrets and by hand, a leak, and putting a saved key back
	"operate/keys/issuing-ca.md":             1500, // a rotation, a leak and a lost CA, for all three installs
	"install/backups.md":                     1110,
	"troubleshoot/inventory-key.md":          2050,
	"troubleshoot/wont-start-systemd.md":     1100,
	"troubleshoot/wont-start-containers.md":  1130,
	"troubleshoot/wont-start-helm.md":        1130,
	"install/devices/netbox-nautobot.md":     1390,
	"install/devices/what-the-sync-reads.md": 1640, // four tables to look things up in, and how to try a change on all three installs
	"operate/policy/roles-scopes-grants.md":  1180, // with the table of what readonly allows on each platform
	"install/index.md":                       1100, // two certificate scripts
	"operate/people/revoke.md":               1050, // what to close on Junos and SR Linux, and the several-regions notes
	"install/script-identities.md":           1470, // three ways to prove who a job is, each with its steps
	"use/hardware-keys.md":                   1190, // with the steps for Windows, which most readers skip
}

// stillOver are the pages over their limit, with the words they have. A page may only shrink; when it is within its
// limit, take it off the list. The list has to become empty.
var stillOver = map[string]int{
	// Holds the login classes section that port49's messages link to. The pages rewrite cuts it back under 1,300.
	"install/device/juniper-junos.md": 1434,
}

var (
	mdAddress   = regexp.MustCompile(`\]\([^)]*\)`)
	htmlComment = regexp.MustCompile(`(?s)<!--.*?-->`)
	headingID   = regexp.MustCompile(`\{#[^}]*\}`)
)

// wordsOf counts the words a reader sees on a page of docs/site.
func wordsOf(t *testing.T, page string) int {
	t.Helper()
	text := readFile(t, filepath.Join(docsRoot, filepath.FromSlash(page)))
	if _, body, ok := strings.Cut(strings.TrimPrefix(text, "---\n"), "\n---\n"); ok {
		text = body
	}
	var b strings.Builder
	for _, l := range strings.Split(text, "\n") {
		sp := includesOf(l)
		if len(sp) == 0 {
			b.WriteString(l + "\n")
			continue
		}
		if strings.HasPrefix(sp[0].Path, "deploy/device-aaa/") && !strings.HasSuffix(sp[0].Path, ".md") {
			continue // a configuration to copy, not text to read
		}
		b.WriteString(rangeOf(readFile(t, filepath.Join(repoRoot, filepath.FromSlash(sp[0].Path))), sp[0]) + "\n")
	}
	text = boldPlace.ReplaceAllString(htmlComment.ReplaceAllString(b.String(), ""), "") // the place of a command, as every step names it
	text = headingID.ReplaceAllString(mdAddress.ReplaceAllString(text, "]"), "")
	n := 0
	for _, w := range strings.Fields(text) {
		if strings.ContainsAny(strings.ToLower(w), "abcdefghijklmnopqrstuvwxyz0123456789") {
			n++
		}
	}
	return n
}

// wordLimit is the most words a page may have, and whether it has a limit.
func wordLimit(page string) (int, bool) {
	if n, ok := ownLimit[page]; ok {
		return n, true
	}
	area, _, _ := strings.Cut(page, "/")
	switch area {
	case "agents", "reference":
		return 0, false
	case "install", "use", "operate", "troubleshoot":
		return taskWords, true
	}
	return pageWords, true
}

func TestPagesForPeopleAreShort(t *testing.T) {
	listed := map[string]bool{}
	pages := sitePages(t)
	sort.Strings(pages)
	for _, page := range pages {
		limit, ok := wordLimit(page)
		if !ok {
			continue
		}
		n := wordsOf(t, page)
		was, over := stillOver[page]
		listed[page] = true
		switch {
		case !over && n > limit:
			t.Errorf("%s has %d words, and its limit is %d. Cut what the reader doesn't need for this task, or move it to the "+
				"reference or to docs/site/agents.", page, n, limit)
		case over && n <= limit:
			t.Errorf("%s has %d words now, within its limit of %d: take it off stillOver", page, n, limit)
		case over && n > was:
			t.Errorf("%s grew from %d to %d words, and its limit is %d", page, was, n, limit)
		}
	}
	for page := range stillOver {
		if !listed[page] {
			t.Errorf("stillOver names %s, which is no page for people", page)
		}
	}
}
