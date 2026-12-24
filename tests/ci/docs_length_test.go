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
// whole configuration with what keeps people from being locked out, and a restore has three deployments on one page.
var ownLimit = map[string]int{
	"install/systemd.md":              1800,
	"install/containers.md":           1800,
	"install/helm.md":                 1800,
	"install/device/arista-eos.md":    1300,
	"install/device/cisco-ios-xe.md":  1300,
	"install/device/cisco-ios-xr.md":  1300,
	"install/device/cisco-nx-os.md":   1300,
	"install/device/juniper-junos.md": 1300,
	"operate/servers/restore.md":      1600,
}

// stillOver are the pages over their limit, with the words they have. A page may only shrink; when it is within its
// limit, take it off the list. The list has to become empty.
var stillOver = map[string]int{
	"fix/break-glass.md":                     1975,
	"fix/etcd.md":                            3973,
	"fix/inventory-key.md":                   2881,
	"fix/one-login-fails.md":                 1147,
	"fix/sync-fails.md":                      1751,
	"fix/wont-start-containers.md":           1109,
	"fix/wont-start-helm.md":                 1370,
	"fix/wont-start-systemd.md":              1185,
	"install/admin-access.md":                1123,
	"install/backups.md":                     1726,
	"install/containers.md":                  2837,
	"install/device/arista-eos.md":           1550,
	"install/device/cisco-ios-xe.md":         1814,
	"install/device/cisco-ios-xr.md":         1419,
	"install/device/index.md":                1881,
	"install/device/juniper-junos.md":        1771,
	"install/devices/netbox-nautobot.md":     4076,
	"install/devices/what-the-sync-reads.md": 3489,
	"install/first-policy.md":                1468,
	"install/helm.md":                        3215,
	"install/index.md":                       1605,
	"install/scripts-and-services.md":        1274,
	"install/secret-managers.md":             1186,
	"install/sign-in/client-certificate.md":  1410,
	"install/sign-in/groups.md":              1296,
	"install/sign-in/oidc.md":                1435,
	"install/systemd.md":                     3225,
	"install/tls.md":                         1322,
	"install/velero.md":                      2552,
	"operate/devices/change.md":              1235,
	"operate/devices/held-changes.md":        2635,
	"operate/devices/move-to-tls.md":         1648,
	"operate/devices/remove-many.md":         1094,
	"operate/devices/start-a-sync.md":        1395,
	"operate/keys/device-key.md":             2468,
	"operate/keys/encryption-key.md":         2348,
	"operate/people/revoke.md":               1532,
	"operate/policy/platform-sets.md":        1285,
	"operate/policy/roles-scopes-grants.md":  3248,
	"operate/policy/test-and-review.md":      3399,
	"operate/servers/restore.md":             2496,
	"use/ansible.md":                         1583,
	"use/hardware-keys.md":                   1433,
	"use/log-in.md":                          2174,
	"use/python.md":                          1672,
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
		b.WriteString(rangeOf(readFile(t, filepath.Join(repoRoot, filepath.FromSlash(sp[0].Path))), sp[0]) + "\n")
	}
	text = htmlComment.ReplaceAllString(b.String(), "")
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
	case "install", "use", "operate", "fix":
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
