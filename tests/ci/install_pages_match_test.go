package ci

import (
	"regexp"
	"strings"
	"testing"
)

// The three install pages are the same page for three ways to run port49. A reader who moves from one to
// another must find the same steps in the same order, and NetBox or Nautobot named at the step where the
// devices are first written down.

// installPages are the three install sections.
var installPages = []string{"deploy/systemd/README.md", "deploy/compose/README.md", "deploy/helm/port49/README.md"}

// installSteps are the numbered steps every install page has, in this order. A step is known by its title. A way
// to run port49 that has nothing to do in a step still has the step, and says what happens instead.
var installSteps = []string{
	"Get the software",
	"Set up etcd",
	"Make the secrets",
	"Write the config",
	"Give port49 its etcd roles",
	"Start port49",
	"Make the issuing CA",
	"Create the enrollment store",
}

// whatNextLinks are the first seven items under "What next", in order, each known by the page it links to.
var whatNextLinks = []struct{ what, target string }{
	{"how people sign in", "/install/sign-in/oidc/"},
	{"your own client", "/install/your-client/"},
	{"your devices from NetBox or Nautobot", "/install/devices/netbox-nautobot/"},
	{"your first policy", "/install/first-policy/"},
	{"setting up a device", "/install/device/"},
	{"admin access", "/install/admin-access/"},
	{"backups and monitoring", "/install/backups-and-monitoring/"},
}

// optionalLinks are what the "Optional:" line of "What next" links to.
var optionalLinks = []string{"/install/tls/", "/install/several-regions/"}

const (
	whatNextHeading = "## What next"
	firstSyncTarget = "/install/devices/netbox-nautobot/"
	deviceStep      = "## 4. Write the config"
)

var mdLinkTarget = regexp.MustCompile(`\]\(([^)\s]+)\)`)

// sectionUnder is the text under heading, up to the next heading of the same level. ok is false when the
// heading is not there.
func sectionUnder(text, heading string) (body string, ok bool) {
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		if strings.TrimRight(l, " \r") != heading {
			continue
		}
		rest := lines[i+1:]
		for j, r := range rest {
			if strings.HasPrefix(r, "## ") {
				rest = rest[:j]
				break
			}
		}
		return strings.Join(rest, "\n"), true
	}
	return "", false
}

// linksTo reports whether text has a link whose target ends in target.
func linksTo(text, target string) bool {
	for _, m := range mdLinkTarget.FindAllStringSubmatch(text, -1) {
		if strings.HasSuffix(m[1], target) {
			return true
		}
	}
	return false
}

func TestTheInstallPagesHaveTheSameStepsInTheSameOrder(t *testing.T) {
	for _, file := range installPages {
		titles, _ := numberedSteps(snippetOf(t, file, "install"))
		if strings.Join(titles, "; ") != strings.Join(installSteps, "; ") {
			t.Errorf("%s: the numbered install steps are %s. The three install pages have the same %d steps, in this "+
				"order: %s. Add, rename or move the step.", file, strings.Join(titles, "; "), len(installSteps),
				strings.Join(installSteps, "; "))
		}
	}
}

func TestTheInstallPagesPointToTheSameNextSteps(t *testing.T) {
	for _, file := range installPages {
		body, ok := sectionUnder(snippetOf(t, file, "install"), whatNextHeading)
		if !ok {
			t.Errorf("%s: the install section has no %q heading. The install pages end with it, so a reader looks "+
				"for the next step there. Add the heading and the list.", file, whatNextHeading)
			continue
		}
		var items []string
		for _, l := range strings.Split(body, "\n") {
			if len(l) > 2 && l[0] >= '1' && l[0] <= '9' && l[1] == '.' {
				items = append(items, l)
			}
		}
		for i, want := range whatNextLinks {
			if i >= len(items) || !linksTo(items[i], want.target) {
				t.Errorf("%s: item %d under %q must be %s, with a link to a page ending in %s, as on the other "+
					"install pages.", file, i+1, whatNextHeading, want.what, want.target)
			}
		}
		for _, target := range optionalLinks {
			if !linksTo(body, target) {
				t.Errorf("%s: %q has no link to a page ending in %s. The three install pages offer the same optional steps.",
					file, whatNextHeading, target)
			}
		}
	}
}

func TestTheInstallPagesNameFirstSyncAtTheDeviceStep(t *testing.T) {
	for _, file := range installPages {
		body, ok := sectionUnder(snippetOf(t, file, "install"), deviceStep)
		if !ok {
			t.Errorf("%s: the install section has no step %q, where the reader lists the devices.", file, deviceStep)
			continue
		}
		if !linksTo(body, firstSyncTarget) {
			t.Errorf("%s: step %q does not link First sync (a page ending in %s). This is where the reader lists "+
				"the devices, so a reader whose devices are in NetBox or Nautobot must learn here that port49 can "+
				"take them from there. Add a sentence with that link to the step.", file, deviceStep, firstSyncTarget)
		}
	}
}

var numberedStep = regexp.MustCompile(`^## \d+\. (.+?)\s*$`)

// stepTitled is the text of the numbered step with this title, whatever its number.
func stepTitled(text, title string) (body string, ok bool) {
	for _, l := range strings.Split(text, "\n") {
		if m := numberedStep.FindStringSubmatch(l); m != nil && m[1] == title {
			return sectionUnder(text, strings.TrimRight(l, " \r"))
		}
	}
	return "", false
}
