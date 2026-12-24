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

// nextTarget is the one page "What next" sends the reader to, in a line that starts with **Next:**.
const nextTarget = "/install/sign-in/which-one-is-yours/"

// optionalLinks are the pages "What next" offers for when the reader needs them.
var optionalLinks = []string{"/install/second-server/", "/install/tls/", "/install/several-regions/", "/install/secret-managers/"}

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
		var next []string
		for _, l := range strings.Split(body, "\n") {
			if strings.HasPrefix(l, "**Next:**") {
				next = append(next, l)
			}
		}
		if len(next) != 1 || !linksTo(next[0], nextTarget) {
			t.Errorf("%s: %q must have one line that starts with **Next:**, with a link to a page ending in %s, as on "+
				"the other install pages. It has %q.", file, whatNextHeading, nextTarget, next)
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
