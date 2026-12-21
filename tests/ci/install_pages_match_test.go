package ci

import (
	"regexp"
	"strings"
	"testing"
)

// The three install pages are the same page for three ways to run port49. A reader who moves from one to
// another must find the same optional steps in the same order, and NetBox or Nautobot named at the step
// where the devices are first written down.

// installPages names each install section and the heading of the step where its reader lists the devices.
var installPages = []struct{ file, deviceStep string }{
	{"deploy/systemd/README.md", "## 4. Configure"},
	{"deploy/compose/README.md", "## 3. Edit the config"},
	{"deploy/helm/port49/README.md", "## 4. Install the chart"},
}

// sharedOptionalSteps are the first four items every "Optional steps" list has, in this order. Each is known
// by the page its item links to.
var sharedOptionalSteps = []struct{ what, target string }{
	{"devices from NetBox or Nautobot", "/operate/first-sync/"},
	{"TACACS+ over TLS", "/operate/tls/"},
	{"alerts", "/operate/monitoring/"},
	{"several regions", "/operate/stores/#several-regions"},
}

const (
	optionalStepsHeading = "## Optional steps"
	firstSyncTarget      = "/operate/first-sync/"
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

// listItems are the top-level "- " items of body, each with its continuation lines.
func listItems(body string) []string {
	var items []string
	for _, l := range strings.Split(body, "\n") {
		switch {
		case strings.HasPrefix(l, "- "):
			items = append(items, l)
		case len(items) > 0 && strings.HasPrefix(l, "  ") && strings.TrimSpace(l) != "":
			items[len(items)-1] += "\n" + l
		}
	}
	return items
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

func TestTheInstallPagesOfferTheSameOptionalSteps(t *testing.T) {
	for _, p := range installPages {
		body, ok := sectionUnder(snippetOf(t, p.file, "install"), optionalStepsHeading)
		if !ok {
			t.Errorf("%s: the install section has no %q heading. The other install pages end with that list, "+
				"so a reader looks for it here too. Add the heading and the list at the end of the install section.",
				p.file, optionalStepsHeading)
			continue
		}
		items := listItems(body)
		for i, want := range sharedOptionalSteps {
			if i >= len(items) {
				t.Errorf("%s: item %d under %q is missing. It must be %s, with a link to a page ending in %s, "+
					"as on the other install pages. Add it at that place.",
					p.file, i+1, optionalStepsHeading, want.what, want.target)
				continue
			}
			if !linksTo(items[i], want.target) {
				t.Errorf("%s: item %d under %q is not %s. The install pages list the same four steps first, in the "+
					"same order, and this one must link to a page ending in %s. The item reads:\n%s\n"+
					"Move or add the item so it is number %d.",
					p.file, i+1, optionalStepsHeading, want.what, want.target, items[i], i+1)
			}
		}
	}
}

func TestTheInstallPagesNameFirstSyncAtTheDeviceStep(t *testing.T) {
	for _, p := range installPages {
		body, ok := sectionUnder(snippetOf(t, p.file, "install"), p.deviceStep)
		if !ok {
			t.Errorf("%s: the install section has no step %q, where the reader lists the devices. "+
				"If the step was renamed or renumbered, put its new heading in installPages in this test.",
				p.file, p.deviceStep)
			continue
		}
		if !linksTo(body, firstSyncTarget) {
			t.Errorf("%s: step %q does not link First sync (a page ending in %s). This is where the reader lists "+
				"the devices, so a reader whose devices are in NetBox or Nautobot must learn here that port49 can "+
				"take them from there. Add a sentence with that link to the step.",
				p.file, p.deviceStep, firstSyncTarget)
		}
	}
}
