package ci

import (
	"regexp"
	"strings"
	"testing"
)

// The upgrade pages and the troubleshooting pages exist once for each way to run port49: systemd, containers
// and Helm. A reader who moves from one to another must find the same steps in the same order and the same
// troubles named. Where a way to run port49 truly lacks something, the difference is listed here with its
// reason, and the test fails when the reason no longer holds.

const (
	systemdReadme = "deploy/systemd/README.md"
	composeReadme = "deploy/compose/README.md"
	helmReadme    = "deploy/helm/port49/README.md"
)

var siblingReadmes = []string{systemdReadme, composeReadme, helmReadme}

// need is one thing a step or a section must say. It is met when the text holds any of anyOf, however its lines
// are wrapped, or a link whose target ends in link.
type need struct {
	what  string
	anyOf []string
	link  string
}

func (n need) metBy(text string) bool {
	// the pages wrap their lines, so a phrase may run over a line end
	flat := strings.Join(strings.Fields(text), " ")
	for _, s := range n.anyOf {
		if strings.Contains(flat, s) {
			return true
		}
	}
	return n.link != "" && linksTo(text, n.link)
}

// say is how a failure names what to add.
func (n need) say() string {
	if n.link != "" {
		return "a link to a page ending in " + n.link
	}
	return "the words " + anyOfQuoted(n.anyOf)
}

func anyOfQuoted(ss []string) string {
	var q []string
	for _, s := range ss {
		q = append(q, `"`+s+`"`)
	}
	return strings.Join(q, " or ")
}

// upgradeSteps are the numbered steps every upgrade page has, in this order. A step is known by its heading.
var upgradeSteps = []struct {
	what    string
	heading *regexp.Regexp
	needs   []need
}{
	{"getting the release (a tag, never a branch)", regexp.MustCompile(`(?i)^(?:check out|download)\b`), []need{
		{what: "that it is a release, never a branch", anyOf: []string{"never a branch", "Never install a build from a branch"}},
	}},
	{"a snapshot", regexp.MustCompile(`(?i)^take a snapshot\b`), []need{
		{what: "the backups page", link: "/install/backups/"},
	}},
	{"the roles", regexp.MustCompile(`\broles\b.* when the release notes say so$`), []need{
		{what: "the command that prints the roles", anyOf: []string{"port49d store-roles"}},
		{what: "that the roles come before the upgrade", anyOf: []string{"a new port49d can refuse to start for a grant the old roles lack"}},
	}},
	{"the upgrade itself", regexp.MustCompile(`^(?:Upgrade|Rebuild)\b`), []need{
		{what: "how the new config is checked", anyOf: []string{"check-config"}},
		{what: "the command that shows the new version", anyOf: []string{"port49d --version"}},
		{what: "that port49-inventory is upgraded too, and how to see its version", anyOf: []string{"port49-inventory --version"}},
	}},
	{"how to go back", regexp.MustCompile(`(?i)^go back\b`), []need{
		{what: "that going back is untested", anyOf: []string{"We haven't tested going back"}},
	}},
	{"two groups of servers", regexp.MustCompile(`(?i)\bgroups? of servers\b`), []need{
		{what: "to upgrade one group and check it before the other",
			anyOf: []string{"check it, then the other", "check it as in the upgrade step, then stop the old one"}},
	}},
}

// upgradeNeeds are what every upgrade section says somewhere, whatever the step.
var upgradeNeeds = []need{
	{what: "the release notes", link: "/port49/releases"},
	{what: "Versions and upgrades", link: "/reference/versions/"},
	{what: "what the upgrade does to logins in flight", anyOf: []string{"sessions in flight", "Keep a login from dropping"}},
}

// extraUpgradeSteps are the numbered steps only one page has, each with the reason the others lack it.
var extraUpgradeSteps = map[string]map[string]string{
	helmReadme: {
		"Keep a login from dropping during a rollout": "only Kubernetes withdraws a route to a pod that is " +
			"going away, so only the chart has a wait to set; the other two say in step 1 that the sessions in flight close",
	},
}

// numberedSteps are the titles of the "## N. Title" headings of text, in order, with each step's body.
func numberedSteps(text string) (titles, bodies []string) {
	for _, l := range strings.Split(text, "\n") {
		if m := numberedStep.FindStringSubmatch(l); m != nil {
			body, _ := sectionUnder(text, strings.TrimRight(l, " \r"))
			titles, bodies = append(titles, m[1]), append(bodies, body)
		}
	}
	return titles, bodies
}

func TestTheUpgradePagesHaveTheSameStepsInTheSameOrder(t *testing.T) {
	for _, file := range siblingReadmes {
		text := snippetOf(t, file, "upgrade")
		titles, bodies := numberedSteps(text)

		// Take out the steps this page alone has. An entry that matches no step is out of date.
		extra := extraUpgradeSteps[file]
		seen := map[string]bool{}
		var shared, sharedBodies []string
		for i, title := range titles {
			if _, ok := extra[title]; ok {
				seen[title] = true
				continue
			}
			shared, sharedBodies = append(shared, title), append(sharedBodies, bodies[i])
		}
		for title := range extra {
			if !seen[title] {
				t.Errorf("%s: this test lists the upgrade step %q as one only this page has, but the page has no "+
					"such step. Remove the entry from extraUpgradeSteps, or put the step's new title there.", file, title)
			}
		}

		if len(shared) != len(upgradeSteps) {
			t.Errorf("%s: the upgrade section has %d numbered steps (%s). The three upgrade pages have the same %d "+
				"steps: %s. Add the missing step or remove the extra one. If this way to run port49 truly needs a "+
				"step the others lack, add it to extraUpgradeSteps in this test with the reason.",
				file, len(shared), strings.Join(shared, "; "), len(upgradeSteps), upgradeStepNames())
			continue
		}
		for i, want := range upgradeSteps {
			if !want.heading.MatchString(shared[i]) {
				t.Errorf("%s: upgrade step %d is %q, but on the three upgrade pages step %d is about %s (a heading "+
					"that matches %s). The steps come in the same order on every page: %s. Move the step, or rename it.",
					file, i+1, shared[i], i+1, want.what, want.heading, upgradeStepNames())
				continue
			}
			for _, n := range want.needs {
				if !n.metBy(sharedBodies[i]) {
					t.Errorf("%s: the upgrade step %q does not say %s. The other upgrade pages say it in this step, "+
						"so a reader looks for it here. Add %s to the step.", file, shared[i], n.what, n.say())
				}
			}
		}
		for _, n := range upgradeNeeds {
			if !n.metBy(text) {
				t.Errorf("%s: the upgrade section does not say %s. Every upgrade page says it. Add %s.",
					file, n.what, n.say())
			}
		}
	}
}

func upgradeStepNames() string {
	var names []string
	for _, s := range upgradeSteps {
		names = append(names, s.what)
	}
	return strings.Join(names, ", then ")
}

// trouble is one thing that goes wrong however port49 runs. Each troubleshooting section names it with one of
// anyOf, which are words of the line the reader sees. lacks names the pages that leave it out, each with the
// reason it cannot happen there or is said another way.
type trouble struct {
	what  string
	anyOf []string
	lacks map[string]string
}

const helmKeysAreSecrets = "the chart mounts every key from a Secret, mode 0440 with the pod's own group, so " +
	"the operator sets no owner, mode or ACL on a key file"

var sharedTroubles = []trouble{
	{what: "a secret file that is missing or unreadable", anyOf: []string{"secret_ref file:"}},
	{what: "a directory above a key file that others can write", anyOf: []string{"writable by others than its owner"},
		lacks: map[string]string{helmReadme: helmKeysAreSecrets}},
	{what: "a key file readable by a group the process is not in", anyOf: []string{"is group-readable by gid"},
		lacks: map[string]string{helmReadme: helmKeysAreSecrets}},
	{what: "a POSIX ACL on a secret file", anyOf: []string{"carries the ACL entry"},
		lacks: map[string]string{helmReadme: helmKeysAreSecrets}},
	{what: "a key file that is missing at a start", anyOf: []string{"lstat ...: no such file"}},
	{what: "an issuing CA that differs from the store's",
		anyOf: []string{"is not the one the store records", "Brokers disagree on the CA"}},
	{what: "two brokers that wrote the issuer record at once", anyOf: []string{"kept changing under this start"}},
	{what: "a broker that missed a CA rotation", anyOf: []string{"is behind a promotion"}},
	{what: "the debug pod that copies the CA to a broker that missed a rotation", anyOf: []string{"debug pod"},
		lacks: map[string]string{systemdReadme: "the files are in a folder on the server", composeReadme: "the files are in a volume on the Docker host",
			helmReadme: "the CA is one Secret that every broker reads, so a broker that missed a rotation reads the Secret as it is now"}},
	{what: "never to run init-issuing-ca or forget-issuing-ca for a CA that differs",
		anyOf: []string{"Don't run `init-issuing-ca` or `forget-issuing-ca`"}},
	{what: "etcd's roles that are not in force", anyOf: []string{"are not in force"}},
	{what: "an etcd below the version port49 needs", anyOf: []string{"below the floor"}},
	{what: "an etcd that cannot be reached at the start", anyOf: []string{"start_timeout"}},
	{what: "a broker that cannot write its state directory", anyOf: []string{"cannot be written by this process"}},
	{what: "how to see every problem at once", anyOf: []string{"check-config"},
		lacks: map[string]string{helmReadme: "the chart has no step that runs check-config; a pod that refuses its " +
			"config crash-loops, and the page starts with the command that shows its log"}},
}

// sharedTroubleHeadings are the headings every troubleshooting page opens with, in this order. A page may add
// headings after them for troubles only its way to run port49 has. A way to run port49 that cannot have a trouble
// still has the heading, and says why.
var sharedTroubleHeadings = []string{
	"## Find the cause",
	"## A secret file is missing or unreadable",
	"## A key file is missing after a restart",
	"## A directory above a key file can be written by others",
	"## A key file is readable by a group the service isn't in",
	"## A secret file has an access-list entry for someone else",
	"## etcd is too old",
	"## etcd can't be reached at boot",
	"## The broker refuses its issuing CA",
	"## The broker can't write its state directory",
	"## store-roles refuses and prints no commands",
}

func TestTheTroubleshootingPagesNameTheSameTroubles(t *testing.T) {
	for _, file := range siblingReadmes {
		text := snippetOf(t, file, "troubleshoot")

		for _, tr := range sharedTroubles {
			has := need{anyOf: tr.anyOf}.metBy(text)
			reason, lacks := tr.lacks[file]
			switch {
			case !has && !lacks:
				t.Errorf("%s: the troubleshooting section does not name %s. The other troubleshooting pages do, "+
					"so a reader with this problem finds nothing here. Add a row with %s. If it cannot happen with "+
					"this way to run port49, add the page to that trouble's `lacks` in this test with the reason.",
					file, tr.what, anyOfQuoted(tr.anyOf))
			case has && lacks:
				t.Errorf("%s: this test says the page leaves out %s (%s), but the page now names it. "+
					"Remove the page from that trouble's `lacks`.", file, tr.what, reason)
			}
		}

	}
}

// The three troubleshooting pages open with the same headings in the same order.
func TestTheTroubleshootingPagesOpenWithTheSameHeadings(t *testing.T) {
	for _, file := range siblingReadmes {
		var got []string
		for _, l := range strings.Split(snippetOf(t, file, "troubleshoot"), "\n") {
			if strings.HasPrefix(l, "## ") {
				got = append(got, strings.TrimRight(l, " \r"))
			}
		}
		if len(got) < len(sharedTroubleHeadings) || strings.Join(got[:len(sharedTroubleHeadings)], "; ") != strings.Join(sharedTroubleHeadings, "; ") {
			t.Errorf("%s: the troubleshooting section's headings are %s. The three pages open with the same headings, in "+
				"this order: %s. Put them first, under those names.", file, strings.Join(got, "; "),
				strings.Join(sharedTroubleHeadings, "; "))
		}
	}
}
