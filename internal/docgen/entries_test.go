package docgen

import (
	"slices"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/policy"
)

// A guide links to a block, a right or part of a value only if the reference has a row for it. Each
// extra has its row with its own anchor, in the page's order, and a code span that says its label is
// linked to it.
func TestEveryExtraHasARowAnAnchorAndALink(t *testing.T) {
	pages, err := Pages(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	index, err := LinksJSON(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range Extras() {
		page := pages[e.Page]
		row := `<a id="` + KeyAnchor(e.Path) + `"></a>` + "`" + e.label() + "` | " + e.Type + " | "
		if !strings.Contains(page, row) {
			t.Errorf("%s: no row for %s (%q)", e.Page, e.Path, row)
		}
		link := `"` + e.label() + `": "` + strings.TrimPrefix(e.Page, "docs/site/") + "#" + KeyAnchor(e.Path) + `"`
		if has := strings.Contains(index, link); has == e.NoLink {
			t.Errorf("%s: the link index has %s: %v, want %v", e.Page, e.label(), has, !e.NoLink)
		}
	}
	// A block's row comes before every key under it.
	s := Schemas()[0]
	order := map[string]int{}
	for i, k := range Entries(s) {
		order[k.Path] = i
	}
	for _, e := range Extras() {
		if e.Page != s.Page || e.After != "" {
			continue
		}
		for _, k := range Entries(s) {
			if strings.HasPrefix(k.Path, e.Path+".") && order[k.Path] < order[e.Path] {
				t.Errorf("%s is listed before its block %s", k.Path, e.Path)
			}
		}
	}
}

// The rights the page lists are the rights the loader takes: each loads in an `api` list, and a word that
// is no right does not.
func TestTheApiRightEntriesAreTheLoadersRights(t *testing.T) {
	var listed []string
	for _, e := range Extras() {
		if strings.HasPrefix(e.Path, "subjects.[].api.") {
			listed = append(listed, e.label())
		}
	}
	for _, r := range listed {
		if !policyBody(t, "subjects:\n  - {name: a, group: g, api: ["+r+"]}\n") {
			t.Errorf("the loader refuses the right %q, which the page lists", r)
		}
	}
	if policyBody(t, "subjects:\n  - {name: a, group: g, api: ["+notAValue+"]}\n") {
		t.Error("the loader takes a word that is no right, so the test proves nothing")
	}
	// Every right the loader names is listed: the enum test's set is the loader's constants.
	for _, r := range []string{policy.RightRevokeOthers, policy.RightExplainOthers, policy.RightLiftRevocations,
		policy.RightForgetPrincipals, policy.RightResetSecondFactor, policy.RightUnlockSignIn,
		policy.RightImportEnrollments, policy.RightSync, policy.RightKeysShow, policy.RightReplay} {
		if !slices.Contains(listed, r) {
			t.Errorf("the right %q has no entry on the policy page", r)
		}
	}
}

// An extra that sits on no page, follows no key or is a block with no key under it fails the build.
func TestCheckExtrasNamesWhatIsWrong(t *testing.T) {
	if err := checkExtras(Schemas()); err != nil {
		t.Fatal(err)
	}
	saved := extraList
	t.Cleanup(func() { extraList = saved })
	for name, bad := range map[string]Extra{
		"no key under it": {Page: port49dPage, Path: "encryption.nothing", Type: "block"},
		"no such key":     {Page: policyPage, Path: "x.y", Type: "right", After: "nope"},
		"no page":         {Page: "docs/site/reference/config/none.md", Path: "z", Type: "block"},
	} {
		extraList = append(append([]Extra(nil), saved...), bad)
		if err := checkExtras(Schemas()); err == nil {
			t.Errorf("%s: checkExtras accepted %v", name, bad)
		}
	}
}
