package docgen

import (
	"fmt"
	"strings"

	"github.com/blanketfish/port49/internal/policy"
)

// A config page lists every key the loader decodes (Keys). Some things that the guides name are not such
// keys: a block that holds keys (encryption.current), a value in a list (the rights in `api`), or part of
// a value (module-path in a key reference). Each gets a row and an anchor of its own, so a guide can link
// to it, from the descriptions file like any key.

// Extra is one such row.
type Extra struct {
	// Page is the config page it belongs on (Schema.Page).
	Page string
	// Path names its description in the descriptions file, and its anchor (KeyAnchor).
	Path string
	// Label is what the row shows in code type, and what a code span must say to be linked to it. Empty:
	// Path.
	Label string
	Type  string
	// After is the key whose row it follows. Empty: it goes before the first key under Path, which makes it
	// a block's own row.
	After string
	// NoLink keeps the entry out of the link index: its label is an everyday word.
	NoLink bool
}

func (e Extra) label() string {
	if e.Label != "" {
		return e.Label
	}
	return e.Path
}

const (
	port49dPage = "docs/site/reference/config/port49d.md"
	policyPage  = "docs/site/reference/config/policy.md"
	clientPage  = "docs/site/reference/config/client.md"
)

// blocksOf is the rows of blocks, in the order a page shows them.
func blocksOf(page string, paths ...string) []Extra {
	var out []Extra
	for _, p := range paths {
		out = append(out, Extra{Page: page, Path: p, Type: "block"})
	}
	return out
}

// apiRights are the values of a subject's `api` list, in the order the loader lists them.
var apiRights = []string{policy.RightRevokeOthers, policy.RightExplainOthers, policy.RightLiftRevocations,
	policy.RightForgetPrincipals, policy.RightResetSecondFactor, policy.RightUnlockSignIn,
	policy.RightImportEnrollments, policy.RightSync, policy.RightKeysShow, policy.RightReplay}

// Extras lists every row a config page has besides its keys.
func Extras() []Extra { return extraList }

var extraList = buildExtras()

func buildExtras() []Extra {
	out := blocksOf(port49dPage, "encryption.current", "encryption.previous", "stores.directory", "stores.session",
		"broker.identity", "broker.identity.humans", "broker.identity.machines")
	const api = "subjects.[].api"
	after := api
	for _, r := range apiRights {
		e := Extra{Page: policyPage, Path: api + "." + r, Label: r, Type: "right in `api`", After: after}
		// sync and replay are words everyone uses; the rest are never anything else.
		e.NoLink = r == policy.RightSync || r == policy.RightReplay
		out = append(out, e)
		after = e.Path
	}
	return append(out, Extra{Page: clientPage, Path: "module-path", Type: "part of a key reference", After: "issued_key"})
}

// Entries is the rows of s's page, in order: its keys, with each extra after the key it follows.
func Entries(s Schema) []Key {
	return entriesOf(Keys(s.Root), s.Page)
}

func entriesOf(keys []Key, page string) []Key {
	var out []Key
	done := map[string]bool{}
	var place func(after string)
	place = func(after string) {
		for _, e := range Extras() {
			if e.Page == page && e.After == after && after != "" && !done[e.Path] {
				done[e.Path] = true
				out = append(out, Key{e.Path, e.Type})
				place(e.Path)
			}
		}
	}
	for _, k := range keys {
		// A block's row comes before the first key under it, the outer block first.
		for _, e := range Extras() {
			if e.Page == page && e.After == "" && !done[e.Path] && strings.HasPrefix(k.Path, e.Path+".") {
				done[e.Path] = true
				out = append(out, Key{e.Path, e.Type})
			}
		}
		out = append(out, k)
		place(k.Path)
	}
	return out
}

// extraFor is the extra that has path on page.
func extraFor(page, path string) (Extra, bool) {
	for _, e := range Extras() {
		if e.Page == page && e.Path == path {
			return e, true
		}
	}
	return Extra{}, false
}

// checkExtras names every extra that sits on no page, follows a key that is not there, or is a block with
// no key under it.
func checkExtras(schemas []Schema) error {
	var problems []string
	for _, e := range Extras() {
		var keys []Key
		known := false
		for _, s := range schemas {
			if s.Page == e.Page {
				keys = append(keys, Keys(s.Root)...)
				known = true
			}
		}
		if !known {
			problems = append(problems, e.Path+" is on a page that has no schema: "+e.Page)
			continue
		}
		switch {
		case e.After != "":
			if !hasPath(keys, e.After) && !isExtra(e.Page, e.After) {
				problems = append(problems, e.Path+" follows "+e.After+", which is no key")
			}
		default:
			under := false
			for _, k := range keys {
				under = under || strings.HasPrefix(k.Path, e.Path+".")
			}
			if !under {
				problems = append(problems, e.Path+" is a block with no key under it")
			}
		}
	}
	if len(problems) == 0 {
		return nil
	}
	return fmt.Errorf("entries.go: %s", strings.Join(problems, "; "))
}

func hasPath(keys []Key, p string) bool {
	for _, k := range keys {
		if k.Path == p {
			return true
		}
	}
	return false
}

func isExtra(page, path string) bool { _, ok := extraFor(page, path); return ok }
