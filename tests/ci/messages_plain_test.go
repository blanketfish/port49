package ci

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// A person using port49 reads what the Go code prints: an error, a log line, a finding, a help text.
// That reader has never seen the design documents, so a text that says "(decision 39)", "(spec §12)",
// "(L27)" or "plan 4" sends them to something they cannot open. This check reads every string literal
// in cmd/ and internal/, leaving out comments and test files, and fails on such a reference.
//
// What is allowed, and why:
//   - a path under tests/lab/results/ or tests/lab/evidence/ is a pointer to a measurement in the public
//     repository, not a reference to an internal document;
//   - a section of an outside standard ("RFC 8725 §3.2") names a document the reader can look up;
//   - the packages in plainMessagesSkipped hold no text that port49 shows to its users.
var internalReference = regexp.MustCompile(`(?i)\b(decision|ruling) \d+|\b(spec|design) §|§\d|\bplan \d+[a-z]?\b|\bL\d+[a-z]?\b`)

var (
	labPointer    = regexp.MustCompile(`tests/lab/(results|evidence)/\S*`)
	outsideSource = regexp.MustCompile(`(RFC \d+|OpenID Connect Discovery|OIDC Core|Back-Channel Logout|X\.509-SVID) §[\d.]+`)
)

// plainMessagesSkipped are directories whose literals are not shown to users, each with its reason.
var plainMessagesSkipped = map[string]string{
	"internal/docgen":          "builds the docs, which have their own checks",
	"internal/plainwords":      "its pattern is the list of these references",
	"internal/oidc/oidctest":   "a fake identity provider for tests",
	"internal/devicemock":      "the lab's mock device and its profile checks, run by the lab only",
	"internal/sot/sottest":     "replays recorded inventory-service answers for tests",
	"internal/store/storetest": "a store test suite shared by the store implementations",
}

// plainMessagesAllowed are single literals that keep a reference, each with its reason.
var plainMessagesAllowed = []struct{ file, text, why string }{}

func TestTextShownToPeopleNamesNoInternalDocument(t *testing.T) {
	var found []string
	fset := token.NewFileSet()
	for _, top := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join("../..", top), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel("../..", path)
			rel = filepath.ToSlash(rel)
			if d.IsDir() {
				if _, skip := plainMessagesSkipped[rel]; skip {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				lit, ok := n.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				s, err := strconv.Unquote(lit.Value)
				if err != nil {
					return true
				}
				if m := plainMessagesReference(s); m != "" && !plainMessagesAllowedHere(rel, s) {
					found = append(found, rel+":"+strconv.Itoa(fset.Position(lit.Pos()).Line)+": "+strconv.Quote(m))
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range found {
		t.Errorf("text shown to people names an internal document (say what happened and what to do, or drop the reference): %s", f)
	}
}

// plainMessagesReference is the first internal reference in s, or "".
func plainMessagesReference(s string) string {
	s = outsideSource.ReplaceAllString(labPointer.ReplaceAllString(s, ""), "")
	return internalReference.FindString(s)
}

func plainMessagesAllowedHere(file, s string) bool {
	for _, a := range plainMessagesAllowed {
		if a.file == file && strings.Contains(s, a.text) {
			return true
		}
	}
	return false
}

// A mutation proves the check reads what it should: each of these must be found, and the allowed forms
// must not be.
func TestPlainMessagesReferenceFinder(t *testing.T) {
	for _, s := range []string{"x (decision 39)", "x (spec §12)", "x (L27)", "plan 4", "see §5.5", "decision 53 ruling 3", "design §17"} {
		if plainMessagesReference(s) == "" {
			t.Errorf("%q is not found", s)
		}
	}
	for _, s := range []string{"x (tests/lab/results/L12-juniper_*.md)", "RFC 8725 §3.2", "OIDC Core §3.1.3.7", "the decision is final", "level 12"} {
		if m := plainMessagesReference(s); m != "" {
			t.Errorf("%q is found as %q", s, m)
		}
	}
}
