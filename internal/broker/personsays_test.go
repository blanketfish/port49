package broker

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/decision"
)

// snake is a Go constant's name as the reason code it holds: NoGrantsMatched is no_grants_matched, PerLoginMFARequired is
// per_login_mfa_required.
func snake(name string) string {
	var b strings.Builder
	for i, r := range name {
		upper := r >= 'A' && r <= 'Z'
		if upper && i > 0 {
			prev := rune(name[i-1])
			nextLower := i+1 < len(name) && name[i+1] >= 'a' && name[i+1] <= 'z'
			if (prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z' && nextLower) {
				b.WriteByte('_')
			}
		}
		b.WriteRune(r)
	}
	return strings.ToLower(b.String())
}

// The reasons an item of POST /v1/tokens can be denied with are the ones `deny(decision.X, ...)` in mintOne names, and the ones
// judgeMFA returns, which arrive as deny(v.reason). Each has a sentence for the person who gets it (decision.PersonSays), or is
// per_login_mfa_required, which has its own flow: a new reason fails here until it is given one.
func TestEveryReasonAMintItemCanBeDeniedWithHasASentence(t *testing.T) {
	src, err := os.ReadFile("broker.go")
	if err != nil {
		t.Fatal(err)
	}
	mfa, err := os.ReadFile("mfa.go")
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?:deny|refuse)\(decision\.(\w+)`).FindAllStringSubmatch(string(src), -1) {
		found[snake(m[1])] = true
	}
	body := string(mfa)
	start := strings.Index(body, "func (b *Broker) judgeMFA(")
	if start < 0 {
		t.Fatal("judgeMFA is not in mfa.go: the check reads it")
	}
	end := strings.Index(body[start:], "\n}\n")
	for _, m := range regexp.MustCompile(`reason: decision\.(\w+)`).FindAllStringSubmatch(body[start:start+end], -1) {
		found[snake(m[1])] = true
	}
	if len(found) < 8 {
		t.Fatalf("found only %v: the pattern no longer reads the code", found)
	}
	for code := range found {
		r := decision.Reason(code)
		if !decision.Known(r) {
			t.Errorf("%s is not in spec §5.7's vocabulary (or snake() misread a name)", code)
			continue
		}
		if _, ok := decision.PersonSays(r); !ok && r != decision.PerLoginMFARequired {
			t.Errorf("a mint item can be denied %s, and a person is told nothing but the code: add it to decision.personSays", code)
		}
	}
}
