package oidcclient

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The page the browser ends on never says "signed in": the login is not finished while a PIN or a
// touch is still to come, and the page cannot know it will succeed. It is static: nothing from the
// request is echoed.
func TestTheCallbackPageSaysWhatIsLeft(t *testing.T) {
	for _, c := range []struct {
		then, want string
	}{
		{"your PIN and a touch", "One more step: go back to your terminal. port49 needs your security key there."},
		{"", "Go back to your terminal."},
	} {
		w := &waiter{state: "s1", issuer: "https://idp.example", then: c.then, done: make(chan answer, 1)}
		rec := httptest.NewRecorder()
		w.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/callback?state=s1&code=ECHOED-CODE&iss=https://idp.example", nil))
		body := rec.Body.String()
		if rec.Code != 200 || !strings.Contains(body, c.want) || strings.Contains(strings.ToLower(body), "signed in") ||
			strings.Contains(body, "ECHOED-CODE") {
			t.Errorf("then %q: %d %q", c.then, rec.Code, body)
		}
	}
}

// The terminal says what will happen before the address, and the paste instructions are a line of
// their own, apart from the waiting line.
func TestTheTerminalSaysWhatHappensNext(t *testing.T) {
	iss, _, p := provider(t)
	e, _ := Discover(context.Background(), p)
	var out bytes.Buffer
	if _, err := Login(context.Background(), p, e, LoginOptions{Browser: iss.Browser(), Out: &out,
		Then: "your PIN and a touch"}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(out.String(), "\n")
	if lines[0] != "port49: sign in in the browser, then come back here for your PIN and a touch." {
		t.Fatalf("the first line: %q", lines[0])
	}
	var none bytes.Buffer
	if _, err := Login(context.Background(), p, e, LoginOptions{Browser: iss.Browser(), Out: &none}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(none.String(), "come back here") {
		t.Fatalf("nothing is left, and the terminal says: %q", none.String())
	}
}

func TestThePasteInstructionsAreALineOfTheirOwn(t *testing.T) {
	iss, _, p := provider(t)
	e, _ := Discover(context.Background(), p)
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, _ = Login(ctx, p, e, LoginOptions{
		Browser: func(string) error { return http.ErrNotSupported },
		Paste:   func(context.Context) (string, error) { return "", context.Canceled }, Out: &out})
	_ = iss
	for _, l := range strings.Split(out.String(), "\n") {
		if strings.Contains(l, "waiting up to") && strings.Contains(l, "cannot be reached") {
			t.Errorf("the waiting line holds the paste instructions: %q", l)
		}
	}
	if !strings.Contains(out.String(), "\nIf the browser ends on a page that cannot be reached") &&
		!strings.Contains(out.String(), "paste it here (it is not shown)") {
		t.Errorf("no paste instructions: %q", out.String())
	}
}
