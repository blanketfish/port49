package broker

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/broker/api"
)

// try is one sign-in for alice with code kind: "wrong" or "right".
func (f *fixture) try(t *testing.T, secret []byte, kind string) (int, string, string) {
	t.Helper()
	code := wrongCode(t, secret, f.now)
	if kind == "right" {
		code = codeAt(t, secret, f.now)
	}
	w := f.signIn(t, api.SignInRequest{Name: "alice", Password: "right", Code: code, CSR: csrOf(t, newECKey(t))})
	return w.Code, w.Header().Get("Retry-After"), w.Body.String()
}

// The schedule, through real sign-ins: the 5th wrong try starts 1 minute,
// the 6th 5, the 7th 15, the 8th and every later one 1 hour; inside a wait
// the answer is 429 with the wait left, and after it one try is judged.
func TestTheWaitsGrowWithEveryWrongTry(t *testing.T) {
	f, _ := newSignInFixture(t)
	secret := f.enrolled(t, alicePrincipal, "uuid:alice")
	for i := 1; i <= 5; i++ {
		if code, _, _ := f.try(t, secret, "wrong"); code != 401 {
			t.Fatalf("try %d: %d", i, code)
		}
	}
	for i, wait := range []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, time.Hour} {
		code, retry, body := f.try(t, secret, "wrong")
		if code != 429 || retry != strconv.Itoa(int(wait.Seconds())) {
			t.Fatalf("inside wait %d: %d, Retry-After %q", i+1, code, retry)
		}
		_ = body
		f.advance(wait - time.Second)
		if code, retry, _ := f.try(t, secret, "wrong"); code != 429 || retry != "1" {
			t.Fatalf("a second before wait %d ends: %d, Retry-After %q", i+1, code, retry)
		}
		f.advance(time.Second)
		if code, _, _ := f.try(t, secret, "wrong"); code != 401 {
			t.Fatalf("after wait %d one try is judged: %d", i+1, code)
		}
	}
}

// Retry-After is whole seconds, rounded up.
func TestTheWaitLeftIsRoundedUp(t *testing.T) {
	f, _ := newSignInFixture(t)
	secret := f.enrolled(t, alicePrincipal, "uuid:alice")
	for range 5 {
		f.try(t, secret, "wrong")
	}
	f.advance(500 * time.Millisecond)
	if code, retry, _ := f.try(t, secret, "wrong"); code != 429 || retry != "60" {
		t.Fatalf("%d %q", code, retry)
	}
}

// A try inside a wait is refused before anything is judged: a right code
// and a wrong one get the same answer, the directory is not bound, no code
// step is used (the same right code works once the wait is over), and the
// wait is not extended.
func TestATryInsideAWaitIsRefusedBeforeAnythingIsJudged(t *testing.T) {
	f, dir := newSignInFixture(t)
	secret := f.enrolled(t, alicePrincipal, "uuid:alice")
	for range 5 {
		f.try(t, secret, "wrong")
	}
	binds := dir.bindCount()
	before, err := f.b.Enrollments.GetSecondFactor(context.Background(), alicePrincipal)
	if err != nil {
		t.Fatal(err)
	}
	var first string
	for i := range 3 {
		w := f.signIn(t, api.SignInRequest{Name: "alice", Password: "right", Code: codeAt(t, secret, f.now),
			CSR: csrOf(t, newECKey(t))})
		if i == 0 {
			first = shown(w)
		}
		if w.Code != 429 {
			t.Fatalf("a held try: %s", shown(w))
		}
		f.advance(5 * time.Second)
	}
	after, _ := f.b.Enrollments.GetSecondFactor(context.Background(), alicePrincipal)
	if dir.bindCount() != binds || after.LastStep != before.LastStep {
		t.Fatalf("a held try bound the directory (%d, was %d) or used a code step", dir.bindCount(), binds)
	}
	if !strings.Contains(first, "sign_in_throttled") {
		t.Fatalf("%s", first)
	}
	f.advance(46 * time.Second) // 61 s after the 5th: the refused tries did not extend the wait
	if code, _, _ := f.try(t, secret, "right"); code != 200 {
		t.Fatalf("after the wait: %d", code)
	}
}

// Right and wrong codes inside a wait are answered alike (same body).
func TestAHeldPersonCannotTellARightCodeFromAWrongOne(t *testing.T) {
	f, _ := newSignInFixture(t)
	secret := f.enrolled(t, alicePrincipal, "uuid:alice")
	for range 5 {
		f.try(t, secret, "wrong")
	}
	c1, r1, b1 := f.try(t, secret, "right")
	c2, r2, b2 := f.try(t, secret, "wrong")
	if c1 != 429 || c1 != c2 || r1 != r2 || b1 != b2 {
		t.Fatalf("%d %q %s | %d %q %s", c1, r1, b1, c2, r2, b2)
	}
}

// The words of a wait: what port49 did, for how long, that the directory
// has its own limit, and the unlock command; no name.
func TestTheWaitSaysWhoStoppedThePerson(t *testing.T) {
	f, _ := newSignInFixture(t)
	secret := f.enrolled(t, alicePrincipal, "uuid:alice")
	for range 5 {
		f.try(t, secret, "wrong")
	}
	w := f.signIn(t, api.SignInRequest{Name: "alice", Password: "right", Code: "123456", CSR: csrOf(t, newECKey(t))})
	for _, want := range []string{"Too many wrong tries.", "port49 will let you try again in 1 minute.",
		"Your directory has its own limit, and may have locked your account too.",
		"An operator can clear port49's wait with `port49 directory unlock`."} {
		if !strings.Contains(shown(w), want) {
			t.Fatalf("missing %q in %s", want, shown(w))
		}
	}
	if strings.Contains(w.Body.String(), "alice") {
		t.Fatalf("a name in %s", shown(w))
	}
}

// A right sign-in ends the count and the wait; the next wrong tries start
// again from the beginning.
func TestASuccessEndsTheCountAndTheWait(t *testing.T) {
	f, _ := newSignInFixture(t)
	secret := f.enrolled(t, alicePrincipal, "uuid:alice")
	for range 5 {
		f.try(t, secret, "wrong")
	}
	f.advance(time.Minute)
	if code, _, _ := f.try(t, secret, "right"); code != 200 {
		t.Fatalf("the try after the wait: %d", code)
	}
	for i := 1; i <= 5; i++ {
		if code, _, _ := f.try(t, secret, "wrong"); code != 401 {
			t.Fatalf("after a success, try %d: %d", i, code)
		}
	}
	if code, retry, _ := f.try(t, secret, "wrong"); code != 429 || retry != "60" {
		t.Fatalf("the wait starts again at 1 minute: %d %q", code, retry)
	}
}

// An unlock ends the wait at once.
func TestAnUnlockEndsTheWait(t *testing.T) {
	f, _ := newSignInFixture(t)
	secret := f.enrolled(t, alicePrincipal, "uuid:alice")
	for range 6 {
		f.try(t, secret, "wrong")
	}
	if code, _, _ := f.try(t, secret, "wrong"); code != 429 {
		t.Fatalf("not held: %d", code)
	}
	if _, err := f.b.UnlockSignIn(context.Background(), alicePrincipal, "test"); err != nil {
		t.Fatal(err)
	}
	f.advance(time.Second)
	if code, _, _ := f.try(t, secret, "right"); code != 200 {
		t.Fatalf("after the unlock: %d", code)
	}
}

// The count ends 24 hours after the last counted try.
func TestTheCountEnds24HoursAfterTheLastTry(t *testing.T) {
	f, _ := newSignInFixture(t)
	secret := f.enrolled(t, alicePrincipal, "uuid:alice")
	for range 6 {
		f.try(t, secret, "wrong")
	}
	f.advance(24*time.Hour + time.Second)
	for i := 1; i <= 5; i++ {
		if code, _, _ := f.try(t, secret, "wrong"); code != 401 {
			t.Fatalf("a day later, try %d: %d", i, code)
		}
	}
}

// A broker or directory fault judged nothing: the try is given back, and
// no wait is left behind by it, even for the try that would have started
// one.
func TestAFaultGivesTheTryBackAndLeavesNoWait(t *testing.T) {
	f, dir := newSignInFixture(t)
	secret := f.enrolled(t, alicePrincipal, "uuid:alice")
	for range 4 {
		f.try(t, secret, "wrong")
	}
	dir.mu.Lock()
	dir.bindDown = true
	dir.mu.Unlock()
	for range 10 {
		if code, _, _ := f.try(t, secret, "right"); code != 503 {
			t.Fatalf("outage: %d", code)
		}
		f.advance(31 * time.Second) // the code's step is taken even by a try the directory could not answer
	}
	dir.mu.Lock()
	dir.bindDown = false
	dir.mu.Unlock()
	if code, _, _ := f.try(t, secret, "right"); code != 200 {
		t.Fatalf("the outage left a wait or a count behind: %d", code)
	}
}

// Parallel wrong tries cannot pass the limit: five are judged, the rest
// refused.
func TestParallelTriesCannotPassTheLimit(t *testing.T) {
	f, dir := newSignInFixture(t)
	secret := f.enrolled(t, alicePrincipal, "uuid:alice")
	bad := wrongCode(t, secret, f.now)
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	csrs := make([]string, 30)
	for i := range csrs {
		csrs[i] = csrOf(t, newECKey(t))
	}
	for i := range 30 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := f.signIn(t, api.SignInRequest{Name: "alice", Password: "right", Code: bad, CSR: csrs[i]})
			mu.Lock()
			codes[w.Code]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	if codes[401] != 5 || codes[429] != 25 {
		t.Fatalf("%v", fmt.Sprint(codes))
	}
	_ = dir
}

// A directory-locked account is said only to someone with a right code or a
// proven password, and says port49 did not lock it; the general refusal says
// the account may be locked.
func TestTheWordsForALockedDirectoryAccount(t *testing.T) {
	f, dir := newSignInFixture(t)
	secret := f.enrolled(t, alicePrincipal, "uuid:alice")
	dir.state, dir.result = "775", 49
	w := f.signIn(t, api.SignInRequest{Name: "alice", Password: "right", Code: codeAt(t, secret, f.now),
		CSR: csrOf(t, newECKey(t))})
	if !strings.Contains(shown(w), "your directory account is locked. port49 didn't lock it: ask your directory administrator") {
		t.Fatalf("%s", shown(w))
	}
	f.advance(time.Minute)
	w = f.signIn(t, api.SignInRequest{Name: "alice", Password: "right", Code: wrongCode(t, secret, f.now),
		CSR: csrOf(t, newECKey(t))})
	if !strings.Contains(shown(w), "your directory account may be locked") ||
		strings.Contains(shown(w), "port49 didn't lock it") {
		t.Fatalf("%s", shown(w))
	}
}

// The words of a time left, as the client reads them.
func TestWaitWords(t *testing.T) {
	for d, want := range map[time.Duration]string{time.Millisecond: "1 second", 59 * time.Second: "59 seconds",
		60 * time.Second: "1 minute", 61 * time.Second: "2 minutes", 15 * time.Minute: "15 minutes",
		59*time.Minute + time.Second: "60 minutes", time.Hour: "1 hour"} {
		if got := WaitWords(d); got != want {
			t.Errorf("%v: %q, want %q", d, got, want)
		}
	}
}
