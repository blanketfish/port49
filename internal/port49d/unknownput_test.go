package port49d

import (
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/blanketfish/port49/internal/store"
)

// unknownBeside is a copy that holds a revocation of a kind this port49 does not know beside a principal's and a certificate's.
func unknownBeside(t *testing.T) (c *marksCopy, normal []store.Revocation, odd store.Revocation) {
	t.Helper()
	at := time.Unix(1_000_000, 0).UTC()
	odd = store.Revocation{Kind: "cert", Key: store.CertKey("CN=Old CA", "0b"), At: at}
	normal = []store.Revocation{
		{Kind: store.RevocationPrincipal, Key: "user:alice@example.com", At: at},
		{Kind: store.RevocationCert, Key: store.CertKey("CN=Corp CA", "0a"), At: at},
	}
	c = openMarksCopy(filepath.Join(safeStateDir(t), "marks.json"), io.Discard)
	for _, r := range append([]store.Revocation{odd}, normal...) {
		c.Apply(store.MarkChange{Revocation: r, Standing: true})
	}
	return c, normal, odd
}

// After a restore that lost every mark, one of an unknown kind in the broker's copy must not stop the put-back of the others: the store
// refuses it, and an error there would end the takeover and the marks reload, again and again.
func TestAnUnknownMarkInTheCopyDoesNotStopThePutBack(t *testing.T) {
	g := newPurgeRig(t)
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	r := g.runner("runner-a", openWitness(filepath.Join(safeDir(t), stateWitnessFile), "/port49/", io.Discard), g.bs.st)
	c, normal, odd := unknownBeside(t)
	r.copy = c
	if err := r.restoreMarks(g.ctx); err != nil {
		t.Fatalf("the put-back: %v", err)
	}
	stored, err := g.bs.st.ListRevocations(g.ctx)
	if err != nil || len(stored) != len(normal) {
		t.Fatalf("the store holds %+v (%v), want the two normal marks", stored, err)
	}
	for _, n := range normal {
		if _, err := g.bs.st.GetRevocation(g.ctx, n.Kind, n.Key); err != nil {
			t.Fatalf("%s %s did not come back: %v", n.Kind, n.Key, err)
		}
	}
	if got := out.String(); linesNaming(got, odd.Key) != 1 || !strings.Contains(got, "know what the revocation") {
		t.Fatalf("the unknown mark was not said once by its key:\n%s", got)
	}
	if err := r.restoreMarks(g.ctx); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); linesNaming(got, odd.Key) != 1 {
		t.Fatalf("the unknown mark was said again:\n%s", got)
	}
}

// The takeover itself finishes with such a mark in the copy, and so does a marks reload, which is accepted.
func TestAnUnknownMarkInTheCopyDoesNotStopTheTakeoverOrTheReload(t *testing.T) {
	g := newPurgeRig(t)
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	c, normal, _ := unknownBeside(t)
	r := g.runner("runner-a", openWitness(filepath.Join(safeDir(t), stateWitnessFile), "/port49/", io.Discard), g.bs.st)
	r.copy = c
	r.ledger, r.marks = nil, store.NewMarks()
	for _, n := range normal {
		r.marks.Set(n, true)
	}
	if _, err := r.takeover(g.ctx); err != nil {
		t.Fatalf("the takeover: %v", err)
	}
	if strings.Contains(out.String(), "the takeover stopped") {
		t.Fatalf("the takeover stopped:\n%s", out.String())
	}
	rescans := prometheus.NewCounter(prometheus.CounterOpts{Name: "rescans"})
	if err := r.reloadHook(g.ctx, rescans)(); err != nil {
		t.Fatalf("the marks reload: %v", err)
	}
}

// linesNaming is how many lines of out contain key.
func linesNaming(out, key string) int {
	n := 0
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, key) {
			n++
		}
	}
	return n
}

// The log line for an entry whose name has a line break and an escape character is one line with no raw control character and no
// command; for a name with a single quote it carries the command.
func TestTheUnknownKindLineIsOneLineForAnUntypableName(t *testing.T) {
	odd := store.Revocation{Kind: "cert", Key: "CN=A\nport49-broker: forged\x1b[31m|0b"}
	got := unknownKindSays("port49d", odd)
	if strings.Count(got, "\n") != 1 || !strings.HasSuffix(got, "\n") || strings.ContainsAny(got, "\x1b\r") ||
		strings.Contains(got, "--unknown-key") || !strings.Contains(got, "by hand") {
		t.Fatalf("%q", got)
	}
	if got := unknownKindSays("port49d", store.Revocation{Kind: "cert", Key: "CN=O'Brien|0b"}); !strings.Contains(got, `--unknown-key 'CN=O'\''Brien|0b'`) {
		t.Fatalf("%q", got)
	}
}
