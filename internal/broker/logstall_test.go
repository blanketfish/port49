package broker

import (
	"context"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/logqueue"
)

type hangingWriter struct{ release chan struct{} }

func (h hangingWriter) Write(p []byte) (int, error) { <-h.release; return len(p), nil }

// A broker whose decision log is stalled still issues tokens: the mint answers after the log's one second, and
// the record waits in the queue and is not counted as a failure.
func TestAMintAnswersWhileTheDecisionLogIsStalled(t *testing.T) {
	f := newFixture(t, 8)
	h := hangingWriter{make(chan struct{})}
	fails := make(chan struct{}, 8)
	b := decision.NewBoundedJSONLines(h, func() { fails <- struct{}{} }, logqueue.Options{Wait: 100 * time.Millisecond})
	f.b.Log = b
	w := f.post(context.Background(), f.state(f.alice), `{"devices":["leaf1"]}`, "fv-key-000000000001")
	if w.Code != 200 {
		t.Fatalf("answered %d", w.Code)
	}
	if len(fails) != 0 {
		t.Fatal("a record that is queued was counted as a failed write")
	}
	close(h.release)
	b.Close(time.Second)
}
