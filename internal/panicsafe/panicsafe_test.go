package panicsafe

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type crasher struct{ what any }

func (c crasher) ServeHTTP(http.ResponseWriter, *http.Request) { panic(c.what) }

func get(t *testing.T, h http.Handler) (string, error) {
	t.Helper()
	var out bytes.Buffer
	srv := httptest.NewUnstartedServer(Wrap(h, log.New(&out, "", 0)))
	srv.Config.ErrorLog = log.New(&out, "net/http: ", 0)
	srv.Start()
	resp, err := http.Get(srv.URL)
	if err == nil {
		resp.Body.Close()
	}
	srv.Close() // waits for the connection, so that nothing writes to out any more
	return out.String(), err
}

// A handler's panic is logged as function, file and line, never with
// argument words, and the client gets no answer at all.
func TestAPanicIsLoggedWithoutArgumentsAndTheRequestIsAborted(t *testing.T) {
	out, err := get(t, crasher{"boom"})
	if err == nil {
		t.Fatal("the client got an answer")
	}
	if !strings.Contains(out, ": boom\n") || !strings.Contains(out, "panicsafe.crasher.ServeHTTP\n") {
		t.Errorf("log: %q", out)
	}
	if strings.Contains(out, "0x") || strings.Contains(out, "net/http: ") {
		t.Errorf("an argument or net/http's own stack in the log: %q", out)
	}
}

// ErrAbortHandler is how a handler gives up quietly; it stays quiet.
func TestAnAbortIsNotLogged(t *testing.T) {
	out, err := get(t, crasher{http.ErrAbortHandler})
	if err == nil || out != "" {
		t.Errorf("err %v, log %q", err, out)
	}
}

func TestAHandlerThatReturnsIsUntouched(t *testing.T) {
	out, err := get(t, http.NotFoundHandler())
	if err != nil || out != "" {
		t.Errorf("err %v, log %q", err, out)
	}
}
