package port49d

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// serveStatus serves GET /store/status with code and body on a listener of
// the test's own, and returns its host:port.
func serveStatus(t *testing.T, code int, body string) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /store/status", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return strings.TrimPrefix(s.URL, "http://")
}

// statusConfig writes a config file whose metrics_listen is addr and returns its path.
func statusConfig(t *testing.T, addr string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "port49d.yaml")
	if err := os.WriteFile(p, []byte("metrics_listen: \""+addr+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestStoreStatusExitsByWhatItFound(t *testing.T) {
	ok := "directory  etcd    3/3 members  reachable  cache 0.4s\nsession    shares the directory store\n"
	var out, errb bytes.Buffer
	if code := storeStatusCmd("port49d", "/nonexistent/port49d.yaml", "127.0.0.1:9049", []string{"--config", statusConfig(t, serveStatus(t, 200, ok))}, &out, &errb); code != 0 ||
		!strings.Contains(out.String(), "3/3 members  reachable") {
		t.Fatalf("exit %d, out %q, err %q", code, out.String(), errb.String())
	}
	// A store that does not answer: the lines are still printed, exit 3.
	out.Reset()
	if code := storeStatusCmd("port49d", "/nonexistent/port49d.yaml", "127.0.0.1:9049", []string{"--config",
		statusConfig(t, serveStatus(t, 503, "directory  etcd    ?/3 members  unreachable\n           timed out\n"))}, &out, &errb); code != 3 ||
		!strings.Contains(out.String(), "unreachable") || !strings.Contains(out.String(), "timed out") {
		t.Fatalf("a store that does not answer exits %d, out %q, want 3", code, out.String())
	}
	// A status already running is not a store that failed: exit 1.
	out.Reset()
	errb.Reset()
	if code := storeStatusCmd("port49d", "/nonexistent/port49d.yaml", "127.0.0.1:9049", []string{"--config", statusConfig(t, serveStatus(t, 429, "busy\n"))}, &out, &errb); code != 1 ||
		!strings.Contains(errb.String(), "already running") || out.Len() != 0 {
		t.Fatalf("429 exits %d, out %q, err %q", code, out.String(), errb.String())
	}
	// Nothing listening.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	if code := storeStatusCmd("port49d", "/nonexistent/port49d.yaml", "127.0.0.1:9049", []string{"--config", statusConfig(t, addr)}, &out, &errb); code != 1 {
		t.Fatalf("no listener exits %d, want 1", code)
	}
}

// The answer is printed through printsafe: a control sequence in a body from
// an endpoint that is not port49 never reaches the terminal.
func TestStoreStatusPrintsOnlySafeText(t *testing.T) {
	var out, errb bytes.Buffer
	if code := storeStatusCmd("port49d", "/nonexistent/port49d.yaml", "127.0.0.1:9049", []string{"--config", statusConfig(t, serveStatus(t, 200, "directory  \x1b[31mred\n"))}, &out, &errb); code != 0 ||
		strings.Contains(out.String(), "\x1b") {
		t.Fatalf("exit %d, out %q", code, out.String())
	}
}

// A process that accepts and never answers is named, with the wait, and the
// command exits 1.
func TestStoreStatusNamesAProcessThatDoesNotAnswer(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
		}
	}()
	e := storeStatusWait
	t.Cleanup(func() { storeStatusWait = e })
	storeStatusWait = 200 * time.Millisecond
	var out, errb bytes.Buffer
	code := storeStatusCmd("port49d", "/nonexistent/port49d.yaml", "127.0.0.1:9049", []string{"--config", statusConfig(t, l.Addr().String())}, &out, &errb)
	want := "port49d store-status: " + l.Addr().String() + " did not answer within 200ms (is the process wedged?)\n"
	if code != 1 || errb.String() != want || out.Len() != 0 {
		t.Fatalf("exit %d, out %q, err %q, want %q", code, out.String(), errb.String(), want)
	}
}

// An extra argument is usage, named for the binary that was typed, exit 2, and nothing is asked.
func TestStoreStatusUsageNamesItsBinary(t *testing.T) {
	old := storeStatusGet
	t.Cleanup(func() { storeStatusGet = old })
	storeStatusGet = func(context.Context, string) (*http.Response, error) {
		t.Fatal("a usage error asked a listener")
		return nil, nil
	}
	for _, bin := range []string{"port49d", "port49-broker"} {
		var out, errb bytes.Buffer
		code := storeStatusCmd(bin, "/nonexistent/x.yaml", "127.0.0.1:1", []string{"extra"}, &out, &errb)
		want := wrongLines(bin+" store-status", "it takes flags and no other words")
		if code != 2 || errb.String() != want || out.Len() != 0 {
			t.Errorf("%s: exit %d, out %q, err %q, want 2 and %q", bin, code, out.String(), errb.String(), want)
		}
	}
}

// A broker-only host types the binary that runs and gets its listener, with no --config to remember.
func TestStoreStatusDefaultsToItsOwnListener(t *testing.T) {
	old := storeStatusGet
	t.Cleanup(func() { storeStatusGet = old })
	for _, tc := range []struct {
		bin, want string
		table     map[string]func([]string) int
	}{
		{"port49d", "127.0.0.1:9049", daemonSubcommands},
		{"port49-broker", "127.0.0.1:9050", brokerSubcommands},
	} {
		cmd, ok := tc.table["store-status"]
		if !ok {
			t.Fatalf("%s has no store-status", tc.bin)
		}
		var got string
		storeStatusGet = func(_ context.Context, addr string) (*http.Response, error) {
			got = addr
			return nil, errors.New("stop")
		}
		// The table's closure writes to os.Stdout/os.Stderr; captureStd (subcommands_test.go) holds them.
		if _, code := captureStd(t, func() int { return cmd(nil) }); code != 1 || got != tc.want {
			t.Errorf("%s store-status: exit %d, asked %q; want exit 1 and %q", tc.bin, code, got, tc.want)
		}
	}
}
