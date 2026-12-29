package port49d

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/store"
)

// An old key command or flag of port49d says its new name, in one line, and makes nothing.
func TestAnOldKeyCommandOrFlagSaysTheNewOne(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"sealing"}, "port49d key: `sealing` is now called `encryption`"},
		{[]string{"device", "--device-group", "x", "leafs-v1"}, "`--device-group` is now called `--group`"},
		{[]string{"device", "--device-owner", "x", "leafs-v1"}, "`--device-owner` is now called `--owner`"},
		{[]string{"encryption", "--daemon-user", "x"}, "port49d key encryption: `--daemon-user` is now called `--port49d-user`"},
	} {
		var out, errw bytes.Buffer
		if code := keyCmd(c.args, &out, &errw); code != 2 || !strings.Contains(errw.String(), c.want) {
			t.Errorf("%v: exit %d, printed %q, want %q", c.args, code, errw.String(), c.want)
		}
	}
}

// An old command word of a program says its new name and starts nothing.
func TestAnOldCommandWordSaysTheNewOne(t *testing.T) {
	for _, c := range []struct{ bin, word, want string }{
		{"port49d", "keys-diagnose", "port49d: `keys-diagnose` is now called `key diagnose`. Run port49d --help to see the commands\n"},
		{"port49-broker", "init-issuer", "port49-broker: `init-issuer` is now called `init-issuing-ca`. Run port49-broker --help to see the commands\n"},
		{"port49-broker", "rotate-issuer", "port49-broker: `rotate-issuer` is now called `rotate-issuing-ca`. Run port49-broker --help to see the commands\n"},
		{"port49-broker", "forget-issuer", "port49-broker: `forget-issuer` is now called `forget-issuing-ca`. Run port49-broker --help to see the commands\n"},
	} {
		var b bytes.Buffer
		if code := unexpectedWord(c.bin, c.word, nil, &b); code != 2 || b.String() != c.want {
			t.Errorf("%s %s: exit %d, printed %q", c.bin, c.word, code, b.String())
		}
	}
}

// The offline revoke of both programs says --undo for its old flag.
func TestAnOldRevokeFlagSaysTheNewOne(t *testing.T) {
	for _, proc := range []string{"port49d", "port49-broker"} {
		var out bytes.Buffer
		_, code, _ := parseOffline(proc, "/nonexistent.yaml", []string{"--offline", "--lift", "--principal", "user:a@example.com"}, &out)
		if want := proc + " revoke: `--lift` is now called `--undo`"; code != 2 || !strings.Contains(out.String(), want) {
			t.Errorf("%s: exit %d, printed %q, want %q", proc, code, out.String(), want)
		}
	}
}

// A revocations file written with the old kind word is refused with the
// renames sentence, and a kind nobody knows names both words that load.
func TestTheOldRevocationKindSaysTheNewOne(t *testing.T) {
	for kind, want := range map[string]string{
		"cert": "`cert` is now called `certificate`",
		"zzz":  "kind must be principal or certificate",
	} {
		path := filepath.Join(safeDir(t), "revocations.json")
		body := `{"revocations":[{"kind":"` + kind + `","key":"user:a@b","at":"2026-10-02T03:12:09Z","origin":"o"}]}`
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := loadRevocations(path)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("kind %q: %v, want %q", kind, err, want)
		}
	}
}

// store-status has no --metrics: the address is the config file's, and the sentence says so, not that the flag was renamed.
func TestStoreStatusSaysWhereItsAddressComesFrom(t *testing.T) {
	var out, errw bytes.Buffer
	code := storeStatusCmd("port49d", "/nonexistent/port49d.yaml", "127.0.0.1:9049", []string{"--metrics", "127.0.0.1:9050"}, &out, &errw)
	want := "`--metrics` is gone: store-status takes its address from metrics_listen in the config file; name another config file with `--config`"
	if code != 2 || !strings.Contains(errw.String(), want) {
		t.Errorf("exit %d, printed %q, want %q", code, errw.String(), want)
	}
}

// A config the person cannot read is what the answer blames, not the store, and it says who to run the command as.
func TestStoreStatusSaysWhoCanReadTheConfig(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any file")
	}
	path := filepath.Join(t.TempDir(), "port49d.yaml")
	if err := os.WriteFile(path, []byte("metrics_listen: \"127.0.0.1:9049\"\n"), 0o000); err != nil {
		t.Fatal(err)
	}
	var out, errw bytes.Buffer
	code := storeStatusCmd("port49d", path, "127.0.0.1:9049", nil, &out, &errw)
	for _, w := range []string{"could not read " + path, "not the store", "run it as the user port49d runs as, or with sudo"} {
		if code != 1 || !strings.Contains(errw.String(), w) {
			t.Errorf("exit %d, printed %q, want %q", code, errw.String(), w)
		}
	}
}

// A mark of an unknown kind is said by its key and counted as by="unknown": loud, and no start or login stops.
func TestAnUnknownMarkIsSaidAndCounted(t *testing.T) {
	m := metrics.New(prometheus.NewRegistry())
	var out bytes.Buffer
	marks := store.NewMarks()
	watchUnknownMarks(marks, m, "port49d", &out)
	marks.Set(store.Revocation{Kind: "cert", Key: "CN=Corp CA|0a", At: time.Unix(1_000_000, 0)}, true)
	for _, w := range []string{"port49d: store: this port49 doesn't know what the revocation CN=Corp CA|0a ends", "does not act on it", "upgrade this one", "port49 revoke", "unknown kind"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("the line lacks %q: %q", w, out.String())
		}
	}
	if got := testutil.ToFloat64(m.RevocationsInForce.WithLabelValues("unknown")); got != 1 {
		t.Errorf("by=unknown is %v", got)
	}
}
