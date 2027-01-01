package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/broker/api"
)

// `port49 token --json` hands on no name, address or username that `port49 ssh`
// and `port49 workload token` refuse: a script reads these fields.
func TestTokenJSONHandsOnOnlyWhatSSHTakes(t *testing.T) {
	for name, change := range map[string]func(*api.MintItem){
		"an address that is none":              func(it *api.MintItem) { it.Address = "10.0.0.1$(id)" },
		"no address":                           func(it *api.MintItem) { it.Address = "" },
		"a username with a shell character":    func(it *api.MintItem) { it.Username = "alice;id" },
		"a username with a path":               func(it *api.MintItem) { it.Username = "../x" },
		"a device name with a shell character": func(it *api.MintItem) { it.Device = "leaf1;id" },
	} {
		t.Run(name, func(t *testing.T) {
			item := permit
			change(&item)
			t.Setenv("PORT49_TEST_AGENT_SOCKET", fakeAgent(t, http.StatusOK, item))
			var out, errb bytes.Buffer
			code := run([]string{"token", "--json", "leaf1"}, &out, &errb)
			if code != 1 || strings.Contains(out.String()+errb.String(), "LOGINTOKEN") ||
				strings.Contains(out.String(), "$(id)") || strings.Contains(out.String(), ";id") || strings.Contains(out.String(), "../x") {
				t.Fatalf("exit %d\nstdout %q\nstderr %q", code, out.String(), errb.String())
			}
			var f struct{ Device, Error, Detail string }
			if err := json.Unmarshal(out.Bytes(), &f); err != nil || f.Error == "" || f.Detail == "" {
				t.Errorf("no failure object on stdout: %v %q", err, out.String())
			}
		})
	}
}

// What is sound is handed on as it came, and the plain form prints the token alone.
func TestTokenStillHandsOnASoundAnswer(t *testing.T) {
	item := permit
	item.Address, item.Username = "fe80::1%eth0.100", "alice@example.com"
	t.Setenv("PORT49_TEST_AGENT_SOCKET", fakeAgent(t, http.StatusOK, item))
	var out, errb bytes.Buffer
	if code := run([]string{"token", "--json", "leaf1"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "fe80::1%eth0.100") {
		t.Fatalf("exit %d\nstdout %q\nstderr %q", code, out.String(), errb.String())
	}
	item.Address = ""
	t.Setenv("PORT49_TEST_AGENT_SOCKET", fakeAgent(t, http.StatusOK, item))
	out.Reset()
	if code := run([]string{"token", "leaf1"}, &out, &errb); code != 0 || out.String() != "LOGINTOKEN\n" {
		t.Fatalf("plain: exit %d stdout %q", code, out.String())
	}
}

// A device name the caller typed is theirs: the device list may hold a name that
// port49 ssh does not hand on, and the caller's own SSH library may use it.
func TestTokenJSONTakesTheNameTheCallerTyped(t *testing.T) {
	for _, name := range []string{"sw:1", "core/1"} {
		item := permit
		item.Device = name
		t.Setenv("PORT49_TEST_AGENT_SOCKET", fakeAgent(t, http.StatusOK, item))
		var out, errb bytes.Buffer
		if code := run([]string{"token", "--json", "--", name}, &out, &errb); code != 0 || !strings.Contains(out.String(), name) {
			t.Errorf("%s: exit %d\nstdout %q\nstderr %q", name, code, out.String(), errb.String())
		}
	}
	for _, u := range []string{"o'brien", "svc_backup$"} {
		item := permit
		item.Username = u
		t.Setenv("PORT49_TEST_AGENT_SOCKET", fakeAgent(t, http.StatusOK, item))
		var out, errb bytes.Buffer
		if code := run([]string{"token", "--json", "leaf1"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "LOGINTOKEN") {
			t.Errorf("%s: exit %d\nstdout %q\nstderr %q", u, code, out.String(), errb.String())
		}
	}
}
