package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/broker/api"
)

// handOnBroker answers each device by its name: a name starting "badaddr" has an
// address that is no IP address, "noaddr" has none, "baduser" a username ssh does
// not take, and the rest are sound.
func handOnBroker(w http.ResponseWriter, req api.MintRequest) {
	resp := api.MintResponse{Principal: "spiffe://corp.example.com/host/job-01", Subject: "svc_job"}
	for _, d := range req.Devices {
		it := api.MintItem{Device: d, Verdict: "permit", Address: "10.0.0.1", Platform: "arista_eos",
			Username: "svc-job", Login: "TOKEN-" + d, ExpiresAt: "2026-10-08T03:00:00Z"}
		switch {
		case strings.HasPrefix(d, "badaddr"):
			it.Address = "10.0.0.1$(id)"
		case d == "noaddr":
			it.Address = ""
		case d == "baduser":
			it.Username = "svc;id"
		case d == "apostrophe":
			it.Username = "o'brien"
		case d == "dollar":
			it.Username = "svc_backup$"
		}
		resp.Results = append(resp.Results, it)
	}
	_ = json.NewEncoder(w).Encode(resp)
}

// A device whose address is not an IP address, whose username ssh does not take
// or whose name port49's readers refuse is left out of what a job reads, in
// either format; the others are written.
func TestWorkloadTokenLeavesOutADeviceSSHCannotBeGiven(t *testing.T) {
	flags := workloadBroker(t, handOnBroker)
	for _, extra := range [][]string{nil, {"--json"}} {
		var out, errb bytes.Buffer
		args := append(append(append([]string{"workload", "token"}, flags...), extra...), "badaddr", "baduser", "noaddr", "leaf2")
		code := run(args, &out, &errb)
		if code != 1 || !strings.Contains(out.String(), "TOKEN-leaf2") || strings.Contains(out.String(), "TOKEN-bad") ||
			strings.Contains(out.String(), "TOKEN-noaddr") || strings.Contains(errb.String(), "TOKEN") {
			t.Fatalf("%v: exit %d\nstdout %q\nstderr %q", extra, code, out.String(), errb.String())
		}
		for _, want := range []string{"badaddr: left out", "baduser: left out", "noaddr: left out"} {
			if !strings.Contains(errb.String(), want) {
				t.Errorf("%v: stderr lacks %q: %q", extra, want, errb.String())
			}
		}
	}
}

// Only what no honest broker sends is called a break-in; a device with no
// address and a name the policy sets are the configuration's to change.
func TestWorkloadTokenSaysWhatIsWrongWithTheDevice(t *testing.T) {
	flags := workloadBroker(t, handOnBroker)
	var out, errb bytes.Buffer
	run(append(append([]string{"workload", "token"}, flags...), "badaddr", "baduser", "noaddr"), &out, &errb)
	lines := map[string]string{}
	for _, l := range strings.Split(errb.String(), "\n") {
		for _, d := range []string{"badaddr", "baduser", "noaddr"} {
			if strings.HasPrefix(l, "port49 workload token: "+d+":") {
				lines[d] = l
			}
		}
	}
	if l := lines["noaddr"]; !strings.Contains(l, "no address for noaddr") || !strings.Contains(l, "device list") || strings.Contains(l, "broken into") {
		t.Errorf("a device with no address: %q", l)
	}
	if l := lines["baduser"]; !strings.Contains(l, `the character ";"`) || !strings.Contains(l, "the policy sets the name") || strings.Contains(l, "broken into") {
		t.Errorf("a username ssh does not take: %q", l)
	}
	if l := lines["badaddr"]; !strings.Contains(l, "not an IP address") || !strings.Contains(l, "broken into") {
		t.Errorf("an address that is none: %q", l)
	}
}

// With --json a device left out is under "refused", with a code from the
// broker's item vocabulary and a sentence that never holds the refused text,
// so the Python library and the Ansible lookup name it and say why.
func TestWorkloadTokenJSONNamesALeftOutDeviceUnderRefused(t *testing.T) {
	flags := workloadBroker(t, handOnBroker)
	var out, errb bytes.Buffer
	run(append(append([]string{"workload", "token"}, flags...), "--json", "badaddr", "baduser", "noaddr", "leaf2"), &out, &errb)
	var got struct {
		Results []struct{ Device string }                `json:"results"`
		Refused []struct{ Device, Error, Detail string } `json:"refused"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("not JSON: %v: %q", err, out.String())
	}
	if len(got.Results) != 1 || got.Results[0].Device != "leaf2" {
		t.Errorf("results: %+v", got.Results)
	}
	codes := map[string]string{}
	for _, r := range got.Refused {
		codes[r.Device] = r.Error
		if r.Detail == "" || strings.Contains(r.Detail, "$(id)") || strings.Contains(r.Detail, ";id") {
			t.Errorf("%s: detail %q", r.Device, r.Detail)
		}
	}
	want := map[string]string{"badaddr": "broker_error", "baduser": "attribute_unsafe", "noaddr": "device_unconfigured"}
	for d, c := range want {
		if codes[d] != c {
			t.Errorf("%s: refused under %q, want %q (all: %v)", d, codes[d], c, codes)
		}
	}
}

// A device name from the device list that port49's own readers refuse is left
// out the same way, whoever typed it.
func TestWorkloadTokenLeavesOutADeviceNameItsReadersRefuse(t *testing.T) {
	flags := workloadBroker(t, handOnBroker)
	for _, name := range []string{"leaf1;id", "$(id)", "../../x", "a b", ".x", "é1"} {
		for _, extra := range [][]string{nil, {"--json"}} {
			var out, errb bytes.Buffer
			code := run(append(append(append([]string{"workload", "token"}, flags...), extra...), name, "leaf2"), &out, &errb)
			if code != 1 || strings.Contains(out.String(), "TOKEN-"+name) || !strings.Contains(out.String(), "TOKEN-leaf2") ||
				!strings.Contains(errb.String(), "left out") || strings.Contains(errb.String(), "TOKEN") {
				t.Errorf("%q %v: exit %d\nstdout %q\nstderr %q", name, extra, code, out.String(), errb.String())
			}
		}
	}
}

// An answer that only hands on a username takes an apostrophe inside it and one '$'
// at its end, in both formats.
func TestWorkloadTokenHandsOnTwoHonestUsernames(t *testing.T) {
	flags := workloadBroker(t, handOnBroker)
	for _, extra := range [][]string{nil, {"--json"}} {
		var out, errb bytes.Buffer
		args := append(append(append([]string{"workload", "token"}, flags...), extra...), "apostrophe", "dollar")
		if code := run(args, &out, &errb); code != 0 || !strings.Contains(out.String(), "TOKEN-apostrophe") ||
			!strings.Contains(out.String(), "TOKEN-dollar") || strings.Contains(errb.String(), "left out") {
			t.Errorf("%v: exit %d\nstdout %q\nstderr %q", extra, code, out.String(), errb.String())
		}
	}
}
