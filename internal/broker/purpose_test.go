package broker

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/internal/token"
)

// purposeBody is a mint request with purpose as its purpose.
func purposeBody(t *testing.T, target, purpose string) string {
	t.Helper()
	p, err := json.Marshal(purpose)
	if err != nil {
		t.Fatal(err)
	}
	return `{` + target + `,"purpose":` + string(p) + `}`
}

// The caller's purpose is on each record of the request, permit and deny.
func TestThePurposeIsOnTheMintRecords(t *testing.T) {
	for _, c := range []struct {
		name, target string
		gate         bool
		verdicts     string
	}{
		{"a permit and a deny", `"devices":["dc-a","lab-1"]`, false, "permit deny"},
		{"a sweep", `"scope":"dc","after":"dc-c"`, false, "permit permit"},
		{"an empty sweep", `"scope":"lab"`, false, "deny"},
		{"a closed mint gate", `"scope":"lab"`, true, "deny"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newSweepFixture(t)
			if c.gate {
				f.b.MintGate = func(*policy.Policy) error { return errors.New("not yet judged") }
			}
			f.post(context.Background(), f.state(f.alice), purposeBody(t, c.target, "nightly backup"), "")
			var verdicts []string
			for _, r := range eventsOf(f.records(t), "mint") {
				verdicts = append(verdicts, r["verdict"].(string))
				if r["purpose"] != "nightly backup" {
					t.Errorf("a mint record without its purpose: %v", r)
				}
			}
			if got := strings.Join(verdicts, " "); got != c.verdicts {
				t.Errorf("verdicts %q, want %q", got, c.verdicts)
			}
		})
	}
}

// A purpose is the caller's text: it is cleaned, and never a reason to refuse.
func TestThePurposeIsCleanedForTheLog(t *testing.T) {
	// Made at run time, so that no secret scanner reads one in this file.
	tok, err := token.New(rand.Reader, []byte("a tag key for this test only"), "leaf1")
	if err != nil {
		t.Fatal(err)
	}
	pass := strings.ToLower(rand.Text()[:8])
	for _, c := range []struct {
		name, purpose string
		want          any
	}{
		{"none", "", nil},
		{"spaces", "  \t ", nil},
		{"spaces around it", " nightly backup ", "nightly backup"},
		{"a line break and an escape", "a\r\n{\"event\":\"mint\"}\x1b[2J", `a??{"event":"mint"}?[2J`},
		{"a text-direction character", "a\u202eb", "a?b"},
		{"200 bytes", strings.Repeat("a ", 100)[:199] + "b", strings.Repeat("a ", 100)[:199] + "b"},
		{"201 bytes", strings.Repeat("a ", 100) + "b", strings.Repeat("a ", 100) + "…"},
		{"a character across the limit", strings.Repeat("a ", 99) + "a\u00e9\u00e9", strings.Repeat("a ", 99) + "a…"},
		{"a token", tok, "«redacted»"},
		{"a token in a sentence", "login " + tok + " for backup", "«redacted»"},
		{"a token split by a line break", tok[:15] + "\n" + tok[15:], "«redacted»"},
		{"a token split by an invisible character", tok[:15] + "\u200b" + tok[15:], "«redacted»"},
		{"a token split by a line separator", tok[:15] + "\u2028" + tok[15:], "«redacted»"},
		{"a token split by a no-break space", tok[:15] + "\u00a0" + tok[15:], "«redacted»"},
		{"a token split by a variation selector", tok[:15] + "\ufe0f" + tok[15:], "«redacted»"},
		{"a token split by a joiner", tok[:15] + "\u034f" + tok[15:], "«redacted»"},
		{"a token split by a blank letter", tok[:15] + "\u3164" + tok[15:], "«redacted»"},
		{"a token split by a replacement character", tok[:15] + "\ufffd" + tok[15:], "«redacted»"},
		{"a long name in mixed case", "NightlyBackupCoreRouters", "«redacted»"},
		{"a URL's password", "https://bob:" + pass + "@ci.example.com/job/7", "https://bob:«redacted»@ci.example.com/job/7"},
		{"a URL's token", "job https://ci.example.com/7?token=" + pass + " nightly",
			"job https://ci.example.com/7?token=«redacted» nightly"},
		{"a URL's signature", "https://ci.example.com/7?sig=" + pass, "https://ci.example.com/7?sig=«redacted»"},
		{"a URL's password across the limit", strings.Repeat("a ", 90) + "https://bob:" + pass + "@ci.example.com/",
			strings.Repeat("a ", 90) + "https://bob:«redact…"},
		{"French and Chinese", "sauvegarde prévue à minuit, 每晚备份", "sauvegarde prévue à minuit, 每晚备份"},
		{"ordinary words", "password rotation for a key server", "password rotation for a key server"},
		{"a token across the limit", strings.Repeat("a ", 95) + tok, "«redacted»"},
		{"a token past the limit", strings.Repeat("a ", 150) + tok, "«redacted»"},
		{"a job id", "job 3f2504e0-4f89-11d3-9a0c-0305e82c3301", "job 3f2504e0-4f89-11d3-9a0c-0305e82c3301"},
		{"a commit", "deploy 483842a8c1f0b2d3e4a5968778695a4b3c2d1e0f", "deploy 483842a8c1f0b2d3e4a5968778695a4b3c2d1e0f"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, 8)
			resp := decodeMint(t, f.post(context.Background(), f.state(f.alice),
				purposeBody(t, `"devices":["leaf1"]`, c.purpose), ""))
			if len(resp.Results) != 1 || resp.Results[0].Verdict != "permit" {
				t.Fatalf("the purpose changed the answer: %+v", resp)
			}
			mints := eventsOf(f.records(t), "mint")
			if len(mints) != 1 || mints[0]["purpose"] != c.want {
				t.Fatalf("purpose %q, want %q, in %d records", mints[0]["purpose"], c.want, len(mints))
			}
			if log := f.log.String(); strings.Contains(log, tok[15:]) || strings.Contains(log, pass) {
				t.Error("the log holds part of the secret")
			}
		})
	}
}

// Nothing of a request refused before its caller is known, or that does not
// decode, is logged; and a purpose is never a metric label.
func TestThePurposeOfARefusedRequestIsNotLogged(t *testing.T) {
	f := newFixture(t, 8)
	reg := prometheus.NewRegistry()
	f.b.Metrics = metrics.New(reg)
	ctx, body := context.Background(), purposeBody(t, `"devices":["leaf1"]`, "nightly")
	if w := f.post(ctx, &tls.ConnectionState{}, body, ""); w.Code != 401 {
		t.Fatalf("no certificate: %s", answer(w))
	}
	if w := f.rawBearer(ctx, "POST", "/v1/tokens", body, "not-a-token"); w.Code != 401 {
		t.Fatalf("a bad bearer token: %s", answer(w))
	}
	for _, bad := range []string{strings.TrimSuffix(body, "}"), strings.Replace(body, `{`, `{"unknown":1,`, 1)} {
		if w := f.post(ctx, f.state(f.alice), bad, ""); w.Code != 400 {
			t.Fatalf("a malformed body: %s", answer(w))
		}
	}
	if strings.Contains(f.log.String(), "nightly") {
		t.Errorf("the log holds a refused request's purpose: %s", f.log)
	}
	decodeMint(t, f.post(ctx, f.state(f.alice), body, ""))
	if !strings.Contains(f.log.String(), "nightly") {
		t.Error("the request taken left no purpose")
	}
	families, err := reg.Gather()
	if err != nil || len(families) == 0 {
		t.Fatal(len(families), err)
	}
	for _, m := range families {
		if strings.Contains(m.String(), "nightly") {
			t.Errorf("a metric holds the purpose: %s", m)
		}
	}
}
