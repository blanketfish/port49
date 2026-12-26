package broker

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/broker/api"
)

// GET /v1/config says a certificate needs a touch when the setting is on, so
// `port49 login` checks the keys before it opens a browser (spec §13 decision
// 77 ruling 5); with it off the issuance object is what it was, byte for byte.
func TestConfigSaysATouchIsNeededForACertificate(t *testing.T) {
	f := newFixture(t, 8)
	f.withIssuance(t)
	get := func() (string, api.Config) {
		w := httptest.NewRecorder()
		f.b.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/v1/config", nil))
		var c api.Config
		if err := json.Unmarshal(w.Body.Bytes(), &c); err != nil || w.Code != 200 || c.Issuance == nil {
			t.Fatalf("%s", w.Body.String())
		}
		return w.Body.String(), c
	}
	off, c := get()
	if strings.Contains(off, "touch_required") || c.Issuance.HardwareKeyTouchRequired {
		t.Fatalf("with the setting off the config says: %s", off)
	}
	f.b.RequireHardwareKeyTouch = true
	on, c := get()
	if !c.Issuance.HardwareKeyTouchRequired || !strings.Contains(on, `"hardware_key_touch_required":true`) {
		t.Fatalf("with the setting on the config says: %s", on)
	}
	if strings.Replace(on, `,"hardware_key_touch_required":true`, "", 1) != off {
		t.Fatalf("the setting changed more than its own field:\n%s\n%s", off, on)
	}
}
