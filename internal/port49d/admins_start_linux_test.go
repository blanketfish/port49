//go:build linux

package port49d

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/config"
)

// A policy with no admin starts, and the start says it once (spec §12; decision 86): it never stops a login.
func TestAStartServesAPolicyWithNoAdminAndSaysIt(t *testing.T) {
	d := newDriftTree(t)
	d.setPolicy(t, func(s string) string { return strings.Replace(s, ", api: [revoke_others]", "", 1) })
	var out syncBuffer
	e, o := stderr, stdout
	t.Cleanup(func() { stderr, stdout = e, o })
	stderr, stdout = &out, io.Discard
	_, stop := startDaemon(t, d.cfgPath, &out)
	stop()
	if n := strings.Count(out.String(), "port49d: policy: no_admin: no subject of people holds revoke_others"); n != 1 {
		t.Fatalf("said %d times:\n%s", n, out.String())
	}
}

// check-config says it as a warning and does not fail, as the start's line.
func TestCheckConfigWarnsOfNoAdminAndDoesNotFail(t *testing.T) {
	d := newDriftTree(t)
	d.setPolicy(t, func(s string) string { return strings.Replace(s, ", api: [revoke_others]", "", 1) })
	var check bytes.Buffer
	if n := checkConfig(d.cfgPath, config.RoleDaemon, &check); n != 0 ||
		!strings.Contains(check.String(), "port49d check-config: warning: policy: no_admin: no subject of people holds revoke_others") {
		t.Fatalf("%d refusals:\n%s", n, check.String())
	}
	d.setPolicy(t, func(s string) string {
		return strings.Replace(s, "token_ttl: 60s}", "token_ttl: 60s, api: [revoke_others]}", 1)
	})
	check.Reset()
	if n := checkConfig(d.cfgPath, config.RoleDaemon, &check); n != 0 ||
		!strings.Contains(check.String(), "warning: policy: one_admin_person: the only admin is user:alice@example.com") ||
		strings.Contains(check.String(), "no_admin") {
		t.Fatalf("%d refusals:\n%s", n, check.String())
	}
}

// port49-broker starts on a policy with no admin and serves, and says it once.
func TestABrokerStartsOnAPolicyWithNoAdminAndSaysIt(t *testing.T) {
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	f := splitFleetWith(t, minimalPolicyNoAdmin, nil)
	api, stop := startBroker(t, f.broker, &out, 1)
	if api == "" {
		t.Fatal("the broker did not serve")
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(out.String(), "port49-broker: policy: no_admin: no subject of people holds revoke_others"); n != 1 {
		t.Fatalf("said %d times:\n%s", n, out.String())
	}
}
