package port49d

import (
	"bytes"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/policy"
)

// minimalPolicyNoAdmin is minimalPolicy as it was before it gave its subject the right to end another person's access.
var minimalPolicyNoAdmin = strings.Replace(minimalPolicy, ", api: [revoke_others]", "", 1)

const (
	nobody       = ""
	onePerson    = ", api: [revoke_others]"
	twoPeople    = onePerson + "}, {name: t, identity: [\"user:bob@example.com\"], username: bob, token_ttl: 60s, api: [revoke_others]"
	noAdminLine  = "port49d: policy: no_admin: no subject of people holds revoke_others"
	oneAdminLine = "port49d: policy: one_admin_person: the only admin is user:alice@example.com"
)

// peoplePolicy is minimalPolicyNoAdmin with api added to its subject (and, for twoPeople, a second subject).
func peoplePolicy(api string) string {
	return strings.Replace(minimalPolicyNoAdmin, "token_ttl: 60s}]", "token_ttl: 60s"+api+"}]", 1)
}

func noAdminGauge(rig *reloadRig) float64 { return testutil.ToFloat64(rig.m.PolicyNoAdmin) }

// A reload to a policy with no admin is served as any other, says so once when it becomes true, sets
// port49_policy_no_admin, and says nothing again at the reloads after it (spec §12; decision 86).
func TestAReloadToNoAdminIsServedSaidOnceAndGauged(t *testing.T) {
	rig := newReloadRig(t, peoplePolicy(twoPeople))
	rig.pollTwice()
	if strings.Contains(rig.out.String(), "no_admin") || noAdminGauge(rig) != 0 {
		t.Fatalf("said with admins in force:\n%s", rig.out.String())
	}
	swapTo(t, rig, peoplePolicy(nobody))
	if n := strings.Count(rig.out.String(), noAdminLine); n != 1 || noAdminGauge(rig) != 1 {
		t.Fatalf("said %d times, gauge %v:\n%s", n, noAdminGauge(rig), rig.out.String())
	}
	if !strings.Contains(rig.out.String(), "policy reloaded") || rig.r.live.Load().Admins() != policy.NoAdmin {
		t.Fatalf("the policy with no admin is not the one in force:\n%s", rig.out.String())
	}
	swapTo(t, rig, peoplePolicy(nobody)+"# comment\n")
	if n := strings.Count(rig.out.String(), noAdminLine); n != 1 {
		t.Fatalf("said again at the next reload (%d):\n%s", n, rig.out.String())
	}
	swapTo(t, rig, peoplePolicy(twoPeople))
	if noAdminGauge(rig) != 0 {
		t.Fatalf("gauge %v with admins back", noAdminGauge(rig))
	}
	swapTo(t, rig, peoplePolicy(nobody))
	if n := strings.Count(rig.out.String(), noAdminLine); n != 2 {
		t.Fatalf("lost and lost again said %d times, want 2:\n%s", n, rig.out.String())
	}
}

// One named person alone is a line and no gauge.
func TestOnePersonAloneIsSaidWithNoGauge(t *testing.T) {
	rig := newReloadRig(t, peoplePolicy(twoPeople))
	rig.pollTwice()
	swapTo(t, rig, peoplePolicy(onePerson))
	if !strings.Contains(rig.out.String(), oneAdminLine) || noAdminGauge(rig) != 0 {
		t.Fatalf("gauge %v:\n%s", noAdminGauge(rig), rig.out.String())
	}
}

// The start and check-config say it through one function, and the gauge has no label to name a person in.
func TestReportAdminsSaysTheStateWithAnUnlabelledGauge(t *testing.T) {
	m := metrics.New(prometheus.NewRegistry())
	var out bytes.Buffer
	reportAdmins(&out, "port49d", mustPolicy(t, brokerConfig(t, peoplePolicy(nobody))), m)
	if !strings.Contains(out.String(), noAdminLine) || testutil.ToFloat64(m.PolicyNoAdmin) != 1 {
		t.Fatalf("%q", out.String())
	}
	if n := testutil.CollectAndCount(m.PolicyNoAdmin); n != 1 {
		t.Fatalf("%d series", n)
	}
}
