package broker

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/directory"
	"github.com/blanketfish/port49/internal/store"
)

// restrictingPolicy gives everyone in secret-group every command, and takes
// reload from those who are also in the group contractors, named by its name.
const restrictingPolicy = `
platform_set: 1.4.0
scopes:
  - {name: all_devices, match: {}}
roles:
  - {name: network_admin, privilege: admin, permit: ["**"]}
  - {name: no_reload, deny: ["reload **"]}
subjects:
  - {name: ops, group: secret-group, token_ttl: 60s}
  - {name: contractors, group: contractors, token_ttl: 60s}
grants:
  - {subject: ops, scope: all_devices, roles: [network_admin]}
  - {subject: contractors, scope: all_devices, roles: [no_reload]}
`

// inGroupsNamed is alice's answer in secret-group and contractors, with the
// names in names kept and those in dropped left out because two groups share
// them (the group DNs stay).
func inGroupsNamed(names, dropped []string) directory.Answer {
	a := directory.Answer{Membership: store.Membership{Principal: corpAlice, Username: "alice",
		GroupDNs: []string{"cn=contractors,ou=groups,dc=corp", "cn=secret-group,dc=corp"}, GroupNames: names,
		DroppedNames: dropped}, Source: directory.Fresh}
	return a
}

// A second group called contractors drops the name from the answer. Alice,
// still in the real one, keeps her session, her rights and the deny.
func TestASharedGroupNameKeepsTheDenyOfASession(t *testing.T) {
	f, _ := groupFixture(t, nil, nil)
	f.reloadDir(t, restrictingPolicy)
	both := inGroupsNamed([]string{"contractors", "secret-group"}, nil)
	answers := map[string]directory.Answer{corpAlice: f.verifiedNow(both)}
	f.answering(answers)
	before := f.memberContext(t, both, "leaf1", f.now)
	if f.decides(t, before, "reload", "now") || !f.decides(t, before, "show", "version") {
		t.Fatal("in both groups reload is denied and show is permitted: the fixture is wrong")
	}
	f.advance(5 * time.Minute)
	answers[corpAlice] = f.verifiedNow(inGroupsNamed([]string{"secret-group"}, []string{"contractors"}))
	if _, err := f.b.RefreshDirectory(context.Background()); err != nil {
		t.Fatal(err)
	}
	after := f.context(t, "leaf1", "alice")
	if !after.RevokedAt.IsZero() || !f.decides(t, after, "show", "version") {
		t.Error("she lost what she still has")
	}
	if f.decides(t, after, "reload", "now") {
		t.Error("the deny is gone")
	}
}

// A stranger who creates a second group of a name and joins it gets nothing,
// from a subject that gives or from one that takes away.
func TestAStrangerInASecondGroupGainsNothing(t *testing.T) {
	f, _ := groupFixture(t, nil, nil)
	f.reloadDir(t, restrictingPolicy)
	for _, name := range []string{"contractors", "secret-group"} {
		a := inGroupsNamed(nil, []string{name})
		a.GroupDNs = []string{"cn=" + name + ",ou=users-can-create,dc=corp"}
		f.answering(map[string]directory.Answer{corpAlice: f.verifiedNow(a)})
		it := decodeMint(t, f.mintOnPinned(a, `["leaf1"]`)).Results[0]
		if it.Verdict == "permit" {
			t.Errorf("a second group named %s let a stranger in", name)
		}
	}
}

// A policy reload while the directory has been away for longer than grace
// judges people by the stored membership alone, with no group giving. The
// deny of a group named by its name stays.
func TestAReloadPastGraceKeepsTheDenyOfAGroupName(t *testing.T) {
	const named = `
platform_set: 1.4.0
scopes:
  - {name: all_devices, match: {}}
roles:
  - {name: network_admin, privilege: admin, permit: ["**"]}
  - {name: no_reload, deny: ["reload **"]}
subjects:
  - {name: ops, principal: ["user:alice@corp.example.com"], token_ttl: 60s}
  - {name: contractors, group: "cn=contractors,ou=groups,dc=corp", token_ttl: 60s}
grants:
  - {subject: ops, scope: all_devices, roles: [network_admin]}
  - {subject: contractors, scope: all_devices, roles: [no_reload]}
`
	f, _ := groupFixture(t, nil, nil)
	f.reloadDir(t, named)
	a := inGroupsNamed([]string{"contractors", "secret-group"}, nil)
	r := f.answering(map[string]directory.Answer{})
	before := f.memberContext(t, a, "leaf1", f.now)
	if f.decides(t, before, "reload", "now") || !f.decides(t, before, "show", "version") {
		t.Fatal("the fixture is wrong")
	}
	f.holdMembership(t, r, a, f.now, false) // grace is an hour here
	f.advance(2 * time.Hour)
	priors := f.reloadDir(t, named+"# a comment\n")
	if _, err := f.b.Refresh(context.Background(), priors); err != nil {
		t.Fatal(err)
	}
	after := f.context(t, "leaf1", "alice")
	if !after.RevokedAt.IsZero() {
		t.Error("nobody is logged out by it")
	}
	if f.decides(t, after, "reload", "now") {
		t.Error("the deny is gone")
	}
}

// A workload under the mapping whose directory has been away longer than
// grace keeps a deny given through a group name at a policy reload, and is
// not logged out.
func TestAReloadPastGraceKeepsTheDenyOfAWorkloadGroupName(t *testing.T) {
	body := strings.Replace(mappedPolicy, "roles:\n", "roles:\n  - {name: no_reload, deny: [\"reload **\"]}\n", 1)
	body = strings.Replace(body, "grants:\n", "  - {name: restricted, workload_group: restricted-hosts, token_ttl: 60s}\n"+
		"  - {name: svc_oxidized, principal: [\""+workloadID+"\"], username: svc-oxidized, token_ttl: 60s}\ngrants:\n", 1) +
		"  - {subject: restricted, scope: all_devices, roles: [no_reload]}\n" +
		"  - {subject: svc_oxidized, scope: all_devices, roles: [network_admin], max_privilege: admin}\n"
	f, wca, _ := newWorkloadFixture(t)
	f.loadPolicy(t, body)
	r := f.mapped(wca, nil, nil)
	a := workloadAnswer("svc-oxidized", "backup-hosts", "restricted-hosts")
	f.workloadContext(t, a, f.now)
	before := f.context(t, "leaf1", "svc-oxidized")
	if f.decides(t, before, "reload", "now") || !f.decides(t, before, "show", "version") {
		t.Fatal("the fixture is wrong")
	}
	f.holdMembership(t, r, a, f.now, false)
	f.advance(2 * time.Hour)
	_, err := f.b.Refresh(context.Background(), f.reloadDir(t, body+"# a comment\n"))
	if err != nil {
		t.Fatal(err)
	}
	after := f.context(t, "leaf1", "svc-oxidized")
	if !after.RevokedAt.IsZero() {
		t.Error("nobody is logged out by it")
	}
	if f.decides(t, after, "reload", "now") {
		t.Error("the deny is gone")
	}
}

// A restriction held by a dropped name that can't be combined with what the
// person's other subjects ask for, two different second factors, is left out
// and said: the open session stays. Someone in the one real group is refused
// as the policy says.
func TestADroppedNameThatCannotBeCombinedNeverEndsASession(t *testing.T) {
	body := strings.NewReplacer(`permit: ["**"]}`, `permit: ["**"], per_login_mfa: {accept: [idp_mfa]}}`,
		`deny: ["reload **"]}`, `deny: ["reload **"], per_login_mfa: {accept: [hardware_key_touch]}}`).Replace(restrictingPolicy)
	logs := processLog(t)
	f, _ := groupFixture(t, nil, nil)
	f.reloadDir(t, body)
	only := inGroupsNamed([]string{"secret-group"}, nil)
	only.GroupDNs = only.GroupDNs[1:]
	answers := map[string]directory.Answer{corpAlice: f.verifiedNow(only)}
	f.answering(answers)
	f.memberContext(t, only, "leaf1", f.now)
	f.advance(5 * time.Minute)
	answers[corpAlice] = f.verifiedNow(inGroupsNamed([]string{"secret-group"}, []string{"contractors"}))
	if _, err := f.b.RefreshDirectory(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !f.context(t, "leaf1", "alice").RevokedAt.IsZero() {
		t.Error("her open session was revoked")
	}
	if !strings.Contains(logs.String(), "left out for them") {
		t.Errorf("no line in the log: %s", logs.String())
	}
}

// The refresh record names the subject that applies through a dropped name, as
// the mint record does.
func TestTheRefreshRecordNamesTheSubjectOfADroppedName(t *testing.T) {
	f, _ := groupFixture(t, nil, nil)
	f.reloadDir(t, restrictingPolicy)
	before := inGroupsNamed([]string{"secret-group"}, nil)
	answers := map[string]directory.Answer{corpAlice: f.verifiedNow(before)}
	f.answering(answers)
	f.memberContext(t, before, "leaf1", f.now)
	f.advance(5 * time.Minute)
	answers[corpAlice] = f.verifiedNow(inGroupsNamed([]string{"secret-group"}, []string{"contractors"}))
	f.log.Reset()
	if _, err := f.b.RefreshDirectory(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, r := range f.records(t) {
		if r["event"] != "refresh" {
			continue
		}
		p, _ := r["policy"].(map[string]any)
		if subs, _ := p["subjects"].([]any); len(subs) != 2 || subs[0] != "contractors" || subs[1] != "ops" {
			t.Errorf("the refresh record names %v", p)
		}
		return
	}
	t.Error("no refresh record")
}
