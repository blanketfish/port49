package policy

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

const workloadYAML = `
scopes: [{name: all_devices, match: {}}]
roles:
  - {name: ro, privilege: readonly, permit: ["show **"]}
  - {name: backup, privilege: admin, permit: ["show running-config"]}
subjects:
  - {name: netops_ro, group: netops-ro, token_ttl: 15m}
  - {name: backup_hosts, workload_group: backup-hosts, token_ttl: 15m}
  - {name: backup_dn, workload_group: "CN=Backup-DN,OU=G,DC=corp", token_ttl: 15m}
  - {name: shared_people, group: shared, token_ttl: 15m}
  - {name: shared_hosts, workload_group: shared, token_ttl: 15m}
grants:
  - {subject: netops_ro, scope: all_devices, roles: [ro]}
  - {subject: backup_hosts, scope: all_devices, roles: [backup]}
  - {subject: backup_dn, scope: all_devices, roles: [backup]}
  - {subject: shared_people, scope: all_devices, roles: [ro]}
  - {subject: shared_hosts, scope: all_devices, roles: [backup]}
`

func loadWorkloadText(t *testing.T, body string, mode DirectoryMode) (*Policy, error) {
	t.Helper()
	e := env()
	e.Directory, e.WorkloadDirectory = DirectoryOn, mode
	return parseSet([]byte(body), e)
}

func workloadPolicy(t *testing.T, mode DirectoryMode) *Policy {
	t.Helper()
	p, err := loadWorkloadText(t, workloadYAML, mode)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

const wlPrincipal = "spiffe://corp.example.com/host/oxidized-01"

// everyGroup is in every group the policy names, by name and by DN.
func everyGroup(m Member) Member {
	m.GroupNames = []string{"backup-hosts", "netops-ro", "shared"}
	m.GroupDNs = []string{"cn=backup-dn,ou=G,dc=corp"}
	return m
}

// A workload_group subject matches a workload resolved through the mapping,
// and a group subject a person; never across (decision 41 ruling 5; Review
// Focus 3). One group named both ways matches each in its own domain.
func TestAWorkloadGroupMatchesAWorkloadAlone(t *testing.T) {
	p := workloadPolicy(t, DirectoryOn)
	wl := everyGroup(Member{Principal: wlPrincipal, Domain: DomainWorkloads, Directory: true, Username: "svc"})
	if got := p.SubjectsOf(wl); !slices.Equal(got, []string{"backup_dn", "backup_hosts", "shared_hosts"}) {
		t.Fatalf("the workload: %v", got)
	}
	person := everyGroup(Member{Principal: "user:alice@corp.example.com", Directory: true, Username: "alice"})
	if got := p.SubjectsOf(person); !slices.Equal(got, []string{"netops_ro", "shared_people"}) {
		t.Fatalf("the person: %v", got)
	}
	// A domain the principal's form contradicts matches nothing, either way.
	for _, m := range []Member{
		everyGroup(Member{Principal: wlPrincipal, Domain: DomainHumans, Directory: true}),
		everyGroup(Member{Principal: wlPrincipal, Directory: true}),
		everyGroup(Member{Principal: "user:alice@corp.example.com", Domain: DomainWorkloads, Directory: true}),
		everyGroup(Member{Principal: wlPrincipal, Domain: DomainWorkloads}),
	} {
		if got := p.SubjectsOf(m); len(got) != 0 {
			t.Fatalf("%+v matched %v", m, got)
		}
	}
}

// With the mapping off, no workload_group subject matches anyone.
func TestNoWorkloadGroupMatchesWithTheMappingOff(t *testing.T) {
	p := workloadPolicy(t, DirectoryOff)
	wl := everyGroup(Member{Principal: wlPrincipal, Domain: DomainWorkloads, Directory: true, Username: "svc"})
	if got := p.SubjectsOf(wl); len(got) != 0 {
		t.Fatalf("%v", got)
	}
}

// A workload resolves with the username its member carries, and the
// workload_group's grants.
func TestAWorkloadGroupResolvesWithItsMembersUsername(t *testing.T) {
	p := workloadPolicy(t, DirectoryOn)
	wl := Member{Principal: wlPrincipal, Domain: DomainWorkloads, Directory: true, Username: "svc-oxidized-01",
		GroupNames: []string{"backup-hosts"}}
	res, err := p.ResolveMember(wl, device(t, p, "leaf-01"), now)
	if err != nil || res.Subject != "backup_hosts" || res.Username != "svc-oxidized-01" || !slices.Equal(res.Roles, []string{"backup"}) {
		t.Fatalf("%+v %v", res, err)
	}
	wl.Username = ""
	if _, err := p.ResolveMember(wl, device(t, p, "leaf-01"), now); !errors.Is(err, ErrNoUsername) {
		t.Fatalf("no username: %v", err)
	}
}

func TestOneSubjectOfBothDomainsIsALoadError(t *testing.T) {
	for name, c := range map[string]struct{ subject, want string }{
		"both keys": {`{name: a, group: g, workload_group: g, token_ttl: 5m}`,
			"group names people and workload_group names workloads; a subject is one trust domain"},
		"a workload_group and identities": {`{name: a, workload_group: g, principal: ["spiffe://corp.example.com/x"], token_ttl: 5m}`,
			"a subject is a group or a list of principals, not both"},
		"a username on a workload_group": {`{name: a, workload_group: g, username: svc, token_ttl: 5m}`,
			"a workload_group's members take the username their principal subject declares, or their entry's"},
		"an equals sign that is no DN": {`{name: a, workload_group: "CN=a,,", token_ttl: 5m}`,
			`workload_group "CN=a,," holds = but is not a DN`},
	} {
		_, err := loadWorkloadText(t, "subjects: ["+c.subject+"]\n"+minimalGrant, DirectoryOn)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
}

// A workload_group subject is a workloads subject: attached_roles.workloads
// reach it. Pre-warm and the start read the two kinds apart (Review Focus 5).
func TestAWorkloadGroupIsAWorkloadsSubject(t *testing.T) {
	p := workloadPolicy(t, DirectoryOn)
	s, _ := p.Subject("backup_hosts")
	if s.Domain != DomainWorkloads || s.GroupKey() != "workload_group" {
		t.Fatalf("%+v", s)
	}
	if h, _ := p.Subject("netops_ro"); h.GroupKey() != "group" {
		t.Fatalf("%+v", h)
	}
	if !slices.Equal(p.GroupValues(), []string{"netops-ro", "shared"}) ||
		!slices.Equal(p.WorkloadGroupValues(), []string{"CN=Backup-DN,OU=G,DC=corp", "backup-hosts", "shared"}) ||
		!slices.Equal(p.GroupSubjects(), []string{"netops_ro", "shared_people"}) ||
		!slices.Equal(p.WorkloadGroupSubjects(), []string{"backup_dn", "backup_hosts", "shared_hosts"}) {
		t.Fatalf("%v %v %v %v", p.GroupValues(), p.WorkloadGroupValues(), p.GroupSubjects(), p.WorkloadGroupSubjects())
	}
}

// DeclaredFor is the username the principal subject listing a principal
// declares (decision 41 ruling 4).
func TestDeclaredFor(t *testing.T) {
	p, err := loadWorkloadText(t, `subjects: [{name: a, principal: ["`+wlPrincipal+`"], username: svc-oxidized, token_ttl: 5m}]`+
		"\n"+minimalGrant, DirectoryOn)
	if err != nil {
		t.Fatal(err)
	}
	if p.DeclaredFor(wlPrincipal) != "svc-oxidized" || p.DeclaredFor("spiffe://corp.example.com/other") != "" {
		t.Fatal("DeclaredFor")
	}
}

// Under the mapping, a spiffe://-only subject takes its entry's username and
// need not declare one; an app: identity still must (decision 41 ruling 4).
func TestASPIFFEOnlySubjectNeedsNoUsernameUnderTheMapping(t *testing.T) {
	spiffeOnly := `subjects: [{name: a, principal: ["` + wlPrincipal + `"], token_ttl: 5m}]` + "\n" + minimalGrant
	for _, mode := range []DirectoryMode{DirectoryOn, DirectoryUnknown} {
		if _, err := loadWorkloadText(t, spiffeOnly, mode); err != nil {
			t.Fatalf("mode %d: %v", mode, err)
		}
	}
	if _, err := loadWorkloadText(t, spiffeOnly, DirectoryOff); err == nil || !strings.Contains(err.Error(), "username is required") {
		t.Fatalf("off: %v", err)
	}
	withApp := `subjects: [{name: a, principal: ["` + wlPrincipal + `", "app:oxidized"], token_ttl: 5m}]` + "\n" + minimalGrant
	if _, err := loadWorkloadText(t, withApp, DirectoryOn); err == nil || !strings.Contains(err.Error(), "username is required") {
		t.Fatalf("an app: identity: %v", err)
	}
}

// CI accepts such a subject without knowing the deployment, so lint says what
// the broker will: without the mapping it refuses the reload (final review M-2).
func TestLintSaysASPIFFEOnlySubjectWithoutUsernameNeedsTheMapping(t *testing.T) {
	lint := func(subjects string) []string {
		p, err := loadWorkloadText(t, subjects+"\n"+minimalGrant, DirectoryUnknown)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range p.Lint(noon) {
			if f.Kind == FindingWorkloadNoUsername {
				got = append(got, f.Message)
			}
		}
		return got
	}
	want := []string{`subject "a" declares no username: it mints only under broker.identity.workloads[].directory, ` +
		`where its entry's username_attribute names it`}
	got := lint(`subjects: [{name: a, principal: ["` + wlPrincipal + `"], token_ttl: 5m}]`)
	if !slices.Equal(got, want) {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	if got := lint(`subjects: [{name: a, principal: ["` + wlPrincipal + `"], username: backup, token_ttl: 5m}]`); len(got) != 0 {
		t.Errorf("a declared username: %q", got)
	}
}

// A changed workload_group fails the gate until a session test names the
// subject (decision 41 ruling 8; Review Focus 3). A new one and a group moved
// to workload_group are the next tests.
func TestAChangedWorkloadGroupIsGated(t *testing.T) {
	before := loadDiff(t, `subjects: [{name: oncall, workload_group: backup-hosts, token_ttl: 5m}]`+grantOnCall)
	after := loadDiff(t, `subjects: [{name: oncall, workload_group: other-hosts, token_ttl: 5m}]`+grantOnCall)
	if d := Compare(before, after, noon); d.UnacknowledgedPrincipals() != 1 {
		t.Fatalf("%+v", d.Subjects)
	}
	tested := loadDiff(t, `subjects: [{name: oncall, workload_group: other-hosts, token_ttl: 5m}]`+grantOnCall+
		"\ntests: [{subject: oncall, device: leaf-01, privilege: readonly}]")
	if d := Compare(before, tested, noon); d.UnacknowledgedPrincipals() != 0 {
		t.Fatalf("acknowledged: %+v", d.Subjects)
	}
}

func TestAGroupMovedToWorkloadGroupIsGated(t *testing.T) {
	before := loadDiff(t, `subjects: [{name: oncall, group: backup-hosts, token_ttl: 5m}]`+grantOnCall)
	after := loadDiff(t, `subjects: [{name: oncall, workload_group: backup-hosts, token_ttl: 5m}]`+grantOnCall)
	d := Compare(before, after, noon)
	if d.UnacknowledgedPrincipals() != 1 || len(d.Subjects) != 1 || d.Subjects[0].OldGroupKey != "group" ||
		d.Subjects[0].NewGroupKey != "workload_group" {
		t.Fatalf("%+v", d.Subjects)
	}
	// A principal subject added is still gated by its principals, not as a group.
	added := loadDiff(t, `subjects: [{name: oncall, group: backup-hosts, token_ttl: 5m}, {name: x, principal: ["app:x"], username: x, token_ttl: 5m}]`+grantOnCall)
	for _, s := range Compare(before, added, noon).Subjects {
		if s.Subject == "x" {
			t.Fatalf("a principal subject reported as a group change: %+v", s)
		}
	}
}

// A new workload_group subject is gated, as a new group one is.
func TestANewWorkloadGroupIsGated(t *testing.T) {
	before := loadDiff(t, `subjects: [{name: oncall, workload_group: backup-hosts, token_ttl: 5m}]`+grantOnCall)
	added := loadDiff(t, `subjects: [{name: oncall, workload_group: backup-hosts, token_ttl: 5m}, {name: other, workload_group: x, token_ttl: 5m}]`+
		grantOnCall)
	if d := Compare(before, added, noon); d.UnacknowledgedPrincipals() != 1 {
		t.Fatalf("a new workload_group subject: %+v", d.Subjects)
	}
}

// A workload_group DN respelled with the same meaning is not a changed group.
func TestARespelledWorkloadGroupDNIsNotAChange(t *testing.T) {
	a := loadDiff(t, `subjects: [{name: oncall, workload_group: "CN=a,DC=x", token_ttl: 5m}]`+grantOnCall)
	b := loadDiff(t, `subjects: [{name: oncall, workload_group: "cn=A, dc=x", token_ttl: 5m}]`+grantOnCall)
	if d := Compare(a, b, noon); len(d.Subjects) != 0 || d.UnacknowledgedPrincipals() != 0 {
		t.Fatalf("%+v", d.Subjects)
	}
}

// A workloads-domain member whose principal is not a spiffe:// one (an OIDC
// app: or a Kubernetes service account) matches no workload_group subject.
func TestAnOIDCWorkloadMatchesNoWorkloadGroup(t *testing.T) {
	p := workloadPolicy(t, DirectoryOn)
	for _, principal := range []string{"app:oxidized", "system:serviceaccount:ops:oxidized"} {
		m := everyGroup(Member{Principal: principal, Domain: DomainWorkloads, Directory: true, Username: "svc"})
		if got := p.SubjectsOf(m); len(got) != 0 {
			t.Fatalf("%s matched %v", principal, got)
		}
	}
}

// A spiffe://-only subject takes its username from the directory entry, so
// the offline lists that name usernames leave it out and say who it is.
func TestADirectoryNamedSubjectServesNoUsername(t *testing.T) {
	p, err := loadWorkloadText(t, `subjects: [{name: a, principal: ["`+wlPrincipal+`"], token_ttl: 5m}]`+"\n"+minimalGrant, DirectoryOn)
	if err != nil {
		t.Fatal(err)
	}
	users, groups, err := p.ServedUsernames("leaf-01", noon)
	if err != nil || len(users) != 0 || !slices.Equal(groups, []string{"a"}) {
		t.Fatalf("%v %v %v", users, groups, err)
	}
}
