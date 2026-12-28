package policy

import (
	"slices"
	"strings"
	"testing"
)

const adminRightsPolicy = `
scopes: [{name: all_devices, match: {}}]
roles: [{name: r, privilege: readonly, permit: [show **]}]
subjects:
  - {name: oncall, identity: ["user:bob@example.com"], username: bob, token_ttl: 60s, api: [lift_revocations, explain_others]}
  - {name: dirs, identity: ["user:dan@example.com"], username: dan, token_ttl: 60s, api: [forget_principals, reset_second_factor, unlock_sign_in, import_enrollments]}
  - {name: ops, identity: ["user:alice@example.com"], username: alice, token_ttl: 60s, api: [explain_others]}
  - {name: g, group: "CN=g,OU=Groups,DC=example,DC=com", token_ttl: 60s, api: [revoke_others]}
  - {name: plain, identity: ["user:eve@example.com"], username: eve, token_ttl: 60s}
grants: [{subject: ops, scope: all_devices, roles: [r]}]`

// The five rights the admin endpoints add are rights a subject may declare
// (spec §2), and each is its own: holding one grants none of the others.
func TestTheAdminRightsAreRights(t *testing.T) {
	p := mustParse(t, adminRightsPolicy)
	for _, c := range []struct {
		principal, right string
		want             bool
	}{
		{"user:bob@example.com", RightLiftRevocations, true},
		{"user:bob@example.com", RightRevokeOthers, false}, // a lift is not a revoke right
		{"user:dan@example.com", RightForgetPrincipals, true},
		{"user:dan@example.com", RightResetSecondFactor, true},
		{"user:dan@example.com", RightUnlockSignIn, true},
		{"user:dan@example.com", RightImportEnrollments, true},
		{"user:dan@example.com", RightLiftRevocations, false},
		{"user:alice@example.com", RightForgetPrincipals, false},
	} {
		if got := p.HasRight(c.principal, c.right); got != c.want {
			t.Errorf("HasRight(%s, %s) = %v", c.principal, c.right, got)
		}
	}
	if RightLiftRevocations != "lift_revocations" || RightForgetPrincipals != "forget_principals" ||
		RightResetSecondFactor != "reset_second_factor" || RightUnlockSignIn != "unlock_sign_in" ||
		RightImportEnrollments != "import_enrollments" {
		t.Fatal("a right's name is spec §2's")
	}
}

// A misspelt right still fails the load, and the error names the list, which
// now holds the admin rights.
func TestAnUnknownRightStillFailsLoad(t *testing.T) {
	body := strings.Replace(adminRightsPolicy, "lift_revocations", "lift_revocation", 1)
	_, err := parseSet([]byte(body), Env{Now: noon})
	if err == nil || !strings.Contains(err.Error(), "api[0] is not a right") {
		t.Fatalf("a misspelt right loaded: %v", err)
	}
	for _, r := range []string{"lift_revocations", "forget_principals", "reset_second_factor", "unlock_sign_in",
		"import_enrollments", "revoke_others"} {
		if !strings.Contains(err.Error(), r) {
			t.Errorf("the error does not name %s: %v", r, err)
		}
	}
}

// AdminRightHolders is the subjects that declare an admin-level right (spec
// §2), sorted: the start line's condition. explain_others and the reserved
// rights are not admin-level, and a group subject counts, since a member of
// its group holds the right.
func TestAdminRightHoldersAreTheSubjectsWithAnAdminRight(t *testing.T) {
	p := mustParse(t, adminRightsPolicy)
	if got := p.AdminRightHolders(); !slices.Equal(got, []string{"dirs", "g", "oncall"}) {
		t.Fatalf("holders = %v, want [dirs g oncall]", got)
	}
	none := mustParse(t, strings.Replace(strings.Replace(strings.Replace(adminRightsPolicy,
		"lift_revocations, ", "", 1), "forget_principals, reset_second_factor, unlock_sign_in, import_enrollments",
		"explain_others", 1), "api: [revoke_others]", "api: [explain_others]", 1))
	if got := none.AdminRightHolders(); len(got) != 0 {
		t.Fatalf("a policy with no admin-level right has holders %v", got)
	}
}

// The api_rights finding names the admin-level rights a subject holds, so a
// reviewer sees which need a key press; a subject with none names none.
func TestTheAPIRightsFindingNamesTheAdminLevelRights(t *testing.T) {
	p := mustParse(t, adminRightsPolicy)
	got := map[string]string{}
	for _, f := range p.Lint(noon) {
		if f.Kind == FindingAPIRights {
			for _, name := range []string{"oncall", "dirs", "ops"} {
				if strings.Contains(f.Message, `subject "`+name+`"`) {
					got[name] = f.Message
				}
			}
		}
	}
	if !strings.Contains(got["oncall"], "admin-level") || !strings.Contains(got["oncall"], "lift_revocations") ||
		strings.Contains(got["oncall"], "key press: lift_revocations explain_others") {
		t.Errorf("oncall: %q", got["oncall"])
	}
	if !strings.Contains(got["dirs"], "forget_principals reset_second_factor unlock_sign_in import_enrollments") {
		t.Errorf("dirs: %q", got["dirs"])
	}
	if strings.Contains(got["ops"], "admin-level") {
		t.Errorf("ops holds no admin-level right: %q", got["ops"])
	}
}

// sync_inventory is a right a subject may declare (spec §2, decision 85): it is its own, it counts for the start line's condition,
// and the finding says that starting needs no key press and approving does.
func TestSyncInventoryIsARightThatNeedsATouchOnlyToApprove(t *testing.T) {
	body := strings.Replace(adminRightsPolicy, "api: [explain_others]}\n  - {name: g", "api: [sync_inventory]}\n  - {name: g", 1)
	p := mustParse(t, body)
	if !p.HasRight("user:alice@example.com", RightSyncInventory) || p.HasRight("user:bob@example.com", RightSyncInventory) ||
		RightSyncInventory != "sync_inventory" {
		t.Fatal("the right is not alice's alone, or it is spelled otherwise than in spec §2")
	}
	if got := p.AdminRightHolders(); !slices.Contains(got, "ops") {
		t.Errorf("a holder of sync_inventory is not in the start line's holders: %v", got)
	}
	var said string
	for _, f := range p.Lint(noon) {
		if f.Kind == FindingAPIRights && strings.Contains(f.Message, `subject "ops"`) {
			said = f.Message
		}
	}
	if !strings.Contains(said, "sync_inventory starts a sync without a key press and needs one to approve what waits") ||
		strings.Contains(said, "each call needs a security key press") {
		t.Errorf("finding: %q", said)
	}
	_, err := parseSet([]byte(strings.Replace(body, "sync_inventory", "sync_inventories", 1)), Env{Now: noon})
	if err == nil || !strings.Contains(err.Error(), "api[0] is not a right") || !strings.Contains(err.Error(), "sync_inventory") {
		t.Errorf("a misspelt right: %v", err)
	}
}

// read_key_status is a right and not an admin-level one: it reads, so it needs
// no touch (decision 83).
func TestReadKeyStatusIsARightWithNoTouch(t *testing.T) {
	body := strings.Replace(adminRightsPolicy, "api: [explain_others]", "api: [read_key_status]", 1)
	p := mustParse(t, body)
	if !p.HasRight("user:alice@example.com", RightReadKeyStatus) || p.HasRight("user:bob@example.com", RightReadKeyStatus) {
		t.Fatal("read_key_status is held by the subject that declares it and by no other")
	}
	if p.HasRight("user:alice@example.com", RightExplainOthers) {
		t.Fatal("read_key_status granted explain_others")
	}
	if RightReadKeyStatus != "read_key_status" {
		t.Fatal("the right's name is spec §2's")
	}
	if slices.Contains(AdminRights, RightReadKeyStatus) {
		t.Fatal("read_key_status needs no touch, so it is not an admin-level right")
	}
}
