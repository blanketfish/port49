//go:build linux

package port49d

import (
	"regexp"
	"strings"
	"testing"
)

// check-config and the start both say, with require_hardware_key_touch on beside a certificate verifier, that the
// setting does not reach a certificate from the organization's own CA (decision 77 ruling 6). With the
// setting off, neither says it.
func TestTheStartAndCheckConfigSayTheTouchSettingDoesNotReachTheOrganizationsOwnCA(t *testing.T) {
	tree := func(t *testing.T, require string) *driftTree {
		d := newDriftTree(t)
		d.setConfig(t, func(s string) string {
			return strings.Replace(s, "  identity: {humans: [{type: certificate, client_ca_file: "+d.b.ClientCAFile+"}]}\n", "  identity:\n    humans:\n"+
				"      - {type: certificate, client_ca_file: "+d.b.ClientCAFile+"}\n"+
				"      - {type: oidc, issuer: \"https://127.0.0.1:1\", client_id: port49-cli, principal_claim: email, "+
				"principal_domains: [example.com]}\n    per_login_mfa:\n      hardware_key_touch: {attestation_roots_file: "+
				shippedRootsCopy(t)+"}\n    issuance: {require_hardware_key_touch: "+require+"}\n", 1)
		})
		return d
	}
	notice := regexp.MustCompile(`require_hardware_key_touch is on, and broker\.identity\.humans also lists a certificate verifier`)
	start, check := warned(t, tree(t, "true"))
	if !notice.MatchString(start) {
		t.Errorf("the start did not say it:\n%s", start)
	}
	if !notice.MatchString(check) {
		t.Errorf("check-config did not say it:\n%s", check)
	}
	if start, check := warned(t, tree(t, "false")); strings.Contains(start+check, "your own CA") {
		t.Errorf("the setting off: it was said:\n%s\n%s", start, check)
	}
}
