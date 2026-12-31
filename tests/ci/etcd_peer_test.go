package ci

import (
	"regexp"
	"strings"
	"testing"
)

// etcd's members talk to each other on a port where etcd's users and roles don't apply, and in our instructions one CA signs the members'
// certificates and port49's. So each example must name the members, exactly those of its cluster, as the only ones who may connect there.
func TestOnlyTheMembersMayUseEtcdsPeerPort(t *testing.T) {
	member := regexp.MustCompile(`(etcd-[0-9])=https://`)
	for file, allowed := range map[string]*regexp.Regexp{
		"deploy/systemd/examples/etcd-1.yaml":               regexp.MustCompile(`(?ms)^peer-transport-security:\n.*^  allowed-cn: \[([^\]]*)\]$`),
		"deploy/systemd/examples/etcd-2.yaml":               regexp.MustCompile(`(?ms)^peer-transport-security:\n.*^  allowed-cn: \[([^\]]*)\]$`),
		"deploy/systemd/examples/etcd-3.yaml":               regexp.MustCompile(`(?ms)^peer-transport-security:\n.*^  allowed-cn: \[([^\]]*)\]$`),
		"deploy/compose/compose.yaml":                       regexp.MustCompile(`(?m)^    ETCD_PEER_CERT_ALLOWED_CN: (\S+)$`),
		"deploy/helm/port49/examples/etcd/statefulset.yaml": regexp.MustCompile(`(?m)\{name: ETCD_PEER_CERT_ALLOWED_CN, value: "([^"]*)"\}$`),
	} {
		text := readRepo(t, file)
		var members []string
		for _, m := range member.FindAllStringSubmatch(text, -1) {
			members = append(members, m[1])
		}
		if len(members) != 3 {
			t.Errorf("%s: %d members in the cluster, want 3", file, len(members))
		}
		m := allowed.FindStringSubmatch(text)
		if m == nil {
			t.Errorf("%s doesn't say who may use the members' port", file)
			continue
		}
		if got := strings.ReplaceAll(m[1], " ", ""); got != strings.Join(members, ",") {
			t.Errorf("%s: %s may use the members' port, want the members %s", file, got, strings.Join(members, ","))
		}
	}
}
