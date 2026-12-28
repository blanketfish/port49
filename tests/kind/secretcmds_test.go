package kind

import (
	"strings"
	"testing"
)

func TestSecretCommandsTakeTheNamedCreatesWithTheApplyAtTheirEnd(t *testing.T) {
	block := "kubectl -n port49 create secret generic a --from-file=x=\"1\"\n" +
		"kubectl -n port49 create secret generic port49-etcd-port49d \\\n  --from-file=tls.crt=\"$HOME/c\" --from-file=tls.key=\"$HOME/k\"\n" +
		"kubectl -n port49 create secret generic port49-etcd-ca --from-file=ca.crt=\"$HOME/ca\"\n"
	got := SecretCommands(block, "port49-etcd-port49d", "port49-etcd-ca")
	if len(got) != 2 || !strings.HasPrefix(got[0], "kubectl -n port49 create secret generic port49-etcd-port49d --from-file=tls.crt=") ||
		!strings.Contains(got[0], "--from-file=tls.key=") || !strings.HasSuffix(got[1], "--dry-run=client -o yaml | kubectl apply -f -") {
		t.Fatalf("got %q", got)
	}
	if n := len(SecretCommands(block, "missing")); n != 0 {
		t.Fatalf("a name that no command makes gave %d commands", n)
	}
}
