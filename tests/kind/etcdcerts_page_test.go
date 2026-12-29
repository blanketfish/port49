package kind

import (
	"path/filepath"
	"strings"
	"testing"
)

// The cells etcd_renew and etcd_ca run these blocks, each found by its text: the install's commands that make the Secrets with certificates (five, once the
// pages' --dry-run=client -o yaml | kubectl apply -f - is put at their end), the etcd certificates page's Helm blocks and the two blocks outside its tabs, and
// the check-health page's two store-status commands.
func TestTheEtcdCertificatesCellsFindTheirBlocks(t *testing.T) {
	root := filepath.Join("..", "..")
	readme := pageBlocks(readFile(t, filepath.Join(root, "deploy", "helm", "port49", "README.md")))
	var cmds []string
	for _, b := range readme {
		switch {
		case strings.Contains(b, "create secret generic etcd-tls"):
			cmds = append(cmds, SecretCommands(b, "etcd-tls")...)
		case strings.Contains(b, "create secret generic port49-etcd-port49d"):
			cmds = append(cmds, SecretCommands(b, "port49-etcd-ca", "port49-etcd-port49d", "port49-etcd-broker")...)
		case strings.Contains(b, "create secret generic port49-etcd-root"):
			cmds = append(cmds, SecretCommands(b, "port49-etcd-root")...)
		}
	}
	if len(cmds) != 5 {
		t.Errorf("the install's blocks give %d commands that make the Secrets with certificates, want 5", len(cmds))
	}
	page := readFile(t, filepath.Join(root, "docs", "site", "operate", "keys", "etcd-certificates.md"))
	tabs := pageBlocks(nestedHelm(t, page))
	for text, n := range map[string]int{"for s in port49-inventory port49-broker port49-port49d": 1, "delete pod etcd-0": 1,
		"rollout restart statefulset/t-broker statefulset/t-port49d": 1, "patch_ca port49 port49-etcd-ca": 1} {
		if got := blocksWith(tabs, text); got != n {
			t.Errorf("the etcd certificates page's Helm tabs have %d blocks with %q, want %d", got, text, n)
		}
	}
	if got := blocksWith(pageBlocks(page), "cat ~/port49-pki-old/etcd-ca.pem"); got != 1 {
		t.Errorf("the etcd certificates page has %d blocks with the cat of the two CAs, want 1", got)
	}
	health := pageBlocks(nestedHelm(t, readFile(t, filepath.Join(root, "docs", "site", "operate", "check-health.md"))))
	for _, w := range []string{"port49d store-status", "port49-broker store-status"} {
		if got := blocksWith(health, w); got != 1 {
			t.Errorf("the check-health page's Helm tabs have %d blocks with %q, want 1", got, w)
		}
	}
	if !strings.Contains(strings.Join(tabs, "\n"), `patch_ca port49-etcd etcd-tls; patch_ca port49-etcd port49-etcd-root;`) {
		t.Error("the cell reads the page's namespace pairs for etcd-tls and port49-etcd-root, which the page's block no longer has")
	}
}

// The inventory cell finds the install's command for the Secret with the certificate of port49-inventory, in the page "From NetBox or Nautobot".
func TestTheInventoryCertificateCellFindsTheInstallsCommand(t *testing.T) {
	root := filepath.Join("..", "..")
	var cmds []string
	for _, b := range pageBlocks(readFile(t, filepath.Join(root, "docs", "site", "install", "devices", "netbox-nautobot.md"))) {
		if strings.Contains(b, "create secret tls port49-inventory-tls") && !strings.Contains(b, "--dry-run") {
			cmds = append(cmds, SecretCommands(b, "port49-inventory-tls")...)
		}
	}
	if len(cmds) != 1 || !strings.HasSuffix(cmds[0], "--dry-run=client -o yaml | kubectl apply -f -") || !strings.Contains(cmds[0], "--cert=") || !strings.Contains(cmds[0], "--key=") {
		t.Fatalf("the install's command for port49-inventory-tls gives %d commands: %q", len(cmds), cmds)
	}
}
