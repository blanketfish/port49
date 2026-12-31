package port49d

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/docblocks"
	"github.com/blanketfish/port49/internal/testpki"
)

// The install guides tell a reader who signs in with OIDC, or with a directory password, which lines of the broker
// config to replace or add before the first start. A person who follows a guide with one of those choices must
// get a broker config that `port49-broker check-config` accepts, with no file the choice does not use. Each
// guide's "How people sign in" blocks are applied to the config the guide ships, and the result is checked.

const signInHeading = "### How people sign in"

type signInGuide struct {
	name       string // the install method
	readme     string
	shipped    string // the broker config the package or the stack ships
	policy     string // the policy file beside it
	inventory  string
	clientCA   string // the file the shipped certificate entry reads
	extraFiles []string
}

var signInGuides = []signInGuide{
	{name: "systemd", readme: "../../deploy/systemd/README.md", shipped: "../../deploy/systemd/config/port49-broker.yaml",
		policy: "../../deploy/systemd/config/policy.yaml", inventory: "../../deploy/systemd/config/inventory.yaml",
		clientCA: "/etc/port49/broker/client-ca.pem"},
	{name: "containers", readme: "../../deploy/compose/README.md", shipped: "../../deploy/compose/config/port49-broker.yaml",
		policy: "../../deploy/compose/config/policy.yaml", inventory: "../../deploy/compose/config/inventory.yaml",
		clientCA: "/etc/port49/broker/client-ca.pem"},
}

// signInBlocks returns the YAML blocks of the guide's sign-in part, by the sign-in they are for.
func signInBlocks(t *testing.T, g signInGuide) (oidc, password, directory string) {
	t.Helper()
	page, err := os.ReadFile(g.readme)
	if err != nil {
		t.Fatal(err)
	}
	text := string(page)
	start := strings.Index(text, signInHeading)
	if start < 0 {
		t.Fatalf("%s has no %q part", g.readme, signInHeading)
	}
	text = text[start+len(signInHeading):]
	if end := strings.Index(text, "\n## "); end >= 0 {
		text = text[:end]
	}
	for _, b := range docblocks.Lang(text, "yaml") {
		switch {
		case strings.Contains(b.Body, "type: oidc"):
			oidc = b.Body
		case strings.Contains(b.Body, "directory_password"):
			password = b.Body
		}
	}
	if strings.Count(strings.ToLower(strings.Join(strings.Fields(text), " ")), "delete the `certificate_status` line") < 2 {
		t.Fatalf("%s: the OIDC and the directory password choices must each say to delete the `certificate_status` line, "+
			"which a config with no client-certificate sign-in refuses", g.readme)
	}
	if !strings.Contains(strings.Join(strings.Fields(text), " "), "delete `username:` from every subject") {
		t.Fatalf("%s: the directory password choice must say to delete `username:` from every subject of the policy, "+
			"which a broker with a directory refuses", g.readme)
	}
	if oidc == "" || password == "" {
		t.Fatalf("%s: the sign-in part needs a block for OIDC and one for directory password; found OIDC %v, password %v",
			g.readme, oidc != "", password != "")
	}
	// The directory is described on its own page, which the guide links.
	page, err = os.ReadFile("../../docs/site/install/sign-in/groups.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range docblocks.Lang(string(page), "yaml") {
		if strings.Contains(b.Body, "directory:") && strings.Contains(b.Body, "servers:") {
			directory = b.Body
			break
		}
	}
	if directory == "" {
		t.Fatal("no broker.directory block in docs/site/install/sign-in/groups.md")
	}
	return oidc, password, directory
}

// applyBlock sets what block names under broker.identity and broker.directory on top of config, as the guide says:
// a key it names replaces the shipped one, every other key stays.
func applyBlock(t *testing.T, config map[string]any, block string) {
	t.Helper()
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(block), &doc); err != nil {
		t.Fatalf("a block does not parse: %v\n%s", err, block)
	}
	broker := config["broker"].(map[string]any)
	for section, v := range doc["broker"].(map[string]any) {
		if section == "identity" {
			id, _ := broker["identity"].(map[string]any)
			if id == nil {
				id = map[string]any{}
				broker["identity"] = id
			}
			for k, val := range v.(map[string]any) {
				id[k] = val
			}
			continue
		}
		broker[section] = v
	}
}

var absPath = regexp.MustCompile(`/(?:etc/port49|var/lib/port49-broker|usr/share/port49)[^\s,\]}"']*`)

// checkBrokerConfig writes config with every file it names under a scratch root, makes each file the way the
// guide's earlier steps would, and returns the number of refusals and the output. missing names files to leave out.
func checkBrokerConfig(t *testing.T, g signInGuide, cfg map[string]any, missing ...string) (int, string) {
	t.Helper()
	return checkBrokerConfigWith(t, g, cfg, false, missing...)
}

// checkBrokerConfigWith is checkBrokerConfig that can also take the `username:` of every subject out of the
// policy, which the guide says to do when the broker has a directory.
func checkBrokerConfigWith(t *testing.T, g signInGuide, cfg map[string]any, dropUsername bool, missing ...string) (int, string) {
	t.Helper()
	root := safeDir(t)
	raw, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	policy, _ := os.ReadFile(g.policy)
	if dropUsername {
		policy = regexp.MustCompile(`, username: [A-Za-z0-9_.-]+`).ReplaceAll(policy, nil)
	}
	inventory, _ := os.ReadFile(g.inventory)
	text = absPath.ReplaceAllStringFunc(text, func(p string) string { return filepath.Join(root, p) })
	pki := t.TempDir()
	if err := testpki.WriteLabWith(pki, "alice@example.com", nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(pki, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, p := range absPath.FindAllString(string(raw), -1) {
		skip := false
		for _, m := range missing {
			skip = skip || p == m
		}
		dst := filepath.Join(root, p)
		if skip {
			continue
		}
		var body []byte
		switch {
		case strings.HasSuffix(p, "encryption.key"):
			body = make([]byte, 32)
			rand.Read(body)
		case strings.HasSuffix(p, "-key.pem"):
			body = read(testpki.LabServerKey)
		case strings.Contains(p, "ca") && strings.HasSuffix(p, ".pem"), strings.Contains(p, "roots"):
			body = read(testpki.LabCA)
		case strings.HasSuffix(p, ".pem"):
			body = read(testpki.LabServerCert)
		case strings.HasSuffix(p, "port49-broker"): // state_dir
			if err := os.MkdirAll(dst, 0o700); err != nil {
				t.Fatal(err)
			}
			continue
		default:
			body = []byte("a test file, not a secret\n")
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string][]byte{"policy.yaml": policy, "inventory.yaml": inventory} {
		dst := filepath.Join(root, "etc/port49", name)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		body = absPath.ReplaceAllFunc(body, func(p []byte) []byte { return []byte(filepath.Join(root, string(p))) })
		if err := os.WriteFile(dst, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// keys the policy names
	for _, p := range regexp.MustCompile(`file:(/etc/port49/keys/[^"\s}]+)`).FindAllStringSubmatch(string(policy), -1) {
		dst := filepath.Join(root, p[1])
		os.MkdirAll(filepath.Dir(dst), 0o755)
		os.WriteFile(dst, []byte("a-generated-test-key-not-a-secret\n"), 0o440)
	}
	// What a shipped config leaves out is looked for where the package puts it, here under root; put each
	// such file there unless the config wrote it out or the test says it is missing.
	t.Cleanup(config.UseLayout(config.FileLayout{Etc: filepath.Join(root, "etc/port49"),
		BrokerState: filepath.Join(root, "var/lib/port49-broker"), InventoryEtc: filepath.Join(root, "etc/port49-inventory"),
		InventoryState: filepath.Join(root, "var/lib/port49-inventory"), Spool: filepath.Join(root, "var/spool/port49d"),
		Share: filepath.Join(root, "usr/share/port49")}))
	if err := os.MkdirAll(filepath.Join(root, "var/lib/port49-broker"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, src := range map[string]string{"etc/port49/etcd/ca.pem": testpki.LabCA, "etc/port49/etcd/port49-broker.pem": testpki.LabServerCert,
		"etc/port49/etcd/port49-broker-key.pem": testpki.LabServerKey, "etc/port49/broker/broker.pem": testpki.LabServerCert,
		"etc/port49/broker/broker-key.pem": testpki.LabServerKey, "usr/share/port49/yubico-piv-attestation-roots.pem": testpki.LabCA} {
		dst := filepath.Join(root, name)
		if _, err := os.Stat(dst); err == nil {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, read(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(root, "port49-broker.yaml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	n := checkConfig(path, config.RoleBroker, &out)
	return n, strings.ReplaceAll(out.String(), root, "")
}

func shipped(t *testing.T, g signInGuide) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(g.shipped)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestEachSignInChoiceOfTheInstallGuidesGivesAConfigCheckConfigAccepts(t *testing.T) {
	for _, g := range signInGuides {
		oidc, password, directory := signInBlocks(t, g)
		t.Run(g.name+"/certificates: as shipped", func(t *testing.T) {
			if n, out := checkBrokerConfig(t, g, shipped(t, g)); n != 0 {
				t.Fatalf("the shipped config is refused:\n%s", out)
			}
		})
		t.Run(g.name+"/oidc only, with no client CA file", func(t *testing.T) {
			cfg := shipped(t, g)
			applyBlock(t, cfg, oidc)
			delete(cfg["broker"].(map[string]any), "certificate_status") // the guide says to
			if n, out := checkBrokerConfig(t, g, cfg, g.clientCA); n != 0 {
				t.Fatalf("OIDC only is refused:\n%s", out)
			}
		})
		t.Run(g.name+"/directory password, with no client CA file", func(t *testing.T) {
			cfg := shipped(t, g)
			applyBlock(t, cfg, password)
			applyBlock(t, cfg, directory)
			delete(cfg["broker"].(map[string]any), "certificate_status") // the guide says to
			if n, out := checkBrokerConfig(t, g, cfg, g.clientCA); n == 0 {
				t.Fatalf("a directory with a policy that still names usernames is accepted:\n%s", out)
			}
			if n, out := checkBrokerConfigWith(t, g, cfg, true, g.clientCA); n != 0 {
				t.Fatalf("directory password is refused:\n%s", out)
			}
		})
		// The two faults the guide must prevent: a shipped certificate entry whose file a reader did not make, and an
		// OIDC verifier with no issuance.
		t.Run(g.name+"/the shipped certificate entry needs its file", func(t *testing.T) {
			if n, out := checkBrokerConfig(t, g, shipped(t, g), g.clientCA); n == 0 || !strings.Contains(out, "client-ca.pem") {
				t.Fatalf("a missing client CA file is not refused (%d refusals):\n%s", n, out)
			}
		})
		t.Run(g.name+"/oidc without issuance is refused", func(t *testing.T) {
			cfg := shipped(t, g)
			applyBlock(t, cfg, oidc)
			delete(cfg["broker"].(map[string]any), "certificate_status")
			delete(cfg["broker"].(map[string]any)["identity"].(map[string]any), "issuance")
			if n, out := checkBrokerConfig(t, g, cfg, g.clientCA); n == 0 {
				t.Fatalf("OIDC with no issuance is accepted:\n%s", out)
			}
		})
	}
}
