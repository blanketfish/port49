//go:build compose

package compose

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/testpki"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

const brokerCertificatePage = "../../docs/site/operate/keys/broker-certificate.md"

// brokerBundleCell is step 1 of "From another CA" (operate/keys/broker-certificate.md), Containers tab, and step 5: a file with the old CA and a new one
// is named in the broker's config and copied in with the page's block, which restarts the broker; it comes back ready and a login works. Without the
// copy, the broker starts and check-config says no CA bundle is sent; after it, that line is gone and the broker's log says it sends the bundle. Taking the setting out and restarting leaves the broker as it was.
func brokerBundleCell(t *testing.T, s stack, dev shapetest.Device, mint func() string) {
	t.Helper()
	blocks, text, ok := containerBlocks(t, brokerCertificatePage, "## From another CA {#another-ca}")
	if !ok || len(blocks) != 1 {
		t.Fatalf("the Containers tab of \"From another CA\" has %d blocks (tab found: %t), want the one that copies the bundle and restarts", len(blocks), ok)
	}
	for _, w := range []string{"broker-ca-bundle.pem", "check-config", "restart port49-broker"} {
		if !strings.Contains(blocks[0], w) {
			t.Fatalf("the page's block lacks %q:\n%s", w, blocks[0])
		}
	}
	const setting = "  tls_ca_bundle_file: /etc/port49/broker/broker-ca-bundle.pem\n"
	if !strings.Contains(text, "tls_ca_bundle_file: /etc/port49/broker/broker-ca-bundle.pem") {
		t.Fatalf("the page's yaml does not name the bundle:\n%s", text)
	}
	r := newRestoreRun(t, s)
	cfgPath := filepath.Join(s.config, "port49-broker.yaml")
	original, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(original), "\nbroker:\n") {
		t.Fatal("the shipped broker config has no broker: mapping to name the bundle in")
	}
	// The old CA and a new one, one after the other.
	other, err := testpki.NewCA("a second CA", time.Now().Add(-time.Hour), time.Now().Add(240*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	bundle := append(append([]byte{}, s.cas.Broker.PEM()...), other.PEM()...)
	if err := os.WriteFile(filepath.Join(s.local, "broker", "broker-ca-bundle.pem"), bundle, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(replaced(t, string(original), "\nbroker:\n", "\nbroker:\n"+setting)), 0o644); err != nil {
		t.Fatal(err)
	}
	// The broker starts without the file and says so: check-config exits 0 with the line that no CA bundle is sent.
	// The broker reads its config from the volume, where `setup` puts it, so the edit of config/ reaches check-config after a setup (the page's block
	// starts with one); setup does not copy the bundle itself.
	r.must("setup with the edited config", "docker compose run --rm setup")
	out := r.must("check-config before the copy", "docker compose run --rm --no-deps port49-broker check-config 2>&1")
	if !strings.Contains(out, "no CA bundle is sent") {
		yesNo := map[bool]string{true: "yes", false: "no"}
		t.Fatalf("check-config does not say that no CA bundle is sent while the file is not in the volume (the bundle is in the volume: %s):\n%s",
			yesNo[volumeFileExists(t, "broker-etc", "broker/broker-ca-bundle.pem")], out)
	}
	r.must("the page's block", blocks[0])
	s.ready("127.0.0.1:9050")
	if out := r.must("check-config after the copy", "docker compose run --rm --no-deps port49-broker check-config 2>&1"); strings.Contains(out, "no CA bundle is sent") {
		t.Fatalf("check-config still says that no CA bundle is sent after the page's block:\n%s", out)
	}
	if logs := s.run("logs", "--no-color", "port49-broker"); !strings.Contains(logs, "sent to every client") {
		t.Fatal("the broker's log has no line that it sends the CA bundle to every client")
	}
	loginOnceTheStoreAnswers(t, dev, mint)
	// Steps 2 to 4: the bundle is read as a login reads it, the certificate comes from the new CA, the client that holds the bundle goes on.
	back, onlyNew := brokerAnotherCARest(t, s, r, dev, other)
	// Step 5.
	if err := os.WriteFile(cfgPath, original, 0o644); err != nil {
		t.Fatal(err)
	}
	r.must("step 5, the page's command without the setting", stepFive(t))
	s.ready("127.0.0.1:9050")
	if got := shapetest.BrokerCABundle(t, shapetest.TrustDir(t, filepath.Join(s.local, "broker"), other.PEM()), brokerCertAddr); got != "" {
		t.Fatal("the broker still sends a CA bundle after the setting was taken out")
	}
	loginOnceTheStoreAnswers(t, dev, onlyNew)
	back()
	loginOnceTheStoreAnswers(t, dev, mint)
}

// stepFive is the command that step 5 of "From another CA" has for containers, in its text: a restart alone would keep the setting, because the broker reads
// its config from the volume that `setup` fills.
func stepFive(t *testing.T) string {
	t.Helper()
	page, err := os.ReadFile(brokerCertificatePage)
	if err != nil {
		t.Fatal(err)
	}
	_, step, ok := strings.Cut(string(page), "\n5. When everyone has the new CA, take the setting out")
	if !ok {
		t.Fatal("the page has no step 5 that takes the setting out")
	}
	step, _, _ = strings.Cut(step, "\n## ")
	m := regexp.MustCompile("`(docker compose [^`]*)`").FindAllStringSubmatch(step, -1)
	if len(m) != 1 || !strings.Contains(m[0][1], "setup") {
		t.Fatalf("step 5 has %d commands for containers, want one that runs setup and restarts the broker", len(m))
	}
	return m[0][1]
}

func TestTheBrokerCertificatePageHasStepFiveForContainers(t *testing.T) { stepFive(t) }
