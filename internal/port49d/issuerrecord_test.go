package port49d

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/issuer"
	"github.com/blanketfish/port49/internal/oidc"
	etcdstore "github.com/blanketfish/port49/internal/store/etcd"
)

// memRecorder is an issuerRecorder in memory with etcd's compare-and-swap:
// racer runs inside PutIssuerRecord before the compare, as another broker's
// write landing first.
type memRecorder struct {
	mu    sync.Mutex
	rec   etcdstore.IssuerRecord
	rev   uint64
	racer func()
	err   error
}

func (m *memRecorder) IssuerRecord(context.Context) (etcdstore.IssuerRecord, uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.rec, m.rev, m.err
}

func (m *memRecorder) PutIssuerRecord(_ context.Context, r etcdstore.IssuerRecord, over uint64) (bool, error) {
	if m.racer != nil {
		racer := m.racer
		m.racer = nil
		racer()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rev != over {
		return false, nil
	}
	r.WrittenAt = time.Now().UTC()
	m.rec, m.rev = r, m.rev+1
	return true, nil
}

// The record follows a rotation: a broker promoted here starts and updates it,
// one restarted before its files were copied is refused with the copy, and a
// broker with another CA is refused with both fingerprints (Review Focus 6;
// decision 53 ruling 10).
func TestTheIssuerRecordFollowsARotation(t *testing.T) {
	ctx := context.Background()
	rec := &memRecorder{}
	var out bytes.Buffer
	if err := checkIssuerRecord(ctx, rec, heldCA{current: "sha256:f1"}, "port49-broker@a", &out, issuerSource{}); err != nil ||
		rec.rec.Current != "sha256:f1" || !strings.Contains(out.String(), "recorded the issuing CA sha256:f1") {
		t.Fatalf("first: %v %+v\n%s", err, rec.rec, out.String())
	}
	if err := checkIssuerRecord(ctx, rec, heldCA{current: "sha256:f1"}, "port49-broker@b", &out, issuerSource{}); err != nil {
		t.Fatalf("same: %v", err)
	}
	if err := checkIssuerRecord(ctx, rec, heldCA{current: "sha256:f2", previous: "sha256:f1"}, "port49-broker@a", &out, issuerSource{}); err != nil ||
		rec.rec.Current != "sha256:f2" || rec.rec.Previous != "sha256:f1" {
		t.Fatalf("promoted: %v %+v", err, rec.rec)
	}
	err := checkIssuerRecord(ctx, rec, heldCA{current: "sha256:f1"}, "port49-broker@b", &out, issuerSource{})
	if err == nil || !strings.Contains(err.Error(), "behind a promotion") || !strings.Contains(err.Error(), "issuing-ca-previous.pem") {
		t.Fatalf("behind: %v", err)
	}
	err = checkIssuerRecord(ctx, rec, heldCA{current: "sha256:f9"}, "port49-broker@c", &out, issuerSource{})
	if err == nil || !strings.Contains(err.Error(), "sha256:f9") || !strings.Contains(err.Error(), "sha256:f2") ||
		!strings.Contains(err.Error(), "`port49-broker forget-issuing-ca --current sha256:f2`") {
		t.Fatalf("other: %v", err)
	}
}

// Two brokers recording at once: the loser reads the winner's record and is
// judged against it.
func TestALostRaceToRecordIsJudgedAgain(t *testing.T) {
	rec := &memRecorder{}
	rec.racer = func() {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		rec.rec, rec.rev = etcdstore.IssuerRecord{Current: "sha256:other", WrittenBy: "port49-broker@x"}, 1
	}
	var out bytes.Buffer
	err := checkIssuerRecord(context.Background(), rec, heldCA{current: "sha256:mine"}, "port49-broker@a", &out, issuerSource{})
	if err == nil || !strings.Contains(err.Error(), "sha256:mine") || !strings.Contains(err.Error(), "sha256:other") {
		t.Fatalf("%v", err)
	}
	if rec.rec.Current != "sha256:other" {
		t.Fatalf("the loser wrote over the winner: %+v", rec.rec)
	}
	// And a loser holding the winner's CA is simply fine.
	rec = &memRecorder{}
	rec.racer = func() {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		rec.rec, rec.rev = etcdstore.IssuerRecord{Current: "sha256:same"}, 1
	}
	if err := checkIssuerRecord(context.Background(), rec, heldCA{current: "sha256:same"}, "b", &out, issuerSource{}); err != nil {
		t.Fatalf("%v", err)
	}
}

// A store that does not answer is the caller's outage, not a refusal; a
// record that keeps changing ends in a fixed message.
func TestTheIssuerRecordSaysAnOutageAndAChurn(t *testing.T) {
	outage := errors.New("store: unavailable")
	if err := checkIssuerRecord(context.Background(), &memRecorder{err: outage}, heldCA{current: "sha256:a"}, "w",
		&bytes.Buffer{}, issuerSource{}); !errors.Is(err, outage) {
		t.Fatalf("%v", err)
	}
	churn := &churnRecorder{}
	err := checkIssuerRecord(context.Background(), churn, heldCA{current: "sha256:a"}, "w", &bytes.Buffer{}, issuerSource{})
	if err == nil || !strings.Contains(err.Error(), "kept changing") || churn.puts != 3 {
		t.Fatalf("%v after %d tries", err, churn.puts)
	}
}

// churnRecorder always loses the compare.
type churnRecorder struct{ puts int }

func (c *churnRecorder) IssuerRecord(context.Context) (etcdstore.IssuerRecord, uint64, error) {
	return etcdstore.IssuerRecord{}, 0, nil
}

func (c *churnRecorder) PutIssuerRecord(context.Context, etcdstore.IssuerRecord, uint64) (bool, error) {
	c.puts++
	return false, nil
}

// A rotation never goes backward: files {f1, previous f2} against a record
// {f2, previous f1} are a broker holding the CA the rotation retired (a copied
// or tampered file), refused as behind and never announced as a promotion.
func TestARollbackIsRefusedAndNotTakenForAPromotion(t *testing.T) {
	rec := &memRecorder{rec: etcdstore.IssuerRecord{Current: "sha256:f2", Previous: "sha256:f1"}, rev: 1}
	var out bytes.Buffer
	err := checkIssuerRecord(context.Background(), rec, heldCA{current: "sha256:f1", previous: "sha256:f2"},
		"port49-broker@a", &out, issuerSource{})
	if err == nil || !strings.Contains(err.Error(), "behind a promotion") {
		t.Fatalf("a rollback: %v", err)
	}
	if rec.rec.Current != "sha256:f2" || rec.rev != 1 || strings.Contains(out.String(), "promoted") {
		t.Fatalf("the record moved or a promotion was said: %+v rev %d\n%s", rec.rec, rec.rev, out.String())
	}
}

// An issuing CA that has expired is rotated as the docs say, init six years
// ago and rotate-issuing-ca twice now, and the broker then follows the rotation
// in the store's record instead of refusing to start.
func TestAnExpiredCACanBeRotated(t *testing.T) {
	now := time.Now()
	dir := stateDir(t)
	if _, _, err := initIssuer(dir, now.AddDate(-6, 0, 0)); err != nil {
		t.Fatal(err)
	}
	oldPEM, err := os.ReadFile(filepath.Join(dir, issuer.CertFile))
	if err != nil {
		t.Fatal(err)
	}
	old := fingerprintOf(oldPEM)
	for _, step := range []string{"stage", "promote"} {
		if _, err := rotateIssuer(dir, now); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
	}
	cfg := config.Config{Role: config.RoleBroker, Broker: &config.BrokerConfig{StateDir: dir,
		Identity: &oidc.Config{Issuance: &oidc.Issuance{CertificateLifetime: time.Hour}}}}
	cfg.Stores.Session.Backend = config.BackendEtcd
	loaded := loadIssuer(cfg, now)
	held, ok := loaded.held()
	if !ok {
		t.Fatalf("the rotated CA is not usable:\n%s", strings.Join(loaded.lines, "\n"))
	}
	if held.current == old || held.previous != old {
		t.Fatalf("held %+v, the old CA is %s", held, old)
	}
	if n := len(loaded.ca.Trusted); n != 1 {
		t.Fatalf("%d CAs trusted; the expired one must not be", n)
	}
	rec := &memRecorder{rec: etcdstore.IssuerRecord{Current: old}, rev: 1}
	if err := checkIssuerRecord(context.Background(), rec, held, "port49-broker@a", &bytes.Buffer{}, issuerSource{}); err != nil {
		t.Fatalf("the broker refuses to start: %v", err)
	}
	if rec.rec.Current != held.current {
		t.Fatalf("the record is %+v, want the new CA %s", rec.rec, held.current)
	}
}

// A rotated expired CA is no way round the record: a store that records some
// other CA still refuses the broker.
func TestARotatedExpiredCAStillMustBeTheRecordedOne(t *testing.T) {
	now := time.Now()
	dir := stateDir(t)
	if _, _, err := initIssuer(dir, now.AddDate(-6, 0, 0)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := rotateIssuer(dir, now); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Config{Role: config.RoleBroker, Broker: &config.BrokerConfig{StateDir: dir,
		Identity: &oidc.Config{Issuance: &oidc.Issuance{CertificateLifetime: time.Hour}}}}
	held, ok := loadIssuer(cfg, now).held()
	if !ok {
		t.Fatal("not usable")
	}
	rec := &memRecorder{rec: etcdstore.IssuerRecord{Current: "sha256:someoneelse"}, rev: 1}
	err := checkIssuerRecord(context.Background(), rec, held, "port49-broker@a", &bytes.Buffer{}, issuerSource{})
	// state_dir text: both causes named, and the recorded CA never advised alone
	if err == nil {
		t.Fatal("a broker on another CA started")
	}
	for _, want := range []string{"is not the one the store records", "Was the recorded CA replaced because it leaked, or are you not sure?",
		"put back nothing of it, neither key nor certificate", "keep every broker stopped", "check that all hold the CA you want",
		"forget-issuing-ca --current sha256:someoneelse", "If it did not leak", "the store is older than the last rotation"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the refusal lacks %q:\n%v", want, err)
		}
	}
	if rec.rec.Current != "sha256:someoneelse" {
		t.Fatalf("the record was changed: %+v", rec.rec)
	}
}

// The neighbours of an expired CA's rotation: the second step never run, and
// two brokers restarted one after the other, in either order.
func TestRotatingAnExpiredCAOnSeveralBrokers(t *testing.T) {
	now := time.Now()
	a, b := stateDir(t), stateDir(t)
	if _, _, err := initIssuer(a, now.AddDate(-6, 0, 0)); err != nil {
		t.Fatal(err)
	}
	cfgFor := func(dir string) config.Config {
		cfg := config.Config{Role: config.RoleBroker, Broker: &config.BrokerConfig{StateDir: dir,
			Identity: &oidc.Config{Issuance: &oidc.Issuance{CertificateLifetime: time.Hour}}}}
		cfg.Stores.Session.Backend = config.BackendEtcd
		return cfg
	}
	cp := func(name string) {
		raw, err := os.ReadFile(filepath.Join(a, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(b, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cp(issuer.CertFile)
	cp(issuer.KeyFile)
	oldPEM, _ := os.ReadFile(filepath.Join(a, issuer.CertFile))
	rec := &memRecorder{rec: etcdstore.IssuerRecord{Current: fingerprintOf(oldPEM)}, rev: 1}
	check := func(dir string) error {
		held, ok := loadIssuer(cfgFor(dir), now).held()
		if !ok {
			return errors.New("no usable CA")
		}
		return checkIssuerRecord(context.Background(), rec, held, "x", &bytes.Buffer{}, issuerSource{})
	}
	// Staged, not promoted: the CA is expired, nobody issues, and it says so.
	if _, err := rotateIssuer(a, now); err != nil {
		t.Fatal(err)
	}
	cp(issuer.NextCertFile)
	l := loadIssuer(cfgFor(a), now)
	if _, ok := l.held(); ok || !strings.Contains(strings.Join(l.lines, "\n"), "expired") {
		t.Fatalf("an expired CA with the second step not run: %v", l.lines)
	}
	if _, err := rotateIssuer(a, now); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{issuer.CertFile, issuer.KeyFile, issuer.PreviousCertFile} {
		cp(n)
	}
	// The second broker first, then the one that promoted.
	if err := check(b); err != nil {
		t.Fatalf("second broker: %v", err)
	}
	if err := check(a); err != nil {
		t.Fatalf("promoting broker: %v", err)
	}
}

// With the CA in a folder that something else fills (a Secret), the refusals say what to put back there, and
// that the brokers that still run go on with their CA: not "copy files into broker.state_dir".
func TestTheRefusalsForAProvidedCASayWhatToPutBack(t *testing.T) {
	where := issuerSource{dir: "/etc/port49/issuing-ca", provided: true}
	rec := &memRecorder{rec: etcdstore.IssuerRecord{Current: "sha256:f2", Previous: "sha256:f1", WrittenBy: "port49-broker@a"}, rev: 1}
	for _, c := range []struct {
		name string
		held heldCA
		want []string
	}{
		{"another CA", heldCA{current: "sha256:f9"}, []string{"in /etc/port49/issuing-ca (sha256:f9)", "is not the one the store records (sha256:f2",
			"Was the recorded CA replaced because it leaked, or are you not sure?", "put back nothing of it, neither key nor certificate",
			"keep every broker stopped", "check that all hold the CA you want", "port49-broker forget-issuing-ca --current sha256:f2",
			"If it did not leak", "put the CA you meant to use back where /etc/port49/issuing-ca comes from", "starts by itself", "so don't restart those",
			"before any broker restarted", "certificate back as issuing-ca-previous.pem", "trusted until `finish` runs again and every broker restarts"}},
		{"behind", heldCA{current: "sha256:f1"}, []string{"is behind a promotion", "/etc/port49/issuing-ca has an older state",
			"issuing-ca-previous.pem", "Put the newer one back where it comes from"}},
	} {
		err := checkIssuerRecord(context.Background(), rec, c.held, "port49-broker@c", &bytes.Buffer{}, where)
		if err == nil {
			t.Fatalf("%s: no refusal", c.name)
		}
		for _, w := range c.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: lacks %q:\n%v", c.name, w, err)
			}
		}
		if strings.Contains(err.Error(), "broker.state_dir") || strings.Contains(err.Error(), "Copy ") {
			t.Errorf("%s: words for state_dir:\n%v", c.name, err)
		}
	}
}

// A promotion seen by a broker whose CA is in a folder doesn't tell the operator to copy files.
func TestAPromotionIsSaidWithoutCopyingForAProvidedCA(t *testing.T) {
	rec := &memRecorder{rec: etcdstore.IssuerRecord{Current: "sha256:f1"}, rev: 1}
	var out bytes.Buffer
	err := checkIssuerRecord(context.Background(), rec, heldCA{current: "sha256:f2", previous: "sha256:f1"}, "port49-broker@a",
		&out, issuerSource{dir: "/etc/port49/issuing-ca", provided: true})
	if err != nil || rec.rec.Current != "sha256:f2" || strings.Contains(out.String(), "copy") ||
		!strings.Contains(out.String(), "each other broker follows when it restarts") {
		t.Fatalf("%v %+v\n%s", err, rec.rec, out.String())
	}
}
