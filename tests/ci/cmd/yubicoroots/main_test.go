package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/testpki"
)

var (
	notBefore = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter  = time.Date(2060, 1, 1, 0, 0, 0, 0, time.UTC)
)

func pemOf(certs ...*x509.Certificate) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

// hierarchy is a small copy of Yubico's: a root, two intermediates under it, a PIV
// intermediate under the first, and an intermediate for another product (FIDO) under
// the second.
type hierarchy struct {
	root, a, b, piv, fido *testpki.CA
}

func newHierarchy(t *testing.T) hierarchy {
	t.Helper()
	root, err := testpki.NewCA("Yubico Attestation Root 1", notBefore, notAfter)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(parent *testpki.CA, cn string) *testpki.CA {
		c, err := parent.IssueCA(cn, notBefore, notAfter)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	a := mk(root, "Yubico Attestation Intermediate A 1")
	b := mk(root, "Yubico Attestation Intermediate B 1")
	return hierarchy{root: root, a: a, b: b, piv: mk(a, "Yubico PIV Attestation A 1"), fido: mk(b, "Yubico U2F Attestation B 1")}
}

const (
	rootURL  = "https://developers.yubico.com/PKI/yubico-ca-1.pem"
	interURL = "https://developers.yubico.com/PKI/yubico-intermediate.pem"
)

func (h hierarchy) bundles(extra ...*x509.Certificate) []bundle {
	inter := append([]*x509.Certificate{h.a.Cert, h.b.Cert, h.fido.Cert, h.piv.Cert}, extra...)
	return []bundle{
		{url: rootURL, certs: []*x509.Certificate{h.root.Cert}},
		{url: interURL, certs: inter},
	}
}

func subjects(es []entry) []string {
	var out []string
	for _, e := range es {
		out = append(out, e.cert.Subject.CommonName)
	}
	return out
}

func orphanOf(t *testing.T) *x509.Certificate {
	t.Helper()
	other, err := testpki.NewCA("Some Other CA", notBefore, notAfter)
	if err != nil {
		t.Fatal(err)
	}
	orphan, err := other.IssueCA("Yubico Mystery Product 1", notBefore, notAfter)
	if err != nil {
		t.Fatal(err)
	}
	return orphan.Cert
}

func TestSelectKeepsTheRootTheIntermediatesUnderItAndThePIVOnes(t *testing.T) {
	h := newHierarchy(t)
	kept, other, unclassified := selectPIV(h.bundles())
	got := strings.Join(subjects(kept), "|")
	want := "Yubico Attestation Root 1|Yubico Attestation Intermediate A 1|Yubico Attestation Intermediate B 1|Yubico PIV Attestation A 1"
	if got != want {
		t.Errorf("kept %q, want %q", got, want)
	}
	if other != 1 {
		t.Errorf("skipped %d other-product certificates, want the one FIDO certificate", other)
	}
	if len(unclassified) != 0 {
		t.Errorf("unclassified %d, want none", len(unclassified))
	}
}

func TestSelectKeepsANewPIVIntermediateByItsSubject(t *testing.T) {
	h := newHierarchy(t)
	extra, err := h.b.IssueCA("Yubico PIV Attestation B3 1", notBefore, notAfter)
	if err != nil {
		t.Fatal(err)
	}
	kept, _, _ := selectPIV(h.bundles(extra.Cert))
	if !strings.Contains(strings.Join(subjects(kept), "|"), "Yubico PIV Attestation B3 1") {
		t.Errorf("a new PIV intermediate was dropped: %v", subjects(kept))
	}
}

func TestSelectReportsACertificateItCannotPlace(t *testing.T) {
	h := newHierarchy(t)
	_, _, unclassified := selectPIV(h.bundles(orphanOf(t)))
	if len(unclassified) != 1 || unclassified[0].Subject.CommonName != "Yubico Mystery Product 1" {
		t.Fatalf("unclassified = %v, want the orphan", unclassified)
	}
}

func TestCompare(t *testing.T) {
	h := newHierarchy(t)
	base := pemOf(h.root.Cert, h.a.Cert, h.b.Cert)
	for _, c := range []struct {
		name      string
		fetched   []byte
		changed   bool
		reportHas []string
		wantErr   bool
	}{
		{"same set, other order", pemOf(h.b.Cert, h.root.Cert, h.a.Cert), false, nil, false},
		{"a new certificate", pemOf(h.root.Cert, h.a.Cert, h.b.Cert, h.piv.Cert), true,
			[]string{"new", "CN=Yubico PIV Attestation A 1", fingerprint(h.piv.Cert)}, false},
		{"a removed certificate", pemOf(h.root.Cert, h.a.Cert), true,
			[]string{"gone", "CN=Yubico Attestation Intermediate B 1", fingerprint(h.b.Cert)}, false},
		{"a block that is not a certificate", append(pemOf(h.root.Cert), []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")...), false, nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			changed, report, err := compare(base, c.fetched)
			if (err != nil) != c.wantErr {
				t.Fatalf("err = %v, want error %v", err, c.wantErr)
			}
			if changed != c.changed {
				t.Errorf("changed = %v, want %v (report %q)", changed, c.changed, report)
			}
			for _, w := range c.reportHas {
				if !strings.Contains(report, w) {
					t.Errorf("report %q lacks %q", report, w)
				}
			}
		})
	}
}

func TestCompareIgnoresCommentsAndFormatting(t *testing.T) {
	h := newHierarchy(t)
	a := append([]byte("# a header\n"), pemOf(h.root.Cert)...)
	b := append(pemOf(h.root.Cert), []byte("\n# trailing note\n")...)
	if changed, report, err := compare(a, b); err != nil || changed {
		t.Errorf("changed = %v, err = %v, report %q; comments alone are not a change", changed, err, report)
	}
}

const testHeader = "# Header line one\n# Header line two\n\n"

func committedFor(h hierarchy) []byte {
	kept, _, _ := selectPIV(h.bundles())
	return render(testHeader, kept)
}

func TestRenderRoundTripsAndKeepsTheHeader(t *testing.T) {
	h := newHierarchy(t)
	got := committedFor(h)
	wantStart := testHeader + "# Subject: CN=Yubico Attestation Root 1\n# Source: " + rootURL + "\n# SHA-256: " + fingerprint(h.root.Cert) + "\n-----BEGIN CERTIFICATE-----\n"
	if !strings.HasPrefix(string(got), wantStart) {
		t.Errorf("rendered file starts wrongly:\n%.400s", got)
	}
	if changed, _, err := compare(got, got); err != nil || changed {
		t.Errorf("a file differs from itself: %v %v", changed, err)
	}
	if hd := headerOf(got); hd != testHeader {
		t.Errorf("headerOf = %q, want %q", hd, testHeader)
	}
	if got := strings.Join(sourcesOf(got), " "); got != rootURL+" "+interURL {
		t.Errorf("sourcesOf = %q, want each URL once, in order", got)
	}
}

// fakeFetch serves each URL's bundle from h, plus extra certificates in the intermediates file.
func fakeFetch(h hierarchy, extra ...*x509.Certificate) func(string) ([]byte, error) {
	return func(url string) ([]byte, error) {
		for _, b := range h.bundles(extra...) {
			if b.url == url {
				return pemOf(b.certs...), nil
			}
		}
		return nil, errors.New("no such URL " + url)
	}
}

func runIn(t *testing.T, mode string, file []byte, fetch func(string) ([]byte, error)) (code int, out, errOut string, after []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "roots.pem")
	if err := os.WriteFile(path, file, 0o644); err != nil {
		t.Fatal(err)
	}
	var o, e bytes.Buffer
	code = run([]string{mode}, path, fetch, &o, &e)
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return code, o.String(), e.String(), after
}

func TestCheckExitCodes(t *testing.T) {
	h := newHierarchy(t)
	committed := committedFor(h)

	code, out, _, _ := runIn(t, "check", committed, fakeFetch(h))
	if code != 0 || !strings.Contains(out, "unchanged: 4 certificates") {
		t.Errorf("same set: code %d out %q, want 0 and unchanged: 4 certificates", code, out)
	}

	newPIV, err := h.b.IssueCA("Yubico PIV Attestation B3 1", notBefore, notAfter)
	if err != nil {
		t.Fatal(err)
	}
	code, _, errOut, after := runIn(t, "check", committed, fakeFetch(h, newPIV.Cert))
	if code != 1 || !strings.Contains(errOut, "Yubico PIV Attestation B3 1") || !strings.Contains(errOut, fingerprint(newPIV.Cert)) {
		t.Errorf("new certificate: code %d err %q, want 1 naming subject and fingerprint", code, errOut)
	}
	if !bytes.Equal(after, committed) {
		t.Errorf("check changed the file")
	}

	code, _, errOut, _ = runIn(t, "check", committed, func(string) ([]byte, error) { return nil, errors.New("connection refused") })
	if code != 2 || !strings.Contains(errOut, "connection refused") {
		t.Errorf("fetch error: code %d err %q, want 2", code, errOut)
	}

	code, _, errOut, _ = runIn(t, "check", committed, fakeFetch(h, orphanOf(t)))
	if code != 1 || !strings.Contains(errOut, "Yubico Mystery Product 1") || !strings.Contains(errOut, "could not place") {
		t.Errorf("unplaceable certificate: code %d err %q, want 1 naming it", code, errOut)
	}
}

func TestUpdateRewritesTheFileAndStillFails(t *testing.T) {
	h := newHierarchy(t)
	committed := committedFor(h)
	newPIV, err := h.b.IssueCA("Yubico PIV Attestation B3 1", notBefore, notAfter)
	if err != nil {
		t.Fatal(err)
	}
	code, _, errOut, after := runIn(t, "update", committed, fakeFetch(h, newPIV.Cert))
	if code != 1 {
		t.Errorf("update with a change: code %d, want 1 so the pinned test stays red until a person edits it", code)
	}
	if !strings.Contains(errOut, "Yubico PIV Attestation B3 1") {
		t.Errorf("update report %q lacks the new subject", errOut)
	}
	if !strings.Contains(string(after), "# Subject: CN=Yubico PIV Attestation B3 1") || !strings.HasPrefix(string(after), testHeader) {
		t.Errorf("update did not rewrite the file with fresh comments and the old header:\n%.300s", after)
	}
	code, out, _, _ := runIn(t, "update", after, fakeFetch(h, newPIV.Cert))
	if code != 0 || !strings.Contains(out, "unchanged") {
		t.Errorf("update on a current file: code %d out %q, want 0", code, out)
	}
}

func TestUpdateWritesNothingWhenACertificateCannotBePlaced(t *testing.T) {
	h := newHierarchy(t)
	committed := committedFor(h)
	code, _, errOut, after := runIn(t, "update", committed, fakeFetch(h, orphanOf(t)))
	if code != 1 || !strings.Contains(errOut, "could not place") {
		t.Errorf("code %d err %q, want 1 and the report", code, errOut)
	}
	if !bytes.Equal(after, committed) {
		t.Errorf("update rewrote the file while a certificate was unplaced")
	}
}

func TestRunRefusesAnUnknownMode(t *testing.T) {
	var o, e bytes.Buffer
	if code := run([]string{"frobnicate"}, "x", nil, &o, &e); code != 2 {
		t.Errorf("code %d, want 2", code)
	}
}

func TestFetchURLRules(t *testing.T) {
	for _, c := range []struct {
		url string
		ok  bool
	}{
		{"https://developers.yubico.com/PKI/yubico-ca-1.pem", true},
		{"http://developers.yubico.com/PKI/yubico-ca-1.pem", false},
		{"https://evil.example.com/PKI/yubico-ca-1.pem", false},
		{"https://developers.yubico.com.evil.example/x.pem", false},
	} {
		if err := checkURL(c.url); (err == nil) != c.ok {
			t.Errorf("checkURL(%q) = %v, want ok=%v", c.url, err, c.ok)
		}
	}
}
