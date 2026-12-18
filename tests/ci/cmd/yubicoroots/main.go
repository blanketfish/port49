// Command yubicoroots compares packaging/yubico/yubico-piv-attestation-roots.pem with what
// Yubico publishes, and can rewrite it.
//
//	go run ./tests/ci/cmd/yubicoroots check    exit 0 unchanged, 1 changed, 2 could not fetch
//	go run ./tests/ci/cmd/yubicoroots update   rewrite the file; exit 1 when the set changed
//
// The file's "# Source:" comments name the Yubico files to fetch. Yubico's intermediate
// bundle mixes every product, so only the PIV part is kept: the roots, the intermediates
// directly under a root, and any certificate whose subject says "PIV Attestation". A
// certificate that fits none of those and is not signed by anything in the fetched files is
// reported, never dropped. Run from the repository root.
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	yubicoHost   = "developers.yubico.com"
	maxBundle    = 1 << 20
	pivNameMatch = "PIV Attestation"
)

type bundle struct {
	url   string
	certs []*x509.Certificate
}

type entry struct {
	cert   *x509.Certificate
	source string
}

func fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

// parseCerts reads every PEM block in b. A block that is not a certificate, or a BEGIN line
// with no matching END, is an error, so nothing is skipped without a word.
func parseCerts(b []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest, blocks := b, 0
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		blocks++
		if blk.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("the file holds a %q block, not a certificate", blk.Type)
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("a certificate does not parse: %w", err)
		}
		out = append(out, c)
	}
	if bytes.Count(append([]byte("\n"), b...), []byte("\n-----BEGIN ")) > blocks {
		return nil, errors.New("the file holds a PEM block that is cut off or not well formed")
	}
	return out, nil
}

func signedBy(child, parent *x509.Certificate) bool {
	return bytes.Equal(child.RawIssuer, parent.RawSubject) &&
		parent.CheckSignature(child.SignatureAlgorithm, child.RawTBSCertificate, child.Signature) == nil
}

func selfSigned(c *x509.Certificate) bool { return signedBy(c, c) }

// selectPIV keeps the PIV chain out of the fetched bundles: every self-signed root, then the
// intermediates directly under a root and those named "PIV Attestation", in bundle order. other
// counts certificates for other products (signed by something in the files, so placed). The
// unclassified ones are signed by nothing here and are not named for PIV: the caller reports them.
func selectPIV(bundles []bundle) (kept []entry, other int, unclassified []*x509.Certificate) {
	var all []entry
	seen := map[string]bool{}
	for _, b := range bundles {
		for _, c := range b.certs {
			if h := fingerprint(c); !seen[h] {
				seen[h] = true
				all = append(all, entry{cert: c, source: b.url})
			}
		}
	}
	var roots []*x509.Certificate
	for _, e := range all {
		if selfSigned(e.cert) {
			roots = append(roots, e.cert)
			kept = append(kept, e)
		}
	}
	for _, e := range all {
		if selfSigned(e.cert) {
			continue
		}
		direct := false
		for _, r := range roots {
			direct = direct || signedBy(e.cert, r)
		}
		if direct || strings.Contains(e.cert.Subject.CommonName, pivNameMatch) {
			kept = append(kept, e)
			continue
		}
		placed := false
		for _, p := range all {
			placed = placed || (p.cert != e.cert && signedBy(e.cert, p.cert))
		}
		if placed {
			other++
		} else {
			unclassified = append(unclassified, e.cert)
		}
	}
	return kept, other, unclassified
}

// headerOf is the text before the first "# Subject:" comment: what a person wrote, kept on update.
func headerOf(committed []byte) string {
	s := string(committed)
	if strings.HasPrefix(s, "# Subject:") {
		return ""
	}
	if i := strings.Index(s, "\n# Subject:"); i >= 0 {
		return s[:i+1]
	}
	return s
}

// sourcesOf is each "# Source:" URL once, in file order.
func sourcesOf(committed []byte) []string {
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(committed), "\n") {
		if u, ok := strings.CutPrefix(line, "# Source: "); ok && !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	return out
}

func render(header string, kept []entry) []byte {
	var b bytes.Buffer
	b.WriteString(header)
	for i, e := range kept {
		if i > 0 {
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "# Subject: %s\n# Source: %s\n# SHA-256: %s\n", e.cert.Subject.String(), e.source, fingerprint(e.cert))
		b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.cert.Raw}))
	}
	return b.Bytes()
}

// compare says whether the two files hold different certificates, and which. Comments and
// order are not a difference.
func compare(committed, fetched []byte) (changed bool, report string, err error) {
	have, err := parseCerts(committed)
	if err != nil {
		return false, "", fmt.Errorf("the committed file: %w", err)
	}
	want, err := parseCerts(fetched)
	if err != nil {
		return false, "", fmt.Errorf("Yubico's files: %w", err)
	}
	index := func(cs []*x509.Certificate) map[string]*x509.Certificate {
		m := map[string]*x509.Certificate{}
		for _, c := range cs {
			m[fingerprint(c)] = c
		}
		return m
	}
	hm, wm := index(have), index(want)
	var lines []string
	for _, h := range sortedKeys(wm) {
		if _, ok := hm[h]; !ok {
			lines = append(lines, fmt.Sprintf("new in Yubico's set: %s (SHA-256 %s)", wm[h].Subject, h))
		}
	}
	for _, h := range sortedKeys(hm) {
		if _, ok := wm[h]; !ok {
			lines = append(lines, fmt.Sprintf("gone from Yubico's set: %s (SHA-256 %s)", hm[h].Subject, h))
		}
	}
	return len(lines) > 0, strings.Join(lines, "\n"), nil
}

func sortedKeys(m map[string]*x509.Certificate) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// checkURL allows only HTTPS to Yubico's developer site.
func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "https" || u.Hostname() != yubicoHost {
		return fmt.Errorf("%s is not an https://%s URL", raw, yubicoHost)
	}
	return nil
}

func fetchHTTP(raw string) ([]byte, error) {
	if err := checkURL(raw); err != nil {
		return nil, err
	}
	client := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			return checkURL(req.URL.String())
		},
	}
	resp, err := client.Get(raw)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", raw, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBundle+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxBundle {
		return nil, fmt.Errorf("%s is larger than %d bytes", raw, maxBundle)
	}
	return body, nil
}

func run(args []string, path string, fetch func(string) ([]byte, error), stdout, stderr io.Writer) int {
	if len(args) != 1 || (args[0] != "check" && args[0] != "update") {
		fmt.Fprintln(stderr, "usage: yubicoroots check|update")
		return 2
	}
	committed, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(stderr, "yubicoroots:", err)
		return 2
	}
	urls := sourcesOf(committed)
	if len(urls) == 0 {
		fmt.Fprintf(stderr, "yubicoroots: %s names no \"# Source:\" URL to fetch\n", path)
		return 2
	}
	var bundles []bundle
	for _, u := range urls {
		body, err := fetch(u)
		if err != nil {
			fmt.Fprintf(stderr, "yubicoroots: could not fetch %s: %v\nYubico's site may be down. Run it again later; nothing was changed.\n", u, err)
			return 2
		}
		certs, err := parseCerts(body)
		if err != nil {
			fmt.Fprintf(stderr, "yubicoroots: %s: %v\n", u, err)
			return 1
		}
		bundles = append(bundles, bundle{url: u, certs: certs})
	}
	kept, _, unclassified := selectPIV(bundles)
	fresh := render(headerOf(committed), kept)
	changed, report, err := compare(committed, fresh)
	if err != nil {
		fmt.Fprintln(stderr, "yubicoroots:", err)
		return 1
	}
	var lines []string
	if report != "" {
		lines = append(lines, report)
	}
	for _, c := range unclassified {
		lines = append(lines, fmt.Sprintf("could not place: %s (SHA-256 %s). It is not signed by anything in Yubico's files and its name does not say PIV. A person decides whether it belongs.", c.Subject, fingerprint(c)))
	}
	if len(unclassified) > 0 {
		fmt.Fprintln(stderr, "yubicoroots: Yubico's published set changed:\n"+strings.Join(lines, "\n"))
		return 1
	}
	if args[0] == "update" && !bytes.Equal(committed, fresh) {
		if err := os.WriteFile(path, fresh, 0o644); err != nil {
			fmt.Fprintln(stderr, "yubicoroots:", err)
			return 2
		}
	}
	if changed {
		fmt.Fprintln(stderr, "yubicoroots: Yubico's published set changed:\n"+strings.Join(lines, "\n"))
		if args[0] == "update" {
			fmt.Fprintln(stderr, "The file was rewritten. Compare each new certificate with Yubico's description, then edit pinnedYubicoRoots in internal/pivattest/yubicoroots_test.go. RELEASING.md has the steps.")
		} else {
			fmt.Fprintln(stderr, "Run `make yubico-roots-update`, compare each new certificate with Yubico's description, then edit pinnedYubicoRoots in internal/pivattest/yubicoroots_test.go. RELEASING.md has the steps.")
		}
		return 1
	}
	fmt.Fprintf(stdout, "yubicoroots: unchanged: %d certificates\n", len(kept))
	return 0
}

func main() {
	fs := flag.NewFlagSet("yubicoroots", flag.ContinueOnError)
	path := fs.String("file", "packaging/yubico/yubico-piv-attestation-roots.pem", "the roots file")
	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	os.Exit(run(fs.Args(), *path, fetchHTTP, os.Stdout, os.Stderr))
}
