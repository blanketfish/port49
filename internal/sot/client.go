package sot

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/egress"
	"github.com/blanketfish/port49/internal/fence"
	"github.com/blanketfish/port49/internal/printsafe"
)

// maxResponse bounds one answer's body: a GraphQL page of page_size devices
// with their interfaces is a few MiB, and 64 MiB is inventory_file's bound.
// A variable for the tests.
var maxResponse int64 = 64 << 20

// maxFetch bounds the bytes one fetch reads summed over its pages
// (pre-flight M3): the page and device caps do not bound bytes, and a broken
// or compromised source must not exhaust the service's memory. A variable
// for the tests.
var maxFetch int64 = 256 << 20

// budget is what is left of maxFetch for one fetch's list.
type budget struct{ left int64 }

func newBudget() *budget { return &budget{left: maxFetch} }

// spend takes n bytes of a page, or refuses the fetch.
func (b *budget) spend(n int) error {
	if b.left -= int64(n); b.left < 0 {
		return fmt.Errorf("the device list is larger than %d MiB, the most one sync reads: filter the source, or "+
			"split it into two sources", maxFetch>>20)
	}
	return nil
}

const (
	// maxErrorBody bounds what is read of an answer that is neither a 200 nor
	// GraphQL's: it is drained, never printed.
	maxErrorBody = 64 << 10
	maxCAFile    = 1 << 20
	// maxPrinted bounds one string of the source's that is printed: a GraphQL
	// error message, a path a next named.
	maxPrinted = 200
	// maxPages and maxDevices bound one list, so a source that pages forever
	// ends the sync rather than the service's memory.
	maxPages   = 1000
	maxDevices = 100_000
)

// proxy is the transport's proxy (egress.Proxy); a variable for the tests.
var proxy = egress.Proxy

// dialTimeout bounds a dial and a TLS handshake; the sync's deadline bounds
// the rest. A variable for the tests.
var dialTimeout = 10 * time.Second

// client asks one source of truth over https as one identity, its token. It
// follows no redirect, so the token goes to the configured base and nowhere
// else (decision 31); the CA file is read at each handshake, so a rotated CA
// needs no restart, as the service client's is (plan 6b Task 12).
type client struct {
	base *url.URL
	auth Secret
	http *http.Client
}

// answer is one reply: its status and its body.
type answer struct {
	status int
	body   []byte
}

// CheckURL is the source url rule: https, a host, and no user information,
// query or fragment. A path is kept, for a source served under a prefix. The
// errors quote nothing of raw: user information and a query are where a
// token gets pasted.
func CheckURL(raw string) error {
	_, err := parseBase(raw)
	return err
}

func parseBase(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Opaque != "" {
		return nil, errors.New("url must be https://host[:port][/path]")
	}
	if u.User != nil {
		return nil, errors.New("url carries user information; the source is asked with the token token_secret_ref " +
			"names, so remove it")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("url carries a query or a fragment; it is https://host[:port][/path]")
	}
	u.Path, u.RawPath = strings.TrimSuffix(u.Path, "/"), ""
	return u, nil
}

// newClient is a client of base. product picks the token's scheme: a NetBox
// v2 token (nbt_<key>.<token>) is Bearer, every other is Token (L27).
func newClient(base, caFile string, token Secret, product string) (*client, error) {
	u, err := parseBase(base)
	if err != nil {
		return nil, err
	}
	if _, err := readCA(caFile); err != nil {
		return nil, err
	}
	scheme := "Token "
	if product == "netbox" && strings.HasPrefix(token.Reveal(), "nbt_") {
		scheme = "Bearer "
	}
	host := u.Hostname()
	dialer := &net.Dialer{Timeout: dialTimeout}
	tr := &http.Transport{
		Proxy:       proxy,
		DialContext: dialer.DialContext,
		// The CA file is read at each handshake, direct or through the
		// proxy's tunnel, so a rotated CA needs no restart. A proxied HTTPS
		// request never calls DialTLSContext: the transport dials the proxy,
		// sends CONNECT, then handshakes with this config. InsecureSkipVerify
		// only hands verification to VerifyConnection, which verifies the
		// chain against that pool and the name against the source's host:
		// RootCAs is never nil, so never the host's roots unless the CA file
		// is the host's bundle.
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, InsecureSkipVerify: true,
			VerifyConnection: func(cs tls.ConnectionState) error {
				pool, err := readCA(caFile)
				if err != nil {
					return err
				}
				if len(cs.PeerCertificates) == 0 {
					return errors.New("the source sent no certificate")
				}
				inter := x509.NewCertPool()
				for _, c := range cs.PeerCertificates[1:] {
					inter.AddCert(c)
				}
				_, err = cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter,
					DNSName: host, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
				return err
			}},
		// A 407 answers the CONNECT, so it is the egress proxy's, said apart
		// from the source's own 401, which names the token. Keyed on the
		// status code, never the proxy's reason phrase, which is its to word.
		OnProxyConnectResponse: func(_ context.Context, _ *url.URL, _ *http.Request, res *http.Response) error {
			if res.StatusCode == http.StatusProxyAuthRequired {
				return errProxyCredentials
			}
			return nil
		},
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: 2 * time.Minute, MaxIdleConnsPerHost: 2,
		// DefaultTransport's: port49 closes an idle connection before the
		// source, or a proxy in front of it, does, and a rotated CA reaches
		// the next dial.
		IdleConnTimeout: 90 * time.Second}
	return &client{base: u, auth: NewSecret(scheme + token.Reveal()), http: &http.Client{Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// errProxyCredentials is fixed text, so neither the proxy's credentials nor
// its URL print.
var errProxyCredentials = errors.New("the egress proxy refused HTTPS_PROXY's credentials; the token was not sent")

// readCA is the CA file's certificates, read bounded. A file with none is an
// error: an empty pool is never a reason to fall back.
func readCA(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, errors.New("ca_file: none given; name the CA bundle that issues the source's certificate " +
			"(the host's own bundle file is a valid choice for a public one)")
	}
	// As the service client reads its CA (internal/inventory/client.go): under the policy-file fence
	// (decision 54 ruling 16): a regular file, opened without blocking and bounded, so a FIFO at ca_file
	// is refused rather than hanging a dial (pre-flight M2), and one that only root or this user could
	// have written. A symbolic link is followed through such directories, so a distribution's bundle link
	// still works.
	raw, err := fence.Read(path, maxCAFile, "ca_file")
	if err != nil {
		return nil, fmt.Errorf("ca_file %s: %w", path, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, fmt.Errorf("ca_file %s holds no PEM certificate", path)
	}
	return pool, nil
}

// at is path under the base, with q as its query.
func (c *client) at(path string, q url.Values) *url.URL {
	u := *c.base
	u.Path, u.RawPath, u.RawQuery = c.base.Path+path, "", q.Encode()
	return &u
}

// what names a request in an error: its method and path. A path a next
// named is the source's text, so it is printed through printable.
func what(method string, u *url.URL) string { return method + " " + printable(u.Path) }

// do sends one request with the token and reads its answer: a 200's body, or
// with full a body whatever the status (GraphQL's errors), up to maxResponse;
// any other answer's up to maxErrorBody, never printed. It sends to the
// base's origin alone, whoever built u (decision 31).
func (c *client) do(ctx context.Context, method string, u *url.URL, body []byte, full bool) (answer, error) {
	if u.Scheme != c.base.Scheme || u.Host != c.base.Host {
		return answer{}, fmt.Errorf("%s is not on url; the token is sent to url alone", what(method, u))
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rd)
	if err != nil {
		return answer{}, err
	}
	req.Header.Set("Authorization", c.auth.Reveal())
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if strings.Contains(err.Error(), "timeout awaiting response headers") {
			// net/http's ResponseHeaderTimeout: the source took over 2
			// minutes to begin an answer, which a large page does (pre-flight
			// M3). A dial or handshake timeout reads otherwise.
			return answer{}, fmt.Errorf("%s: no answer began within 2m: lower page_size", what(method, u))
		}
		if errors.Is(err, errProxyCredentials) {
			return answer{}, fmt.Errorf("%s: %w", what(method, u), errProxyCredentials)
		}
		return answer{}, clean(what(method, u), err)
	}
	defer resp.Body.Close()
	wait := retryAfter(resp.Header, time.Now())
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable && wait > 0 {
		// Whatever the body says, a caller must not go on with other requests.
		text := fmt.Sprintf("%s answered HTTP %d", what(method, u), resp.StatusCode)
		if resp.StatusCode == http.StatusTooManyRequests {
			text += ": too many requests"
		}
		return answer{}, &statusErr{status: resp.StatusCode, text: text, wait: wait}
	}
	limit := int64(maxErrorBody)
	if full || resp.StatusCode == http.StatusOK {
		limit = maxResponse
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return answer{}, clean(what(method, u), err)
	}
	if int64(len(raw)) > limit {
		if limit == maxResponse {
			return answer{}, fmt.Errorf("%s answered more than %d bytes", what(method, u), limit)
		}
		raw = raw[:limit]
	}
	return answer{resp.StatusCode, raw}, nil
}

// getJSON GETs u and decodes a 200's JSON into v, numbers as json.Number.
func (c *client) getJSON(ctx context.Context, u *url.URL, v any) error {
	a, err := c.do(ctx, http.MethodGet, u, nil, false)
	if err != nil {
		return err
	}
	if a.status != http.StatusOK {
		return refusal(http.MethodGet, u, a)
	}
	dec := json.NewDecoder(bytes.NewReader(a.body))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		// Never the body: it is the source's text.
		return fmt.Errorf("%s answered something that is not the JSON asked for", what(http.MethodGet, u))
	}
	return nil
}

// statusErr is an answer that is not a 200, with what to do about it.
type statusErr struct {
	status int
	text   string
	// denied is the product's own answer to a permission that is missing; a proxy's 403 is not.
	denied bool
	// wait is how long the source, or a proxy in front of it, asks to be left alone; 0 if it doesn't say.
	wait time.Duration
}

func (e *statusErr) Error() string { return e.text }

// RetryAfter is how long the source that gave err asks to be left alone; 0 if it doesn't.
func RetryAfter(err error) time.Duration {
	var e *statusErr
	if errors.As(err, &e) {
		return e.wait
	}
	return 0
}

// retryAfter is h's Retry-After, in seconds or as a time, which is read against the answer's own Date: the source's clock may be
// another than this host's. 0 is none, one that is over, or one that can't be read.
func retryAfter(h http.Header, now time.Time) time.Duration {
	const most = 365 * 24 * time.Hour // so that no number overflows; the caller has its own limit
	v := strings.TrimSpace(h.Get("Retry-After"))
	if n, err := strconv.ParseUint(v, 10, 64); err == nil {
		return time.Duration(min(n, uint64(most/time.Second))) * time.Second
	}
	at, err := http.ParseTime(v)
	if err != nil {
		return 0
	}
	if date, err := http.ParseTime(h.Get("Date")); err == nil {
		now = date
	}
	return min(max(at.Sub(now), 0), most)
}

// The texts limits/ recorded in a 403: NetBox and Nautobot answer one both for a token they don't know and for a permission that is
// missing.
var (
	wrongToken = []string{"Invalid v1 token", "Invalid v2 token", "Invalid token"}
	notAllowed = "You do not have permission to perform this action."
)

// permissionOf is the view permission a list needs.
var permissionOf = map[string]string{"/api/dcim/devices/": "dcim.device", "/api/dcim/interfaces/": "dcim.interface",
	"/api/virtualization/virtual-machines/": "virtualization.virtualmachine",
	"/api/virtualization/interfaces/":       "virtualization.vminterface",
	"/api/dcim/locations/":                  "dcim.location", "/api/dcim/location-types/": "dcim.locationtype",
	"/api/ipam/ip-addresses/": "ipam.ipaddress",
	"/api/dcim/sites/":        "dcim.site", "/api/dcim/regions/": "dcim.region", "/api/dcim/site-groups/": "dcim.sitegroup"}

// refusal is a's status as an error. The answer's own text is compared and never shown.
func refusal(method string, u *url.URL, a answer) error {
	text := fmt.Sprintf("%s answered HTTP %d", what(method, u), a.status)
	switch {
	case a.status == http.StatusUnauthorized || a.status == http.StatusForbidden:
		permission := "the permissions the source needs"
		for path, p := range permissionOf {
			if strings.HasSuffix(u.Path, path) {
				permission = "view permission on " + p
			}
		}
		const wrong = "the token is wrong or has expired: check the one token_secret_ref names"
		switch body := string(a.body); {
		case slices.ContainsFunc(wrongToken, func(s string) bool { return strings.Contains(body, s) }):
			text += ": " + wrong
		case strings.Contains(body, notAllowed):
			text += ": the token works, but its user lacks " + permission
		default:
			text += ": " + wrong + ". Or its user lacks " + permission
		}
	case a.status >= 300 && a.status < 400:
		text += ", a redirect, which is not followed: set url to where it points"
	}
	return &statusErr{status: a.status, text: text, denied: a.status == http.StatusForbidden && strings.Contains(string(a.body), notAllowed)}
}

// printable is s, the source's text, as one line of at most maxPrinted
// bytes (printsafe.Line).
func printable(s string) string { return printsafe.Line(s, maxPrinted) }

// cleanError is an error whose text is printable: a TLS error can carry the
// names in a certificate whoever answers the address chose.
type cleanError struct {
	text string
	err  error
}

func (e *cleanError) Error() string { return e.text }
func (e *cleanError) Unwrap() error { return e.err }

// clean is err after what. A *url.Error is unwrapped to its cause: its own
// text quotes the whole URL, a next's query included, and printable's cut
// would land in the cause the operator needs.
func clean(what string, err error) error {
	cause := err
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		cause = ue.Err
	}
	return &cleanError{text: what + ": " + printable(cause.Error()), err: err}
}
