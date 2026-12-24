package testpki

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// WriteCompose writes deploy/compose's local/ directory into dir (plan 7f,
// Task 1): etcd's CA, a certificate for each of its three members (no
// extended key usage, so it serves a peer's and a client's side), a client
// certificate per etcd user (root, port49d, port49-broker), the broker's
// lab PKI under broker/ for email and for ComposeOperator and ComposeBob,
// the device key as keys/tacacs_v1, and each component's sealing key as
// secrets/encryption.key and secrets/broker-encryption.key (the names port49d key sealing writes; files,
// never an env file: nothing secret may show in a container's environment).
// Valid 24h, as WriteLab's (WriteComposeValid asks for another time). Nothing it writes protects anything real: a trial and the
// tests use it, never a deployment.
func WriteCompose(dir, email string, now time.Time) error {
	return WriteComposeValid(dir, email, now, labValid)
}

// The shortest and the longest time WriteComposeValid takes.
const (
	MinComposeValid = time.Hour
	MaxComposeValid = 720 * time.Hour
)

// WriteComposeValid is WriteCompose with every certificate, the CAs' included, valid for valid from now (they start
// an hour before now, for clock skew). valid must be between 1h and 720h.
func WriteComposeValid(dir, email string, now time.Time, valid time.Duration) error {
	if valid < MinComposeValid || valid > MaxComposeValid {
		return fmt.Errorf("testpki: the validity %v is outside the allowed range; it must be between 1h and 720h", valid)
	}
	var ms []member
	for _, m := range []string{"etcd-1", "etcd-2", "etcd-3"} {
		ms = append(ms, member{m, []string{m, "localhost"}, Loopback()})
	}
	return writeStack(dir, email, now, ms, nil, valid)
}

// member is one etcd member's certificate: its file name and the names it answers to.
type member struct {
	name string
	dns  []string
	ips  []net.IP
}

// WriteKind is WriteCompose's layout for a cluster (plan 12b, Task 11): the same files, but the
// member certificates are etcd-0 .. etcd-<members-1>, each answering to the DNS names its pod has
// behind the headless Service etcd in namespace: etcd-<i>.etcd.<namespace>.svc and
// etcd-<i>.etcd.<namespace>.svc.cluster.local.
func WriteKind(dir, namespace string, members int, email string, now time.Time) error {
	if members < 1 {
		return fmt.Errorf("testpki: %d etcd members", members)
	}
	if namespace == "" || strings.Contains(namespace, ".") {
		return fmt.Errorf("testpki: %q is not a namespace name", namespace)
	}
	var ms []member
	for i := 0; i < members; i++ {
		n := fmt.Sprintf("etcd-%d", i)
		host := n + ".etcd." + namespace + ".svc"
		ms = append(ms, member{n, []string{host, host + ".cluster.local"}, nil})
	}
	// The broker's Service is <release>-broker in this namespace: any release name answers.
	return writeStack(dir, email, now, ms, []string{"*." + namespace + ".svc", "*." + namespace + ".svc.cluster.local"}, labValid)
}

func writeStack(dir, email string, now time.Time, members []member, brokerDNS []string, valid time.Duration) error {
	for _, d := range []string{dir, filepath.Join(dir, "etcd"), filepath.Join(dir, "keys"), filepath.Join(dir, "secrets")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	if err := writeLab(filepath.Join(dir, "broker"), email, []string{ComposeOperator, ComposeBob}, brokerDNS, nil, now, valid); err != nil {
		return err
	}
	// The trial's one CA signs the people's certificates too: the stack's client CA file is a copy of it.
	if b, err := os.ReadFile(filepath.Join(dir, "broker", LabCA)); err != nil {
		return err
	} else if err := writeFresh(filepath.Join(dir, "broker", "client-ca.pem"), b); err != nil {
		return err
	}
	from, until := now.Add(-time.Hour), now.Add(valid)
	ca, err := NewCA("port49 compose etcd CA", from, until)
	if err != nil {
		return err
	}
	files := map[string][]byte{"etcd/ca.pem": ca.PEM()}
	issue := func(name string, l Leaf) error {
		l.NotBefore, l.NotAfter = from, until
		c, err := ca.Issue(l)
		if err != nil {
			return err
		}
		cert, key, err := PEMs(c)
		if err != nil {
			return err
		}
		files["etcd/"+name+".pem"], files["etcd/"+name+"-key.pem"] = cert, key
		return nil
	}
	for _, m := range members {
		if err := issue(m.name, Leaf{CommonName: m.name, DNSNames: m.dns, IPs: m.ips,
			NoExtKeyUsage: true}); err != nil {
			return err
		}
	}
	for _, u := range []string{"root", "port49d", "port49-broker"} {
		if err := issue(u, Leaf{CommonName: u, Client: true}); err != nil {
			return err
		}
	}
	// port49-inventory's server certificate, of the CA that port49d and the broker trust for it by default.
	names, short := append([]string{"port49-inventory", "localhost"}, brokerDNS...), []string(nil)
	for _, n := range names {
		if !strings.HasSuffix(n, ".cluster.local") {
			short = append(short, n)
		}
	}
	if err := issue("port49-inventory", Leaf{CommonName: "port49-inventory", DNSNames: short, IPs: Loopback()}); err != nil {
		return err
	}
	if len(short) < len(names) {
		// In a cluster, the one that replaces it after a leak has a name that the first one hasn't.
		if err := issue("port49-inventory-new", Leaf{CommonName: "port49-inventory", DNSNames: names, IPs: Loopback()}); err != nil {
			return err
		}
	}
	tacacs, err := secret(32)
	if err != nil {
		return err
	}
	enc, err := secret(32) // encryption keys are 32 bytes (config.key32)
	if err != nil {
		return err
	}
	files["keys/tacacs_v1"] = []byte(tacacs)
	files["secrets/encryption.key"], files["secrets/broker-encryption.key"] = []byte(enc), []byte(enc)
	for name, body := range files {
		if err := writeFresh(filepath.Join(dir, name), body); err != nil {
			return fmt.Errorf("testpki: %s: %w", name, err)
		}
	}
	return nil
}

// The two people besides the trial's own client whom WriteCompose cuts a
// client certificate for: the admin operator (policy: api revoke_others) and
// bob, whom the admin cells revoke and mint for (LabClientFiles names them).
const (
	ComposeOperator = "operator@example.com"
	ComposeBob      = "bob@example.com"
)

// RandomSecret is n random characters from [A-Za-z0-9], n bytes long: a
// fresh key for a test to write as a file.
func RandomSecret(n int) (string, error) { return secret(n) }

// secret is n random characters from [A-Za-z0-9], n bytes long.
func secret(n int) (string, error) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	out := make([]byte, n)
	for i := range out {
		v, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			return "", err
		}
		out[i] = alphabet[v.Int64()]
	}
	return string(out), nil
}
