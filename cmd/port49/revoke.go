package main

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"strings"

	"github.com/blanketfish/port49/internal/agent"
	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/cmdhelp"
	"github.com/blanketfish/port49/internal/printsafe"
)

// maxCertFile bounds the --cert file read: a certificate is a few KiB, and
// a mistyped path (/dev/zero, a log) must not hang or exhaust the client.
const maxCertFile = 1 << 20

// revokeCmd is `port49 revoke` (spec §5.1.4, §5.1.6, §12): it asks the broker,
// through your agent and under your api: rights, to revoke or lift a principal,
// a certificate or a key, or to list the revocations in force. Every write but
// --mine needs a press of your security key, bound to that one request.
func revokeCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("port49 revoke", flag.ContinueOnError)
	setHelp(fs, stderr)
	principal := fs.String("principal", "", "Lock out this person or workload everywhere, until someone undoes it. Your own "+
		"is not locked. Name them as the log does, such as user:alice@example.com.")
	certFile := fs.String("cert", "", "Lock out the one certificate in this file, PEM or DER, until someone undoes it. Its "+
		"owner's other certificates keep working.")
	issuer := fs.String("cert-issuer", "", "The same without the file: the certificate's issuer, spelled as in the log, "+
		"such as \"CN=Example CA,O=Example\". Needs --cert-serial.")
	serial := fs.String("cert-serial", "", "With --cert-issuer: the certificate's serial number, in hex.")
	lift := fs.Bool("undo", false, "Undo a revocation of a --principal or a certificate. Sessions it ended stay ended until "+
		"the person logs in to the device again. With several regions: where no port49-broker ran while the "+
		"revocation stood, the person's old sessions work again after the undo. End them with --device and --username.")
	unknownKind := fs.String("unknown-kind", "", "With --undo and --unknown-key: remove an entry that --list shows as unknown kind, "+
		"named as --list prints it.")
	unknownKey := fs.String("unknown-key", "", "With --undo and --unknown-kind: the entry's key, as --list prints it.")
	list := fs.Bool("list", false, "List the revocations in force. Only --principal and certificate revocations are on it.")
	mine := fs.Bool("mine", false, "End all your own sessions and delete your unused tokens. Add --device and --username "+
		"to end just one. Your next login to a device also lets back in any session still open there under your user "+
		"name. If someone else used your token, close their session on the device first. With several regions, it reaches "+
		"only the region of the broker you are logged in to: log in to the others and run it again there.")
	device := fs.String("device", "", "End one session: the device, by its name in the inventory. Needs --username. If the "+
		"session is still open on the device, its owner's next login there lets it back in. With several regions, it "+
		"reaches only the region of the broker you are logged in to.")
	username := fs.String("username", "", "With --device: the user name on the device.")
	sid := fs.String("sid", "", "End what one sign-in at the identity provider started: its session ID (sid), from the "+
		"log. Needs --sid-issuer.")
	sidIssuer := fs.String("sid-issuer", "", "With --sid: the identity provider's issuer URL, as the log names it.")
	yes := fs.Bool("yes", false, "With --principal: don't ask before revoking. It asks only at a terminal.")
	if err := cmdhelp.Parse(fs, args); err != nil {
		return 2
	}
	const which = "say what to revoke: --principal, --cert, --device with --username, or --sid. --mine ends your own " +
		"sessions"
	if fs.NArg() != 0 {
		who := fs.Arg(0)
		switch {
		case *principal != "" || *certFile != "" || *issuer != "" || *serial != "" || *device != "" || *username != "" ||
			*sid != "" || *sidIssuer != "" || *list || *mine:
			return noWords(fs)
		case strings.HasPrefix(who, "user:") || strings.HasPrefix(who, "spiffe://") ||
			strings.HasPrefix(who, "system:serviceaccount:"):
			return cmdhelp.Wrong(fs, "put --principal before %q", printsafe.Line(who, 200))
		}
		return cmdhelp.Wrong(fs, which)
	}
	byCert := *certFile != "" || *issuer != "" || *serial != ""
	byKey := *device != "" || *username != ""
	bySid := *sid != "" || *sidIssuer != ""
	switch {
	case *yes && (*principal == "" || *lift || *list || *mine):
		return cmdhelp.Wrong(fs, "--yes goes with --principal, the one form that asks")
	case bySid && (*sid == "" || *sidIssuer == ""):
		return cmdhelp.Wrong(fs, "a session is named by --sid and --sid-issuer, both")
	case bySid && (*principal != "" || byCert || byKey || *lift || *mine || *list):
		return cmdhelp.Wrong(fs, "--sid names one session; it takes no principal, certificate, key, --undo, --list or "+
			"--mine")
	case *list && (*principal != "" || byCert || byKey || *lift || *mine):
		return cmdhelp.Wrong(fs, "--list takes no principal, certificate, key, --undo or --mine")
	case *mine && (*principal != "" || byCert || *lift):
		return cmdhelp.Wrong(fs, "--mine names yourself (with --device and --username, your own session there); use "+
			"--principal, --cert, or --device and --username alone for another")
	case byKey && (*device == "") != (*username == ""):
		return cmdhelp.Wrong(fs, "--device and --username go together")
	case *certFile != "" && (*issuer != "" || *serial != ""):
		return cmdhelp.Wrong(fs, "--cert, or --cert-issuer and --cert-serial; not both")
	case byCert && *certFile == "" && (*issuer == "" || *serial == ""):
		return cmdhelp.Wrong(fs, "a certificate is named by --cert-issuer and --cert-serial, both")
	case (*unknownKind != "" || *unknownKey != "") && (!*lift || *principal != "" || byCert || byKey || bySid || *mine || *list):
		return cmdhelp.Wrong(fs, "--unknown-kind and --unknown-key go with --undo alone: they name an entry that --list shows as unknown kind")
	case (*unknownKind == "") != (*unknownKey == ""):
		return cmdhelp.Wrong(fs, "an entry of an unknown kind is named by --unknown-kind and --unknown-key, both, as --list prints them")
	case byKey && *lift:
		return cmdhelp.Wrong(fs, "--undo names a principal or a certificate; a key (a session) has no mark to undo")
	}
	if *mine {
		return revokeMine(api.RevokeRequest{Mine: true, Device: *device, Username: *username}, stdout, stderr)
	}
	if *list {
		return revokeList(stdout, stderr)
	}
	forms := 0
	for _, set := range []bool{*principal != "", byCert, byKey, bySid, *unknownKind != ""} {
		if set {
			forms++
		}
	}
	if forms == 0 && *lift {
		return cmdhelp.Wrong(fs, "say which revocation to undo: --principal, --cert, or --unknown-kind with --unknown-key")
	}
	if forms == 0 {
		return cmdhelp.Wrong(fs, which)
	}
	if forms > 1 {
		return cmdhelp.Wrong(fs, "revoke one thing at a time: --principal, a certificate, or --device with --username")
	}
	var rev api.RevokeRequest
	switch {
	case bySid:
		rev = api.RevokeRequest{Sid: *sid, Issuer: *sidIssuer}
	case byKey:
		rev = api.RevokeRequest{Device: *device, Username: *username}
	case byCert:
		rev = api.RevokeRequest{CertIssuer: *issuer, CertSerial: *serial}
		if *certFile != "" {
			c, err := readCertificate(*certFile)
			if err != nil {
				fmt.Fprintln(stderr, "port49 revoke:", err)
				return 1
			}
			// The serial goes as explicit hex, 0x after any sign: one of digits
			// alone (sequential CAs issue 10, 11, …) is otherwise taken for a
			// decimal copied by hand, and the report advises against a correct
			// revocation (final review I1).
			rev.CertIssuer, rev.CertSerial = c.Issuer.String(), hexSerial(c.SerialNumber)
			// The broker's report names the issuer and serial, not whose
			// certificate it is; this says, before anything is sent. Quoted as
			// the broker quotes an issuer: a hostile certificate's names must
			// not reach the terminal as escape sequences.
			fmt.Fprintf(stderr, "port49 revoke: %s: subject %q, issuer %q, serial %s\n", *certFile, c.Subject.String(),
				rev.CertIssuer, rev.CertSerial)
		}
	default:
		rev = api.RevokeRequest{Principal: *principal}
	}
	if *lift {
		l := api.LiftRequest{Principal: rev.Principal, CertIssuer: rev.CertIssuer, CertSerial: rev.CertSerial,
			UnknownKind: *unknownKind, UnknownKey: *unknownKey}
		return revokeAdmin("undo", "/v1/revocations/lift", l, stdout, stderr)
	}
	if *principal != "" && !*yes && confirmTTY() && !confirmRevoke(*principal, stderr) {
		fmt.Fprintln(stderr, "port49 revoke: nothing was revoked")
		return 1
	}
	return revokeAdmin("revocation", "/v1/tokens/revoke", rev, stdout, stderr)
}

// revokeAdmin makes one revoke or lift call through the agent and prints its
// answer; what is the word an unanswered call is named by.
func revokeAdmin(what, path string, in any, stdout, stderr io.Writer) int {
	body, err := json.Marshal(in)
	if err != nil {
		fmt.Fprintln(stderr, "port49 revoke:", err)
		return 1
	}
	resp, code := adminCall("port49 revoke", agent.AdminRequest{Method: http.MethodPost, Path: path, Body: body},
		fmt.Sprintf("the %s may be in force: check `port49 revoke --list` and the broker's decision log (event "+
			"revoke) before trying again", what), stderr)
	if code != 0 {
		return code
	}
	if path == "/v1/revocations/lift" {
		return printAdminResult("port49 revoke", resp, stdout, stderr)
	}
	var rep api.RevokeResponse
	if json.Unmarshal(resp.Body, &rep) != nil || rep.By == "" {
		fmt.Fprintln(stderr, "port49 revoke: the broker's answer named no revocation; it may be in force: check "+
			"`port49 revoke --list` and the broker's decision log before trying again")
		return 1
	}
	printRevokeReport(rep, stdout)
	if rep.Incomplete != "" || (rep.Saved != nil && !*rep.Saved) {
		return 3
	}
	return 0
}

// revokeList prints the revocations in force: a read under revoke_others or
// undo_revocations, with no touch.
func revokeList(stdout, stderr io.Writer) int {
	resp, code := adminCall("port49 revoke", agent.AdminRequest{Method: http.MethodGet, Path: "/v1/revocations"}, "", stderr)
	if code != 0 {
		return code
	}
	var list api.RevocationList
	if json.Unmarshal(resp.Body, &list) != nil {
		fmt.Fprintln(stderr, "port49 revoke: the broker's answer is not a revocation list; run it again, and look at "+
			"the broker's log if it does it again")
		return 1
	}
	fmt.Fprintln(stdout, safeText(list.Text))
	fmt.Fprintln(stderr, "port49 revoke: a self or key revocation (--mine, or --device and --username) leaves no mark "+
		"and is not listed: the broker's decision log names each (event revoke, revocation.by self or key)")
	return 0
}

// revokeMine ends the caller's own sessions through the agent: no mark, no
// touch (spec §5.1.4). It exits as port49 revoke does: 0 done, 1 refused or
// unreachable, 3 incomplete.
func revokeMine(req api.RevokeRequest, stdout, stderr io.Writer) int {
	rep, err := agent.NewClient(agent.SocketPath()).Revoke(context.Background(), req)
	var refused *agent.APIError
	switch {
	case errors.Is(err, agent.ErrNoAgent):
		fmt.Fprintln(stderr, "port49 revoke: no agent is running for you; run 'port49 login', then run this again")
		return 1
	case errors.As(err, &refused):
		fmt.Fprintf(stderr, "port49 revoke: refused: %s: %s\n", safeLine(refused.Code), safeLine(refused.Detail))
		return 1
	case err != nil:
		// A 503 (revocation_busy among them) carries its code, detail and
		// retry hint in the APIError's text; ErrAgentTooOld says to log in
		// again; a RevokedError says why the session ended.
		fmt.Fprintln(stderr, "port49 revoke:", safeLine(unprefixed(err)))
		return 1
	}
	printRevokeReport(rep, stdout)
	if rep.Incomplete != "" || (rep.Saved != nil && !*rep.Saved) {
		return 3
	}
	return 0
}

// printRevokeReport prints what the broker says it reached.
func printRevokeReport(rep api.RevokeResponse, stdout io.Writer) {
	if rep.By != "self" && rep.Principal != "" {
		// Whom the broker revoked, by the policy's subject, so a misspelt
		// colleague is seen at once (pre-flight M11).
		subject := "no subject in the policy in force names it"
		if rep.Subject != "" {
			subject = "subject " + safeLine(rep.Subject)
		}
		fmt.Fprintf(stdout, "target: %s (%s)\n", safeLine(rep.Principal), subject)
	}
	fmt.Fprintln(stdout, safeText(rep.Text))
}

// confirmIn and confirmTTY are where port49 revoke --principal asks before it
// puts a standing mark on someone from a laptop (pre-flight M11): the
// terminal, and only when stdin is one. Swapped in tests.
var (
	confirmIn  io.Reader = os.Stdin
	confirmTTY           = func() bool { return isTerminal(os.Stdin) }
)

// confirmRevoke asks whether to revoke principal, on stderr, and reads one
// line: y or yes goes on, anything else, an empty line or EOF included,
// does not.
func confirmRevoke(principal string, stderr io.Writer) bool {
	fmt.Fprintf(stderr, "revoke %s everywhere? It is a standing mark: every mint by it is refused until it is "+
		"undone with port49 revoke --undo. [y/N] ", principal)
	line, _ := bufio.NewReader(confirmIn).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true
	}
	return false
}

// hexSerial is a serial as the broker reads it, hex with a 0x prefix and
// any minus sign kept in front (Go 1.22 still parses a negative serial).
func hexSerial(n *big.Int) string {
	s := n.Text(16)
	if strings.HasPrefix(s, "-") {
		return "-0x" + s[1:]
	}
	return "0x" + s
}

// readCertificate is the one certificate in a file, PEM or DER. A
// certificate is public; it is read as a plain file. A file that holds a
// private key is refused whole: the key has no business here, and an
// operator who pointed at it should know. A file of more than one
// certificate is refused too: a chain or a bundle in the wrong order would
// revoke the CA's serial and say it did. Nothing of a block is ever printed.
func readCertificate(path string) (*x509.Certificate, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxCertFile+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxCertFile {
		return nil, fmt.Errorf("%s is larger than 1 MiB; a certificate is a few KiB", path)
	}
	var certs [][]byte
	blocks := 0
	for rest := raw; ; {
		var blk *pem.Block
		if blk, rest = pem.Decode(rest); blk == nil {
			break
		}
		blocks++
		if strings.Contains(blk.Type, "PRIVATE KEY") {
			return nil, errors.New(path + " holds a private key; give the certificate alone")
		}
		if blk.Type == "CERTIFICATE" {
			certs = append(certs, blk.Bytes)
		}
	}
	if blocks == 0 {
		// Not PEM: DER, one certificate, or a key in DER.
		if derPrivateKey(raw) {
			return nil, errors.New(path + " holds a private key; give the certificate alone")
		}
		certs = [][]byte{raw}
	}
	switch len(certs) {
	case 0:
		return nil, errors.New(path + " holds no certificate")
	case 1:
	default:
		return nil, fmt.Errorf("%s holds %d certificates; give the leaf alone", path, len(certs))
	}
	c, err := x509.ParseCertificate(certs[0])
	if err != nil {
		if blocks == 0 {
			return nil, errors.New(path + " holds no certificate, PEM or DER")
		}
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// derPrivateKey is whether raw parses as a private key in DER.
func derPrivateKey(raw []byte) bool {
	if _, err := x509.ParsePKCS8PrivateKey(raw); err == nil {
		return true
	}
	if _, err := x509.ParsePKCS1PrivateKey(raw); err == nil {
		return true
	}
	_, err := x509.ParseECPrivateKey(raw)
	return err == nil
}
