package pivattest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"os"
	"regexp"
	"strings"
	"testing"
)

// shippedRootsPath is the file the server package and the image carry.
const shippedRootsPath = "../../packaging/yubico/yubico-piv-attestation-roots.pem"

// pinnedYubicoRoots is every certificate the shipped file may hold: SHA-256 of
// the DER, lower case hex, to its subject. A change of Yubico's published set
// fails this test until a person compares the new certificates with Yubico's
// description and edits the list.
var pinnedYubicoRoots = map[string]string{
	"63ece914e54dd87915f34033c85af4c0696ba1512f8add66ced738331207b546": "CN=Yubico PIV Root CA Serial 263751",
	"62760c6a6ef91679f454c8902b80fd009825b3f25da90f1fbace2ec6586cd5a8": "CN=Yubico Attestation Root 1",
	"4698a1d3389c3ec60016c216250f1d0439922832d65142327436376dc2942b55": "CN=Yubico Attestation Intermediate A 1",
	"d4cc3f456fdaf4e7812a21aab1dfe9d8e27d24e2fd2d6f21c9940109f0daa754": "CN=Yubico Attestation Intermediate B 1",
	"6de693f05376f5d8ca29069261e1c8626c75d503bd2edbfd75354cad1f722870": "CN=Yubico PIV Attestation A 1",
	"2d55b7998f4e42569d6d8fa382b6dc77d1dacf07358b19701163892922b17052": "CN=Yubico PIV Attestation B 1",
	"0c90b7d184a36edf50a35f9be935f0c5689bfdcfe5bdd073366cafb49061a440": "CN=Yubico PIV Attestation B2 1",
}

// selfSignedYubico names the pinned certificates that are roots. Only these
// are trusted; the others link newer keys to them.
var selfSignedYubico = map[string]bool{
	"CN=Yubico PIV Root CA Serial 263751": true,
	"CN=Yubico Attestation Root 1":        true,
}

type shippedBlock struct {
	hash   string // sha256 of the DER, lower hex
	header string // the "# SHA-256:" comment above the block, no colons, lower
	der    []byte
}

func readShipped(t *testing.T) (raw []byte, blocks []shippedBlock) {
	t.Helper()
	raw, err := os.ReadFile(shippedRootsPath)
	if err != nil {
		t.Fatalf("read shipped roots: %v", err)
	}
	hdr := regexp.MustCompile(`(?m)^# SHA-256: ([0-9A-F:]+)$`)
	rest := raw
	for {
		start := strings.Index(string(rest), "-----BEGIN ")
		if start < 0 {
			break
		}
		before := string(rest[:start])
		var blk *pem.Block
		blk, rest = pem.Decode(rest[start:])
		if blk == nil {
			t.Fatalf("shipped roots hold a PEM block that does not decode")
		}
		sum := sha256.Sum256(blk.Bytes)
		b := shippedBlock{hash: hex.EncodeToString(sum[:]), der: blk.Bytes}
		if m := hdr.FindAllStringSubmatch(before, -1); len(m) > 0 {
			b.header = strings.ToLower(strings.ReplaceAll(m[len(m)-1][1], ":", ""))
		}
		blocks = append(blocks, b)
	}
	return raw, blocks
}

func TestShippedYubicoRootsArePinned(t *testing.T) {
	_, blocks := readShipped(t)
	seen := map[string]bool{}
	for _, b := range blocks {
		if _, ok := pinnedYubicoRoots[b.hash]; !ok {
			t.Errorf("the shipped roots hold a certificate with SHA-256 %s that is not pinned", b.hash)
		}
		seen[b.hash] = true
	}
	for h, subj := range pinnedYubicoRoots {
		if !seen[h] {
			t.Errorf("pinned certificate %s (%s) is not in the shipped roots", h, subj)
		}
	}
	if len(blocks) != len(pinnedYubicoRoots) {
		t.Errorf("shipped roots hold %d certificates, %d are pinned", len(blocks), len(pinnedYubicoRoots))
	}
}

func TestShippedYubicoRootsHeadersMatch(t *testing.T) {
	_, blocks := readShipped(t)
	for _, b := range blocks {
		if b.header != b.hash {
			t.Errorf("a block's comment says SHA-256 %q but the certificate hashes to %s", b.header, b.hash)
		}
	}
}

func TestShippedYubicoRootsParse(t *testing.T) {
	raw, blocks := readShipped(t)
	a, err := ParseAnchors(raw)
	if err != nil {
		t.Fatalf("ParseAnchors: %v", err)
	}
	wantRoots := 0
	for _, subj := range pinnedYubicoRoots {
		if selfSignedYubico[subj] {
			wantRoots++
		}
	}
	if a.NumRoots != wantRoots {
		t.Errorf("NumRoots = %d, want %d self-signed roots", a.NumRoots, wantRoots)
	}
	if got := strings.Count(string(a.PEM), "-----BEGIN CERTIFICATE-----"); got != len(blocks) {
		t.Errorf("Anchors.PEM holds %d certificates, the file holds %d", got, len(blocks))
	}
}
