package port49d

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"time"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/issuer"
	"github.com/blanketfish/port49/internal/keyfile"
)

// issuerDir is where cfg's broker reads its issuing CA, and whether something else puts it there
// (broker.issuing_ca_dir, such as a mounted Kubernetes Secret).
func issuerDir(cfg config.Config) (dir string, provided bool) {
	if cfg.Broker != nil && cfg.Broker.IssuingCADir != "" {
		return cfg.Broker.IssuingCADir, true
	}
	return brokerStateDir(cfg), false
}

// issuerSource is where a broker's issuing CA is read from, for the words of a refusal.
type issuerSource struct {
	dir      string
	provided bool // broker.issuing_ca_dir: something else puts the files there
}

// sourceOf is issuerDir as an issuerSource.
func sourceOf(cfg config.Config) issuerSource {
	dir, provided := issuerDir(cfg)
	return issuerSource{dir: dir, provided: provided}
}

// refuseUnusableCA is the refusal to start of a broker whose CA is given by something else and can't be
// used: a certificate or key that is missing, unreadable, or not a pair. Otherwise a Secret that someone
// emptied would spread through a rolling restart, each broker coming up without a CA. A CA that has
// expired, or is not valid yet, still starts, so that it can be replaced. In broker.state_dir a broken CA
// starts the broker and issues nothing, as it always did. nil l is a broker with no issuance.
func refuseUnusableCA(l *loadedIssuer, where issuerSource) error {
	if l == nil || !where.provided || l.ca.Unavailable == nil || l.ca.NotValidNow {
		return nil
	}
	return fmt.Errorf("issuance: the issuing CA in broker.issuing_ca_dir (%s) can't be used: %v. If that CA did not leak, put the right files back "+
		"where that folder comes from, or restore them from a backup: the broker then starts by itself. If it leaked, or you are not sure, put back nothing of it: make a new one with port49d key issuing-ca new and forget the old one (https://blanketfish.github.io/port49/latest/operate/keys/issuing-ca/#if-the-ca-is-lost). Brokers that still run go on with "+
		"the CA they read, so don't restart those", where.dir, l.ca.Unavailable)
}

// afterIssuerRead is called after each read of the folder's five files, with the round: a test
// changes the folder there, as the kubelet does between two of the broker's reads.
var afterIssuerRead = func(round int) {}

// issuerReadRounds and issuerReadPause bound the wait for a folder that is changing.
const (
	issuerReadRounds = 5
	issuerReadPause  = 50 * time.Millisecond
)

// providedIssuerFiles reads the CA's files in dir, which port49 doesn't write (a mounted Secret),
// under the secret-file rule. All five come from one moment: the kubelet replaces a Secret's files at
// once, but they are read one by one, so they are read twice, and again until two reads agree.
func providedIssuerFiles(dir string) issuer.Files {
	names := []string{issuer.CertFile, issuer.KeyFile, issuer.NextCertFile, issuer.NextKeyFile, issuer.PreviousCertFile}
	type one struct {
		b   []byte
		err error
	}
	read := func() map[string]one {
		m := make(map[string]one, len(names))
		for _, n := range names {
			b, err := keyfile.ReadSecret(filepath.Join(dir, n))
			if errors.Is(err, fs.ErrNotExist) {
				b, err = nil, nil // no file
			}
			m[n] = one{b, err}
		}
		return m
	}
	same := func(a, b map[string]one) bool {
		for _, n := range names {
			if !bytes.Equal(a[n].b, b[n].b) || (a[n].err == nil) != (b[n].err == nil) ||
				(a[n].err != nil && a[n].err.Error() != b[n].err.Error()) {
				return false
			}
		}
		return true
	}
	cur := read()
	for round := 0; round < issuerReadRounds; round++ {
		afterIssuerRead(round)
		again := read()
		agreed := same(cur, again)
		cur = again
		if agreed {
			break
		}
		time.Sleep(issuerReadPause)
	}
	get := func(name string) ([]byte, error) { return cur[name].b, cur[name].err }
	return issuer.Files{Cert: get, Key: get}
}
