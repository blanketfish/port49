package port49d

import (
	"crypto/ed25519"
	"crypto/rand"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/blanketfish/port49/internal/cmdhelp"
	"github.com/blanketfish/port49/internal/edkey"
)

// inventoryKeySyncDir makes the two new names in dir durable. A test swaps it to fail.
var inventoryKeySyncDir = func(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// inventory is `port49d key inventory --dir DIR`: the inventory service's
// signing key pair (spec §13, decisions 30 and 62). signing.key goes to the
// service alone, signing.pub to every port49d's inventory.service.verify_key_files.
// Neither file is ever overwritten: a new key beside a daemon still holding
// the old public half would strand it on the bundle in force.
func (k keyRun) inventory(args []string) int {
	flags := flag.NewFlagSet("port49d key inventory", flag.ContinueOnError)
	setHelp(flags, k.err)
	dir := flags.String("dir", "", "The directory to write signing.key and signing.pub to. It must exist.")
	if !parseAll(flags, args) {
		return 2
	}
	if *dir == "" {
		return cmdhelp.Wrong(flags, "it needs --dir")
	}
	// Refuse before writing either, so a refusal never leaves one new file
	// beside an old one (conflict scan F14).
	for _, name := range []string{"signing.key", "signing.pub"} {
		if _, err := os.Lstat(filepath.Join(*dir, name)); err == nil {
			fmt.Fprintf(k.err, "port49d key inventory: %s already exists; a new key is written beside no old one\n",
				filepath.Join(*dir, name))
			return 1
		}
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fmt.Fprintln(k.err, "port49d key inventory:", err)
		return 1
	}
	privPEM, pubPEM, err := edkey.EncodeEd25519(priv)
	if err != nil {
		fmt.Fprintln(k.err, "port49d key inventory:", err)
		return 1
	}
	var written []string
	undo := func() {
		for _, w := range written {
			os.Remove(w)
		}
	}
	for _, f := range []struct {
		name string
		body []byte
		mode os.FileMode
	}{{"signing.key", privPEM, 0o600}, {"signing.pub", pubPEM, 0o644}} {
		path := filepath.Join(*dir, f.name)
		// O_EXCL still: a file that appeared since the check is not overwritten.
		out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, f.mode)
		if err != nil {
			undo()
			fmt.Fprintln(k.err, "port49d key inventory:", err)
			return 1
		}
		written = append(written, path)
		// The mode exactly, whatever the umask: signing.pub is meant to be
		// copied out, signing.key read by its owner alone.
		werr := out.Chmod(f.mode)
		if werr == nil {
			_, werr = out.Write(f.body)
		}
		if werr == nil {
			werr = out.Sync()
		}
		if cerr := out.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			undo() // the first file is removed if the second fails
			fmt.Fprintln(k.err, "port49d key inventory:", werr)
			return 1
		}
	}
	// The directory too, so a crash after the success line cannot lose
	// either name.
	if err := inventoryKeySyncDir(*dir); err != nil {
		undo()
		fmt.Fprintln(k.err, "port49d key inventory:", err)
		return 1
	}
	fmt.Fprintf(k.out, "port49d key inventory: wrote %s (0600: port49-inventory's signing_key_file) and %s "+
		"(every port49d's inventory.service.verify_key_files); key_id %s\n", filepath.Join(*dir, "signing.key"),
		filepath.Join(*dir, "signing.pub"), edkey.Ed25519KeyID(priv.Public().(ed25519.PublicKey)))
	return 0
}
