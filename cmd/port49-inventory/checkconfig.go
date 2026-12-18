package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/broker"
	"github.com/blanketfish/port49/internal/cmdhelp"
	"github.com/blanketfish/port49/internal/fence"
	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/keyfile"
)

// checkConfigCommand is `port49-inventory check-config`, with the words and exit codes of port49d's: every check a start makes
// without the network, with no secret read and nothing written.
func checkConfigCommand(args []string) int {
	const name = "port49-inventory check-config"
	fs := flag.NewFlagSet("port49-inventory check-config", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { helpFor(name).Print(os.Stderr, fs) }
	cfgPath := fs.String("config", "/etc/port49-inventory/port49-inventory.yaml", "The config file to check.")
	asRoot := fs.Bool("as-root", false, "Allow this to run as root. Use it only if port49-inventory itself runs as root: root can "+
		"open files that another user can't.")
	if err := cmdhelp.Parse(fs, args); errors.Is(err, flag.ErrHelp) {
		return 0
	} else if err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		return cmdhelp.Wrong(fs, "%s", cmdhelp.Extra(fs, 0))
	}
	if fence.Geteuid() == 0 && !*asRoot {
		fmt.Fprintf(os.Stderr, "%s: you are running this as root. The check tests whether the user running it may use each file, so as "+
			"root its answers would be wrong for the service. Run it as the service's user, e.g. sudo -u port49-inventory %s --config %s, "+
			"or pass --as-root if your port49-inventory runs as root\n", name, name, *cfgPath)
		return 1
	}
	if checkConfig(*cfgPath, os.Stdout) > 0 {
		return 1
	}
	return 0
}

// checkConfig writes what is wrong with the config at path, and the total, and returns the number of refusals.
func checkConfig(path string, out io.Writer) int {
	cfg, unread, err := inventory.LoadChecking(path)
	var refusals []error
	var warnings, not []string
	if err != nil {
		refusals = append(refusals, err)
	} else {
		refusals, warnings = checkFiles(cfg)
		for _, key := range unread {
			not = append(not, "an env: reference; the service reads it from its own environment, which this shell can't see): "+key)
		}
		not = append(not, "reads a private key): whether each key and its certificate match, and whether the saved inventory in state_dir was "+
			"signed with this signing key",
			"needs the network): reading the sources, and whether the addresses to listen on are free")
		if cfg.MirrorDir != "" {
			not = append(not, "can hang on a mount): mirror_dir "+cfg.MirrorDir)
		}
	}
	const bin = "port49-inventory"
	for _, err := range refusals {
		fmt.Fprintf(out, "%s: %s\n", bin, strings.TrimPrefix(err.Error(), prefix))
	}
	for _, w := range warnings {
		fmt.Fprintf(out, "%s check-config: warning: %s\n", bin, w)
	}
	for _, l := range not {
		fmt.Fprintf(out, "%s check-config: not checked (%s\n", bin, l)
	}
	total, verdict := count(len(refusals), "refusal"), "the offline checks pass"
	if len(warnings) > 0 {
		total += ", " + count(len(warnings), "warning")
		verdict = "a start would go on: read each warning above"
	}
	if len(refusals) > 0 {
		verdict = "a start would fail: fix each refusal above"
	}
	fmt.Fprintf(out, "%s check-config: %s, %d not checked; %s\n", bin, total, len(not), verdict)
	return len(refusals)
}

func count(n int, word string) string {
	if n != 1 {
		word += "s"
	}
	return fmt.Sprintf("%d %s", n, word)
}

// checkFiles is the start's checks of every file and directory cfg names.
func checkFiles(cfg inventory.Config) (refusals []error, warnings []string) {
	refuse := func(err error) {
		if err != nil {
			refusals = append(refusals, err)
		}
	}
	if _, err := keyfile.CheckSecret(cfg.SigningKeyFile); err != nil {
		refuse(fmt.Errorf("signing_key_file %s: %w", cfg.SigningKeyFile, err))
	}
	pair := func(key, certFile, keyFile string) {
		leaf, err := keyfile.CheckX509KeyPair(certFile, keyFile)
		switch {
		case err != nil:
			refuse(fmt.Errorf("%scert_file %s, %skey_file %s: %w", key, certFile, key, keyFile, err))
		case time.Now().After(leaf.NotAfter):
			warnings = append(warnings, fmt.Sprintf("the certificate in %scert_file %s expired on %s, so clients will refuse the service. "+
				"Replace it", key, certFile, leaf.NotAfter.UTC().Format(time.DateOnly)))
		}
	}
	pair("tls_", cfg.TLSCertFile, cfg.TLSKeyFile)
	if cfg.WebhookTLSCertFile != "" {
		pair("webhook_tls_", cfg.WebhookTLSCertFile, cfg.WebhookTLSKeyFile)
	}
	_, err := broker.ReadInventoryCAs(cfg.ClientCAFile, cfg.SyncerCAFile)
	refuse(err)
	_, err = fence.ReadVerifyKeys("verify_key_files", cfg.VerifyKeyFiles)
	refuse(err)
	sources, err := newSources(cfg.Sync, io.Discard)
	refuse(err)
	// The devices of the sources that are files, so that the policy is checked against what can be known here.
	var inv admission.Inventory
	for i, s := range sources {
		if f, ok := s.(inventory.FileSource); ok {
			got, err := f.Fetch(context.Background())
			if err != nil {
				// The service starts without it and says so at each sync.
				warnings = append(warnings, fmt.Sprintf("sync[%d] (%s): %s", i, f.SourceName, err))
			}
			inv.Devices = append(inv.Devices, got.Devices...)
		}
	}
	if err := inventory.CheckPolicy(cfg.PolicyFile, inv); err != nil {
		warnings = append(warnings, fmt.Sprintf("policy_file %s: %s. The service starts, and publishes nothing new until this is fixed", cfg.PolicyFile, err))
	}
	w, err := checkStateDir(cfg.StateDir)
	refuse(err)
	if w != "" {
		warnings = append(warnings, w)
	}
	return refusals, warnings
}

// checkStateDir is whether the service can write its state_dir, or make it, and, as a warning, whether it would make its local
// socket there.
func checkStateDir(dir string) (warning string, err error) {
	may := func(path string) error {
		if err := unix.Faccessat(unix.AT_FDCWD, path, unix.W_OK|unix.X_OK, unix.AT_EACCESS); err != nil {
			return fmt.Errorf("state_dir %s: user %d can't write to %s: %w. The service keeps its inventory there. As root, give the "+
				"directory to the user port49-inventory runs as, with mode 0700", dir, fence.Geteuid(), path, err)
		}
		return nil
	}
	const noSocket = ". Until you change it, `port49-inventory sync` won't work on this host"
	switch fi, err := os.Lstat(dir); {
	case errors.Is(err, fs.ErrNotExist):
		parent := filepath.Dir(dir)
		for parent != "/" {
			if _, err := os.Stat(parent); !errors.Is(err, fs.ErrNotExist) {
				break
			}
			parent = filepath.Dir(parent)
		}
		return "", may(parent) // the start makes it, with mode 0700
	case err != nil:
		return "", fmt.Errorf("state_dir %s: %w", dir, err)
	case fi.Mode().Type() == fs.ModeSymlink:
		return fmt.Sprintf("state_dir %s is a symbolic link. Set it to the directory itself"+noSocket, dir), may(dir)
	case !fi.IsDir():
		return "", fmt.Errorf("state_dir %s is not a directory", dir)
	case fi.Mode().Perm() != 0o700:
		return fmt.Sprintf("state_dir %s has mode %04o. Set it to 0700"+noSocket, dir, fi.Mode().Perm()), may(dir)
	}
	return "", may(dir)
}
