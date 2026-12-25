package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/blanketfish/port49/internal/agent"
	"github.com/blanketfish/port49/internal/cmdhelp"
	"github.com/blanketfish/port49/internal/userconfig"
)

// logoutCmd is `port49 logout` (spec §13 decision 77, ruling 8): it stops the
// agent that holds the person's session, and deletes the certificate port49
// issued them (and the key, when it is a file), so the next `port49 login`
// asks for a sign-in. It ends no device session and revokes nothing.
func logoutCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("port49 logout", flag.ContinueOnError)
	setHelp(fs, stderr)
	broker := fs.String("broker", "", "The broker whose certificate to delete. Default: the broker the running agent holds, and "+
		"the one in your config file.")
	configFile := fs.String("config", userconfig.Path(), "Your config file. Default: the file $PORT49_CONFIG names, "+
		"or ~/.port49/config.yaml.")
	if err := cmdhelp.Parse(fs, args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		return noWords(fs)
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	ctx, c := context.Background(), agent.NewClient(agent.SocketPath())

	// The agent first: whatever is wrong with the config file, a person who asks to sign out is signed out.
	var brokers []string
	stopped := false
	switch st, err := c.Status(ctx); {
	case err == nil:
		brokers = append(brokers, st.Broker)
		if err := c.Logout(ctx); err != nil {
			if errors.Is(err, agent.ErrAgentTooOld) {
				fmt.Fprintln(stderr, "port49 logout: the running agent is older than this port49 and cannot be told to stop; "+
					"stop it with `kill <agent pid>`, the number `port49 login` printed")
			} else {
				fmt.Fprintln(stderr, "port49 logout:", unprefixed(err))
			}
			return 1
		}
		if !agentGone(ctx, c) {
			fmt.Fprintln(stderr, "port49 logout: the agent was told to stop and is still running; run `port49 logout` again")
			return 1
		}
		stopped = true
	case !errors.Is(err, agent.ErrNoAgent):
		fmt.Fprintln(stderr, "port49 logout:", unprefixed(err))
		return 1
	}

	// Never read the CAs: a config file that names one that is gone must not stop a logout.
	named := set["config"] || os.Getenv(userconfig.EnvConfig) != ""
	f, _, err := userconfig.LoadAll(*configFile, named, userconfig.WithoutCA(), userconfig.WithoutOIDCCA())
	if err != nil {
		if stopped {
			fmt.Fprintln(stderr, "port49 logout: the agent is stopped, but your config file could not be read, so the "+
				"certificate port49 issued you was left, and your next login may need no password:", err)
		} else {
			fmt.Fprintln(stderr, "port49 logout:", err)
		}
		return 2
	}
	if *broker != "" {
		brokers = append(brokers, *broker)
	}
	if f.Broker != "" {
		brokers = append(brokers, f.Broker)
	}

	// A person's own certificate and key are never deleted: only what port49 issued, in its own folder.
	own := f.Method == "x509" || (f.Method == "" && (f.Cert != "" || f.Key != ""))
	removed := false
	if !own {
		seen := map[string]bool{}
		for _, b := range brokers {
			if seen[b] {
				continue
			}
			seen[b] = true
			sf := &sessionFlags{broker: b, issuedKeyStore: f.IssuedKeyStore, issuedKey: f.IssuedKey}
			did, err := removeIssuedFiles(sf)
			if err != nil {
				fmt.Fprintf(stderr, "port49 logout: %v; until it is deleted, `port49 login` may sign you in with no password\n", err)
				return 1
			}
			removed = removed || did
		}
	}
	if stopped || removed {
		fmt.Fprintln(stdout, "port49: signed out")
	} else {
		fmt.Fprintln(stdout, "port49: nobody was signed in")
	}
	return 0
}

// agentGone waits until the agent that was told to sign out has left its socket, so a login that follows
// at once starts a new agent and does not find this one still listening.
func agentGone(ctx context.Context, c *agent.Client) bool {
	for deadline := time.Now().Add(agentShutdownWait + 3*time.Second); time.Now().Before(deadline); {
		if _, err := c.Status(ctx); errors.Is(err, agent.ErrNoAgent) {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

// removeIssuedFiles deletes the certificate a login kept for sf.broker, in every store the config could have
// kept it in (a later login uses a held certificate with no sign-in, in whichever store), and the key when it
// is a file. A key on a token, in a TPM or in the Secure Enclave is never deleted: the certificate alone ends
// the reuse, and the key is the person's hardware. It reports whether a certificate was deleted. A broker
// that is not an https address has none.
func removeIssuedFiles(sf *sessionFlags) (bool, error) {
	if _, _, err := userconfig.IssuedPaths(sf.broker); err != nil {
		return false, nil
	}
	stores := []string{sf.issuedKeyStore}
	if sf.issuedKeyStore == "" || sf.issuedKeyStore == storeAuto {
		stores = []string{storeFile, storeTPM}
		if sf.issuedKey != "" {
			stores = append(stores, storePKCS)
		}
	}
	removed := false
	for _, store := range stores {
		if store == storePKCS && sf.issuedKey == "" {
			continue
		}
		pair, _, err := issuedTarget(store, sf)
		if err != nil {
			continue
		}
		paths := []string{pair.cert}
		if store == storeFile {
			paths = append(paths, pair.key)
		}
		for i, p := range paths {
			switch err := os.Remove(p); {
			case err == nil:
				removed = removed || i == 0
			case errors.Is(err, os.ErrNotExist):
			default:
				return removed, fmt.Errorf("could not delete %s: %w", p, err)
			}
		}
	}
	return removed, nil
}
