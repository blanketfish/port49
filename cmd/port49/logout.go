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
	// "Nobody was signed in" is said only when nothing listens at the socket. The agent answers /logout from
	// what it already knows (never by asking its key, which may be held for a touch in another window), and
	// says its broker and its key, so the certificate to delete is the one it used.
	var brokers, keyRefs []string
	stopped, brokerUnknown := false, false
	listening, pid, err := c.Presence()
	if err != nil {
		fmt.Fprintln(stderr, "port49 logout:", unprefixed(err))
		return 1
	}
	if pid == os.Getpid() {
		pid = 0 // never this process, whatever listens in it (a test's agent)
	}
	if listening {
		lctx, cancel := context.WithTimeout(ctx, agentAnswerWait)
		info, err := c.Logout(lctx)
		cancel()
		switch {
		case errors.Is(err, agent.ErrAgentTooOld):
			fmt.Fprintln(stderr, "port49 logout: the running agent is older than this port49 and cannot be told to stop; "+
				"end it with `kill "+pidWords(pid)+"`, then run `port49 logout` again")
			return 1
		case err != nil:
			// It took the connection and did not answer: stopped, or stuck. Not "no agent", and its broker is not known.
			if !endSilentAgent(c, pid, stderr) {
				return 1
			}
			brokerUnknown = true
		default:
			if info.Broker != "" {
				brokers = append(brokers, info.Broker)
			} else {
				brokerUnknown = true // an agent that answered no broker
			}
			if info.KeyRef != "" {
				keyRefs = append(keyRefs, info.KeyRef)
			}
			if !agentGone(c, pid) {
				fmt.Fprintln(stderr, "port49 logout: the agent was told to stop and is still running; run `port49 logout` again")
				return 1
			}
		}
		stopped = true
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

	// Only what port49 issued is deleted, in its own folder, whatever the config or the flags name as the
	// person's own certificate: those files are never touched. The key the agent held is tried too, since the
	// login may have used another config than this one.
	removed := false
	seen := map[string]bool{}
	for _, b := range brokers {
		for _, ref := range append([]string{f.IssuedKey}, keyRefs...) {
			if seen[b+"\x00"+ref] {
				continue
			}
			seen[b+"\x00"+ref] = true
			sf := &sessionFlags{broker: b, issuedKeyStore: f.IssuedKeyStore, issuedKey: ref}
			did, err := removeIssuedFiles(sf)
			if err != nil {
				fmt.Fprintf(stderr, "port49 logout: %v; until it is deleted, `port49 login` may sign you in with no password\n", err)
				return 1
			}
			removed = removed || did
		}
	}
	if brokerUnknown && *broker == "" {
		fmt.Fprintln(stderr, "port49 logout: your agent is stopped, but it never said which broker you were signed in to, so a "+
			"certificate port49 issued you may be left, and your next `port49 login` may need no password. Run "+
			"`port49 logout --broker URL` with the broker you logged in to, and `--config FILE`, if you logged in with one")
		return 1
	}
	if stopped || removed {
		fmt.Fprintln(stdout, "port49: signed out")
	} else {
		fmt.Fprintln(stdout, "port49: nobody was signed in")
	}
	return 0
}

// agentAnswerWait is how long logout waits for an agent that holds the socket to answer: longer than a touch
// (15 s), for an agent that was started before /logout answered without waiting for its key.
var agentAnswerWait = 20 * time.Second

func pidWords(pid int) string {
	if pid > 0 {
		return fmt.Sprint(pid)
	}
	return "<the agent's process id>"
}

// endSilentAgent handles an agent that holds its socket and does not answer. It ends it only when it can prove the
// process at the socket is this user's port49 agent (endProcessAt), and says what is known and how to end it when it
// cannot. True is an agent that is gone.
func endSilentAgent(c *agent.Client, pid int, stderr io.Writer) bool {
	if pid <= 0 {
		fmt.Fprintln(stderr, "port49 logout: your agent holds its socket and does not answer, so nobody was signed out, and "+
			"this system cannot say which process it is. Find it with `ps -u $USER` (its command is `port49 agent`), end it with "+
			"`kill`, then run `port49 logout` again")
		return false
	}
	if err := endProcessAt(c, pid); err != nil {
		fmt.Fprintf(stderr, "port49 logout: the process at your agent's socket (process %d) does not answer, and it is not shown to be a "+
			"port49 agent (%v), so it was left running. If it is your agent, end it with `kill %d`, then run `port49 logout` again\n",
			pid, err, pid)
		return false
	}
	fmt.Fprintf(stderr, "port49 logout: your agent (process %d) does not answer; ending it\n", pid)
	if agentGone(c, pid) {
		return true
	}
	fmt.Fprintf(stderr, "port49 logout: your agent (process %d) is still running; end it with `kill -9 %d`, then run `port49 logout` again\n", pid, pid)
	return false
}

// agentGone waits until the agent that was told to sign out has left: nothing listens at its socket and, when
// its process is known, the process has exited. A login that follows at once then starts a new agent and does
// not find this one, or have its socket deleted by it.
func agentGone(c *agent.Client, pid int) bool {
	for deadline := time.Now().Add(agentShutdownWait + 3*time.Second); time.Now().Before(deadline); {
		if l, _, err := c.Presence(); err == nil && !l && (pid <= 0 || !processRunning(pid)) {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

// issuedStoresToClean is every store a login could have kept its certificate in: the file, the TPM and the Secure
// Enclave always, and the token when a key reference is known.
func issuedStoresToClean(issuedKey string) []string {
	stores := []string{storeFile, storeTPM, storeEncl}
	if issuedKey != "" {
		stores = append(stores, storePKCS)
	}
	return stores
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
	// Every store, whatever the config names: the login that left the certificate may have used another config
	// or flags, and the names are port49's own, so there is nothing to lose by looking.
	stores := issuedStoresToClean(sf.issuedKey)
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
