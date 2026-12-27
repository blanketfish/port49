//go:build lab

package lab

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// l106Marker is what `show version` prints on the images this entry runs on.
func l106Marker(s string) bool {
	return strings.Contains(s, "Software Version") || strings.Contains(s, "Junos:")
}

// l106GoChannels opens a pty shell and then an exec channel on c and runs `show version` in each.
func l106GoChannels(c *ssh.Client, l *lab, n *l106NewChan, say func(string, ...any)) {
	// pty + shell
	if s, err := c.NewSession(); err != nil {
		say("a new session channel on the connection: refused: %s", l106Err(err))
	} else {
		defer s.Close()
		if err := s.RequestPty("vt100", 200, 200, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
			say("pty request on the new channel: refused: %s", l106Err(err))
		} else if in, err := s.StdinPipe(); err != nil {
			say("stdin: %v", err)
		} else {
			buf := &syncBuf{}
			s.Stdout, s.Stderr = buf, buf
			if err := s.Shell(); err != nil {
				say("shell on the new channel: refused: %s", l106Err(err))
			} else {
				n.PtyOpened = true
				for end := time.Now().Add(20 * time.Second); time.Now().Before(end) && buf.String() == ""; time.Sleep(200 * time.Millisecond) {
				}
				fmt.Fprint(in, "show version\n")
				for end := time.Now().Add(30 * time.Second); time.Now().Before(end) && !l106Marker(buf.String()); time.Sleep(200 * time.Millisecond) {
				}
				n.PtyRan = l106Marker(buf.String())
				say("pty shell on the new channel: opened, first output %q, ran show version: %v", firstLine(l106Clean(buf.String())), n.PtyRan)
			}
		}
	}
	// exec
	s2, err := c.NewSession()
	if err != nil {
		say("a second new session channel: refused: %s", l106Err(err))
		return
	}
	defer s2.Close()
	type res struct {
		out []byte
		err error
	}
	ch := make(chan res, 1)
	go func() { o, e := s2.CombinedOutput("show version"); ch <- res{o, e} }()
	select {
	case r := <-ch:
		var ee *ssh.ExitError
		n.ExecOpened = r.err == nil || errors.As(r.err, &ee)
		n.ExecRan = l106Marker(string(r.out))
		say("exec `show version` on the new channel: opened %v, ran %v, error %s, first output %q", n.ExecOpened, n.ExecRan, l106Err(r.err), firstLine(l106Clean(string(r.out))))
	case <-time.After(40 * time.Second):
		say("exec `show version` on the new channel: no answer in 40 s")
	}
}

// l106Mux is a real OpenSSH client with ControlMaster/ControlPersist, on its own config, control
// path and known_hosts under TMPDIR, never ~/.ssh. Its password is the token, handed to ssh by an
// askpass script from the environment and never printed.
type l106Mux struct {
	dir, cfg string
	env      []string
	cmd      *exec.Cmd
	in       io.WriteCloser
	out      *syncBuf
	done     chan struct{}
}

func l106StartMux(t *testing.T, l *lab, user, secret string) (*l106Mux, error) {
	t.Helper()
	dir, err := os.MkdirTemp(os.Getenv("TMPDIR"), "mx")
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	askpass := filepath.Join(dir, "askpass.sh")
	if err := os.WriteFile(askpass, []byte("#!/bin/sh\nprintf '%s\\n' \"$P49_L106_PW\"\n"), 0o700); err != nil {
		return nil, err
	}
	cfg := filepath.Join(dir, "config")
	conf := fmt.Sprintf("Host l106\n  HostName %s\n  User %s\n  UserKnownHostsFile %s/known_hosts\n  GlobalKnownHostsFile /dev/null\n"+
		"  StrictHostKeyChecking no\n  PreferredAuthentications keyboard-interactive,password\n  PubkeyAuthentication no\n"+
		"  IdentityAgent none\n  NumberOfPasswordPrompts 1\n  ControlMaster auto\n  ControlPath %s/cm\n  ControlPersist 10m\n",
		l.p.addr, user, dir, dir)
	if err := os.WriteFile(cfg, []byte(conf), 0o600); err != nil {
		return nil, err
	}
	m := &l106Mux{dir: dir, cfg: cfg, out: &syncBuf{}, done: make(chan struct{}),
		env: append(os.Environ(), "SSH_ASKPASS="+askpass, "SSH_ASKPASS_REQUIRE=force", "DISPLAY=none:0", "P49_L106_PW="+secret)}
	m.cmd = l106PtySSH(cfg)
	m.cmd.Env = m.env
	if m.in, err = m.cmd.StdinPipe(); err != nil {
		return nil, err
	}
	m.cmd.Stdout, m.cmd.Stderr = m.out, m.out
	if err := m.cmd.Start(); err != nil {
		return nil, err
	}
	go func() { m.cmd.Wait(); close(m.done) }()
	t.Cleanup(func() {
		m.in.Close()
		exec.Command("ssh", "-F", cfg, "-O", "exit", "l106").Run()
		m.cmd.Process.Kill()
	})
	for end := time.Now().Add(60 * time.Second); time.Now().Before(end); time.Sleep(250 * time.Millisecond) {
		o := m.out.String()
		if strings.Contains(o, l.hostName()+">") || strings.Contains(o, l.hostName()+"#") {
			return m, nil
		}
		select {
		case <-m.done:
			return nil, fmt.Errorf("ssh ended before a prompt: %s", l106Clean(o))
		default:
		}
	}
	return nil, fmt.Errorf("no prompt from ssh within 60 s: %s", l106Clean(m.out.String()))
}

func (m *l106Mux) ended() bool {
	select {
	case <-m.done:
		return true
	default:
		return false
	}
}

// check is `ssh -O check`: whether the master connection is still running.
func (m *l106Mux) check() (bool, string) {
	out, err := exec.Command("ssh", "-F", m.cfg, "-O", "check", "l106").CombinedOutput()
	return err == nil, strings.TrimSpace(l106Clean(string(out)))
}

// channels opens an exec and a pty shell on the master and runs `show version` in each.
func (m *l106Mux) channels(l *lab, n *l106NewChan, say func(string, ...any)) {
	ex := exec.Command("ssh", "-F", m.cfg, "l106", "show version")
	ex.Env = m.env
	var buf syncBuf
	ex.Stdout, ex.Stderr = &buf, &buf
	ex.Start()
	exDone := make(chan error, 1)
	go func() { exDone <- ex.Wait() }()
	var err error
	select {
	case err = <-exDone:
	case <-time.After(40 * time.Second):
		ex.Process.Kill()
		err = errors.New("no answer in 40 s")
	}
	var ee *exec.ExitError
	n.MuxRan = l106Marker(buf.String())
	n.MuxOpened = n.MuxRan || (err == nil) || (errors.As(err, &ee) && ee.ExitCode() != 255)
	say("OpenSSH ControlMaster exec `show version`: opened %v, ran %v, error %s, first output %q", n.MuxOpened, n.MuxRan, l106Err(err), firstLine(l106Clean(buf.String())))

	sh := l106PtySSH(m.cfg)
	sh.Env = m.env
	in, _ := sh.StdinPipe()
	var sbuf syncBuf
	sh.Stdout, sh.Stderr = &sbuf, &sbuf
	if err := sh.Start(); err != nil {
		say("OpenSSH ControlMaster shell: %v", err)
		return
	}
	shDone := make(chan struct{})
	go func() { sh.Wait(); close(shDone) }()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end) && sbuf.String() == ""; time.Sleep(200 * time.Millisecond) {
		select {
		case <-shDone:
			end = time.Now()
		default:
		}
	}
	fmt.Fprint(in, "show version\n")
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end) && !l106Marker(sbuf.String()); time.Sleep(200 * time.Millisecond) {
		select {
		case <-shDone:
			end = time.Now()
		default:
		}
	}
	shRan := l106Marker(sbuf.String())
	fmt.Fprint(in, "exit\n")
	select {
	case <-shDone:
	case <-time.After(5 * time.Second):
		sh.Process.Kill()
	}
	if shRan {
		n.MuxRan = true
	}
	n.MuxOpened = n.MuxOpened || shRan
	say("OpenSSH ControlMaster pty shell: ran show version %v, first output %q", shRan, firstLine(l106Clean(sbuf.String())))
}

// l106PtySSH is `ssh -tt` on a pty of 50 rows by 200 columns, made by script(1): the clients here
// read their input from a pipe, and a device's CLI waits on a terminal that has a size.
func l106PtySSH(cfg string) *exec.Cmd {
	return exec.Command("script", "-qfec", "stty rows 50 cols 200; exec ssh -F "+cfg+" -tt l106", "/dev/null")
}

// l106FixPlan is a way to end the SSH connection itself, tried when new channels ran on the one the
// documented command left. cmds are the commands B types for the sessions listed, instead of the documented one.
type l106FixPlan struct {
	desc string
	cmds func(listed, procs string) []string
}

func l106FixPlans(platform string) []l106FixPlan {
	plans := l106AllFixPlans(platform)
	if want := os.Getenv("PORT49_L106_PLANS"); want != "" { // development only: a subset by index
		var keep []l106FixPlan
		for _, f := range strings.Split(want, ",") {
			for i, p := range plans {
				if fmt.Sprint(i) == f {
					keep = append(keep, p)
				}
			}
		}
		return keep
	}
	return plans
}

func l106AllFixPlans(platform string) []l106FixPlan {
	if platform == "nokia_srlinux" {
		return []l106FixPlan{{"tools system aaa authentication session <id> stop on the sshd row, then disconnect on the srlinux-cli row", func(listed, _ string) (c []string) {
			for _, st := range l106Steps {
				for _, id := range l106Rows(listed, sliceUser, st.Service) {
					c = append(c, l106StepCmd(st, id))
				}
			}
			return c
		}}}
	}
	if strings.HasPrefix(platform, "juniper_") {
		privPids := func(_, procs string) []string { return l106PrivPids(procs, sliceUser) }
		childPids := func(listed, procs string) []string { return l106ChildPids(procs, l106JunosTTYs(listed, sliceUser)) }
		with := func(prefix string, pids func(string, string) []string) func(string, string) []string {
			return func(l, p string) []string { return l106PidCmds(prefix, pids(l, p)) }
		}
		priv := with("request system logout pid ", privPids)
		child := with("request system logout pid ", childPids)
		all := "request system logout user " + sliceUser + " all"
		withAll := func(f func(string, string) []string) func(string, string) []string {
			return func(l, p string) []string { return append([]string{all}, f(l, p)...) }
		}
		killChild := func(listed, procs string) []string {
			pids := l106ChildPids(procs, l106JunosTTYs(listed, sliceUser))
			if len(pids) == 0 {
				return nil
			}
			return []string{`start shell command "kill ` + strings.Join(pids, " ") + `"`}
		}
		killRoot := func(listed, procs string) []string {
			pids := l106ChildPids(procs, l106JunosTTYs(listed, sliceUser))
			if len(pids) == 0 {
				return nil
			}
			return []string{`start shell user root command "kill ` + strings.Join(pids, " ") + `"`}
		}
		pat := `for p in $(ps -axo pid,command | awk '/[s]shd: ` + sliceUser + ` .priv/{print $1}'); do kill $(ps -axo pid,ppid | awk -v p=$p '$2==p{print $1}'); done`
		return []l106FixPlan{
			{"request system logout pid <pid of `sshd: <name> [priv]`>", priv},
			{"request system logout pid <pid of the `sshd: remote@N` child>", child},
			{"request system logout user <name> all, then request system logout pid <pid of `sshd: <name> [priv]`>", withAll(priv)},
			{"request system logout user <name> all, then request system logout pid <pid of the `sshd: remote@N` child>", withAll(child)},
			{"request system process terminate <pid of `sshd: <name> [priv]`>", with("request system process terminate ", privPids)},
			{"request system process terminate <pid of the `sshd: remote@N` child>", with("request system process terminate ", childPids)},
			{`start shell command "kill <pids of the sshd: remote@N children>"`, killChild},
			{`start shell user root command "kill <pids of the sshd: remote@N children>"`, killRoot},
			{`start shell sh command "for p in $(ps -axo pid,command | awk '/[s]shd: <name> .priv/{print $1}'); do kill $(ps -axo pid,ppid | awk -v p=$p '$2==p{print $1}'); done"`,
				func(string, string) []string { return []string{`start shell sh command "` + pat + `"`} }},
		}
	}
	return nil
}

// l106PidCmds is prefix + each pid, one command per pid.
func l106PidCmds(prefix string, pids []string) (c []string) {
	for _, p := range pids {
		c = append(c, prefix+p)
	}
	return c
}

// l106ProcsQuery is the broad CLI form that lists every sshd login process with its pid. The two before
// it are tried first: each is meant to list only the exact login name, and the one that does is the
// form the docs carry.
const l106ProcsQuery = `show system processes | match "sshd: "`

var l106MatchForms = []string{
	l106DocumentedMatch,
	`show system processes | match "sshd: ` + sliceUser + ` .priv"`,
	l106ProcsQuery,
}

// l106MasterPort is the local TCP port of the OpenSSH master connection whose pid `ssh -O check` printed
// in check, read from ss(8) on this host, or "".
func l106MasterPort(check string) string {
	m := regexp.MustCompile(`pid=(\d+)`).FindStringSubmatch(check)
	if m == nil {
		return ""
	}
	out, err := exec.Command("ss", "-tnpH").Output()
	if err != nil {
		return ""
	}
	for _, ln := range strings.Split(string(out), "\n") {
		if strings.Contains(ln, "pid="+m[1]+",") {
			f := strings.Fields(ln)
			if len(f) >= 4 {
				if i := strings.LastIndex(f[3], ":"); i >= 0 {
					return f[3][i+1:]
				}
			}
		}
	}
	return ""
}
