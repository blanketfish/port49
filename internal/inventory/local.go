package inventory

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/blanketfish/port49/internal/panicsafe"
)

// The local socket is how an administrator on the service's host starts a sync or allows a held change without a certificate
// (spec §13, decision 69): `port49-inventory sync`. Only root and the service's own user reach it, who can read the signing key.

// socketName is the socket in state_dir.
const socketName = "control.sock"

// LocalHandler is the socket's API: the three paths of a run and nothing else. It is a handler of its own, so that no mistake with
// another listener opens them to the network. A start names no person here: the caller is the user of the socket.
func (a *API) LocalHandler() http.Handler {
	mux := http.NewServeMux()
	for pattern, h := range map[string]handler{
		"POST /v1/runs":      func(w http.ResponseWriter, r *http.Request, caller string) { a.startRun(w, r, caller, false) },
		"GET /v1/runs/{run}": a.run,
		"GET /v1/waiting":    a.waiting} {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			limit := int64(0)
			if r.Method == http.MethodPost {
				limit = maxRunRequest
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
			uid, ok := r.Context().Value(localUser{}).(uint32)
			if !ok { // not a connection of ListenLocal's
				a.refuse(w, "untrusted", "a caller that is not on the local socket", "sync")
				return
			}
			h(w, r, fmt.Sprintf("local (user %d)", uid))
		})
	}
	return mux
}

type localUser struct{}

// LocalServer serves h, LocalHandler's, to the connections of ListenLocal.
func LocalServer(h http.Handler, errLog *log.Logger) *http.Server {
	return &http.Server{Handler: panicsafe.Wrap(h, errLog), ErrorLog: errLog, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 6 * time.Minute, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10, DisableGeneralOptionsHandler: true,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if l, ok := c.(localConn); ok {
				return context.WithValue(ctx, localUser{}, l.uid)
			}
			return ctx
		}}
}

type localConn struct {
	net.Conn
	uid uint32
}

type localListener struct {
	*net.UnixListener
	log  io.Writer
	said map[uint32]bool
}

// Accept is the next connection of root or of the service's own user, by the kernel's word. Any other is closed and said once.
func (l *localListener) Accept() (net.Conn, error) {
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		uid, err := peerUser(c)
		if err == nil && mayCallLocally(uid) {
			return localConn{Conn: c, uid: uid}, nil
		}
		c.Close()
		switch {
		case err != nil:
			fmt.Fprintf(l.log, "port49-inventory: closed a connection to the local socket, because its user can't be told: %s\n", oneLine(err))
		case !l.said[uid] && len(l.said) < maxTold:
			l.said[uid] = true
			fmt.Fprintf(l.log, "port49-inventory: refused user %d on the local socket: only root and the user port49-inventory runs as "+
				"may sync there\n", uid)
		}
	}
}

func mayCallLocally(uid uint32) bool { return uid == 0 || int64(uid) == int64(os.Geteuid()) }

// ErrStateDirInUse is a second service on one state_dir.
var ErrStateDirInUse = errors.New("another port49-inventory is running with this state_dir")

func inUse(dir string) error {
	return fmt.Errorf("state_dir %s: %w, and the two would overwrite each other's inventory. Stop the other one, or give this one a "+
		"state_dir of its own", dir, ErrStateDirInUse)
}

// CheckNotInUse is ErrStateDirInUse if another service answers on the socket in dir, for a start to ask before it writes there.
func CheckNotInUse(dir string) error {
	c, err := net.DialTimeout("unix", filepath.Join(dir, socketName), time.Second)
	if err != nil {
		return nil
	}
	c.Close()
	return inUse(dir)
}

// ListenLocal listens on the socket in dir, the state_dir. It is refused where dir is open to anyone but the service's own
// user. A socket that nothing answers on is left from a crash, and replaced.
func ListenLocal(dir string, log io.Writer) (net.Listener, error) {
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Type() == fs.ModeSymlink {
		return nil, fmt.Errorf("%s is a symbolic link. Set state_dir to the directory itself", dir)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !fi.IsDir() || fi.Mode().Perm() != 0o700 || !ok || int64(st.Uid) != int64(os.Geteuid()) {
		return nil, fmt.Errorf("%s must be a directory of the user port49-inventory runs as (%d), with mode 0700", dir, os.Geteuid())
	}
	path := filepath.Join(dir, socketName)
	if len(path) > maxSocketPath {
		return nil, fmt.Errorf("%s is longer than the %d characters a socket's path may have. Use a shorter state_dir", path, maxSocketPath)
	}
	switch fi, err := os.Lstat(path); {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, err
	case fi.Mode().Type() != fs.ModeSocket:
		return nil, fmt.Errorf("%s is there and is not a socket. Move it away", path)
	default:
		c, err := net.DialTimeout("unix", path, time.Second)
		if err == nil {
			c.Close()
			return nil, inUse(dir)
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, err
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	// dir keeps everyone else out already, so the moment before this opens nothing.
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	return &localListener{UnixListener: l, log: log, said: map[uint32]bool{}}, nil
}

// maxSocketPath is the kernel's limit, less the byte that ends the path.
const maxSocketPath = 107

// NewLocalClient is a client of the service that runs on this host with stateDir, over its local socket.
func NewLocalClient(stateDir string) *Client {
	path := filepath.Join(stateDir, socketName)
	return &Client{local: true, base: &url.URL{Scheme: "http", Host: "port49-inventory"}, http: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, err := (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "unix", path)
			switch {
			case errors.Is(err, fs.ErrPermission):
				return nil, fmt.Errorf("%w: user %d may not open %s. Run the command as root, for example with sudo, or as the user "+
					"port49-inventory runs as", ErrNoConnection, os.Geteuid(), path)
			case errors.Is(err, fs.ErrNotExist) && openDir(stateDir) != 0:
				return nil, fmt.Errorf("%w: there is no socket in state_dir %s. The directory has mode %04o, and port49-inventory makes the "+
					"socket only if it is 0700. Run `chmod 0700 %s` and restart port49-inventory", ErrNoConnection, stateDir, openDir(stateDir), stateDir)
			case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ECONNREFUSED):
				return nil, fmt.Errorf("%w: nothing answers on %s. port49-inventory is stopped or still starting, or it couldn't make "+
					"the socket. Its log says which", ErrNoConnection, path)
			case err != nil:
				return nil, fmt.Errorf("%w: %w", ErrNoConnection, err)
			}
			return c, nil
		},
		ResponseHeaderTimeout: 6 * time.Minute}}}
}

// openDir is the mode of dir if it is a directory with another one than 0700, and else 0.
func openDir(dir string) os.FileMode {
	if fi, err := os.Stat(dir); err == nil && fi.IsDir() && fi.Mode().Perm() != 0o700 {
		return fi.Mode().Perm()
	}
	return 0
}
