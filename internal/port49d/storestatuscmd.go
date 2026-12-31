package port49d

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	iofs "io/fs"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/healthcheck"
	"github.com/blanketfish/port49/internal/printsafe"
)

// storeStatusWait is how long the command waits for the answer: the status's
// own bound (each store's reads run at once, about two call_timeouts, and
// call_timeout is at most config.MaxCallTimeout) and a margin for the answer.
var storeStatusWait = 2*config.MaxCallTimeout + 10*time.Second

// maxStatusBody bounds what the command reads of an answer.
const maxStatusBody = 64 << 10

// storeStatusGet sends the request; a test swaps it.
var storeStatusGet = func(ctx context.Context, addr string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/store/status", nil)
	if err != nil {
		return nil, err
	}
	return (&http.Client{}).Do(req)
}

// storeStatusLine is a process's one line of text made safe for the terminal.
func storeStatusLine(s string) string { return printsafe.Line(s, 600) }

// storeStatusText is the answer's multi-line text with each line made safe.
func storeStatusText(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = printsafe.Line(l, 2000)
	}
	return strings.Join(lines, "\n")
}

// storeStatusCmd is `<bin> store-status [--config FILE]` (spec §12; decisions 51 R21 and 62): it reads
// GET /store/status on a process's metrics listener, the metrics_listen of the config file (defCfg), or defMetrics when
// the default file is not there and no --config names one. Exit 0 when every
// store answers, 3 when one does not (the answer is still printed), 1 when the listener does not answer or
// another status is running, 2 on usage, 1 too when the config file cannot be read.
func storeStatusCmd(bin, defCfg, defMetrics string, args []string, stdout, stderr io.Writer) int {
	name := bin + " store-status"
	fs := flag.NewFlagSet(bin+" store-status", flag.ContinueOnError)
	setHelp(fs, stderr)
	cfgPath := fs.String("config", defCfg, "The config file "+bin+" starts with. Only its metrics_listen is read, for the "+
		"address to ask.")
	if !parseAll(fs, args) {
		return 2
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	listen, err := healthcheck.MetricsListen(*cfgPath, defMetrics)
	if errors.Is(err, iofs.ErrNotExist) && !given["config"] {
		listen, err = defMetrics, nil
	}
	if errors.Is(err, iofs.ErrPermission) {
		fmt.Fprintf(stderr, "%s: could not read %s: the config file is what could not be read, not the store; "+
			"run it as the user %s runs as, or with sudo\n", name, storeStatusLine(*cfgPath), bin)
		return 1
	}
	if err != nil {
		fmt.Fprintln(stderr, name+":", storeStatusLine(err.Error()))
		return 1
	}
	dial, err := healthcheck.DialAddr(listen)
	if err != nil {
		fmt.Fprintln(stderr, name+": metrics_listen must be host:port:", storeStatusLine(err.Error()))
		return 2
	}
	addr := &dial
	ctx, cancel := context.WithTimeout(context.Background(), storeStatusWait)
	defer cancel()
	if _, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+*addr+"/store/status", nil); err != nil {
		fmt.Fprintln(stderr, name+": metrics_listen must be host:port:", storeStatusLine(err.Error()))
		return 2
	}
	resp, err := storeStatusGet(ctx, *addr)
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded) {
		fmt.Fprintf(stderr, "%s: %s did not answer within %v (is the process wedged?)\n",
			name, storeStatusLine(*addr), storeStatusWait)
		return 1
	}
	if err != nil {
		fmt.Fprintln(stderr, name+":", storeStatusLine(err.Error()))
		return 1
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxStatusBody))
	if err != nil {
		fmt.Fprintln(stderr, name+":", storeStatusLine(err.Error()))
		return 1
	}
	text := strings.TrimRight(storeStatusText(string(body)), "\n")
	switch resp.StatusCode {
	case http.StatusOK:
		fmt.Fprintln(stdout, text)
		return 0
	case http.StatusServiceUnavailable:
		fmt.Fprintln(stdout, text)
		return 3
	case http.StatusTooManyRequests:
		fmt.Fprintln(stderr, name+": a status is already running on", storeStatusLine(*addr)+"; ask again when it has answered")
		return 1
	}
	fmt.Fprintf(stderr, "%s: %s answered %d\n", name, storeStatusLine(*addr), resp.StatusCode)
	return 1
}
