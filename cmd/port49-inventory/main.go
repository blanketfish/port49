// Command port49-inventory is the inventory service (spec §10): the one
// component that talks to a source of truth. It syncs its sources on a
// schedule, at start, at SIGHUP and when a syncer asks, bounds each sync,
// and publishes one signed bundle document over a mutual-TLS API, to its
// state directory and to a shared mirror. Nothing depends on it being up:
// every port49d serves the bundle it holds, and starts from its own copy or
// the mirror's.
package main

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	stdlog "log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/blanketfish/port49/internal/broker"
	"github.com/blanketfish/port49/internal/cmdhelp"
	"github.com/blanketfish/port49/internal/daemon/connlimit"
	"github.com/blanketfish/port49/internal/edkey"
	"github.com/blanketfish/port49/internal/egress"
	"github.com/blanketfish/port49/internal/fence"
	"github.com/blanketfish/port49/internal/harden"
	"github.com/blanketfish/port49/internal/healthcheck"
	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/keyfile"
	"github.com/blanketfish/port49/internal/listenfault"
	"github.com/blanketfish/port49/internal/livecert"
	"github.com/blanketfish/port49/internal/logqueue"
	"github.com/blanketfish/port49/internal/synccmd"
	"github.com/blanketfish/port49/internal/version"
)

const prefix = "port49-inventory: "

// subcommands is every command port49-inventory runs beside the service itself, by name.
var subcommands = map[string]func(args []string) int{
	// It loads no config and starts nothing; every path exits 0 or 1.
	"healthcheck": func(args []string) int {
		return healthcheck.Command(helpFor("port49-inventory healthcheck"), "/etc/port49-inventory/port49-inventory.yaml", inventory.DefaultMetricsListen, args, os.Stderr)
	},
	"check-config": checkConfigCommand,
	"sync":         syncCommand,
}

// syncCommand is `port49-inventory sync`: the service that runs on this host syncs now. It asks over the local socket, so it
// needs no certificate, and it reads nothing of the config but state_dir.
func syncCommand(args []string) int {
	const name = "port49-inventory sync"
	fs := flag.NewFlagSet("port49-inventory sync", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { helpFor(name).Print(os.Stderr, fs) }
	cfgPath := fs.String("config", "/etc/port49-inventory/port49-inventory.yaml", "The service's config file. Only state_dir is read from it.")
	f := synccmd.Register(fs)
	if err := cmdhelp.Parse(fs, args); errors.Is(err, flag.ErrHelp) {
		return 0
	} else if err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		return cmdhelp.Wrong(fs, "%s", cmdhelp.Extra(fs, 0))
	}
	if wrong := f.Wrong(fs); wrong != "" {
		return cmdhelp.Wrong(fs, "%s", wrong)
	}
	dir, err := inventory.StateDirOf(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, name+":", err)
		return 1
	}
	return f.Run(inventory.NewLocalClient(dir), name, "its log says what it did", os.Stdout, os.Stderr)
}

func main() {
	args := os.Args[1:]
	if len(args) > 0 {
		if cmd, ok := subcommands[args[0]]; ok {
			os.Exit(cmd(args[1:]))
		}
	}
	cfgPath := flag.String("config", "/etc/port49-inventory/port49-inventory.yaml", "The config file.")
	showVersion := flag.Bool("version", false, "Print the version and exit.")
	flag.Usage = func() { helpFor("port49-inventory").Print(os.Stderr, flag.CommandLine) }
	flag.CommandLine.Init("port49-inventory", flag.ContinueOnError)
	if err := cmdhelp.Parse(flag.CommandLine, args); errors.Is(err, flag.ErrHelp) {
		os.Exit(0)
	} else if err != nil {
		os.Exit(2)
	}
	if flag.NArg() != 0 {
		if _, ok := subcommands[flag.Arg(0)]; ok {
			os.Exit(cmdhelp.Wrong(flag.CommandLine, "put %s first, before the flags", flag.Arg(0)))
		}
		os.Exit(cmdhelp.Wrong(flag.CommandLine, "%s", cmdhelp.Extra(flag.CommandLine, 0)))
	}
	if *showVersion {
		fmt.Println(version.Line("port49-inventory"))
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	flush := boundStderr()
	if err := run(ctx, *cfgPath, hup); err != nil {
		// Restore's errors already name the service; said once either way.
		fmt.Fprintln(stderr, prefix+strings.TrimPrefix(err.Error(), prefix))
		flush()
		os.Exit(1)
	}
	flush()
}

// When it ends, the service goes on writing its last lines for as long as writes keep finishing. It gives up when no
// write has finished for stderrIdle, or after stderrTotal in all.
const (
	stderrIdle  = 3 * time.Second
	stderrTotal = 20 * time.Second
)

// boundStderr writes the service's lines from one goroutine, out of a bounded queue, so that a reader of standard
// error that has stopped (it is often journald's socket or a full pipe) holds up neither a sync nor the stop. The
// returned flush writes what is queued (see stderrIdle and stderrTotal), and puts stderr back; call it before the process
// ends, after the last line.
func boundStderr() (flush func()) {
	prev := stderr
	var q *logqueue.Queue
	q = logqueue.New(prev, logqueue.Options{
		Stalled: func() {
			fmt.Fprintln(q, prefix+"standard error has taken no line for a second, so whatever reads it is stuck. Syncs go on "+
				"without waiting for it, and the lines are kept in order for when it answers. Fix the reader")
		},
		Recovered: func(dropped, kept int) {
			fmt.Fprintf(q, prefix+"standard error is read again; the lines kept were written in order, and %d did not fit and were dropped\n",
				dropped+kept)
		}})
	stderr = q
	return func() {
		if lost := q.Drain(stderrIdle, stderrTotal); lost > 0 {
			done := make(chan struct{})
			go func() {
				fmt.Fprintf(prev, prefix+"standard error was stuck or too slow at the stop, so %d line(s) were not written and are lost\n", lost)
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(200 * time.Millisecond):
			}
		}
		stderr = prev
	}
}

// stderr is where the service's lines go; tests swap it.
var stderr io.Writer = os.Stderr

// onListening is told the bound addresses; a test's hook, nil otherwise.
var onListening func(api, metrics string)

// onWebhook is told the webhook listener's address; a test's hook.
var onWebhook func(addr string)

// webhookSettle and webhookGap are the debouncer's (decision 31): a burst is
// one sync 2s after its first delivery, and a source is synced from webhooks
// at most once per 30s. Variables for the tests.
var webhookSettle, webhookGap = 2 * time.Second, 30 * time.Second

// maxWebhookConns caps the webhook listener's connections: its callers are a
// source of truth's workers, or a proxy in front of them.
const maxWebhookConns = 256

// maxWebhookConnsPerAddr is a quarter of them for one address: a source of
// truth sends from one or a few addresses, a delivery to a connection, and
// many workers at once is a bulk change.
const maxWebhookConnsPerAddr = 64

// newSources builds the configured sources; a test swaps it.
var newSources = inventory.NewSources

// restore is the Syncer's Restore; a test swaps it for one that hangs.
var restore = (*inventory.Syncer).Restore

// maxConns caps the API's connections: its callers are a fleet of port49d
// polling every 30 s and a few operators.
const maxConns = 512

// maxConnsPerAddr is an eighth of them for one address: port49d replicas
// seen through one translated address, and the operators behind a jump host,
// each hold one or two, and no address needs more.
const maxConnsPerAddr = 64

// perAddrRefusal counts a connection closed for its address's share.
func perAddrRefusal(m *inventory.Metrics, listener string) func() {
	count := connlimit.Count(m.ListenerRefusals, listener)
	return func() { count(connlimit.PerAddress) }
}

// grace is how long a shutdown waits for the API's requests, a POST /v1/sync
// among them, before it closes their connections and cancels them.
const grace = 5 * time.Second

// sayEgress says at start how each netbox or nautobot source is fetched: the
// environment's proxy by scheme and host, or directly. Never the proxy's
// credentials, and never a value it could not read, which carries a password.
func sayEgress(w io.Writer, sync []inventory.SourceConfig) {
	for _, s := range sync {
		if s.URL == "" {
			continue
		}
		how := "directly (no HTTPS_PROXY)"
		if u, err := egress.ProxyFor(s.URL); err == nil {
			how = egress.Describe(u)
		} else {
			how = "with an HTTPS_PROXY that does not parse as a proxy URL (percent-encode '#', '/', '?' and '%' in " +
				"its password): every sync of it fails until it is fixed"
		}
		fmt.Fprintf(w, prefix+"source %s is fetched %s\n", s.Name, how)
	}
}

// rereadOf is what a dry run reads of port49-inventory.yaml as it is on disk now, against cfg, the config the service started with: its
// sources, filters, limits, policy_file and sync_timeout, and whether they are the same.
func rereadOf(cfgPath string, cfg inventory.Config) func() (inventory.Reread, error) {
	return func() (inventory.Reread, error) {
		now, err := inventory.Load(cfgPath)
		if err != nil {
			return inventory.Reread{}, err
		}
		if now.MaxRemovedPercent == cfg.MaxRemovedPercent && now.MaxConnectionChanges == cfg.MaxConnectionChanges &&
			now.PolicyFile == cfg.PolicyFile && now.SyncTimeout == cfg.SyncTimeout && reflect.DeepEqual(now.Sync, cfg.Sync) {
			return inventory.Reread{Same: true}, nil
		}
		srcs, err := newSources(now.Sync, io.Discard)
		if err != nil {
			return inventory.Reread{}, err
		}
		var lines []string
		for _, c := range now.Sync {
			lines = append(lines, c.TagLines()...)
		}
		return inventory.Reread{Sources: srcs, FilterLines: lines, MaxRemovedPercent: now.MaxRemovedPercent,
			MaxConnectionChanges: now.MaxConnectionChanges, PolicyFile: now.PolicyFile, Timeout: now.SyncTimeout}, nil
	}
}

// run is the service from config to exit. Everything that can fail on a
// typo fails before a listener opens, and nothing it starts outlives it.
func run(ctx context.Context, cfgPath string, hup <-chan os.Signal) error {
	// Before the config, the signing key or any source's token is read.
	harden.NoCoreDumps(stderr, "port49-inventory", hardenProcess)
	cfg, err := inventory.Load(cfgPath)
	if err != nil {
		return err
	}
	if missing := cfg.MissingDefaults(); len(missing) > 0 {
		return missing[0]
	}
	key, err := keyfile.LoadEd25519(cfg.SigningKeyFile)
	if err != nil {
		return fmt.Errorf("signing_key_file %s: %w", cfg.SigningKeyFile, err)
	}
	cert, cas, err := broker.LoadInventoryTLS(cfg.TLSCertFile, cfg.TLSKeyFile, cfg.ClientCAFile)
	if err != nil {
		return err // it names the file at fault
	}
	if n := cas.Clients(); n > 1 {
		fmt.Fprintf(stderr, prefix+"client_ca_file holds %d CAs, and certificates of both are accepted. Take the old one out once "+
			"port49d and port49-broker have certificates of the new one\n", n)
	}
	// The webhook's certificate: the API's, or its own (decision 31), read
	// before any listener opens.
	wcert := cert
	liveCert := func(cert tls.Certificate, certFile, keyFile string) *livecert.Cert {
		return livecert.New(cert, livecert.Options{CertFile: certFile, KeyFile: keyFile, What: "the certificate",
			Accept: livecert.KeepsNames,
			Say:    func(format string, args ...any) { fmt.Fprintf(stderr, prefix+format+"\n", args...) }})
	}
	certs := map[string]*livecert.Cert{"api": liveCert(cert, cfg.TLSCertFile, cfg.TLSKeyFile)}
	if cfg.WebhookTLSCertFile != "" {
		if wcert, err = keyfile.LoadX509KeyPair(cfg.WebhookTLSCertFile, cfg.WebhookTLSKeyFile); err != nil {
			return fmt.Errorf("webhook_tls_cert_file %s, webhook_tls_key_file %s: %w", cfg.WebhookTLSCertFile,
				cfg.WebhookTLSKeyFile, err)
		}
		certs["webhook"] = liveCert(wcert, cfg.WebhookTLSCertFile, cfg.WebhookTLSKeyFile)
	}
	sources, err := newSources(cfg.Sync, stderr)
	if err != nil {
		return err
	}
	sayEgress(stderr, cfg.Sync)
	// The keys its own state and mirror may be signed by besides its own:
	// the old key's, through a rotation (pre-flight M6). Behind the fence
	// (M3): whoever writes one decides what the service restores. The
	// Syncer always adds its own key's public half; an empty list is that
	// key alone.
	verify, err := fence.ReadVerifyKeys("verify_key_files", cfg.VerifyKeyFiles)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return fmt.Errorf("state_dir %s: %w", cfg.StateDir, err)
	}
	if err := inventory.CheckNotInUse(cfg.StateDir); err != nil {
		return err
	}
	reg := prometheus.NewRegistry()
	m := inventory.NewMetrics(reg)
	var filterLines []string
	for _, c := range cfg.Sync {
		filterLines = append(filterLines, c.TagLines()...)
	}
	s := &inventory.Syncer{Sources: sources, FilterLines: filterLines, MaxRemovedPercent: cfg.MaxRemovedPercent,
		MaxConnectionChanges: cfg.MaxConnectionChanges,
		PolicyFile:           cfg.PolicyFile, Key: key, VerifyKeys: verify, Timeout: cfg.SyncTimeout,
		Intervals: cfg.Intervals(), RetryEvery: retryEvery,
		State:   inventory.State{Dir: cfg.StateDir, MirrorDir: cfg.MirrorDir, Keep: 64},
		Metrics: m, Now: time.Now, Log: stderr}
	s.Reread = rereadOf(cfgPath, cfg)
	runs := inventory.NewRuns(s, stderr)
	api := &inventory.API{Syncer: s, Runs: runs, Readers: cfg.Readers, Brokers: cfg.Brokers, CAs: cas, Now: time.Now, Log: stderr, Metrics: m}
	var reqs inflight
	srv, err := inventory.Server(cfg.Listen, cert, cas, reqs.wrap(api.Handler()),
		stdlog.New(stderr, prefix+"api: ", 0))
	if err != nil {
		return err
	}
	srv.TLSConfig.Certificates, srv.TLSConfig.GetCertificate = nil, certs["api"].Get
	certTimes := func() {
		for name, c := range certs {
			m.ServerCertExpiry.WithLabelValues(name).Set(float64(c.NotAfter().Unix()))
		}
	}
	certTimes()
	// Every ticker and every API request, a POST /v1/sync's among them, runs
	// under ctx: a shutdown cancels a sync in flight at once, and the
	// Syncer says nothing of a sync its caller ended.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	srv.BaseContext = func(net.Listener) context.Context { return ctx }
	lsrv := inventory.LocalServer(reqs.wrap(api.LocalHandler()), stdlog.New(stderr, prefix+"local socket: ", 0))
	lsrv.BaseContext = srv.BaseContext
	// A sync is never started once a shutdown has begun.
	syncNow := func(trigger string, only ...string) {
		if ctx.Err() == nil {
			s.Sync(ctx, trigger, only...)
		}
	}

	// The metrics listener binds before Restore, which reads the mirror: a
	// mount that hangs holds the start up to its deadline, and meanwhile
	// /healthz, /readyz (503) and port49_inventory_mirror_behind show it
	// (final review I3). Its address is said at once for the same reason.
	mln, err := net.Listen("tcp", cfg.MetricsListen)
	if err != nil {
		return listenfault.Refused("port49-inventory", "metrics_listen", cfg.MetricsListen, err)
	}
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	// Ready is "has a bundle to serve": a probe needs nothing else, and this
	// listener carries no fleet data.
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if s.Current() == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	mlog := stdlog.New(stderr, prefix+"metrics: ", 0)
	msrv := connlimit.Server(mux, mlog)
	metricsErr := make(chan error, 1)
	go func() {
		metricsErr <- msrv.Serve(connlimit.New(mln, connlimit.MetricsFor(connlimit.OpenFiles()), connlimit.Count(m.ListenerRefusals, "metrics")))
	}()
	fmt.Fprintf(stderr, prefix+"metrics on %s\n", mln.Addr())
	stopMetrics := func() {
		msrv.Close()
		<-metricsErr
	}

	// A copy the service cannot open stops it here, before the API listens:
	// it never serves below the bundle every port49d holds. A SIGTERM while
	// Restore waits on a hung mirror ends the start quietly.
	if err := restore(s, ctx); err != nil {
		stopMetrics()
		if ctx.Err() != nil {
			fmt.Fprintln(stderr, prefix+"signal received, exiting")
			return nil
		}
		return err
	}
	// Every ticker and debouncer stops with ctx, and is joined, before run
	// returns.
	var tickers sync.WaitGroup
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		stopMetrics()
		return listenfault.Refused("port49-inventory", "listen", cfg.Listen, err)
	}
	apiErr := make(chan error, 1)
	go func() {
		apiErr <- srv.ServeTLS(broker.LimitPerAddr(ln, maxConns, maxConnsPerAddr, perAddrRefusal(m, "inventory_api")), "", "")
	}()

	// The local socket is a convenience: without it the service goes on, and a listed syncer can still ask over the network.
	var localDone chan struct{}
	if lln, err := inventory.ListenLocal(cfg.StateDir, stderr); errors.Is(err, inventory.ErrStateDirInUse) {
		// Both started at once, and the check at the start saw nothing yet.
		srv.Close()
		<-apiErr
		stopMetrics()
		return err
	} else if err != nil {
		fmt.Fprintf(stderr, prefix+"`port49-inventory sync` won't work until the next start, and everything else goes on. It has no "+
			"local socket: %s\n", err)
	} else {
		localDone = make(chan struct{})
		go func() {
			defer close(localDone)
			if err := lsrv.Serve(lln); !errors.Is(err, http.ErrServerClosed) {
				fmt.Fprintf(stderr, prefix+"`port49-inventory sync` won't work until the next start, and everything else goes on. The "+
					"local socket failed: %s\n", err)
			}
		}()
	}
	stopLocal := func(shut context.Context) {
		if localDone == nil {
			return
		}
		if err := lsrv.Shutdown(shut); err != nil {
			lsrv.Close()
		}
		<-localDone
	}

	// Webhooks (decision 31): a TLS listener of their own, asking no client
	// certificate, and a debouncer per source, joined with the tickers.
	var webhookErr chan error // nil, so never ready, with no webhook source
	var wsrv *http.Server
	// The webhook's handlers are joined at shutdown as the API's are: one
	// past the grace would otherwise count and say after run returns.
	var hookReqs inflight
	webhooks := ""
	if cfg.WebhookListen != "" {
		wln, err := net.Listen("tcp", cfg.WebhookListen)
		if err != nil {
			srv.Close()
			<-apiErr
			lsrv.Close()
			stopLocal(ctx)
			stopMetrics()
			return listenfault.Refused("port49-inventory", "webhook_listen", cfg.WebhookListen, err)
		}
		deb := inventory.NewDebouncer(cfg.WebhookSources(), webhookSettle, webhookGap,
			func(_ context.Context, name string) { syncNow("webhook", name) })
		hooks := &inventory.Webhooks{Secrets: cfg.WebhookSecrets(), Notify: deb.Notify, Now: time.Now, Log: stderr,
			Metrics: m}
		wsrv = inventory.WebhookServer(cfg.WebhookListen, wcert, hookReqs.wrap(hooks.Handler()), inventory.WebhookErrorLog(m, stderr))
		wsrv.TLSConfig.Certificates, wsrv.TLSConfig.GetCertificate = nil, cmp.Or(certs["webhook"], certs["api"]).Get
		webhookErr = make(chan error, 1)
		go func() {
			webhookErr <- wsrv.ServeTLS(broker.LimitPerAddr(wln, maxWebhookConns, maxWebhookConnsPerAddr, perAddrRefusal(m, "inventory_webhook")), "", "")
		}()
		deb.Run(ctx, &tickers)
		webhooks = fmt.Sprintf("; webhooks on %s for %s", wln.Addr(), strings.Join(cfg.WebhookSources(), ", "))
		if onWebhook != nil {
			onWebhook(wln.Addr().String())
		}
	}

	// shutdown closes every listener, waits for the API's and the webhook's
	// requests, and joins every goroutine run started. apiDone, metricsDone
	// and webhookDone say whether that server's Serve has already returned.
	shutdown := func(apiDone, metricsDone, webhookDone bool) {
		cancel()
		shut, done := context.WithTimeout(context.Background(), grace)
		defer done()
		if err := srv.Shutdown(shut); err != nil {
			// Past the grace: closing the connections cancels their
			// requests, and a sync in one stops at its next context check.
			srv.Close()
		}
		if err := msrv.Shutdown(shut); err != nil {
			msrv.Close()
		}
		if wsrv != nil {
			if err := wsrv.Shutdown(shut); err != nil {
				wsrv.Close()
			}
		}
		stopLocal(shut)
		runs.Close() // a run belongs to the service: a shutdown cancels it and waits for it
		reqs.wait()
		hookReqs.wait()
		if !apiDone {
			<-apiErr
		}
		if !metricsDone {
			<-metricsErr
		}
		if wsrv != nil && !webhookDone {
			<-webhookErr
		}
		tickers.Wait()
	}

	names := make([]string, len(cfg.Sync))
	for i, c := range cfg.Sync {
		names[i] = c.Name + " (" + c.Type + ")"
	}
	fmt.Fprintf(stderr, prefix+"API on %s (mutual TLS; %d reader(s), %d broker(s)), metrics on %s; "+
		"signing key %s; %d source(s): %s%s\n", ln.Addr(), len(cfg.Readers), len(cfg.Brokers), mln.Addr(),
		edkey.Ed25519KeyID(key.Public().(ed25519.PublicKey)), len(sources), strings.Join(names, ", "), webhooks)
	if onListening != nil {
		onListening(ln.Addr().String(), mln.Addr().String())
	}

	syncNow("startup")
	// Each source on its own interval (spec §10): a ticker per source names
	// the source due, and that sync rebuilds the bundle with every other
	// source's latest fetch.
	due := make(chan string)
	for _, c := range cfg.Sync {
		tickers.Add(1)
		go func(name string, every time.Duration) {
			defer tickers.Done()
			tick := time.NewTicker(every)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
					select {
					case due <- name:
					case <-ctx.Done():
						return
					}
				}
			}
		}(c.Name, c.Interval)
	}
	look := time.NewTicker(retryLook)
	defer look.Stop()
	policyTick := time.NewTicker(policyLook)
	defer policyTick.Stop()
	certTick := time.NewTicker(certLook)
	defer certTick.Stop()
	for {
		select {
		case <-ctx.Done():
			shutdown(false, false, false)
			fmt.Fprintln(stderr, prefix+"signal received, exiting")
			return nil
		case err := <-apiErr:
			shutdown(true, false, false)
			return fmt.Errorf("listen %s: %w", cfg.Listen, err)
		case err := <-metricsErr:
			shutdown(false, true, false)
			return fmt.Errorf("metrics_listen %s: %w", cfg.MetricsListen, err)
		case err := <-webhookErr:
			shutdown(false, false, true)
			return fmt.Errorf("webhook_listen %s: %w", cfg.WebhookListen, err)
		case name := <-due:
			syncNow("schedule", name)
		case <-look.C:
			if ctx.Err() == nil {
				s.Retry(ctx)
			}
		case <-policyTick.C:
			// port49d takes the new policy within seconds and then waits for an inventory made with it. An edit changes no
			// device, so it needs no answer from a source, which may be down.
			if s.PolicyChanged() {
				syncNow("policy", inventory.LastReads)
			}
		case <-certTick.C:
			for _, c := range certs {
				c.Look()
			}
			certTimes()
		case <-hup:
			syncNow("signal")
		}
	}
}

// retryEvery is how soon a source that fails or is refused is read again, and retryLook how often the service looks for
// one. Together they end a short fault before the 10 minutes its alert waits. Variables for the tests.
var (
	retryEvery = 5 * time.Minute
	retryLook  = 30 * time.Second
)

// policyLook is how often the service looks at policy_file, as port49d does, and certLook at its certificate files. Variables for
// the tests.
var (
	policyLook = 5 * time.Second
	certLook   = time.Minute
)

// inflight counts the API's requests, so a shutdown joins a POST /v1/sync's
// goroutine rather than returning beside it. http.Server.Close forgets a
// connection without waiting for its handler.
type inflight struct {
	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

func (f *inflight) wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		if f.closed {
			f.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			io.WriteString(w, `{"error":"shutting_down"}`+"\n")
			return
		}
		f.wg.Add(1)
		f.mu.Unlock()
		defer f.wg.Done()
		h.ServeHTTP(w, r)
	})
}

// wait refuses every request from now on and waits for those running.
func (f *inflight) wait() {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
	f.wg.Wait()
}
