// Command server runs the origin verifier: it checks each request's DPoP-bound access token and forwards the good ones to the relay.
// Configuration is the environment (see internal/config); nothing is read from a file and no secret exists (the verifier holds only public keys).
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/meddleware-org/relay-origin-proxy/internal/config"
	"github.com/meddleware-org/relay-origin-proxy/internal/proxy"
)

// version is set at build time (-ldflags -X main.version=...).
var version = "dev"

// main reads the configuration, builds the verifier and serves until it is told to stop.
func main() {
	// `-healthcheck` asks the running server's probe and exits 0 or 1 (the image has no shell or curl to do it).
	health := flag.Bool("healthcheck", false, "probe /healthz on the listen address and exit")
	// Parse the flags before anything else: the health check must not need the verifier's own configuration.
	flag.Parse()
	// In health-check mode the process only probes the running server and reports through its exit status.
	if *health {
		os.Exit(healthcheck(os.Getenv("LISTEN_ADDR")))
	}
	// Structured JSON logs on standard error: one line per refusal with its status and code, never a token or a header value.
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	// A configuration that would weaken the check (plain http outside development, no audience, no scope) stops the start-up with exit status 2.
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		log.Error("configuration refused", "error", err.Error())
		os.Exit(2)
	}
	// The key set is fetched from the provider on demand and cached; the provider object also remembers whether its last fetch failed (a 503, not a 401).
	keys, provider, err := proxy.NewProvider(cfg.Issuer, cfg.InternalBase, cfg.AllowInsecure, nil)
	if err != nil {
		log.Error("provider settings refused")
		os.Exit(2)
	}
	// The verifier is the only handler of the public listener, so every path is checked.
	handler := proxy.New(cfg, keys, provider, nil, log)
	// The public server: headers must arrive promptly, bodies are bounded elsewhere.
	srv := &http.Server{
		Addr:    cfg.Listen,
		Handler: handler,
		// Headers must arrive promptly; the body (a large upload) is not time-limited here, the relay and the edge bound it.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	// The counters are served on a second port, so the port that faces the ingress carries nothing but the verifier (a scraper is allowed to reach the metrics port only).
	var metricsSrv *http.Server
	if cfg.MetricsListen != "" {
		// Only headers are timed: a scrape has no body, and a slow reader must not hold a connection open.
		metricsSrv = &http.Server{Addr: cfg.MetricsListen, Handler: handler.Metrics().Handler(), ReadHeaderTimeout: 10 * time.Second}
		go func() {
			// A metrics listener that cannot start or stops is logged and nothing more: losing the diagnosis must never stop the verifier that guards the relay.
			if err := metricsSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("metrics listener stopped", "error", err.Error())
			}
		}()
	}
	// Stop cleanly on SIGTERM (a Pod being replaced) and give requests in flight time to finish.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		log.Error("cannot listen", "error", err.Error())
		os.Exit(1)
	}
	// Say which version is running, which is what an operator needs first when something misbehaves.
	log.Info("listening", "addr", cfg.Listen, "metrics", cfg.MetricsListen, "version", version)
	err = serve(ctx, srv, ln, 30*time.Second)
	// The counters need no draining (a scrape is one short read), so the metrics listener is closed at once after the verifier has finished its requests.
	if metricsSrv != nil {
		_ = metricsSrv.Close()
	}
	if err != nil {
		log.Error("server stopped", "error", err.Error())
		os.Exit(1)
	}
}

// serve runs srv on ln until ctx ends, then stops accepting and waits up to grace for requests in flight (an upload may be running) before it returns.
// main returns only after this does: a process that exited while Shutdown was still draining would cut those requests off.
func serve(ctx context.Context, srv *http.Server, ln net.Listener, grace time.Duration) error {
	// The server runs in its own goroutine so this one can wait for the signal.
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		// The server stopped by itself (a failure): report it.
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		// Stop accepting and wait for the requests in flight, for at most `grace`.
		drain, cancel := context.WithTimeout(context.Background(), grace)
		defer cancel()
		err := srv.Shutdown(drain)
		// Serve returns ErrServerClosed as soon as Shutdown begins; wait for it so no goroutine is left behind.
		<-errc
		return err
	}
}

// healthcheck GETs /healthz on the local listen address and returns the process exit status.
func healthcheck(listen string) int {
	// The listen address may be ":8080" (all interfaces): the probe goes to the loopback address on that port.
	port := "8080"
	if i := strings.LastIndex(listen, ":"); i >= 0 && i+1 < len(listen) {
		port = listen[i+1:]
	}
	client := http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return 1
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
