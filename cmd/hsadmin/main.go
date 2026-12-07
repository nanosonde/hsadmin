// Command hsadmin is an admin UI for headscale.
//
// In desktop mode (the default) it serves the UI on loopback and opens it in
// the default browser. In server mode (-mode server, for a NAS container) it
// serves the UI on the network with password sign-in.
//
// Subcommands: "healthcheck" asks a running server whether it answers
// (for the container's HEALTHCHECK); "reset-password" removes the sign-in
// password and every session, so the next start prints a new setup link.
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/nanosonde/hsadmin/internal/buildinfo"
	"github.com/nanosonde/hsadmin/internal/config"
	"github.com/nanosonde/hsadmin/internal/headscale"
	"github.com/nanosonde/hsadmin/internal/launcher"
	"github.com/nanosonde/hsadmin/internal/live"
	"github.com/nanosonde/hsadmin/internal/secret"
	"github.com/nanosonde/hsadmin/internal/server"
)

// Set at build time with -ldflags "-X main.version=…" (release-build.sh).
var (
	version = "dev"
	commit  = ""
	channel = buildinfo.Dev
)

func build() buildinfo.Info {
	return buildinfo.Info{Version: version, Commit: commit, Channel: channel}
}

const (
	modeDesktop = "desktop"
	modeServer  = "server"

	defaultDesktopListen = "127.0.0.1:47800"
	defaultServerListen  = "0.0.0.0:47800"
	defaultServerConfig  = "/config"
)

// options are the command-line flags; each also reads an HSADMIN_*
// environment variable, and a flag given on the command line wins.
type options struct {
	mode           string
	listen         string
	configDir      string
	noBrowser      bool
	poll           time.Duration
	tlsCert        string
	tlsKey         string
	trustedProxies string
	allowedHosts   string
}

func env(name, def string) string {
	if v, ok := os.LookupEnv(name); ok && v != "" {
		return v
	}
	return def
}

func parseFlags(fs *flag.FlagSet, args []string) (options, bool, error) {
	var o options
	pollDefault, err := time.ParseDuration(env("HSADMIN_POLL", "5s"))
	if err != nil {
		return o, false, fmt.Errorf("HSADMIN_POLL: %w", err)
	}
	fs.StringVar(&o.mode, "mode", env("HSADMIN_MODE", modeDesktop), "desktop (loopback, one-time link, OS keyring) or server (network, password; for containers) [HSADMIN_MODE]")
	fs.StringVar(&o.listen, "listen", env("HSADMIN_LISTEN", ""), "address to serve the UI on (default "+defaultDesktopListen+", server mode "+defaultServerListen+") [HSADMIN_LISTEN]")
	fs.StringVar(&o.configDir, "config-dir", env("HSADMIN_CONFIG_DIR", ""), "configuration directory (default: the user's config directory, server mode "+defaultServerConfig+") [HSADMIN_CONFIG_DIR]")
	fs.BoolVar(&o.noBrowser, "no-browser", false, "desktop mode: do not open a browser; print the sign-in URL instead")
	fs.DurationVar(&o.poll, "poll", pollDefault, "how often to ask headscale for changes [HSADMIN_POLL]")
	fs.StringVar(&o.tlsCert, "tls-cert", env("HSADMIN_TLS_CERT", ""), "server mode: certificate file (PEM) to serve HTTPS [HSADMIN_TLS_CERT]")
	fs.StringVar(&o.tlsKey, "tls-key", env("HSADMIN_TLS_KEY", ""), "server mode: private key file (PEM) for -tls-cert [HSADMIN_TLS_KEY]")
	fs.StringVar(&o.trustedProxies, "trusted-proxies", env("HSADMIN_TRUSTED_PROXIES", ""), "server mode: comma-separated IPs or CIDRs of reverse proxies whose X-Forwarded-* headers count [HSADMIN_TRUSTED_PROXIES]")
	fs.StringVar(&o.allowedHosts, "allowed-hosts", env("HSADMIN_ALLOWED_HOSTS", ""), "server mode: comma-separated host names the UI may be reached at (default: any) [HSADMIN_ALLOWED_HOSTS]")
	showVersion := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		return o, false, err
	}
	switch o.mode {
	case modeDesktop:
		if o.listen == "" {
			o.listen = defaultDesktopListen
		}
		if o.tlsCert != "" || o.tlsKey != "" || o.trustedProxies != "" || o.allowedHosts != "" {
			return o, false, errors.New("-tls-cert, -tls-key, -trusted-proxies and -allowed-hosts are for -mode server only")
		}
	case modeServer:
		if o.listen == "" {
			o.listen = defaultServerListen
		}
		if o.configDir == "" {
			o.configDir = defaultServerConfig
		}
		if (o.tlsCert == "") != (o.tlsKey == "") {
			return o, false, errors.New("-tls-cert and -tls-key must be given together")
		}
	default:
		return o, false, fmt.Errorf("-mode %q: use desktop or server", o.mode)
	}
	return o, *showVersion, nil
}

func main() {
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "healthcheck":
			if err := healthcheck(args[1:]); err != nil {
				fmt.Fprintln(os.Stderr, "hsadmin healthcheck:", err)
				os.Exit(1)
			}
			return
		case "reset-password":
			if err := resetPassword(args[1:]); err != nil {
				fmt.Fprintln(os.Stderr, "hsadmin reset-password:", err)
				os.Exit(1)
			}
			return
		}
	}
	o, showVersion, err := parseFlags(flag.CommandLine, args)
	if err != nil {
		launcher.Fatal(err)
	}
	if showVersion {
		fmt.Printf("hsadmin %s (headscale %s.x, %s)\n", build(), headscale.SupportedSeries, runtime.Version())
		return
	}
	if o.mode == modeServer {
		err = runServer(o)
	} else {
		err = runDesktop(o)
	}
	if err != nil {
		launcher.Fatal(err)
	}
}

func runDesktop(o options) error {
	if o.poll < time.Second {
		return errors.New("-poll must be at least 1s")
	}
	if err := checkLoopback(o.listen); err != nil {
		return err
	}
	dir, err := config.Dir(o.configDir)
	if err != nil {
		return err
	}
	if err := config.Ensure(dir); err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))

	// A second start hands over to the running instance.
	ctx := context.Background()
	if u, err := launcher.AskRunning(ctx, dir); err == nil {
		fmt.Println("hsadmin is already running:", u)
		if !o.noBrowser {
			return launcher.OpenBrowser(u)
		}
		return nil
	} else if !errors.Is(err, launcher.ErrNoInstance) {
		log.Warn("ignoring instance file", "err", err)
	}

	ln, err := net.Listen("tcp", o.listen)
	if err != nil {
		return fmt.Errorf("cannot listen on %s (is another program using the port? try -listen 127.0.0.1:47801): %w", o.listen, err)
	}
	addr := ln.Addr().String()

	store, err := envStore(log)
	if err != nil {
		return err
	}
	if store == nil {
		store = secret.Keyring{}
	}

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	poller := live.New(o.poll)
	control := randomSecret()
	srv, err := server.New(server.Options{
		ListenAddr:    addr,
		ConfigDir:     dir,
		Secrets:       store,
		Poller:        poller,
		PollInterval:  o.poll,
		HTTPClient:    headscale.NewHTTPClient(),
		ControlSecret: control,
		Logger:        log,
		FixedServer:   os.Getenv("HSADMIN_SERVER"),
		Build:         build(),
	})
	if err != nil {
		return err
	}
	if err := srv.Connect(); err != nil {
		log.Warn("saved connection not usable; open setup", "err", err)
	}
	go poller.Run(ctx)

	if err := launcher.Write(dir, launcher.Instance{PID: os.Getpid(), URL: "http://" + addr, Control: control}); err != nil {
		return err
	}
	defer launcher.Remove(dir, control)

	hs := newHTTPServer(ctx, srv.Handler())
	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(ln) }()

	u := srv.LaunchURL()
	fmt.Printf("hsadmin %s is running on http://%s\nSign-in link (valid once, for 2 minutes): %s\nPress Ctrl+C to stop.\n", build(), addr, u)
	if !o.noBrowser {
		if err := launcher.OpenBrowser(u); err != nil {
			log.Warn("could not open the browser; open the link above yourself", "err", err)
		}
	}
	return serveUntilDone(ctx, hs, errc)
}

func runServer(o options) error {
	if o.poll < time.Second {
		return errors.New("-poll must be at least 1s")
	}
	if _, _, err := net.SplitHostPort(o.listen); err != nil {
		return fmt.Errorf("-listen %q: %w", o.listen, err)
	}
	proxies, err := parsePrefixes(o.trustedProxies)
	if err != nil {
		return fmt.Errorf("-trusted-proxies: %w", err)
	}
	if err := config.Ensure(o.configDir); err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))

	store, err := envStore(log)
	if err != nil {
		return err
	}
	if store == nil {
		// No OS keyring in a container: the key comes from the environment.
		store = secret.Env{}
		log.Warn("no API key: set HSADMIN_API_KEY or HSADMIN_API_KEY_FILE and restart")
	}

	var tlsConfig *tls.Config
	if o.tlsCert != "" {
		cert, err := tls.LoadX509KeyPair(o.tlsCert, o.tlsKey)
		if err != nil {
			return fmt.Errorf("load TLS certificate: %w", err)
		}
		tlsConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	poller := live.New(o.poll)
	srv, err := server.New(server.Options{
		ListenAddr:     o.listen,
		ConfigDir:      o.configDir,
		Secrets:        store,
		Poller:         poller,
		PollInterval:   o.poll,
		HTTPClient:     headscale.NewHTTPClient(),
		Logger:         log,
		ServerMode:     true,
		AllowedHosts:   splitList(o.allowedHosts),
		TrustedProxies: proxies,
		FixedServer:    os.Getenv("HSADMIN_SERVER"),
		Build:          build(),
	})
	if err != nil {
		return err
	}
	if err := srv.Connect(); err != nil {
		log.Warn("saved connection not usable; open setup", "err", err)
	}
	go poller.Run(ctx)

	ln, err := net.Listen("tcp", o.listen)
	if err != nil {
		return fmt.Errorf("cannot listen on %s: %w", o.listen, err)
	}
	scheme := "http"
	if tlsConfig != nil {
		ln = tls.NewListener(ln, tlsConfig)
		scheme = "https"
	}
	hs := newHTTPServer(ctx, srv.Handler())
	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(ln) }()

	log.Info("hsadmin is running", "version", build().String(), "mode", modeServer, "listen", ln.Addr().String(), "scheme", scheme)
	if p := srv.PendingSetupPath(); p != "" {
		// Plain text as well, so it is easy to copy from `docker logs`.
		fmt.Printf("\nSet the sign-in password once with this link (replace <address> with the address you reach hsadmin at):\n  %s://<address>:%s%s\n\n",
			scheme, portOf(ln.Addr().String()), p)
	}
	return serveUntilDone(ctx, hs, errc)
}

// envStore returns the API key store from HSADMIN_API_KEY_FILE or
// HSADMIN_API_KEY, or nil if neither is set.
func envStore(log *slog.Logger) (secret.Store, error) {
	if f := os.Getenv("HSADMIN_API_KEY_FILE"); f != "" {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("HSADMIN_API_KEY_FILE: %w", err)
		}
		k := strings.TrimSpace(string(data))
		if k == "" {
			return nil, fmt.Errorf("HSADMIN_API_KEY_FILE: %s is empty", f)
		}
		log.Info("using the API key from HSADMIN_API_KEY_FILE")
		return secret.Env{Key: k}, nil
	}
	if k := strings.TrimSpace(os.Getenv("HSADMIN_API_KEY")); k != "" {
		log.Info("using the API key from HSADMIN_API_KEY")
		return secret.Env{Key: k}, nil
	}
	return nil, nil
}

func newHTTPServer(ctx context.Context, h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
}

func serveUntilDone(ctx context.Context, hs *http.Server, errc <-chan error) error {
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := hs.Shutdown(shutdownCtx); err != nil {
		_ = hs.Close()
	}
	return nil
}

// healthcheck asks the server on this machine whether it answers. It reads
// the same flags and environment as the server, so in the container it
// needs no arguments.
func healthcheck(args []string) error {
	o, _, err := parseFlags(flag.NewFlagSet("healthcheck", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	scheme := "http"
	client := &http.Client{Timeout: 3 * time.Second}
	if o.tlsCert != "" {
		scheme = "https"
		tc, err := healthcheckTLS(o.tlsCert)
		if err != nil {
			return err
		}
		client.Transport = &http.Transport{TLSClientConfig: tc}
	}
	resp, err := client.Get(scheme + "://127.0.0.1:" + portOf(o.listen) + "/__hsa/ping")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"hsadmin"`) {
		return fmt.Errorf("unexpected answer: %s", resp.Status)
	}
	return nil
}

// healthcheckTLS verifies the server against the certificate file it was
// started with rather than the system roots: the certificate names the NAS,
// not 127.0.0.1, and may be self-signed. Every certificate in the file is a
// trust anchor, and the leaf's first name is the expected server name.
func healthcheckTLS(certFile string) (*tls.Config, error) {
	data, err := os.ReadFile(certFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	var leaf *x509.Certificate
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", certFile, err)
		}
		if leaf == nil {
			leaf = c
		}
		pool.AddCert(c)
	}
	if leaf == nil {
		return nil, fmt.Errorf("%s: no certificate", certFile)
	}
	var name string
	switch {
	case len(leaf.DNSNames) > 0:
		// A wildcard name stands for any single label.
		name = leaf.DNSNames[0]
		if rest, ok := strings.CutPrefix(name, "*."); ok {
			name = "healthcheck." + rest
		}
	case len(leaf.IPAddresses) > 0:
		name = leaf.IPAddresses[0].String()
	default:
		return nil, fmt.Errorf("%s: the certificate names no host", certFile)
	}
	return &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS12}, nil
}

// resetPassword removes the sign-in password and all sessions.
func resetPassword(args []string) error {
	o, _, err := parseFlags(flag.NewFlagSet("reset-password", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	if o.mode != modeServer {
		return errors.New("only for -mode server (set HSADMIN_MODE=server or pass -mode server)")
	}
	cfg, err := config.Load(o.configDir)
	if err != nil {
		return err
	}
	cfg.Password = ""
	if err := config.Save(o.configDir, cfg); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(o.configDir, "sessions.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fmt.Println("Password removed. Restart hsadmin (the container); its log then shows a new setup link.")
	return nil
}

func portOf(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "47800"
	}
	return port
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// parsePrefixes reads a comma-separated list of IPs and CIDRs.
func parsePrefixes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range splitList(s) {
		if strings.Contains(f, "/") {
			p, err := netip.ParsePrefix(f)
			if err != nil {
				return nil, err
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(f)
		if err != nil {
			return nil, err
		}
		out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
	}
	return out, nil
}

// checkLoopback refuses any listen address that is not loopback: the UI has
// full admin rights over the tailnet.
func checkLoopback(listen string) error {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("-listen %q: %w", listen, err)
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("-listen %q refused: only loopback IP addresses such as 127.0.0.1 are allowed (use -mode server for a NAS container)", listen)
	}
	return nil
}

func randomSecret() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return fmt.Sprintf("%x", b)
}
