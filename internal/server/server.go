// Package server is hsadmin's web UI: htmx pages backed by the headscale
// API. In desktop mode it is served on loopback and signs in with a one-time
// link; in server mode (a NAS container) it is served on the network and
// signs in with a password.
package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nanosonde/hsadmin/internal/auth"
	"github.com/nanosonde/hsadmin/internal/buildinfo"
	"github.com/nanosonde/hsadmin/internal/config"
	"github.com/nanosonde/hsadmin/internal/headscale"
	"github.com/nanosonde/hsadmin/internal/i18n"
	"github.com/nanosonde/hsadmin/internal/live"
	"github.com/nanosonde/hsadmin/internal/policyhistory"
	"github.com/nanosonde/hsadmin/internal/secret"
	"github.com/nanosonde/hsadmin/web"
)

// Options configures a Server.
type Options struct {
	// ListenAddr is the address the listener is bound to, e.g. 127.0.0.1:47800.
	ListenAddr string
	ConfigDir  string
	Secrets    secret.Store
	Poller     *live.Poller
	// PollInterval is shown to the user; the poller owns the real ticker.
	PollInterval time.Duration
	// HTTPClient talks to headscale; nil means headscale.NewHTTPClient().
	HTTPClient *http.Client
	// ControlSecret authorizes POST /__hsa/launch (see instance.json).
	// Desktop mode only.
	ControlSecret string
	Logger        *slog.Logger
	Now           func() time.Time

	// ServerMode serves the UI on the network with password sign-in
	// instead of the desktop's one-time link.
	ServerMode bool
	// AllowedHosts restricts the Host header in server mode (names or
	// name:port); empty allows any.
	AllowedHosts []string
	// TrustedProxies are reverse proxies whose X-Forwarded-Proto, -Host and
	// -For headers count (server mode).
	TrustedProxies []netip.Prefix
	// FixedServer is the headscale address from HSADMIN_SERVER. When set,
	// setup cannot change it.
	FixedServer string
	// Build is shown at the bottom of every page once signed in.
	Build buildinfo.Info
}

// Server holds the UI state. Create it with New.
type Server struct {
	listenAddr    string
	configDir     string
	secrets       secret.Store
	poller        *live.Poller
	pollInterval  time.Duration
	hc            *http.Client
	controlSecret string
	log           *slog.Logger
	now           func() time.Time
	build         buildinfo.Info

	serverMode     bool
	trustedProxies []netip.Prefix
	fixedServer    *url.URL
	sessions       *auth.Sessions
	limiter        *auth.Limiter

	// pages and partials hold one template set per language.
	pages        map[i18n.Lang]map[string]*template.Template
	partials     map[i18n.Lang]*template.Template
	allowedHosts map[string]bool
	handler      http.Handler
	history      *policyhistory.Store
	// policyMu serializes policy saves, draftMu changes to the draft.
	policyMu sync.Mutex
	draftMu  sync.Mutex
	// configMu serializes reading and writing config.json.
	configMu sync.Mutex

	mu     sync.Mutex
	tokens map[string]time.Time
	// setupToken signs in once to set the first password (server mode).
	setupToken string
	server     *url.URL          // configured headscale base URL, nil if none
	hsClient   *headscale.Client // client for server, nil if none
	draft      *policyDraft      // unsaved structured policy changes
	settings   settings          // language and theme
}

// New builds the server and its routes.
func New(o Options) (*Server, error) {
	if o.Poller == nil || o.Secrets == nil {
		return nil, errors.New("server: Poller and Secrets are required")
	}
	s := &Server{
		listenAddr:     o.ListenAddr,
		configDir:      o.ConfigDir,
		secrets:        o.Secrets,
		poller:         o.Poller,
		pollInterval:   o.PollInterval,
		hc:             o.HTTPClient,
		controlSecret:  o.ControlSecret,
		log:            o.Logger,
		now:            o.Now,
		build:          o.Build,
		serverMode:     o.ServerMode,
		trustedProxies: o.TrustedProxies,
		tokens:         map[string]time.Time{},
	}
	if o.ServerMode {
		s.allowedHosts = map[string]bool{}
		for _, h := range o.AllowedHosts {
			if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
				s.allowedHosts[h] = true
			}
		}
	} else {
		s.allowedHosts = allowedHostsFor(o.ListenAddr)
	}
	if o.FixedServer != "" {
		u, err := headscale.NormalizeServerURL(o.FixedServer)
		if err != nil {
			return nil, fmt.Errorf("HSADMIN_SERVER: %w", err)
		}
		s.fixedServer = u
	}
	if s.hc == nil {
		s.hc = headscale.NewHTTPClient()
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.pollInterval == 0 {
		s.pollInterval = 5 * time.Second
	}
	s.history = policyhistory.New(filepath.Join(o.ConfigDir, "policy-history"), s.now)
	sessionFile := ""
	if s.serverMode {
		sessionFile = filepath.Join(o.ConfigDir, "sessions.json")
	}
	sessions, err := auth.NewSessions(sessionFile, s.now)
	if err != nil {
		return nil, err
	}
	s.sessions = sessions
	s.limiter = auth.NewLimiter(s.now)
	if cfg, err := config.Load(o.ConfigDir); err == nil {
		s.settings = settingsFrom(cfg)
	}
	if d, err := s.loadDraft(); err != nil {
		s.log.Warn("policy draft not restored", "err", err)
	} else {
		s.draft = d
	}
	if err := s.parseTemplates(); err != nil {
		return nil, err
	}

	static, err := fs.Sub(web.FS, "static")
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /__hsa/ping", s.handlePing)
	if s.serverMode {
		mux.HandleFunc("GET /login", s.handleLoginForm)
		mux.HandleFunc("POST /login", s.handleLogin)
		mux.HandleFunc("POST /logout", s.handleLogout)
		mux.HandleFunc("GET /setup-password", s.handleSetupPasswordForm)
		mux.HandleFunc("POST /setup-password", s.handleSetupPassword)
		mux.HandleFunc("POST /settings/password", s.handlePasswordChange)
		s.ensureSetupToken(false)
	} else {
		mux.HandleFunc("GET /auth", s.handleAuth)
		mux.HandleFunc("POST /__hsa/launch", s.handleLaunch)
	}
	mux.HandleFunc("GET /{$}", s.handleRoot)
	mux.HandleFunc("GET /setup", s.handleSetupForm)
	mux.HandleFunc("POST /setup", s.handleSetup)
	mux.HandleFunc("POST /settings", s.handleSettings)
	mux.HandleFunc("GET /machines", s.handleMachines)
	mux.HandleFunc("GET /machines/rows", s.handleMachineRows)
	mux.HandleFunc("GET /machines/register", s.deferred(s.handleRegisterForm, s.registerSkeleton))
	mux.HandleFunc("POST /machines/register", s.handleRegister)
	mux.HandleFunc("GET /machines/{id}", s.deferred(s.handleMachine, s.machineSkeleton))
	mux.HandleFunc("GET /machines/{id}/overview", s.handleMachineOverview)
	mux.HandleFunc("POST /machines/{id}", s.handleMachineAction)
	mux.HandleFunc("GET /users", s.deferred(s.handleUsers, s.usersSkeleton))
	mux.HandleFunc("POST /users", s.handleUsersAction)
	mux.HandleFunc("GET /users/{id}", s.deferred(s.handleUser, s.userSkeleton))
	mux.HandleFunc("POST /users/{id}", s.handleUserAction)
	mux.HandleFunc("GET /keys", s.deferred(s.handleKeys, s.keysSkeleton))
	mux.HandleFunc("POST /keys", s.handleKeysAction)
	mux.HandleFunc("GET /policy", s.deferred(s.handlePolicy, s.policySkeleton))
	mux.HandleFunc("POST /policy", s.handlePolicyAction)
	mux.HandleFunc("GET /policy/history", s.deferred(s.handlePolicyHistory, s.policyHistorySkeleton))
	mux.HandleFunc("GET /policy/history/{id}", s.deferred(s.handlePolicyVersion, s.policyVersionSkeleton))
	mux.HandleFunc("POST /policy/draft", s.handleDraft)
	mux.HandleFunc("GET /policy/{tab}", s.deferred(s.handlePolicyTab, s.policyTabSkeleton))
	mux.HandleFunc("POST /policy/{tab}", s.handlePolicyTabAction)
	mux.HandleFunc("GET /events", s.handleEvents)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.notFound(w, r)
	})
	s.handler = s.secure(mux)
	return s, nil
}

// Handler returns the HTTP handler with all security checks applied.
func (s *Server) Handler() http.Handler { return s.handler }

// Connect loads the saved server and API key and starts polling. Without a
// saved configuration the UI starts in setup.
func (s *Server) Connect() error {
	cfg, err := config.Load(s.configDir)
	if err != nil {
		return err
	}
	var u *url.URL
	switch {
	case s.fixedServer != nil:
		u = s.fixedServer
	case cfg.Server == "":
		return nil
	default:
		if u, err = headscale.NormalizeServerURL(cfg.Server); err != nil {
			return fmt.Errorf("saved server address: %w", err)
		}
	}
	key, err := s.secrets.Get(u.String())
	if errors.Is(err, secret.ErrNotFound) {
		s.log.Info("no API key stored; setup needed", "server", u.String())
		return nil
	}
	if err != nil {
		return err
	}
	s.use(u, key)
	return nil
}

func (s *Server) use(u *url.URL, key string) {
	c := headscale.New(u, key, s.hc)
	s.mu.Lock()
	s.server = u
	s.hsClient = c
	s.mu.Unlock()
	s.poller.SetSource(c)
}

func (s *Server) configuredServer() *url.URL {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.server
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if s.configuredServer() == nil {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/machines", http.StatusSeeOther)
}

// --- rendering ---

func (s *Server) parseTemplates() error {
	s.pages = map[i18n.Lang]map[string]*template.Template{}
	s.partials = map[i18n.Lang]*template.Template{}
	for _, l := range i18n.Langs {
		funcs := l.Funcs()
		funcs["entryHelp"] = entryHelp
		funcs["policyTabs"] = func() []tabLink { return policyTabs }
		// seq n is 0 … n-1, for repeating placeholders.
		funcs["seq"] = func(n int) []int { return make([]int, n) }
		funcs["deleteArgs"] = func(action, rev, name string) deleteArgs { return deleteArgs{action, rev, name} }
		base, err := template.New("").Funcs(funcs).ParseFS(web.FS, "templates/layout.html", "templates/partials/*.html")
		if err != nil {
			return fmt.Errorf("parse templates: %w", err)
		}
		s.partials[l] = base
		s.pages[l] = map[string]*template.Template{}
		for _, p := range []string{"machines", "machine", "register", "users", "user", "keys", "policy", "policy-history", "policy-version",
			"policy-rules", "policy-groups", "policy-tags", "policy-hosts", "policy-ssh", "policy-approvers",
			"policy-grants", "policy-nodeattrs", "policy-tests", "policy-diagram", "setup", "message", "login", "password"} {
			t, err := base.Clone()
			if err == nil {
				_, err = t.ParseFS(web.FS, "templates/"+p+".html")
			}
			if err != nil {
				return fmt.Errorf("parse template %s: %w", p, err)
			}
			s.pages[l][p] = t
		}
	}
	return nil
}

// deleteArgs is what the "delete-named" template needs.
type deleteArgs struct{ Action, Rev, Name string }

// pageData is what the layout and every page template receive.
type pageData struct {
	// Lang, Theme, ServerMode and Build are set by renderPage.
	Lang       i18n.Lang
	Theme      string // "light", "dark" or "" to follow the system
	ServerMode bool
	Build      buildinfo.Info
	// SignedOut hides the navigation, status and version (login pages).
	SignedOut bool
	Login     loginView
	Title     string
	Nav       string
	Live      bool
	Status    statusView
	Machines  machinesView
	Machine   machineView
	Register  registerView
	Users     usersView
	User      userView
	Keys      keysView
	Policy    policyView
	// PolicyTab is a structured policy page.
	PolicyTab policyTabView
	History   historyView
	Setup     setupView
	Message   string
	// Notice is a success message, Error a failed action's explanation.
	Notice string
	Error  string
	// Retry is set by renderPage when the page could not be loaded from
	// headscale: app.js reloads it once the connection is back.
	Retry bool
	// PollEvery describes the poll interval, e.g. "5 s".
	PollEvery string
	// Loading marks a skeleton (see deferred): the templates show
	// placeholders where headscale's data goes. Load is the address the
	// skeleton then loads the page from.
	Loading bool
	Load    string
}

// renderPage renders a page in the request's language. It fills in Lang,
// Theme and the header's Status.
func (s *Server) renderPage(w http.ResponseWriter, r *http.Request, code int, page string, d pageData) {
	d.Lang = s.lang(r)
	d.Theme = s.currentSettings().Theme
	d.ServerMode = s.serverMode
	d.Build = s.build
	if s.serverMode && !d.SignedOut && !s.validSession(r) {
		d.SignedOut = true // e.g. an expired setup link: no navigation
	}
	d.Status = s.statusView(s.poller.Snapshot(), d.Lang)
	if isSkeleton(r) {
		d.Loading, d.Load = true, r.URL.RequestURI()
		code = http.StatusOK // htmx swaps only successful answers
	}
	if d.Live && r.Method == http.MethodGet && !d.Loading {
		// Never with the policy editor on the page: it may hold new text.
		failed := d.Error != "" && !d.Policy.Loaded
		if failed {
			s.poller.Refresh()
		}
		d.Retry = failed || (code == http.StatusNotFound && d.Status.Conn != "up")
	}
	var buf bytes.Buffer
	if err := s.pages[d.Lang][page].ExecuteTemplate(&buf, "layout", d); err != nil {
		s.log.Error("render page", "page", page, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeHTML(w, code, buf.Bytes())
}

// keepPage answers a form with msg alone, so that the page stays as it is,
// with everything typed there. For actions that failed before the page could
// be built again. It returns false if the browser did not send the form
// through htmx and needs a whole page.
func (s *Server) keepPage(w http.ResponseWriter, r *http.Request, msg string) bool {
	if r.Header.Get("HX-Request") != "true" {
		return false
	}
	s.poller.Refresh() // if the connection is gone, show that now
	w.Header().Set("HX-Reswap", "none")
	w.Header().Set("HX-Push-Url", "false")
	s.renderPartial(w, r, "action-error", msg)
	return true
}

func (s *Server) renderPartial(w http.ResponseWriter, r *http.Request, name string, data any) {
	b, err := s.partial(s.lang(r), name, data)
	if err != nil {
		s.log.Error("render partial", "name", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeHTML(w, http.StatusOK, b)
}

func (s *Server) partial(l i18n.Lang, name string, data any) ([]byte, error) {
	var buf bytes.Buffer
	err := s.partials[l].ExecuteTemplate(&buf, name, data)
	return buf.Bytes(), err
}

// renderMessage shows a page with a title and a message, both translated
// in the template.
func (s *Server) renderMessage(w http.ResponseWriter, r *http.Request, code int, title, msg string) {
	s.renderPage(w, r, code, "message", pageData{Title: title, Message: msg})
}

func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	s.renderMessage(w, r, http.StatusNotFound, i18n.M("Not found"), i18n.M("This page does not exist."))
}

func writeHTML(w http.ResponseWriter, code int, b []byte) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_, _ = w.Write(b)
}

// checkCtx bounds the requests the setup form makes to headscale.
func checkCtx(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), 20*time.Second)
}
