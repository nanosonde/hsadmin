package server

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/nanosonde/hsadmin/internal/config"
	"github.com/nanosonde/hsadmin/internal/headscale"
	"github.com/nanosonde/hsadmin/internal/i18n"
	"github.com/nanosonde/hsadmin/internal/secret"
)

// refreshEvery re-renders live fragments even without changes, so relative
// times such as "5 min ago" stay current.
const refreshEvery = 30 * time.Second

func (s *Server) handleMachines(w http.ResponseWriter, r *http.Request) {
	if s.configuredServer() == nil {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	s.poller.Fresh(r.Context())
	snap := s.poller.Snapshot()
	s.renderPage(w, r, http.StatusOK, "machines", pageData{
		Title:     i18n.M("Machines"),
		Nav:       "machines",
		Live:      true,
		Notice:    noticeFrom(r),
		Machines:  s.machinesView(snap, filterFrom(r), s.lang(r)),
		PollEvery: fmt.Sprintf("%d s", int(s.pollInterval.Seconds())),
	})
}

// handleMachineRows returns the table body for the current filter, plus the
// counts as an out-of-band swap.
func (s *Server) handleMachineRows(w http.ResponseWriter, r *http.Request) {
	v := s.machinesView(s.poller.Snapshot(), filterFrom(r), s.lang(r))
	v.OOB = true
	s.renderPartial(w, r, "rows", v)
}

// handleEvents streams server-sent events: "status" carries the header's
// status fragment, "machines" tells the table to re-fetch its rows.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")

	l := s.lang(r)
	updates, cancel := s.poller.Subscribe()
	defer cancel()

	send := func() error {
		snap := s.poller.Snapshot()
		status, err := s.partial(l, "status", s.statusView(snap, l))
		if err != nil {
			return err
		}
		if err := writeEvent(w, "status", string(status)); err != nil {
			return err
		}
		if err := writeEvent(w, "machines", strconv.FormatUint(snap.Gen, 10)); err != nil {
			return err
		}
		return rc.Flush()
	}

	w.WriteHeader(http.StatusOK)
	if err := send(); err != nil {
		return
	}
	tick := time.NewTicker(refreshEvery)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-updates:
		case <-tick.C:
		}
		if err := send(); err != nil {
			return
		}
	}
}

// writeEvent writes one SSE event; every line of data gets its own field.
func writeEvent(w io.Writer, name, data string) error {
	var b strings.Builder
	b.WriteString("event: ")
	b.WriteString(name)
	b.WriteByte('\n')
	data = strings.ReplaceAll(data, "\r", "")
	for _, line := range strings.Split(data, "\n") {
		b.WriteString("data: ")
		b.WriteString(line)
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	_, err := io.WriteString(w, b.String())
	return err
}

// --- setup ---

// setupView is the connection form and the display settings. The API key
// is never sent back.
type setupView struct {
	Server     string
	Error      string
	StoreName  string
	KeyFromEnv bool
	HasKey     bool
	// Key describes the API key in use, if headscale lists it.
	Key *apiKeyView
	// Settings.
	Language      string
	Theme         string
	SettingsError string
	// Server mode: the key comes only from the container's environment,
	// KeyMissing if it has none; ServerFixed if HSADMIN_SERVER sets the
	// address. PasswordError belongs to the password form.
	ServerMode    bool
	KeyMissing    bool
	ServerFixed   bool
	PasswordError string
}

// apiKeyView is what the settings page tells about the API key in use.
type apiKeyView struct {
	Prefix  string
	Expires string // date, "" if it never expires
	In      string // "in 5 days", "expired"
	Class   string
	// Advice suggests a key of 90 days or less: the key in use never
	// expires, or lives longer than that.
	Advice bool
}

// maxKeyLife is the API key lifetime the settings page suggests at most.
const maxKeyLife = 90 * 24 * time.Hour

func (s *Server) setupView(server string, l i18n.Lang) setupView {
	_, env := s.secrets.(secret.Env)
	st := s.currentSettings()
	v := setupView{Server: server, StoreName: s.secrets.Describe(), KeyFromEnv: env, Language: st.Language, Theme: st.Theme,
		ServerMode: s.serverMode, ServerFixed: s.fixedServer != nil}
	if env {
		if _, err := s.secrets.Get(""); err != nil {
			v.KeyMissing = true
		}
	}
	if s.fixedServer != nil {
		v.Server = s.fixedServer.String()
	}
	if u := s.configuredServer(); u != nil {
		if v.Server == "" {
			v.Server = u.String()
		}
		v.HasKey = true
	}
	if k := s.poller.Snapshot().APIKey; k != nil && v.HasKey {
		kv := &apiKeyView{Prefix: strings.TrimSuffix(k.Prefix, "***")}
		now := s.now()
		if k.Expiration == nil || k.Expiration.IsZero() {
			kv.In, kv.Class, kv.Advice = l.T("never expires"), "text-warning-emphasis", true
		} else {
			kv.Expires = l.DateTime(*k.Expiration)
			left := k.Expiration.Sub(now)
			switch {
			case left <= 0:
				kv.In, kv.Class = l.T("expired"), "text-danger"
			case left < warnBefore:
				kv.In, kv.Class = inDuration(l, left), "text-warning-emphasis"
			default:
				kv.In = inDuration(l, left)
			}
			if k.CreatedAt != nil && k.Expiration.Sub(*k.CreatedAt) > maxKeyLife+24*time.Hour {
				kv.Advice = true
			}
		}
		v.Key = kv
	}
	return v
}

func (s *Server) handleSetupForm(w http.ResponseWriter, r *http.Request) {
	v := s.setupView("", s.lang(r))
	s.renderSetup(w, r, http.StatusOK, v)
}

func (s *Server) renderSetup(w http.ResponseWriter, r *http.Request, code int, v setupView) {
	s.renderPage(w, r, code, "setup", pageData{
		Title:  i18n.M("Settings"),
		Nav:    "setup",
		Notice: noticeFrom(r),
		Setup:  v,
	})
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	serverIn := r.PostFormValue("server")
	key := strings.TrimSpace(r.PostFormValue("api_key"))
	l := s.lang(r)
	v := s.setupView(serverIn, l)
	fail := func(msg string) {
		v.Error = msg
		// 200, not 422: htmx does not swap error responses by default.
		s.renderSetup(w, r, http.StatusOK, v)
	}

	u, err := headscale.NormalizeServerURL(serverIn)
	if err != nil {
		fail(l.Err(err))
		return
	}
	if s.fixedServer != nil && u.String() != s.fixedServer.String() {
		fail(i18n.M("The server address is set by HSADMIN_SERVER and cannot be changed here."))
		return
	}
	v.Server = u.String()
	old := s.configuredServer()
	if key == "" {
		// Keep the stored key when only re-checking the same server, or use
		// the key from the environment.
		if v.KeyFromEnv || (old != nil && old.String() == u.String()) {
			key, _ = s.secrets.Get(u.String())
		}
		if key == "" && v.KeyMissing {
			fail(i18n.M("No API key: start hsadmin with HSADMIN_API_KEY or HSADMIN_API_KEY_FILE set."))
			return
		}
		if key == "" {
			fail(i18n.M("Enter the API key."))
			return
		}
	} else if s.serverMode {
		// Server mode takes the key from the environment only.
		key, _ = s.secrets.Get(u.String())
		if key == "" {
			fail(i18n.M("No API key: start hsadmin with HSADMIN_API_KEY or HSADMIN_API_KEY_FILE set."))
			return
		}
	}
	if !strings.HasPrefix(key, "hskey-api-") || strings.ContainsAny(key, " \t\r\n") {
		fail(i18n.M("This does not look like a headscale API key (they start with hskey-api-)."))
		return
	}

	ctx, cancel := checkCtx(r)
	defer cancel()
	c := headscale.New(u, key, s.hc)
	if err := c.Health(ctx); err != nil {
		fail(l.Err(err))
		return
	}
	ver, err := c.Version(ctx)
	if err == nil {
		err = headscale.CheckSupported(ver)
	}
	if err != nil {
		fail(l.Err(err))
		return
	}
	if _, err := c.Nodes(ctx); err != nil {
		fail(l.Err(err))
		return
	}

	if err := s.secrets.Set(u.String(), key); err != nil && !errors.Is(err, secret.ErrReadOnly) {
		fail(l.Err(err))
		return
	}
	s.configMu.Lock()
	cfg, err := config.Load(s.configDir)
	if err == nil {
		cfg.Server = u.String()
		err = config.Save(s.configDir, cfg)
	}
	s.configMu.Unlock()
	if err != nil {
		fail(l.Err(err))
		return
	}
	if old != nil && old.String() != u.String() {
		if err := s.secrets.Delete(old.String()); err != nil && !errors.Is(err, secret.ErrReadOnly) {
			s.log.Warn("could not remove the old server's API key", "server", old.String(), "err", err)
		}
	}
	s.log.Info("connected", "server", u.String(), "headscale", ver.Version)
	s.use(u, key)

	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("HX-Redirect", "/machines")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, "/machines", http.StatusSeeOther)
}
