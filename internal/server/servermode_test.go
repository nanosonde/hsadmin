package server

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/nanosonde/hsadmin/internal/auth"
	"github.com/nanosonde/hsadmin/internal/config"
	"github.com/nanosonde/hsadmin/internal/live"
	"github.com/nanosonde/hsadmin/internal/secret"
)

const (
	nasHost   = "tower.local:47800"
	proxyAddr = "10.0.0.2"
	password  = "correct horse battery"
)

// serverEnv is a server-mode Server as in a NAS container.
type serverEnv struct {
	t   *testing.T
	s   *Server
	dir string
	hs  *fakeHS
	o   Options
}

func newServerEnv(t *testing.T, mod ...func(*Options)) *serverEnv {
	t.Helper()
	hs := fakeHeadscale(t)
	e := &serverEnv{t: t, dir: t.TempDir(), hs: hs}
	e.o = Options{
		ListenAddr:     "0.0.0.0:47800",
		ConfigDir:      e.dir,
		Secrets:        secret.Env{Key: testKey},
		Poller:         live.New(time.Second),
		HTTPClient:     hs.Client(),
		ServerMode:     true,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix(proxyAddr + "/32")},
	}
	for _, m := range mod {
		m(&e.o)
	}
	e.restart()
	return e
}

// restart builds a new Server on the same config directory.
func (e *serverEnv) restart() {
	e.t.Helper()
	s, err := New(e.o)
	if err != nil {
		e.t.Fatal(err)
	}
	e.s = s
}

func (e *serverEnv) do(method, target string, form url.Values, opts ...reqOpt) *httptest.ResponseRecorder {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, target, body)
	r.Host = nasHost
	r.RemoteAddr = "192.168.1.20:50000"
	if method == http.MethodPost {
		r.Header.Set("Origin", "http://"+nasHost)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, o := range opts {
		o(r)
	}
	w := httptest.NewRecorder()
	e.s.Handler().ServeHTTP(w, r)
	return w
}

func sessionFrom(t *testing.T, w *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookie && c.Value != "" {
			return c
		}
	}
	t.Fatalf("no session cookie (%d %s)", w.Code, w.Body)
	return nil
}

// setPassword uses the setup link and returns the session it starts.
func (e *serverEnv) setPassword() *http.Cookie {
	e.t.Helper()
	p := e.s.PendingSetupPath()
	if p == "" {
		e.t.Fatal("no setup link")
	}
	u, _ := url.Parse(p)
	w := e.do(http.MethodPost, "/setup-password", url.Values{"t": {u.Query().Get("t")}, "new": {password}, "repeat": {password}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		e.t.Fatalf("set password: %d %s", w.Code, w.Body)
	}
	return sessionFrom(e.t, w)
}

func (e *serverEnv) login(pw string, opts ...reqOpt) *httptest.ResponseRecorder {
	return e.do(http.MethodPost, "/login", url.Values{"password": {pw}}, opts...)
}

func TestServerModeFirstPassword(t *testing.T) {
	e := newServerEnv(t)
	// Without a session everything leads to the login page.
	if w := e.do(http.MethodGet, "/machines", nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
		t.Fatalf("/machines: %d %s", w.Code, w.Header().Get("Location"))
	}
	if w := e.do(http.MethodGet, "/machines", nil, withHeader("HX-Request", "true")); w.Header().Get("HX-Redirect") != "/login" {
		t.Fatalf("htmx: %d %v", w.Code, w.Header())
	}
	if w := e.do(http.MethodGet, "/events", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("/events: %d", w.Code)
	}
	w := e.do(http.MethodGet, "/login", nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "No password is set yet") ||
		!strings.Contains(w.Body.String(), "not encrypted") || strings.Contains(w.Body.String(), `name="password"`) {
		t.Fatalf("login page without password: %d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), `href="/machines"`) {
		t.Fatal("navigation shown while signed out")
	}
	if w := e.login(password); strings.Contains(w.Body.String(), "Wrong password") || len(w.Result().Cookies()) > 0 {
		t.Fatal("login without a password set")
	}

	// The setup link: wrong token, mismatch, too short, then success.
	p := e.s.PendingSetupPath()
	u, _ := url.Parse(p)
	tok := u.Query().Get("t")
	if w := e.do(http.MethodGet, "/setup-password?t=wrong", nil); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), `action="/logout"`) {
		t.Fatalf("wrong token: %d", w.Code)
	}
	if w := e.do(http.MethodGet, p, nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `value="`+tok+`"`) {
		t.Fatalf("setup page: %d %s", w.Code, w.Body)
	}
	w = e.do(http.MethodPost, "/setup-password", url.Values{"t": {tok}, "new": {password}, "repeat": {password + "x"}})
	if !strings.Contains(w.Body.String(), "The two passwords differ.") {
		t.Fatalf("mismatch: %s", w.Body)
	}
	w = e.do(http.MethodPost, "/setup-password", url.Values{"t": {tok}, "new": {"short"}, "repeat": {"short"}})
	if !strings.Contains(w.Body.String(), "at least 12 characters") {
		t.Fatalf("short: %s", w.Body)
	}
	c := e.setPassword()
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Secure || c.MaxAge <= 0 {
		t.Fatalf("cookie %+v", c)
	}
	if e.s.PendingSetupPath() != "" {
		t.Fatal("setup link still pending")
	}
	if w := e.do(http.MethodGet, p, nil); w.Code != http.StatusForbidden {
		t.Fatalf("setup link reused: %d", w.Code)
	}
	cfg, _ := config.Load(e.dir)
	if !auth.VerifyPassword(cfg.Password, password) {
		t.Fatal("password not stored")
	}
	if w := e.do(http.MethodGet, "/setup", nil, withCookie(c)); w.Code != http.StatusOK {
		t.Fatalf("signed in: %d", w.Code)
	}
	// A restart with a password set makes no new link.
	e.restart()
	if e.s.PendingSetupPath() != "" {
		t.Fatal("setup link despite a password")
	}
}

func TestServerModeLoginLogoutAndRestart(t *testing.T) {
	e := newServerEnv(t)
	e.setPassword()
	w := e.login("wrong password!")
	if !strings.Contains(w.Body.String(), "Wrong password.") || len(w.Result().Cookies()) > 0 {
		t.Fatalf("wrong password: %s", w.Body)
	}
	w = e.login(password)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	c := sessionFrom(t, w)
	if w := e.do(http.MethodGet, "/login", nil, withCookie(c)); w.Code != http.StatusSeeOther {
		t.Fatalf("login page while signed in: %d", w.Code)
	}
	body := e.do(http.MethodGet, "/setup", nil, withCookie(c)).Body.String()
	for _, want := range []string{`action="/logout"`, `action="/settings/password"`, "To replace it, change the variable"} {
		if !strings.Contains(body, want) {
			t.Fatalf("settings page lacks %q", want)
		}
	}
	if strings.Contains(body, `name="api_key"`) {
		t.Fatal("API key field in server mode")
	}

	// Sessions survive a restart.
	e.restart()
	if w := e.do(http.MethodGet, "/setup", nil, withCookie(c)); w.Code != http.StatusOK {
		t.Fatalf("session lost on restart: %d", w.Code)
	}
	w = e.do(http.MethodPost, "/logout", url.Values{}, withCookie(c))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
		t.Fatalf("logout: %d", w.Code)
	}
	if w := e.do(http.MethodGet, "/setup", nil, withCookie(c)); w.Code != http.StatusSeeOther {
		t.Fatalf("session valid after logout: %d", w.Code)
	}
	// The desktop's endpoints do not exist here.
	c = sessionFrom(t, e.login(password))
	if w := e.do(http.MethodGet, "/auth?t=x", nil, withCookie(c)); w.Code != http.StatusNotFound {
		t.Fatalf("/auth: %d", w.Code)
	}
	if w := e.do(http.MethodPost, "/__hsa/launch", nil, func(r *http.Request) { r.Header.Del("Origin") }); w.Code != http.StatusNotFound {
		t.Fatalf("/__hsa/launch: %d", w.Code)
	}
}

func TestServerModeRateLimit(t *testing.T) {
	e := newServerEnv(t)
	e.setPassword()
	for i := 0; i < 5; i++ {
		e.login("wrong password!")
	}
	w := e.login(password)
	if !strings.Contains(w.Body.String(), "Too many failed attempts. Try again in 15 minutes.") || len(w.Result().Cookies()) > 0 {
		t.Fatalf("not limited: %s", w.Body)
	}
	// Another client is not affected.
	other := func(r *http.Request) { r.RemoteAddr = "192.168.1.21:50000" }
	if w := e.login(password, other); w.Code != http.StatusSeeOther {
		t.Fatalf("other client: %d", w.Code)
	}
	// Behind the trusted proxy the forwarded address counts, and a forged
	// entry left of it does not help.
	viaProxy := func(xff string) reqOpt {
		return func(r *http.Request) {
			r.RemoteAddr = proxyAddr + ":40000"
			r.Header.Set("X-Forwarded-For", xff)
		}
	}
	if w := e.login(password, viaProxy("192.168.1.20")); !strings.Contains(w.Body.String(), "Too many failed attempts") {
		t.Fatal("proxy hid the client")
	}
	if w := e.login(password, viaProxy("1.2.3.4, 192.168.1.20")); !strings.Contains(w.Body.String(), "Too many failed attempts") {
		t.Fatal("forged X-Forwarded-For accepted")
	}
	// An untrusted peer's X-Forwarded-For is ignored.
	spoof := func(r *http.Request) { r.Header.Set("X-Forwarded-For", "192.168.1.99") }
	if w := e.login(password, spoof); !strings.Contains(w.Body.String(), "Too many failed attempts") {
		t.Fatal("untrusted X-Forwarded-For accepted")
	}
}

func TestServerModeOriginAndHTTPS(t *testing.T) {
	e := newServerEnv(t)
	e.setPassword()
	// Any host name of the NAS works.
	for _, h := range []string{"192.168.1.5:47800", "tower:47800", "hsadmin.example.net"} {
		w := e.do(http.MethodPost, "/login", url.Values{"password": {password}}, func(r *http.Request) {
			r.Host = h
			r.Header.Set("Origin", "http://"+h)
		})
		if w.Code != http.StatusSeeOther {
			t.Fatalf("host %s: %d", h, w.Code)
		}
	}
	// The Origin must match the host.
	if w := e.login(password, withHeader("Origin", "http://evil.example")); w.Code != http.StatusForbidden {
		t.Fatalf("foreign origin: %d", w.Code)
	}
	if w := e.login(password, withHeader("Sec-Fetch-Site", "cross-site")); w.Code != http.StatusForbidden {
		t.Fatalf("cross-site: %d", w.Code)
	}
	// Direct TLS: https origin, Secure cookie, no plain-HTTP warning.
	tlsReq := func(r *http.Request) {
		r.TLS = &tls.ConnectionState{}
		r.Header.Set("Origin", "https://"+nasHost)
	}
	w := e.login(password, tlsReq)
	if c := sessionFrom(t, w); !c.Secure {
		t.Fatal("cookie not Secure over TLS")
	}
	if w := e.do(http.MethodGet, "/login", nil, tlsReq); strings.Contains(w.Body.String(), "not encrypted") {
		t.Fatal("plain-HTTP warning over TLS")
	}
	if w := e.login(password, func(r *http.Request) { r.TLS = &tls.ConnectionState{} }); w.Code != http.StatusForbidden {
		t.Fatalf("http origin over TLS: %d", w.Code)
	}
	// Trusted proxy terminating TLS, with its own host name.
	proxied := func(r *http.Request) {
		r.RemoteAddr = proxyAddr + ":40000"
		r.Host = "hsadmin:47800"
		r.Header.Set("X-Forwarded-Proto", "https")
		r.Header.Set("X-Forwarded-Host", "hsadmin.example.net")
		r.Header.Set("Origin", "https://hsadmin.example.net")
	}
	if c := sessionFrom(t, e.login(password, proxied)); !c.Secure {
		t.Fatal("cookie not Secure behind the proxy")
	}
	// The same headers from an untrusted peer change nothing.
	untrusted := func(r *http.Request) {
		proxied(r)
		r.RemoteAddr = "192.168.1.30:40000"
	}
	if w := e.login(password, untrusted); w.Code != http.StatusForbidden {
		t.Fatalf("untrusted X-Forwarded-Proto: %d", w.Code)
	}
}

func TestServerModeAllowedHosts(t *testing.T) {
	e := newServerEnv(t, func(o *Options) { o.AllowedHosts = []string{"tower.local", "hsadmin.example.net:443"} })
	if w := e.do(http.MethodGet, "/login", nil); w.Code != http.StatusOK {
		t.Fatalf("allowed name with any port: %d", w.Code)
	}
	if w := e.do(http.MethodGet, "/login", nil, func(r *http.Request) { r.Host = "evil.example:47800" }); w.Code != http.StatusMisdirectedRequest {
		t.Fatalf("other host: %d", w.Code)
	}
	// The health check answers on any host.
	w := e.do(http.MethodGet, "/__hsa/ping", nil, func(r *http.Request) { r.Host = "127.0.0.1:47800" })
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"hsadmin"`) {
		t.Fatalf("ping: %d %s", w.Code, w.Body)
	}
}

func TestServerModePasswordChange(t *testing.T) {
	e := newServerEnv(t)
	mine := e.setPassword()
	other := sessionFrom(t, e.login(password, func(r *http.Request) { r.RemoteAddr = "192.168.1.21:50000" }))
	const newPW = "another long passphrase"
	w := e.do(http.MethodPost, "/settings/password", url.Values{"current": {"nope"}, "new": {newPW}, "repeat": {newPW}}, withCookie(mine))
	if !strings.Contains(w.Body.String(), "The current password is wrong.") {
		t.Fatalf("wrong current: %s", w.Body)
	}
	w = e.do(http.MethodPost, "/settings/password", url.Values{"current": {password}, "new": {newPW}, "repeat": {newPW}}, withCookie(mine))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/setup?done=password" {
		t.Fatalf("change: %d %s", w.Code, w.Body)
	}
	if w := e.do(http.MethodGet, "/setup", nil, withCookie(mine)); w.Code != http.StatusOK {
		t.Fatal("own session ended")
	}
	if w := e.do(http.MethodGet, "/setup", nil, withCookie(other)); w.Code != http.StatusSeeOther {
		t.Fatal("other session kept")
	}
	if w := e.login(password, func(r *http.Request) { r.RemoteAddr = "192.168.1.22:50000" }); w.Code == http.StatusSeeOther {
		t.Fatal("old password still works")
	}
	if w := e.login(newPW); w.Code != http.StatusSeeOther {
		t.Fatal("new password refused")
	}

	// A reset while running (reset-password): the login page makes a new link.
	cfg, _ := config.Load(e.dir)
	cfg.Password = ""
	_ = config.Save(e.dir, cfg)
	if w := e.do(http.MethodGet, "/login", nil); !strings.Contains(w.Body.String(), "No password is set yet") {
		t.Fatal("reset not noticed")
	}
	if e.s.PendingSetupPath() == "" {
		t.Fatal("no new setup link after reset")
	}
}

func TestServerModeSetupWithEnvKey(t *testing.T) {
	e := newServerEnv(t)
	c := e.setPassword()
	// A typed key is ignored; the environment's key is used.
	w := e.do(http.MethodPost, "/setup", url.Values{"server": {e.hs.URL}, "api_key": {"hskey-api-other-x"}}, withCookie(c))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/machines" {
		t.Fatalf("setup: %d %s", w.Code, w.Body)
	}

	// Without a key in the environment, setup explains what to do.
	e2 := newServerEnv(t, func(o *Options) { o.Secrets = secret.Env{} })
	c2 := e2.setPassword()
	if body := e2.do(http.MethodGet, "/setup", nil, withCookie(c2)).Body.String(); !strings.Contains(body, "No API key set.") {
		t.Fatal("missing key not explained")
	}
	w = e2.do(http.MethodPost, "/setup", url.Values{"server": {e2.hs.URL}, "api_key": {testKey}}, withCookie(c2))
	if !strings.Contains(w.Body.String(), "No API key: start hsadmin with HSADMIN_API_KEY") {
		t.Fatalf("setup without env key: %s", w.Body)
	}
}

func TestFixedServer(t *testing.T) {
	var e *serverEnv
	e = newServerEnv(t, func(o *Options) { o.FixedServer = "https://hs.example.net" })
	c := e.setPassword()
	body := e.do(http.MethodGet, "/setup", nil, withCookie(c)).Body.String()
	if !strings.Contains(body, `value="https://hs.example.net"`) || !strings.Contains(body, "readonly") {
		t.Fatalf("fixed server not shown: %s", body)
	}
	w := e.do(http.MethodPost, "/setup", url.Values{"server": {e.hs.URL}}, withCookie(c))
	if !strings.Contains(w.Body.String(), "set by HSADMIN_SERVER") {
		t.Fatalf("other server accepted: %s", w.Body)
	}
	// Connect uses it without a saved configuration.
	if err := e.s.Connect(); err != nil {
		t.Fatal(err)
	}
	if u := e.s.configuredServer(); u == nil || u.String() != "https://hs.example.net" {
		t.Fatalf("configured %v", u)
	}
}
