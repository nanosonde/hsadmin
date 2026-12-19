package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/nanosonde/hsadmin/internal/config"
	"github.com/nanosonde/hsadmin/internal/live"
	"github.com/nanosonde/hsadmin/internal/secret"
)

const (
	testAddr = "127.0.0.1:47800"
	testKey  = "hskey-api-abcdef-s3cr3t"
)

// fakeHeadscale answers like headscale 0.30.0-alpha.1 with three nodes.
// Write calls are recorded (see addWriteHandlers).
func fakeHeadscale(t *testing.T) *fakeHS {
	t.Helper()
	now := time.Now().UTC()
	seen := now.Add(-3 * time.Hour).Format(time.RFC3339Nano)
	soon := now.Add(5 * 24 * time.Hour).Format(time.RFC3339Nano)
	anna := `{"user":{"id":"1","name":"anna","loginName":"anna","displayName":"","email":""},"tags":[]}`
	nodes := `{"nodes":[
	 {"id":"1","name":"anna-laptop","hostname":"anna-laptop","owner":` + anna + `,"addresses":["100.64.0.1","fd7a:115c:a1e0::1"],"connectedToControl":true,"expiry":null,"lastSeen":null,"enabledRoutes":[],"advertisedRoutes":[],"servingRoutes":[],"approved":true,"registerMethod":"cli"},
	 {"id":"2","name":"nas","hostname":"nas","owner":{"user":null,"tags":["tag:server"]},"addresses":["100.64.0.10"],"connectedToControl":true,"expiry":null,"enabledRoutes":["192.168.1.0/24"],"advertisedRoutes":["0.0.0.0/0","192.168.1.0/24","::/0"],"servingRoutes":["192.168.1.0/24"],"approved":true,"registerMethod":"authKey"},
	 {"id":"3","name":"office-pc","hostname":"office-pc","owner":` + anna + `,"addresses":["100.64.0.3"],"connectedToControl":false,"lastSeen":"` + seen + `","expiry":"` + soon + `","enabledRoutes":[],"advertisedRoutes":[],"servingRoutes":[],"approved":true,"registerMethod":"cli"}
	]}`
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"status":"pass"}`)
	})
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"version":"v0.30.0-alpha.1","commit":"332a37e"}`)
	})
	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+testKey {
				problem(w, http.StatusUnauthorized, "unauthorized", "Send a valid API key or access token as Authorization: Bearer.", "")
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("GET /api/headscale/v0/nodes", auth(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, nodes)
	}))
	mux.HandleFunc("GET /api/headscale/v0/me", auth(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"principal":{"kind":"apiKey"},"credential":{"kind":"apiKey","id":"1","prefix":"abcdef","expiry":"`+soon+`"}}`)
	}))
	mux.HandleFunc("GET /api/headscale/v0/api-keys/1", auth(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"id":"1","prefix":"abcdef","state":"valid","expiry":"`+soon+`","created":null}`)
	}))
	f := &fakeHS{}
	addWriteHandlers(mux, f, auth)
	addPolicyHandlers(mux, f, auth)
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	return f
}

type testEnv struct {
	t      *testing.T
	s      *Server
	poller *live.Poller
	store  *secret.Memory
	dir    string
	hs     *fakeHS
}

func newEnv(t *testing.T) *testEnv {
	t.Helper()
	hs := fakeHeadscale(t)
	e := &testEnv{t: t, poller: live.New(time.Second), store: &secret.Memory{}, dir: t.TempDir(), hs: hs}
	s, err := New(Options{
		ListenAddr:    testAddr,
		ConfigDir:     e.dir,
		Secrets:       e.store,
		Poller:        e.poller,
		HTTPClient:    hs.Client(),
		ControlSecret: "control-secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	e.s = s
	return e
}

type reqOpt func(*http.Request)

func withCookie(c *http.Cookie) reqOpt { return func(r *http.Request) { r.AddCookie(c) } }
func withHeader(k, v string) reqOpt    { return func(r *http.Request) { r.Header.Set(k, v) } }

func (e *testEnv) do(method, target string, body io.Reader, opts ...reqOpt) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, body)
	r.Host = testAddr
	if method == http.MethodPost {
		r.Header.Set("Origin", "http://"+testAddr)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, o := range opts {
		o(r)
	}
	w := httptest.NewRecorder()
	e.s.Handler().ServeHTTP(w, r)
	return w
}

// login signs in through a launch token, as the browser would.
func (e *testEnv) login() *http.Cookie {
	e.t.Helper()
	u, _ := url.Parse(e.s.LaunchURL())
	w := e.do(http.MethodGet, u.RequestURI(), nil, withHeader("Sec-Fetch-Site", "none"))
	if w.Code != http.StatusSeeOther {
		e.t.Fatalf("auth: %d %s", w.Code, w.Body)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookie {
			return c
		}
	}
	e.t.Fatal("no session cookie")
	return nil
}

// connect performs the setup flow and one poll.
func (e *testEnv) connect(c *http.Cookie) {
	e.t.Helper()
	form := url.Values{"server": {e.hs.URL}, "api_key": {testKey}}
	w := e.do(http.MethodPost, "/setup", strings.NewReader(form.Encode()), withCookie(c))
	if w.Code != http.StatusSeeOther {
		e.t.Fatalf("setup: %d %s", w.Code, w.Body)
	}
	e.poller.Poll(context.Background())
}

func TestHostCheck(t *testing.T) {
	e := newEnv(t)
	for host, want := range map[string]int{
		"evil.example:47800":     http.StatusMisdirectedRequest,
		"127.0.0.1:1234":         http.StatusMisdirectedRequest,
		"127.0.0.1:47800":        http.StatusOK,
		"localhost:47800":        http.StatusOK,
		"LOCALHOST:47800":        http.StatusOK,
		"rebind.example.net":     http.StatusMisdirectedRequest,
		"127.0.0.1.nip.io:47800": http.StatusMisdirectedRequest,
	} {
		w := e.do(http.MethodGet, "/static/css/app.css", nil, func(r *http.Request) { r.Host = host })
		if w.Code != want {
			t.Errorf("Host %s: got %d, want %d", host, w.Code, want)
		}
	}
}

func TestSecurityHeadersAndStatic(t *testing.T) {
	e := newEnv(t)
	w := e.do(http.MethodGet, "/static/vendor/htmx.min.js", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("static: %d", w.Code)
	}
	csp := w.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe") {
		t.Errorf("CSP = %q", csp)
	}
	if w.Header().Get("X-Frame-Options") != "DENY" {
		t.Error("missing X-Frame-Options")
	}
}

func TestSessionRequired(t *testing.T) {
	e := newEnv(t)
	for _, p := range []string{"/", "/machines", "/machines/rows", "/setup", "/events"} {
		if w := e.do(http.MethodGet, p, nil); w.Code != http.StatusForbidden {
			t.Errorf("%s without session: %d", p, w.Code)
		}
	}
	bad := &http.Cookie{Name: sessionCookie, Value: "forged"}
	if w := e.do(http.MethodGet, "/machines", nil, withCookie(bad)); w.Code != http.StatusForbidden {
		t.Errorf("forged session: %d", w.Code)
	}
}

func TestAuthToken(t *testing.T) {
	e := newEnv(t)
	u, _ := url.Parse(e.s.LaunchURL())
	if u.Host != testAddr || u.Path != "/auth" {
		t.Fatalf("LaunchURL = %s", u)
	}
	w := e.do(http.MethodGet, u.RequestURI(), nil)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("first use: %d", w.Code)
	}
	c := w.Result().Cookies()[0]
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" {
		t.Errorf("cookie flags: %+v", c)
	}
	if w := e.do(http.MethodGet, u.RequestURI(), nil); w.Code != http.StatusForbidden {
		t.Errorf("second use: %d", w.Code)
	}
	if w := e.do(http.MethodGet, "/auth?t=guess", nil); w.Code != http.StatusForbidden {
		t.Errorf("unknown token: %d", w.Code)
	}

	// Expired tokens are refused.
	now := time.Now()
	e.s.now = func() time.Time { return now }
	u, _ = url.Parse(e.s.LaunchURL())
	now = now.Add(tokenLifetime + time.Second)
	if w := e.do(http.MethodGet, u.RequestURI(), nil); w.Code != http.StatusForbidden {
		t.Errorf("expired token: %d", w.Code)
	}
}

func TestCrossSiteRefused(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	if w := e.do(http.MethodGet, "/machines", nil, withCookie(c), withHeader("Sec-Fetch-Site", "cross-site")); w.Code != http.StatusForbidden {
		t.Errorf("cross-site GET: %d", w.Code)
	}
	if w := e.do(http.MethodGet, "/setup", nil, withCookie(c), withHeader("Sec-Fetch-Site", "same-site")); w.Code != http.StatusForbidden {
		t.Errorf("same-site (other localhost port) GET: %d", w.Code)
	}
	if w := e.do(http.MethodGet, "/setup", nil, withCookie(c), withHeader("Sec-Fetch-Site", "same-origin")); w.Code != http.StatusOK {
		t.Errorf("same-origin GET: %d", w.Code)
	}
	body := "server=x&api_key=y"
	if w := e.do(http.MethodPost, "/setup", strings.NewReader(body), withCookie(c), withHeader("Origin", "http://evil.example")); w.Code != http.StatusForbidden {
		t.Errorf("foreign Origin POST: %d", w.Code)
	}
	if w := e.do(http.MethodPost, "/setup", strings.NewReader(body), withCookie(c), func(r *http.Request) { r.Header.Del("Origin") }); w.Code != http.StatusForbidden {
		t.Errorf("POST without Origin: %d", w.Code)
	}
}

func TestLaunchEndpoint(t *testing.T) {
	e := newEnv(t)
	if w := e.do(http.MethodPost, "/__hsa/launch", nil, func(r *http.Request) { r.Header.Del("Origin") }); w.Code != http.StatusForbidden {
		t.Errorf("no secret: %d", w.Code)
	}
	if w := e.do(http.MethodPost, "/__hsa/launch", nil, withHeader(ControlHeader, "control-secret")); w.Code != http.StatusForbidden {
		t.Errorf("browser request (with Origin): %d", w.Code)
	}
	w := e.do(http.MethodPost, "/__hsa/launch", nil, withHeader(ControlHeader, "control-secret"), func(r *http.Request) { r.Header.Del("Origin") })
	if w.Code != http.StatusOK {
		t.Fatalf("launch: %d %s", w.Code, w.Body)
	}
	var out struct{ URL string }
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(out.URL)
	if w := e.do(http.MethodGet, u.RequestURI(), nil); w.Code != http.StatusSeeOther {
		t.Errorf("launched token: %d", w.Code)
	}
	if w := e.do(http.MethodGet, "/__hsa/ping", nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "hsadmin") {
		t.Errorf("ping: %d %s", w.Code, w.Body)
	}
}

func TestSetupFlow(t *testing.T) {
	e := newEnv(t)
	c := e.login()

	w := e.do(http.MethodGet, "/", nil, withCookie(c))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/setup" {
		t.Fatalf("unconfigured /: %d %s", w.Code, w.Header().Get("Location"))
	}

	post := func(server, key string, opts ...reqOpt) *httptest.ResponseRecorder {
		form := url.Values{"server": {server}, "api_key": {key}}
		return e.do(http.MethodPost, "/setup", strings.NewReader(form.Encode()), append(opts, withCookie(c))...)
	}
	for _, tc := range []struct{ server, key, want string }{
		{"http://hs.example.net", testKey, "only allowed for localhost"},
		{e.hs.URL, "", "Enter the API key"},
		{e.hs.URL, "not-a-key", "does not look like"},
		{e.hs.URL, "hskey-api-abcdef-wrong", "rejected the API key"},
		{"http://127.0.0.1:1", testKey, "cannot reach"},
	} {
		w := post(tc.server, tc.key)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), tc.want) {
			t.Errorf("setup %q/%q: %d, want message %q", tc.server, tc.key, w.Code, tc.want)
		}
		if strings.Contains(w.Body.String(), "s3cr3t") || (tc.key != "" && strings.Contains(w.Body.String(), tc.key)) {
			t.Errorf("setup %q: the API key was echoed back", tc.server)
		}
	}
	if _, err := e.store.Get(e.hs.URL); err == nil {
		t.Fatal("a failed setup must not store a key")
	}

	w = post(e.hs.URL, testKey, withHeader("HX-Request", "true"))
	if w.Header().Get("HX-Redirect") != "/machines" {
		t.Fatalf("htmx setup: %d %v %s", w.Code, w.Header(), w.Body)
	}
	if k, err := e.store.Get(e.hs.URL); err != nil || k != testKey {
		t.Errorf("stored key = %q, %v", k, err)
	}
	cfg, err := config.Load(e.dir)
	if err != nil || cfg.Server != e.hs.URL {
		t.Errorf("config = %+v, %v", cfg, err)
	}

	// The form never contains the key, but keeps it when left empty.
	w = e.do(http.MethodGet, "/setup", nil, withCookie(c))
	if strings.Contains(w.Body.String(), testKey) {
		t.Error("setup page leaks the key")
	}
	if w := post(e.hs.URL, ""); w.Code != http.StatusSeeOther {
		t.Errorf("re-check with stored key: %d %s", w.Code, w.Body)
	}

	// A new server with Connect picks the saved config up again.
	e2 := &testEnv{t: t, poller: live.New(time.Second), store: e.store, dir: e.dir, hs: e.hs}
	s2, err := New(Options{ListenAddr: testAddr, ConfigDir: e.dir, Secrets: e.store, Poller: e2.poller, HTTPClient: e.hs.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := s2.Connect(); err != nil || s2.configuredServer() == nil || !e2.poller.Snapshot().Configured {
		t.Fatalf("Connect: %v", err)
	}
}

func TestMachinesAndFilter(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	e.connect(c)

	w := e.do(http.MethodGet, "/machines", nil, withCookie(c))
	body := w.Body.String()
	if w.Code != http.StatusOK {
		t.Fatalf("/machines: %d", w.Code)
	}
	for _, want := range []string{
		"anna-laptop", "office-pc", "tag:server", "100.64.0.10", "fd7a:115c:a1e0::1",
		"3 machines · 2 online", "Last seen 3 hours ago", "in 4 days", "never",
		"exit node", "API key expires in 4 days", "headscale v0.30.0-alpha.1 · live", `sse-connect="/events"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/machines lacks %q", want)
		}
	}
	if strings.Contains(body, "style=") || strings.Contains(body, "<script>") {
		t.Error("page contains inline style or script (forbidden by the CSP)")
	}

	rows := func(q string) string {
		w := e.do(http.MethodGet, "/machines/rows?"+q, nil, withCookie(c))
		if w.Code != http.StatusOK {
			t.Fatalf("rows %s: %d", q, w.Code)
		}
		return w.Body.String()
	}
	b := rows("state=online")
	if !strings.Contains(b, "anna-laptop") || strings.Contains(b, "office-pc") {
		t.Errorf("state=online:\n%s", b)
	}
	if !strings.Contains(b, `<template><span id="counts" hx-swap-oob="true">3 machines · 2 online · <a class="expiring-link" href="/machines?state=expiring">1 key expiring</a> · 2 shown</span></template>`) {
		t.Errorf("rows lack the out-of-band counts:\n%s", b)
	}
	b = rows("state=offline&q=")
	if strings.Contains(b, "anna-laptop") || !strings.Contains(b, "office-pc") {
		t.Errorf("state=offline:\n%s", b)
	}
	for q, want := range map[string]string{"q=TAG:SERV": "nas", "q=100.64.0.3": "office-pc", "q=anna&state=online": "anna-laptop"} {
		b := rows(q)
		if !strings.Contains(b, want) || strings.Count(b, "<tr ") != 1 {
			t.Errorf("%s: want only %s:\n%s", q, want, b)
		}
	}
	// Tags link to the machines that carry exactly that tag, keeping the rest
	// of the filter.
	b = rows("tag=tag:server")
	if !strings.Contains(b, `href="/machines/2"`) || strings.Count(b, "<tr ") != 1 || !strings.Contains(b, "1 shown") {
		t.Errorf("tag=tag:server:\n%s", b)
	}
	for _, q := range []string{"tag=tag:serv", "tag=tag:server&state=offline", "tag=tag:server&q=anna"} {
		if b := rows(q); !strings.Contains(b, "No machine matches") {
			t.Errorf("%s:\n%s", q, b)
		}
	}
	if b := rows("state=online&q=na"); !strings.Contains(b, `href="/machines?q=na&amp;state=online&amp;tag=tag%3Aserver"`) {
		t.Errorf("tag link loses the filter:\n%s", b)
	}
	checkPage(t, "tag filter", e.get(c, "/machines?tag=tag:server"), http.StatusOK, `name="tag" id="filter-tag" value="tag:server" checked`)
	if b := e.get(c, "/machines").Body.String(); strings.Contains(b, "filter-tag") {
		t.Error("tag filter shown without a tag")
	}
	checkPage(t, "overview tag link", e.get(c, "/machines/2"), http.StatusOK, `href="/machines?tag=tag%3Aserver"`)
	if b := rows("q=nothing-matches"); !strings.Contains(b, "No machine matches") {
		t.Errorf("no match:\n%s", b)
	}
}

func TestFirstSSEEvent(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	e.connect(c)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the handler sends the first events, then sees the closed request
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/events", nil)
	r.Host = testAddr
	r.AddCookie(c)
	w := httptest.NewRecorder()
	e.s.Handler().ServeHTTP(w, r)

	if ct := w.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("Content-Type = %q", ct)
	}
	body := w.Body.String()
	if !strings.HasPrefix(body, "event: status\ndata: ") || !strings.Contains(body, "headscale v0.30.0-alpha.1") {
		t.Errorf("first event:\n%s", body)
	}
	if !strings.Contains(body, "\n\nevent: machines\ndata: ") {
		t.Errorf("no machines event:\n%s", body)
	}
	for _, line := range strings.Split(strings.TrimSpace(body), "\n") {
		if line != "" && !strings.HasPrefix(line, "event: ") && !strings.HasPrefix(line, "data: ") {
			t.Errorf("malformed SSE line %q", line)
		}
	}
}
