package server

import (
	"crypto/subtle"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/nanosonde/hsadmin/internal/auth"
	"github.com/nanosonde/hsadmin/internal/i18n"
)

const (
	sessionCookie = "hsa_session"
	tokenLifetime = 2 * time.Minute
	// ControlHeader carries the control secret from instance.json.
	ControlHeader = "X-HSA-Control"
)

// csp allows only our own files: no inline scripts or styles, no eval.
// Bootstrap's CSS draws some form controls with data: SVG images.
const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
	"connect-src 'self'; font-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

func randomToken() string { return auth.NewID() }

// allowedHostsFor lists the Host header values a browser may use to reach
// listenAddr: the literal address, plus localhost on the same port.
func allowedHostsFor(listenAddr string) map[string]bool {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return map[string]bool{}
	}
	hosts := map[string]bool{
		strings.ToLower(net.JoinHostPort(host, port)): true,
		"localhost:" + port:                           true,
	}
	return hosts
}

// newLaunchToken returns a one-time token that /auth turns into a session.
func (s *Server) newLaunchToken() string {
	t := randomToken()
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, exp := range s.tokens {
		if now.After(exp) {
			delete(s.tokens, k)
		}
	}
	s.tokens[t] = now.Add(tokenLifetime)
	return t
}

// LaunchURL returns a URL that signs a browser in once.
func (s *Server) LaunchURL() string {
	return "http://" + s.listenAddr + "/auth?t=" + s.newLaunchToken()
}

func (s *Server) consumeToken(t string) bool {
	if t == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.tokens[t]
	delete(s.tokens, t)
	return ok && !s.now().After(exp)
}

// sessionID returns the session cookie's value, "" if there is none.
func sessionID(r *http.Request) string {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return ""
	}
	return c.Value
}

func (s *Server) validSession(r *http.Request) bool {
	return s.sessions.Valid(sessionID(r))
}

// startSession signs the browser in: a new session and its cookie.
func (s *Server) startSession(w http.ResponseWriter, r *http.Request) error {
	id, err := s.sessions.Create()
	if err != nil {
		return err
	}
	c := &http.Cookie{
		Name:     sessionCookie,
		Value:    id,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.isHTTPS(r),
		SameSite: http.SameSiteStrictMode,
	}
	if s.serverMode {
		// Desktop sessions end with the program; server sessions last.
		c.MaxAge = int(auth.SessionIdle.Seconds())
	}
	http.SetCookie(w, c)
	return nil
}

// trustedPeer reports whether the request comes straight from a trusted
// reverse proxy, whose X-Forwarded-* headers then count.
func (s *Server) trustedPeer(r *http.Request) bool {
	if len(s.trustedProxies) == 0 {
		return false
	}
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	return s.trusted(ap.Addr())
}

func (s *Server) trusted(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range s.trustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// isHTTPS reports whether the browser talks to us over HTTPS, directly or
// through a trusted proxy.
func (s *Server) isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if !s.trustedPeer(r) {
		return false
	}
	proto, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ",")
	return strings.EqualFold(strings.TrimSpace(proto), "https")
}

// requestHost is the host the browser used: Host, or X-Forwarded-Host from
// a trusted proxy.
func (s *Server) requestHost(r *http.Request) string {
	if s.trustedPeer(r) {
		if h, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Host"), ","); strings.TrimSpace(h) != "" {
			return strings.TrimSpace(h)
		}
	}
	return r.Host
}

// clientIP names the client for the login rate limit: the peer address, or
// behind trusted proxies the rightmost X-Forwarded-For entry that is not
// one of them.
func (s *Server) clientIP(r *http.Request) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	addr := ap.Addr().Unmap()
	if !s.trusted(addr) {
		return addr.String()
	}
	hops := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		a = a.Unmap()
		if !s.trusted(a) {
			return a.String()
		}
		addr = a
	}
	return addr.String()
}

// hostAllowed checks the Host header against DNS rebinding. Server mode
// without a list accepts any host: a rebinding site never gets our cookie,
// and its password guesses are rate-limited.
func (s *Server) hostAllowed(host string) bool {
	if s.serverMode && len(s.allowedHosts) == 0 {
		return true
	}
	host = strings.ToLower(host)
	if s.allowedHosts[host] {
		return true
	}
	if s.serverMode {
		// Allowed host names match with any port.
		if h, _, err := net.SplitHostPort(host); err == nil {
			return s.allowedHosts[h]
		}
	}
	return false
}

// handleAuth exchanges a one-time launch token for a session cookie.
func (s *Server) handleAuth(w http.ResponseWriter, r *http.Request) {
	if !s.consumeToken(r.URL.Query().Get("t")) {
		s.renderMessage(w, r, http.StatusForbidden, i18n.M("Link expired"),
			i18n.M("This sign-in link was already used or has expired. Start hsadmin again to open a new window."))
		return
	}
	if err := s.startSession(w, r); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// handleLaunch lets a second start of the program ask this instance for a
// fresh sign-in URL. It is not meant for browsers.
func (s *Server) handleLaunch(w http.ResponseWriter, r *http.Request) {
	given := r.Header.Get(ControlHeader)
	if r.Header.Get("Origin") != "" || s.controlSecret == "" ||
		subtle.ConstantTimeCompare([]byte(given), []byte(s.controlSecret)) != 1 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"url":"` + s.LaunchURL() + `"}`))
}

func (s *Server) handlePing(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"app":"hsadmin"}`))
}

func isSafeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// secure wraps every request: security headers, then the Host check against
// DNS rebinding, then cross-site checks against CSRF, then the session.
func (s *Server) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")

		// The health check may use any host name (e.g. 127.0.0.1 inside the
		// container); the answer tells nothing.
		if r.URL.Path == "/__hsa/ping" && isSafeMethod(r.Method) {
			next.ServeHTTP(w, r)
			return
		}
		if !s.hostAllowed(r.Host) {
			http.Error(w, "unexpected Host header", http.StatusMisdirectedRequest)
			return
		}
		// Other sites, including other ports on localhost ("same-site"),
		// must not drive or embed this UI.
		switch r.Header.Get("Sec-Fetch-Site") {
		case "cross-site", "same-site":
			http.Error(w, "cross-site request refused", http.StatusForbidden)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/__hsa/") {
			next.ServeHTTP(w, r) // launcher endpoints check their own secret
			return
		}
		if !isSafeMethod(r.Method) && r.Header.Get("Origin") != s.origin(r) {
			http.Error(w, "cross-origin request refused", http.StatusForbidden)
			return
		}
		if s.public(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		if !s.validSession(r) {
			s.signedOut(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// origin is the Origin a same-origin browser request carries.
func (s *Server) origin(r *http.Request) string {
	scheme := "http"
	if s.isHTTPS(r) {
		scheme = "https"
	}
	return scheme + "://" + s.requestHost(r)
}

// public reports whether path is served without a session.
func (s *Server) public(path string) bool {
	if strings.HasPrefix(path, "/static/") {
		return true
	}
	if s.serverMode {
		return path == "/login" || path == "/setup-password"
	}
	return path == "/auth"
}

// signedOut answers a request without a session: desktop mode explains the
// one-time link, server mode sends the browser to the login page.
func (s *Server) signedOut(w http.ResponseWriter, r *http.Request) {
	if !s.serverMode {
		s.renderMessage(w, r, http.StatusForbidden, i18n.M("Not signed in"),
			i18n.M("Open hsadmin from its program icon: it signs this browser in with a one-time link."))
		return
	}
	switch {
	case r.Header.Get("HX-Request") == "true":
		w.Header().Set("HX-Redirect", "/login")
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && r.URL.Path != "/events":
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	default:
		http.Error(w, "not signed in", http.StatusUnauthorized)
	}
}
