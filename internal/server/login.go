package server

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"time"

	"github.com/nanosonde/hsadmin/internal/auth"
	"github.com/nanosonde/hsadmin/internal/config"
	"github.com/nanosonde/hsadmin/internal/i18n"
)

// loginView is the login and password pages' state.
type loginView struct {
	Error string
	// NoPassword: no password is set yet; the setup link is in the log.
	NoPassword bool
	// Insecure: the page came over plain HTTP.
	Insecure bool
	// Token is the setup link's token, carried by the password form.
	Token string
}

// passwordHash returns the stored password hash, "" if none is set.
func (s *Server) passwordHash() string {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	cfg, err := config.Load(s.configDir)
	if err != nil {
		s.log.Error("read config", "err", err)
		return ""
	}
	return cfg.Password
}

func (s *Server) savePasswordHash(hash string) error {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	cfg, err := config.Load(s.configDir)
	if err != nil {
		return err
	}
	cfg.Password = hash
	return config.Save(s.configDir, cfg)
}

// ensureSetupToken makes a one-time setup link when no password is set and
// none is pending. Only who can read the log (the container's owner) learns
// it: at start the program prints it (PendingSetupPath), later this logs it.
func (s *Server) ensureSetupToken(logIt bool) {
	if s.passwordHash() != "" {
		return
	}
	s.mu.Lock()
	if s.setupToken != "" {
		s.mu.Unlock()
		return
	}
	s.setupToken = randomToken()
	path := s.SetupPath()
	s.mu.Unlock()
	if logIt {
		s.log.Warn("no sign-in password set yet: open this path once, on the address you reach hsadmin at, to set it",
			"path", path)
	}
}

// SetupPath returns the path of the pending password setup link, "" if
// there is none. The caller must hold s.mu.
func (s *Server) SetupPath() string {
	if s.setupToken == "" {
		return ""
	}
	return "/setup-password?t=" + s.setupToken
}

// PendingSetupPath is SetupPath for callers outside the server.
func (s *Server) PendingSetupPath() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.SetupPath()
}

func (s *Server) setupTokenValid(t string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.setupToken != "" && subtle.ConstantTimeCompare([]byte(t), []byte(s.setupToken)) == 1
}

func (s *Server) renderLogin(w http.ResponseWriter, r *http.Request, page string, v loginView) {
	v.Insecure = !s.isHTTPS(r)
	title := i18n.M("Sign in")
	if page == "password" {
		title = i18n.M("Set the password")
	}
	s.renderPage(w, r, http.StatusOK, page, pageData{Title: title, SignedOut: true, Login: v})
}

// fullRedirect sends the browser to target with a full page load (htmx
// would otherwise keep the signed-out layout).
func fullRedirect(w http.ResponseWriter, r *http.Request, target string) {
	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("HX-Redirect", target)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (s *Server) handleLoginForm(w http.ResponseWriter, r *http.Request) {
	if s.validSession(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	v := loginView{}
	if s.passwordHash() == "" {
		// The password was reset while running: make a new link.
		s.ensureSetupToken(true)
		v.NoPassword = true
	}
	s.renderLogin(w, r, "login", v)
}

// tooManyAttempts returns the message for a client that must wait, or "".
func (s *Server) tooManyAttempts(r *http.Request, l i18n.Lang) string {
	wait := s.limiter.Wait(s.clientIP(r))
	if wait <= 0 {
		return ""
	}
	mins := int((wait + time.Minute - 1) / time.Minute)
	return l.N(mins, "Too many failed attempts. Try again in %d minute.", "Too many failed attempts. Try again in %d minutes.")
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	l := s.lang(r)
	hash := s.passwordHash()
	if hash == "" {
		s.renderLogin(w, r, "login", loginView{NoPassword: true})
		return
	}
	if msg := s.tooManyAttempts(r, l); msg != "" {
		s.renderLogin(w, r, "login", loginView{Error: msg})
		return
	}
	if !auth.VerifyPassword(hash, r.PostFormValue("password")) {
		s.limiter.Fail(s.clientIP(r))
		s.log.Warn("failed login", "client", s.clientIP(r))
		s.renderLogin(w, r, "login", loginView{Error: i18n.M("Wrong password.")})
		return
	}
	s.limiter.Succeed(s.clientIP(r))
	if err := s.startSession(w, r); err != nil {
		s.renderLogin(w, r, "login", loginView{Error: l.Err(err)})
		return
	}
	fullRedirect(w, r, "/")
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if err := s.sessions.Delete(sessionID(r)); err != nil {
		s.log.Warn("end session", "err", err)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: s.isHTTPS(r), SameSite: http.SameSiteStrictMode})
	fullRedirect(w, r, "/login")
}

func (s *Server) handleSetupPasswordForm(w http.ResponseWriter, r *http.Request) {
	t := r.URL.Query().Get("t")
	if !s.setupTokenValid(t) {
		s.renderMessage(w, r, http.StatusForbidden, i18n.M("Link expired"),
			i18n.M("This setup link was already used or is not valid. If no password is set yet, the login page writes a new link to the log."))
		return
	}
	s.renderLogin(w, r, "password", loginView{Token: t})
}

// newPassword checks the new password and its repetition.
func newPassword(r *http.Request) (string, error) {
	pw := r.PostFormValue("new")
	if pw != r.PostFormValue("repeat") {
		return "", i18n.Errorf("The two passwords differ.")
	}
	if err := auth.CheckPasswordRules(pw); err != nil {
		return "", i18n.Errorf("The password must have at least %d characters.", auth.MinPasswordLen)
	}
	return auth.HashPassword(pw)
}

func (s *Server) handleSetupPassword(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	l := s.lang(r)
	t := r.PostFormValue("t")
	if !s.setupTokenValid(t) {
		s.renderMessage(w, r, http.StatusForbidden, i18n.M("Link expired"),
			i18n.M("This setup link was already used or is not valid. If no password is set yet, the login page writes a new link to the log."))
		return
	}
	hash, err := newPassword(r)
	if err == nil {
		err = s.savePasswordHash(hash)
	}
	if err != nil {
		s.renderLogin(w, r, "password", loginView{Token: t, Error: l.Err(err)})
		return
	}
	s.mu.Lock()
	s.setupToken = ""
	s.mu.Unlock()
	s.log.Info("sign-in password set")
	if err := s.startSession(w, r); err != nil {
		fullRedirect(w, r, "/login")
		return
	}
	fullRedirect(w, r, "/")
}

// handlePasswordChange sets a new password on the settings page and signs
// out every other browser.
func (s *Server) handlePasswordChange(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	l := s.lang(r)
	fail := func(err error) {
		v := s.setupView("", l)
		v.PasswordError = l.Err(err)
		s.renderSetup(w, r, http.StatusOK, v)
	}
	if msg := s.tooManyAttempts(r, l); msg != "" {
		fail(errors.New(msg))
		return
	}
	if !auth.VerifyPassword(s.passwordHash(), r.PostFormValue("current")) {
		s.limiter.Fail(s.clientIP(r))
		fail(i18n.Errorf("The current password is wrong."))
		return
	}
	hash, err := newPassword(r)
	if err == nil {
		err = s.savePasswordHash(hash)
	}
	if err != nil {
		fail(err)
		return
	}
	if err := s.sessions.DeleteOthers(sessionID(r)); err != nil {
		s.log.Warn("end other sessions", "err", err)
	}
	s.log.Info("sign-in password changed")
	redirectDone(w, r, "/setup", "password")
}
