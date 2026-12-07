package server

import (
	"net/http"

	"github.com/nanosonde/hsadmin/internal/config"
	"github.com/nanosonde/hsadmin/internal/i18n"
)

// settings are the user's display choices, kept in config.json.
type settings struct {
	Language string // "", "de" or "en"; "" follows the browser
	Theme    string // "", "light" or "dark"; "" follows the system
}

func settingsFrom(c config.Config) settings {
	var st settings
	if _, ok := i18n.Parse(c.Language); ok {
		st.Language = c.Language
	}
	if validTheme(c.Theme) {
		st.Theme = c.Theme
	}
	return st
}

func validTheme(t string) bool { return t == "" || t == "light" || t == "dark" }

func (s *Server) currentSettings() settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings
}

// lang is the language to answer r in: the setting, else the browser's.
func (s *Server) lang(r *http.Request) i18n.Lang {
	if l, ok := i18n.Parse(s.currentSettings().Language); ok {
		return l
	}
	return i18n.FromAcceptLanguage(r.Header.Get("Accept-Language"))
}

// handleSettings saves language and theme. The response reloads the whole
// page: both are attributes of <html>, which boosted navigation keeps.
func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	st := settings{Language: r.PostFormValue("language"), Theme: r.PostFormValue("theme")}
	if _, ok := i18n.Parse(st.Language); !ok && st.Language != "" {
		http.Error(w, "unknown language", http.StatusBadRequest)
		return
	}
	if !validTheme(st.Theme) {
		http.Error(w, "unknown theme", http.StatusBadRequest)
		return
	}
	s.configMu.Lock()
	cfg, err := config.Load(s.configDir)
	if err == nil {
		cfg.Language, cfg.Theme = st.Language, st.Theme
		err = config.Save(s.configDir, cfg)
	}
	s.configMu.Unlock()
	if err != nil {
		l := s.lang(r)
		v := s.setupView("", l)
		v.SettingsError = l.T("Could not save the settings: %s", err.Error())
		s.renderSetup(w, r, http.StatusOK, v)
		return
	}
	s.mu.Lock()
	s.settings = st
	s.mu.Unlock()
	target := "/setup?done=settings"
	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("HX-Redirect", target)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}
