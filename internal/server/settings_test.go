package server

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/nanosonde/hsadmin/internal/config"
)

func TestLanguageFromBrowserAndSetting(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	e.connect(c)

	german := withHeader("Accept-Language", "de-DE,de;q=0.9,en;q=0.5")
	w := e.do(http.MethodGet, "/machines", nil, withCookie(c), german)
	checkPage(t, "machines in German", w, http.StatusOK, `<html lang="de"`, "<h1>Geräte</h1>", "3 Geräte · 2 online", "1 Schlüssel läuft ab", "Gerät hinzufügen", "API-Schlüssel läuft in 4 Tagen ab")
	w = e.do(http.MethodGet, "/machines/rows?state=expiring", nil, withCookie(c), german)
	checkPage(t, "expiring rows in German", w, http.StatusOK, "office-pc", "Zuletzt gesehen vor 3 Stunden", "in 4 Tagen")
	if strings.Contains(w.Body.String(), "anna-laptop") {
		t.Error("expiring filter shows a machine whose key never expires")
	}
	checkPage(t, "machines in English", e.get(c, "/machines"), http.StatusOK, `<html lang="en"`, "<h1>Machines</h1>", "3 machines · 2 online")

	// A refused action is explained in the browser's language.
	w = e.do(http.MethodPost, "/users", strings.NewReader(url.Values{"op": {"create"}, "name": {"a/b"}}.Encode()), withCookie(c), german)
	checkPage(t, "refusal in German", w, http.StatusOK, "Der Name darf weder / ? # % oder \\ enthalten.")
	w = e.do(http.MethodGet, "/policy/history/nope", nil, withCookie(c), german)
	checkPage(t, "error of a package in German", w, http.StatusNotFound, "Diese Version ist nicht (mehr) im Verlauf.")

	// The setting wins over the browser, and is kept in config.json.
	w = e.post(c, "/settings", url.Values{"language": {"en"}, "theme": {"dark"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/setup?done=settings" {
		t.Fatalf("settings: %d %s", w.Code, w.Header().Get("Location"))
	}
	w = e.do(http.MethodGet, "/setup?done=settings", nil, withCookie(c), german)
	checkPage(t, "settings saved", w, http.StatusOK, `<html lang="en" data-bs-theme="dark"`, "Settings saved.", `<option value="dark" selected>`, `<option value="en" lang="en" selected>`)
	if strings.Contains(w.Body.String(), "data-theme-auto") {
		t.Error("a fixed theme still follows the system")
	}
	cfg, err := config.Load(e.dir)
	if err != nil || cfg.Language != "en" || cfg.Theme != "dark" || cfg.Server != e.hs.URL {
		t.Fatalf("config: %+v %v", cfg, err)
	}

	// Connecting again keeps the settings.
	e.connect(c)
	if cfg, _ := config.Load(e.dir); cfg.Language != "en" || cfg.Theme != "dark" {
		t.Errorf("setup dropped the settings: %+v", cfg)
	}

	// A new program start reads them.
	s2, err := New(Options{ListenAddr: testAddr, ConfigDir: e.dir, Secrets: e.store, Poller: e.poller, HTTPClient: e.hs.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if st := s2.currentSettings(); st.Language != "en" || st.Theme != "dark" {
		t.Errorf("settings after restart: %+v", st)
	}

	// Back to following browser and system.
	e.post(c, "/settings", url.Values{"language": {""}, "theme": {""}})
	w = e.do(http.MethodGet, "/machines", nil, withCookie(c), german)
	checkPage(t, "auto again", w, http.StatusOK, `<html lang="de" data-bs-theme="light" data-theme-auto`)

	for _, bad := range []url.Values{{"language": {"fr"}}, {"theme": {"pink"}}} {
		if w := e.post(c, "/settings", bad); w.Code != http.StatusBadRequest {
			t.Errorf("%v: %d", bad, w.Code)
		}
	}
}

func TestSettingsShowAPIKeyExpiry(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	checkPage(t, "settings before setup", e.get(c, "/setup"), http.StatusOK, "Connection to headscale", "Language and appearance")
	e.connect(c)
	w := e.get(c, "/setup")
	checkPage(t, "settings", w, http.StatusOK, `id="api-key"`, "hskey-api-abcdef-…", "(in 4 days)", "warns in the header 14 days")
	if strings.Contains(w.Body.String(), "apikeys expire --prefix") {
		t.Error("advice for a key that expires within 90 days")
	}
	checkPage(t, "header", e.get(c, "/machines"), http.StatusOK, `<a class="key-warning" href="/setup#api-key">API key expires in 4 days</a>`)
	if !regexp.MustCompile(`expires \d{4}-\d\d-\d\d \d\d:\d\d <span`).MatchString(w.Body.String()) {
		t.Error("English page shows no ISO date")
	}

	// German pages write dates as 05.12.2026.
	w = e.do(http.MethodGet, "/setup", nil, withCookie(c), withHeader("Accept-Language", "de"))
	if !regexp.MustCompile(`\d\d\.\d\d\.\d{4} \d\d:\d\d <span class="[^"]*">\(in 4 Tagen\)`).MatchString(w.Body.String()) {
		t.Errorf("German page shows no German date:\n%s", w.Body.String())
	}
}
