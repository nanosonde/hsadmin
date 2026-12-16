package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestConnectionLost(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	e.connect(c)
	get := func(path string) string {
		return e.do(http.MethodGet, path, nil, withCookie(c)).Body.String()
	}
	if b := get("/users"); !strings.Contains(b, `data-conn="up"`) || !strings.Contains(b, `role="alert" hidden>No connection`) || strings.Contains(b, "data-retry") {
		t.Errorf("connected:\n%s", b)
	}

	e.hs.Close()
	e.poller.Poll(context.Background())
	for _, p := range []string{"/users", "/keys", "/policy", "/policy/rules", "/machines/register"} {
		b := get(p)
		for _, want := range []string{`data-conn="down"`, `role="alert">No connection`, "data-live data-retry"} {
			if !strings.Contains(b, want) {
				t.Errorf("%s lacks %q", p, want)
			}
		}
	}
	if b := get("/machines"); !strings.Contains(b, "data-live>") || !strings.Contains(b, "anna-laptop") {
		t.Error("/machines must keep the last list and not reload")
	}
	if b := get("/setup"); strings.Contains(b, "data-live") {
		t.Error("the settings must stay usable")
	}

	// A failed action leaves the page alone: only the message comes back.
	form := url.Values{"op": {"review"}, "policy": {"{ typed }"}}
	for _, p := range []string{"/policy", "/policy/groups"} {
		w := e.do(http.MethodPost, p, strings.NewReader(form.Encode()), withCookie(c), withHeader("HX-Request", "true"))
		if w.Header().Get("HX-Reswap") != "none" || w.Header().Get("HX-Push-Url") != "false" || !strings.HasPrefix(w.Body.String(), `<div id="action-error"`) {
			t.Errorf("%s: %v\n%s", p, w.Header(), w.Body)
		}
	}
}
