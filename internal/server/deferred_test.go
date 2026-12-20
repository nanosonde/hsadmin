package server

import (
	"net/http"
	"strings"
	"testing"
)

func TestDeferredPages(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	boosted := []reqOpt{withCookie(c), withHeader("HX-Request", "true"), withHeader("HX-Boosted", "true")}
	load := []reqOpt{withCookie(c), withHeader("HX-Request", "true"), withHeader("HX-Trigger", loadID)}

	// Before setup there is nothing to load: the usual redirect.
	checkRedirect(t, "boosted before setup", e.do(http.MethodGet, "/users", nil, boosted...), "/setup")
	w := e.do(http.MethodGet, "/keys", nil, load...)
	if w.Code != http.StatusOK || w.Header().Get("HX-Redirect") != "/setup" {
		t.Errorf("load before setup: %d, HX-Redirect %q", w.Code, w.Header().Get("HX-Redirect"))
	}

	e.connect(c)
	for _, p := range []string{"/users", "/users/1", "/keys?all=1", "/machines/1", "/machines/register", "/policy", "/policy/rules", "/policy/history"} {
		w := e.do(http.MethodGet, p, nil, boosted...)
		checkPage(t, "boosted "+p, w, http.StatusOK, `id="page-load"`, `hx-get="`+strings.ReplaceAll(p, "&", "&amp;")+`"`, `hx-select="main"`)
		if b := w.Body.String(); strings.Contains(b, "anna") || strings.Contains(b, "bob@example.net") {
			t.Errorf("boosted %s already holds data", p)
		}
	}
	checkPage(t, "boosted notice", e.do(http.MethodGet, "/users/3?done=user-created", nil, boosted...), http.StatusOK,
		`hx-get="/users/3?done=user-created"`)

	// The placeholders' request gets the page, errors as 200 so htmx swaps them.
	checkPage(t, "load /users", e.do(http.MethodGet, "/users", nil, load...), http.StatusOK, "bob@example.net", "<main")
	checkPage(t, "load /users/77", e.do(http.MethodGet, "/users/77", nil, load...), http.StatusOK, "User not found")

	// Without htmx (first load, reload) the page comes at once, as before.
	checkPage(t, "plain /users", e.get(c, "/users"), http.StatusOK, "bob@example.net")
	if b := e.get(c, "/users").Body.String(); strings.Contains(b, `id="page-load"`) {
		t.Error("a plain request got the placeholder page")
	}
	// The machine list comes from the poller and needs no placeholders.
	if b := e.do(http.MethodGet, "/machines", nil, boosted...).Body.String(); strings.Contains(b, `id="page-load"`) {
		t.Error("/machines got the placeholder page")
	}
}
