package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/nanosonde/hsadmin/internal/buildinfo"
)

func TestFooterShowsBuild(t *testing.T) {
	const id = "7a0b2518cb49fae8655e6226727e1b6523b74d65"
	e := newEnv(t)
	c := e.login()
	footer := func() string {
		body := e.do(http.MethodGet, "/setup", nil, withCookie(c)).Body.String()
		_, f, ok := strings.Cut(body, `id="build">`)
		if !ok {
			t.Fatal("no footer")
		}
		f, _, _ = strings.Cut(f, "</footer>")
		return f
	}

	e.s.build = buildinfo.Info{Version: "1.2.0", Commit: id, Channel: buildinfo.Release}
	if got := footer(); got != "hsadmin 1.2.0" {
		t.Errorf("release: %q", got)
	}

	e.s.build = buildinfo.Info{Version: "20261226-7a0b251", Commit: id, Channel: buildinfo.PreRelease}
	got := footer()
	if !strings.Contains(got, "Pre-release · Commit <a ") || !strings.Contains(got, `/commit/`+id+`"`) || !strings.Contains(got, ">7a0b251</a>") {
		t.Errorf("pre-release: %q", got)
	}
	if strings.Contains(got, "20261226") {
		t.Errorf("pre-release shows a version: %q", got)
	}
}

func TestLoginPageHidesBuild(t *testing.T) {
	e := newServerEnv(t, func(o *Options) {
		o.Build = buildinfo.Info{Version: "1.2.0", Channel: buildinfo.Release}
	})
	if body := e.do(http.MethodGet, "/login", nil).Body.String(); strings.Contains(body, "1.2.0") {
		t.Error("the login page shows the version")
	}
}
