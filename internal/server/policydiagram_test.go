package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/nanosonde/hsadmin/internal/headscale"
	"github.com/nanosonde/hsadmin/internal/i18n"
	"github.com/nanosonde/hsadmin/internal/policy"
)

const diagramPolicy = `{
  "groups": {"group:family": ["anna@", "bob@example.net"]},
  "tagOwners": {"tag:server": ["anna@"], "tag:router": ["anna@"]},
  "hosts": {"lan": "192.168.1.0/24", "nas": "192.168.1.10"},
  "acls": [
    // home <services>
    {"action": "accept", "proto": "tcp", "src": ["group:family"], "dst": ["tag:server:80,443", "nas:80,443", "lan:22"]},
    {"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self:*"]},
    {"action": "accept", "src": ["nobody@"], "dst": ["[fd7a::1]:22"]},
  ],
  "grants": [{"src": ["tag:server"], "dst": ["lan"], "ip": ["*"], "via": ["tag:router"]}],
  "ssh": [{"action": "check", "src": ["anna@"], "dst": ["tag:server"], "users": ["root"]}],
}`

func TestPolicyDiagramPage(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	e.connect(c)
	checkPage(t, "no policy", e.get(c, "/policy/diagram"), http.StatusOK, "every machine may reach every other")
	e.hs.setPolicy(diagramPolicy)

	w := e.get(c, "/policy/diagram")
	checkPage(t, "diagram", w, http.StatusOK, `aria-current="page">Diagram`, "<svg", "Rule 1 · home &lt;services&gt;",
		"tcp, ports 80,443", "tcp, port 22", "all ports", "through tag:router", "login as root", "asks to sign in again",
		`href="/policy/rules?edit=1#edit"`, `href="/policy/ssh?edit=1#edit"`, `href="/policy/diagram?focus=group%3afamily"`,
		"anna@, bob@example.net", "192.168.1.0/24", "dia-unknown", "fd7a::1", "Dashed lines")
	b := w.Body.String()
	if strings.Contains(b, " style=") || strings.Contains(b, "ZgotmplZ") || strings.Contains(b, "edit=new") {
		t.Error("the page has an inline style, a refused value or an add button")
	}

	w = e.get(c, "/policy/diagram?focus=tag:server")
	checkPage(t, "focus", w, http.StatusOK, "What tag:server can reach", "Who can reach tag:server", `value="tag:server" selected`, "Show the whole policy")
	if strings.Contains(w.Body.String(), "Rule 2") {
		t.Error("a rule that does not concern the name is shown")
	}
	w = e.get(c, "/policy/diagram?focus=<b>")
	if strings.Contains(w.Body.String(), "<b>") || strings.Contains(w.Body.String(), "can reach") {
		t.Error("an unknown name is not ignored")
	}
	if w := e.post(c, "/policy/diagram", nil); w.Code != http.StatusNotFound {
		t.Errorf("POST: %d", w.Code)
	}
}

func TestDiagramFocus(t *testing.T) {
	d, err := policy.Parse(diagramPolicy)
	if err != nil {
		t.Fatal(err)
	}
	p := d.Policy()
	st := policyState{users: []headscale.User{{Name: "anna"}, {Name: "bob", Email: "bob@example.net"}}}
	n := newDiagramNames(p, st)
	flows := policyFlows(i18n.EN, p)
	// text lists "sources>destinations" of each remaining rule.
	text := func(list []flow) string {
		var out []string
		for _, f := range list {
			var dst []string
			for _, r := range f.rows {
				dst = append(dst, r.dst...)
			}
			out = append(out, strings.Join(f.src, " ")+">"+strings.Join(dst, " "))
		}
		return strings.Join(out, "; ")
	}
	for _, c := range []struct{ name, from, to string }{
		{"anna@", "group:family>tag:server nas lan; autogroup:member>autogroup:self; anna@>tag:server", "autogroup:member>autogroup:self"},
		// Named by e-mail in the group.
		{"bob@", "group:family>tag:server nas lan; autogroup:member>autogroup:self", "autogroup:member>autogroup:self"},
		{"tag:server", "tag:server>lan", "group:family>tag:server; anna@>tag:server"},
		// The nas is part of the lan, not the other way round.
		{"nas", "", "group:family>nas lan; tag:server>lan"},
		{"lan", "", "group:family>lan; tag:server>lan"},
	} {
		if got := text(n.focusFlows(flows, c.name, false)); got != c.from {
			t.Errorf("from %s: %q, want %q", c.name, got, c.from)
		}
		if got := text(n.focusFlows(flows, c.name, true)); got != c.to {
			t.Errorf("to %s: %q, want %q", c.name, got, c.to)
		}
	}
	// Focusing must not change the flows it was given.
	if got := text(flows[:1]); got != "group:family>tag:server nas lan" {
		t.Errorf("flows changed: %q", got)
	}
}

func TestDiagramLayout(t *testing.T) {
	for _, want := range [][]int{{}, {50}, {100, 100, 100}, {500, 0, 500, 500}, {0, 0, 0, 0, 0, 0}} {
		total := max(400, len(want)*(diaNameH+diaNameGap))
		tops := place(want, diaNameH, diaNameGap, total)
		for i, a := range tops {
			if a < 0 || a+diaNameH > total {
				t.Errorf("%v: box %d at %d is outside", want, i, a)
			}
			for j, b := range tops[:i] {
				if max(a, b)-min(a, b) < diaNameH+diaNameGap {
					t.Errorf("%v: boxes %d and %d overlap", want, i, j)
				}
			}
		}
	}
}
