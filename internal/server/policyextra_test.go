package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestPolicyExtraTabs(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	e.connect(c)
	e.hs.setPolicy(`{
  "hosts": {"nas": "192.168.1.10", "lan": "192.168.1.0/24"},
  "acls": [{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self:*"]}],
}
`)
	send := func(tab string, form url.Values) string {
		t.Helper()
		form.Set("rev", rev(t, e.get(c, "/policy/"+tab+"?edit=new")))
		w := e.post(c, "/policy/"+tab, form)
		if w.Code == http.StatusSeeOther {
			return w.Header().Get("Location")
		}
		return w.Body.String()
	}
	add := func(tab string, form url.Values) {
		t.Helper()
		form.Set("op", "save")
		if form.Get("rule") == "" {
			form.Set("rule", "new")
		}
		if got := send(tab, form); got != "/policy/"+tab+"?done=draft" {
			t.Fatalf("%s %v: %.3000s", tab, form, got)
		}
	}
	refused := func(tab, want string, form url.Values) {
		t.Helper()
		form.Set("op", "save")
		form.Set("rule", "new")
		if got := send(tab, form); !strings.Contains(got, want) {
			t.Errorf("%s %v lacks %q", tab, form, want)
		}
	}

	// Autogroups explain themselves, on chips and suggestions.
	checkPage(t, "autogroup help", e.get(c, "/policy/rules?edit=new"), http.StatusOK,
		`<span class="entry entry-auto" title="All machines that belong to a user, that is, all without tags.">autogroup:member</span>`,
		`data-value="autogroup:self:*" title="The user's own machines`)

	refused("grants", "ports go into their own field", url.Values{"src": {"anna@"}, "dst": {"nas:22"}, "ip": {"*"}})
	refused("grants", "is not a port", url.Values{"src": {"anna@"}, "dst": {"nas"}, "ip": {"icmp"}})
	refused("grants", "routers are named by their tag", url.Values{"src": {"anna@"}, "dst": {"lan"}, "ip": {"*"}, "via": {"anna@"}})
	refused("grants", "allows nothing", url.Values{"src": {"anna@"}, "dst": {"nas"}})
	refused("grants", "The app capabilities are not a JSON object.", url.Values{"src": {"anna@"}, "dst": {"nas"}, "app": {"[]"}})
	refused("nodeattrs", "at least one attribute", url.Values{"src": {"*"}})
	refused("tests", "exactly one port", url.Values{"src": {"anna@"}, "deny": {"nas:80,81"}})
	refused("tests", "or use tcp, udp or sctp", url.Values{"src": {"anna@"}, "proto": {"icmp"}, "deny": {"nas:80"}})
	refused("tests", "Enter one source", url.Values{"src": {"anna@ bob@"}, "deny": {"nas:80"}})
	refused("tests", "reachable or blocked", url.Values{"src": {"anna@"}})
	if d := e.draftText(); d != "" {
		t.Fatalf("a refused entry reached the draft:\n%s", d)
	}

	add("grants", url.Values{"src": {"anna@"}, "dst": {"nas\nfd7a::1"}, "ip": {"tcp:443\r\n80-90"}, "app": {"{\r\n  \"example.com/cap/x\": []\r\n}"}})
	add("nodeattrs", url.Values{"src": {"nobody@"}, "attrs": {"randomize-client-port"}})
	add("tests", url.Values{"src": {"anna@"}, "accept": {"nas:443"}, "deny": {"nas:22"}})
	checkPage(t, "grants", e.get(c, "/policy/grants"), http.StatusOK, "Added grant 1", `<span class="entry">tcp:443</span>`, `<span class="entry">example.com/cap/x</span>`, `action="/policy/grants"`)
	checkPage(t, "rules mention grants", e.get(c, "/policy/rules"), http.StatusOK, "1 grant applies as well")
	checkPage(t, "node attributes", e.get(c, "/policy/nodeattrs"), http.StatusOK, "Not a user on this server: nobody@", "randomize-client-port")
	w := e.get(c, "/policy/tests?edit=1")
	checkPage(t, "tests", w, http.StatusOK, "Change test 1", `value="anna@" data-single`, "nas:443</textarea>", "TCP or UDP", `data-value="nas:443"`)
	if strings.Contains(w.Body.String(), `data-value="lan:443"`) {
		t.Error("a network is offered as a test destination")
	}
	if strings.Contains(w.Body.String(), `data-value="autogroup:member"`) {
		t.Error("an autogroup is offered as a test source")
	}

	add("grants", url.Values{"rule": {"1"}, "src": {"anna@"}, "dst": {"nas"}, "ip": {"*"}})
	if d := e.draftText(); strings.Contains(d, "example.com") || !strings.Contains(d, `"ip": ["*"]`) {
		t.Errorf("changed grant:\n%s", d)
	}
	for _, tab := range []string{"grants", "nodeattrs", "tests"} {
		if got := send(tab, url.Values{"op": {"delete"}, "rule": {"1"}}); got != "/policy/"+tab+"?done=draft" {
			t.Errorf("delete from %s: %.2000s", tab, got)
		}
		if got := send(tab, url.Values{"op": {"delete"}, "rule": {"1"}}); !strings.Contains(got, "no longer exists") {
			t.Errorf("delete twice from %s: %.2000s", tab, got)
		}
	}
}
