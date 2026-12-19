package server

import (
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeHS is the fake headscale with a log of the write calls it received.
type fakeHS struct {
	*httptest.Server
	mu    sync.Mutex
	calls []string
	pol   fakePolicy
}

// last returns the latest recorded call, "" if none.
func (f *fakeHS) last() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		return ""
	}
	return f.calls[len(f.calls)-1]
}

func (f *fakeHS) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// problem writes an RFC 9457 problem as headscale 0.30 does. kind, if set,
// is the object's kind.
func problem(w http.ResponseWriter, status int, code, detail, kind string, extra ...string) {
	obj := "null"
	if kind != "" {
		obj = `{"kind":"` + kind + `","id":"","name":""}`
	}
	errs, details := "[]", "{}"
	if len(extra) > 0 {
		errs = extra[0]
	}
	if len(extra) > 1 {
		details = extra[1]
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `{"type":"https://headscale.net/stable/ref/api/problems/#%s","status":%d,"code":%q,"detail":%q,"object":%s,"errors":%s,"details":%s}`,
		code, status, code, detail, obj, errs, details)
}

// addWriteHandlers adds the endpoints phase 2 uses. Refusals copy headscale
// 0.30.0-alpha.1's problems.
func addWriteHandlers(mux *http.ServeMux, f *fakeHS, auth func(http.HandlerFunc) http.HandlerFunc) {
	const node = `{"id":"%s","name":"x","hostname":"x","owner":{"user":{"id":"1","name":"anna"},"tags":[]}}`
	soon := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	past := time.Now().Add(-48 * time.Hour).UTC().Format(time.RFC3339)
	h := func(pattern string, fn func(w http.ResponseWriter, r *http.Request, body string)) {
		mux.HandleFunc(pattern, auth(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			call := r.Method + " " + strings.TrimPrefix(r.URL.EscapedPath(), "/api/headscale/v0")
			if r.URL.RawQuery != "" {
				call += "?" + r.URL.RawQuery
			}
			if len(b) > 0 {
				call += " " + string(b)
			}
			f.mu.Lock()
			f.calls = append(f.calls, call)
			f.mu.Unlock()
			fn(w, r, string(b))
		}))
	}
	nodeReply := func(w http.ResponseWriter, r *http.Request, _ string) {
		_, _ = io.WriteString(w, strings.Replace(node, "%s", r.PathValue("id"), 1))
	}
	noContent := func(w http.ResponseWriter, r *http.Request, _ string) { w.WriteHeader(http.StatusNoContent) }

	h("PATCH /api/headscale/v0/nodes/{id}", func(w http.ResponseWriter, r *http.Request, b string) {
		if strings.Contains(b, "xn--bad") {
			problem(w, 422, "invalid_field", "A field is not valid.", "", `[{"location":"body.name","message":"is not a DNS label: letters, digits and '-', not at either end, at most 63"}]`)
			return
		}
		nodeReply(w, r, b)
	})
	h("PUT /api/headscale/v0/nodes/{id}/tags", func(w http.ResponseWriter, r *http.Request, b string) {
		if strings.Contains(b, "tag:other") {
			problem(w, 422, "tags_not_permitted", "Every tag must be in tagOwners of the policy; details.tags names the others.", "", "[]", `{"tags":["tag:other"]}`)
			return
		}
		nodeReply(w, r, b)
	})
	h("PUT /api/headscale/v0/nodes/{id}/routes", nodeReply)
	h("POST /api/headscale/v0/nodes/{id}/expire", nodeReply)
	h("DELETE /api/headscale/v0/nodes/{id}", noContent)
	h("POST /api/headscale/v0/auth-requests/{id}/register", func(w http.ResponseWriter, r *http.Request, b string) {
		if strings.Contains(r.PathValue("id"), "stale") {
			problem(w, 404, "not_found", "No auth request has this ID. It may have timed out, or it was answered already.", "authRequest")
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, strings.Replace(node, "%s", "4", 1))
	})

	mux.HandleFunc("GET /api/headscale/v0/users", auth(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"users":[
		 {"id":"2","name":"bob","created":"2026-11-01T10:00:00Z","displayName":"Bob B","email":"bob@example.net"},
		 {"id":"1","name":"anna","created":"2026-10-01T10:00:00Z","displayName":"","email":""}]}`)
	}))
	h("POST /api/headscale/v0/users", func(w http.ResponseWriter, r *http.Request, b string) {
		if strings.Contains(b, `"anna"`) {
			problem(w, 409, "name_taken", "The name equals a text of another user; object names it.", "user")
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"3","name":"carl"}`)
	})
	h("PATCH /api/headscale/v0/users/{id}", func(w http.ResponseWriter, r *http.Request, _ string) {
		_, _ = io.WriteString(w, `{"id":"`+r.PathValue("id")+`","name":"x"}`)
	})
	h("DELETE /api/headscale/v0/users/{id}", func(w http.ResponseWriter, r *http.Request, _ string) {
		if r.PathValue("id") == "1" {
			problem(w, 409, "user_has_nodes", "The user owns nodes; send withNodes=true to delete them with it.", "user")
			return
		}
		_, _ = io.WriteString(w, `{"nodes":[],"apiKeyCount":0,"authKeyCount":0,"expect":"x"}`)
	})

	mux.HandleFunc("GET /api/headscale/v0/auth-keys", auth(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"authKeys":[
		 {"id":"5","prefix":"activeprefix","owner":{"user":{"id":"1","name":"anna"},"tags":[]},"state":"valid","reusable":true,"used":true,"expiry":"`+soon+`","created":"2026-12-01T10:00:00Z"},
		 {"id":"6","prefix":"oldprefix","owner":{"user":null,"tags":["tag:server"]},"state":"expired","expiry":"`+past+`","created":"2026-11-01T10:00:00Z"},
		 {"id":"8","prefix":"goneprefix","owner":{"user":{"id":"1","name":"anna"},"tags":[]},"state":"revoked","expiry":"`+soon+`","created":"2026-10-01T10:00:00Z","revoked":"2026-12-01T10:00:00Z"}]}`)
	}))
	h("POST /api/headscale/v0/auth-keys", func(w http.ResponseWriter, r *http.Request, _ string) {
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"7","prefix":"newprefix","key":"hskey-auth-newprefix-fullsecret","state":"valid","reusable":true,"expiry":"`+soon+`","owner":{"user":{"id":"1","name":"anna"},"tags":[]}}`)
	})
	h("DELETE /api/headscale/v0/auth-keys/{id}", noContent)
}

// post sends a form and returns the response.
func (e *testEnv) post(c *http.Cookie, target string, form url.Values) *httptest.ResponseRecorder {
	return e.do(http.MethodPost, target, strings.NewReader(form.Encode()), withCookie(c))
}

func (e *testEnv) get(c *http.Cookie, target string) *httptest.ResponseRecorder {
	return e.do(http.MethodGet, target, nil, withCookie(c))
}

func checkPage(t *testing.T, what string, w *httptest.ResponseRecorder, code int, wants ...string) {
	t.Helper()
	body := w.Body.String()
	if w.Code != code {
		t.Errorf("%s: status %d, want %d\n%.600s", what, w.Code, code, body)
	}
	for _, want := range wants {
		// Translated text is escaped by html/template (' becomes &#39;).
		if !strings.Contains(body, want) && !strings.Contains(html.UnescapeString(body), want) {
			t.Errorf("%s lacks %q", what, want)
		}
	}
	if strings.Contains(body, "style=") || strings.Contains(body, "<script>") {
		t.Errorf("%s contains inline style or script (forbidden by the CSP)", what)
	}
	if strings.Contains(body, testKey) || strings.Contains(body, "s3cr3t") {
		t.Errorf("%s leaks the API key", what)
	}
}

func checkRedirect(t *testing.T, what string, w *httptest.ResponseRecorder, location string) {
	t.Helper()
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != location {
		t.Errorf("%s: %d → %q, want 303 → %q\n%.400s", what, w.Code, w.Header().Get("Location"), location, w.Body)
	}
}

func TestPagesNeedSetup(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	for _, p := range []string{"/machines/1", "/machines/register", "/users", "/users/1", "/keys"} {
		checkRedirect(t, p, e.get(c, p), "/setup")
	}
}

func TestMachinePage(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	e.connect(c)

	checkPage(t, "/machines/2", e.get(c, "/machines/2"), http.StatusOK,
		"<h1>nas</h1>", "Tagged machine", `name="tag" value="tag:server" id="tag-0" checked`,
		`name="route" value="192.168.1.0/24" id="route-0" checked`,
		`name="exit" value="1" id="route-exit">`, // offered, not approved
		`hx-get="/machines/2/overview" hx-trigger="sse:machines"`, "Delete machine")
	checkPage(t, "/machines/1", e.get(c, "/machines/1"), http.StatusOK,
		"Belongs to anna", "announces no routes", "never expires", "The policy has no tags yet.")
	e.hs.setPolicy(`{"tagOwners": {"tag:server": ["anna@"]}}`)
	checkPage(t, "tags of /machines/1", e.get(c, "/machines/1"), http.StatusOK,
		`name="tag" value="tag:server" id="tag-0">`, "Hand this machine from anna to its tags", `id="tags-confirm" required`)
	if strings.Contains(e.get(c, "/machines/2").Body.String(), "tags-confirm") {
		t.Error("a tagged machine asks to confirm tagging")
	}
	checkPage(t, "overview", e.get(c, "/machines/3/overview"), http.StatusOK, "100.64.0.3", "Last seen 3 hours ago", "in 4 days")
	checkPage(t, "missing machine", e.get(c, "/machines/99"), http.StatusNotFound, "Machine not found")
	checkPage(t, "notice", e.get(c, "/machines/2?done=renamed"), http.StatusOK, "Machine renamed.")
	if b := e.get(c, "/machines/2?done=%3Cb%3Ex").Body.String(); strings.Contains(b, "alert-success") {
		t.Error("an unknown done code shows a notice")
	}
	checkPage(t, "machine list", e.get(c, "/machines"), http.StatusOK, `href="/machines/2"`, `href="/machines/register"`)
}

func TestMachineActions(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	e.connect(c)

	tomorrow := time.Now().AddDate(0, 0, 1)
	day, _ := time.ParseInLocation("2006-01-02", tomorrow.Format("2006-01-02"), time.Local)
	endOfDay := day.AddDate(0, 0, 1).Add(-time.Second).UTC().Format(time.RFC3339)

	ok := []struct {
		id   string
		form url.Values
		call string
		to   string
	}{
		{"2", url.Values{"op": {"rename"}, "name": {"nas-2"}}, `PATCH /nodes/2 {"name":"nas-2"}`, "/machines/2?done=renamed"},
		{"2", url.Values{"op": {"tags"}, "tags": {"server, tag:nas server"}}, `PUT /nodes/2/tags {"tags":["tag:server","tag:nas"]}`, "/machines/2?done=tags"},
		{"2", url.Values{"op": {"tags"}, "tag": {"tag:server", "tag:db"}}, `PUT /nodes/2/tags {"tags":["tag:server","tag:db"]}`, "/machines/2?done=tags"},
		{"2", url.Values{"op": {"tags"}, "tags": {"web.prod tag:a/b"}}, `PUT /nodes/2/tags {"tags":["tag:web.prod","tag:a/b"]}`, "/machines/2?done=tags"},
		{"1", url.Values{"op": {"tags"}, "tags": {"server"}, "confirm": {"1"}}, `PUT /nodes/1/tags {"tags":["tag:server"]}`, "/machines/1?done=tags"},
		{"2", url.Values{"op": {"routes"}, "route": {"192.168.1.0/24"}, "exit": {"1"}}, `PUT /nodes/2/routes {"routes":["192.168.1.0/24","0.0.0.0/0","::/0"]}`, "/machines/2?done=routes"},
		{"2", url.Values{"op": {"routes"}}, `PUT /nodes/2/routes {"routes":[]}`, "/machines/2?done=routes"},
		{"2", url.Values{"op": {"expire-now"}, "confirm": {"1"}}, "POST /nodes/2/expire", "/machines/2?done=expired"},
		{"2", url.Values{"op": {"expire-at"}, "date": {tomorrow.Format("2006-01-02")}}, `PATCH /nodes/2 {"expiry":"` + endOfDay + `"}`, "/machines/2?done=expiry"},
		{"3", url.Values{"op": {"never"}}, `PATCH /nodes/3 {"expiry":null}`, "/machines/3?done=never"},
		{"3", url.Values{"op": {"delete"}, "confirm": {" office-pc "}}, "DELETE /nodes/3", "/machines?done=deleted"},
	}
	for _, tc := range ok {
		what := tc.form.Get("op") + " " + tc.id
		checkRedirect(t, what, e.post(c, "/machines/"+tc.id, tc.form), tc.to)
		if got := e.hs.last(); got != tc.call {
			t.Errorf("%s: headscale got\n  %s\nwant\n  %s", what, got, tc.call)
		}
	}

	before := e.hs.count()
	checkRedirect(t, "same name", e.post(c, "/machines/2", url.Values{"op": {"rename"}, "name": {"nas"}}), "/machines/2?done=nothing")
	checkRedirect(t, "same tags", e.post(c, "/machines/2", url.Values{"op": {"tags"}, "tag": {"tag:server"}}), "/machines/2?done=nothing")
	if e.hs.count() != before {
		t.Errorf("unchanged values were sent to headscale: %s", e.hs.last())
	}

	refused := []struct {
		id   string
		form url.Values
		want string
		sent bool // whether headscale was asked
	}{
		{"2", url.Values{"op": {"rename"}, "name": {"bad name!"}}, "letters, digits and hyphens", false},
		{"2", url.Values{"op": {"rename"}, "name": {"xn--bad"}}, "body.name is not a DNS label", true},
		{"2", url.Values{"op": {"tags"}, "tags": {"tag:other"}}, "must have an owner in the policy", true},
		{"2", url.Values{"op": {"tags"}, "tags": {""}}, "must keep at least one tag", false},
		{"2", url.Values{"op": {"tags"}, "tags": {"tag:Web"}}, "is not a valid tag", false},
		{"2", url.Values{"op": {"tags"}, "tags": {"1web"}}, "is not a valid tag", false},
		{"1", url.Values{"op": {"tags"}, "tags": {""}, "confirm": {"1"}}, "Choose at least one tag", false},
		{"1", url.Values{"op": {"tags"}, "tags": {"server"}}, "no longer belong to anna", false},
		{"2", url.Values{"op": {"routes"}, "route": {"10.9.9.0/24"}}, "Unknown route 10.9.9.0/24", false},
		{"1", url.Values{"op": {"routes"}, "exit": {"1"}}, "does not offer itself as an exit node", false},
		{"2", url.Values{"op": {"expire-now"}}, "Tick the box", false},
		{"2", url.Values{"op": {"expire-at"}, "date": {"2001-01-01"}}, "Pick a date in the future", false},
		{"2", url.Values{"op": {"expire-at"}, "date": {"soon"}}, "Enter a date", false},
		{"2", url.Values{"op": {"delete"}, "confirm": {"NAS"}}, "Type the machine&#39;s name, nas, to confirm", false},
		{"2", url.Values{"op": {"explode"}}, "Unknown action", false},
	}
	for _, tc := range refused {
		what := "refused " + tc.form.Encode()
		before := e.hs.count()
		w := e.post(c, "/machines/"+tc.id, tc.form)
		checkPage(t, what, w, http.StatusOK, tc.want, "alert-danger")
		if sent := e.hs.count() != before; sent != tc.sent {
			t.Errorf("%s: sent to headscale = %v, want %v", what, sent, tc.sent)
		}
	}
	// The typed value survives the error.
	if b := e.post(c, "/machines/2", url.Values{"op": {"tags"}, "tags": {"tag:other"}}).Body.String(); !strings.Contains(b, `value="tag:other" id="tag-1" checked`) || !strings.Contains(b, `value="tag:server" id="tag-0">`) {
		t.Error("tags input lost after an error")
	}

	checkRedirect(t, "missing machine", e.post(c, "/machines/99", url.Values{"op": {"never"}}), "/machines?done=missing-node")
	if w := e.post(c, "/machines/1x", url.Values{"op": {"never"}}); w.Code != http.StatusNotFound {
		t.Errorf("bad id: %d", w.Code)
	}
}

func TestRegisterDevice(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	e.connect(c)

	checkPage(t, "register form", e.get(c, "/machines/register?user=bob"), http.StatusOK,
		"tailscale up --login-server="+e.hs.URL, `<option value="bob" selected>bob (Bob B)</option>`, `<option value="anna">anna</option>`)

	id := "hskey-authreq-0123456789abcdef01234567"
	checkRedirect(t, "register", e.post(c, "/machines/register", url.Values{"link": {"https://hs.example.net/register/" + id}, "user": {"anna"}}), "/machines/4?done=registered")
	if want := `POST /auth-requests/` + id + `/register {"userId":"1"}`; e.hs.last() != want {
		t.Errorf("headscale got %s", e.hs.last())
	}
	for form, want := range map[string]string{
		url.Values{"link": {"https://hs.example.net/register/"}, "user": {"anna"}}.Encode():         "Paste the link",
		url.Values{"link": {id}, "user": {"mallory"}}.Encode():                                      "Choose the user",
		url.Values{"link": {"hskey-authreq-stale000000000000000000000"}, "user": {"anna"}}.Encode(): "valid for a few minutes only",
	} {
		w := e.do(http.MethodPost, "/machines/register", strings.NewReader(form), withCookie(c))
		checkPage(t, "register "+form, w, http.StatusOK, want)
	}
}

func TestUsers(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	e.connect(c)

	w := e.get(c, "/users")
	checkPage(t, "/users", w, http.StatusOK, `href="/users/1">anna</a>`, "bob@example.net", "2 users")
	if b := w.Body.String(); strings.Index(b, ">anna<") > strings.Index(b, ">bob<") {
		t.Error("users are not sorted by name")
	}
	checkPage(t, "/users/1", e.get(c, "/users/1"), http.StatusOK,
		"<h1>anna</h1>", `href="/machines/1">anna-laptop</a>`, `href="/machines/3">office-pc</a>`,
		"headscale deletes only users without machines", `href="/keys?user=1"`, `href="/machines/register?user=anna"`)
	if b := e.get(c, "/users/1").Body.String(); strings.Contains(b, ">nas<") {
		t.Error("a tagged machine is listed under a user")
	}
	checkPage(t, "/users/2", e.get(c, "/users/2"), http.StatusOK, "Bob B", "This user has no machines.", `value="delete"`)
	checkPage(t, "/users/77", e.get(c, "/users/77"), http.StatusNotFound, "User not found")

	checkRedirect(t, "create", e.post(c, "/users", url.Values{"op": {"create"}, "name": {"carl"}, "email": {"carl@example.net"}}), "/users/3?done=user-created")
	if want := `POST /users {"name":"carl","email":"carl@example.net"}`; e.hs.last() != want {
		t.Errorf("headscale got %s", e.hs.last())
	}
	checkRedirect(t, "rename", e.post(c, "/users/2", url.Values{"op": {"rename"}, "name": {"robert"}}), "/users/2?done=user-renamed")
	if want := `PATCH /users/2 {"name":"robert"}`; e.hs.last() != want {
		t.Errorf("headscale got %s", e.hs.last())
	}
	checkRedirect(t, "delete", e.post(c, "/users/2", url.Values{"op": {"delete"}, "confirm": {"bob"}}), "/users?done=user-deleted")
	if want := "DELETE /users/2"; e.hs.last() != want {
		t.Errorf("headscale got %s", e.hs.last())
	}
	checkRedirect(t, "missing user", e.post(c, "/users/77", url.Values{"op": {"rename"}, "name": {"x"}}), "/users?done=missing-user")

	for what, tc := range map[string]struct {
		target string
		form   url.Values
		want   string
	}{
		"duplicate":    {"/users", url.Values{"op": {"create"}, "name": {"anna"}}, "A user with this name already exists"},
		"slash":        {"/users", url.Values{"op": {"create"}, "name": {"a/b"}}, "must not contain"},
		"email":        {"/users", url.Values{"op": {"create"}, "name": {"dora"}, "email": {"dora"}}, "e-mail address is not valid"},
		"not empty":    {"/users/1", url.Values{"op": {"delete"}, "confirm": {"anna"}}, "still owns machines"},
		"confirm":      {"/users/2", url.Values{"op": {"delete"}, "confirm": {"Bob"}}, "to confirm"},
		"empty rename": {"/users/2", url.Values{"op": {"rename"}, "name": {" "}}, "Enter a name"},
	} {
		w := e.post(c, tc.target, tc.form)
		checkPage(t, what, w, http.StatusOK, tc.want, "alert-danger")
	}
	if b := e.post(c, "/users", url.Values{"op": {"create"}, "name": {"anna"}, "display_name": {"Anna A"}}).Body.String(); !strings.Contains(b, `value="Anna A"`) {
		t.Error("create form lost its values after an error")
	}
	checkPage(t, "notice", e.get(c, "/users?done=user-deleted"), http.StatusOK, "User deleted.")
}

func TestPreAuthKeys(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	e.connect(c)

	w := e.get(c, "/keys?user=1")
	checkPage(t, "/keys", w, http.StatusOK, "hskey-auth-activeprefix-…", "active, used", "reusable",
		`<option value="1" selected>anna</option>`, "Show 2 expired, used or revoked keys", `value="revoke"`)
	if b := w.Body.String(); strings.Contains(b, "oldprefix") || strings.Contains(b, "goneprefix") {
		t.Error("expired or revoked key shown by default")
	}
	all := e.get(c, "/keys?all=1")
	checkPage(t, "/keys?all=1", all, http.StatusOK, "hskey-auth-oldprefix-…", "expired", "hskey-auth-goneprefix-…", "revoked", "Show active keys only")
	if n := strings.Count(all.Body.String(), `value="revoke"`); n != 1 {
		t.Errorf("%d revoke buttons, want 1 (active keys only)", n)
	}

	start := time.Now()
	w = e.post(c, "/keys", url.Values{"op": {"create"}, "user": {"1"}, "lifetime": {"7d"}, "reusable": {"1"}})
	checkPage(t, "create", w, http.StatusOK, `value="hskey-auth-newprefix-fullsecret"`,
		`value="tailscale up --login-server=`+e.hs.URL+` --auth-key=hskey-auth-newprefix-fullsecret"`,
		"headscale shows it only once", `data-copy="new-key"`)
	call := e.hs.last()
	if !strings.HasPrefix(call, `POST /auth-keys {"userId":"1","reusable":true,"ephemeral":false,"expiry":"`) || !strings.HasSuffix(call, `"}`) {
		t.Errorf("create call: %s", call)
	} else {
		exp, err := time.Parse(time.RFC3339, strings.SplitN(strings.SplitN(call, `"expiry":"`, 2)[1], `"`, 2)[0])
		if want := start.Add(7 * 24 * time.Hour); err != nil || exp.Before(want.Add(-time.Minute)) || exp.After(want.Add(time.Minute)) {
			t.Errorf("expiration %v, want about %v", exp, want)
		}
	}
	e.post(c, "/keys", url.Values{"op": {"create"}, "user": {""}, "tags": {"server"}, "lifetime": {"1h"}, "ephemeral": {"1"}})
	if call := e.hs.last(); !strings.Contains(call, `{"tags":["tag:server"],"reusable":false,"ephemeral":true,`) {
		t.Errorf("tagged create call: %s", call)
	}

	// The policy's tags are offered.
	checkPage(t, "keys without policy", e.get(c, "/keys"), http.StatusOK, "The policy has no tags yet.", `href="/policy/tags?edit=new"`)
	e.hs.setPolicy(`{"tagOwners": {"tag:web.prod": ["anna@"], "tag:Web": ["anna@"]}}`)
	w = e.get(c, "/keys")
	checkPage(t, "key tag suggestions", w, http.StatusOK, `data-value="tag:web.prod"`)
	if strings.Contains(w.Body.String(), `data-value="tag:Web"`) {
		t.Error("offers a tag no machine can carry")
	}

	checkRedirect(t, "revoke", e.post(c, "/keys", url.Values{"op": {"revoke"}, "id": {"5"}}), "/keys?done=key-revoked")
	if want := "DELETE /auth-keys/5"; e.hs.last() != want {
		t.Errorf("headscale got %s", e.hs.last())
	}

	for what, tc := range map[string]struct {
		form url.Values
		want string
	}{
		"no user, no tag": {url.Values{"op": {"create"}, "lifetime": {"1d"}}, "needs at least one tag"},
		"bad lifetime":    {url.Values{"op": {"create"}, "user": {"1"}, "lifetime": {"forever"}}, "how long the key stays valid"},
		"unknown user":    {url.Values{"op": {"create"}, "user": {"9"}, "lifetime": {"1d"}}, "Choose a user"},
		"bad id":          {url.Values{"op": {"revoke"}, "id": {"x"}}, "invalid ID"},
		"user and tags":   {url.Values{"op": {"create"}, "user": {"1"}, "tags": {"server"}, "lifetime": {"1d"}}, "not both"},
		"old op":          {url.Values{"op": {"expire"}, "id": {"5"}}, "Unknown action"},
	} {
		checkPage(t, what, e.post(c, "/keys", tc.form), http.StatusOK, tc.want, "alert-danger")
	}
}
