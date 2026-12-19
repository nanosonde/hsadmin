package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/nanosonde/hsadmin/internal/headscale"
	"github.com/nanosonde/hsadmin/internal/policyhistory"
)

func fakeP(text string, at *time.Time) headscale.Policy {
	return headscale.Policy{Text: text, UpdatedAt: at}
}

// fakePolicy is the fake headscale's policy state.
type fakePolicy struct {
	exists bool
	file   bool
	text   string
	at     time.Time
	puts   int
	// beforePut, if set, runs once before the next PUT is applied, as
	// another admin's change would land between our read and our write.
	beforePut func()
}

// set changes the policy as another admin would.
func (f *fakeHS) setPolicy(text string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pol.exists, f.pol.text = true, text
	f.pol.at = f.pol.at.Add(time.Second)
}

func (f *fakeHS) policy() fakePolicy {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pol
}

// etag is the fake's ETag of the policy version p.
func (p fakePolicy) etag() string {
	return `"` + policyhistory.Hash(p.at.String() + p.text)[:16] + `"`
}

// addPolicyHandlers answers like headscale 0.30.0-alpha.1 (problems copied
// from it).
func addPolicyHandlers(mux *http.ServeMux, f *fakeHS, auth func(http.HandlerFunc) http.HandlerFunc) {
	f.pol.at = time.Date(2026, 12, 5, 9, 0, 0, 123456000, time.UTC)
	// invalid writes headscale's problem with text, and reports whether
	// there was one.
	invalid := func(w http.ResponseWriter, text string) bool {
		var msg, line, col string
		switch {
		case strings.TrimSpace(text) == "":
			msg, line, col = `policy is empty, use \"{}\" to allow all`, "null", "null"
		case strings.Contains(text, "{ not"):
			msg, line, col = "invalid literal: not", "1", "3"
		case strings.Contains(text, "group:x"):
			msg, line, col = `unknown group \"group:x\"`, "1", "36"
		default:
			return false
		}
		problem(w, 422, "policy_invalid", "The policy is not valid. Nothing was changed.", "", "[]",
			`{"failedTestCount":0,"failedTests":[],"policyErrorCount":1,"policyErrors":[{"message":"`+msg+`","line":`+line+`,"column":`+col+`}],"testsNotRun":0}`)
		return true
	}
	read := func(r *http.Request) string {
		var in struct{ Policy string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		return in.Policy
	}
	reply := func(w http.ResponseWriter, p fakePolicy) {
		out := map[string]any{"policy": "", "updated": nil, "mode": "database", "path": ""}
		if p.exists {
			out["policy"] = p.text
			out["updated"] = p.at.Format(time.RFC3339Nano)
		}
		if p.file {
			out["updated"], out["mode"], out["path"] = nil, "file", "/etc/headscale/policy.hujson"
		}
		w.Header().Set("ETag", p.etag())
		b, _ := json.Marshal(out)
		_, _ = w.Write(b)
	}
	mux.HandleFunc("GET /api/headscale/v0/policy", auth(func(w http.ResponseWriter, r *http.Request) {
		reply(w, f.policy())
	}))
	mux.HandleFunc("PUT /api/headscale/v0/policy", auth(func(w http.ResponseWriter, r *http.Request) {
		text := read(r)
		if r.URL.Query().Get("dryRun") == "true" {
			if !invalid(w, text) {
				reply(w, fakePolicy{exists: true, text: text})
			}
			return
		}
		f.mu.Lock()
		hook := f.pol.beforePut
		f.pol.beforePut = nil
		f.mu.Unlock()
		if hook != nil {
			hook()
		}
		if f.policy().file {
			problem(w, 409, "policy_read_only", "The policy is read from a file; change the file.", "")
			return
		}
		if m := r.Header.Get("If-Match"); m != "" && m != f.policy().etag() {
			problem(w, 412, "precondition_failed", "The policy changed since its ETag was read; nothing was written. Read it again.", "")
			return
		}
		if invalid(w, text) {
			return
		}
		f.setPolicy(text)
		f.mu.Lock()
		f.pol.puts++
		p := f.pol
		f.mu.Unlock()
		reply(w, p)
	}))
}

var (
	baseField     = regexp.MustCompile(`name="base" value="([^"]*)"`)
	reviewedField = regexp.MustCompile(`name="reviewed" value="([^"]*)"`)
)

// fields returns the hidden base and reviewed values of a policy page.
func fields(t *testing.T, w *httptest.ResponseRecorder) (base, reviewed string) {
	t.Helper()
	b := w.Body.String()
	m := baseField.FindStringSubmatch(b)
	if m == nil {
		t.Fatalf("no base field in\n%.800s", b)
	}
	base = m[1]
	if m := reviewedField.FindStringSubmatch(b); m != nil {
		reviewed = m[1]
	}
	return base, reviewed
}

const allowAll = "{\n  // everyone\n  \"acls\": [{\"action\": \"accept\", \"src\": [\"*\"], \"dst\": [\"*:*\"]}],\n}\n"

func TestPolicyFirstSaveAndHistory(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	checkRedirect(t, "before setup", e.get(c, "/policy"), "/setup")
	e.connect(c)

	w := e.get(c, "/policy")
	checkPage(t, "no policy", w, http.StatusOK, "headscale has no policy yet", `data-editor="hujson"`, `value="review"`, `href="/policy/history"`)
	base, reviewed := fields(t, w)
	if base != "none" || reviewed != "" {
		t.Fatalf("base %q reviewed %q", base, reviewed)
	}

	// Saving without a review shows the changes first and saves nothing.
	crlf := strings.ReplaceAll(allowAll, "\n", "\r\n")
	form := url.Values{"op": {"save"}, "policy": {crlf}, "base": {base}}
	w = e.post(c, "/policy", form)
	checkPage(t, "save unreviewed", w, http.StatusOK, "changed after the last review", "Changes to save", `value="save"`, `<td class="diff-text">  // everyone</td>`)
	if e.hs.policy().puts != 0 {
		t.Fatal("saved without review")
	}
	_, reviewed = fields(t, w)
	if reviewed != policyhistory.Hash(allowAll) {
		t.Fatalf("reviewed = %q: CRLF not normalized?", reviewed)
	}

	form.Set("reviewed", reviewed)
	checkRedirect(t, "save", e.post(c, "/policy", form), "/policy?done=policy-saved")
	if p := e.hs.policy(); p.text != allowAll || p.puts != 1 {
		t.Fatalf("server policy %q (%d puts)", p.text, p.puts)
	}
	w = e.get(c, "/policy?done=policy-saved")
	checkPage(t, "after save", w, http.StatusOK, "Policy saved.", "Last changed", "· 4 lines", "  // everyone")

	// Nothing to save when the text equals the server's.
	base, _ = fields(t, w)
	checkPage(t, "review same", e.post(c, "/policy", url.Values{"op": {"review"}, "policy": {allowAll}, "base": {base}}), http.StatusOK, "nothing to save")

	list, _ := e.s.history.List(e.hs.URL)
	if len(list) != 1 || list[0].Kind != policyhistory.Saved {
		t.Fatalf("history after first save: %+v", list)
	}
	w = e.get(c, "/policy/history")
	checkPage(t, "history", w, http.StatusOK, "Saved here", "on the server now", `href="/policy/history/`+list[0].ID+`"`)
	checkPage(t, "current version", e.get(c, "/policy/history/"+list[0].ID), http.StatusOK, "This version is the server's current policy", "Full text", "There is no earlier version here")
}

func TestPolicyConflictAndRestore(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	e.connect(c)
	e.hs.setPolicy(allowAll)

	w := e.get(c, "/policy")
	base, _ := fields(t, w)
	mine := strings.Replace(allowAll, "everyone", "mine", 1)
	w = e.post(c, "/policy", url.Values{"op": {"review"}, "policy": {mine}, "base": {base}})
	checkPage(t, "review", w, http.StatusOK, "adds <strong class=\"diff-count-add\">1</strong> and removes <strong class=\"diff-count-del\">1</strong> line.")
	_, reviewed := fields(t, w)

	// Someone else saves meanwhile: the save is refused and re-reviewed.
	theirs := strings.Replace(allowAll, "everyone", "theirs", 1)
	e.hs.setPolicy(theirs)
	form := url.Values{"op": {"save"}, "policy": {mine}, "base": {base}, "reviewed": {reviewed}}
	w = e.post(c, "/policy", form)
	checkPage(t, "conflict", w, http.StatusOK, "changed on the server after you opened it", `class="conflict"`, `<td class="diff-text">  // theirs</td>`)
	if e.hs.policy().text != theirs {
		t.Fatal("conflicting save went through")
	}
	newBase, reviewed := fields(t, w)
	if newBase == base || reviewed == "" {
		t.Fatal("conflict did not move the base")
	}
	form.Set("base", newBase)
	form.Set("reviewed", reviewed)
	checkRedirect(t, "save after conflict", e.post(c, "/policy", form), "/policy?done=policy-saved")

	// The other admin's version was recorded before it was replaced.
	list, _ := e.s.history.List(e.hs.URL)
	if len(list) != 2 || list[0].Kind != policyhistory.Saved || list[1].Kind != policyhistory.Found {
		t.Fatalf("history: %+v", list)
	}
	found := list[1]
	if _, text, _ := e.s.history.Get(found.ID); text != theirs {
		t.Fatalf("found version text %q", text)
	}

	// Restore it.
	checkPage(t, "version page", e.get(c, "/policy/history/"+found.ID), http.StatusOK,
		"What restoring it would change", `href="/policy?restore=`+found.ID+`"`, "Found on the server", "There is no earlier version here")
	// The newer version: its changes against the one before it, and the text.
	checkPage(t, "newer version", e.get(c, "/policy/history/"+list[0].ID), http.StatusOK,
		`id="view-changes"`, `id="view-full"`, `<a href="/policy/history/`+found.ID+`">`, `<strong class="diff-count-add">+1</strong>`,
		`<tr class="diff-del"><td class="diff-num">2</td><td class="diff-num"></td><td class="diff-sign">−</td><td class="diff-text">  // theirs</td>`,
		`<tr class="diff-add">`, `<pre class="policy-pre version-full">{`)
	w = e.get(c, "/policy?restore="+found.ID)
	checkPage(t, "restore", w, http.StatusOK, "The editor holds the version from", `name="restored_from" value="`+found.ID+`"`, "  // theirs")
	base, _ = fields(t, w)
	form = url.Values{"op": {"review"}, "policy": {theirs}, "base": {base}, "restored_from": {found.ID}}
	_, reviewed = fields(t, e.post(c, "/policy", form))
	form.Set("op", "save")
	form.Set("reviewed", reviewed)
	checkRedirect(t, "save restore", e.post(c, "/policy", form), "/policy?done=policy-saved")
	list, _ = e.s.history.List(e.hs.URL)
	if len(list) != 3 || list[0].RestoredFrom != found.ID {
		t.Fatalf("history after restore: %+v", list)
	}
	checkPage(t, "history marks restore", e.get(c, "/policy/history"), http.StatusOK, "restored an earlier version")

	// IDs of other servers or malformed ones are refused.
	other, _ := e.s.history.Add(policyhistory.Entry{Server: "https://other.example", Kind: policyhistory.Saved}, "{}")
	for _, id := range []string{other.ID, "../config", "nope"} {
		checkPage(t, "foreign version "+id, e.get(c, "/policy/history/"+url.PathEscape(id)), http.StatusNotFound, "not in the history")
		checkPage(t, "foreign restore "+id, e.get(c, "/policy?restore="+url.QueryEscape(id)), http.StatusOK, "not in the history")
	}
}

// A change that lands between our read and our write is caught by
// headscale's If-Match: nothing is overwritten, and the review is shown
// again against the version that won.
func TestPolicyLostUpdate(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	e.connect(c)
	e.hs.setPolicy(allowAll)

	base, _ := fields(t, e.get(c, "/policy"))
	mine := strings.Replace(allowAll, "everyone", "mine", 1)
	_, reviewed := fields(t, e.post(c, "/policy", url.Values{"op": {"review"}, "policy": {mine}, "base": {base}}))
	theirs := strings.Replace(allowAll, "everyone", "theirs", 1)
	e.hs.mu.Lock()
	e.hs.pol.beforePut = func() { e.hs.setPolicy(theirs) }
	e.hs.mu.Unlock()

	w := e.post(c, "/policy", url.Values{"op": {"save"}, "policy": {mine}, "base": {base}, "reviewed": {reviewed}})
	checkPage(t, "lost update", w, http.StatusOK, "changed on the server after you opened it", `class="conflict"`, `<td class="diff-text">  // theirs</td>`)
	if p := e.hs.policy(); p.text != theirs || p.puts != 0 {
		t.Fatalf("server policy %q after %d puts: the other change was overwritten", p.text, p.puts)
	}
	newBase, reviewed := fields(t, w)
	if newBase == base || reviewed == "" {
		t.Fatalf("base %q reviewed %q after the lost update", newBase, reviewed)
	}
	checkRedirect(t, "save after lost update", e.post(c, "/policy", url.Values{"op": {"save"}, "policy": {mine}, "base": {newBase}, "reviewed": {reviewed}}), "/policy?done=policy-saved")
	if p := e.hs.policy(); p.text != mine {
		t.Fatalf("server policy %q", p.text)
	}
}

func TestPolicyRefusals(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	e.connect(c)
	e.hs.setPolicy(allowAll)
	base, _ := fields(t, e.get(c, "/policy"))
	post := func(op, text string) *httptest.ResponseRecorder {
		return e.post(c, "/policy", url.Values{"op": {op}, "policy": {text}, "base": {base}})
	}

	w := post("check", "{ not json")
	checkPage(t, "syntax error", w, http.StatusOK, "headscale does not accept this policy: line 1, column 3: invalid literal: not", `data-error-line="1"`, "is-invalid")
	checkPage(t, "check ok", post("check", allowAll+" "), http.StatusOK, "headscale accepts this policy. Nothing has been saved yet.")
	w = post("review", `{"acls":[{"action":"accept","src":["group:x"],"dst":["*:*"]}]}`)
	checkPage(t, "unknown group", w, http.StatusOK, `line 1, column 36: unknown group &#34;group:x&#34;`)
	if strings.Contains(w.Body.String(), "Changes to save") {
		t.Error("a refused policy offers saving")
	}
	checkPage(t, "empty", post("review", "  \n"), http.StatusOK, "The policy is empty.")
	checkPage(t, "unknown op", post("drop", allowAll), http.StatusOK, "Unknown action.")
	checkPage(t, "too large", post("review", strings.Repeat(" ", 1<<20)+"{}"), http.StatusOK, "too large")

	// The text is escaped inside the textarea.
	w = post("check", "</textarea><script>alert(1)</script>{ not")
	if strings.Contains(w.Body.String(), "</textarea><script>") {
		t.Error("policy text not escaped")
	}

	if e.hs.policy().puts != 0 {
		t.Fatal("refusals saved something")
	}
}

func TestPolicyFileMode(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	e.connect(c)
	e.hs.setPolicy(allowAll)
	e.hs.mu.Lock()
	e.hs.pol.file = true
	e.hs.mu.Unlock()

	w := e.get(c, "/policy")
	checkPage(t, "file mode", w, http.StatusOK, "Read from a file on the server", "can be checked here but not saved", `<span class="mono">headscale-os-policy-to-db</span> does both`, `value="check"`)
	if strings.Contains(w.Body.String(), `value="review"`) {
		t.Error("file mode offers a review")
	}
	base, _ := fields(t, w)
	form := url.Values{"op": {"save"}, "policy": {allowAll + "\n"}, "base": {base}, "reviewed": {policyhistory.Hash(allowAll + "\n")}}
	checkPage(t, "file mode save", e.post(c, "/policy", form), http.StatusOK, "Set policy.mode: database in headscale", "headscale-os-policy-to-db does both")
	if list, _ := e.s.history.List(e.hs.URL); len(list) != 0 {
		t.Errorf("file mode wrote history: %+v", list)
	}
}

func TestDiffView(t *testing.T) {
	d := newDiff("a\nb\nc\n", "a\nB\nc\n")
	if d.Added != 1 || d.Removed != 1 || len(d.Hunks) != 1 || d.Hunks[0].Header != "Lines 1–3 → 1–3" {
		t.Fatalf("%+v", d)
	}
	if l := d.Hunks[0].Lines[1]; l.Class != "diff-del" || l.Old != "2" || l.New != "" {
		t.Errorf("deleted line %+v", l)
	}
	if d := newDiff("", "a\nb\n"); d.Hunks[0].Header != "Lines none → 1–2" {
		t.Errorf("header %q", d.Hunks[0].Header)
	}
	if d := newDiff("a\n", "a"); !d.Whitespace || len(d.Hunks) != 0 {
		t.Errorf("final newline: %+v", d)
	}
	if lockToken(fakeP("x", nil), true) == lockToken(fakeP("y", nil), true) || lockToken(fakeP("", nil), false) != "none" {
		t.Error("lock token")
	}
}

// TestPolicyUnsavedMark: the editor's form counts as edited while its text
// differs from the server's, also after the server answered a Check.
func TestPolicyUnsavedMark(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	e.connect(c)
	e.hs.setPolicy(allowAll)
	const mark = `<form id="policy-form"`
	dirty := func(w *httptest.ResponseRecorder) bool {
		t.Helper()
		body := w.Body.String()
		i := strings.Index(body, mark)
		if i < 0 {
			t.Fatalf("no editor form:\n%s", body)
		}
		tag := body[i : i+strings.Index(body[i:], ">")]
		return strings.Contains(tag, " data-dirty")
	}

	w := e.get(c, "/policy")
	if dirty(w) {
		t.Error("the server's text counts as edited")
	}
	base, _ := fields(t, w)
	mine := strings.Replace(allowAll, "everyone", "mine", 1)
	for _, op := range []string{"check", "review"} {
		if !dirty(e.post(c, "/policy", url.Values{"op": {op}, "policy": {mine}, "base": {base}})) {
			t.Errorf("%s forgets the edit", op)
		}
		if dirty(e.post(c, "/policy", url.Values{"op": {op}, "policy": {allowAll}, "base": {base}})) {
			t.Errorf("%s of the server's text counts as edited", op)
		}
	}
}
