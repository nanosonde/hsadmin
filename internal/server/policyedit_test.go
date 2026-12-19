package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/nanosonde/hsadmin/internal/i18n"
)

const familyPolicy = `{
  "groups": {
    "group:admins": ["anna@"], // the boss
  },
  "tagOwners": {"tag:server": ["group:admins"]},
  "acls": [
    // admins everywhere
    {"action": "accept", "src": ["group:admins"], "dst": ["*:*"]},
  ],
}
`

var revField = regexp.MustCompile(`name="rev" value="([^"]*)"`)

func rev(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	m := revField.FindStringSubmatch(w.Body.String())
	if m == nil {
		t.Fatalf("no rev field in\n%.1500s", w.Body)
	}
	return m[1]
}

func (e *testEnv) draftText() string { return e.s.DraftText() }

func TestPolicyTabsEditReviewSave(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	checkRedirect(t, "before setup", e.get(c, "/policy/rules"), "/setup")
	e.connect(c)
	e.hs.setPolicy(familyPolicy)

	w := e.get(c, "/policy/rules")
	checkPage(t, "rules", w, http.StatusOK, `href="/policy/groups"`, `class="active" aria-current="page">Rules`, "admins everywhere",
		`<span class="entry entry-group">group:admins</span>`, `<span class="entry entry-any">*<span class="entry-ports">:*</span></span>`, `value="up" disabled`)
	checkPage(t, "unknown tab", e.get(c, "/policy/nope"), http.StatusNotFound)

	// A new group, with a suggestion list of the server's users.
	w = e.get(c, "/policy/groups?edit=new")
	checkPage(t, "new group form", w, http.StatusOK, "New group", `data-value="anna@"`, `data-value="bob@"`, "the boss")
	r := rev(t, w)
	w = e.post(c, "/policy/groups", url.Values{"op": {"save"}, "rev": {r}, "name": {"kids"}, "list": {"bob@\r\n\r\nanna@\r\nbob@"}})
	checkRedirect(t, "add group", w, "/policy/groups?done=draft")
	if d := e.draftText(); !strings.Contains(d, `    "group:admins": ["anna@"], // the boss
    "group:kids": ["bob@", "anna@"],
`) {
		t.Fatalf("draft:\n%s", d)
	}
	if e.hs.policy().puts != 0 {
		t.Fatal("a structured change was saved without review")
	}
	w = e.get(c, "/policy/groups?done=draft")
	checkPage(t, "after add", w, http.StatusOK, "Change added.", "1 unsaved change", "Added group group:kids", `href="/policy?review=1"`)

	// A page from before the change is refused.
	w = e.post(c, "/policy/groups", url.Values{"op": {"save"}, "rev": {r}, "name": {"group:more"}, "list": {"anna@"}})
	checkPage(t, "stale page", w, http.StatusOK, "changed in the meantime", `value="group:more"`)
	r = rev(t, w)

	// Local checks keep the form and mark the field.
	w = e.post(c, "/policy/groups", url.Values{"op": {"save"}, "rev": {r}, "name": {"group:more"}, "list": {"group:kids"}})
	checkPage(t, "group in group", w, http.StatusOK, "Group members are users", `id="f-list" name="list" rows="5"`, "is-invalid", "group:kids</textarea>")
	w = e.post(c, "/policy/groups", url.Values{"op": {"save"}, "rev": {r}, "name": {"group:kids"}, "list": {"anna@"}})
	checkPage(t, "duplicate", w, http.StatusOK, "Group group:kids already exists")
	w = e.post(c, "/policy/rules", url.Values{"op": {"save"}, "rev": {r}, "rule": {"new"}, "src": {"group:kids"}, "dst": {"tag:server"}})
	checkPage(t, "no ports", w, http.StatusOK, "tag:server needs ports")

	// headscale's check refuses (the fake knows no group:x): nothing changes.
	before := e.draftText()
	w = e.post(c, "/policy/rules", url.Values{"op": {"save"}, "rev": {r}, "rule": {"new"}, "src": {"group:x"}, "dst": {"*:22"}})
	checkPage(t, "headscale refuses", w, http.StatusOK, "headscale does not accept this policy: line 1, column 36: unknown group", "group:x</textarea>")
	if e.draftText() != before {
		t.Fatal("refused change reached the draft")
	}

	// A rule for the kids, then the group cannot be deleted.
	w = e.post(c, "/policy/rules", url.Values{"op": {"save"}, "rev": {r}, "rule": {"new"}, "src": {"group:kids"}, "dst": {"tag:server:445\n192.168.1.0/24:80,443"}, "proto": {"tcp"}})
	checkRedirect(t, "add rule", w, "/policy/rules?done=draft")
	r = rev(t, e.get(c, "/policy/groups?edit=new"))
	w = e.post(c, "/policy/groups", url.Values{"op": {"delete"}, "rev": {r}, "name": {"group:kids"}})
	checkPage(t, "delete used group", w, http.StatusOK, "group:kids is still used in 1 place")

	// Renaming changes the rule too.
	w = e.post(c, "/policy/groups", url.Values{"op": {"save"}, "rev": {r}, "old": {"group:kids"}, "name": {"group:children"}, "list": {"bob@\nanna@"}})
	checkRedirect(t, "rename group", w, "/policy/groups?done=draft")
	if d := e.draftText(); strings.Contains(d, "group:kids") || strings.Count(d, "group:children") != 2 {
		t.Fatalf("rename:\n%s", d)
	}

	// Move the new rule up, edit it, then review and save everything.
	w = e.get(c, "/policy/rules?edit=2")
	checkPage(t, "edit rule form", w, http.StatusOK, "Change rule 2", `value="2"`, "tag:server:445\n192.168.1.0/24:80,443</textarea>", `value="tcp"`)
	r = rev(t, w)
	checkRedirect(t, "move up", e.post(c, "/policy/rules", url.Values{"op": {"up"}, "rev": {r}, "rule": {"2"}}), "/policy/rules?done=draft")
	w = e.get(c, "/policy/rules")
	checkPage(t, "moved", w, http.StatusOK, `<tr id="rule-1">`, "Moved rule 2 up", "4 unsaved changes")
	if strings.Index(w.Body.String(), "group:children") > strings.Index(w.Body.String(), "admins everywhere") {
		t.Error("rule not moved")
	}

	// The draft survives a restart, its descriptions still translatable.
	s2, err := New(Options{ListenAddr: testAddr, ConfigDir: e.dir, Secrets: e.store, Poller: e.poller, HTTPClient: e.hs.Client()})
	if err != nil {
		t.Fatal(err)
	}
	want, got := e.s.currentDraft(), s2.draft // s2 is not connected: currentDraft needs the server
	if got == nil || got.text != want.text || got.base != want.base || got.baseText != want.baseText {
		t.Fatalf("draft after restart: %+v", got)
	}
	if a, b := changeTexts(i18n.DE, want.changes), changeTexts(i18n.DE, got.changes); !slices.Equal(a, b) || !slices.Contains(b, "Regel 2 nach oben verschoben") {
		t.Fatalf("changes after restart:\n%q\n%q", a, b)
	}
	if fi, err := os.Stat(filepath.Join(e.dir, draftFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("draft file: %v %v", fi, err)
	}

	w = e.get(c, "/policy?review=1")
	checkPage(t, "review draft", w, http.StatusOK, "Changes to save", `name="draft" value="1"`, `value="save"`, "Renamed group group:kids to group:children")
	base, reviewed := fields(t, w)
	text := e.draftText()
	form := url.Values{"op": {"save"}, "policy": {text}, "base": {base}, "reviewed": {reviewed}, "draft": {"1"}}
	checkRedirect(t, "save draft", e.post(c, "/policy", form), "/policy?done=policy-saved")
	if p := e.hs.policy(); p.text != text || !strings.Contains(p.text, "// the boss") || !strings.Contains(p.text, "// admins everywhere") {
		t.Fatalf("saved:\n%s", p.text)
	}
	if e.s.currentDraft() != nil {
		t.Fatal("draft kept after saving it")
	}
	if _, err := os.Stat(filepath.Join(e.dir, draftFile)); !os.IsNotExist(err) {
		t.Errorf("draft file kept after saving: %v", err)
	}
	w = e.get(c, "/policy/rules")
	if strings.Contains(w.Body.String(), "unsaved change") {
		t.Error("draft bar after save")
	}
}

// TestPolicyTagNames: the tab makes only tags that machines can carry, but
// still changes the owners of others that a policy text holds.
func TestPolicyTagNames(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	e.connect(c)
	e.hs.setPolicy(`{"tagOwners": {"tag:Old": ["anna@"]}}`)
	save := func(old, name, owner string) *httptest.ResponseRecorder {
		r := rev(t, e.get(c, "/policy/tags?edit=new"))
		return e.post(c, "/policy/tags", url.Values{"op": {"save"}, "rev": {r}, "old": {old}, "name": {name}, "list": {owner}})
	}
	for _, name := range []string{"Web", "tag:1web", "tag:-web", "a b"} {
		checkPage(t, "new tag "+name, save("", name, "anna@"), http.StatusOK, "followed by a lowercase letter", "alert-danger")
	}
	if w := save("", "web.prod", "anna@"); w.Code != http.StatusSeeOther || !usableTag("tag:web.prod") {
		t.Errorf("tag:web.prod: %d", w.Code)
	}
	if w := save("tag:Old", "tag:Old", "bob@"); w.Code != http.StatusSeeOther || !strings.Contains(e.draftText(), `"bob@"`) {
		t.Errorf("owner of tag:Old not changed: %d", w.Code)
	}
}

// TestNewTagFromMachine: a tag added from a machine's page leads back there
// once the policy is saved, also after a restart.
func TestNewTagFromMachine(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	e.connect(c)
	e.hs.setPolicy(familyPolicy)
	checkPage(t, "machine", e.get(c, "/machines/1"), http.StatusOK, `href="/policy/tags?edit=new&amp;machine=1"`)
	w := e.get(c, "/policy/tags?edit=new&machine=1")
	checkPage(t, "form", w, http.StatusOK, `name="machine" value="1"`, "back on the machine's page", `href="/machines/1">Cancel`)
	if b := e.get(c, "/policy/tags?edit=new&machine=//evil").Body.String(); strings.Contains(b, "evil") {
		t.Error("takes a machine that is not an ID")
	}
	save := func(name, machine string) {
		t.Helper()
		r := rev(t, e.get(c, "/policy/tags?edit=new"))
		checkRedirect(t, "add "+name, e.post(c, "/policy/tags", url.Values{"op": {"save"}, "rev": {r}, "name": {name}, "list": {"anna@"}, "machine": {machine}}), "/policy/tags?done=draft")
	}
	savePolicy := func(to string) {
		t.Helper()
		base, reviewed := fields(t, e.get(c, "/policy?review=1"))
		checkRedirect(t, "save", e.post(c, "/policy", url.Values{"op": {"save"}, "policy": {e.draftText()}, "base": {base}, "reviewed": {reviewed}, "draft": {"1"}}), to)
	}
	save("tag:db", "1")
	save("tag:web", "") // another change keeps the way back
	if d, err := e.s.loadDraft(); err != nil || d.machine != "1" {
		t.Errorf("draft file: %+v, %v", d, err)
	}
	savePolicy("/machines/1?done=policy-saved")
	checkPage(t, "machine after save", e.get(c, "/machines/1?done=policy-saved"), http.StatusOK, "Policy saved.", `name="tag" value="tag:db"`)
	save("tag:x", "99") // no such machine (any more)
	savePolicy("/policy?done=policy-saved")
}

func TestPolicyDraftStaleUndoAndDiscard(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	e.connect(c)
	e.hs.setPolicy(familyPolicy)

	r := rev(t, e.get(c, "/policy/hosts?edit=new"))
	checkRedirect(t, "add host", e.post(c, "/policy/hosts", url.Values{"op": {"save"}, "rev": {r}, "name": {"nas"}, "addr": {"192.168.1.10/32"}}), "/policy/hosts?done=draft")
	w := e.get(c, "/policy")
	checkPage(t, "editor holds the draft", w, http.StatusOK, "your unsaved changes", `&#34;nas&#34;: &#34;192.168.1.10/32&#34;`, `name="draft" value="1"`, "Undo text edits")

	// Deleting the host again makes the draft equal to the server's policy.
	r = rev(t, e.get(c, "/policy/hosts?edit=new"))
	checkRedirect(t, "delete host", e.post(c, "/policy/hosts", url.Values{"op": {"delete"}, "rev": {r}, "name": {"nas"}}), "/policy/hosts?done=draft-undone")
	if e.s.currentDraft() != nil {
		t.Fatalf("draft kept:\n%s", e.draftText())
	}

	r = rev(t, e.get(c, "/policy/hosts?edit=new"))
	checkRedirect(t, "add host", e.post(c, "/policy/hosts", url.Values{"op": {"save"}, "rev": {r}, "name": {"nas"}, "addr": {"192.168.1.10"}}), "/policy/hosts?done=draft")
	e.hs.setPolicy(strings.Replace(familyPolicy, "the boss", "changed elsewhere", 1))
	w = e.get(c, "/policy/hosts")
	checkPage(t, "stale draft", w, http.StatusOK, "changed on the server after you started these changes")
	w = e.get(c, "/policy?review=1")
	checkPage(t, "stale review", w, http.StatusOK, "changed on the server after you opened it", `<td class="diff-text">    &#34;group:admins&#34;: [&#34;anna@&#34;], // changed elsewhere</td>`)

	checkRedirect(t, "discard", e.post(c, "/policy/draft", url.Values{"op": {"discard"}, "back": {"hosts"}}), "/policy/hosts?done=draft-discarded")
	if e.s.currentDraft() != nil {
		t.Fatal("draft not discarded")
	}
	checkPage(t, "after discard", e.get(c, "/policy/hosts?done=draft-discarded"), http.StatusOK, "were discarded", "No hosts yet.")
	checkRedirect(t, "discard back to text", e.post(c, "/policy/draft", url.Values{"op": {"discard"}, "back": {"text"}}), "/policy?done=draft-discarded")
	checkRedirect(t, "discard bad back", e.post(c, "/policy/draft", url.Values{"op": {"discard"}, "back": {"//evil"}}), "/policy/rules?done=draft-discarded")
}

func TestPolicyTabsFileModeAndWarnings(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	e.connect(c)

	// No policy yet: adding a group warns that there are no rules.
	r := rev(t, e.get(c, "/policy/groups?edit=new"))
	checkRedirect(t, "first group", e.post(c, "/policy/groups", url.Values{"op": {"save"}, "rev": {r}, "name": {"group:a"}, "list": {"nobody@"}}), "/policy/groups?done=draft")
	w := e.get(c, "/policy/groups")
	checkPage(t, "warnings", w, http.StatusOK, "no machine can reach another", "Not a user on this server: nobody@", `entry-unknown`)
	checkPage(t, "orphan tag", e.get(c, "/policy/tags"), http.StatusOK, "Machines carry tags that have no owner here: tag:server", `href="/policy/tags?edit=new&amp;name=tag%3aserver"`)
	checkPage(t, "add owner form", e.get(c, "/policy/tags?edit=new&name=tag:server"), http.StatusOK, `id="f-name" name="name" value="tag:server"`)
	e.s.setDraft(nil)

	e.hs.setPolicy(familyPolicy + "\n")
	e.hs.mu.Lock()
	e.hs.pol.file = true
	e.hs.mu.Unlock()
	w = e.get(c, "/policy/groups")
	checkPage(t, "file mode", w, http.StatusOK, "can be shown but not changed here", "group:admins")
	if strings.Contains(w.Body.String(), "New group") || strings.Contains(w.Body.String(), `value="delete"`) {
		t.Error("file mode offers changes")
	}
	w = e.post(c, "/policy/groups", url.Values{"op": {"delete"}, "rev": {"x"}, "name": {"group:admins"}})
	checkPage(t, "file mode change", w, http.StatusOK, "policy.mode: database")
}

func TestPolicyOnMachineAndUserPages(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	e.connect(c)
	checkPage(t, "machine without policy", e.get(c, "/machines/1"), http.StatusOK)

	e.hs.setPolicy(strings.Replace(familyPolicy, `{"tag:server": ["group:admins"]}`, `{"tag:server": ["group:admins"], "tag:web": ["anna@"]}`, 1))
	w := e.get(c, "/machines/2") // carries tag:server
	checkPage(t, "machine tags", w, http.StatusOK, `value="tag:server" id="tag-0" checked`, `value="tag:web" id="tag-1">`, "Not in the list?")
	const noOwner = "no owner in the policy"
	if strings.Contains(w.Body.String(), noOwner) {
		t.Error("marks a tag that has an owner")
	}
	good := e.hs.policy().text
	e.hs.setPolicy(`{"tagOwners": {"tag:web": ["anna@"]}}`)
	checkPage(t, "ownerless tag", e.get(c, "/machines/2"), http.StatusOK, `value="tag:web" id="tag-0">`, `value="tag:server" id="tag-1" checked`, noOwner, "while a ticked tag has no owner",
		`href="/policy/tags?edit=new&amp;name=tag%3aserver&amp;machine=2"`)
	e.hs.setPolicy(`{"tagOwners": `) // not readable: the text field instead
	checkPage(t, "unreadable policy", e.get(c, "/machines/2"), http.StatusOK, `name="tags" value="tag:server"`, "The policy could not be read")
	e.hs.setPolicy(good)
	const offer = `name="policy" value="1" checked`
	checkPage(t, "anna", e.get(c, "/users/1"), http.StatusOK, "In the policy", `href="/policy/groups?edit=group%3aadmins"`, "in 1 place", offer)
	w = e.get(c, "/users/2")
	checkPage(t, "bob", w, http.StatusOK, "Not in any group.", "No rule names", "Update the policy after renaming.")
	if strings.Contains(w.Body.String(), offer) {
		t.Error("offers to change the policy for a user it does not name")
	}

	// Renaming anna also renames anna@ in the policy, as a draft change.
	w = e.post(c, "/users/1", url.Values{"op": {"rename"}, "name": {"hanna"}, "policy": {"1"}})
	checkRedirect(t, "rename with policy", w, "/users/1?done=user-renamed-policy")
	d := e.s.currentDraft()
	if d == nil || strings.Contains(d.text, `"anna@"`) || strings.Count(d.text, `"hanna@"`) != 2 || !strings.Contains(d.text, "// the boss") {
		t.Fatalf("draft after rename: %+v", d)
	}
	if got := changeTexts(i18n.EN, d.changes); !slices.Equal(got, []string{"Renamed user anna@ to hanna@"}) {
		t.Errorf("changes: %q", got)
	}
	if e.hs.policy().text == d.text {
		t.Error("the rename was saved without a review")
	}
	checkPage(t, "unsaved link", e.get(c, "/users/1?done=user-renamed-policy"), http.StatusOK, "review and save the policy", "The policy has 1 unsaved change.", `href="/policy?review=1"`)

	// Without the box, or for a user the policy does not name, only the user changes.
	checkRedirect(t, "rename without policy", e.post(c, "/users/1", url.Values{"op": {"rename"}, "name": {"hanna2"}}), "/users/1?done=user-renamed")
	checkRedirect(t, "rename bob", e.post(c, "/users/2", url.Values{"op": {"rename"}, "name": {"robert"}, "policy": {"1"}}), "/users/2?done=user-renamed")
	if e.s.currentDraft().text != d.text {
		t.Error("draft changed by a rename that should not touch the policy")
	}

	// File mode: the user is renamed, the page explains why the policy is not.
	e.s.setDraft(nil)
	e.hs.mu.Lock()
	e.hs.pol.file = true
	e.hs.mu.Unlock()
	w = e.post(c, "/users/1", url.Values{"op": {"rename"}, "name": {"hanna"}, "policy": {"1"}})
	checkPage(t, "rename in file mode", w, http.StatusOK, "User renamed, but the policy could not be changed", "policy.mode: file")
}
