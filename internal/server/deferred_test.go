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
	// A click gets the page's skeleton: its static text, placeholders for
	// headscale's data, and the element that loads the page.
	skeletons := []struct {
		path  string
		wants []string // static text, or what hsadmin knows without headscale
		lacks []string // headscale's data
	}{
		{"/users", []string{"Create user", "Display name", `class="ph-row"`}, []string{"bob@example.net", "No users yet."}},
		{"/users/1", []string{"<h1>anna</h1>", "Rename", "Delete user", `class="ph-row"`}, []string{"This user has no machines."}},
		{"/users/2", []string{"Rename", `class="placeholder ph-m"`}, []string{"Bob B"}},
		{"/keys?all=1", []string{"Create key", "Reusable", `class="ph-row"`}, []string{"bob", "The policy has no tags yet.", "No pre-auth keys."}},
		{"/machines/1", []string{"<h1>anna-laptop</h1>", "Save tags", "Key expiry", `class="placeholder ph-l"`}, nil},
		{"/machines/77", []string{`class="placeholder ph-m"`}, []string{"Machine not found"}},
		{"/machines/register", []string{"Register device", "Link or registration ID"}, []string{"No users yet."}},
		{"/policy", []string{"HuJSON", `class="ph-lines"`}, []string{"No policy set yet."}},
		{"/policy/rules", []string{"Protocol", `class="ph-row"`, "New rule"}, []string{"No rules.", "policy.mode: file"}},
		{"/policy/rules?edit=new", []string{"From (sources)", `id="f-src"`}, nil},
		{"/policy/groups", []string{"Members", `class="ph-row"`}, []string{"No groups yet."}},
		{"/policy/approvers", []string{"Exit nodes", `class="ph-row"`}, []string{"Nobody yet."}},
		{"/policy/grants?edit=new", []string{`id="f-app"`, "App capabilities", `class="ph-row"`}, []string{"No grants."}},
		{"/policy/nodeattrs", []string{"Attributes", `class="ph-row"`}, []string{"No node attributes."}},
		{"/policy/tests", []string{"Must be blocked", `class="ph-row"`}, []string{"No tests."}},
		{"/policy/diagram?focus=anna@", []string{"Who may reach what", `class="ph-lines"`}, []string{"<svg", "every machine may reach"}},
		{"/policy/history", []string{"Recorded"}, nil},
	}
	for _, sk := range skeletons {
		w := e.do(http.MethodGet, sk.path, nil, boosted...)
		checkPage(t, "skeleton "+sk.path, w, http.StatusOK, append([]string{`id="page-load"`, `hx-get="` + strings.ReplaceAll(sk.path, "&", "&amp;") + `"`, "inert"}, sk.wants...)...)
		for _, lack := range sk.lacks {
			if strings.Contains(w.Body.String(), lack) {
				t.Errorf("skeleton %s already holds %q", sk.path, lack)
			}
		}
	}
	checkPage(t, "skeleton notice", e.do(http.MethodGet, "/users/3?done=user-created", nil, boosted...), http.StatusOK,
		`hx-get="/users/3?done=user-created"`)

	// The skeleton's request gets the page, errors as 200 so htmx swaps them.
	w = e.do(http.MethodGet, "/users", nil, load...)
	checkPage(t, "load /users", w, http.StatusOK, "bob@example.net", "<main")
	if b := w.Body.String(); strings.Contains(b, "page-load") || strings.Contains(b, "inert") {
		t.Error("the loaded page is still a skeleton")
	}
	checkPage(t, "load /users/77", e.do(http.MethodGet, "/users/77", nil, load...), http.StatusOK, "User not found")

	// Without htmx (first load, reload) the page comes at once, as before.
	if b := e.get(c, "/users").Body.String(); !strings.Contains(b, "bob@example.net") || strings.Contains(b, `id="page-load"`) {
		t.Error("a plain request did not get the whole page")
	}
	// The machine list comes from the poller and needs no skeleton.
	if b := e.do(http.MethodGet, "/machines", nil, boosted...).Body.String(); strings.Contains(b, `id="page-load"`) {
		t.Error("/machines got a skeleton")
	}
}
