package server

import (
	"context"
	"net/http"
)

// loadID is the id of the element that loads a deferred page. htmx sends it
// in the HX-Trigger header of that request.
const loadID = "page-load"

type skeletonKey struct{}

// isSkeleton reports whether r is rendered as a skeleton (see deferred).
func isSkeleton(r *http.Request) bool { return r.Context().Value(skeletonKey{}) != nil }

// deferred answers a click on a link (an htmx-boosted GET) at once with the
// page's skeleton: skeleton renders the page's own template from what
// hsadmin has without asking headscale, so headings, labels and help text
// are there, with grey placeholders where headscale's data goes
// (pageData.Loading). The skeleton then loads the page from h and swaps in
// its <main>. Each headscale request costs tens of milliseconds or more (the
// API key check), so the page would otherwise stand still after the click.
// Other requests (the first page load, a reload, the browser's history) go
// to h directly.
func (s *Server) deferred(h, skeleton http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("HX-Trigger") == loadID:
			h(&loadWriter{ResponseWriter: w}, r)
		case r.Header.Get("HX-Boosted") == "true" && s.client() != nil:
			skeleton(w, r.WithContext(context.WithValue(r.Context(), skeletonKey{}, true)))
		default:
			h(w, r)
		}
	}
}

// loadWriter answers the skeleton's request in a way htmx swaps: a redirect
// becomes HX-Redirect (a full page load of its target), and an error page
// is sent as 200, since htmx does not swap error responses.
type loadWriter struct {
	http.ResponseWriter
	wrote bool
}

func (w *loadWriter) WriteHeader(code int) {
	if w.wrote {
		return
	}
	w.wrote = true
	if code >= 300 && code < 400 {
		if loc := w.Header().Get("Location"); loc != "" {
			w.Header().Del("Location")
			w.Header().Set("HX-Redirect", loc)
		}
	}
	w.ResponseWriter.WriteHeader(http.StatusOK)
}

func (w *loadWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

// --- skeletons: the pages from what hsadmin has, without headscale ---

func (s *Server) usersSkeleton(w http.ResponseWriter, r *http.Request) {
	s.renderUsers(w, r, usersView{}, "", "")
}

func (s *Server) userSkeleton(w http.ResponseWriter, r *http.Request) {
	v := userView{Found: true, User: userRow{ID: r.PathValue("id")}}
	// The machine list knows the names of users with machines.
	for _, n := range s.poller.Snapshot().Nodes {
		if u := n.User(); u.ID == v.User.ID && u.Name != "" {
			v.User.Name = u.Name
			break
		}
	}
	s.renderUser(w, r, v, "", "")
}

func (s *Server) keysSkeleton(w http.ResponseWriter, r *http.Request) {
	v := s.keysView(nil, nil, r.URL.Query().Get("all") == "1", s.lang(r))
	v.UserID = r.URL.Query().Get("user")
	s.renderKeys(w, r, v, "", "")
}

func (s *Server) registerSkeleton(w http.ResponseWriter, r *http.Request) {
	s.renderRegister(w, r, registerView{User: r.URL.Query().Get("user")}, "")
}

// machineSkeleton is the whole page from the poller, but the tag
// suggestions from the policy.
func (s *Server) machineSkeleton(w http.ResponseWriter, r *http.Request) {
	s.renderMachine(w, r, s.machineView(s.poller.Snapshot(), r.PathValue("id"), s.lang(r)), "", "")
}

func (s *Server) policySkeleton(w http.ResponseWriter, r *http.Request) {
	s.renderPolicy(w, r, policyView{}, "", "")
}

// policyTabSkeleton is the tab of an empty policy: the table's rows and the
// warnings come with the page.
func (s *Server) policyTabSkeleton(w http.ResponseWriter, r *http.Request) {
	tab := r.PathValue("tab")
	if !validTab(tab) {
		s.notFound(w, r)
		return
	}
	// Not "exists": a policy without an update time reads as file mode.
	v, d := s.tabView(tab, policyState{text: "{}"}, s.lang(r))
	v.Warnings = nil
	if r.URL.Query().Get("edit") == "new" {
		v.openForm("new", d)
		v.prefill(r.URL.Query())
	}
	s.renderPolicyTab(w, r, v, "", "")
}

// policyHistorySkeleton lists the versions kept here; which one is on the
// server comes with the page.
func (s *Server) policyHistorySkeleton(w http.ResponseWriter, r *http.Request) {
	l := s.lang(r)
	var v historyView
	if list, err := s.history.List(s.configuredServer().String()); err == nil {
		for _, e := range list {
			v.Rows = append(v.Rows, historyRowFor(e, "", l))
		}
	}
	s.renderHistory(w, r, "policy-history", http.StatusOK, v, "")
}

func (s *Server) policyVersionSkeleton(w http.ResponseWriter, r *http.Request) {
	v := historyView{}
	if e, text, err := s.historyEntry(r.PathValue("id")); err == nil {
		v, _ = s.versionView(e, text, s.lang(r)) // an error is shown with the page
	}
	s.renderHistory(w, r, "policy-version", http.StatusOK, v, "")
}
