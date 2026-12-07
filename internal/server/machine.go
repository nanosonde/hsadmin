package server

import (
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nanosonde/hsadmin/internal/headscale"
	"github.com/nanosonde/hsadmin/internal/i18n"
	"github.com/nanosonde/hsadmin/internal/live"
)

// routeChoice is one subnet route on the machine page.
type routeChoice struct {
	Prefix    string
	Approved  bool
	Announced bool
}

// machineView is the machine page. The *Input fields keep what the user
// typed when an action failed.
type machineView struct {
	Found     bool
	ID        string
	Row       machineRow
	Tagged    bool
	Created   string
	Method    string
	Tags      []string
	NameInput string
	TagsInput string
	Routes    []routeChoice
	// Exit node: announced by the device and/or approved.
	ExitAnnounced bool
	ExitApproved  bool
	// TagChoices are the checkboxes: the policy's tags and those the machine
	// carries. PolicyRead says whether the policy could be read for them;
	// if not, the page has a text field (TagsInput) instead.
	TagChoices   []tagChoice
	PolicyRead   bool
	ExpiryDate   string // value for the date field, YYYY-MM-DD
	MinDate      string
	NeverExpires bool
	// Section names the form an Error belongs to.
	Section string
}

// tagChoice is a tag's checkbox on the machine page.
type tagChoice struct {
	Tag     string
	Ticked  bool
	NoOwner bool // not in the policy: headscale refuses any list with it
}

// TagsWithoutOwner reports whether a tag in the list has no owner.
func (v machineView) TagsWithoutOwner() bool {
	return slices.ContainsFunc(v.TagChoices, func(c tagChoice) bool { return c.NoOwner })
}

// sameTags reports whether a and b, both without duplicates, hold the same
// tags in any order.
func sameTags(a, b []string) bool {
	return len(a) == len(b) && !slices.ContainsFunc(a, func(t string) bool { return !slices.Contains(b, t) })
}

func isExitRoute(p string) bool { return p == "0.0.0.0/0" || p == "::/0" }

func findNode(snap live.Snapshot, id string) (headscale.Node, bool) {
	for _, n := range snap.Nodes {
		if n.ID == id {
			return n, true
		}
	}
	return headscale.Node{}, false
}

var registerMethods = map[string]string{
	"REGISTER_METHOD_AUTH_KEY": i18n.M("pre-auth key"),
	"REGISTER_METHOD_CLI":      i18n.M("registered by an admin"),
	"REGISTER_METHOD_OIDC":     i18n.M("OIDC login"),
}

func (s *Server) machineView(snap live.Snapshot, id string, l i18n.Lang) machineView {
	v := machineView{ID: id}
	n, ok := findNode(snap, id)
	if !ok {
		return v
	}
	now := s.now()
	mv := s.machinesView(live.Snapshot{Nodes: []headscale.Node{n}, Changed: snap.Changed, Configured: true}, filter{}, l)
	v.Found = true
	v.Row = mv.Rows[0]
	v.Tagged = len(n.Tags) > 0
	v.Tags = n.Tags
	v.NameInput = n.DisplayName()
	v.TagsInput = strings.Join(n.Tags, " ")
	if !n.CreatedAt.IsZero() {
		v.Created = l.DateTime(n.CreatedAt)
	}
	v.Method = l.T(registerMethods[n.RegisterMethod])

	for _, p := range n.AvailableRoutes {
		if isExitRoute(p) {
			v.ExitAnnounced = true
		} else {
			v.Routes = append(v.Routes, routeChoice{Prefix: p, Announced: true, Approved: slices.Contains(n.ApprovedRoutes, p)})
		}
	}
	for _, p := range n.ApprovedRoutes {
		if isExitRoute(p) {
			v.ExitApproved = true
		} else if !slices.Contains(n.AvailableRoutes, p) {
			v.Routes = append(v.Routes, routeChoice{Prefix: p, Approved: true})
		}
	}

	exp := n.ExpiresAt()
	v.NeverExpires = exp == nil
	if exp != nil && exp.After(now) {
		v.ExpiryDate = exp.Local().Format("2006-01-02")
	} else {
		v.ExpiryDate = now.AddDate(0, 0, 90).Local().Format("2006-01-02")
	}
	v.MinDate = now.AddDate(0, 0, 1).Local().Format("2006-01-02")
	return v
}

func (s *Server) renderMachine(w http.ResponseWriter, r *http.Request, v machineView, notice, errMsg string) {
	title := i18n.M("Machine")
	if v.Found {
		title = v.Row.Name
	}
	code := http.StatusOK
	if !v.Found && errMsg == "" {
		code = http.StatusNotFound
	}
	s.renderPage(w, r, code, "machine", pageData{
		Title:   title,
		Nav:     "machines",
		Live:    true,
		Machine: v,
		Notice:  notice,
		Error:   errMsg,
	})
}

func (s *Server) handleMachine(w http.ResponseWriter, r *http.Request) {
	c := s.needClient(w, r)
	if c == nil {
		return
	}
	v := s.machineView(s.poller.Snapshot(), r.PathValue("id"), s.lang(r))
	s.addTagChoices(r, c, &v, v.Tags)
	s.renderMachine(w, r, v, noticeFrom(r), "")
}

// addTagChoices lists the tags that have owners in the saved policy, then
// those without one that the machine carries or that are ticked.
func (s *Server) addTagChoices(r *http.Request, c *headscale.Client, v *machineView, ticked []string) {
	if !v.Found {
		return
	}
	tags, ok := s.policyTags(r, c)
	v.PolicyRead = ok
	for _, t := range tags {
		v.TagChoices = append(v.TagChoices, tagChoice{Tag: t, Ticked: slices.Contains(ticked, t)})
	}
	for _, t := range slices.Concat(v.Tags, ticked) {
		if !slices.ContainsFunc(v.TagChoices, func(c tagChoice) bool { return c.Tag == t }) {
			v.TagChoices = append(v.TagChoices, tagChoice{Tag: t, Ticked: slices.Contains(ticked, t), NoOwner: ok})
		}
	}
}

// handleMachineOverview is the live part of the machine page.
func (s *Server) handleMachineOverview(w http.ResponseWriter, r *http.Request) {
	s.renderPartial(w, r, "machine-overview", s.machineView(s.poller.Snapshot(), r.PathValue("id"), s.lang(r)))
}

func (s *Server) handleMachineAction(w http.ResponseWriter, r *http.Request) {
	c := s.needClient(w, r)
	if c == nil {
		return
	}
	readForm(w, r)
	l := s.lang(r)
	id := r.PathValue("id")
	if !headscale.ValidID(id) {
		s.notFound(w, r)
		return
	}
	ctx, cancel := actionCtx(r)
	defer cancel()
	page := "/machines/" + id
	op := r.PostFormValue("op")

	v := s.machineView(s.poller.Snapshot(), id, l)
	if !v.Found {
		redirectDone(w, r, "/machines", "missing-node")
		return
	}
	ticked := v.Tags
	fail := func(msg string) {
		v.Section = op
		s.addTagChoices(r, c, &v, ticked)
		s.renderMachine(w, r, v, "", msg)
	}

	var done string
	var err error
	switch op {
	case "rename":
		name := strings.TrimSpace(r.PostFormValue("name"))
		v.NameInput = name
		if !dnsLabel.MatchString(name) {
			fail(i18n.M("Use letters, digits and hyphens only (at most 63), starting and ending with a letter or digit."))
			return
		}
		if name == v.Row.Name {
			redirectDone(w, r, page, "nothing")
			return
		}
		_, err = c.RenameNode(ctx, id, name)
		done = "renamed"
	case "tags":
		// Checkboxes, or the text field if the policy could not be read.
		in := strings.Join(append(r.PostForm["tag"], r.PostForm["tags"]...), " ")
		v.TagsInput = in
		tags, msg := parseTags(l, in)
		if msg != "" {
			fail(msg)
			return
		}
		ticked = tags
		if len(tags) == 0 && v.Tagged {
			fail(i18n.M("A tagged machine must keep at least one tag: it no longer belongs to a user."))
			return
		}
		if len(tags) == 0 {
			fail(i18n.M("Choose at least one tag."))
			return
		}
		if sameTags(tags, v.Tags) {
			redirectDone(w, r, page, "nothing")
			return
		}
		if !v.Tagged && r.PostFormValue("confirm") == "" {
			fail(l.T("Tick the box to confirm that the machine will no longer belong to %s.", v.Row.User))
			return
		}
		_, err = c.SetTags(ctx, id, tags)
		done = "tags"
	case "routes":
		allowed := map[string]bool{}
		for _, rc := range v.Routes {
			allowed[rc.Prefix] = true
		}
		var routes []string
		for _, p := range r.PostForm["route"] {
			pfx, perr := netip.ParsePrefix(p)
			if perr != nil || !allowed[pfx.String()] {
				fail(l.T("Unknown route %s. Reload the page and try again.", p))
				return
			}
			routes = append(routes, pfx.String())
		}
		if r.PostFormValue("exit") != "" {
			if !v.ExitAnnounced && !v.ExitApproved {
				fail(i18n.M("This machine does not offer itself as an exit node."))
				return
			}
			routes = append(routes, "0.0.0.0/0", "::/0")
		}
		_, err = c.SetApprovedRoutes(ctx, id, routes)
		done = "routes"
	case "expire-now":
		if r.PostFormValue("confirm") == "" {
			fail(i18n.M("Tick the box to confirm that the device will be logged out."))
			return
		}
		_, err = c.ExpireNode(ctx, id, nil)
		done = "expired"
	case "expire-at":
		day, perr := time.ParseInLocation("2006-01-02", r.PostFormValue("date"), time.Local)
		if perr != nil {
			fail(i18n.M("Enter a date."))
			return
		}
		v.ExpiryDate = day.Format("2006-01-02")
		at := day.AddDate(0, 0, 1).Add(-time.Second) // end of that day
		if !at.After(s.now()) {
			fail(i18n.M("Pick a date in the future, or use \"Expire now\"."))
			return
		}
		_, err = c.ExpireNode(ctx, id, &at)
		done = "expiry"
	case "never":
		_, err = c.DisableNodeExpiry(ctx, id)
		done = "never"
	case "delete":
		if strings.TrimSpace(r.PostFormValue("confirm")) != v.Row.Name {
			fail(l.T("Type the machine's name, %s, to confirm.", v.Row.Name))
			return
		}
		if err = c.DeleteNode(ctx, id); err == nil {
			s.refreshed(ctx)
			redirectDone(w, r, "/machines", "deleted")
			return
		}
	default:
		fail(i18n.M("Unknown action."))
		return
	}
	if err != nil {
		fail(explain(l, err))
		return
	}
	s.refreshed(ctx)
	redirectDone(w, r, page, done)
}

// --- registering a pending device ---

// registerView is the "add device" form.
type registerView struct {
	Server string
	Users  []headscale.User
	Input  string
	User   string
}

var authIDPattern = regexp.MustCompile(`hskey-authreq-[A-Za-z0-9_-]+`)

func (s *Server) renderRegister(w http.ResponseWriter, r *http.Request, v registerView, errMsg string) {
	if u := s.configuredServer(); u != nil {
		v.Server = u.String()
	}
	s.renderPage(w, r, http.StatusOK, "register", pageData{
		Title:    i18n.M("Add a device"),
		Nav:      "machines",
		Live:     true,
		Register: v,
		Error:    errMsg,
	})
}

func (s *Server) handleRegisterForm(w http.ResponseWriter, r *http.Request) {
	l := s.lang(r)
	c := s.needClient(w, r)
	if c == nil {
		return
	}
	ctx, cancel := actionCtx(r)
	defer cancel()
	users, err := c.Users(ctx)
	v := registerView{Users: users, User: r.URL.Query().Get("user")}
	msg := ""
	if err != nil {
		msg = explain(l, err)
	}
	s.renderRegister(w, r, v, msg)
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	l := s.lang(r)
	c := s.needClient(w, r)
	if c == nil {
		return
	}
	readForm(w, r)
	ctx, cancel := actionCtx(r)
	defer cancel()
	users, uerr := c.Users(ctx)
	v := registerView{Users: users, Input: strings.TrimSpace(r.PostFormValue("link")), User: r.PostFormValue("user")}
	if uerr != nil {
		s.renderRegister(w, r, v, explain(l, uerr))
		return
	}
	authID := authIDPattern.FindString(v.Input)
	if authID == "" {
		s.renderRegister(w, r, v, i18n.M("Paste the link the device shows after tailscale up; it contains hskey-authreq-…."))
		return
	}
	if !slices.ContainsFunc(users, func(u headscale.User) bool { return u.Name == v.User }) {
		s.renderRegister(w, r, v, i18n.M("Choose the user the device will belong to."))
		return
	}
	n, err := c.RegisterNode(ctx, v.User, authID)
	if err != nil {
		s.renderRegister(w, r, v, explain(l, err))
		return
	}
	s.refreshed(ctx)
	redirectDone(w, r, "/machines/"+n.ID, "registered")
}
