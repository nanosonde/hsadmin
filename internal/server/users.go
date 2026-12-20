package server

import (
	"net/http"
	"net/mail"
	"slices"
	"sort"
	"strings"

	"github.com/nanosonde/hsadmin/internal/headscale"
	"github.com/nanosonde/hsadmin/internal/i18n"
	"github.com/nanosonde/hsadmin/internal/live"
)

type userRow struct {
	ID          string
	Name        string
	DisplayName string
	Email       string
	Created     string
	Machines    int
	Online      int
}

// usersView is the user list with its create form.
type usersView struct {
	Rows []userRow
	// Form values kept after a failed create.
	Name, DisplayName, Email string
}

// userView is one user's page.
type userView struct {
	Found     bool
	User      userRow
	Machines  []machineRow
	NameInput string
	Section   string
	// From the saved policy: the groups the user is in and how often the
	// policy names the user directly.
	PolicyRead bool
	Ref        string
	Groups     []string
	Uses       int
	// Unsaved counts the policy draft's changes.
	Unsaved int
}

func (s *Server) userRows(users []headscale.User, snap live.Snapshot, l i18n.Lang) []userRow {
	rows := make([]userRow, 0, len(users))
	for _, u := range users {
		row := userRow{ID: u.ID, Name: u.Name, DisplayName: u.DisplayName, Email: u.Email}
		if !u.CreatedAt.IsZero() {
			row.Created = l.Date(u.CreatedAt)
		}
		for _, n := range snap.Nodes {
			if n.User.ID == u.ID && len(n.Tags) == 0 {
				row.Machines++
				if n.Online {
					row.Online++
				}
			}
		}
		rows = append(rows, row)
	}
	sort.SliceStable(rows, func(i, j int) bool { return strings.ToLower(rows[i].Name) < strings.ToLower(rows[j].Name) })
	return rows
}

func (s *Server) renderUsers(w http.ResponseWriter, r *http.Request, v usersView, notice, errMsg string) {
	s.renderPage(w, r, http.StatusOK, "users", pageData{
		Title:  i18n.M("Users"),
		Nav:    "users",
		Live:   true,
		Users:  v,
		Notice: notice,
		Error:  errMsg,
	})
}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	l := s.lang(r)
	c := s.needClient(w, r)
	if c == nil {
		return
	}
	ctx, cancel := actionCtx(r)
	defer cancel()
	users, err := s.users(ctx, c)
	if err != nil {
		s.renderUsers(w, r, usersView{}, "", explain(l, err))
		return
	}
	s.renderUsers(w, r, usersView{Rows: s.userRows(users, s.poller.Snapshot(), l)}, noticeFrom(r), "")
}

// handleUsersAction creates a user.
func (s *Server) handleUsersAction(w http.ResponseWriter, r *http.Request) {
	l := s.lang(r)
	c := s.needClient(w, r)
	if c == nil {
		return
	}
	readForm(w, r)
	ctx, cancel := actionCtx(r)
	defer cancel()
	v := usersView{
		Name:        strings.TrimSpace(r.PostFormValue("name")),
		DisplayName: strings.TrimSpace(r.PostFormValue("display_name")),
		Email:       strings.TrimSpace(r.PostFormValue("email")),
	}
	fail := func(msg string) {
		if users, err := s.users(ctx, c); err == nil {
			v.Rows = s.userRows(users, s.poller.Snapshot(), l)
		}
		s.renderUsers(w, r, v, "", msg)
	}
	if r.PostFormValue("op") != "create" {
		fail(i18n.M("Unknown action."))
		return
	}
	if msg := checkUserName(v.Name); msg != "" {
		fail(msg)
		return
	}
	if v.Email != "" {
		if a, err := mail.ParseAddress(v.Email); err != nil || a.Address != v.Email {
			fail(i18n.M("This e-mail address is not valid."))
			return
		}
	}
	u, err := c.CreateUser(ctx, v.Name, v.DisplayName, v.Email)
	if err != nil {
		fail(explain(l, err))
		return
	}
	s.refreshed(ctx) // the user page reads the poller's list
	redirectDone(w, r, "/users/"+u.ID, "user-created")
}

// loadUser returns the user's page data; Found is false if headscale does
// not know the ID (as of the poller's last list, see users).
func (s *Server) loadUser(r *http.Request, c *headscale.Client, id string) (userView, error) {
	users, err := s.users(r.Context(), c)
	if err != nil {
		return userView{}, err
	}
	snap := s.poller.Snapshot()
	v := userView{}
	for _, row := range s.userRows(users, snap, s.lang(r)) {
		if row.ID == id {
			v.Found, v.User, v.NameInput = true, row, row.Name
		}
	}
	if v.Found {
		if d := s.currentDraft(); d != nil {
			v.Unsaved = len(d.changes)
		}
		if d := s.savedPolicy(r, c); d != nil {
			v.PolicyRead = true
			v.Ref = userRef(v.User.Name)
			names := []string{v.Ref}
			if v.User.Email != "" && v.User.Email != v.Ref {
				names = append(names, v.User.Email)
			}
			for _, g := range d.Policy().Groups {
				if slices.ContainsFunc(g.Members, func(m string) bool { return slices.Contains(names, m) }) {
					v.Groups = append(v.Groups, g.Name)
				}
			}
			for _, n := range names {
				v.Uses += d.Uses(n)
			}
			v.Uses -= len(v.Groups) // places other than group memberships
		}
		for _, m := range s.machinesView(snap, filter{}, s.lang(r)).Rows {
			if n, _ := findNode(snap, m.ID); n.User.ID == id && len(n.Tags) == 0 {
				v.Machines = append(v.Machines, m)
			}
		}
	}
	return v, nil
}

func (s *Server) renderUser(w http.ResponseWriter, r *http.Request, v userView, notice, errMsg string) {
	code, title := http.StatusOK, i18n.M("User")
	if v.Found {
		title = v.User.Name
	} else if errMsg == "" {
		code = http.StatusNotFound
	}
	s.renderPage(w, r, code, "user", pageData{
		Title:  title,
		Nav:    "users",
		Live:   true,
		User:   v,
		Notice: notice,
		Error:  errMsg,
	})
}

func (s *Server) handleUser(w http.ResponseWriter, r *http.Request) {
	l := s.lang(r)
	c := s.needClient(w, r)
	if c == nil {
		return
	}
	v, err := s.loadUser(r, c, r.PathValue("id"))
	if err != nil {
		s.renderUser(w, r, v, "", explain(l, err))
		return
	}
	s.renderUser(w, r, v, noticeFrom(r), "")
}

func (s *Server) handleUserAction(w http.ResponseWriter, r *http.Request) {
	l := s.lang(r)
	c := s.needClient(w, r)
	if c == nil {
		return
	}
	readForm(w, r)
	id := r.PathValue("id")
	ctx, cancel := actionCtx(r)
	defer cancel()
	v, err := s.loadUser(r, c, id)
	if err != nil {
		s.renderUser(w, r, v, "", explain(l, err))
		return
	}
	if !v.Found {
		redirectDone(w, r, "/users", "missing-user")
		return
	}
	op := r.PostFormValue("op")
	fail := func(msg string) {
		v.Section = op
		s.renderUser(w, r, v, "", msg)
	}
	switch op {
	case "rename":
		name := strings.TrimSpace(r.PostFormValue("name"))
		v.NameInput = name
		if msg := checkUserName(name); msg != "" {
			fail(msg)
			return
		}
		if name == v.User.Name {
			redirectDone(w, r, "/users/"+id, "nothing")
			return
		}
		if _, err := c.RenameUser(ctx, id, name); err != nil {
			fail(explain(l, err))
			return
		}
		s.refreshed(ctx) // machine rows show the user name
		done := "user-renamed"
		if r.PostFormValue("policy") == "1" {
			changed, err := s.renameUserInPolicy(r, c, userRef(v.User.Name), userRef(name))
			switch {
			case err != nil:
				// The user is renamed; only the policy is left as it was.
				v.User.Name, v.NameInput = name, name
				s.renderUser(w, r, v, "", l.T("User renamed, but the policy could not be changed: %s Change it on the policy pages.", explainPolicy(l, err)))
				return
			case changed:
				done = "user-renamed-policy"
			}
		}
		redirectDone(w, r, "/users/"+id, done)
	case "delete":
		if strings.TrimSpace(r.PostFormValue("confirm")) != v.User.Name {
			fail(l.T("Type the user's name, %s, to confirm.", v.User.Name))
			return
		}
		if err := c.DeleteUser(ctx, id); err != nil {
			fail(explain(l, err))
			return
		}
		s.refreshed(ctx)
		redirectDone(w, r, "/users", "user-deleted")
	default:
		fail(i18n.M("Unknown action."))
	}
}
