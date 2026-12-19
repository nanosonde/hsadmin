package server

import (
	"net/http"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/nanosonde/hsadmin/internal/headscale"
	"github.com/nanosonde/hsadmin/internal/i18n"
)

// keyLifetimes are the expiry choices of the create form, shortest first.
var keyLifetimes = []struct {
	Value string
	Label string
	D     time.Duration
}{
	{"1h", i18n.M("1 hour"), time.Hour},
	{"1d", i18n.M("1 day"), 24 * time.Hour},
	{"7d", i18n.M("7 days"), 7 * 24 * time.Hour},
	{"30d", i18n.M("30 days"), 30 * 24 * time.Hour},
	{"90d", i18n.M("90 days"), 90 * 24 * time.Hour},
}

type keyRow struct {
	ID         string
	Prefix     string
	User       string
	Tags       []string
	Reusable   bool
	Ephemeral  bool
	Active     bool
	State      string
	StateClass string
	Expires    string
	Created    string
}

// newKey is a key just created: the only time its secret is shown.
type newKey struct {
	Key     string
	Command string
	Summary string
}

type lifetimeChoice struct {
	Value, Label string
	Selected     bool
}

// keysView is the pre-auth key list and create form.
type keysView struct {
	Rows     []keyRow
	Inactive int
	ShowAll  bool
	Users    []headscale.User
	Created  *newKey
	// Form values.
	UserID    string
	TagsInput string
	Reusable  bool
	Ephemeral bool
	Lifetimes []lifetimeChoice
	// TagOptions are the saved policy's tags; PolicyRead says whether the
	// policy could be read for them.
	TagOptions []suggestion
	PolicyRead bool
}

func (s *Server) keysView(keys []headscale.PreAuthKey, users []headscale.User, showAll bool, l i18n.Lang) keysView {
	now := s.now()
	v := keysView{Users: users, ShowAll: showAll}
	sort.SliceStable(keys, func(i, j int) bool {
		a, b := keys[i].Created, keys[j].Created
		return a != nil && (b == nil || a.After(*b))
	})
	for _, k := range keys {
		row := keyRow{
			ID: k.ID, Prefix: "hskey-auth-" + k.Prefix + "-…", Tags: k.Owner.Tags,
			Reusable: k.Reusable, Ephemeral: k.Ephemeral,
		}
		if k.Owner.User != nil {
			row.User = k.Owner.User.Name
		}
		if k.Created != nil {
			row.Created = l.DateTime(*k.Created)
		}
		exp := k.Expiry
		switch k.State {
		case headscale.KeyValid:
			row.Active = true
			row.State, row.StateClass = i18n.M("active"), "text-success"
			if k.Used {
				row.State = i18n.M("active, used")
			}
		case headscale.KeyExpired:
			row.State, row.StateClass = i18n.M("expired"), "text-body-secondary"
		case headscale.KeyUsed:
			row.State, row.StateClass = i18n.M("used"), "text-body-secondary"
		case headscale.KeyRevoked:
			row.State, row.StateClass = i18n.M("revoked"), "text-body-secondary"
		default:
			row.State, row.StateClass = k.State, "text-body-secondary"
		}
		if exp != nil && !exp.After(now) {
			row.Expires = l.DateTime(*exp)
		}
		if row.Expires == "" {
			if exp == nil {
				row.Expires = l.T("never")
			} else {
				row.Expires = inDuration(l, exp.Sub(now))
			}
		}
		if !row.Active {
			v.Inactive++
			if !showAll {
				continue
			}
		}
		v.Rows = append(v.Rows, row)
	}
	v.setLifetime("1d")
	return v
}

func (v *keysView) setLifetime(value string) {
	v.Lifetimes = v.Lifetimes[:0]
	for _, l := range keyLifetimes {
		v.Lifetimes = append(v.Lifetimes, lifetimeChoice{Value: l.Value, Label: l.Label, Selected: l.Value == value})
	}
}

func (s *Server) renderKeys(w http.ResponseWriter, r *http.Request, v keysView, notice, errMsg string) {
	s.renderPage(w, r, http.StatusOK, "keys", pageData{
		Title:  i18n.M("Pre-auth keys"),
		Nav:    "keys",
		Live:   true,
		Keys:   v,
		Notice: notice,
		Error:  errMsg,
	})
}

// loadKeys fetches keys, users and the policy's tags; on error the view is
// empty. A policy that cannot be read only leaves out the tag suggestions.
func (s *Server) loadKeys(r *http.Request, c *headscale.Client, showAll bool) (keysView, error) {
	// Side by side: each request waits for headscale's API key check.
	var users []headscale.User
	var uerr error
	var tags []string
	var policyRead bool
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		users, uerr = c.Users(r.Context())
	}()
	go func() {
		defer wg.Done()
		tags, policyRead = s.policyTags(r, c)
	}()
	keys, err := c.PreAuthKeys(r.Context())
	wg.Wait()
	if err == nil {
		err = uerr
	}
	if err != nil {
		return keysView{}, err
	}
	v := s.keysView(keys, users, showAll, s.lang(r))
	v.PolicyRead = policyRead
	for _, t := range tags {
		v.TagOptions = append(v.TagOptions, suggestion{t, "tag"})
	}
	return v, nil
}

func (s *Server) handleKeys(w http.ResponseWriter, r *http.Request) {
	c := s.needClient(w, r)
	if c == nil {
		return
	}
	v, err := s.loadKeys(r, c, r.URL.Query().Get("all") == "1")
	if err != nil {
		s.renderKeys(w, r, v, "", explain(s.lang(r), err))
		return
	}
	v.UserID = r.URL.Query().Get("user")
	s.renderKeys(w, r, v, noticeFrom(r), "")
}

func (s *Server) handleKeysAction(w http.ResponseWriter, r *http.Request) {
	c := s.needClient(w, r)
	if c == nil {
		return
	}
	l := s.lang(r)
	readForm(w, r)
	ctx, cancel := actionCtx(r)
	defer cancel()

	switch op := r.PostFormValue("op"); op {
	case "revoke":
		if err := c.RevokePreAuthKey(ctx, r.PostFormValue("id")); err != nil {
			v, _ := s.loadKeys(r, c, false)
			s.renderKeys(w, r, v, "", explain(l, err))
			return
		}
		redirectDone(w, r, "/keys", "key-revoked")
		return
	case "create":
	default:
		v, _ := s.loadKeys(r, c, false)
		s.renderKeys(w, r, v, "", i18n.M("Unknown action."))
		return
	}

	v, err := s.loadKeys(r, c, false)
	if err != nil {
		s.renderKeys(w, r, v, "", explain(l, err))
		return
	}
	v.UserID = r.PostFormValue("user")
	v.TagsInput = r.PostFormValue("tags")
	v.Reusable = r.PostFormValue("reusable") != ""
	v.Ephemeral = r.PostFormValue("ephemeral") != ""
	lifetime := r.PostFormValue("lifetime")
	v.setLifetime(lifetime)
	fail := func(msg string) { s.renderKeys(w, r, v, "", msg) }

	req := headscale.PreAuthKeyRequest{UserID: v.UserID, Reusable: v.Reusable, Ephemeral: v.Ephemeral}
	if v.UserID != "" && !slices.ContainsFunc(v.Users, func(u headscale.User) bool { return u.ID == v.UserID }) {
		fail(i18n.M("Choose a user."))
		return
	}
	tags, msg := parseTags(l, v.TagsInput)
	if msg != "" {
		fail(msg)
		return
	}
	req.Tags = tags
	if v.UserID == "" && len(tags) == 0 {
		fail(i18n.M("A key without a user needs at least one tag: devices that join with it belong to their tags."))
		return
	}
	if v.UserID != "" && len(tags) > 0 {
		fail(i18n.M("A key is for a user or for tags, not both: choose no user to make a key for tagged devices."))
		return
	}
	for _, kl := range keyLifetimes {
		if kl.Value == lifetime {
			req.Expiration = s.now().Add(kl.D)
		}
	}
	if req.Expiration.IsZero() {
		fail(i18n.M("Choose how long the key stays valid."))
		return
	}
	k, err := c.CreatePreAuthKey(ctx, req)
	if err != nil {
		fail(explain(l, err))
		return
	}

	// Show the new key once, with a fresh list that contains it.
	fresh, err := s.loadKeys(r, c, false)
	if err == nil {
		fresh.UserID, fresh.TagsInput, fresh.Reusable, fresh.Ephemeral = v.UserID, v.TagsInput, v.Reusable, v.Ephemeral
		fresh.setLifetime(lifetime)
		v = fresh
	}
	summary := l.T("single use")
	if k.Reusable {
		summary = l.T("reusable")
	}
	if k.Ephemeral {
		summary += ", " + l.T("ephemeral")
	}
	if exp := k.Expiry; exp != nil {
		summary += ", " + l.T("valid until %s", l.DateTime(*exp))
	}
	server := ""
	if u := s.configuredServer(); u != nil {
		server = u.String()
	}
	v.Created = &newKey{
		Key:     k.Key,
		Command: "tailscale up --login-server=" + server + " --auth-key=" + k.Key,
		Summary: summary,
	}
	s.renderKeys(w, r, v, i18n.M("Pre-auth key created. Copy it now: headscale shows it only once."), "")
}
