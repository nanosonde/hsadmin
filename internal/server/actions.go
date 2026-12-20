package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nanosonde/hsadmin/internal/headscale"
	"github.com/nanosonde/hsadmin/internal/i18n"
)

// Actions change state on headscale. Every page posts to its own URL with an
// "op" field: on success the handler redirects (303) to the page with a
// "done" code, on failure it renders the page again with the error (200, so
// htmx swaps it). htmx then records only real page URLs in the history.

// notices are the texts for "done" codes. Only fixed texts are shown, never
// anything taken from the URL.
var notices = map[string]string{
	"password":               i18n.M("Password changed. Other browsers are signed out."),
	"renamed":                i18n.M("Machine renamed."),
	"tags":                   i18n.M("Tags saved."),
	"routes":                 i18n.M("Routes saved."),
	"expired":                i18n.M("The machine's key has expired: the device must log in again."),
	"expiry":                 i18n.M("Key expiry set."),
	"never":                  i18n.M("The machine's key no longer expires."),
	"deleted":                i18n.M("Machine deleted."),
	"registered":             i18n.M("Device registered."),
	"user-created":           i18n.M("User created."),
	"user-renamed":           i18n.M("User renamed."),
	"user-renamed-policy":    i18n.M("User renamed. The policy's entries are changed too, but not saved yet: review and save the policy."),
	"user-deleted":           i18n.M("User deleted."),
	"key-expired":            i18n.M("Pre-auth key expired."),
	"key-deleted":            i18n.M("Pre-auth key deleted."),
	"policy-saved":           i18n.M("Policy saved. headscale applies it to all machines at once."),
	"policy-saved-nohistory": i18n.M("Policy saved, but it could not be added to the local history (see the log)."),
	"nothing":                i18n.M("Nothing changed."),
	"draft":                  i18n.M("Change added. It is not saved yet: review and save the policy when you are done."),
	"draft-undone":           i18n.M("Your changes now match the saved policy: there is nothing left to save."),
	"draft-discarded":        i18n.M("Your unsaved policy changes were discarded."),
	"missing-node":           i18n.M("This machine no longer exists."),
	"settings":               i18n.M("Settings saved."),
	"missing-user":           i18n.M("This user no longer exists."),
}

func noticeFrom(r *http.Request) string { return notices[r.URL.Query().Get("done")] }

// redirectDone sends the browser to path with a "done" notice.
func redirectDone(w http.ResponseWriter, r *http.Request, path, done string) {
	u := url.URL{Path: path, RawQuery: url.Values{"done": {done}}.Encode()}
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}

// client returns the headscale client in use, or nil before setup.
func (s *Server) client() *headscale.Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hsClient
}

// needClient returns the client, or redirects to setup and returns nil.
func (s *Server) needClient(w http.ResponseWriter, r *http.Request) *headscale.Client {
	c := s.client()
	if c == nil {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return nil
	}
	s.poller.Fresh(r.Context())
	return c
}

// actionCtx bounds one action, including the poll that follows it.
func actionCtx(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), 30*time.Second)
}

// refreshed polls at once, so the page the browser is sent to next shows
// the change.
func (s *Server) refreshed(ctx context.Context) { s.poller.Poll(ctx) }

// users returns headscale's users from the poller's snapshot, so a page
// needs no request of its own (each costs a slow key check on headscale).
// Without a usable snapshot it asks headscale.
func (s *Server) users(ctx context.Context, c *headscale.Client) ([]headscale.User, error) {
	if snap := s.poller.Snapshot(); snap.Err == nil && !snap.ListsAt.IsZero() {
		return slices.Clone(snap.Users), nil
	}
	return c.Users(ctx)
}

// usersAndKeys is users with the pre-auth keys.
func (s *Server) usersAndKeys(ctx context.Context, c *headscale.Client) ([]headscale.User, []headscale.PreAuthKey, error) {
	if snap := s.poller.Snapshot(); snap.Err == nil && !snap.ListsAt.IsZero() {
		return slices.Clone(snap.Users), slices.Clone(snap.PreAuthKeys), nil
	}
	var users []headscale.User
	var uerr error
	var wg sync.WaitGroup
	wg.Go(func() { users, uerr = c.Users(ctx) })
	keys, err := c.PreAuthKeys(ctx)
	wg.Wait()
	if err == nil {
		err = uerr
	}
	return users, keys, err
}

func readForm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	_ = r.ParseForm()
}

// explanations turn headscale's messages (measured on 0.29.8) into advice.
var explanations = []struct{ match, text string }{
	{"user not empty", i18n.M("This user still owns machines. Delete those machines first.")},
	{"node not found in registration cache", i18n.M("headscale has no pending registration with this ID. An ID is valid for a few minutes only: run tailscale up on the device again and use the new link.")},
	{"invalid or not permitted", i18n.M("headscale refused these tags. A tag must have an owner in the policy's tagOwners before machines can use it.")},
	{"cannot remove all tags", i18n.M("A tagged machine must keep at least one tag: it no longer belongs to a user.")},
	{"UNIQUE constraint failed: users.name", i18n.M("A user with this name already exists.")},
	{"not a valid DNS label", i18n.M("headscale refused the name: use letters, digits and hyphens only (at most 63), starting and ending with a letter or digit.")},
	{"user not found", i18n.M("This user does not exist (any more).")},
	{"node not found", i18n.M("This machine does not exist (any more).")},
	{"no longer exists in NodeStore", i18n.M("This machine does not exist (any more).")},
	{"tag must start with", i18n.M("Tags must start with tag:, for example tag:server.")},
}

// explain turns an action's error into a sentence for the page, in l.
func explain(l i18n.Lang, err error) string {
	var se *headscale.StatusError
	if errors.As(err, &se) {
		for _, e := range explanations {
			if strings.Contains(se.Message, e.match) {
				return l.T(e.text)
			}
		}
		if se.Message != "" {
			return l.T("headscale refused: %s", se.Message)
		}
	}
	return l.Err(err)
}

var dnsLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// checkUserName refuses names that cannot travel in an API path.
func checkUserName(name string) string {
	switch {
	case name == "":
		return i18n.M("Enter a name.")
	case len(name) > 100:
		return i18n.M("The name is too long (at most 100 characters).")
	case strings.ContainsAny(name, "/?#%\\"):
		return i18n.M("The name must not contain / ? # % or \\.")
	}
	for _, r := range name {
		if r < ' ' || r == 0x7f {
			return i18n.M("The name must not contain control characters.")
		}
	}
	return ""
}

// parseTags reads tags separated by spaces or commas and adds a missing
// "tag:" prefix.
func parseTags(l i18n.Lang, in string) ([]string, string) {
	var out []string
	seen := map[string]bool{}
	for _, f := range strings.FieldsFunc(in, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r' }) {
		if !strings.HasPrefix(f, "tag:") {
			f = "tag:" + f
		}
		name := strings.TrimPrefix(f, "tag:")
		if !dnsLabelLoose.MatchString(name) {
			return nil, l.T("\"%s\" is not a valid tag: use letters, digits and hyphens after tag:.", f)
		}
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out, ""
}

var dnsLabelLoose = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$`)
