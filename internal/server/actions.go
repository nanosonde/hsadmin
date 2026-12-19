package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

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
	"key-revoked":            i18n.M("Pre-auth key revoked: devices can no longer join with it. headscale removes it from the list later."),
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

func readForm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	_ = r.ParseForm()
}

// explanations turn headscale's problem codes (measured on 0.30.0-alpha.1)
// into advice.
var explanations = map[string]string{
	"user_has_nodes":       i18n.M("This user still owns machines. Delete those machines first."),
	"tags_not_permitted":   i18n.M("headscale refused these tags. A tag must have an owner in the policy's tagOwners before machines or keys can use it."),
	"tags_required":        i18n.M("A tagged machine must keep at least one tag: it no longer belongs to a user."),
	"name_taken":           i18n.M("A user with this name already exists."),
	"email_taken":          i18n.M("A user with this e-mail address already exists."),
	"expiry_in_past":       i18n.M("Pick a time in the future."),
	"user_managed_by_oidc": i18n.M("This user comes from OIDC login, so headscale does not let it be changed here."),
	"rate_limited":         i18n.M("headscale is answering too many requests right now. Wait a few seconds and try again."),
	"forbidden":            i18n.M("headscale does not allow this API key to do that."),
}

// notFound explains a not_found problem by the kind of object.
var notFound = map[string]string{
	"node":        i18n.M("This machine does not exist (any more)."),
	"user":        i18n.M("This user does not exist (any more)."),
	"authKey":     i18n.M("This pre-auth key does not exist (any more)."),
	"authRequest": i18n.M("headscale has no pending registration with this ID. An ID is valid for a few minutes only: run tailscale up on the device again and use the new link."),
}

// explain turns an action's error into a sentence for the page, in l.
func explain(l i18n.Lang, err error) string {
	var se *headscale.StatusError
	if errors.As(err, &se) {
		if text, ok := explanations[se.ProblemCode]; ok {
			return l.T(text)
		}
		if se.ProblemCode == "not_found" {
			if text, ok := notFound[se.Object]; ok {
				return l.T(text)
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
		if !usableTag(f) {
			return nil, l.T("\"%s\" is not a valid tag: after tag: it starts with a letter and has no capital letters.", f)
		}
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out, ""
}

// usableTag reports whether headscale 0.29 lets a machine carry tag: after
// "tag:" it starts with a letter, and it holds no capital letters or spaces.
// Commas separate tags in the forms. Other characters are left to headscale,
// so that every tag a policy text can hold stays usable; names made on the
// Tag owners tab are stricter (newTagName).
func usableTag(tag string) bool {
	name, ok := strings.CutPrefix(tag, "tag:")
	first, _ := utf8.DecodeRuneInString(name)
	return ok && unicode.IsLetter(first) && name == strings.ToLower(name) &&
		!strings.ContainsFunc(name, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
}
