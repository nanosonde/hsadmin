package server

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nanosonde/hsadmin/internal/headscale"
	"github.com/nanosonde/hsadmin/internal/i18n"
	"github.com/nanosonde/hsadmin/internal/policyhistory"
	"github.com/nanosonde/hsadmin/internal/textdiff"
)

// The raw policy editor. Saving runs: headscale's check, a diff the user
// has seen (the "reviewed" hash must match the text sent), an optimistic
// lock against the version the edit started from, then the history, and
// only then PUT /policy.
//
// The lock is checked here, not by headscale (its API has no
// compare-and-set), so a change made elsewhere in the instant between our
// check and our PUT is not caught. Saves from this program are serialized.

// diffContext is how many unchanged lines surround each change.
const diffContext = 3

type diffLine struct {
	Class, Sign string
	Old, New    string
	Text        string
}

type hunkView struct {
	Header string
	Lines  []diffLine
}

// diffView is a rendered comparison between two policy texts.
type diffView struct {
	Added, Removed int
	Hunks          []hunkView
	// Whitespace is true when the texts differ only in a final newline.
	Whitespace bool
}

func newDiff(from, to string) *diffView {
	script := textdiff.Compare(from, to)
	d := &diffView{}
	d.Added, d.Removed = textdiff.Count(script)
	for _, h := range textdiff.Hunks(script, diffContext) {
		hv := hunkView{Header: "Lines " + lineRange(h.OldStart, h.OldLines) + " → " + lineRange(h.NewStart, h.NewLines)}
		for _, l := range h.Lines {
			dl := diffLine{Text: l.Text}
			if l.Old > 0 {
				dl.Old = strconv.Itoa(l.Old)
			}
			if l.New > 0 {
				dl.New = strconv.Itoa(l.New)
			}
			switch l.Op {
			case textdiff.Insert:
				dl.Class, dl.Sign = "diff-add", "+"
			case textdiff.Delete:
				dl.Class, dl.Sign = "diff-del", "−"
			default:
				dl.Class, dl.Sign = "diff-ctx", " "
			}
			hv.Lines = append(hv.Lines, dl)
		}
		d.Hunks = append(d.Hunks, hv)
	}
	d.Whitespace = len(d.Hunks) == 0 && from != to
	return d
}

// lineRange describes n lines from start: "4", "4–9" or "none".
func lineRange(start, n int) string {
	switch n {
	case 0:
		return "none"
	case 1:
		return strconv.Itoa(start)
	}
	return fmt.Sprintf("%d–%d", start, start+n-1)
}

// policyView is the editor page.
type policyView struct {
	// Text is the editor's content.
	Text string
	// Base is the lock token of the server version the edit started from.
	Base string
	// Reviewed is the hash of the text whose changes were shown; Save is
	// offered only then.
	Reviewed string
	// RestoredFrom is the history version loaded into the editor.
	RestoredFrom     string
	RestoredFromTime string

	Loaded    bool // the server's policy could be read
	NoPolicy  bool // database mode, nothing set yet
	FileMode  bool // headscale reads a file: read-only
	UpdatedAt string
	Lines     int

	CheckOK   bool
	ErrorLine int
	Conflict  bool
	Diff      *diffView

	// Draft: the editor holds the structured editor's unsaved changes.
	Draft        bool
	DraftChanges []string
	DraftStale   bool

	// kept is the text that survives leaving the page: the server's, or
	// the draft's.
	kept string
}

// Unsaved reports whether leaving the page would lose the editor's text.
func (v policyView) Unsaved() bool { return v.Loaded && !v.FileMode && v.Text != v.kept }

// historyRow is one line of the history list.
type historyRow struct {
	ID, Time, Kind, Short string
	Lines                 int
	Current               bool
	RestoredFrom          string
}

// historyView is the history list or one version of it.
type historyView struct {
	Rows []historyRow
	// One version:
	Found   bool
	Entry   historyRow
	Text    string
	Diff    *diffView
	Loaded  bool // the server's policy could be read
	Current bool
	// Changes compares with Prev, the version recorded before this one; it
	// is nil if there is none.
	Changes *diffView
	Prev    historyRow
}

// lockToken identifies the server's version: headscale sets a new
// updatedAt on every save, and the text covers file mode (no updatedAt).
func lockToken(p headscale.Policy, exists bool) string {
	if !exists {
		return "none"
	}
	stamp := "file"
	if p.UpdatedAt != nil {
		stamp = p.UpdatedAt.UTC().Format(time.RFC3339Nano)
	}
	return policyhistory.Hash(stamp + "\n" + p.Text)[:24]
}

func countLines(s string) int {
	if s == "" {
		return 0
	}
	n := strings.Count(s, "\n")
	if !strings.HasSuffix(s, "\n") {
		n++
	}
	return n
}

// serverPolicy reads the current policy. exists is false when headscale has
// none yet.
func (s *Server) serverPolicy(r *http.Request, c *headscale.Client) (p headscale.Policy, exists bool, err error) {
	ctx, cancel := actionCtx(r)
	defer cancel()
	p, err = c.Policy(ctx)
	if errors.Is(err, headscale.ErrNoPolicy) {
		return p, false, nil // its ETag guards the first save
	}
	return p, err == nil, err
}

// describe fills the fields that describe the server's version.
func (v *policyView) describe(p headscale.Policy, exists bool, l i18n.Lang) {
	v.Loaded = true
	v.NoPolicy = !exists
	v.FileMode = exists && p.FileMode()
	v.Lines = countLines(p.Text)
	v.kept = p.Text
	if p.UpdatedAt != nil {
		v.UpdatedAt = l.DateTimeSec(*p.UpdatedAt)
	}
}

func (s *Server) renderPolicy(w http.ResponseWriter, r *http.Request, v policyView, notice, errMsg string) {
	s.renderPage(w, r, http.StatusOK, "policy", pageData{
		Title:  i18n.M("Policy"),
		Nav:    "policy",
		Live:   true,
		Policy: v,
		Notice: notice,
		Error:  errMsg,
	})
}

func (s *Server) handlePolicy(w http.ResponseWriter, r *http.Request) {
	l := s.lang(r)
	c := s.needClient(w, r)
	if c == nil {
		return
	}
	p, exists, err := s.serverPolicy(r, c)
	if err != nil {
		s.renderPolicy(w, r, policyView{}, "", explain(l, err))
		return
	}
	v := policyView{Text: p.Text, Base: lockToken(p, exists)}
	v.describe(p, exists, l)
	notice := noticeFrom(r)
	if id := r.URL.Query().Get("restore"); id != "" {
		e, text, err := s.historyEntry(id)
		if err != nil {
			s.renderPolicy(w, r, v, "", s.lang(r).Err(err))
			return
		}
		v.Text, v.RestoredFrom, v.RestoredFromTime = text, e.ID, l.DateTimeSec(e.Time)
		s.renderPolicy(w, r, v, "", "")
		return
	}
	if d := s.currentDraft(); d != nil {
		v.DraftStale = d.base != v.Base
		v.Text, v.Base, v.Draft, v.DraftChanges = d.text, d.base, true, changeTexts(s.lang(r), d.changes)
		v.kept = d.text
		if r.URL.Query().Get("review") == "1" {
			notice, errMsg := s.reviewPolicy(r, c, &v, p, exists)
			s.renderPolicy(w, r, v, notice, errMsg)
			return
		}
	}
	s.renderPolicy(w, r, v, notice, "")
}

// reviewPolicy checks v.Text and shows its changes against the server's
// version cur. It returns a notice or an error for the page.
func (s *Server) reviewPolicy(r *http.Request, c *headscale.Client, v *policyView, cur headscale.Policy, exists bool) (notice, errMsg string) {
	l := s.lang(r)
	v.Reviewed = ""
	current := lockToken(cur, exists)
	fail := func(msg string) (string, string) {
		v.ErrorLine = errorLine(msg)
		return "", msg
	}
	if strings.TrimSpace(v.Text) == "" {
		return fail(i18n.M("The policy is empty. To allow all traffic, save an explicit rule instead, for example {\"acls\":[{\"action\":\"accept\",\"src\":[\"*\"],\"dst\":[\"*:*\"]}]}."))
	}
	if len(v.Text) > headscale.MaxPolicySize {
		return fail(i18n.M("The policy is too large: hsadmin sends at most 1 MiB."))
	}
	if exists && v.Text == cur.Text {
		v.Base = current
		return i18n.M("The text is the same as the server's policy: there is nothing to save."), ""
	}
	ctx, cancel := actionCtx(r)
	defer cancel()
	if err := c.CheckPolicy(ctx, v.Text); err != nil {
		return fail(explainPolicy(l, err))
	}
	if v.Base != current {
		// Changed elsewhere since the editor was opened: the diff is against
		// the new version, and saving replaces it.
		v.Conflict = true
		v.Base = current
	}
	v.Diff = newDiff(cur.Text, v.Text)
	v.Reviewed = policyhistory.Hash(v.Text)
	return "", ""
}

// historyEntry returns a version of the configured server's history.
func (s *Server) historyEntry(id string) (policyhistory.Entry, string, error) {
	u := s.configuredServer()
	e, text, err := s.history.Get(id)
	if err == nil && (u == nil || e.Server != u.String()) {
		err = policyhistory.ErrNotFound
	}
	if errors.Is(err, policyhistory.ErrNotFound) {
		return e, "", i18n.Errorf("This version is not in the history (any more).")
	}
	return e, text, err
}

// readPolicyForm parses a form that carries a policy of up to
// MaxPolicySize bytes (URL-encoding may triple it).
func readPolicyForm(w http.ResponseWriter, r *http.Request) error {
	r.Body = http.MaxBytesReader(w, r.Body, 3*headscale.MaxPolicySize+64<<10)
	return r.ParseForm()
}

func (s *Server) handlePolicyAction(w http.ResponseWriter, r *http.Request) {
	l := s.lang(r)
	c := s.needClient(w, r)
	if c == nil {
		return
	}
	if err := readPolicyForm(w, r); err != nil {
		s.renderPolicy(w, r, policyView{}, "", i18n.M("The policy is too large: hsadmin sends at most 1 MiB."))
		return
	}
	// Browsers send a textarea's line breaks as CRLF.
	text := strings.ReplaceAll(r.PostFormValue("policy"), "\r\n", "\n")
	v := policyView{
		Text:     text,
		Base:     r.PostFormValue("base"),
		Reviewed: r.PostFormValue("reviewed"),
	}
	if id := r.PostFormValue("restored_from"); policyhistory.ValidID(id) {
		if e, _, err := s.historyEntry(id); err == nil {
			v.RestoredFrom, v.RestoredFromTime = e.ID, l.DateTimeSec(e.Time)
		}
	}
	draft := s.currentDraft()
	if draft != nil && r.PostFormValue("draft") == "1" {
		v.Draft, v.DraftChanges = true, changeTexts(s.lang(r), draft.changes)
	}
	op := r.PostFormValue("op")
	if op == "save" {
		// One save at a time: the lock check and the history must not
		// interleave with another tab's save.
		s.policyMu.Lock()
		defer s.policyMu.Unlock()
	}
	cur, exists, err := s.serverPolicy(r, c)
	if err != nil {
		msg := explain(l, err)
		if !s.keepPage(w, r, msg) {
			v.Reviewed = ""
			s.renderPolicy(w, r, v, "", msg)
		}
		return
	}
	v.describe(cur, exists, l)
	if v.Draft {
		v.kept = draft.text
	}
	current := lockToken(cur, exists)
	v.DraftStale = v.Draft && draft.base != current

	fail := func(msg string) {
		v.ErrorLine = errorLine(msg)
		s.renderPolicy(w, r, v, "", msg)
	}
	// review checks text and shows its changes against the server's
	// version; msg, if set, says why the save became a review.
	review := func(msg string) {
		notice, errMsg := s.reviewPolicy(r, c, &v, cur, exists)
		if errMsg == "" && notice == "" {
			errMsg = msg
		}
		s.renderPolicy(w, r, v, notice, errMsg)
	}

	switch op {
	case "check":
		v.Reviewed = ""
		if strings.TrimSpace(text) == "" {
			fail(i18n.M("The policy is empty."))
			return
		}
		ctx, cancel := actionCtx(r)
		defer cancel()
		if err := c.CheckPolicy(ctx, text); err != nil {
			fail(explainPolicy(l, err))
			return
		}
		v.CheckOK = true
		s.renderPolicy(w, r, v, "", "")
	case "review":
		review("")
	case "save":
		switch {
		case v.FileMode:
			v.Reviewed = ""
			fail(explainPolicy(l, errFileMode))
		case v.Base != current:
			review(i18n.M("The policy was changed on the server after you opened it. The changes below are against the server's current version: check them, then save again."))
		case v.Reviewed == "" || v.Reviewed != policyhistory.Hash(text):
			review(i18n.M("The text changed after the last review. Check the changes below, then save again."))
		case exists && text == cur.Text:
			redirectDone(w, r, "/policy", "nothing")
		default:
			s.savePolicy(w, r, c, v, cur, exists, fail, func() {
				// Changed between our read and our write: review against
				// the version that won.
				if cur, exists, err = s.serverPolicy(r, c); err != nil {
					fail(explain(l, err))
					return
				}
				v.describe(cur, exists, l)
				if v.Draft {
					v.kept = draft.text
				}
				v.Base = ""
				review(i18n.M("The policy was changed on the server after you opened it. The changes below are against the server's current version: check them, then save again."))
			})
		}
	default:
		fail(i18n.M("Unknown action."))
	}
}

var errFileMode = &headscale.StatusError{Code: http.StatusConflict, ProblemCode: "policy_read_only"}

// savePolicy records the server's version in the history if it is new
// there, saves text and records it too.
// headscale refuses the write if the policy changed since cur was read;
// then conflict is called and nothing is saved.
func (s *Server) savePolicy(w http.ResponseWriter, r *http.Request, c *headscale.Client, v policyView, cur headscale.Policy, exists bool, fail func(string), conflict func()) {
	l := s.lang(r)
	server := s.configuredServer().String()
	if exists {
		latest, ok, err := s.history.Latest(server)
		if err == nil && (!ok || latest.SHA256 != policyhistory.Hash(cur.Text)) {
			_, err = s.history.Add(policyhistory.Entry{Server: server, Kind: policyhistory.Found, UpdatedAt: cur.UpdatedAt}, cur.Text)
		}
		if err != nil {
			s.log.Error("policy history", "err", err)
			fail(l.T("The current policy could not be added to the history, so nothing was saved: %s", err.Error()))
			return
		}
	}
	ctx, cancel := actionCtx(r)
	defer cancel()
	saved, err := c.SetPolicy(ctx, v.Text, cur.ETag)
	if errors.Is(err, headscale.ErrPolicyChanged) {
		conflict()
		return
	}
	if err != nil {
		fail(explainPolicy(l, err))
		return
	}
	done, back := "policy-saved", "/policy"
	if v.Draft {
		s.draftMu.Lock()
		// A tag added from a machine's page: back there to use it.
		if d := s.currentDraft(); d != nil && d.machine != "" {
			if _, ok := findNode(s.poller.Snapshot(), d.machine); ok {
				back = "/machines/" + d.machine
			}
		}
		s.setDraft(nil)
		s.draftMu.Unlock()
	}
	if _, err := s.history.Add(policyhistory.Entry{Server: server, Kind: policyhistory.Saved, UpdatedAt: saved.UpdatedAt, RestoredFrom: v.RestoredFrom}, v.Text); err != nil {
		s.log.Error("policy history", "err", err)
		done = "policy-saved-nohistory"
	}
	s.refreshed(ctx) // tag owners and routes may change what machines show
	redirectDone(w, r, back, done)
}

// explainPolicy turns a policy check or save error into a sentence.
func explainPolicy(l i18n.Lang, err error) string {
	var se *headscale.StatusError
	if !errors.As(err, &se) {
		return explain(l, err)
	}
	switch se.ProblemCode {
	case "policy_read_only":
		return l.T("headscale reads the policy from a file (policy.mode: file), so it cannot be changed here. Set policy.mode: database in headscale's configuration and import the file once with: headscale policy set <file>. On a headscale-os appliance, headscale-os-policy-to-db does both.")
	case "too_large":
		return l.T("The policy is too large for headscale.")
	case "policy_invalid":
		return l.T("headscale does not accept this policy: %s", se.Message)
	}
	return explain(l, err)
}

var hujsonLine = regexp.MustCompile(`\bline (\d+)\b`)

// errorLine finds the first line number in headscale's policy problems
// ("line 4, column 2: …").
func errorLine(msg string) int {
	m := hujsonLine.FindStringSubmatch(msg)
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// --- history ---

var kindLabels = map[policyhistory.Kind]string{
	policyhistory.Saved: i18n.M("Saved here"),
	policyhistory.Found: i18n.M("Found on the server"),
}

func historyRowFor(e policyhistory.Entry, currentHash string, l i18n.Lang) historyRow {
	return historyRow{
		ID:           e.ID,
		Time:         l.DateTimeSec(e.Time),
		Kind:         kindLabels[e.Kind],
		Short:        e.SHA256[:12],
		Lines:        e.Lines,
		Current:      e.SHA256 == currentHash,
		RestoredFrom: e.RestoredFrom,
	}
}

func (s *Server) renderHistory(w http.ResponseWriter, r *http.Request, page string, code int, v historyView, errMsg string) {
	title := i18n.M("Policy history")
	if page == "policy-version" && v.Found {
		title = s.lang(r).T("Policy of %s", v.Entry.Time)
	}
	s.renderPage(w, r, code, page, pageData{
		Title:   title,
		Nav:     "policy",
		Live:    true,
		History: v,
		Error:   errMsg,
	})
}

func (s *Server) handlePolicyHistory(w http.ResponseWriter, r *http.Request) {
	l := s.lang(r)
	c := s.needClient(w, r)
	if c == nil {
		return
	}
	var v historyView
	var errs []string
	cur, exists, err := s.serverPolicy(r, c)
	if err != nil {
		errs = append(errs, explain(l, err))
	}
	currentHash := ""
	if exists {
		currentHash = policyhistory.Hash(cur.Text)
	}
	list, err := s.history.List(s.configuredServer().String())
	if err != nil {
		errs = append(errs, err.Error())
	}
	for _, e := range list {
		v.Rows = append(v.Rows, historyRowFor(e, currentHash, l))
	}
	s.renderHistory(w, r, "policy-history", http.StatusOK, v, strings.Join(errs, " "))
}

// versionView is the page of version e: its text and what it changed
// against the version recorded before it.
func (s *Server) versionView(e policyhistory.Entry, text string, l i18n.Lang) (historyView, error) {
	v := historyView{Found: true, Text: text, Entry: historyRowFor(e, "", l)}
	list, err := s.history.List(e.Server)
	if err != nil {
		return v, err
	}
	i := slices.IndexFunc(list, func(o policyhistory.Entry) bool { return o.ID == e.ID })
	if i < 0 || i+1 >= len(list) {
		return v, nil
	}
	v.Prev = historyRowFor(list[i+1], "", l)
	_, prevText, err := s.history.Get(v.Prev.ID)
	if err != nil {
		return v, err
	}
	v.Changes = newDiff(prevText, text)
	return v, nil
}

func (s *Server) handlePolicyVersion(w http.ResponseWriter, r *http.Request) {
	l := s.lang(r)
	c := s.needClient(w, r)
	if c == nil {
		return
	}
	e, text, err := s.historyEntry(r.PathValue("id"))
	if err != nil {
		s.renderHistory(w, r, "policy-version", http.StatusNotFound, historyView{}, l.Err(err))
		return
	}
	var errs []string
	v, err := s.versionView(e, text, l)
	if err != nil {
		errs = append(errs, l.Err(err))
	}
	cur, exists, err := s.serverPolicy(r, c)
	if err != nil {
		errs = append(errs, explain(l, err))
	} else {
		v.Loaded = true
		v.Current = exists && cur.Text == text
		v.Diff = newDiff(cur.Text, text)
	}
	s.renderHistory(w, r, "policy-version", http.StatusOK, v, strings.Join(errs, " "))
}
