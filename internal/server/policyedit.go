package server

import (
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/nanosonde/hsadmin/internal/headscale"
	"github.com/nanosonde/hsadmin/internal/i18n"
	"github.com/nanosonde/hsadmin/internal/live"
	"github.com/nanosonde/hsadmin/internal/policy"
	"github.com/nanosonde/hsadmin/internal/policyhistory"
)

// The structured policy editor. Each tab shows one section of the policy;
// a change made there is applied to a draft with internal/policy (which
// keeps comments and layout), checked by headscale, and kept in memory and
// in policy-draft.json (draftfile.go), so it survives a restart.
// The draft is then reviewed and saved through the text editor's flow
// (diff, lock, history), so there is one way a policy gets saved.

// policyDraft holds unsaved changes. There is one per program: it is a
// single-user desktop tool.
type policyDraft struct {
	// machine is the ID of the machine whose page asked for a new tag, ""
	// if none: saving the policy leads back there.
	machine string
	server  string
	// base is the lock token of the server's version the draft started
	// from, baseText that version's text.
	base, baseText string
	text           string
	changes        []*i18n.Error // descriptions, translated when shown
}

// tabLink is an entry of the policy tab bar.
type tabLink struct{ ID, Label, Href string }

var policyTabs = []tabLink{
	{"diagram", i18n.M("Diagram"), "/policy/diagram"},
	{"rules", i18n.M("Rules"), "/policy/rules"},
	{"grants", i18n.M("Grants"), "/policy/grants"},
	{"groups", i18n.M("Groups"), "/policy/groups"},
	{"tags", i18n.M("Tag owners"), "/policy/tags"},
	{"hosts", i18n.M("Hosts"), "/policy/hosts"},
	{"ssh", "SSH", "/policy/ssh"},
	{"approvers", i18n.M("Auto-approvers"), "/policy/approvers"},
	{"nodeattrs", i18n.M("Node attributes"), "/policy/nodeattrs"},
	{"tests", i18n.M("Tests"), "/policy/tests"},
	{"text", i18n.M("Text"), "/policy"},
	{"history", i18n.M("History"), "/policy/history"},
}

// tabIntros explain each tab in one sentence.
var tabIntros = map[string]string{
	"diagram":   i18n.M("Who may reach what, as a picture: sources on the left, destinations on the right, and the rules, grants and SSH rules that connect them. Everything else is blocked."),
	"rules":     i18n.M("Who may connect to what. Each rule allows connections from its sources to its destinations; everything else is blocked."),
	"groups":    i18n.M("Named lists of users. Rules and tag owners refer to them as group:name."),
	"tags":      i18n.M("Who may put a tag on a machine. A tagged machine belongs to its tags instead of a user."),
	"hosts":     i18n.M("Names for IP addresses and networks, for use in rules."),
	"ssh":       i18n.M("Who may log in with Tailscale SSH, to which machines and as which local user."),
	"approvers": i18n.M("Routes and exit nodes that headscale approves by itself when a machine offers them."),
	"grants":    i18n.M("Like rules, with ports in their own field. A grant can also give rights inside an app and choose the router to use. Rules and grants apply together."),
	"nodeattrs": i18n.M("Settings that headscale passes to the Tailscale client of the chosen machines."),
	"tests":     i18n.M("Connections that must work or stay blocked. headscale checks them with every policy change and refuses a policy that fails one."),
}

var addLabels = map[string]string{
	"rules": i18n.M("New rule"), "groups": i18n.M("New group"), "tags": i18n.M("New tag"), "hosts": i18n.M("New host"),
	"ssh": i18n.M("New SSH rule"), "approvers": i18n.M("New route"),
	"grants": i18n.M("New grant"), "nodeattrs": i18n.M("New node attributes"), "tests": i18n.M("New test"),
}

var tabTitles = map[string]string{
	"diagram": i18n.M("Diagram"),
	"rules":   i18n.M("Rules"), "groups": i18n.M("Groups"), "tags": i18n.M("Tag owners"),
	"hosts": i18n.M("Hosts"), "ssh": i18n.M("SSH rules"), "approvers": i18n.M("Auto-approvers"),
	"grants": i18n.M("Grants"), "nodeattrs": i18n.M("Node attributes"), "tests": i18n.M("Tests"),
}

// entryView is one name in a list: a user, group, tag, host, address …
type entryView struct {
	Text  string
	Kind  string // any, user, group, tag, auto, ip, host
	Ports string // for destinations: the part after the target
	// Unknown marks a user that does not exist on the server.
	Unknown bool
}

// namedRow is a group, tag, host or route.
type namedRow struct {
	Name     string
	Value    string // host address
	Entries  []entryView
	Comment  string
	Uses     int
	Machines int // tags: machines carrying it
}

// ruleRow is an entry of a list section: a rule, grant, test …
type ruleRow struct {
	Num                        int
	Action, Proto, CheckPeriod string
	Src, Dst, Users            []entryView
	Via, Accept, Deny          []entryView
	IP, Caps, Attrs            []string
	Other                      []string
	Comment                    string
	First, Last                bool
}

// tabForm is the add/edit form of a tab, filled from the policy or from
// what the user sent.
type tabForm struct {
	Open bool
	New  bool
	// Old is the name being edited (groups, tags, hosts, routes); Num the
	// rule number (1-based).
	Old  string
	Num  int
	Name string
	Addr string
	List string // members, owners or approvers, one per line
	// Rules:
	Action, Proto, Period string
	Src, Dst, Users       string
	// Grants, node attributes (their targets are in Src) and tests:
	IP, Via, App, Attrs, Accept, Deny string
	// Machine is the ID of the machine whose page asked for a new tag.
	Machine string
	// Field names the input an Error belongs to.
	Field string
}

// suggestion is a value offered next to a list field.
type suggestion struct{ Value, Kind string }

type draftView struct {
	Changes []string
	// Stale: the server's policy changed after the draft was started.
	Stale bool
}

// draftBar is what the "draft-bar" template shows; Back is the tab to
// return to after discarding.
type draftBar struct {
	Back    string
	Changes []string
	Stale   bool
}

// OrphanList is Orphans as text.
func (v policyTabView) OrphanList() string { return strings.Join(v.Orphans, ", ") }

// DraftBar describes the draft for the template.
func (v policyTabView) DraftBar() draftBar {
	if v.Draft == nil {
		return draftBar{Back: v.Tab}
	}
	return draftBar{Back: v.Tab, Changes: v.Draft.Changes, Stale: v.Draft.Stale}
}

// DraftBar describes the draft for the template.
func (v policyView) DraftBar() draftBar {
	if !v.Draft {
		return draftBar{Back: "text"}
	}
	return draftBar{Back: "text", Changes: v.DraftChanges, Stale: v.DraftStale}
}

// policyTabView is a structured editor page.
type policyTabView struct {
	Tab      string
	Title    string
	Intro    string
	AddLabel string

	Loaded bool
	// CanEdit: loaded, readable and not in file mode.
	CanEdit  bool
	NoPolicy bool
	FileMode bool
	// Rev identifies the text the page shows; edits from an older page
	// are refused.
	Rev   string
	Draft *draftView

	Warnings []string
	// Orphans are the tags that machines carry without an owner here.
	Orphans []string
	Odd     []string
	Other   []policy.Section
	// ParseError is set when the working text cannot be read as HuJSON.
	ParseError string

	// Grants is how many grants the policy has.
	Grants int

	Named    []namedRow
	Rules    []ruleRow
	ExitNode []entryView
	ExitList string

	// Diagram is set for the Diagram tab.
	Diagram diagramView

	Form tabForm
	// Suggestions for the form's list fields.
	SuggestList, SuggestSrc, SuggestDst, SuggestUsers []suggestion
	SuggestVia, SuggestAttrs                          []suggestion
}

func validTab(tab string) bool { _, ok := tabTitles[tab]; return ok }

// policyState is what a tab is built from.
type policyState struct {
	cur    headscale.Policy
	exists bool
	base   string
	draft  *policyDraft // a copy, nil if none
	text   string       // the draft's text, else the server's
	users  []headscale.User
	snap   live.Snapshot
}

func (st policyState) fileMode() bool { return st.exists && st.cur.FileMode() }

// currentDraft returns a copy of the draft for the configured server.
func (s *Server) currentDraft() *policyDraft {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.draft == nil || s.server == nil || s.draft.server != s.server.String() {
		return nil
	}
	d := *s.draft
	d.changes = slices.Clone(d.changes)
	return &d
}

// DraftText returns the text of the unsaved structured changes, "" if there
// are none.
func (s *Server) DraftText() string {
	if d := s.currentDraft(); d != nil {
		return d.text
	}
	return ""
}

// setDraft replaces the draft and keeps it on disk. Callers hold draftMu.
func (s *Server) setDraft(d *policyDraft) {
	s.mu.Lock()
	s.draft = d
	s.mu.Unlock()
	if err := s.storeDraft(d); err != nil {
		s.log.Error("policy draft", "err", err)
	}
}

func (s *Server) loadPolicyState(r *http.Request, c *headscale.Client) (policyState, error) {
	var st policyState
	var err error
	st.cur, st.exists, err = s.serverPolicy(r, c)
	if err != nil {
		return st, err
	}
	st.base = lockToken(st.cur, st.exists)
	st.text = st.cur.Text
	if st.draft = s.currentDraft(); st.draft != nil {
		st.text = st.draft.text
	}
	ctx, cancel := actionCtx(r)
	defer cancel()
	if st.users, err = c.Users(ctx); err != nil {
		return st, err
	}
	st.snap = s.poller.Snapshot()
	return st, nil
}

// savedPolicy returns the server's saved policy, parsed; nil when there is
// none or it cannot be read. Pages that only show policy facts use it.
func (s *Server) savedPolicy(r *http.Request, c *headscale.Client) *policy.Doc {
	p, exists, err := s.serverPolicy(r, c)
	if err != nil || !exists {
		return nil
	}
	d, err := policy.Parse(p.Text)
	if err != nil {
		return nil
	}
	return d
}

// policyTags returns the tags machines can carry because they have an owner
// in the saved policy; ok is false if the policy could not be read.
func (s *Server) policyTags(r *http.Request, c *headscale.Client) (tags []string, ok bool) {
	p, exists, err := s.serverPolicy(r, c)
	if err != nil {
		return nil, false
	}
	if !exists {
		return nil, true
	}
	d, err := policy.Parse(p.Text)
	if err != nil {
		return nil, false
	}
	for _, t := range d.Policy().TagOwners {
		if usableTag(t.Tag) {
			tags = append(tags, t.Tag)
		}
	}
	return tags, true
}

func textRev(text string) string { return policyhistory.Hash(text)[:16] }

// --- names ---

// userRef is how a policy names a user: "anna@", or the e-mail-like name.
func userRef(name string) string {
	if strings.Contains(name, "@") {
		return name
	}
	return name + "@"
}

func knownUsers(users []headscale.User) map[string]bool {
	known := map[string]bool{}
	for _, u := range users {
		known[userRef(u.Name)] = true
		if u.Email != "" {
			known[u.Email] = true
		}
	}
	return known
}

func isUserRef(s string) bool {
	return strings.Contains(s, "@") && !strings.HasPrefix(s, "group:") && !strings.HasPrefix(s, "tag:") && !strings.HasPrefix(s, "autogroup:")
}

func entryKind(s string) string {
	switch {
	case s == "*":
		return "any"
	case strings.HasPrefix(s, "group:"):
		return "group"
	case strings.HasPrefix(s, "tag:"):
		return "tag"
	case strings.HasPrefix(s, "autogroup:"):
		return "auto"
	case strings.Contains(s, "@"):
		return "user"
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return "ip"
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "ip"
	}
	return "host"
}

// splitDst splits "tag:server:22" into "tag:server" and "22".
func splitDst(s string) (target, ports string, ok bool) {
	if strings.HasPrefix(s, "[") {
		i := strings.Index(s, "]:")
		if i < 0 {
			return s, "", false
		}
		return s[1:i], s[i+2:], true
	}
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return s, "", false
	}
	target = s[:i]
	switch target {
	case "group", "tag", "autogroup":
		return s, "", false
	}
	return target, s[i+1:], true
}

func entries(list []string, known map[string]bool, dst bool) []entryView {
	out := make([]entryView, 0, len(list))
	for _, s := range list {
		e := entryView{Text: s}
		target := s
		if dst {
			if t, p, ok := splitDst(s); ok {
				target, e.Ports = t, p
				e.Text = t
			}
		}
		e.Kind = entryKind(target)
		e.Unknown = e.Kind == "user" && !known[target]
		out = append(out, e)
	}
	return out
}

// --- the page ---

func (s *Server) tabView(tab string, st policyState, l i18n.Lang) (policyTabView, *policy.Doc) {
	v := policyTabView{
		Tab:      tab,
		Title:    tabTitles[tab],
		Intro:    tabIntros[tab],
		AddLabel: addLabels[tab],
		Loaded:   true,
		NoPolicy: !st.exists && st.draft == nil,
		FileMode: st.fileMode(),
		Rev:      textRev(st.text),
	}
	if st.draft != nil {
		v.Draft = &draftView{Changes: changeTexts(l, st.draft.changes), Stale: st.draft.base != st.base}
	}
	d, err := policy.Parse(st.text)
	if err != nil {
		v.ParseError = l.T("The policy text cannot be read (%s). Fix it in the text editor.", l.Err(err))
		return v, nil
	}
	v.CanEdit = !v.FileMode
	p := d.Policy()
	v.Odd, v.Other = changeTexts(l, p.Odd), p.Other
	v.Grants = len(p.Grants)
	known := knownUsers(st.users)

	machinesWith := map[string]int{}
	for _, n := range st.snap.Nodes {
		for _, t := range n.Tags() {
			machinesWith[t]++
		}
	}
	switch tab {
	case "groups":
		for _, g := range p.Groups {
			v.Named = append(v.Named, namedRow{Name: g.Name, Entries: entries(g.Members, known, false), Comment: g.Comment, Uses: d.Uses(g.Name)})
		}
	case "tags":
		for _, t := range p.TagOwners {
			v.Named = append(v.Named, namedRow{Name: t.Tag, Entries: entries(t.Owners, known, false), Comment: t.Comment, Uses: d.Uses(t.Tag), Machines: machinesWith[t.Tag]})
		}
		for t := range machinesWith {
			if !slices.ContainsFunc(p.TagOwners, func(o policy.TagOwner) bool { return o.Tag == t }) {
				v.Orphans = append(v.Orphans, t)
			}
		}
		slices.Sort(v.Orphans)
	case "hosts":
		for _, h := range p.Hosts {
			v.Named = append(v.Named, namedRow{Name: h.Name, Value: h.Addr, Comment: h.Comment, Uses: d.Uses(h.Name)})
		}
	case "approvers":
		for _, rt := range p.Routes {
			v.Named = append(v.Named, namedRow{Name: rt.Prefix, Entries: entries(rt.Approvers, known, false), Comment: rt.Comment})
		}
		v.ExitNode = entries(p.ExitNode, known, false)
		v.ExitList = strings.Join(p.ExitNode, "\n")
	case "rules":
		for i, a := range p.ACLs {
			v.Rules = append(v.Rules, ruleRow{Num: i + 1, Action: a.Action, Proto: a.Proto, Src: entries(a.Src, known, false), Dst: entries(a.Dst, known, true), Other: a.Other, Comment: a.Comment, First: i == 0, Last: i == len(p.ACLs)-1})
		}
	case "ssh":
		for i, a := range p.SSH {
			v.Rules = append(v.Rules, ruleRow{Num: i + 1, Action: a.Action, CheckPeriod: a.CheckPeriod, Src: entries(a.Src, known, false), Dst: entries(a.Dst, known, false), Users: entries(a.Users, known, false), Other: a.Other, Comment: a.Comment, First: i == 0, Last: i == len(p.SSH)-1})
		}
	}
	v.extraRows(p, known)
	v.Warnings = policyWarnings(l, p, st, known)
	v.suggest(tab, p, st)
	return v, d
}

// policyWarnings lists what headscale accepts but is probably a mistake.
func policyWarnings(l i18n.Lang, p policy.Policy, st policyState, known map[string]bool) []string {
	var w []string
	if (st.exists || st.draft != nil) && len(p.ACLs) == 0 && len(p.Grants) == 0 {
		w = append(w, l.T("This policy has no rules: once it is saved, no machine can reach another. Add a rule on the Rules tab."))
	}
	unknown := map[string]bool{}
	var names []string
	note := func(list []string, dst bool) {
		for _, s := range list {
			if dst {
				if t, _, ok := splitDst(s); ok {
					s = t
				}
			}
			if isUserRef(s) && !known[s] && !unknown[s] {
				unknown[s] = true
				names = append(names, s)
			}
		}
	}
	for _, g := range p.Groups {
		note(g.Members, false)
	}
	for _, t := range p.TagOwners {
		note(t.Owners, false)
	}
	for _, a := range p.ACLs {
		note(a.Src, false)
		note(a.Dst, true)
	}
	for _, a := range p.SSH {
		note(a.Src, false)
		note(a.Dst, false)
	}
	for _, rt := range p.Routes {
		note(rt.Approvers, false)
	}
	note(p.ExitNode, false)
	for _, g := range p.Grants {
		note(g.Src, false)
		note(g.Dst, false)
	}
	for _, a := range p.NodeAttrs {
		note(a.Target, false)
	}
	if len(names) > 0 {
		w = append(w, l.T("Not a user on this server: %s. headscale accepts the name, but it matches nobody until such a user exists (users are written name@).", strings.Join(names, ", ")))
	}
	return w
}

var autogroupsSrc = []string{"autogroup:member", "autogroup:tagged"}
var autogroupsDst = []string{"autogroup:self", "autogroup:member", "autogroup:tagged", "autogroup:internet"}

func (v *policyTabView) suggest(tab string, p policy.Policy, st policyState) {
	var users, groups, tags, hosts []suggestion
	for _, u := range st.users {
		users = append(users, suggestion{userRef(u.Name), "user"})
	}
	for _, g := range p.Groups {
		groups = append(groups, suggestion{g.Name, "group"})
	}
	for _, t := range p.TagOwners {
		tags = append(tags, suggestion{t.Tag, "tag"})
	}
	for _, h := range p.Hosts {
		hosts = append(hosts, suggestion{h.Name, "host"})
	}
	join := func(lists ...[]suggestion) []suggestion {
		var out []suggestion
		for _, l := range lists {
			out = append(out, l...)
		}
		return out
	}
	autos := func(names []string) []suggestion {
		var out []suggestion
		for _, n := range names {
			out = append(out, suggestion{n, "auto"})
		}
		return out
	}
	withPorts := func(list []suggestion, ports string) []suggestion {
		out := make([]suggestion, len(list))
		for i, s := range list {
			out[i] = suggestion{s.Value + ":" + ports, s.Kind}
		}
		return out
	}
	switch tab {
	case "groups":
		v.SuggestList = users
	case "tags", "approvers":
		v.SuggestList = join(users, groups, tags)
	case "rules":
		v.SuggestSrc = join([]suggestion{{"*", "any"}}, users, groups, tags, hosts, autos(autogroupsSrc))
		v.SuggestDst = withPorts(join([]suggestion{{"*", "any"}}, users, groups, tags, hosts, autos(autogroupsDst)), "*")
	case "ssh":
		v.SuggestSrc = join(users, groups, tags, autos(autogroupsSrc[:1]))
		v.SuggestDst = join(autos([]string{"autogroup:self"}), users, groups, tags)
		v.SuggestUsers = []suggestion{{"autogroup:nonroot", "auto"}, {"root", "host"}}
	case "grants":
		v.SuggestSrc = join([]suggestion{{"*", "any"}}, users, groups, tags, hosts, autos(autogroupsSrc))
		v.SuggestDst = join([]suggestion{{"*", "any"}}, users, groups, tags, hosts, autos(autogroupsDst))
		v.SuggestVia = tags
	case "nodeattrs":
		v.SuggestSrc = join([]suggestion{{"*", "any"}}, users, groups, tags, hosts, autos(autogroupsSrc))
		v.SuggestAttrs = []suggestion{{"randomize-client-port", "host"}, {"magicdns-aaaa", "host"}, {"drive:share", "host"}, {"drive:access", "host"}}
	case "tests":
		// Named targets need a machine; networks cannot be tested, and
		// headscale 0.30 takes no autogroup as the source.
		var single []suggestion
		for _, h := range p.Hosts {
			if singleHost(h.Addr) {
				single = append(single, suggestion{h.Name, "host"})
			}
		}
		v.SuggestSrc = join(users, groups, tags, single)
		v.SuggestDst = withPorts(join(users, groups, tags, single, autos(autogroupsSrc)), "443")
	}
}

// openForm fills the form for "?edit=": "new", a name or a rule number.
func (v *policyTabView) openForm(edit string, d *policy.Doc) {
	if d == nil || v.FileMode {
		return
	}
	f := tabForm{Open: true}
	if edit == "new" {
		f.New = true
		f.Action = "accept"
		v.Form = f
		return
	}
	p := d.Policy()
	switch v.Tab {
	case "groups":
		for _, g := range p.Groups {
			if g.Name == edit {
				f.Old, f.Name, f.List = g.Name, g.Name, strings.Join(g.Members, "\n")
				v.Form = f
			}
		}
	case "tags":
		for _, t := range p.TagOwners {
			if t.Tag == edit {
				f.Old, f.Name, f.List = t.Tag, t.Tag, strings.Join(t.Owners, "\n")
				v.Form = f
			}
		}
	case "hosts":
		for _, h := range p.Hosts {
			if h.Name == edit {
				f.Old, f.Name, f.Addr = h.Name, h.Name, h.Addr
				v.Form = f
			}
		}
	case "approvers":
		for _, rt := range p.Routes {
			if rt.Prefix == edit {
				f.Old, f.Name, f.List = rt.Prefix, rt.Prefix, strings.Join(rt.Approvers, "\n")
				v.Form = f
			}
		}
	case "rules":
		if n, err := strconv.Atoi(edit); err == nil && n >= 1 && n <= len(p.ACLs) {
			a := p.ACLs[n-1]
			f.Num, f.Action, f.Proto = n, a.Action, a.Proto
			f.Src, f.Dst = strings.Join(a.Src, "\n"), strings.Join(a.Dst, "\n")
			v.Form = f
		}
	case "ssh":
		if n, err := strconv.Atoi(edit); err == nil && n >= 1 && n <= len(p.SSH) {
			a := p.SSH[n-1]
			f.Num, f.Action, f.Period = n, a.Action, a.CheckPeriod
			f.Src, f.Dst, f.Users = strings.Join(a.Src, "\n"), strings.Join(a.Dst, "\n"), strings.Join(a.Users, "\n")
			v.Form = f
		}
	case "grants", "nodeattrs", "tests":
		if n, err := strconv.Atoi(edit); err == nil && openExtra(v.Tab, n, p, &f) {
			v.Form = f
		}
	}
}

// prefill fills a new tag's form from a link on the machine page or in the
// list of tags without an owner: "?edit=new&name=tag:nas&machine=7".
func (v *policyTabView) prefill(q url.Values) {
	if v.Tab != "tags" || !v.Form.New {
		return
	}
	if name := q.Get("name"); len(name) <= 100 {
		v.Form.Name = name
	}
	if id := q.Get("machine"); headscale.ValidID(id) {
		v.Form.Machine = id
	}
}

func (s *Server) renderPolicyTab(w http.ResponseWriter, r *http.Request, v policyTabView, notice, errMsg string) {
	s.renderPage(w, r, http.StatusOK, "policy-"+v.Tab, pageData{
		Title:     s.lang(r).T("Policy: %s", s.lang(r).T(v.Title)),
		Nav:       "policy",
		Live:      true,
		PolicyTab: v,
		Notice:    notice,
		Error:     errMsg,
	})
}

func (s *Server) handlePolicyTab(w http.ResponseWriter, r *http.Request) {
	l := s.lang(r)
	tab := r.PathValue("tab")
	if !validTab(tab) {
		s.notFound(w, r)
		return
	}
	c := s.needClient(w, r)
	if c == nil {
		return
	}
	st, err := s.loadPolicyState(r, c)
	if err != nil {
		s.renderPolicyTab(w, r, policyTabView{Tab: tab, Title: tabTitles[tab], Intro: tabIntros[tab]}, "", explain(l, err))
		return
	}
	v, d := s.tabView(tab, st, l)
	if tab == "diagram" && d != nil {
		v.Diagram = newDiagram(l, d.Policy(), st, r.URL.Query().Get("focus"), v.CanEdit)
	}
	if edit := r.URL.Query().Get("edit"); edit != "" {
		v.openForm(edit, d)
		v.prefill(r.URL.Query())
	}
	s.renderPolicyTab(w, r, v, noticeFrom(r), "")
}

// --- changes ---

// formFrom reads the posted form, for applying and for showing it again.
func formFrom(r *http.Request) tabForm {
	f := tabForm{
		Open:   true,
		Old:    r.PostFormValue("old"),
		Name:   strings.TrimSpace(r.PostFormValue("name")),
		Addr:   strings.TrimSpace(r.PostFormValue("addr")),
		List:   r.PostFormValue("list"),
		Action: r.PostFormValue("action"),
		Proto:  strings.TrimSpace(r.PostFormValue("proto")),
		Period: strings.TrimSpace(r.PostFormValue("period")),
		Src:    r.PostFormValue("src"),
		Dst:    r.PostFormValue("dst"),
		Users:  r.PostFormValue("users"),
		IP:     r.PostFormValue("ip"),
		Via:    r.PostFormValue("via"),
		App:    r.PostFormValue("app"),
		Attrs:  r.PostFormValue("attrs"),
		Accept: r.PostFormValue("accept"),
		Deny:   r.PostFormValue("deny"),
	}
	if id := r.PostFormValue("machine"); headscale.ValidID(id) {
		f.Machine = id
	}
	if n := r.PostFormValue("rule"); n == "new" {
		f.New = true
	} else {
		f.Num, _ = strconv.Atoi(n)
	}
	if f.Old == "" && f.Num == 0 {
		f.New = true
	}
	return f
}

// lines splits a list field: one entry per line, blanks and repeats
// dropped.
func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !slices.Contains(out, l) {
			out = append(out, l)
		}
	}
	return out
}

// editError is a refused change: the message and the field it concerns.
type editError struct {
	field string
	msg   *i18n.Error
	// err, if set, is an error of package policy shown as a sentence.
	err error
}

func (e *editError) Error() string { return e.In(i18n.EN) }

func (e *editError) In(l i18n.Lang) string {
	if e.err != nil {
		return capital(l.Err(e.err)) + "."
	}
	return e.msg.In(l)
}

func refuse(field, format string, a ...any) error {
	return &editError{field: field, msg: i18n.Msg(format, a...)}
}

// refuseErr refuses a change that package policy refused.
func refuseErr(field string, err error) error { return &editError{field: field, err: err} }

var simpleName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// newTagName is what the Tag owners tab accepts: a subset of usableTag.
var newTagName = regexp.MustCompile(`^tag:[a-z][a-z0-9._-]*$`)

// prefixed adds prefix ("group:", "tag:") if missing and checks the rest;
// msg explains the rule.
func prefixed(field, prefix, name, msg string) (string, error) {
	if !strings.HasPrefix(name, prefix) {
		name = prefix + name
	}
	if !simpleName.MatchString(strings.TrimPrefix(name, prefix)) {
		return "", refuse(field, msg)
	}
	return name, nil
}

// needList refuses an empty list with msg.
func needList(field string, list []string, msg string) error {
	if len(list) == 0 {
		return refuse(field, msg)
	}
	return nil
}

// owners checks tag owners and auto-approvers: users, groups or tags.
func owners(field string, list []string) error {
	for _, s := range list {
		if !isUserRef(s) && !strings.HasPrefix(s, "group:") && !strings.HasPrefix(s, "tag:") {
			return refuse(field, "%s cannot be used here: only users (name@), groups (group:…) and tags (tag:…).", s)
		}
	}
	return nil
}

var portsPattern = regexp.MustCompile(`^(\*|[0-9]{1,5}(-[0-9]{1,5})?(,[0-9]{1,5}(-[0-9]{1,5})?)*)$`)

var protocols = []string{"tcp", "udp", "icmp", "ipv6-icmp", "sctp", "gre", "esp", "ah", "igmp"}

// namedMsgs describe changes to groups, tags and hosts: added, renamed,
// changed, deleted.
var namedMsgs = map[string][4]string{
	"group": {i18n.M("Added group %s"), i18n.M("Renamed group %s to %s"), i18n.M("Changed group %s"), i18n.M("Deleted group %s")},
	"tag":   {i18n.M("Added tag %s"), i18n.M("Renamed tag %s to %s"), i18n.M("Changed tag %s"), i18n.M("Deleted tag %s")},
	"host":  {i18n.M("Added host %s"), i18n.M("Renamed host %s to %s"), i18n.M("Changed host %s"), i18n.M("Deleted host %s")},
}

// ruleMsgs describe deleting and moving rules: deleted, moved up, moved down.
var ruleMsgs = map[string][3]string{
	"rules": {i18n.M("Deleted rule %d"), i18n.M("Moved rule %d up"), i18n.M("Moved rule %d down")},
	"ssh":   {i18n.M("Deleted SSH rule %d"), i18n.M("Moved SSH rule %d up"), i18n.M("Moved SSH rule %d down")},
}

// applyEdit changes d as the form asks and describes the change.
func applyEdit(tab, op string, d *policy.Doc, f *tabForm, r *http.Request) (*i18n.Error, error) {
	switch tab + " " + op {
	case "groups save":
		name, err := prefixed("name", "group:", f.Name, i18n.M("Group names are group: followed by letters, digits, dots, dashes or underscores."))
		if err != nil {
			return nil, err
		}
		f.Name = name
		members := lines(f.List)
		for _, m := range members {
			if !isUserRef(m) {
				return nil, refuse("list", "Group members are users, written name@: %s is not one (headscale does not allow groups in groups).", m)
			}
		}
		if err := d.SetGroup(f.Old, name, members); err != nil {
			return nil, refuseErr("name", err)
		}
		return describeNamed("group", f.Old, name), nil
	case "groups delete":
		return deleteNamed(d, r.PostFormValue("name"), "group", d.DeleteGroup)
	case "tags save":
		tag := "tag:" + strings.TrimPrefix(f.Name, "tag:")
		// A tag from the policy text may keep its name when its owners change.
		if tag != f.Old && !newTagName.MatchString(tag) {
			return nil, refuse("name", "Tag names are tag: followed by a lowercase letter, then lowercase letters, digits, dots, dashes or underscores.")
		}
		f.Name = tag
		list := lines(f.List)
		if err := needList("list", list, i18n.M("Enter at least one owner, one per line.")); err != nil {
			return nil, err
		}
		if err := owners("list", list); err != nil {
			return nil, err
		}
		if err := d.SetTagOwner(f.Old, tag, list); err != nil {
			return nil, refuseErr("name", err)
		}
		return describeNamed("tag", f.Old, tag), nil
	case "tags delete":
		return deleteNamed(d, r.PostFormValue("name"), "tag", d.DeleteTagOwner)
	case "hosts save":
		if !simpleName.MatchString(f.Name) || slices.Contains([]string{"group", "tag", "autogroup"}, f.Name) {
			return nil, refuse("name", "Host names are letters, digits, dots, dashes or underscores, for example nas.")
		}
		if _, err := netip.ParsePrefix(f.Addr); err != nil {
			if _, err := netip.ParseAddr(f.Addr); err != nil {
				return nil, refuse("addr", "%q is not an IP address or network, for example 192.168.1.10 or 192.168.1.0/24.", f.Addr)
			}
		}
		if err := d.SetHost(f.Old, f.Name, f.Addr); err != nil {
			return nil, refuseErr("name", err)
		}
		return describeNamed("host", f.Old, f.Name), nil
	case "hosts delete":
		return deleteNamed(d, r.PostFormValue("name"), "host", d.DeleteHost)
	case "approvers save":
		p, err := netip.ParsePrefix(f.Name)
		if err != nil {
			return nil, refuse("name", "%q is not a network, for example 192.168.1.0/24.", f.Name)
		}
		if p.Masked() != p {
			return nil, refuse("name", "%s is not the start of a network: use %s.", p, p.Masked())
		}
		f.Name = p.String()
		list := lines(f.List)
		if err := needList("list", list, i18n.M("Enter at least one approver, one per line.")); err != nil {
			return nil, err
		}
		if err := owners("list", list); err != nil {
			return nil, err
		}
		if err := d.SetRoute(f.Old, f.Name, list); err != nil {
			return nil, refuseErr("name", err)
		}
		if f.Old == "" {
			return i18n.Msg("Added auto-approval for %s", f.Name), nil
		}
		return i18n.Msg("Changed auto-approval for %s", f.Name), nil
	case "approvers delete":
		prefix := r.PostFormValue("name")
		if err := d.DeleteRoute(prefix); err != nil {
			return nil, refuseErr("", err)
		}
		return i18n.Msg("Removed auto-approval for %s", prefix), nil
	case "approvers exit":
		list := lines(r.PostFormValue("exit"))
		if err := owners("exit", list); err != nil {
			return nil, err
		}
		if err := d.SetExitNode(list); err != nil {
			return nil, refuseErr("exit", err)
		}
		return i18n.Msg("Changed who may offer exit nodes without approval"), nil
	case "rules save":
		if f.Proto != "" && !slices.Contains(protocols, f.Proto) {
			if n, err := strconv.Atoi(f.Proto); err != nil || n < 0 || n > 255 {
				return nil, refuse("proto", "Protocol: leave empty for all, or use %s or a protocol number.", strings.Join(protocols, ", "))
			}
		}
		src, dst := lines(f.Src), lines(f.Dst)
		if err := needList("src", src, i18n.M("Enter at least one source, one per line.")); err != nil {
			return nil, err
		}
		if err := needList("dst", dst, i18n.M("Enter at least one destination, one per line.")); err != nil {
			return nil, err
		}
		for _, s := range dst {
			_, ports, ok := splitDst(s)
			if !ok || !portsPattern.MatchString(ports) {
				return nil, refuse("dst", "%s needs ports after a colon: :* for all, or for example :22 or :80,443.", s)
			}
		}
		i := f.Num - 1
		if f.New {
			i = -1
		}
		if err := d.SetACL(i, policy.ACL{Action: "accept", Proto: f.Proto, Src: src, Dst: dst}); err != nil {
			return nil, refuseErr("", err)
		}
		if f.New {
			return i18n.Msg("Added rule %d", len(d.Policy().ACLs)), nil
		}
		return i18n.Msg("Changed rule %d", f.Num), nil
	case "ssh save":
		if f.Action != "accept" && f.Action != "check" {
			return nil, refuse("action", "Choose whether to allow the login directly or after a check.")
		}
		if f.Action == "check" && f.Period != "" && f.Period != "always" {
			if _, err := time.ParseDuration(f.Period); err != nil {
				return nil, refuse("period", "Check period: a duration such as 12h or 30m, or always.")
			}
		}
		src, dst, users := lines(f.Src), lines(f.Dst), lines(f.Users)
		for _, c := range []struct {
			field string
			list  []string
			msg   string
		}{
			{"src", src, i18n.M("Enter at least one source, one per line.")},
			{"dst", dst, i18n.M("Enter at least one destination, one per line.")},
			{"users", users, i18n.M("Enter at least one login name, one per line.")},
		} {
			if err := needList(c.field, c.list, c.msg); err != nil {
				return nil, err
			}
		}
		i := f.Num - 1
		if f.New {
			i = -1
		}
		if err := d.SetSSH(i, policy.SSH{Action: f.Action, Src: src, Dst: dst, Users: users, CheckPeriod: f.Period}); err != nil {
			return nil, refuseErr("", err)
		}
		if f.New {
			return i18n.Msg("Added SSH rule %d", len(d.Policy().SSH)), nil
		}
		return i18n.Msg("Changed SSH rule %d", f.Num), nil
	case "grants save":
		return saveGrant(d, f)
	case "nodeattrs save":
		return saveNodeAttr(d, f)
	case "tests save":
		return saveTest(d, f)
	case "grants delete", "nodeattrs delete", "tests delete":
		return deleteExtra(tab, d, r)
	case "rules delete", "rules up", "rules down", "ssh delete", "ssh up", "ssh down":
		n, err := strconv.Atoi(r.PostFormValue("rule"))
		if err != nil || n < 1 {
			return nil, refuse("", "Unknown rule.")
		}
		del, move := d.DeleteACL, d.MoveACL
		if tab == "ssh" {
			del, move = d.DeleteSSH, d.MoveSSH
		}
		msgs := ruleMsgs[tab]
		var msg string
		switch op {
		case "delete":
			err, msg = del(n-1), msgs[0]
		case "up":
			err, msg = move(n-1, true), msgs[1]
		default:
			err, msg = move(n-1, false), msgs[2]
		}
		if err != nil {
			return nil, refuseErr("", err)
		}
		return i18n.Msg(msg, n), nil
	}
	return nil, refuse("", "Unknown action.")
}

// capital upper-cases the first letter of s.
func capital(s string) string {
	if s == "" {
		return s
	}
	r, n := utf8.DecodeRuneInString(s)
	return string(unicode.ToUpper(r)) + s[n:]
}

func describeNamed(what, old, name string) *i18n.Error {
	m := namedMsgs[what]
	switch {
	case old == "":
		return i18n.Msg(m[0], name)
	case old != name:
		return i18n.Msg(m[1], old, name)
	}
	return i18n.Msg(m[2], name)
}

// deleteNamed removes a group, tag or host that nothing refers to any more.
func deleteNamed(d *policy.Doc, name, what string, del func(string) error) (*i18n.Error, error) {
	if err := del(name); err != nil {
		return nil, refuseErr("", err)
	}
	if n := d.Uses(name); n > 0 {
		if n == 1 {
			return nil, refuse("", "%s is still used in 1 place of the policy. Remove it there first.", name)
		}
		return nil, refuse("", "%s is still used in %d places of the policy. Remove it there first.", name, n)
	}
	return i18n.Msg(namedMsgs[what][3], name), nil
}

// changeTexts translates the draft's change descriptions.
func changeTexts(l i18n.Lang, changes []*i18n.Error) []string {
	out := make([]string, len(changes))
	for i, c := range changes {
		out[i] = c.In(l)
	}
	return out
}

func (s *Server) handlePolicyTabAction(w http.ResponseWriter, r *http.Request) {
	l := s.lang(r)
	tab := r.PathValue("tab")
	if !validTab(tab) || tab == "diagram" { // the diagram only shows
		s.notFound(w, r)
		return
	}
	c := s.needClient(w, r)
	if c == nil {
		return
	}
	readForm(w, r)
	// One change at a time, so two windows cannot lose each other's.
	s.draftMu.Lock()
	defer s.draftMu.Unlock()
	st, err := s.loadPolicyState(r, c)
	if err != nil {
		msg := explain(l, err)
		if !s.keepPage(w, r, msg) {
			s.renderPolicyTab(w, r, policyTabView{Tab: tab, Title: tabTitles[tab], Intro: tabIntros[tab]}, "", msg)
		}
		return
	}
	v, d := s.tabView(tab, st, l)
	op := r.PostFormValue("op")
	f := formFrom(r)
	if op == "save" {
		v.Form = f
	}
	if op == "exit" {
		v.ExitList = r.PostFormValue("exit")
	}
	switch {
	case v.FileMode:
		s.renderPolicyTab(w, r, v, "", explainPolicy(l, errFileMode))
		return
	case d == nil:
		s.renderPolicyTab(w, r, v, "", v.ParseError)
		return
	case r.PostFormValue("rev") != v.Rev:
		s.renderPolicyTab(w, r, v, "", i18n.M("The policy changed in the meantime (in another window or on the server). The page now shows the current state: check it and make your change again."))
		return
	}
	desc, err := applyEdit(tab, op, d, &v.Form, r)
	if err != nil {
		if ee, ok := err.(*editError); ok {
			v.Form.Field = ee.field
		}
		s.renderPolicyTab(w, r, v, "", l.Err(err))
		return
	}
	next := d.String()
	if next == st.text {
		redirectDone(w, r, "/policy/"+tab, "nothing")
		return
	}
	ctx, cancel := actionCtx(r)
	defer cancel()
	if err := c.CheckPolicy(ctx, next); err != nil {
		s.renderPolicyTab(w, r, v, "", explainPolicy(l, err))
		return
	}
	if st.draft == nil {
		st.draft = s.newDraft(st)
	}
	if tab == "tags" && op == "save" && f.Machine != "" {
		st.draft.machine = f.Machine
	}
	redirectDone(w, r, "/policy/"+tab, s.addToDraft(st, next, desc))
}

// newDraft is an empty draft based on the server's version in st.
func (s *Server) newDraft(st policyState) *policyDraft {
	return &policyDraft{server: s.configuredServer().String(), base: st.base, baseText: st.cur.Text}
}

// addToDraft records a checked change, next being the whole new text, and
// returns the notice: "draft", or "draft-undone" when the draft is back to
// the saved policy. Callers hold draftMu.
func (s *Server) addToDraft(st policyState, next string, desc *i18n.Error) string {
	draft := st.draft
	if draft == nil {
		draft = s.newDraft(st)
	}
	draft.text = next
	draft.changes = append(draft.changes, desc)
	done := "draft"
	if st.exists && next == st.cur.Text && draft.base == st.base {
		draft, done = nil, "draft-undone"
	}
	s.setDraft(draft)
	return done
}

// renameUserInPolicy adds a change to the draft that renames the user
// reference old to name everywhere in the policy. It returns false when
// the policy does not name old (or there is no policy).
func (s *Server) renameUserInPolicy(r *http.Request, c *headscale.Client, old, name string) (bool, error) {
	s.draftMu.Lock()
	defer s.draftMu.Unlock()
	st, err := s.loadPolicyState(r, c)
	if err != nil {
		return false, err
	}
	if !st.exists {
		return false, nil
	}
	if st.fileMode() {
		return false, errFileMode
	}
	d, err := policy.Parse(st.text)
	if err != nil {
		return false, err
	}
	if d.RenameUser(old, name) == 0 {
		return false, nil
	}
	next := d.String()
	ctx, cancel := actionCtx(r)
	defer cancel()
	if err := c.CheckPolicy(ctx, next); err != nil {
		return false, err
	}
	s.addToDraft(st, next, i18n.Msg("Renamed user %s to %s", old, name))
	return true, nil
}

// handleDraft discards the draft.
func (s *Server) handleDraft(w http.ResponseWriter, r *http.Request) {
	if s.needClient(w, r) == nil {
		return
	}
	readForm(w, r)
	back := r.PostFormValue("back")
	if !validTab(back) && back != "text" {
		back = "rules"
	}
	path := "/policy/" + back
	if back == "text" {
		path = "/policy"
	}
	if r.PostFormValue("op") != "discard" {
		redirectDone(w, r, path, "nothing")
		return
	}
	s.draftMu.Lock()
	s.setDraft(nil)
	s.draftMu.Unlock()
	redirectDone(w, r, path, "draft-discarded")
}
