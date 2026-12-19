package server

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/nanosonde/hsadmin/internal/i18n"
	"github.com/nanosonde/hsadmin/internal/policy"
)

// The Diagram tab: rules, grants and SSH rules as a picture, sources on the
// left, destinations on the right. It is drawn here as SVG, whose position
// attributes the Content-Security-Policy allows (inline styles it does not),
// so it needs no script. "?focus=<name>" narrows it to one name.

// diagramView is what the Diagram tab shows.
type diagramView struct {
	// Focus is the chosen name, "" for the whole policy.
	Focus   string
	Choices []focusChoices
	Parts   []diagramPart
	// SSH: a part has SSH rules (their lines are explained).
	SSH bool
}

// focusChoices are the names of one kind that can be chosen.
type focusChoices struct {
	Label string
	Names []string
}

// diagramPart is one picture: the whole policy, or one direction from or to
// the chosen name.
type diagramPart struct {
	Title string // "" for the whole policy
	Empty string // shown when there are no rules
	W, H  int
	Rules []diagramRule
	Names []diagramName
}

// ViewBox is the svg attribute.
func (p diagramPart) ViewBox() string { return fmt.Sprintf("0 0 %d %d", p.W, p.H) }

// diagramName is a source or destination.
type diagramName struct {
	X, Y, W, H   int
	TextX, TextY int
	SubY         int
	Name         string // in full
	Text, Sub    string // cut to fit
	Title        string // hover text
	Kind         string
	Unknown      bool
}

// diagramRule is a rule, grant or SSH rule with its lines.
type diagramRule struct {
	X, Y, W, H   int
	TextX, TextY int
	Kind         string // rules, grants, ssh
	Text, Title  string
	Href         string
	Rows         []diagramRow
	Lines        []string // path data
}

// diagramRow is a line of text in a rule's box; the lines to its
// destinations start there.
type diagramRow struct {
	Y    int
	Text string
	dst  []string
}

// flow is a rule of any kind before it is drawn.
type flow struct {
	kind    string
	num     int
	comment string
	src     []string
	rows    []diagramRow
}

// Sizes in SVG units. The text widths assume fonts at most as wide as usual
// monospace ones (0.6 em).
const (
	diaNameW   = 290
	diaRuleX   = 415
	diaRuleW   = 330
	diaDstX    = 870
	diaW       = diaDstX + diaNameW + 2*diaMargin
	diaMargin  = 2 // room for the boxes' borders
	diaNameH   = 42
	diaNameGap = 10
	diaRuleGap = 14
	diaHeadH   = 28
	diaRowH    = 18
	diaPad     = 12
	diaNameLen = 34
	diaSubLen  = 38
	diaRuleLen = 38
)

func cut(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// diagramNames knows what the names in a policy stand for.
type diagramNames struct {
	groups map[string][]string
	hosts  map[string]string
	// alias maps a user's e-mail name to "name@": a policy may use either.
	alias    map[string]string
	known    map[string]bool
	machines map[string]int // by "name@" (untagged machines) or tag
}

func newDiagramNames(p policy.Policy, st policyState) diagramNames {
	n := diagramNames{groups: map[string][]string{}, hosts: map[string]string{}, alias: map[string]string{}, known: knownUsers(st.users), machines: map[string]int{}}
	for _, g := range p.Groups {
		n.groups[g.Name] = g.Members
	}
	for _, h := range p.Hosts {
		n.hosts[h.Name] = h.Addr
	}
	for _, u := range st.users {
		if u.Email != "" {
			n.alias[u.Email] = userRef(u.Name)
		}
	}
	for _, m := range st.snap.Nodes {
		if len(m.Tags()) == 0 && m.User().Name != "" {
			n.machines[userRef(m.User().Name)]++
		}
		for _, t := range m.Tags() {
			n.machines[t]++
		}
	}
	return n
}

func (n diagramNames) canon(user string) string {
	if a, ok := n.alias[user]; ok {
		return a
	}
	return user
}

// prefix is the network a host name or address stands for.
func (n diagramNames) prefix(name string) (netip.Prefix, bool) {
	if a, ok := n.hosts[name]; ok {
		name = a
	}
	if p, err := netip.ParsePrefix(name); err == nil {
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(name); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

// covers reports whether entry, as written in a rule, applies to all of
// name: directly, through a group or autogroup, or as part of a network.
// autogroup:self depends on the rule's sources; see focusFlows.
func (n diagramNames) covers(entry, name string) bool {
	if entry == name || entry == "*" || entry == "autogroup:danger-all" {
		return true
	}
	switch entryKind(name) {
	case "user":
		name = n.canon(name)
		return entry == "autogroup:member" || n.canon(entry) == name ||
			slices.ContainsFunc(n.groups[entry], func(m string) bool { return n.canon(m) == name })
	case "group":
		return entry == "autogroup:member"
	case "tag":
		return entry == "autogroup:tagged"
	case "ip", "host":
		if k := entryKind(entry); k != "ip" && k != "host" {
			return false
		}
		outer, ok1 := n.prefix(entry)
		inner, ok2 := n.prefix(name)
		return ok1 && ok2 && outer.Bits() <= inner.Bits() && outer.Contains(inner.Addr())
	}
	return false
}

// sub describes a name in a few words.
func (n diagramNames) sub(l i18n.Lang, name string, dst bool) string {
	switch entryKind(name) {
	case "any":
		if dst {
			return l.T("everything")
		}
		return l.T("everyone")
	case "user":
		if !n.known[name] {
			return l.T("Not a user on this server")
		}
		c := n.machines[n.canon(name)]
		return l.N(c, "%d machine", "%d machines")
	case "tag":
		c := n.machines[name]
		return l.N(c, "%d machine", "%d machines")
	case "group":
		if len(n.groups[name]) == 0 {
			return l.T("no members")
		}
		return strings.Join(n.groups[name], ", ")
	case "auto":
		return l.T(autogroupHelp[name])
	}
	return n.hosts[name]
}

func portsText(l i18n.Lang, ports []string) string {
	switch {
	case slices.Contains(ports, "*"):
		return l.T("all ports")
	case len(ports) == 1 && !strings.ContainsAny(ports[0], ",-"):
		return l.T("port %s", ports[0])
	}
	return l.T("ports %s", strings.Join(ports, ", "))
}

// policyFlows reads the policy's rules, grants and SSH rules.
func policyFlows(l i18n.Lang, p policy.Policy) []flow {
	var out []flow
	for i, a := range p.ACLs {
		f := flow{kind: "rules", num: i + 1, comment: a.Comment, src: a.Src}
		// One row for all destinations with the same ports.
		byPorts := map[string]int{}
		for _, d := range a.Dst {
			target, ports, _ := splitDst(d)
			j, ok := byPorts[ports]
			if !ok {
				j = len(f.rows)
				byPorts[ports] = j
				text := portsText(l, []string{ports})
				if a.Proto != "" {
					text = a.Proto + ", " + text
				}
				f.rows = append(f.rows, diagramRow{Text: text})
			}
			f.rows[j].dst = append(f.rows[j].dst, target)
		}
		out = append(out, f)
	}
	for i, g := range p.Grants {
		f := flow{kind: "grants", num: i + 1, comment: g.Comment, src: g.Src}
		if len(g.IP) > 0 {
			f.rows = append(f.rows, diagramRow{Text: portsText(l, g.IP)})
		}
		if len(g.Caps) > 0 {
			f.rows = append(f.rows, diagramRow{Text: l.T("app: %s", strings.Join(g.Caps, ", "))})
		}
		if len(f.rows) == 0 {
			f.rows = []diagramRow{{}}
		}
		f.rows[0].dst = g.Dst
		if len(g.Via) > 0 {
			f.rows = append(f.rows, diagramRow{Text: l.T("through") + " " + strings.Join(g.Via, ", ")})
		}
		out = append(out, f)
	}
	for i, a := range p.SSH {
		f := flow{kind: "ssh", num: i + 1, comment: a.Comment, src: a.Src}
		f.rows = []diagramRow{{Text: l.T("login as %s", strings.Join(a.Users, ", ")), dst: a.Dst}}
		if a.Action == "check" {
			f.rows = append(f.rows, diagramRow{Text: l.T("asks to sign in again")})
		}
		out = append(out, f)
	}
	return out
}

func keepOnly(list []string, keep func(string) bool) []string {
	var out []string
	for _, s := range list {
		if keep(s) {
			out = append(out, s)
		}
	}
	return out
}

// focusFlows returns the rules that apply to name as a source (to false) or
// as a destination (to true), with only the entries on that side that do.
func (n diagramNames) focusFlows(all []flow, name string, to bool) []flow {
	covers := func(s string) bool { return n.covers(s, name) }
	var out []flow
	for _, f := range all {
		src := keepOnly(f.src, covers)
		if !to {
			if len(src) > 0 {
				f.src = src
				out = append(out, f)
			}
			continue
		}
		// autogroup:self means each source's own machines, so it applies to a
		// user or group that is a source too.
		k := entryKind(name)
		self := len(src) > 0 && (k == "user" || k == "group")
		onlySelf := true
		var rows []diagramRow
		hit := false
		for _, r := range f.rows {
			had := len(r.dst) > 0
			r.dst = keepOnly(r.dst, func(d string) bool {
				if d == "autogroup:self" && name != d {
					return self
				}
				if covers(d) {
					onlySelf = false
					return true
				}
				return false
			})
			if had && len(r.dst) == 0 {
				continue
			}
			hit = hit || len(r.dst) > 0
			rows = append(rows, r)
		}
		if !hit {
			continue
		}
		if onlySelf {
			f.src = src
		}
		f.rows = rows
		out = append(out, f)
	}
	return out
}

// place stacks boxes of height h at the heights they want (their centres),
// in that order and without overlap, within total. It returns their tops.
func place(want []int, h, gap, total int) []int {
	order := make([]int, len(want))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return want[a] - want[b] })
	top := make([]int, len(want))
	next := 0
	for _, i := range order {
		top[i] = max(want[i]-h/2, next)
		next = top[i] + h + gap
	}
	limit := total
	for _, i := range slices.Backward(order) {
		top[i] = min(top[i], limit-h)
		limit = top[i] - gap
	}
	return top
}

// diagramColumn collects the names of one side and the heights of the lines
// that end there.
type diagramColumn struct {
	names []string
	index map[string]int
	ends  [][]int
}

func (c *diagramColumn) add(name string) int {
	if i, ok := c.index[name]; ok {
		return i
	}
	if c.index == nil {
		c.index = map[string]int{}
	}
	c.index[name] = len(c.names)
	c.names = append(c.names, name)
	c.ends = append(c.ends, nil)
	return len(c.names) - 1
}

func (c *diagramColumn) height() int {
	return max(0, len(c.names)*(diaNameH+diaNameGap)-diaNameGap)
}

func (c *diagramColumn) tops(total int) []int {
	want := make([]int, len(c.names))
	for i, ys := range c.ends {
		for _, y := range ys {
			want[i] += y
		}
		want[i] /= max(1, len(ys))
	}
	return place(want, diaNameH, diaNameGap, total)
}

func ruleTitle(l i18n.Lang, kind string, num int) string {
	switch kind {
	case "grants":
		return l.T("Grant %d", num)
	case "ssh":
		return l.T("SSH rule %d", num)
	}
	return l.T("Rule %d", num)
}

// draw lays out the flows.
func (n diagramNames) draw(l i18n.Lang, flows []flow, canEdit bool) diagramPart {
	p := diagramPart{W: diaW}
	var src, dst diagramColumn
	height := -diaRuleGap
	for _, f := range flows {
		height += diaHeadH + len(f.rows)*diaRowH + 6 + diaRuleGap
		for _, s := range f.src {
			src.add(s)
		}
		for _, r := range f.rows {
			for _, d := range r.dst {
				dst.add(d)
			}
		}
	}
	total := max(height, src.height(), dst.height())
	p.H = total + 2*diaMargin

	y := (total - height) / 2
	for _, f := range flows {
		title := ruleTitle(l, f.kind, f.num)
		full := title
		if f.comment != "" {
			full += " · " + f.comment
		}
		r := diagramRule{
			X: diaMargin + diaRuleX, Y: diaMargin + y, W: diaRuleW, H: diaHeadH + len(f.rows)*diaRowH + 6,
			TextX: diaMargin + diaRuleX + diaPad, TextY: diaMargin + y + 20,
			Kind: f.kind, Text: cut(full, diaRuleLen), Title: full,
			Href: fmt.Sprintf("/policy/%s#rule-%d", f.kind, f.num),
		}
		if canEdit {
			r.Href = fmt.Sprintf("/policy/%s?edit=%d#edit", f.kind, f.num)
		}
		for _, s := range f.src {
			i := src.index[s]
			src.ends[i] = append(src.ends[i], y+diaHeadH/2)
		}
		for i, row := range f.rows {
			mid := y + diaHeadH + i*diaRowH + diaRowH/2
			for _, d := range row.dst {
				j := dst.index[d]
				dst.ends[j] = append(dst.ends[j], mid)
			}
			r.Title += "\n" + row.Text
			row.Y, row.Text = diaMargin+mid+4, cut(row.Text, diaRuleLen)
			r.Rows = append(r.Rows, row)
		}
		p.Rules = append(p.Rules, r)
		y += r.H + diaRuleGap
	}

	srcTop, dstTop := src.tops(total), dst.tops(total)
	line := func(x1, y1, x2, y2 int) string {
		m := (x1 + x2) / 2
		return fmt.Sprintf("M%d %dC%d %d %d %d %d %d", x1, y1, m, y1, m, y2, x2, y2)
	}
	for i, f := range flows {
		r := &p.Rules[i]
		for _, s := range f.src {
			r.Lines = append(r.Lines, line(diaMargin+diaNameW, diaMargin+srcTop[src.index[s]]+diaNameH/2, r.X, r.Y+diaHeadH/2))
		}
		for _, row := range r.Rows {
			for _, d := range row.dst {
				r.Lines = append(r.Lines, line(r.X+r.W, row.Y-4, diaMargin+diaDstX, diaMargin+dstTop[dst.index[d]]+diaNameH/2))
			}
		}
	}
	names := func(c diagramColumn, tops []int, x int, isDst bool) {
		for i, name := range c.names {
			sub := n.sub(l, name, isDst)
			b := diagramName{
				X: diaMargin + x, Y: diaMargin + tops[i], W: diaNameW, H: diaNameH,
				TextX: diaMargin + x + diaPad, TextY: diaMargin + tops[i] + 18, SubY: diaMargin + tops[i] + 33,
				Name: name, Text: cut(name, diaNameLen), Sub: cut(sub, diaSubLen), Title: name,
				Kind: entryKind(name),
			}
			if sub == "" {
				b.TextY += 7
			} else {
				b.Title += "\n" + sub
			}
			b.Unknown = b.Kind == "user" && !n.known[name]
			p.Names = append(p.Names, b)
		}
	}
	names(src, srcTop, 0, false)
	names(dst, dstTop, diaDstX, true)
	return p
}

// newDiagram builds the Diagram tab; focus is a name from the policy or the
// server, anything else shows the whole policy.
func newDiagram(l i18n.Lang, p policy.Policy, st policyState, focus string, canEdit bool) diagramView {
	n := newDiagramNames(p, st)
	flows := policyFlows(l, p)
	var v diagramView

	byKind := map[string][]string{}
	offer := func(name string) {
		if name == "" || name == "*" {
			return
		}
		k := entryKind(name)
		if k == "ip" {
			k = "auto"
		}
		if !slices.Contains(byKind[k], name) {
			byKind[k] = append(byKind[k], name)
		}
	}
	for _, u := range st.users {
		offer(userRef(u.Name))
	}
	for _, g := range p.Groups {
		offer(g.Name)
	}
	for _, t := range p.TagOwners {
		offer(t.Tag)
	}
	for _, h := range p.Hosts {
		offer(h.Name)
	}
	for _, f := range flows {
		for _, s := range f.src {
			offer(s)
		}
		for _, r := range f.rows {
			for _, d := range r.dst {
				offer(d)
			}
		}
	}
	for _, k := range []struct{ kind, label string }{
		{"user", i18n.M("Users")}, {"group", i18n.M("Groups")}, {"tag", i18n.M("Tags")},
		{"host", i18n.M("Hosts")}, {"auto", i18n.M("Autogroups and addresses")},
	} {
		if names := byKind[k.kind]; len(names) > 0 {
			slices.Sort(names)
			v.Choices = append(v.Choices, focusChoices{l.T(k.label), names})
			if slices.Contains(names, focus) {
				v.Focus = focus
			}
		}
	}

	add := func(title, empty string, flows []flow) {
		part := n.draw(l, flows, canEdit)
		part.Title, part.Empty = title, empty
		v.Parts = append(v.Parts, part)
		v.SSH = v.SSH || slices.ContainsFunc(flows, func(f flow) bool { return f.kind == "ssh" })
	}
	if v.Focus == "" {
		add("", l.T("No rules."), flows)
		return v
	}
	add(l.T("What %s can reach", v.Focus), l.T("No rule has %s as a source, directly or through a group or network.", v.Focus), n.focusFlows(flows, v.Focus, false))
	add(l.T("Who can reach %s", v.Focus), l.T("No rule has %s as a destination, directly or through a group or network.", v.Focus), n.focusFlows(flows, v.Focus, true))
	return v
}
