package server

import (
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/nanosonde/hsadmin/internal/i18n"
	"github.com/nanosonde/hsadmin/internal/policy"
)

// The Grants, Node attributes and Tests tabs of the structured editor.

// autogroupHelp explains headscale's autogroups on hover.
var autogroupHelp = map[string]string{
	"autogroup:member":     i18n.M("All machines that belong to a user, that is, all without tags."),
	"autogroup:tagged":     i18n.M("All machines with at least one tag."),
	"autogroup:self":       i18n.M("The user's own machines: each user reaches only their own, without the tagged ones."),
	"autogroup:internet":   i18n.M("The internet, reached through an exit node."),
	"autogroup:nonroot":    i18n.M("Any local user on the machine except root."),
	"autogroup:danger-all": i18n.M("Every address, also outside your tailnet. Use with care."),
}

// entryHelp is the hover text for a name in the policy, "" if there is
// none. The name may carry ports ("autogroup:self:*").
func entryHelp(name string) string {
	if t, _, ok := splitDst(name); ok {
		name = t
	}
	return autogroupHelp[name]
}

// extraRows adds the rows of the Grants, Node attributes and Tests tabs.
func (v *policyTabView) extraRows(p policy.Policy, known map[string]bool) {
	switch v.Tab {
	case "grants":
		for i, g := range p.Grants {
			v.Rules = append(v.Rules, ruleRow{Num: i + 1, Src: entries(g.Src, known, false), Dst: entries(g.Dst, known, false), Via: entries(g.Via, known, false), IP: g.IP, Caps: g.Caps, Other: g.Other, Comment: g.Comment})
		}
	case "nodeattrs":
		for i, a := range p.NodeAttrs {
			v.Rules = append(v.Rules, ruleRow{Num: i + 1, Src: entries(a.Target, known, false), Attrs: a.Attrs, Other: a.Other, Comment: a.Comment})
		}
	case "tests":
		for i, t := range p.Tests {
			var src []string
			if t.Src != "" {
				src = []string{t.Src}
			}
			v.Rules = append(v.Rules, ruleRow{Num: i + 1, Proto: t.Proto, Src: entries(src, known, false), Accept: entries(t.Accept, known, true), Deny: entries(t.Deny, known, true), Other: t.Other, Comment: t.Comment})
		}
	}
}

// openExtra fills f from entry n (1-based) of the tab; ok is false if there
// is none.
func openExtra(tab string, n int, p policy.Policy, f *tabForm) (ok bool) {
	f.Num = n
	i := n - 1
	join := func(list []string) string { return strings.Join(list, "\n") }
	switch {
	case i < 0:
		return false
	case tab == "grants" && i < len(p.Grants):
		g := p.Grants[i]
		f.Src, f.Dst, f.IP, f.Via, f.App = join(g.Src), join(g.Dst), join(g.IP), join(g.Via), g.App
	case tab == "nodeattrs" && i < len(p.NodeAttrs):
		a := p.NodeAttrs[i]
		f.Src, f.Attrs = join(a.Target), join(a.Attrs)
	case tab == "tests" && i < len(p.Tests):
		t := p.Tests[i]
		f.Src, f.Proto, f.Accept, f.Deny = t.Src, t.Proto, join(t.Accept), join(t.Deny)
	default:
		return false
	}
	return true
}

// ipSpec reports whether headscale takes s in a grant's "ip": ports as in a
// rule, alone or after a protocol.
func ipSpec(s string) bool {
	proto, ports, ok := strings.Cut(s, ":")
	if !ok {
		return portsPattern.MatchString(s)
	}
	if !slices.Contains(protocols, proto) {
		if n, err := strconv.Atoi(proto); err != nil || n < 0 || n > 255 {
			return false
		}
	}
	return portsPattern.MatchString(ports)
}

// hasPorts reports whether s is a rule destination with ports rather than a
// name or address (IPv6 addresses hold colons too).
func hasPorts(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return false
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return false
	}
	_, _, ok := splitDst(s)
	return ok
}

// index is the position SetGrant and its like expect: -1 for a new entry.
func (f *tabForm) index() int {
	if f.New {
		return -1
	}
	return f.Num - 1
}

func saveGrant(d *policy.Doc, f *tabForm) (*i18n.Error, error) {
	g := policy.Grant{Src: lines(f.Src), Dst: lines(f.Dst), IP: lines(f.IP), Via: lines(f.Via), App: strings.ReplaceAll(f.App, "\r\n", "\n")}
	if err := needList("src", g.Src, i18n.M("Enter at least one source, one per line.")); err != nil {
		return nil, err
	}
	if err := needList("dst", g.Dst, i18n.M("Enter at least one destination, one per line.")); err != nil {
		return nil, err
	}
	for _, s := range g.Dst {
		if hasPorts(s) {
			return nil, refuse("dst", "%s: in a grant, ports go into their own field, not after the destination.", s)
		}
	}
	for _, s := range g.IP {
		if !ipSpec(s) {
			return nil, refuse("ip", "%s is not a port: use * for all, or for example 443, 80-90, tcp:443 or icmp:*.", s)
		}
	}
	for _, s := range g.Via {
		if !strings.HasPrefix(s, "tag:") {
			return nil, refuse("via", "%s cannot be used here: routers are named by their tag (tag:…).", s)
		}
	}
	if strings.TrimSpace(g.App) != "" {
		if _, err := policy.ParseApp(g.App); err != nil {
			return nil, refuseErr("app", err)
		}
	} else if len(g.IP) == 0 {
		return nil, refuse("ip", "Enter ports, app capabilities or both: a grant without either allows nothing.")
	}
	if err := d.SetGrant(f.index(), g); err != nil {
		return nil, refuseErr("", err)
	}
	if f.New {
		return i18n.Msg("Added grant %d", len(d.Policy().Grants)), nil
	}
	return i18n.Msg("Changed grant %d", f.Num), nil
}

func saveNodeAttr(d *policy.Doc, f *tabForm) (*i18n.Error, error) {
	a := policy.NodeAttr{Target: lines(f.Src), Attrs: lines(f.Attrs)}
	if err := needList("src", a.Target, i18n.M("Enter at least one target, one per line.")); err != nil {
		return nil, err
	}
	if err := needList("attrs", a.Attrs, i18n.M("Enter at least one attribute, one per line.")); err != nil {
		return nil, err
	}
	if err := d.SetNodeAttr(f.index(), a); err != nil {
		return nil, refuseErr("", err)
	}
	if f.New {
		return i18n.Msg("Added node attributes %d", len(d.Policy().NodeAttrs)), nil
	}
	return i18n.Msg("Changed node attributes %d", f.Num), nil
}

// testProtocols are those headscale can test, by name and number.
var testProtocols = []string{"tcp", "udp", "sctp", "6", "17", "132"}

func saveTest(d *policy.Doc, f *tabForm) (*i18n.Error, error) {
	t := policy.Test{Src: strings.TrimSpace(f.Src), Proto: f.Proto, Accept: lines(f.Accept), Deny: lines(f.Deny)}
	if t.Src == "" || strings.ContainsAny(t.Src, " \n") {
		return nil, refuse("src", "Enter one source: a user, group, tag, host or address.")
	}
	if t.Proto != "" && !slices.Contains(testProtocols, strings.ToLower(t.Proto)) {
		return nil, refuse("proto", "Protocol: leave empty for TCP or UDP, or use tcp, udp or sctp.")
	}
	if len(t.Accept)+len(t.Deny) == 0 {
		return nil, refuse("accept", "Enter at least one destination that must be reachable or blocked.")
	}
	for _, l := range []struct {
		field string
		list  []string
	}{{"accept", t.Accept}, {"deny", t.Deny}} {
		for _, s := range l.list {
			_, port, ok := splitDst(s)
			if n, err := strconv.Atoi(port); !ok || err != nil || n < 1 || n > 65535 {
				return nil, refuse(l.field, "%s needs exactly one port after a colon, for example :443.", s)
			}
		}
	}
	if err := d.SetTest(f.index(), t); err != nil {
		return nil, refuseErr("", err)
	}
	if f.New {
		return i18n.Msg("Added test %d", len(d.Policy().Tests)), nil
	}
	return i18n.Msg("Changed test %d", f.Num), nil
}

// deleteExtra deletes the entry the form names from one of the three tabs.
func deleteExtra(tab string, d *policy.Doc, r *http.Request) (*i18n.Error, error) {
	n, err := strconv.Atoi(r.PostFormValue("rule"))
	if err != nil || n < 1 {
		return nil, refuse("", "Unknown rule.")
	}
	var desc *i18n.Error
	switch tab {
	case "grants":
		err, desc = d.DeleteGrant(n-1), i18n.Msg("Deleted grant %d", n)
	case "nodeattrs":
		err, desc = d.DeleteNodeAttr(n-1), i18n.Msg("Deleted node attributes %d", n)
	default:
		err, desc = d.DeleteTest(n-1), i18n.Msg("Deleted test %d", n)
	}
	if err != nil {
		return nil, refuseErr("", err)
	}
	return desc, nil
}

// singleHost reports whether a hosts entry is one address: tests take no
// networks.
func singleHost(addr string) bool {
	if p, err := netip.ParsePrefix(addr); err == nil {
		return p.IsSingleIP()
	}
	_, err := netip.ParseAddr(addr)
	return err == nil
}
