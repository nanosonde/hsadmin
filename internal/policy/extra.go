package policy

import (
	"strings"

	"github.com/tailscale/hujson"

	"github.com/nanosonde/hsadmin/internal/i18n"
)

// Grant is one entry of "grants".
type Grant struct {
	Src []string
	Dst []string // without ports
	IP  []string // "*", "443", "tcp:80-90"
	Via []string // tags of the routers to use
	// App is the text of the "app" object (capability name to a list of
	// parameters), empty if there is none; Caps are its names.
	App     string
	Caps    []string
	Other   []string
	Comment string
}

// NodeAttr is one entry of "nodeAttrs".
type NodeAttr struct {
	Target  []string
	Attrs   []string
	Other   []string
	Comment string
}

// Test is one entry of "tests".
type Test struct {
	Src     string
	Proto   string
	Accept  []string
	Deny    []string
	Other   []string
	Comment string
}

const (
	keyGrants    = "grants"
	keyNodeAttrs = "nodeAttrs"
	keyTests     = "tests"
	keyApp       = "app"
)

func readStr(p *string) func(hujson.Value) bool {
	return func(v hujson.Value) (ok bool) { *p, ok = str(v); return ok }
}

func readStrs(p *[]string) func(hujson.Value) bool {
	return func(v hujson.Value) (ok bool) { *p, ok = strs(v); return ok }
}

// readFields passes o's fields to their readers and returns the names of
// those without one or with an unexpected value.
func readFields(o *hujson.Object, readers map[string]func(hujson.Value) bool) []string {
	var other []string
	for _, f := range o.Members {
		name, _ := str(f.Name)
		if read := readers[name]; read == nil || !read(f.Value) {
			other = append(other, name)
		}
	}
	return other
}

func (g *Grant) readApp(v hujson.Value) bool {
	o, ok := v.Value.(*hujson.Object)
	if !ok {
		return false
	}
	g.App = objectText(o)
	for _, m := range o.Members {
		name, _ := str(m.Name)
		g.Caps = append(g.Caps, name)
	}
	return true
}

// objectText is o as it is written in the document.
func objectText(o *hujson.Object) string { return hujson.Value{Value: o}.String() }

// addExtra adds entry o of the section key to the model.
func (p *Policy) addExtra(key string, o *hujson.Object, comment string) {
	type readers = map[string]func(hujson.Value) bool
	switch key {
	case keyGrants:
		g := Grant{Comment: comment}
		g.Other = readFields(o, readers{"src": readStrs(&g.Src), "dst": readStrs(&g.Dst), "ip": readStrs(&g.IP), "via": readStrs(&g.Via), keyApp: g.readApp})
		p.Grants = append(p.Grants, g)
	case keyNodeAttrs:
		a := NodeAttr{Comment: comment}
		a.Other = readFields(o, readers{"target": readStrs(&a.Target), "attr": readStrs(&a.Attrs)})
		p.NodeAttrs = append(p.NodeAttrs, a)
	case keyTests:
		t := Test{Comment: comment}
		t.Other = readFields(o, readers{"src": readStr(&t.Src), "proto": readStr(&t.Proto), "accept": readStrs(&t.Accept), "deny": readStrs(&t.Deny)})
		p.Tests = append(p.Tests, t)
	}
}

// entryObject returns entry i of a list section, or for -1 a new entry
// that starts with first: v.
func (d *Doc) entryObject(section string, i int, first string, v hujson.ValueTrimmed) (*hujson.Object, error) {
	if i < 0 {
		return d.newRule(section, first, v)
	}
	_, o, err := d.rule(section, i)
	return o, err
}

// setOptionalList sets key: [items], or removes key if there are none.
func (d *Doc) setOptionalList(o *hujson.Object, key string, items []string) {
	if len(items) == 0 {
		removeKey(o, key)
		return
	}
	d.setList(o, 2, key, items)
}

// ParseApp reads the text of a grant's "app" object.
func ParseApp(text string) (*hujson.Object, error) {
	v, err := hujson.Parse([]byte(text))
	if err != nil {
		return nil, err
	}
	o, ok := v.Value.(*hujson.Object)
	if !ok {
		return nil, i18n.Errorf("the app capabilities are not a JSON object")
	}
	return o, nil
}

// SetGrant changes grant i, or appends one when i is -1. Fields this
// program does not edit stay.
func (d *Doc) SetGrant(i int, g Grant) error {
	var app *hujson.Object
	if text := strings.TrimSpace(g.App); text != "" {
		var err error
		if app, err = ParseApp(text); err != nil {
			return err
		}
	}
	o, err := d.entryObject(keyGrants, i, "src", stringArray(g.Src))
	if err != nil {
		return err
	}
	d.setList(o, 2, "src", g.Src)
	d.setList(o, 2, "dst", g.Dst)
	d.setOptionalList(o, "ip", g.IP)
	d.setOptionalList(o, "via", g.Via)
	switch v := member(o, keyApp); {
	case v == nil && app != nil:
		d.appendMember(o, 2, keyApp, hujson.Value{Value: app}, true)
	case v == nil:
	case app != nil:
		v.Value = app
	default:
		// An "app" of another shape is not shown, so it is not dropped.
		if _, ok := v.Value.(*hujson.Object); ok {
			removeKey(o, keyApp)
		}
	}
	return nil
}

// SetNodeAttr changes entry i of "nodeAttrs", or appends one when i is -1.
func (d *Doc) SetNodeAttr(i int, a NodeAttr) error {
	o, err := d.entryObject(keyNodeAttrs, i, "target", stringArray(a.Target))
	if err != nil {
		return err
	}
	d.setList(o, 2, "target", a.Target)
	d.setList(o, 2, "attr", a.Attrs)
	return nil
}

// SetTest changes test i, or appends one when i is -1.
func (d *Doc) SetTest(i int, t Test) error {
	o, err := d.entryObject(keyTests, i, "src", hujson.String(t.Src))
	if err != nil {
		return err
	}
	d.setString(o, 2, "src", t.Src)
	if t.Proto != "" {
		d.setString(o, 2, "proto", t.Proto)
	} else {
		removeKey(o, "proto")
	}
	d.setOptionalList(o, "accept", t.Accept)
	d.setOptionalList(o, "deny", t.Deny)
	return nil
}

// DeleteGrant removes grant i.
func (d *Doc) DeleteGrant(i int) error { return d.deleteRule(keyGrants, i) }

// DeleteNodeAttr removes entry i of "nodeAttrs".
func (d *Doc) DeleteNodeAttr(i int) error { return d.deleteRule(keyNodeAttrs, i) }

// DeleteTest removes test i.
func (d *Doc) DeleteTest(i int) error { return d.deleteRule(keyTests, i) }
