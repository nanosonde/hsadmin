// Package policy reads a headscale ACL policy (HuJSON) into a model of its
// sections and changes it without losing comments or layout: an edit
// touches only the entries it changes, new entries copy the layout of their
// neighbours, and a comment stays with the entry it belongs to.
//
// It does not decide what headscale accepts: callers run headscale's own
// policy check on the result.
package policy

import (
	"bytes"
	"strings"

	"github.com/tailscale/hujson"

	"github.com/nanosonde/hsadmin/internal/i18n"
)

// Group is one entry of "groups".
type Group struct {
	Name    string
	Members []string
	Comment string
}

// TagOwner is one entry of "tagOwners".
type TagOwner struct {
	Tag     string
	Owners  []string
	Comment string
}

// Host is one entry of "hosts".
type Host struct {
	Name, Addr string
	Comment    string
}

// ACL is one entry of "acls".
type ACL struct {
	Action string
	Proto  string
	Src    []string
	Dst    []string
	// Other names fields this program does not edit (kept as they are).
	Other   []string
	Comment string
}

// SSH is one entry of "ssh".
type SSH struct {
	Action      string
	Src         []string
	Dst         []string
	Users       []string
	CheckPeriod string
	Other       []string
	Comment     string
}

// Route is one entry of "autoApprovers.routes".
type Route struct {
	Prefix    string
	Approvers []string
	Comment   string
}

// Section is a top-level key the structured view does not edit.
type Section struct {
	Name    string
	Entries int
}

// Policy is the readable model of a policy. Entries keep their order.
type Policy struct {
	Groups    []Group
	TagOwners []TagOwner
	Hosts     []Host
	ACLs      []ACL
	SSH       []SSH
	Routes    []Route
	ExitNode  []string
	Grants    []Grant
	NodeAttrs []NodeAttr
	Tests     []Test
	// Other lists sections such as sshTests, edited only as text.
	Other []Section
	// Odd describes entries this view cannot show (an unexpected shape).
	Odd []*i18n.Error
}

// Doc is a parsed policy that can be changed.
type Doc struct {
	root hujson.Value
	// multiline, unit and comma describe the document's style: entries on
	// their own lines, the indentation step and trailing commas.
	multiline bool
	unit      string
	comma     bool
}

// Parse reads a policy. An empty text is an empty policy.
func Parse(text string) (*Doc, error) {
	if strings.TrimSpace(text) == "" {
		text = "{}\n"
	}
	v, err := hujson.Parse([]byte(text))
	if err != nil {
		return nil, err
	}
	o, ok := v.Value.(*hujson.Object)
	if !ok {
		return nil, i18n.Errorf("the policy is not a JSON object")
	}
	d := &Doc{root: v, unit: "  ", multiline: true}
	if len(o.Members) > 0 {
		before := o.Members[0].Name.BeforeExtra
		_, lead := split(before)
		if ind, ok := indentOf(lead); ok {
			if ind != "" {
				d.unit = ind
			}
		} else {
			d.multiline = false
		}
		d.comma = o.Members[len(o.Members)-1].Value.AfterExtra != nil
	}
	return d, nil
}

// String returns the policy text.
func (d *Doc) String() string { return d.root.String() }

func (d *Doc) top() *hujson.Object { return d.root.Value.(*hujson.Object) }

// member returns the value of key in o, or nil.
func member(o *hujson.Object, key string) *hujson.Value {
	for i := range o.Members {
		if l, ok := o.Members[i].Name.Value.(hujson.Literal); ok && l.String() == key {
			return &o.Members[i].Value
		}
	}
	return nil
}

func memberIndex(o *hujson.Object, key string) int {
	for i := range o.Members {
		if l, ok := o.Members[i].Name.Value.(hujson.Literal); ok && l.String() == key {
			return i
		}
	}
	return -1
}

func str(v hujson.Value) (string, bool) {
	l, ok := v.Value.(hujson.Literal)
	if !ok || l.Kind() != '"' {
		return "", false
	}
	return l.String(), true
}

func strs(v hujson.Value) ([]string, bool) {
	a, ok := v.Value.(*hujson.Array)
	if !ok {
		return nil, false
	}
	out := []string{}
	for _, e := range a.Elements {
		s, ok := str(e)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// entryComment returns the comments that lead entry i and the one on the
// same line after it, as plain text.
func entryComment(s seq, i int) string {
	_, lead := split(*s.Before(i))
	c := commentText(lead)
	if t := commentText(trailing(s, i)); t != "" {
		if c != "" {
			c += " "
		}
		c += t
	}
	return c
}

// commentText returns the text of the comments in lead.
func commentText(lead []byte) string {
	var parts []string
	for len(lead) > 0 {
		lead = bytes.TrimLeft(lead, " \t\r\n")
		switch {
		case bytes.HasPrefix(lead, []byte("//")):
			end := bytes.IndexByte(lead, '\n')
			if end < 0 {
				end = len(lead)
			}
			parts = append(parts, strings.TrimSpace(string(lead[2:end])))
			lead = lead[end:]
		case bytes.HasPrefix(lead, []byte("/*")):
			end := bytes.Index(lead, []byte("*/"))
			if end < 0 {
				end = len(lead) - 2
			}
			for _, line := range strings.Split(string(lead[2:end]), "\n") {
				line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "*"))
				if line != "" {
					parts = append(parts, line)
				}
			}
			lead = lead[end+2:]
		default:
			lead = nil
		}
	}
	return strings.Join(parts, " ")
}

// Known top-level sections.
const (
	keyGroups    = "groups"
	keyTagOwners = "tagOwners"
	keyHosts     = "hosts"
	keyACLs      = "acls"
	keySSH       = "ssh"
	keyApprovers = "autoApprovers"
	keyRoutes    = "routes"
	keyExitNode  = "exitNode"
)

// Policy returns the model of the document.
func (d *Doc) Policy() Policy {
	var p Policy
	odd := func(format string, a ...any) { p.Odd = append(p.Odd, i18n.Msg(format, a...)) }
	for _, m := range d.top().Members {
		key, _ := str(m.Name)
		switch key {
		case keyGroups, keyTagOwners, keyHosts:
			o, ok := m.Value.Value.(*hujson.Object)
			if !ok {
				odd("%q is not an object", key)
				continue
			}
			for i, e := range o.Members {
				name, _ := str(e.Name)
				c := entryComment(objectSeq{o}, i)
				switch key {
				case keyGroups:
					list, ok := strs(e.Value)
					if !ok {
						odd("group %q is not a list of names", name)
						continue
					}
					p.Groups = append(p.Groups, Group{Name: name, Members: list, Comment: c})
				case keyTagOwners:
					list, ok := strs(e.Value)
					if !ok {
						odd("tag owners of %q are not a list of names", name)
						continue
					}
					p.TagOwners = append(p.TagOwners, TagOwner{Tag: name, Owners: list, Comment: c})
				case keyHosts:
					addr, ok := str(e.Value)
					if !ok {
						odd("host %q has no address text", name)
						continue
					}
					p.Hosts = append(p.Hosts, Host{Name: name, Addr: addr, Comment: c})
				}
			}
		case keyACLs, keySSH, keyGrants, keyNodeAttrs, keyTests:
			a, ok := m.Value.Value.(*hujson.Array)
			if !ok {
				odd("%q is not a list", key)
				continue
			}
			for i, e := range a.Elements {
				o, ok := e.Value.(*hujson.Object)
				if !ok {
					odd("entry %d of %q is not an object", i+1, key)
					continue
				}
				c := entryComment(arraySeq{a}, i)
				if key != keyACLs && key != keySSH {
					p.addExtra(key, o, c)
				} else if key == keyACLs {
					r := ACL{Comment: c}
					for _, f := range o.Members {
						name, _ := str(f.Name)
						var ok bool
						switch name {
						case "action":
							r.Action, ok = str(f.Value)
						case "proto":
							r.Proto, ok = str(f.Value)
						case "src":
							r.Src, ok = strs(f.Value)
						case "dst":
							r.Dst, ok = strs(f.Value)
						default:
							r.Other, ok = append(r.Other, name), true
						}
						if !ok {
							r.Other = append(r.Other, name)
						}
					}
					p.ACLs = append(p.ACLs, r)
				} else {
					r := SSH{Comment: c}
					for _, f := range o.Members {
						name, _ := str(f.Name)
						var ok bool
						switch name {
						case "action":
							r.Action, ok = str(f.Value)
						case "src":
							r.Src, ok = strs(f.Value)
						case "dst":
							r.Dst, ok = strs(f.Value)
						case "users":
							r.Users, ok = strs(f.Value)
						case "checkPeriod":
							r.CheckPeriod, ok = str(f.Value)
						default:
							r.Other, ok = append(r.Other, name), true
						}
						if !ok {
							r.Other = append(r.Other, name)
						}
					}
					p.SSH = append(p.SSH, r)
				}
			}
		case keyApprovers:
			o, ok := m.Value.Value.(*hujson.Object)
			if !ok {
				odd("%q is not an object", key)
				continue
			}
			for _, f := range o.Members {
				name, _ := str(f.Name)
				switch name {
				case keyRoutes:
					ro, ok := f.Value.Value.(*hujson.Object)
					if !ok {
						odd("autoApprovers.routes is not an object")
						continue
					}
					for i, e := range ro.Members {
						prefix, _ := str(e.Name)
						list, ok := strs(e.Value)
						if !ok {
							odd("approvers of route %q are not a list of names", prefix)
							continue
						}
						p.Routes = append(p.Routes, Route{Prefix: prefix, Approvers: list, Comment: entryComment(objectSeq{ro}, i)})
					}
				case keyExitNode:
					list, ok := strs(f.Value)
					if !ok {
						odd("autoApprovers.exitNode is not a list of names")
						continue
					}
					p.ExitNode = list
				default:
					odd("autoApprovers.%s is not shown here", name)
				}
			}
		default:
			n := 1
			switch v := m.Value.Value.(type) {
			case *hujson.Array:
				n = len(v.Elements)
			case *hujson.Object:
				n = len(v.Members)
			}
			p.Other = append(p.Other, Section{Name: key, Entries: n})
		}
	}
	return p
}

// --- edits ---

// sectionObject returns the object at top-level key, adding it if absent.
func (d *Doc) sectionObject(key string) (*hujson.Object, error) {
	if v := member(d.top(), key); v != nil {
		o, ok := v.Value.(*hujson.Object)
		if !ok {
			return nil, i18n.Errorf("%q in the policy is not an object: change it in the text editor", key)
		}
		return o, nil
	}
	o := &hujson.Object{}
	d.appendMember(d.top(), 0, key, hujson.Value{Value: o}, true)
	return o, nil
}

// sectionArray returns the array at top-level key, adding it if absent.
func (d *Doc) sectionArray(key string) (*hujson.Array, error) {
	if v := member(d.top(), key); v != nil {
		a, ok := v.Value.(*hujson.Array)
		if !ok {
			return nil, i18n.Errorf("%q in the policy is not a list: change it in the text editor", key)
		}
		return a, nil
	}
	a := &hujson.Array{}
	d.appendMember(d.top(), 0, key, hujson.Value{Value: a}, true)
	return a, nil
}

// approvers returns autoApprovers, adding it if absent.
func (d *Doc) approvers() (*hujson.Object, error) { return d.sectionObject(keyApprovers) }

// setList sets key: [items] in o at depth, keeping the entry's comments.
func (d *Doc) setList(o *hujson.Object, depth int, key string, items []string) {
	if v := member(o, key); v != nil {
		setStrings(v, items)
		return
	}
	d.appendMember(o, depth, key, hujson.Value{Value: stringArray(items)}, true)
}

// setString sets key: "value" in o at depth.
func (d *Doc) setString(o *hujson.Object, depth int, key, value string) {
	if v := member(o, key); v != nil {
		v.Value = hujson.String(value)
		return
	}
	d.appendMember(o, depth, key, hujson.Value{Value: hujson.String(value)}, true)
}

func removeKey(o *hujson.Object, key string) bool {
	i := memberIndex(o, key)
	if i < 0 {
		return false
	}
	remove(objectSeq{o}, i)
	return true
}

// renameKey changes key old to name in o, keeping its comments.
func renameKey(o *hujson.Object, old, name string) {
	if i := memberIndex(o, old); i >= 0 {
		o.Members[i].Name.Value = hujson.String(name)
	}
}

// walkStrings calls f on every string value outside object keys.
func walkStrings(v *hujson.Value, f func(s string) (string, bool)) {
	switch t := v.Value.(type) {
	case hujson.Literal:
		if t.Kind() == '"' {
			if s, ok := f(t.String()); ok {
				v.Value = hujson.String(s)
			}
		}
	case *hujson.Object:
		for i := range t.Members {
			walkStrings(&t.Members[i].Value, f)
		}
	case *hujson.Array:
		for i := range t.Elements {
			walkStrings(&t.Elements[i], f)
		}
	}
}

// refersTo reports whether s names name, alone or as "name:ports".
func refersTo(s, name string) bool { return s == name || strings.HasPrefix(s, name+":") }

// Uses counts the places outside its own definition that refer to name (a
// group, tag or host), e.g. "group:kids" or "tag:server:22".
func (d *Doc) Uses(name string) int {
	n := 0
	walkStrings(&d.root, func(s string) (string, bool) {
		if refersTo(s, name) {
			n++
		}
		return "", false
	})
	return n
}

// rename changes every reference to old into new.
func (d *Doc) rename(old, name string) {
	walkStrings(&d.root, func(s string) (string, bool) {
		if refersTo(s, old) {
			return name + strings.TrimPrefix(s, old), true
		}
		return "", false
	})
}

// RenameUser changes every reference to the user old ("anna@") into name
// ("bob@"), in groups, rules, tag owners and approvers alike, and returns
// how many it changed. Comments and layout stay.
func (d *Doc) RenameUser(old, name string) int {
	n := d.Uses(old)
	if n > 0 && old != name {
		d.rename(old, name)
	}
	return n
}

// setNamed adds or changes the entry old (empty: add) of a map section to
// name with value set by fill. References follow a rename when refs is set.
func (d *Doc) setNamed(section, kind, old, name string, refs bool, fill func(o *hujson.Object, key string)) error {
	o, err := d.sectionObject(section)
	if err != nil {
		return err
	}
	if old == "" || old != name {
		if member(o, name) != nil {
			return i18n.Errorf("%v %s already exists", i18n.Errorf(kind), name)
		}
	}
	if old != "" {
		if member(o, old) == nil {
			return i18n.Errorf("%v %s no longer exists", i18n.Errorf(kind), old)
		}
		if old != name {
			renameKey(o, old, name)
			if refs {
				d.rename(old, name)
			}
		}
	}
	fill(o, name)
	return nil
}

// deleteNamed removes an entry of a map section, and the section when it
// becomes empty (as adding the first entry created it).
func (d *Doc) deleteNamed(section, kind, name string) error {
	v := member(d.top(), section)
	if v == nil {
		return i18n.Errorf("%v %s no longer exists", i18n.Errorf(kind), name)
	}
	o, ok := v.Value.(*hujson.Object)
	if !ok || !removeKey(o, name) {
		return i18n.Errorf("%v %s no longer exists", i18n.Errorf(kind), name)
	}
	dropEmpty(d.top(), section)
	return nil
}

// dropEmpty removes key from o if its value is an empty object.
func dropEmpty(o *hujson.Object, key string) {
	if v := member(o, key); v != nil {
		if inner, ok := v.Value.(*hujson.Object); ok && len(inner.Members) == 0 {
			removeKey(o, key)
		}
	}
}

// SetGroup adds a group (old empty) or changes one, renaming references.
func (d *Doc) SetGroup(old, name string, members []string) error {
	return d.setNamed(keyGroups, i18n.M("group"), old, name, true, func(o *hujson.Object, key string) {
		d.setList(o, 1, key, members)
	})
}

// DeleteGroup removes a group. References to it stay.
func (d *Doc) DeleteGroup(name string) error { return d.deleteNamed(keyGroups, i18n.M("group"), name) }

// SetTagOwner adds a tag (old empty) or changes one, renaming references.
func (d *Doc) SetTagOwner(old, tag string, owners []string) error {
	return d.setNamed(keyTagOwners, i18n.M("tag"), old, tag, true, func(o *hujson.Object, key string) {
		d.setList(o, 1, key, owners)
	})
}

// DeleteTagOwner removes a tag. References to it stay.
func (d *Doc) DeleteTagOwner(tag string) error {
	return d.deleteNamed(keyTagOwners, i18n.M("tag"), tag)
}

// SetHost adds a host (old empty) or changes one, renaming references.
func (d *Doc) SetHost(old, name, addr string) error {
	return d.setNamed(keyHosts, i18n.M("host"), old, name, true, func(o *hujson.Object, key string) {
		d.setString(o, 1, key, addr)
	})
}

// DeleteHost removes a host. References to it stay.
func (d *Doc) DeleteHost(name string) error { return d.deleteNamed(keyHosts, i18n.M("host"), name) }

// SetRoute adds or changes an auto-approved route.
func (d *Doc) SetRoute(old, prefix string, approvers []string) error {
	aa, err := d.approvers()
	if err != nil {
		return err
	}
	if v := member(aa, keyRoutes); v != nil {
		if _, ok := v.Value.(*hujson.Object); !ok {
			return i18n.Errorf("autoApprovers.routes in the policy is not an object: change it in the text editor")
		}
	} else {
		d.appendMember(aa, 1, keyRoutes, hujson.Value{Value: &hujson.Object{}}, true)
	}
	ro := member(aa, keyRoutes).Value.(*hujson.Object)
	if old == "" || old != prefix {
		if member(ro, prefix) != nil {
			return i18n.Errorf("route %s already has approvers", prefix)
		}
	}
	if old != "" {
		if member(ro, old) == nil {
			return i18n.Errorf("route %s no longer exists", old)
		}
		renameKey(ro, old, prefix)
	}
	d.setList(ro, 2, prefix, approvers)
	return nil
}

// DeleteRoute removes an auto-approved route.
func (d *Doc) DeleteRoute(prefix string) error {
	missing := i18n.Errorf("route %s no longer exists", prefix)
	aa := member(d.top(), keyApprovers)
	if aa == nil {
		return missing
	}
	o, ok := aa.Value.(*hujson.Object)
	if !ok {
		return missing
	}
	ro := member(o, keyRoutes)
	if ro == nil {
		return missing
	}
	r, ok := ro.Value.(*hujson.Object)
	if !ok || !removeKey(r, prefix) {
		return missing
	}
	dropEmpty(o, keyRoutes)
	dropEmpty(d.top(), keyApprovers)
	return nil
}

// SetExitNode sets who may advertise exit nodes without approval; an empty
// list removes the entry.
func (d *Doc) SetExitNode(approvers []string) error {
	if len(approvers) == 0 {
		if v := member(d.top(), keyApprovers); v != nil {
			if o, ok := v.Value.(*hujson.Object); ok {
				removeKey(o, keyExitNode)
				dropEmpty(d.top(), keyApprovers)
			}
		}
		return nil
	}
	aa, err := d.approvers()
	if err != nil {
		return err
	}
	d.setList(aa, 1, keyExitNode, approvers)
	return nil
}

// rule returns entry i of a list section.
func (d *Doc) rule(key string, i int) (*hujson.Array, *hujson.Object, error) {
	missing := i18n.Errorf("rule %d no longer exists", i+1)
	v := member(d.top(), key)
	if v == nil {
		return nil, nil, missing
	}
	a, ok := v.Value.(*hujson.Array)
	if !ok || i < 0 || i >= len(a.Elements) {
		return nil, nil, missing
	}
	o, ok := a.Elements[i].Value.(*hujson.Object)
	if !ok {
		return nil, nil, i18n.Errorf("rule %d is not an object: change it in the text editor", i+1)
	}
	return a, o, nil
}

// newRule appends an entry {first: v} to a list section, on one line if the
// entry before it is written on one line.
func (d *Doc) newRule(key, first string, v hujson.ValueTrimmed) (*hujson.Object, error) {
	a, err := d.sectionArray(key)
	if err != nil {
		return nil, err
	}
	block := true
	if n := len(a.Elements); n > 0 {
		if prev, ok := a.Elements[n-1].Value.(*hujson.Object); ok && len(prev.Members) > 0 {
			block = bytes.ContainsRune(prev.Members[0].Name.BeforeExtra, '\n')
		}
	}
	o := &hujson.Object{}
	d.appendElement(a, 1, hujson.Value{Value: o}, true)
	d.appendMember(o, 2, first, hujson.Value{Value: v}, block)
	return o, nil
}

// SetACL changes rule i, or appends a rule when i is -1. Fields this
// program does not edit stay.
func (d *Doc) SetACL(i int, r ACL) error {
	var o *hujson.Object
	var err error
	if i < 0 {
		o, err = d.newRule(keyACLs, "action", hujson.String(r.Action))
	} else {
		_, o, err = d.rule(keyACLs, i)
	}
	if err != nil {
		return err
	}
	d.setString(o, 2, "action", r.Action)
	if r.Proto != "" {
		d.setString(o, 2, "proto", r.Proto)
	} else {
		removeKey(o, "proto")
	}
	d.setList(o, 2, "src", r.Src)
	d.setList(o, 2, "dst", r.Dst)
	return nil
}

// SetSSH changes SSH rule i, or appends one when i is -1.
func (d *Doc) SetSSH(i int, r SSH) error {
	var o *hujson.Object
	var err error
	if i < 0 {
		o, err = d.newRule(keySSH, "action", hujson.String(r.Action))
	} else {
		_, o, err = d.rule(keySSH, i)
	}
	if err != nil {
		return err
	}
	d.setString(o, 2, "action", r.Action)
	d.setList(o, 2, "src", r.Src)
	d.setList(o, 2, "dst", r.Dst)
	d.setList(o, 2, "users", r.Users)
	if r.CheckPeriod != "" && r.Action == "check" {
		d.setString(o, 2, "checkPeriod", r.CheckPeriod)
	} else {
		removeKey(o, "checkPeriod")
	}
	return nil
}

// deleteRule removes entry i of a list section.
func (d *Doc) deleteRule(key string, i int) error {
	a, _, err := d.rule(key, i)
	if err != nil {
		return err
	}
	remove(arraySeq{a}, i)
	return nil
}

// moveRule moves entry i of a list section one place up or down.
func (d *Doc) moveRule(key string, i int, up bool) error {
	a, _, err := d.rule(key, i)
	if err != nil {
		return err
	}
	j := i
	if up {
		j = i - 1
	}
	if j < 0 || j+1 >= len(a.Elements) {
		return nil
	}
	swapNext(arraySeq{a}, j)
	return nil
}

// DeleteACL removes rule i.
func (d *Doc) DeleteACL(i int) error { return d.deleteRule(keyACLs, i) }

// MoveACL moves rule i one place up or down.
func (d *Doc) MoveACL(i int, up bool) error { return d.moveRule(keyACLs, i, up) }

// DeleteSSH removes SSH rule i.
func (d *Doc) DeleteSSH(i int) error { return d.deleteRule(keySSH, i) }

// MoveSSH moves SSH rule i one place up or down.
func (d *Doc) MoveSSH(i int, up bool) error { return d.moveRule(keySSH, i, up) }
