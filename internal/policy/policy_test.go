package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"github.com/tailscale/hujson"
)

const family = `// Family network
{
  // Who is who
  "groups": {
    "group:admin": ["anna@"], // the boss
    "group:kids":  ["ben@", "cara@"],
  },
  "tagOwners": {"tag:printer": ["group:admin"]},
  "acls": [
    // admins everywhere
    {"action": "accept", "src": ["group:admin"], "dst": ["*:*"]},
    // kids to the printer
    {
      "action": "accept",
      "src": ["group:kids"],
      "dst": ["tag:printer:631"], // ipp
    },
  ],
}
`

func TestModel(t *testing.T) {
	d, err := Parse(family + "\n")
	if err != nil {
		t.Fatal(err)
	}
	p := d.Policy()
	want := Policy{
		Groups: []Group{
			{Name: "group:admin", Members: []string{"anna@"}, Comment: "the boss"},
			{Name: "group:kids", Members: []string{"ben@", "cara@"}},
		},
		TagOwners: []TagOwner{{Tag: "tag:printer", Owners: []string{"group:admin"}}},
		ACLs: []ACL{
			{Action: "accept", Src: []string{"group:admin"}, Dst: []string{"*:*"}, Comment: "admins everywhere"},
			{Action: "accept", Src: []string{"group:kids"}, Dst: []string{"tag:printer:631"}, Comment: "kids to the printer"},
		},
	}
	if !reflect.DeepEqual(p, want) {
		t.Errorf("model\n got %+v\nwant %+v", p, want)
	}
	if n := d.Uses("group:kids"); n != 1 {
		t.Errorf("uses of group:kids = %d", n)
	}
	if n := d.Uses("tag:printer"); n != 1 {
		t.Errorf("uses of tag:printer = %d", n)
	}
}

func TestModelOddAndOther(t *testing.T) {
	d, err := Parse(`{
  "groups": {"group:a": "x@"},
  "acls": [42, {"action": "accept", "src": ["*"], "dst": ["*:*"], "srcPosture": ["posture:x"]}],
  "ssh": [{"action": "check", "src": ["a@"], "dst": ["autogroup:self"], "users": ["root"], "checkPeriod": "12h"}],
  /* multi-line
   * comment */
  "autoApprovers": {"routes": {"10.0.0.0/8": ["a@"]}, "exitNode": ["a@"], "services": {}},
  "grants": [{"src": ["a@"], "dst": ["*"], "ip": ["tcp:22"], "app": {"example.com/cap/x": [{"a": 1}]}, "via": ["tag:r"]}, {"src": "x", "app": null}],
  "nodeAttrs": [{"target": ["*"], "attr": ["x"], "ipPool": []}],
  "tests": [
    // web works
    {"src": "a@", "proto": "tcp", "accept": ["h:80"], "deny": ["h:81"]},
  ],
  "sshTests": [{}, {}],
}`)
	if err != nil {
		t.Fatal(err)
	}
	p := d.Policy()
	if len(p.Odd) != 3 || !strings.Contains(p.Odd[0].Error(), "group:a") || !strings.Contains(p.Odd[1].Error(), "entry 1") || !strings.Contains(p.Odd[2].Error(), "services") {
		t.Errorf("odd: %q", p.Odd)
	}
	if len(p.ACLs) != 1 || !reflect.DeepEqual(p.ACLs[0].Other, []string{"srcPosture"}) {
		t.Errorf("acls: %+v", p.ACLs)
	}
	if len(p.SSH) != 1 || p.SSH[0].CheckPeriod != "12h" || p.SSH[0].Users[0] != "root" {
		t.Errorf("ssh: %+v", p.SSH)
	}
	if len(p.Routes) != 1 || p.Routes[0].Prefix != "10.0.0.0/8" || len(p.ExitNode) != 1 {
		t.Errorf("approvers: %+v %+v", p.Routes, p.ExitNode)
	}
	if want := []Grant{
		{Src: []string{"a@"}, Dst: []string{"*"}, IP: []string{"tcp:22"}, Via: []string{"tag:r"}, App: `{"example.com/cap/x": [{"a": 1}]}`, Caps: []string{"example.com/cap/x"}},
		{Other: []string{"src", "app"}},
	}; !reflect.DeepEqual(p.Grants, want) {
		t.Errorf("grants: %+v", p.Grants)
	}
	if want := []NodeAttr{{Target: []string{"*"}, Attrs: []string{"x"}, Other: []string{"ipPool"}}}; !reflect.DeepEqual(p.NodeAttrs, want) {
		t.Errorf("nodeAttrs: %+v", p.NodeAttrs)
	}
	if want := []Test{{Src: "a@", Proto: "tcp", Accept: []string{"h:80"}, Deny: []string{"h:81"}, Comment: "web works"}}; !reflect.DeepEqual(p.Tests, want) {
		t.Errorf("tests: %+v", p.Tests)
	}
	if !reflect.DeepEqual(p.Other, []Section{{"sshTests", 2}}) {
		t.Errorf("other: %+v", p.Other)
	}
}

func TestParseRefusals(t *testing.T) {
	for _, text := range []string{`[]`, `{"a":}`, `"x"`} {
		if _, err := Parse(text); err == nil {
			t.Errorf("Parse(%q) accepted", text)
		}
	}
	d, err := Parse("  \n")
	if err != nil || d.String() != "{}\n" {
		t.Errorf("empty text: %q %v", d, err)
	}
	d, _ = Parse(`{"groups": []}`)
	if err := d.SetGroup("", "group:a", nil); err == nil || !strings.Contains(err.Error(), "not an object") {
		t.Errorf("groups as a list: %v", err)
	}
	if err := d.DeleteACL(0); err == nil {
		t.Error("deleted a missing rule")
	}
}

// edit applies f to the family policy and compares the result.
func edit(t *testing.T, name, text string, f func(d *Doc) error, want string) {
	t.Helper()
	d, err := Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	if err := f(d); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if got := d.String(); got != want {
		t.Errorf("%s:\n--- got\n%s\n--- want\n%s", name, got, want)
	}
}

// replaceLines returns family with its line n (1-based) replaced by lines.
func familyWith(old, new string) string {
	if !strings.Contains(family, old) {
		panic("not in family: " + old)
	}
	return strings.Replace(family, old, new, 1)
}

func TestEditsKeepLayoutAndComments(t *testing.T) {
	edit(t, "add member", family, func(d *Doc) error {
		return d.SetGroup("group:kids", "group:kids", []string{"ben@", "cara@", "dan@"})
	}, familyWith(`["ben@", "cara@"]`, `["ben@", "cara@", "dan@"]`))

	edit(t, "remove first member", family, func(d *Doc) error {
		return d.SetGroup("group:kids", "group:kids", []string{"cara@"})
	}, familyWith(`["ben@", "cara@"]`, `["cara@"]`))

	edit(t, "add group", family, func(d *Doc) error {
		return d.SetGroup("", "group:new", []string{"x@", "y@"})
	}, familyWith(`"group:kids":  ["ben@", "cara@"],
`, `"group:kids":  ["ben@", "cara@"],
    "group:new": ["x@", "y@"],
`))

	edit(t, "rename group with references", family, func(d *Doc) error {
		return d.SetGroup("group:kids", "group:children", []string{"ben@", "cara@"})
	}, strings.ReplaceAll(family, "group:kids", "group:children"))

	edit(t, "delete group with its comment", family, func(d *Doc) error {
		return d.DeleteGroup("group:admin")
	}, familyWith(`    "group:admin": ["anna@"], // the boss
`, ""))

	edit(t, "delete last group keeps the previous comment", family, func(d *Doc) error {
		return d.DeleteGroup("group:kids")
	}, familyWith(`    "group:kids":  ["ben@", "cara@"],
`, ""))

	edit(t, "add rule copies the multi-line style", family, func(d *Doc) error {
		return d.SetACL(-1, ACL{Action: "accept", Proto: "tcp", Src: []string{"a@"}, Dst: []string{"b@:22"}})
	}, familyWith(`      "dst": ["tag:printer:631"], // ipp
    },
`, `      "dst": ["tag:printer:631"], // ipp
    },
    {
      "action": "accept",
      "proto": "tcp",
      "src": ["a@"],
      "dst": ["b@:22"],
    },
`))

	edit(t, "edit rule in place", family, func(d *Doc) error {
		return d.SetACL(1, ACL{Action: "accept", Src: []string{"group:kids", "dan@"}, Dst: []string{"tag:printer:631"}})
	}, familyWith(`"src": ["group:kids"],`, `"src": ["group:kids", "dan@"],`))

	edit(t, "delete first rule", family, func(d *Doc) error { return d.DeleteACL(0) },
		familyWith(`    // admins everywhere
    {"action": "accept", "src": ["group:admin"], "dst": ["*:*"]},
`, ""))

	edit(t, "move rule up", family, func(d *Doc) error { return d.MoveACL(1, true) }, `// Family network
{
  // Who is who
  "groups": {
    "group:admin": ["anna@"], // the boss
    "group:kids":  ["ben@", "cara@"],
  },
  "tagOwners": {"tag:printer": ["group:admin"]},
  "acls": [
    // kids to the printer
    {
      "action": "accept",
      "src": ["group:kids"],
      "dst": ["tag:printer:631"], // ipp
    },
    // admins everywhere
    {"action": "accept", "src": ["group:admin"], "dst": ["*:*"]},
  ],
}
`)

	edit(t, "new sections at the end", family, func(d *Doc) error {
		if err := d.SetHost("", "nas", "192.168.1.10/32"); err != nil {
			return err
		}
		if err := d.SetRoute("", "10.0.0.0/8", []string{"tag:printer"}); err != nil {
			return err
		}
		return d.SetExitNode([]string{"group:admin"})
	}, familyWith(`  ],
}
`, `  ],
  "hosts": {
    "nas": "192.168.1.10/32",
  },
  "autoApprovers": {
    "routes": {
      "10.0.0.0/8": ["tag:printer"],
    },
    "exitNode": ["group:admin"],
  },
}
`))

	edit(t, "one-line tag owners stay on one line", family, func(d *Doc) error {
		return d.SetTagOwner("", "tag:nas", []string{"anna@"})
	}, familyWith(`{"tag:printer": ["group:admin"]}`, `{"tag:printer": ["group:admin"], "tag:nas": ["anna@"]}`))

	edit(t, "tabs, no trailing commas", "{\n\t\"acls\": [\n\t\t{\n\t\t\t\"action\": \"accept\",\n\t\t\t\"src\": [\"*\"],\n\t\t\t\"dst\": [\"*:*\"]\n\t\t}\n\t]\n}\n", func(d *Doc) error {
		if err := d.SetACL(-1, ACL{Action: "accept", Src: []string{"a@"}, Dst: []string{"*:22"}}); err != nil {
			return err
		}
		return d.MoveACL(1, true)
	}, "{\n\t\"acls\": [\n\t\t{\n\t\t\t\"action\": \"accept\",\n\t\t\t\"src\": [\"a@\"],\n\t\t\t\"dst\": [\"*:22\"]\n\t\t},\n\t\t{\n\t\t\t\"action\": \"accept\",\n\t\t\t\"src\": [\"*\"],\n\t\t\t\"dst\": [\"*:*\"]\n\t\t}\n\t]\n}\n")

	edit(t, "empty policy", "", func(d *Doc) error {
		if err := d.SetGroup("", "group:a", []string{"x@"}); err != nil {
			return err
		}
		return d.SetSSH(-1, SSH{Action: "accept", Src: []string{"group:a"}, Dst: []string{"autogroup:self"}, Users: []string{"autogroup:nonroot"}, CheckPeriod: "1h"})
	}, `{
  "groups": {
    "group:a": ["x@"]
  },
  "ssh": [
    {
      "action": "accept",
      "src": ["group:a"],
      "dst": ["autogroup:self"],
      "users": ["autogroup:nonroot"]
    }
  ]
}
`)

	edit(t, "compact policy stays compact", `{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`, func(d *Doc) error {
		return d.SetACL(-1, ACL{Action: "accept", Src: []string{"a@"}, Dst: []string{"*:22"}})
	}, `{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}, {"action": "accept", "src": ["a@"], "dst": ["*:22"]}]}`)

	edit(t, "delete the only rule", `{
  "acls": [
    // all
    {"action": "accept", "src": ["*"], "dst": ["*:*"]}, // everything
  ],
}`, func(d *Doc) error { return d.DeleteACL(0) }, `{
  "acls": [],
}`)

	edit(t, "comment after the opening bracket stays", `{
  "acls": [ // rules
    {"action": "accept", "src": ["a@"], "dst": ["*:*"]},
    {"action": "accept", "src": ["b@"], "dst": ["*:*"]}, // b
  ],
}`, func(d *Doc) error { return d.MoveACL(0, false) }, `{
  "acls": [ // rules
    {"action": "accept", "src": ["b@"], "dst": ["*:*"]}, // b
    {"action": "accept", "src": ["a@"], "dst": ["*:*"]},
  ],
}`)

	edit(t, "last entry with a trailing line comment and no comma", `{
  "groups": {
    "group:a": ["x@"] // a
  }
}`, func(d *Doc) error { return d.SetGroup("", "group:b", []string{"y@"}) }, `{
  "groups": {
    "group:a": ["x@"], // a
    "group:b": ["y@"]
  }
}`)

	edit(t, "reordered members rebuild the list", family, func(d *Doc) error {
		return d.SetGroup("group:kids", "group:kids", []string{"cara@", "ben@"})
	}, familyWith(`["ben@", "cara@"]`, `["cara@", "ben@"]`))

	edit(t, "proto and checkPeriod are removed when empty", `{"acls": [{"action": "accept", "proto": "tcp", "src": ["*"], "dst": ["*:22"]}], "ssh": [{"action": "check", "src": ["a@"], "dst": ["a@"], "users": ["root"], "checkPeriod": "1h"}]}`, func(d *Doc) error {
		if err := d.SetACL(0, ACL{Action: "accept", Src: []string{"*"}, Dst: []string{"*:22"}}); err != nil {
			return err
		}
		return d.SetSSH(0, SSH{Action: "accept", Src: []string{"a@"}, Dst: []string{"a@"}, Users: []string{"root"}, CheckPeriod: "1h"})
	}, `{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:22"]}], "ssh": [{"action": "accept", "src": ["a@"], "dst": ["a@"], "users": ["root"]}]}`)
}

func TestNamedEditErrors(t *testing.T) {
	d, _ := Parse(family)
	for name, err := range map[string]error{
		"duplicate group": d.SetGroup("", "group:kids", nil),
		"rename onto":     d.SetGroup("group:admin", "group:kids", nil),
		"missing group":   d.SetGroup("group:x", "group:y", nil),
		"delete missing":  d.DeleteTagOwner("tag:x"),
		"missing route":   d.DeleteRoute("10.0.0.0/8"),
		"missing rule":    d.SetSSH(3, SSH{Action: "accept"}),
	} {
		if err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// --- random edits against a plain model ---

// model is the meaning of a policy: decoded standard JSON.
func model(t *testing.T, text string) map[string]any {
	t.Helper()
	if strings.TrimSpace(text) == "" {
		return map[string]any{}
	}
	b, err := hujson.Standardize([]byte(text))
	if err != nil {
		t.Fatalf("result does not parse: %v\n%s", err, text)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func obj(m map[string]any, key string) map[string]any {
	o, ok := m[key].(map[string]any)
	if !ok {
		o = map[string]any{}
		m[key] = o
	}
	return o
}

func list(items []string) []any {
	out := []any{}
	for _, s := range items {
		out = append(out, s)
	}
	return out
}

func renameIn(v any, old, name string) any {
	switch t := v.(type) {
	case string:
		if refersTo(t, old) {
			return name + strings.TrimPrefix(t, old)
		}
	case map[string]any:
		for k, x := range t {
			t[k] = renameIn(x, old, name)
		}
	case []any:
		for i, x := range t {
			t[i] = renameIn(x, old, name)
		}
	}
	return v
}

var errModel = errors.New("refused")

// setNamedModel mirrors Doc.setNamed on the plain model.
func setNamedModel(m map[string]any, sec map[string]any, old, name string, val any, refs bool) error {
	if (old == "" || old != name) && sec[name] != nil {
		return errModel
	}
	if old != "" {
		if sec[old] == nil {
			return errModel
		}
		if old != name {
			delete(sec, old)
			if refs {
				renameIn(m, old, name)
			}
		}
	}
	sec[name] = val
	return nil
}

func deleteModel(m map[string]any, keys ...string) error {
	for _, k := range keys[:len(keys)-1] {
		next, ok := m[k].(map[string]any)
		if !ok {
			return errModel
		}
		m = next
	}
	last := keys[len(keys)-1]
	if _, ok := m[last]; !ok {
		return errModel
	}
	delete(m, last)
	return nil
}

// dropEmptyModel mirrors dropEmpty.
func dropEmptyModel(m map[string]any, key string) {
	if o, ok := m[key].(map[string]any); ok && len(o) == 0 {
		delete(m, key)
	}
}

// deleteSection removes name from a top-level section, then the section if
// it is empty.
func deleteSection(m map[string]any, section, name string) error {
	if err := deleteModel(m, section, name); err != nil {
		return err
	}
	dropEmptyModel(m, section)
	return nil
}

func ruleModel(m map[string]any, key string, i int) (map[string]any, error) {
	l, _ := m[key].([]any)
	if i < 0 || i >= len(l) {
		return nil, errModel
	}
	return l[i].(map[string]any), nil
}

type randomEdit struct {
	desc  string
	doc   func(d *Doc) error
	model func(m map[string]any) error
}

func pick(r *rand.Rand, opts ...string) string { return opts[r.Intn(len(opts))] }

func pickList(r *rand.Rand, opts ...string) []string {
	out := []string{}
	for _, o := range opts {
		if r.Intn(3) == 0 {
			out = append(out, o)
		}
	}
	r.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

func newRandomEdit(r *rand.Rand, m map[string]any) randomEdit {
	if r.Intn(4) == 0 {
		return newRandomExtra(r, m)
	}
	groups := []string{"group:a", "group:b", "group:c", ""}
	tags := []string{"tag:x", "tag:y", ""}
	users := []string{"u1@", "u2@", "u3@", "u4@"}
	aliases := []string{"*", "group:a", "group:b", "tag:x", "u1@", "nas", "10.0.0.0/8"}
	dsts := []string{"*:*", "group:a:22", "tag:x:80,443", "u2@:*", "nas:445"}
	count := func(key string) int {
		l, _ := m[key].([]any)
		return len(l)
	}
	switch r.Intn(13) {
	case 0:
		old, name, members := pick(r, groups...), pick(r, groups[:3]...), pickList(r, users...)
		return randomEdit{fmt.Sprintf("SetGroup(%q,%q,%q)", old, name, members),
			func(d *Doc) error { return d.SetGroup(old, name, members) },
			func(m map[string]any) error {
				return setNamedModel(m, obj(m, "groups"), old, name, list(members), true)
			}}
	case 1:
		name := pick(r, groups[:3]...)
		return randomEdit{"DeleteGroup " + name,
			func(d *Doc) error { return d.DeleteGroup(name) },
			func(m map[string]any) error { return deleteSection(m, "groups", name) }}
	case 2:
		old, tag, owners := pick(r, tags...), pick(r, tags[:2]...), pickList(r, append(users, "group:a", "tag:y")...)
		return randomEdit{fmt.Sprintf("SetTagOwner(%q,%q,%q)", old, tag, owners),
			func(d *Doc) error { return d.SetTagOwner(old, tag, owners) },
			func(m map[string]any) error {
				return setNamedModel(m, obj(m, "tagOwners"), old, tag, list(owners), true)
			}}
	case 3:
		tag := pick(r, tags[:2]...)
		return randomEdit{"DeleteTagOwner " + tag,
			func(d *Doc) error { return d.DeleteTagOwner(tag) },
			func(m map[string]any) error { return deleteSection(m, "tagOwners", tag) }}
	case 4:
		old, name, addr := pick(r, "nas", "pi", ""), pick(r, "nas", "pi"), pick(r, "10.0.0.1/32", "192.168.1.0/24")
		return randomEdit{fmt.Sprintf("SetHost(%q,%q,%q)", old, name, addr),
			func(d *Doc) error { return d.SetHost(old, name, addr) },
			func(m map[string]any) error { return setNamedModel(m, obj(m, "hosts"), old, name, addr, true) }}
	case 5:
		name := pick(r, "nas", "pi")
		return randomEdit{"DeleteHost " + name,
			func(d *Doc) error { return d.DeleteHost(name) },
			func(m map[string]any) error { return deleteSection(m, "hosts", name) }}
	case 6, 7:
		i := r.Intn(count("acls")+1) - 1
		a := ACL{Action: "accept", Proto: pick(r, "", "tcp", "udp"), Src: pickList(r, aliases...), Dst: pickList(r, dsts...)}
		return randomEdit{fmt.Sprintf("SetACL(%d,%+v)", i, a),
			func(d *Doc) error { return d.SetACL(i, a) },
			func(m map[string]any) error {
				var o map[string]any
				if i < 0 {
					o = map[string]any{}
					l, _ := m["acls"].([]any)
					m["acls"] = append(l, o)
				} else {
					var err error
					if o, err = ruleModel(m, "acls", i); err != nil {
						return err
					}
				}
				o["action"] = a.Action
				delete(o, "proto")
				if a.Proto != "" {
					o["proto"] = a.Proto
				}
				o["src"], o["dst"] = list(a.Src), list(a.Dst)
				return nil
			}}
	case 8:
		i := r.Intn(count("acls")+1) - 1
		return randomEdit{fmt.Sprintf("DeleteACL(%d)", i),
			func(d *Doc) error { return d.DeleteACL(i) },
			func(m map[string]any) error {
				if _, err := ruleModel(m, "acls", i); err != nil {
					return err
				}
				l := m["acls"].([]any)
				m["acls"] = append(l[:i:i], l[i+1:]...)
				return nil
			}}
	case 9:
		i, up := r.Intn(count("acls")+1)-1, r.Intn(2) == 0
		return randomEdit{fmt.Sprintf("MoveACL(%d,%v)", i, up),
			func(d *Doc) error { return d.MoveACL(i, up) },
			func(m map[string]any) error {
				if _, err := ruleModel(m, "acls", i); err != nil {
					return err
				}
				l := m["acls"].([]any)
				j := i + 1
				if up {
					j = i - 1
				}
				if j >= 0 && j < len(l) {
					l[i], l[j] = l[j], l[i]
				}
				return nil
			}}
	case 10:
		i := r.Intn(count("ssh")+1) - 1
		s := SSH{Action: pick(r, "accept", "check"), Src: pickList(r, users...), Dst: []string{"autogroup:self"}, Users: pickList(r, "root", "autogroup:nonroot"), CheckPeriod: pick(r, "", "12h")}
		return randomEdit{fmt.Sprintf("SetSSH(%d,%+v)", i, s),
			func(d *Doc) error { return d.SetSSH(i, s) },
			func(m map[string]any) error {
				var o map[string]any
				if i < 0 {
					o = map[string]any{}
					l, _ := m["ssh"].([]any)
					m["ssh"] = append(l, o)
				} else {
					var err error
					if o, err = ruleModel(m, "ssh", i); err != nil {
						return err
					}
				}
				o["action"], o["src"], o["dst"], o["users"] = s.Action, list(s.Src), list(s.Dst), list(s.Users)
				delete(o, "checkPeriod")
				if s.CheckPeriod != "" && s.Action == "check" {
					o["checkPeriod"] = s.CheckPeriod
				}
				return nil
			}}
	case 11:
		old, prefix, approvers := pick(r, "", "10.0.0.0/8", "fd00::/8"), pick(r, "10.0.0.0/8", "fd00::/8"), pickList(r, "group:a", "tag:x", "u1@")
		return randomEdit{fmt.Sprintf("SetRoute(%q,%q,%q)", old, prefix, approvers),
			func(d *Doc) error { return d.SetRoute(old, prefix, approvers) },
			func(m map[string]any) error {
				return setNamedModel(m, obj(obj(m, "autoApprovers"), "routes"), old, prefix, list(approvers), false)
			}}
	default:
		approvers := pickList(r, "group:a", "tag:x", "u1@")
		if r.Intn(3) == 0 {
			prefix := pick(r, "10.0.0.0/8", "fd00::/8")
			return randomEdit{"DeleteRoute " + prefix,
				func(d *Doc) error { return d.DeleteRoute(prefix) },
				func(m map[string]any) error {
					if err := deleteModel(m, "autoApprovers", "routes", prefix); err != nil {
						return err
					}
					dropEmptyModel(m["autoApprovers"].(map[string]any), "routes")
					dropEmptyModel(m, "autoApprovers")
					return nil
				}}
		}
		return randomEdit{fmt.Sprintf("SetExitNode(%q)", approvers),
			func(d *Doc) error { return d.SetExitNode(approvers) },
			func(m map[string]any) error {
				if len(approvers) == 0 {
					if aa, ok := m["autoApprovers"].(map[string]any); ok {
						delete(aa, "exitNode")
						dropEmptyModel(m, "autoApprovers")
					}
					return nil
				}
				obj(m, "autoApprovers")["exitNode"] = list(approvers)
				return nil
			}}
	}
}

var starts = []string{
	family,
	"",
	`{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`,
	"{\n\t\"groups\": {\n\t\t\"group:a\": [\"u1@\"] // one\n\t},\n\t\"acls\": [\n\t\t{\n\t\t\t\"action\": \"accept\",\n\t\t\t\"src\": [\"group:a\"],\n\t\t\t\"dst\": [\"*:*\"]\n\t\t}\n\t]\n}\n",
	`/* header */ {
    "hosts": { "nas": "10.0.0.1/32", /* inline */ "pi": "10.0.0.2/32" },
    "tagOwners": {
        // servers
        "tag:x": [
            "u1@", // first
            "group:a",
        ],
    },
    "acls": [
        { "action": "accept", "src": [ "*" ], "dst": [ "nas:445" ] }, /* after */
        // second
        {
            "action": "accept",
            "src": ["tag:x"], "dst": ["*:*"],
        },
    ],
    "ssh": [],
    "autoApprovers": { "routes": { "10.0.0.0/8": [ "tag:x" ] } },
}
`,
}

func TestRandomEditsKeepMeaning(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	for round := 0; round < 3000; round++ {
		start := starts[round%len(starts)]
		text := start
		m := model(t, text)
		var steps []string
		for n := r.Intn(8) + 1; n > 0; n-- {
			e := newRandomEdit(r, m)
			steps = append(steps, e.desc)
			d, err := Parse(text)
			if err != nil {
				t.Fatalf("round %d: %v after %q\n%s", round, err, steps, text)
			}
			derr := e.doc(d)
			merr := e.model(m)
			if (derr == nil) != (merr == nil) {
				t.Fatalf("round %d: doc error %v, model error %v after %q\n%s", round, derr, merr, steps, text)
			}
			if derr != nil {
				m = model(t, text) // a refused edit changes nothing
				continue
			}
			next := d.String()
			got := model(t, next)
			if !reflect.DeepEqual(got, m) {
				t.Fatalf("round %d: meaning differs after %q\nbefore:\n%s\nafter:\n%s\ngot  %v\nwant %v", round, steps, text, next, got, m)
			}
			if strings.Count(next, "//")+strings.Count(next, "/*") > strings.Count(text, "//")+strings.Count(text, "/*") {
				t.Fatalf("round %d: comments appeared after %q:\n%s", round, steps, next)
			}
			if _, err := Parse(next); err != nil {
				t.Fatalf("round %d: %v", round, err)
			}
			text = next
		}
	}
}

func TestRenameUser(t *testing.T) {
	const in = `{
  "groups": {"group:kids": ["anna@", "annabelle@"]}, // anna@ is one of them
  "tagOwners": {"tag:pc": ["anna@"]},
  "acls": [
    {"action": "accept", "src": ["anna@"], "dst": ["anna@:22", "anna@example.com:*"]},
  ],
}`
	d, err := Parse(in)
	if err != nil {
		t.Fatal(err)
	}
	if n := d.RenameUser("anna@", "hanna@"); n != 4 {
		t.Errorf("renamed %d references, want 4", n)
	}
	want := `{
  "groups": {"group:kids": ["hanna@", "annabelle@"]}, // anna@ is one of them
  "tagOwners": {"tag:pc": ["hanna@"]},
  "acls": [
    {"action": "accept", "src": ["hanna@"], "dst": ["hanna@:22", "anna@example.com:*"]},
  ],
}`
	if got := d.String(); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if n := d.RenameUser("nobody@", "x@"); n != 0 || d.String() != want {
		t.Errorf("renaming an unused user changed %d references", n)
	}
}
