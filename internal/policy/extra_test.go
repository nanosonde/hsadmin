package policy

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

func TestExtraEditsKeepLayoutAndComments(t *testing.T) {
	const in = `{
  "grants": [
    // web
    {"src": ["group:a"], "dst": ["tag:s"], "ip": ["tcp:443"]}, // https
    {
      "src": ["anna@"],
      "dst": ["tag:s"],
      "app": {
        // read only
        "example.com/cap/x": [{"mode": "ro"}],
      },
      "future": 1,
    },
  ],
  "tests": [{"src": "anna@", "accept": ["tag:s:443"]}],
}
`
	d, err := Parse(in)
	if err != nil {
		t.Fatal(err)
	}
	// Saving what the form shows changes nothing, the app's comments included.
	for i, g := range d.Policy().Grants {
		if err := d.SetGrant(i, g); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.SetTest(0, d.Policy().Tests[0]); err != nil {
		t.Fatal(err)
	}
	if got := d.String(); got != in {
		t.Fatalf("unchanged edits changed the text:\n%s", got)
	}

	g := d.Policy().Grants[0]
	g.IP, g.Via = []string{"tcp:443", "udp:443"}, []string{"tag:r"}
	steps := []error{
		d.SetGrant(0, g),
		d.SetGrant(1, Grant{Src: []string{"anna@"}, Dst: []string{"*"}, IP: []string{"*"}}),
		d.SetGrant(-1, Grant{Src: []string{"bob@"}, Dst: []string{"tag:s"}, App: `{"example.com/cap/y": []}`}),
		d.SetNodeAttr(-1, NodeAttr{Target: []string{"*"}, Attrs: []string{"randomize-client-port"}}),
		d.SetTest(-1, Test{Src: "bob@", Proto: "udp", Deny: []string{"tag:s:53"}}),
		d.SetTest(0, Test{Src: "anna@", Deny: []string{"tag:s:22"}}),
	}
	for i, err := range steps {
		if err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
	}
	const want = `{
  "grants": [
    // web
    {"src": ["group:a"], "dst": ["tag:s"], "ip": ["tcp:443", "udp:443"], "via": ["tag:r"]}, // https
    {
      "src": ["anna@"],
      "dst": ["*"],
      "future": 1,
      "ip": ["*"],
    },
    {
      "src": ["bob@"],
      "dst": ["tag:s"],
      "app": {"example.com/cap/y": []},
    },
  ],
  "tests": [{"src": "anna@", "deny": ["tag:s:22"]}, {"src": "bob@", "proto": "udp", "deny": ["tag:s:53"]}],
  "nodeAttrs": [
    {
      "target": ["*"],
      "attr": ["randomize-client-port"],
    },
  ],
}
`
	if got := d.String(); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}

	for _, bad := range []string{`[]`, `{"a": `, `x`} {
		if err := d.SetGrant(0, Grant{App: bad}); err == nil {
			t.Errorf("app %q accepted", bad)
		}
	}
	if d.String() != want {
		t.Error("a refused grant changed the policy")
	}
	if err := d.DeleteTest(5); err == nil || !strings.Contains(err.Error(), "no longer exists") {
		t.Errorf("DeleteTest(5) = %v", err)
	}
}

// newRandomExtra is newRandomEdit for grants, nodeAttrs and tests.
func newRandomExtra(r *rand.Rand, m map[string]any) randomEdit {
	key := pick(r, "grants", "nodeAttrs", "tests")
	l, _ := m[key].([]any)
	i := r.Intn(len(l)+1) - 1
	if r.Intn(4) == 0 {
		del := map[string]func(*Doc, int) error{"grants": (*Doc).DeleteGrant, "nodeAttrs": (*Doc).DeleteNodeAttr, "tests": (*Doc).DeleteTest}[key]
		return randomEdit{fmt.Sprintf("delete %s %d", key, i),
			func(d *Doc) error { return del(d, i) },
			func(m map[string]any) error {
				if _, err := ruleModel(m, key, i); err != nil {
					return err
				}
				m[key] = append(l[:i:i], l[i+1:]...)
				return nil
			}}
	}
	set := map[string]any{} // nil removes the key
	opt := func(key string, items []string) {
		set[key] = nil
		if len(items) > 0 {
			set[key] = list(items)
		}
	}
	var edit func(d *Doc) error
	switch key {
	case "grants":
		g := Grant{Src: pickList(r, "group:a", "u1@", "*"), Dst: pickList(r, "tag:x", "nas"), IP: pickList(r, "*", "tcp:443"), Via: pickList(r, "tag:x", "tag:y")}
		set["src"], set["dst"], set["app"] = list(g.Src), list(g.Dst), nil
		opt("ip", g.IP)
		opt("via", g.Via)
		if r.Intn(2) == 0 {
			g.App = `{"example.com/cap/x": ["u1@"]}`
			set["app"] = map[string]any{"example.com/cap/x": []any{"u1@"}}
		}
		edit = func(d *Doc) error { return d.SetGrant(i, g) }
	case "nodeAttrs":
		a := NodeAttr{Target: pickList(r, "group:a", "u1@", "nas"), Attrs: pickList(r, "x", "y")}
		set["target"], set["attr"] = list(a.Target), list(a.Attrs)
		edit = func(d *Doc) error { return d.SetNodeAttr(i, a) }
	default:
		x := Test{Src: pick(r, "group:a", "u1@"), Proto: pick(r, "", "tcp"), Accept: pickList(r, "nas:80", "tag:x:22"), Deny: pickList(r, "nas:81", "pi:22")}
		set["src"], set["proto"] = x.Src, nil
		if x.Proto != "" {
			set["proto"] = x.Proto
		}
		opt("accept", x.Accept)
		opt("deny", x.Deny)
		edit = func(d *Doc) error { return d.SetTest(i, x) }
	}
	return randomEdit{fmt.Sprintf("set %s %d %v", key, i, set), edit,
		func(m map[string]any) error {
			o := map[string]any{}
			if i < 0 {
				m[key] = append(l, o)
			} else {
				var err error
				if o, err = ruleModel(m, key, i); err != nil {
					return err
				}
			}
			for k, v := range set {
				if v == nil {
					delete(o, k)
				} else {
					o[k] = v
				}
			}
			return nil
		}}
}
