package policy

import (
	"bytes"
	"strings"

	"github.com/tailscale/hujson"
)

// Comments and whitespace in hujson live between values: an element's
// BeforeExtra is everything after the preceding "[", "{" or ",", and a
// container's AfterExtra is everything after the last "," (or value) up to
// "]" or "}". A comment on the same line after a comma therefore belongs to
// the *next* element's BeforeExtra, although it describes the previous one.
// split separates that same-line part from the rest, so edits can keep each
// comment with the entry it describes.

// split returns the part of b on the current line that holds comments (the
// trailing comment of the previous entry) and the rest, which starts at the
// line break.
func split(b []byte) (same, rest []byte) {
	i := 0
	end := 0 // end of the last comment on this line
	for i < len(b) {
		switch {
		case b[i] == ' ' || b[i] == '\t':
			i++
		case bytes.HasPrefix(b[i:], []byte("//")):
			j := bytes.IndexByte(b[i:], '\n')
			if j < 0 {
				return b, nil
			}
			return b[:i+j], b[i+j:]
		case bytes.HasPrefix(b[i:], []byte("/*")):
			j := bytes.Index(b[i+2:], []byte("*/"))
			if j < 0 {
				return b, nil
			}
			block := b[i : i+2+j+2]
			if bytes.ContainsAny(block, "\r\n") {
				// A block comment over several lines leads the next entry.
				return b[:end], b[end:]
			}
			i += len(block)
			end = i
		default:
			return b[:end], b[end:]
		}
	}
	return b[:end], b[end:]
}

// join puts same before rest, keeping a line comment's line break.
func join(same, rest []byte) hujson.Extra {
	out := make([]byte, 0, len(same)+len(rest)+1)
	out = append(out, same...)
	if hasLineComment(same) && !bytes.HasPrefix(rest, []byte("\n")) && !bytes.HasPrefix(rest, []byte("\r\n")) {
		out = append(out, '\n')
	}
	return append(out, rest...)
}

func hasLineComment(b []byte) bool { return bytes.Contains(b, []byte("//")) }

func isSpace(b []byte) bool { return len(bytes.TrimSpace(b)) == 0 }

// indentOf returns the indentation after the last line break of b.
func indentOf(b []byte) (string, bool) {
	i := bytes.LastIndexByte(b, '\n')
	if i < 0 {
		return "", false
	}
	ind := b[i+1:]
	if !isSpace(ind) {
		return "", false
	}
	return string(ind), true
}

// seq is an object or array seen as a list of entries.
type seq interface {
	Len() int
	// Before is the extra before entry i; Before(Len()) is the extra
	// before the closing bracket.
	Before(i int) *hujson.Extra
	// After is the extra between entry i's value and its comma. On the last
	// entry, nil means "no trailing comma".
	After(i int) *hujson.Extra
	Swap(i, j int)
	Delete(i int)
}

type arraySeq struct{ a *hujson.Array }

func (s arraySeq) Len() int { return len(s.a.Elements) }
func (s arraySeq) Before(i int) *hujson.Extra {
	if i == len(s.a.Elements) {
		return &s.a.AfterExtra
	}
	return &s.a.Elements[i].BeforeExtra
}
func (s arraySeq) After(i int) *hujson.Extra { return &s.a.Elements[i].AfterExtra }
func (s arraySeq) Swap(i, j int)             { s.a.Elements[i], s.a.Elements[j] = s.a.Elements[j], s.a.Elements[i] }
func (s arraySeq) Delete(i int)              { s.a.Elements = append(s.a.Elements[:i], s.a.Elements[i+1:]...) }

type objectSeq struct{ o *hujson.Object }

func (s objectSeq) Len() int { return len(s.o.Members) }
func (s objectSeq) Before(i int) *hujson.Extra {
	if i == len(s.o.Members) {
		return &s.o.AfterExtra
	}
	return &s.o.Members[i].Name.BeforeExtra
}
func (s objectSeq) After(i int) *hujson.Extra { return &s.o.Members[i].Value.AfterExtra }
func (s objectSeq) Swap(i, j int)             { s.o.Members[i], s.o.Members[j] = s.o.Members[j], s.o.Members[i] }
func (s objectSeq) Delete(i int)              { s.o.Members = append(s.o.Members[:i], s.o.Members[i+1:]...) }

// trailing returns the comment on the same line after entry i.
func trailing(s seq, i int) []byte {
	same, _ := split(*s.Before(i + 1))
	return same
}

// remove deletes entry i with its leading comments and its trailing
// same-line comment.
func remove(s seq, i int) {
	n := s.Len()
	prevSame, lead := split(*s.Before(i))
	lastAfterNil := *s.After(n - 1) == nil
	next := s.Before(i + 1)
	_, rest := split(*next)
	switch {
	case n == 1 && isSpace(rest):
		rest = nil // the container becomes "[]" or "{}"
	case i < n-1 && isSpace(rest) && isSpace(lead):
		// The next entry takes the removed one's place and spacing: no
		// "[ "b"]" after removing "a".
		rest = lead
	}
	*next = join(prevSame, rest)
	s.Delete(i)
	if i == n-1 && n > 1 {
		// Keep the trailing-comma style on the new last entry.
		last := s.After(n - 2)
		switch {
		case lastAfterNil:
			*last = nil
		case *last == nil:
			*last = hujson.Extra{}
		}
	}
}

// swapNext exchanges entries i and i+1 with their comments.
func swapNext(s seq, i int) {
	n := s.Len()
	prevSame, leadI := split(*s.Before(i))
	sameI, leadJ := split(*s.Before(i + 1))
	nextExtra := s.Before(i + 2)
	sameJ, rest := split(*nextExtra)
	lastAfterNil := *s.After(n - 1) == nil
	s.Swap(i, i+1)
	*s.Before(i) = join(prevSame, leadJ)
	*s.Before(i + 1) = join(sameJ, leadI)
	*nextExtra = join(sameI, rest)
	if i+1 == n-1 {
		last := s.After(n - 1)
		switch {
		case lastAfterNil:
			*last = nil
		case *last == nil:
			*last = hujson.Extra{}
		}
		if prev := s.After(i); *prev != nil && isSpace(*prev) {
			*prev = nil
		}
	}
}

// layout decides where a new entry goes: before is its BeforeExtra, closing
// the container's new closing extra, comma whether it gets a trailing comma.
func (d *Doc) layout(s seq, depth int, block bool) (before, closing hujson.Extra, comma bool) {
	n := s.Len()
	same, rest := split(*s.Before(n))
	if n > 0 {
		comma = *s.After(n - 1) != nil
		_, lead := split(*s.Before(n - 1))
		if ind, ok := indentOf(lead); ok {
			return join(same, []byte("\n"+ind)), hujson.Extra(rest), comma
		}
		if n > 1 && isSpace(lead) {
			return join(same, lead), hujson.Extra(rest), comma
		}
		return join(same, []byte(" ")), hujson.Extra(rest), comma
	}
	if block && d.multiline {
		closing = hujson.Extra(rest)
		if _, ok := indentOf(rest); !ok {
			closing = join(nil, []byte("\n"+strings.Repeat(d.unit, depth)))
		}
		return join(same, []byte("\n"+strings.Repeat(d.unit, depth+1))), closing, d.comma
	}
	return hujson.Extra(same), hujson.Extra(rest), false
}

// appendElement adds v at the end of the array at depth.
func (d *Doc) appendElement(a *hujson.Array, depth int, v hujson.Value, block bool) {
	s := arraySeq{a}
	before, closing, comma := d.layout(s, depth, block)
	v.BeforeExtra = before
	v.AfterExtra = nil
	if comma {
		v.AfterExtra = hujson.Extra{}
	}
	a.AfterExtra = closing
	a.Elements = append(a.Elements, v)
}

// appendMember adds name: v at the end of the object at depth.
func (d *Doc) appendMember(o *hujson.Object, depth int, name string, v hujson.Value, block bool) {
	s := objectSeq{o}
	before, closing, comma := d.layout(s, depth, block)
	m := hujson.ObjectMember{
		Name:  hujson.Value{BeforeExtra: before, Value: hujson.String(name)},
		Value: v,
	}
	m.Value.BeforeExtra = hujson.Extra(" ")
	m.Value.AfterExtra = nil
	if comma {
		m.Value.AfterExtra = hujson.Extra{}
	}
	o.AfterExtra = closing
	o.Members = append(o.Members, m)
}

// stringArray builds ["a", "b"] on one line.
func stringArray(items []string) *hujson.Array {
	a := &hujson.Array{}
	for i, s := range items {
		v := hujson.Value{Value: hujson.String(s)}
		if i > 0 {
			v.BeforeExtra = hujson.Extra(" ")
		}
		a.Elements = append(a.Elements, v)
	}
	return a
}

// setStrings makes the array in v hold items. Entries that stay keep their
// comments; if the result would not be in the order given, the array is
// rebuilt.
func setStrings(v *hujson.Value, items []string) {
	a, ok := v.Value.(*hujson.Array)
	if !ok {
		v.Value = stringArray(items)
		return
	}
	var old []string
	for _, e := range a.Elements {
		l, ok := e.Value.(hujson.Literal)
		if !ok || l.Kind() != '"' {
			v.Value = stringArray(items)
			return
		}
		old = append(old, l.String())
	}
	want := map[string]bool{}
	for _, s := range items {
		want[s] = true
	}
	seen := map[string]bool{}
	var keep []string
	for _, s := range old {
		if want[s] && !seen[s] {
			keep = append(keep, s)
		}
		seen[s] = true
	}
	result := append([]string{}, keep...)
	for _, s := range items {
		if !seen[s] {
			result = append(result, s)
		}
	}
	if !equalStrings(result, items) {
		a.Elements = stringArray(items).Elements
		if isSpace(a.AfterExtra) {
			a.AfterExtra = nil // comments before "]" stay
		}
		return
	}
	// Remove from the end so indices stay valid.
	seen = map[string]bool{}
	drop := make([]bool, len(old))
	for i, s := range old {
		drop[i] = !want[s] || seen[s]
		seen[s] = true
	}
	for i := len(old) - 1; i >= 0; i-- {
		if drop[i] {
			remove(arraySeq{a}, i)
		}
	}
	for _, s := range items {
		if !containsString(old, s) {
			// Strings go on one line unless the array already has a layout.
			(&Doc{}).appendElement(a, 0, hujson.Value{Value: hujson.String(s)}, false)
		}
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
