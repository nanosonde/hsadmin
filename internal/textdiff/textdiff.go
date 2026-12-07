// Package textdiff compares two texts line by line (Myers' O(ND)
// algorithm) and groups the result into hunks with context, as unified
// diffs do.
package textdiff

import "strings"

// Op says what happened to a line.
type Op int

const (
	Equal Op = iota
	Delete
	Insert
)

// Line is one line of the edit script. Old and New are 1-based line
// numbers in the old and new text; 0 where the line does not exist.
type Line struct {
	Op   Op
	Text string
	Old  int
	New  int
}

// Hunk is a run of changes with surrounding context lines.
type Hunk struct {
	OldStart, OldLines int
	NewStart, NewLines int
	Lines              []Line
}

// maxEdits bounds the work (and the trace's memory, about maxEdits²
// ints). Beyond it the remaining middle part is shown as replaced as a
// whole: still correct, just not minimal.
const maxEdits = 1000

// split cuts text into lines. A final newline does not start another line.
func split(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n")
}

// Compare returns the full edit script turning a into b.
func Compare(a, b string) []Line {
	al, bl := split(a), split(b)
	// Common prefix and suffix need no search.
	pre := 0
	for pre < len(al) && pre < len(bl) && al[pre] == bl[pre] {
		pre++
	}
	suf := 0
	for suf < len(al)-pre && suf < len(bl)-pre && al[len(al)-1-suf] == bl[len(bl)-1-suf] {
		suf++
	}
	out := make([]Line, 0, len(al)+len(bl)-pre-suf)
	for i := 0; i < pre; i++ {
		out = append(out, Line{Equal, al[i], i + 1, i + 1})
	}
	for _, l := range middle(al[pre:len(al)-suf], bl[pre:len(bl)-suf]) {
		if l.Old > 0 {
			l.Old += pre
		}
		if l.New > 0 {
			l.New += pre
		}
		out = append(out, l)
	}
	for i := 0; i < suf; i++ {
		oi, ni := len(al)-suf+i, len(bl)-suf+i
		out = append(out, Line{Equal, al[oi], oi + 1, ni + 1})
	}
	return out
}

// middle runs Myers' search on a and b (no common prefix or suffix).
func middle(a, b []string) []Line {
	n, m := len(a), len(b)
	if n == 0 || m == 0 {
		return replaceAll(a, b)
	}
	limit := min(n+m, maxEdits)
	off := limit + 1
	v := make([]int, 2*off+1) // v[off+k]: furthest x on diagonal k
	// trace[d] is v[-(d-1)..d-1] before step d.
	trace := make([][]int, 0, 16)
	found := false
	for d := 0; d <= limit && !found; d++ {
		snap := make([]int, max(2*d-1, 0))
		if d > 0 {
			copy(snap, v[off-(d-1):off+d])
		}
		trace = append(trace, snap)
		for k := -d; k <= d; k += 2 {
			var x int
			if k == -d || (k != d && v[off+k-1] < v[off+k+1]) {
				x = v[off+k+1]
			} else {
				x = v[off+k-1] + 1
			}
			y := x - k
			for x < n && y < m && a[x] == b[y] {
				x++
				y++
			}
			v[off+k] = x
			if x >= n && y >= m {
				found = true
				break
			}
		}
	}
	if !found {
		return replaceAll(a, b)
	}

	// Walk back from (n, m), collecting the script in reverse.
	rev := make([]Line, 0, n+m)
	x, y := n, m
	for d := len(trace) - 1; d > 0; d-- {
		snap := trace[d]
		at := func(k int) int { return snap[k+d-1] }
		k := x - y
		var pk int
		if k == -d || (k != d && at(k-1) < at(k+1)) {
			pk = k + 1
		} else {
			pk = k - 1
		}
		px := at(pk)
		py := px - pk
		for x > px && y > py {
			x--
			y--
			rev = append(rev, Line{Equal, a[x], x + 1, y + 1})
		}
		if x == px {
			y--
			rev = append(rev, Line{Insert, b[y], 0, y + 1})
		} else {
			x--
			rev = append(rev, Line{Delete, a[x], x + 1, 0})
		}
	}
	for x > 0 && y > 0 {
		x--
		y--
		rev = append(rev, Line{Equal, a[x], x + 1, y + 1})
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev
}

func replaceAll(a, b []string) []Line {
	out := make([]Line, 0, len(a)+len(b))
	for i, l := range a {
		out = append(out, Line{Delete, l, i + 1, 0})
	}
	for i, l := range b {
		out = append(out, Line{Insert, l, 0, i + 1})
	}
	return out
}

// Hunks groups the changes of script with up to context unchanged lines
// around each. Changes closer than 2*context lines share a hunk.
func Hunks(script []Line, context int) []Hunk {
	var hunks []Hunk
	n := len(script)
	i := 0
	for i < n {
		for i < n && script[i].Op == Equal {
			i++
		}
		if i == n {
			break
		}
		start := max(i-context, 0)
		end := i // exclusive end of the last change seen
		for j := i; j < n; j++ {
			if script[j].Op != Equal {
				end = j + 1
			} else if j-end >= 2*context {
				break
			}
		}
		stop := min(end+context, n)
		h := Hunk{Lines: script[start:stop]}
		for _, l := range h.Lines {
			if l.Old > 0 {
				if h.OldStart == 0 {
					h.OldStart = l.Old
				}
				h.OldLines++
			}
			if l.New > 0 {
				if h.NewStart == 0 {
					h.NewStart = l.New
				}
				h.NewLines++
			}
		}
		hunks = append(hunks, h)
		i = stop
	}
	return hunks
}

// Count returns how many lines script adds and removes.
func Count(script []Line) (added, removed int) {
	for _, l := range script {
		switch l.Op {
		case Insert:
			added++
		case Delete:
			removed++
		}
	}
	return
}
