package textdiff

import (
	"math/rand"
	"strings"
	"testing"
)

// rebuild returns the old and new text the script describes, and checks
// its line numbers.
func rebuild(t *testing.T, script []Line) (string, string) {
	t.Helper()
	var a, b []string
	for _, l := range script {
		if l.Op != Insert {
			a = append(a, l.Text)
			if l.Old != len(a) {
				t.Fatalf("old number %d, want %d", l.Old, len(a))
			}
		}
		if l.Op != Delete {
			b = append(b, l.Text)
			if l.New != len(b) {
				t.Fatalf("new number %d, want %d", l.New, len(b))
			}
		}
	}
	return strings.Join(a, "\n"), strings.Join(b, "\n")
}

// lcs is the reference length of the longest common subsequence.
func lcs(a, b []string) int {
	prev := make([]int, len(b)+1)
	for i := range a {
		cur := make([]int, len(b)+1)
		for j := range b {
			if a[i] == b[j] {
				cur[j+1] = prev[j] + 1
			} else {
				cur[j+1] = max(prev[j+1], cur[j])
			}
		}
		prev = cur
	}
	return prev[len(b)]
}

func TestCompareIsCorrectAndMinimal(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	words := []string{"a", "b", "c", "{", "}", ""}
	gen := func() []string {
		l := make([]string, rng.Intn(12))
		for i := range l {
			l[i] = words[rng.Intn(len(words))]
		}
		return l
	}
	for i := 0; i < 3000; i++ {
		al, bl := gen(), gen()
		a, b := strings.Join(al, "\n"), strings.Join(bl, "\n")
		script := Compare(a, b)
		ga, gb := rebuild(t, script)
		if ga != strings.Join(split(a), "\n") || gb != strings.Join(split(b), "\n") {
			t.Fatalf("script does not rebuild:\n%q\n%q\n%+v", a, b, script)
		}
		add, del := Count(script)
		want := len(split(a)) + len(split(b)) - 2*lcs(split(a), split(b))
		if add+del != want {
			t.Fatalf("%q → %q: %d edits, minimal is %d", a, b, add+del, want)
		}
	}
}

func TestCompareFallsBackBeyondLimit(t *testing.T) {
	var a, b []string
	for i := 0; i < maxEdits; i++ {
		a = append(a, "old")
		b = append(b, "new")
	}
	script := Compare(strings.Join(a, "\n"), strings.Join(b, "\n"))
	add, del := Count(script)
	if add != maxEdits || del != maxEdits {
		t.Fatalf("add %d del %d", add, del)
	}
	rebuild(t, script)
}

func TestFinalNewlineIgnored(t *testing.T) {
	if add, del := Count(Compare("a\nb\n", "a\nb")); add+del != 0 {
		t.Fatalf("final newline counted as a change")
	}
}

func TestHunks(t *testing.T) {
	var a []string
	for i := 1; i <= 20; i++ {
		a = append(a, string(rune('a'+i-1)))
	}
	b := append([]string{}, a...)
	b[1] = "B"                                              // line 2
	b[4] = "E"                                              // line 5: joins the first hunk
	b = append(b[:15], append([]string{"x"}, b[15:]...)...) // insert after line 15
	hs := Hunks(Compare(strings.Join(a, "\n"), strings.Join(b, "\n")), 2)
	if len(hs) != 2 {
		t.Fatalf("got %d hunks: %+v", len(hs), hs)
	}
	h := hs[0]
	if h.OldStart != 1 || h.OldLines != 7 || h.NewStart != 1 || h.NewLines != 7 {
		t.Errorf("hunk 1 = %d,%d %d,%d", h.OldStart, h.OldLines, h.NewStart, h.NewLines)
	}
	h = hs[1]
	if h.OldStart != 14 || h.OldLines != 4 || h.NewStart != 14 || h.NewLines != 5 || h.Lines[2].Op != Insert {
		t.Errorf("hunk 2 = %d,%d %d,%d %+v", h.OldStart, h.OldLines, h.NewStart, h.NewLines, h.Lines)
	}
	if len(Hunks(Compare("x", "x"), 3)) != 0 {
		t.Error("equal texts give hunks")
	}
}
