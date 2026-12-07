package policyhistory

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func clock() func() time.Time {
	t := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	return func() time.Time {
		t = t.Add(1500 * time.Millisecond)
		return t
	}
}

func TestAddListGet(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "policy-history")
	s := New(dir, clock())
	if l, err := s.List("https://a"); err != nil || len(l) != 0 {
		t.Fatalf("empty store: %v %v", l, err)
	}
	up := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	e1, err := s.Add(Entry{Server: "https://a", Kind: Found, UpdatedAt: &up}, "{\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	if e1.ID != "20261205T100001.500Z_"+Hash("{\n}\n")[:12] || e1.Lines != 2 || e1.Size != 4 {
		t.Fatalf("entry: %+v", e1)
	}
	e2, _ := s.Add(Entry{Server: "https://a", Kind: Saved, RestoredFrom: e1.ID}, "x")
	_, _ = s.Add(Entry{Server: "https://b", Kind: Saved}, "y")

	l, err := s.List("https://a")
	if err != nil || len(l) != 2 || l[0].ID != e2.ID || l[1].ID != e1.ID || l[0].RestoredFrom != e1.ID || l[0].Lines != 1 {
		t.Fatalf("list: %+v %v", l, err)
	}
	if latest, ok, _ := s.Latest("https://b"); !ok || latest.Kind != Saved {
		t.Fatalf("latest b: %+v", latest)
	}
	e, text, err := s.Get(e1.ID)
	if err != nil || text != "{\n}\n" || e.UpdatedAt == nil || !e.UpdatedAt.Equal(up) {
		t.Fatalf("get: %+v %q %v", e, text, err)
	}
	fi, _ := os.Stat(filepath.Join(dir, e1.ID+".hujson"))
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}

	for _, bad := range []string{"", "../config", e1.ID + "/x", "20261205T100001.500Z_ABCDEF123456"} {
		if _, _, err := s.Get(bad); !errors.Is(err, ErrNotFound) {
			t.Errorf("Get(%q) = %v", bad, err)
		}
	}
	// A changed text is refused.
	_ = os.WriteFile(filepath.Join(dir, e1.ID+".hujson"), []byte("evil"), 0o600)
	if _, _, err := s.Get(e1.ID); err == nil {
		t.Error("tampered text accepted")
	}
}

func TestPrune(t *testing.T) {
	s := New(t.TempDir(), clock())
	s.keep = 3
	var ids []string
	for _, text := range []string{"1", "2", "3", "4", "5"} {
		e, err := s.Add(Entry{Server: "s", Kind: Saved}, text)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, e.ID)
	}
	l, _ := s.List("s")
	if len(l) != 3 || l[2].ID != ids[2] {
		t.Fatalf("after prune: %+v", l)
	}
	files, _ := os.ReadDir(s.dir)
	if len(files) != 6 {
		t.Errorf("%d files left, want 6", len(files))
	}
	if _, _, err := s.Get(ids[0]); !errors.Is(err, ErrNotFound) {
		t.Errorf("pruned version still readable: %v", err)
	}
}
