package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPassword(t *testing.T) {
	if _, err := HashPassword("short"); err != ErrPasswordLength {
		t.Fatalf("short password: %v", err)
	}
	if err := CheckPasswordRules("äöüäöüäöüäöü"); err != nil {
		t.Fatalf("12 non-ASCII characters refused: %v", err)
	}
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("hash format: %s", h)
	}
	if !VerifyPassword(h, "correct horse battery") {
		t.Fatal("right password refused")
	}
	if VerifyPassword(h, "correct horse batterY") {
		t.Fatal("wrong password accepted")
	}
	h2, _ := HashPassword("correct horse battery")
	if h == h2 {
		t.Fatal("same salt twice")
	}
	for _, bad := range []string{"", "x", "$argon2i$v=19$m=65536,t=3,p=2$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
		strings.Replace(h, "m=65536", "m=99999999", 1), strings.Replace(h, "t=3", "t=0", 1)} {
		if VerifyPassword(bad, "correct horse battery") {
			t.Fatalf("malformed hash %q accepted", bad)
		}
	}
}

func TestSessionsPersist(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	path := filepath.Join(t.TempDir(), "sessions.json")
	s, err := NewSessions(path, clock)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := s.Create()
	b, _ := s.Create()
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), a) {
		t.Fatal("session ID stored in clear")
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}

	s2, err := NewSessions(path, clock)
	if err != nil {
		t.Fatal(err)
	}
	if !s2.Valid(a) || !s2.Valid(b) || s2.Valid("nope") || s2.Valid("") {
		t.Fatal("sessions not restored")
	}
	if err := s2.DeleteOthers(a); err != nil {
		t.Fatal(err)
	}
	if !s2.Valid(a) || s2.Valid(b) {
		t.Fatal("DeleteOthers")
	}
	_ = s2.Delete(a)
	if s2.Valid(a) {
		t.Fatal("Delete")
	}

	c, _ := s2.Create()
	now = now.Add(SessionIdle - time.Minute)
	if !s2.Valid(c) {
		t.Fatal("expired too early")
	}
	now = now.Add(SessionIdle - time.Minute) // used recently, so still valid
	if !s2.Valid(c) {
		t.Fatal("use did not extend the session")
	}
	now = now.Add(SessionIdle + time.Minute)
	if s2.Valid(c) {
		t.Fatal("idle session still valid")
	}
}

func TestSessionsBrokenFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.json")
	_ = os.WriteFile(path, []byte("{broken"), 0o600)
	s, err := NewSessions(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.Valid("x") {
		t.Fatal("valid session from broken file")
	}
}

func TestLimiter(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	l := NewLimiter(func() time.Time { return now })
	for i := 0; i < perClient; i++ {
		if l.Wait("a") != 0 {
			t.Fatalf("blocked after %d failures", i)
		}
		l.Fail("a")
	}
	if w := l.Wait("a"); w != window {
		t.Fatalf("wait %v", w)
	}
	if l.Wait("b") != 0 {
		t.Fatal("other client blocked")
	}
	now = now.Add(window + time.Second)
	if l.Wait("a") != 0 {
		t.Fatal("still blocked after the window")
	}
	l.Fail("a")
	l.Succeed("a")
	if l.Wait("a") != 0 {
		t.Fatal("success did not clear")
	}

	for i := 0; i < global; i++ {
		l.Fail(string(rune('A' + i%40)))
	}
	if l.Wait("fresh") == 0 {
		t.Fatal("global limit not applied")
	}
}
