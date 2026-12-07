package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sync"
	"time"

	"github.com/nanosonde/hsadmin/internal/atomicfile"
)

// SessionIdle is how long an unused session stays valid.
const SessionIdle = 30 * 24 * time.Hour

// touchEvery limits how often a session's last use is written to disk.
const touchEvery = time.Hour

// Sessions keeps signed-in browsers. Only the SHA-256 of each session ID is
// kept, so a copy of the file does not sign anyone in. With an empty path
// the sessions live in memory only (desktop mode).
type Sessions struct {
	path string
	now  func() time.Time

	mu   sync.Mutex
	list map[string]session // key: hex SHA-256 of the ID
}

type session struct {
	Created  time.Time `json:"created"`
	LastUsed time.Time `json:"lastUsed"`
}

// NewSessions loads the sessions kept in path ("" for memory only).
// Expired entries are dropped. A missing file is an empty store.
func NewSessions(path string, now func() time.Time) (*Sessions, error) {
	if now == nil {
		now = time.Now
	}
	s := &Sessions{path: path, now: now, list: map[string]session{}}
	if path == "" {
		return s, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read sessions: %w", err)
	}
	if err := json.Unmarshal(data, &s.list); err != nil {
		// A broken file only signs everyone out.
		s.list = map[string]session{}
	}
	s.mu.Lock()
	s.expireLocked()
	s.mu.Unlock()
	return s, nil
}

func hashID(id string) string {
	h := sha256.Sum256([]byte(id))
	return hex.EncodeToString(h[:])
}

// NewID returns a random session or token value.
func NewID() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// Create starts a session and returns its ID.
func (s *Sessions) Create() (string, error) {
	id := NewID()
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked()
	s.list[hashID(id)] = session{Created: now, LastUsed: now}
	return id, s.saveLocked()
}

// Valid reports whether id is a live session and records its use.
func (s *Sessions) Valid(id string) bool {
	if id == "" {
		return false
	}
	k := hashID(id)
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.list[k]
	if !ok {
		return false
	}
	if now.Sub(e.LastUsed) > SessionIdle {
		delete(s.list, k)
		_ = s.saveLocked()
		return false
	}
	if now.Sub(e.LastUsed) > touchEvery {
		e.LastUsed = now
		s.list[k] = e
		_ = s.saveLocked()
	}
	return true
}

// Delete ends the session id.
func (s *Sessions) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.list, hashID(id))
	return s.saveLocked()
}

// DeleteOthers ends every session except keep.
func (s *Sessions) DeleteOthers(keep string) error {
	k := hashID(keep)
	s.mu.Lock()
	defer s.mu.Unlock()
	for h := range s.list {
		if h != k {
			delete(s.list, h)
		}
	}
	return s.saveLocked()
}

func (s *Sessions) expireLocked() {
	now := s.now()
	for k, e := range s.list {
		if now.Sub(e.LastUsed) > SessionIdle {
			delete(s.list, k)
		}
	}
}

func (s *Sessions) saveLocked() error {
	if s.path == "" {
		return nil
	}
	data, err := json.Marshal(s.list)
	if err != nil {
		return err
	}
	if err := atomicfile.Write(s.path, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("save sessions: %w", err)
	}
	return nil
}
