// Package policyhistory keeps the ACL policies hsadmin saved, as
// plain files: <dir>/<UTC time>_<hash>.hujson with the text and a .json
// file with its metadata. Only the newest versions are kept.
package policyhistory

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nanosonde/hsadmin/internal/atomicfile"
)

// Keep is how many versions a Store keeps by default.
const Keep = 200

// Kind says how a version came into the history.
type Kind string

const (
	// Saved is a version saved through hsadmin.
	Saved Kind = "saved"
	// Found is the version that was on the server before a save, when the
	// history did not have it yet (changed elsewhere, or the first save).
	Found Kind = "found"
)

// ErrNotFound means there is no version with this ID.
var ErrNotFound = errors.New("no such policy version")

// Entry describes one stored version.
type Entry struct {
	ID     string    `json:"-"`
	Server string    `json:"server"`
	Kind   Kind      `json:"kind"`
	Time   time.Time `json:"time"`
	// UpdatedAt is headscale's time stamp for this version, if known.
	UpdatedAt *time.Time `json:"updatedAt,omitempty"`
	SHA256    string     `json:"sha256"`
	Size      int        `json:"size"`
	Lines     int        `json:"lines"`
	// RestoredFrom is the ID of the version this save restored.
	RestoredFrom string `json:"restoredFrom,omitempty"`
}

// Hash returns the hex SHA-256 of text.
func Hash(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// Store is a history directory. It is safe for concurrent use within one
// process.
type Store struct {
	dir  string
	keep int
	now  func() time.Time
	mu   sync.Mutex
}

// New returns a store in dir (created on the first Add). now may be nil.
func New(dir string, now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{dir: dir, keep: Keep, now: now}
}

var idPattern = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}\.[0-9]{3}Z_[0-9a-f]{12}$`)

// ValidID reports whether id has the form of a version ID, so it can be
// used in a file name.
func ValidID(id string) bool { return idPattern.MatchString(id) }

// Add stores text with e's Server, Kind, UpdatedAt and RestoredFrom; the
// other fields are filled in. It then drops the oldest versions beyond the
// limit.
func (s *Store) Add(e Entry, text string) (Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e.Time = s.now().UTC()
	e.SHA256 = Hash(text)
	e.Size = len(text)
	e.Lines = strings.Count(text, "\n")
	if text != "" && !strings.HasSuffix(text, "\n") {
		e.Lines++
	}
	e.ID = e.Time.Format("20060102T150405.000Z") + "_" + e.SHA256[:12]
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return e, fmt.Errorf("create history directory: %w", err)
	}
	meta, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return e, err
	}
	// The text first: a .json file always has its text.
	if err := atomicfile.Write(filepath.Join(s.dir, e.ID+".hujson"), []byte(text), 0o600); err != nil {
		return e, err
	}
	if err := atomicfile.Write(filepath.Join(s.dir, e.ID+".json"), append(meta, '\n'), 0o600); err != nil {
		return e, err
	}
	return e, s.prune()
}

// ids returns the stored version IDs, oldest first.
func (s *Store) ids() ([]string, error) {
	des, err := os.ReadDir(s.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read history directory: %w", err)
	}
	var ids []string
	for _, de := range des {
		if id, ok := strings.CutSuffix(de.Name(), ".json"); ok && ValidID(id) && de.Type().IsRegular() {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids) // the time prefix sorts chronologically
	return ids, nil
}

func (s *Store) prune() error {
	ids, err := s.ids()
	if err != nil || len(ids) <= s.keep {
		return err
	}
	for _, id := range ids[:len(ids)-s.keep] {
		// Metadata first, so a half-pruned version is invisible.
		if err := os.Remove(filepath.Join(s.dir, id+".json")); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err := os.Remove(filepath.Join(s.dir, id+".hujson")); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (s *Store) meta(id string) (Entry, error) {
	var e Entry
	data, err := os.ReadFile(filepath.Join(s.dir, id+".json"))
	if errors.Is(err, fs.ErrNotExist) {
		return e, ErrNotFound
	}
	if err != nil {
		return e, err
	}
	if err := json.Unmarshal(data, &e); err != nil {
		return e, fmt.Errorf("history entry %s: %w", id, err)
	}
	e.ID = id
	return e, nil
}

// List returns the versions recorded for server, newest first. Unreadable
// entries are skipped.
func (s *Store) List(server string) ([]Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids, err := s.ids()
	if err != nil {
		return nil, err
	}
	var out []Entry
	for i := len(ids) - 1; i >= 0; i-- {
		e, err := s.meta(ids[i])
		if err == nil && e.Server == server {
			out = append(out, e)
		}
	}
	return out, nil
}

// Latest returns the newest version recorded for server; ok is false if
// there is none.
func (s *Store) Latest(server string) (e Entry, ok bool, err error) {
	list, err := s.List(server)
	if err != nil || len(list) == 0 {
		return Entry{}, false, err
	}
	return list[0], true, nil
}

// Get returns a version and its text. It fails with ErrNotFound for unknown
// or malformed IDs and for a text whose hash does not match.
func (s *Store) Get(id string) (Entry, string, error) {
	if !ValidID(id) {
		return Entry{}, "", ErrNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.meta(id)
	if err != nil {
		return e, "", err
	}
	data, err := os.ReadFile(filepath.Join(s.dir, id+".hujson"))
	if errors.Is(err, fs.ErrNotExist) {
		return e, "", ErrNotFound
	}
	if err != nil {
		return e, "", err
	}
	if Hash(string(data)) != e.SHA256 {
		return e, "", fmt.Errorf("history entry %s: the text does not match its recorded hash", id)
	}
	return e, string(data), nil
}
