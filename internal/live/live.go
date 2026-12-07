// Package live polls headscale and tells subscribers when anything they show
// has changed, so the UI can push updates over server-sent events.
package live

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nanosonde/hsadmin/internal/headscale"
)

// Source is what the poller reads. *headscale.Client implements it.
type Source interface {
	Nodes(ctx context.Context) ([]headscale.Node, error)
	APIKeys(ctx context.Context) ([]headscale.APIKey, error)
	Version(ctx context.Context) (headscale.Version, error)
	APIKey() string
}

// Snapshot is the state after the latest poll. Treat it as read-only.
type Snapshot struct {
	// Gen increases whenever anything below changes (except FetchedAt).
	Gen uint64
	// Configured is false until a Source is set.
	Configured bool
	// Version is the headscale version, e.g. "v0.29.8".
	Version string
	// Nodes, sorted by display name.
	Nodes []headscale.Node
	// Changed maps node IDs to when the poller last saw them change. Nodes
	// present in the first poll have no entry.
	Changed map[string]time.Time
	// APIKey is the listed entry of the key in use, if headscale lists it.
	APIKey *headscale.APIKey
	// FetchedAt is when nodes were last fetched successfully.
	FetchedAt time.Time
	// Err is the error of the latest poll, if it failed.
	Err error
}

// Poller fetches nodes and API keys on an interval.
type Poller struct {
	interval time.Duration
	now      func() time.Time

	// pollMu serializes polls, so a slow older fetch cannot overwrite a
	// newer one (handlers poll right after a change).
	pollMu sync.Mutex

	mu     sync.Mutex
	src    Source
	srcGen uint64 // bumped by SetSource, so stale polls are discarded
	snap   Snapshot
	hashes map[string][32]byte
	keyID  string
	subs   map[chan struct{}]struct{}
	kick   chan struct{}
}

// New returns a poller. Call Run to start it.
func New(interval time.Duration) *Poller {
	return &Poller{
		interval: interval,
		now:      time.Now,
		subs:     map[chan struct{}]struct{}{},
		kick:     make(chan struct{}, 1),
	}
}

// SetSource switches to another headscale server (or key) and polls at once.
// nil means "not configured".
func (p *Poller) SetSource(src Source) {
	p.mu.Lock()
	p.src = src
	p.srcGen++
	p.hashes = nil
	p.keyID = ""
	p.snap = Snapshot{Gen: p.snap.Gen + 1, Configured: src != nil}
	p.notifyLocked()
	p.mu.Unlock()
	p.Refresh()
}

// Refresh asks Run to poll now.
func (p *Poller) Refresh() {
	select {
	case p.kick <- struct{}{}:
	default:
	}
}

// Snapshot returns the current state.
func (p *Poller) Snapshot() Snapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.snap
}

// Subscribe returns a channel that receives a value after each change. The
// channel is buffered: a slow subscriber sees one pending notification, not
// every change. Call cancel when done.
func (p *Poller) Subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	p.mu.Lock()
	p.subs[ch] = struct{}{}
	p.mu.Unlock()
	return ch, func() {
		p.mu.Lock()
		delete(p.subs, ch)
		p.mu.Unlock()
	}
}

// Run polls until ctx ends.
func (p *Poller) Run(ctx context.Context) {
	t := time.NewTicker(p.interval)
	defer t.Stop()
	p.Poll(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-p.kick:
			t.Reset(p.interval)
		}
		p.Poll(ctx)
	}
}

// Poll fetches once and updates the snapshot. It is safe to call while Run
// is polling; concurrent polls run one after the other.
func (p *Poller) Poll(ctx context.Context) {
	p.pollMu.Lock()
	defer p.pollMu.Unlock()
	p.mu.Lock()
	src, gen, version := p.src, p.srcGen, p.snap.Version
	p.mu.Unlock()
	if src == nil {
		return
	}

	ctx, cancel := context.WithTimeout(ctx, p.interval+10*time.Second)
	defer cancel()
	var nodes []headscale.Node
	var err error
	if version == "" {
		// Once per source: refuse versions whose API this build does not know.
		var v headscale.Version
		if v, err = src.Version(ctx); err == nil {
			if err = headscale.CheckSupported(v); err == nil {
				version = v.Version
			}
		}
	}
	if err == nil {
		nodes, err = src.Nodes(ctx)
	}
	var key *headscale.APIKey
	if err == nil {
		// The key list only feeds the expiry warning; its failure is not fatal.
		if keys, kerr := src.APIKeys(ctx); kerr == nil {
			for i := range keys {
				if keys[i].Matches(src.APIKey()) {
					key = &keys[i]
					break
				}
			}
		}
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if gen != p.srcGen {
		return // the source changed while we were fetching
	}
	if err != nil {
		if p.snap.Err == nil || p.snap.Err.Error() != err.Error() {
			p.snap.Err = err
			p.snap.Gen++
			p.notifyLocked()
		}
		return
	}
	p.snap.Version = version
	p.apply(nodes, key)
}

// apply merges a successful fetch into the snapshot. p.mu must be held.
func (p *Poller) apply(nodes []headscale.Node, key *headscale.APIKey) {
	now := p.now()
	first := p.hashes == nil
	changed := p.snap.Err != nil
	hashes := make(map[string][32]byte, len(nodes))
	marks := make(map[string]time.Time, len(nodes))
	for _, n := range nodes {
		h := nodeHash(n)
		hashes[n.ID] = h
		old, seen := p.hashes[n.ID]
		switch {
		case first:
		case !seen || old != h:
			marks[n.ID] = now
			changed = true
		default:
			if t, ok := p.snap.Changed[n.ID]; ok {
				marks[n.ID] = t
			}
		}
	}
	if len(hashes) != len(p.hashes) {
		changed = true // a node was removed (or this is the first poll)
	}
	keyID := ""
	if key != nil {
		keyID = key.ID + "|" + timeString(key.Expiration)
	}
	if keyID != p.keyID {
		changed = true
	}

	sort.SliceStable(nodes, func(i, j int) bool {
		return strings.ToLower(nodes[i].DisplayName()) < strings.ToLower(nodes[j].DisplayName())
	})
	p.hashes = hashes
	p.keyID = keyID
	p.snap.Nodes = nodes
	p.snap.Changed = marks
	p.snap.APIKey = key
	p.snap.FetchedAt = now
	p.snap.Err = nil
	if changed {
		p.snap.Gen++
		p.notifyLocked()
	}
}

func (p *Poller) notifyLocked() {
	for ch := range p.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// nodeHash identifies a node's visible state. LastSeen is left out: online
// nodes update it constantly, and relative times are refreshed separately.
func nodeHash(n headscale.Node) [32]byte {
	n.LastSeen = nil
	data, _ := json.Marshal(n)
	return sha256.Sum256(data)
}

func timeString(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}
