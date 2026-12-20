// Package live polls headscale and tells subscribers when anything they show
// has changed, so the UI can push updates over server-sent events.
package live

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nanosonde/hsadmin/internal/headscale"
)

// Source is what the poller reads. *headscale.Client implements it.
type Source interface {
	Nodes(ctx context.Context) ([]headscale.Node, error)
	Users(ctx context.Context) ([]headscale.User, error)
	PreAuthKeys(ctx context.Context) ([]headscale.PreAuthKey, error)
	// Policy returns headscale.ErrNoPolicy when there is none.
	Policy(ctx context.Context) (headscale.Policy, error)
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
	// Users, PreAuthKeys and the saved Policy as headscale returns them
	// (HasPolicy is false when there is none). They are fetched less often
	// than nodes (see listsEvery) and at once after a change made here.
	Users       []headscale.User
	PreAuthKeys []headscale.PreAuthKey
	Policy      headscale.Policy
	HasPolicy   bool
	// ListsAt is when Users, PreAuthKeys and Policy were last fetched; zero
	// until the first success.
	ListsAt time.Time
	// APIKey is the listed entry of the key in use, if headscale lists it.
	APIKey *headscale.APIKey
	// FetchedAt is when nodes were last fetched successfully.
	FetchedAt time.Time
	// Err is the error of the latest poll, if it failed.
	Err error
}

// keysEvery is how often the API key list is fetched. It only feeds the
// expiry warning, which counts in days.
const keysEvery = time.Hour

// listsEvery is how often the interval polls also fetch users, pre-auth
// keys and the policy. headscale checks the API key with a slow hash on every request, so
// each list costs real CPU there; hsadmin's own changes poll them at once,
// so only changes made elsewhere (CLI, a device using a key) wait for this.
const listsEvery = 30 * time.Second

// freshWait bounds how long Fresh holds up a page.
const freshWait = 3 * time.Second

// Poller fetches nodes on an interval while someone is subscribed, and the
// API keys now and then. Without subscribers it leaves headscale alone.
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
	lists  [32]byte // hash of the last fetched users, pre-auth keys and policy
	// polledAt is when the last poll ended, keysAt when the API keys and
	// listsAt when users, pre-auth keys and policy were last fetched; all are zero
	// for a new source.
	polledAt time.Time
	keysAt   time.Time
	listsAt  time.Time
	subs     map[chan struct{}]struct{}
	kick     chan struct{}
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
	p.polledAt, p.keysAt, p.listsAt = time.Time{}, time.Time{}, time.Time{}
	p.lists = [32]byte{}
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
// every change. Call cancel when done. Subscribing after an idle time polls
// at once.
func (p *Poller) Subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	p.mu.Lock()
	p.subs[ch] = struct{}{}
	stale := p.staleLocked(p.interval)
	p.mu.Unlock()
	if stale {
		p.Refresh()
	}
	return ch, func() {
		p.mu.Lock()
		delete(p.subs, ch)
		p.mu.Unlock()
	}
}

// staleLocked reports whether the last poll is older than age. p.mu must be
// held.
func (p *Poller) staleLocked(age time.Duration) bool {
	return p.src != nil && p.now().Sub(p.polledAt) > age
}

// Fresh polls if the poller has been idle, so a page does not start from an
// old state. It waits a few seconds at most; the poll then goes on and its
// result reaches the page through Subscribe.
func (p *Poller) Fresh(ctx context.Context) {
	age := 2 * p.interval
	p.mu.Lock()
	stale := p.staleLocked(age)
	p.mu.Unlock()
	if !stale {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.poll(context.WithoutCancel(ctx), age)
	}()
	t := time.NewTimer(freshWait)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
	case <-ctx.Done():
	}
}

// Run polls until ctx ends: on the interval while there are subscribers, and
// whenever Refresh asks for it.
func (p *Poller) Run(ctx context.Context) {
	t := time.NewTicker(p.interval)
	defer t.Stop()
	p.Poll(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.mu.Lock()
			idle := len(p.subs) == 0
			p.mu.Unlock()
			if idle {
				continue
			}
		case <-p.kick:
			t.Reset(p.interval)
		}
		p.Poll(ctx)
	}
}

// Poll fetches once, users, pre-auth keys and policy included, and updates the
// snapshot. It is safe to call while Run is polling; concurrent polls run one
// after the other.
func (p *Poller) Poll(ctx context.Context) { p.poll(ctx, -1) }

// poll is Poll, unless another poll ended within the last age. With age >= 0
// it fetches users, pre-auth keys and policy only when they are older than
// listsEvery.
func (p *Poller) poll(ctx context.Context, age time.Duration) {
	p.pollMu.Lock()
	defer p.pollMu.Unlock()
	p.mu.Lock()
	src, gen, version, key := p.src, p.srcGen, p.snap.Version, p.snap.APIKey
	needKeys := p.now().Sub(p.keysAt) >= keysEvery
	needLists := age < 0 || p.now().Sub(p.listsAt) >= listsEvery
	skip := src == nil || (age >= 0 && !p.staleLocked(age))
	p.mu.Unlock()
	if skip {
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
	var users []headscale.User
	var preAuthKeys []headscale.PreAuthKey
	var pol headscale.Policy
	hasPolicy := false
	if err == nil {
		// Side by side: each request waits for headscale's key check.
		var wg sync.WaitGroup
		var uerr, kerr, perr error
		if needLists {
			wg.Go(func() { users, uerr = src.Users(ctx) })
			wg.Go(func() { preAuthKeys, kerr = src.PreAuthKeys(ctx) })
			wg.Go(func() {
				pol, perr = src.Policy(ctx)
				hasPolicy = perr == nil
				if errors.Is(perr, headscale.ErrNoPolicy) {
					perr = nil
				}
			})
		}
		nodes, err = src.Nodes(ctx)
		wg.Wait()
		// The first error only: the status bar shows one, translated.
		for _, e := range []error{uerr, kerr, perr} {
			if err == nil {
				err = e
			}
		}
	}
	gotKeys := false
	if err == nil && needKeys {
		// The key list only feeds the expiry warning; its failure is not
		// fatal, the next poll tries again.
		if keys, kerr := src.APIKeys(ctx); kerr == nil {
			key, gotKeys = nil, true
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
	p.polledAt = p.now()
	if gotKeys {
		p.keysAt = p.polledAt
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
	if needLists {
		p.listsAt = p.polledAt
		p.applyLists(users, preAuthKeys, pol, hasPolicy)
	}
	p.apply(nodes, key)
}

// applyLists stores users, pre-auth keys and policy, counting a change as
// one for Gen (the machine rows show user names). p.mu must be held.
func (p *Poller) applyLists(users []headscale.User, keys []headscale.PreAuthKey, pol headscale.Policy, hasPolicy bool) {
	data, _ := json.Marshal(struct {
		U []headscale.User
		K []headscale.PreAuthKey
		P headscale.Policy
		H bool
	}{users, keys, pol, hasPolicy})
	h := sha256.Sum256(data)
	if h != p.lists || p.snap.ListsAt.IsZero() {
		p.lists = h
		p.snap.Gen++
		p.notifyLocked()
	}
	p.snap.Users, p.snap.PreAuthKeys, p.snap.ListsAt = users, keys, p.listsAt
	p.snap.Policy, p.snap.HasPolicy = pol, hasPolicy
}

// apply merges a successful fetch into the snapshot. p.mu must be held.
func (p *Poller) apply(nodes []headscale.Node, key *headscale.APIKey) {
	now := p.now()
	first := p.hashes == nil
	// The first success counts even without nodes: the page unlocks on it.
	changed := first || p.snap.Err != nil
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
