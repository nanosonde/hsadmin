package live

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nanosonde/hsadmin/internal/headscale"
)

type fakeSource struct {
	mu          sync.Mutex
	nodes       []headscale.Node
	users       []headscale.User
	preAuthKeys []headscale.PreAuthKey
	keys        []headscale.APIKey
	err         error
	listErr     error
	policy      *headscale.Policy // nil: none
}

func (f *fakeSource) Nodes(context.Context) ([]headscale.Node, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]headscale.Node(nil), f.nodes...), f.err
}
func (f *fakeSource) Users(context.Context) ([]headscale.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]headscale.User(nil), f.users...), f.listErr
}
func (f *fakeSource) PreAuthKeys(context.Context) ([]headscale.PreAuthKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]headscale.PreAuthKey(nil), f.preAuthKeys...), nil
}
func (f *fakeSource) Policy(context.Context) (headscale.Policy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.policy == nil {
		return headscale.Policy{}, headscale.ErrNoPolicy
	}
	return *f.policy, nil
}
func (f *fakeSource) APIKeys(context.Context) ([]headscale.APIKey, error) { return f.keys, nil }
func (f *fakeSource) Version(context.Context) (headscale.Version, error) {
	return headscale.Version{Version: "v0.29.8"}, nil
}
func (f *fakeSource) APIKey() string { return "hskey-api-abc-secret" }

func pending(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func TestPollerDiff(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	seen := now.Add(-time.Minute)
	exp := now.Add(10 * 24 * time.Hour)
	src := &fakeSource{
		nodes: []headscale.Node{
			{ID: "2", GivenName: "zeta", LastSeen: &seen},
			{ID: "1", GivenName: "Alpha"},
		},
		keys: []headscale.APIKey{{ID: "7", Prefix: "hskey-api-abc-***", Expiration: &exp}},
	}
	p := New(5 * time.Second)
	p.now = func() time.Time { return now }
	ch, cancel := p.Subscribe()
	defer cancel()

	if p.Snapshot().Configured {
		t.Fatal("configured before SetSource")
	}
	p.SetSource(src)
	if !pending(ch) {
		t.Fatal("SetSource must notify")
	}
	ctx := context.Background()

	p.Poll(ctx)
	s := p.Snapshot()
	if !pending(ch) {
		t.Fatal("first poll must notify")
	}
	if len(s.Nodes) != 2 || s.Nodes[0].GivenName != "Alpha" {
		t.Fatalf("nodes not sorted: %+v", s.Nodes)
	}
	if len(s.Changed) != 0 {
		t.Errorf("first poll marks no changes, got %v", s.Changed)
	}
	if s.Version != "v0.29.8" {
		t.Errorf("Version = %q", s.Version)
	}
	if s.APIKey == nil || s.APIKey.ID != "7" {
		t.Errorf("API key not matched: %+v", s.APIKey)
	}

	// Only lastSeen changes: no notification.
	gen := s.Gen
	later := seen.Add(30 * time.Second)
	src.nodes[0].LastSeen = &later
	p.Poll(ctx)
	if pending(ch) || p.Snapshot().Gen != gen {
		t.Error("lastSeen alone must not count as a change")
	}

	// zeta goes online: notified, marked.
	now = now.Add(5 * time.Second)
	src.nodes[0].Online = true
	p.Poll(ctx)
	s = p.Snapshot()
	if !pending(ch) || s.Gen == gen {
		t.Fatal("online change must notify")
	}
	if s.Changed["2"] != now || len(s.Changed) != 1 {
		t.Errorf("Changed = %v", s.Changed)
	}

	// Mark is kept on an unchanged poll.
	now = now.Add(5 * time.Second)
	p.Poll(ctx)
	if pending(ch) || p.Snapshot().Changed["2"].IsZero() {
		t.Error("unchanged poll must keep the mark and not notify")
	}

	// Removal is a change.
	src.nodes = src.nodes[:1]
	p.Poll(ctx)
	if !pending(ch) || len(p.Snapshot().Nodes) != 1 {
		t.Error("removal must notify")
	}

	// Errors notify once and keep the last nodes.
	src.err = errors.New("boom")
	p.Poll(ctx)
	p.Poll(ctx)
	s = p.Snapshot()
	if !pending(ch) || pending(ch) {
		t.Error("error must notify exactly once")
	}
	if s.Err == nil || len(s.Nodes) != 1 {
		t.Errorf("after error: err=%v nodes=%d", s.Err, len(s.Nodes))
	}
	src.err = nil
	p.Poll(ctx)
	if !pending(ch) || p.Snapshot().Err != nil {
		t.Error("recovery must notify and clear the error")
	}
}

// countingSource counts the requests a poller makes.
type countingSource struct {
	fakeSource
	nodeCalls, keyCalls, userCalls atomic.Int32
}

func (c *countingSource) Users(ctx context.Context) ([]headscale.User, error) {
	c.userCalls.Add(1)
	return c.fakeSource.Users(ctx)
}

func (c *countingSource) Nodes(ctx context.Context) ([]headscale.Node, error) {
	c.nodeCalls.Add(1)
	return c.fakeSource.Nodes(ctx)
}

func (c *countingSource) APIKeys(ctx context.Context) ([]headscale.APIKey, error) {
	c.keyCalls.Add(1)
	return c.fakeSource.APIKeys(ctx)
}

func TestIdleWithoutSubscribers(t *testing.T) {
	src := &countingSource{}
	p := New(20 * time.Millisecond)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go p.Run(ctx)
	p.SetSource(src)
	time.Sleep(300 * time.Millisecond)
	if n := src.nodeCalls.Load(); n < 1 || n > 2 {
		t.Fatalf("%d polls without subscribers, want only the first", n)
	}

	_, cancel := p.Subscribe()
	time.Sleep(300 * time.Millisecond)
	if n := src.nodeCalls.Load(); n < 5 {
		t.Fatalf("%d polls with a subscriber", n)
	}
	cancel()
	time.Sleep(50 * time.Millisecond) // a running poll ends
	before := src.nodeCalls.Load()
	time.Sleep(200 * time.Millisecond)
	if n := src.nodeCalls.Load(); n != before {
		t.Errorf("%d polls after the last subscriber left", n-before)
	}
	if n := src.keyCalls.Load(); n != 1 {
		t.Errorf("API keys fetched %d times, want once", n)
	}

	// A page opened after the idle time gets the current state at once.
	p.Fresh(ctx)
	if n := src.nodeCalls.Load(); n != before+1 {
		t.Errorf("Fresh made %d polls, want 1", n-before)
	}
}

func TestFirstPollWithoutNodesNotifies(t *testing.T) {
	p := New(time.Second)
	p.SetSource(&fakeSource{})
	ch, cancel := p.Subscribe()
	defer cancel()
	p.Poll(context.Background())
	if !pending(ch) {
		t.Error("the first successful poll must notify, or the page stays locked")
	}
}

func TestLists(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	src := &countingSource{fakeSource: fakeSource{
		users:       []headscale.User{{ID: "1", Name: "anna"}},
		preAuthKeys: []headscale.PreAuthKey{{ID: "5", Key: "hskey-auth-abc-***"}},
	}}
	p := New(5 * time.Second)
	p.now = func() time.Time { return now }
	p.SetSource(src)
	ch, cancel := p.Subscribe()
	defer cancel()
	ctx := context.Background()

	if !p.Snapshot().ListsAt.IsZero() {
		t.Fatal("ListsAt set before the first poll")
	}
	p.Poll(ctx)
	s := p.Snapshot()
	if len(s.Users) != 1 || len(s.PreAuthKeys) != 1 || s.ListsAt != now {
		t.Fatalf("lists not fetched: %+v %+v at %v", s.Users, s.PreAuthKeys, s.ListsAt)
	}
	if s.Err != nil || s.HasPolicy {
		t.Fatalf("no policy must be a state, not an error: err=%v has=%v", s.Err, s.HasPolicy)
	}
	pending(ch)

	// Interval polls leave the lists alone until listsEvery has passed.
	now = now.Add(11 * time.Second)
	p.Fresh(ctx)
	if n := src.userCalls.Load(); n != 1 {
		t.Errorf("users fetched %d times within listsEvery, want once", n)
	}
	now = now.Add(listsEvery)
	p.Fresh(ctx)
	if n := src.userCalls.Load(); n != 2 || p.Snapshot().ListsAt != now {
		t.Errorf("users fetched %d times after listsEvery, want twice", n)
	}
	if pending(ch) {
		t.Error("unchanged lists must not notify")
	}

	// A forced poll fetches them at once; a change notifies.
	src.mu.Lock()
	src.users = append(src.users, headscale.User{ID: "2", Name: "bob"})
	src.mu.Unlock()
	now = now.Add(time.Second)
	p.Poll(ctx)
	if !pending(ch) || len(p.Snapshot().Users) != 2 {
		t.Error("a new user must be fetched by Poll and notify")
	}

	// So is a policy saved elsewhere.
	src.mu.Lock()
	src.policy = &headscale.Policy{Text: `{"acls": []}`}
	src.mu.Unlock()
	p.Poll(ctx)
	if s := p.Snapshot(); !pending(ch) || !s.HasPolicy || s.Policy.Text != `{"acls": []}` {
		t.Errorf("a new policy must be fetched by Poll and notify: has=%v %q", s.HasPolicy, s.Policy.Text)
	}

	// A failing list fails the poll and keeps the old lists.
	src.mu.Lock()
	src.listErr = errors.New("boom")
	src.mu.Unlock()
	p.Poll(ctx)
	if s := p.Snapshot(); s.Err == nil || len(s.Users) != 2 {
		t.Errorf("after list error: err=%v users=%d", s.Err, len(s.Users))
	}

	// A new source starts without lists.
	p.SetSource(&fakeSource{})
	if s := p.Snapshot(); !s.ListsAt.IsZero() || s.Users != nil {
		t.Error("SetSource must drop the lists")
	}
}
