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
	mu    sync.Mutex
	nodes []headscale.Node
	keys  []headscale.APIKey
	err   error
}

func (f *fakeSource) Nodes(context.Context) ([]headscale.Node, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]headscale.Node(nil), f.nodes...), f.err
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
	nodeCalls, keyCalls atomic.Int32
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
