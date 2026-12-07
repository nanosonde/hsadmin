package auth

import (
	"sync"
	"time"
)

// Login rate limit: each client may fail perClient times within window, then
// it waits until the window has passed since its first failure. All clients
// together may fail global times within window, then every login waits.
const (
	window    = 15 * time.Minute
	perClient = 5
	global    = 50
)

// Limiter counts failed logins per client and in total.
type Limiter struct {
	now func() time.Time

	mu      sync.Mutex
	clients map[string]*failures
	all     failures
}

type failures struct {
	first time.Time
	n     int
}

// NewLimiter returns an empty limiter.
func NewLimiter(now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	return &Limiter{now: now, clients: map[string]*failures{}}
}

func (f *failures) current(now time.Time) int {
	if now.Sub(f.first) > window {
		f.first, f.n = time.Time{}, 0
	}
	return f.n
}

func (f *failures) add(now time.Time) {
	if f.current(now) == 0 {
		f.first = now
	}
	f.n++
}

// Wait returns how long client must wait before the next attempt; 0 means
// it may try now.
func (l *Limiter) Wait(client string) time.Duration {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	var wait time.Duration
	if f := l.clients[client]; f != nil && f.current(now) >= perClient {
		wait = f.first.Add(window).Sub(now)
	}
	if l.all.current(now) >= global {
		if w := l.all.first.Add(window).Sub(now); w > wait {
			wait = w
		}
	}
	return wait
}

// Fail records a failed attempt by client.
func (l *Limiter) Fail(client string) {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	f := l.clients[client]
	if f == nil {
		// Forget clients whose window has passed, so the map stays small.
		for k, v := range l.clients {
			if v.current(now) == 0 {
				delete(l.clients, k)
			}
		}
		f = &failures{}
		l.clients[client] = f
	}
	f.add(now)
	l.all.add(now)
}

// Succeed clears client's failures.
func (l *Limiter) Succeed(client string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.clients, client)
}
