package server

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/nanosonde/hsadmin/internal/headscale"
	"github.com/nanosonde/hsadmin/internal/i18n"
	"github.com/nanosonde/hsadmin/internal/live"
)

const (
	// flashFor is how long a changed row stays highlighted.
	flashFor = 8 * time.Second
	// warnBefore is when an upcoming key expiry starts to be highlighted.
	warnBefore = 14 * 24 * time.Hour
)

// statusView is the header's connection status.
type statusView struct {
	Configured bool
	// Conn is "up", "down", or "wait" before the first answer. app.js locks
	// the page's actions unless it is "up".
	Conn       string
	Server     string
	Version    string
	Err        string
	KeyWarning string
}

func (s *Server) statusView(snap live.Snapshot, l i18n.Lang) statusView {
	v := statusView{Configured: snap.Configured, Version: snap.Version}
	if u := s.configuredServer(); u != nil {
		v.Server = u.Host
	}
	switch {
	case snap.Err != nil:
		v.Conn, v.Err = "down", l.Err(snap.Err)
	case snap.FetchedAt.IsZero():
		v.Conn = "wait"
	default:
		v.Conn = "up"
	}
	if k := snap.APIKey; k != nil && k.Expiration != nil && !k.Expiration.IsZero() {
		left := k.Expiration.Sub(s.now())
		switch {
		case left <= 0:
			v.KeyWarning = l.T("API key expired")
		case left < warnBefore:
			v.KeyWarning = l.T("API key expires %s", inDuration(l, left))
		}
	}
	return v
}

// filter is the machine list's search form.
type filter struct {
	Q     string
	State string // "", "online", "offline" or "expiring"
	Tag   string // machines that carry exactly this tag, "" for all
}

// withTag is the machine list's address with f's search and state, showing
// only machines that carry tag.
func (f filter) withTag(tag string) string {
	q := url.Values{"tag": {tag}}
	if f.Q != "" {
		q.Set("q", f.Q)
	}
	if f.State != "" {
		q.Set("state", f.State)
	}
	return "/machines?" + q.Encode()
}

func filterFrom(r *http.Request) filter {
	f := filter{Q: strings.TrimSpace(r.URL.Query().Get("q")), State: r.URL.Query().Get("state"), Tag: r.URL.Query().Get("tag")}
	if f.State != "online" && f.State != "offline" && f.State != "expiring" {
		f.State = ""
	}
	if len(f.Q) > 200 {
		f.Q = f.Q[:200]
	}
	if len(f.Tag) > 200 {
		f.Tag = f.Tag[:200]
	}
	return f
}

// expiringSoon reports whether n's key has expired or expires within
// warnBefore.
func expiringSoon(n headscale.Node, now time.Time) bool {
	exp := n.ExpiresAt()
	return exp != nil && exp.Sub(now) < warnBefore
}

func (f filter) match(n headscale.Node, now time.Time) bool {
	switch f.State {
	case "expiring":
		if !expiringSoon(n, now) {
			return false
		}
	case "online":
		if !n.Online {
			return false
		}
	case "offline":
		if n.Online {
			return false
		}
	}
	if f.Tag != "" && !slices.Contains(n.Tags, f.Tag) {
		return false
	}
	if f.Q == "" {
		return true
	}
	q := strings.ToLower(f.Q)
	fields := []string{n.GivenName, n.Name, n.User.Name, n.User.DisplayName, n.User.Email}
	fields = append(fields, n.IPAddresses...)
	fields = append(fields, n.Tags...)
	for _, s := range fields {
		if strings.Contains(strings.ToLower(s), q) {
			return true
		}
	}
	return false
}

type routeView struct {
	Label    string
	Approved bool
}

// tagLink is a machine's tag, linked to the list of machines with that tag.
type tagLink struct{ Tag, URL string }

type machineRow struct {
	ID          string
	Name        string
	HostName    string
	User        string
	IPv4, IPv6  string
	Tags        []tagLink
	Routes      []routeView
	Online      bool
	Status      string
	Expiry      string
	ExpiryClass string
	Expired     bool
	Flash       bool
}

type machinesView struct {
	Filter     filter
	Rows       []machineRow
	Configured bool
	Total      int
	Online     int
	// Expiring counts machines whose key expired or expires soon.
	Expiring int
	// OOB adds the out-of-band count update to a rows response.
	OOB bool
}

func (s *Server) machinesView(snap live.Snapshot, f filter, l i18n.Lang) machinesView {
	now := s.now()
	v := machinesView{Filter: f, Configured: snap.Configured, Total: len(snap.Nodes)}
	for _, n := range snap.Nodes {
		if n.Online {
			v.Online++
		}
		if expiringSoon(n, now) {
			v.Expiring++
		}
		if !f.match(n, now) {
			continue
		}
		row := machineRow{
			ID:       n.ID,
			Name:     n.DisplayName(),
			HostName: n.Name,
			User:     ownerName(n),
			Online:   n.Online,
			Routes:   routes(n, l),
		}
		for _, t := range n.Tags {
			row.Tags = append(row.Tags, tagLink{t, f.withTag(t)})
		}
		for _, ip := range n.IPAddresses {
			if strings.Contains(ip, ":") {
				row.IPv6 = ip
			} else {
				row.IPv4 = ip
			}
		}
		switch {
		case n.Online:
			row.Status = l.T("Online")
		case n.LastSeen == nil || n.LastSeen.IsZero():
			row.Status = l.T("Never seen")
		default:
			row.Status = l.T("Last seen %s", agoDuration(l, now.Sub(*n.LastSeen)))
		}
		if exp := n.ExpiresAt(); exp == nil {
			row.Expiry = l.T("never")
			row.ExpiryClass = "text-body-secondary"
		} else if left := exp.Sub(now); left <= 0 {
			row.Expiry = l.T("expired")
			row.Expired = true
			row.ExpiryClass = "text-danger"
		} else {
			row.Expiry = inDuration(l, left)
			if left < warnBefore {
				row.ExpiryClass = "text-warning-emphasis"
			}
		}
		if t, ok := snap.Changed[n.ID]; ok && now.Sub(t) < flashFor {
			row.Flash = true
		}
		v.Rows = append(v.Rows, row)
	}
	return v
}

// ownerName is the user a machine belongs to, "" for tagged machines.
// headscale 0.29 lists those with a pseudo user "tagged-devices".
func ownerName(n headscale.Node) string {
	if len(n.Tags) > 0 {
		return ""
	}
	return n.User.Name
}

// routes lists the routes a node announces, marking which are approved. The
// two default routes together are shown as one "exit node" entry.
func routes(n headscale.Node, l i18n.Lang) []routeView {
	var out []routeView
	exit := false
	for _, r := range n.AvailableRoutes {
		ok := slices.Contains(n.ApprovedRoutes, r)
		if r == "0.0.0.0/0" || r == "::/0" {
			if !exit {
				exit = true
				out = append(out, routeView{Label: l.T("exit node"), Approved: ok})
			}
			continue
		}
		out = append(out, routeView{Label: r, Approved: ok})
	}
	return out
}

// agoDuration is a past time span, "5 min ago".
func agoDuration(l i18n.Lang, d time.Duration) string {
	switch {
	case d < time.Minute:
		return l.T("just now")
	case d < time.Hour:
		return l.N(int(d/time.Minute), "%d min ago", "%d min ago")
	case d < 48*time.Hour:
		return l.N(int(d/time.Hour), "%d hour ago", "%d hours ago")
	default:
		return l.N(int(d/(24*time.Hour)), "%d day ago", "%d days ago")
	}
}

// inDuration is a future time span, "in 5 days".
func inDuration(l i18n.Lang, d time.Duration) string {
	switch {
	case d < time.Minute:
		return l.T("in under a minute")
	case d < time.Hour:
		return l.N(int(d/time.Minute), "in %d min", "in %d min")
	case d < 48*time.Hour:
		return l.N(int(d/time.Hour), "in %d hour", "in %d hours")
	default:
		return l.N(int(d/(24*time.Hour)), "in %d day", "in %d days")
	}
}
