// Package headscale is a small client for headscale's own API,
// /api/headscale/v0. That API may change in any minor release, so a build
// supports one headscale release series; see SupportedSeries.
package headscale

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nanosonde/hsadmin/internal/i18n"
)

// ErrUnauthorized means headscale rejected the API key.
var ErrUnauthorized = i18n.Errorf("headscale rejected the API key (wrong, expired or deleted)")

// StatusError is a non-2xx answer from headscale. headscale answers with
// an RFC 9457 problem (application/problem+json); ProblemCode is its stable
// code, such as "name_taken", and Message is its readable text.
type StatusError struct {
	Code        int
	ProblemCode string
	// Object is the kind of resource a problem is about, such as "node".
	Object  string
	Message string
	// Fields names the refused fields of an invalid_field problem, such as
	// "body.name".
	Fields []string
	// Lines are the policy lines (from 1) that a policy_invalid problem
	// names, in order.
	Lines []int
}

func (e *StatusError) Error() string { return e.In(i18n.EN) }

// In gives the error in l; headscale's own message stays as it is.
func (e *StatusError) In(l i18n.Lang) string {
	if e.Message != "" {
		return l.T("headscale answered %d: %s", e.Code, e.Message)
	}
	return l.T("headscale answered %d %s", e.Code, http.StatusText(e.Code))
}

// Is reports whether err is a problem with this code.
func Is(err error, problemCode string) bool {
	var se *StatusError
	return errors.As(err, &se) && se.ProblemCode == problemCode
}

// Client talks to one headscale server.
type Client struct {
	base   *url.URL
	apiKey string
	http   *http.Client
}

// NewHTTPClient returns the HTTP client hsadmin uses for headscale:
// certificates are verified against the system's trust store, TLS 1.2+.
func NewHTTPClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	return &http.Client{Transport: tr, Timeout: 15 * time.Second}
}

// New returns a client for base (see NormalizeServerURL). hc may be nil.
func New(base *url.URL, apiKey string, hc *http.Client) *Client {
	if hc == nil {
		hc = NewHTTPClient()
	}
	return &Client{base: base, apiKey: apiKey, http: hc}
}

// Server returns the base URL.
func (c *Client) Server() *url.URL { return c.base }

// APIKey returns the key the client authenticates with.
func (c *Client) APIKey() string { return c.apiKey }

// Health checks GET /health (no authentication).
func (c *Client) Health(ctx context.Context) error {
	var out struct {
		Status string `json:"status"`
	}
	if err := c.get(ctx, "/health", false, &out); err != nil {
		return err
	}
	if out.Status != "pass" {
		return i18n.Errorf("headscale health status is %q", out.Status)
	}
	return nil
}

// Version returns GET /version (no authentication).
func (c *Client) Version(ctx context.Context) (Version, error) {
	var v Version
	err := c.get(ctx, "/version", false, &v)
	return v, err
}

// Nodes lists all machines.
func (c *Client) Nodes(ctx context.Context) ([]Node, error) {
	return list[Node](ctx, c, "nodes", "nodes")
}

// Users lists all users.
func (c *Client) Users(ctx context.Context) ([]User, error) {
	return list[User](ctx, c, "users", "users")
}

// CurrentAPIKey returns the API key the client authenticates with
// (GET /me, then the key itself for its creation time).
func (c *Client) CurrentAPIKey(ctx context.Context) (APIKey, error) {
	var me struct {
		Credential struct {
			ID   string `json:"id"`
			Kind string `json:"kind"`
		} `json:"credential"`
	}
	var k APIKey
	if err := c.call(ctx, http.MethodGet, []string{"me"}, nil, nil, &me); err != nil {
		return k, err
	}
	if me.Credential.Kind != "apiKey" {
		return k, fmt.Errorf("headscale says the credential is %q, not an API key", me.Credential.Kind)
	}
	if err := checkID(me.Credential.ID); err != nil {
		return k, err
	}
	err := c.call(ctx, http.MethodGet, []string{"api-keys", me.Credential.ID}, nil, nil, &k)
	return k, err
}

// pageSize is the largest page headscale serves.
const pageSize = "1000"

// maxPages bounds a list walk, against a server that never ends it.
const maxPages = 1000

// list walks the paged collection at path, whose rows are in field
// ("auth-keys" → {"authKeys":[…],"nextPageToken":…}).
func list[T any](ctx context.Context, c *Client, path, field string) ([]T, error) {
	all := []T{}
	q := url.Values{"pageSize": {pageSize}}
	for range maxPages {
		var page map[string]json.RawMessage
		if err := c.call(ctx, http.MethodGet, []string{path}, q, nil, &page); err != nil {
			return nil, err
		}
		var rows []T
		raw, ok := page[field]
		if !ok {
			return nil, i18n.Errorf("unexpected answer from headscale %s %s: %v", http.MethodGet, path, "no "+field)
		}
		if err := json.Unmarshal(raw, &rows); err != nil {
			return nil, &i18n.Error{Msg: "unexpected answer from headscale %s %s: %v", Args: []any{http.MethodGet, path, err}, Wrap: err}
		}
		all = append(all, rows...)
		var next string
		if raw, ok := page["nextPageToken"]; ok {
			if err := json.Unmarshal(raw, &next); err != nil {
				return nil, &i18n.Error{Msg: "unexpected answer from headscale %s %s: %v", Args: []any{http.MethodGet, path, err}, Wrap: err}
			}
		}
		if next == "" {
			return all, nil
		}
		q.Set("pageToken", next)
	}
	return nil, fmt.Errorf("headscale's list of %s did not end after %d pages", path, maxPages)
}

func (c *Client) get(ctx context.Context, path string, auth bool, out any) error {
	return c.do(ctx, http.MethodGet, c.base.JoinPath(path), auth, nil, out)
}

// apiPath is where headscale serves its own API.
var apiPath = []string{"api", "headscale", "v0"}

// call sends an authenticated request to an API endpoint built from segs
// (e.g. "nodes", id, "tags") with optional query and JSON body.
func (c *Client) call(ctx context.Context, method string, segs []string, query url.Values, in, out any) error {
	_, err := c.callHeader(ctx, method, segs, query, nil, in, out)
	return err
}

// callHeader is call with request headers (pairs of name and value); it
// returns the answer's headers.
func (c *Client) callHeader(ctx context.Context, method string, segs []string, query url.Values, hdr []string, in, out any) (http.Header, error) {
	for _, s := range segs {
		if s == "" || strings.ContainsAny(s, "/?#") {
			return nil, fmt.Errorf("invalid path element %q", s)
		}
	}
	u := c.base.JoinPath(append(slices.Clone(apiPath), segs...)...)
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}
	return c.doHeader(ctx, method, u, true, hdr, in, out)
}

func (c *Client) do(ctx context.Context, method string, u *url.URL, auth bool, in, out any) error {
	_, err := c.doHeader(ctx, method, u, auth, nil, in, out)
	return err
}

func (c *Client) doHeader(ctx context.Context, method string, u *url.URL, auth bool, hdr []string, in, out any) (http.Header, error) {
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "hsadmin")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if auth {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, &i18n.Error{Msg: "cannot reach headscale at %s: %v", Args: []any{c.base.Host, err}, Wrap: err}
	}
	defer resp.Body.Close()
	rb := io.LimitReader(resp.Body, 32<<20)

	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		_, _ = io.Copy(io.Discard, rb)
		return resp.Header, ErrUnauthorized
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return resp.Header, problem(resp.StatusCode, rb)
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		_, _ = io.Copy(io.Discard, rb)
		return resp.Header, nil
	}
	if err := json.NewDecoder(rb).Decode(out); err != nil {
		return resp.Header, &i18n.Error{Msg: "unexpected answer from headscale %s %s: %v", Args: []any{method, u.Path, err}, Wrap: err}
	}
	return resp.Header, nil
}

// maxListed bounds how many field or policy errors go into a message.
const maxListed = 5

// problem reads an RFC 9457 problem body into a StatusError. Its message is
// headscale's detail, followed by the refused fields or the policy's
// problems ("line 4, column 2: …"), so a person can act on it. A body that is
// not a problem is kept as text.
func problem(code int, r io.Reader) *StatusError {
	data, _ := io.ReadAll(io.LimitReader(r, 64<<10))
	se := &StatusError{Code: code}
	var p struct {
		Code   string `json:"code"`
		Detail string `json:"detail"`
		Object *struct {
			Kind string `json:"kind"`
		} `json:"object"`
		Errors []struct {
			Location string `json:"location"`
			Message  string `json:"message"`
		} `json:"errors"`
		Details struct {
			PolicyErrors []struct {
				Message string `json:"message"`
				Line    *int   `json:"line"`
				Column  *int   `json:"column"`
			} `json:"policyErrors"`
			FailedTests []struct {
				Src  string `json:"src"`
				Dst  string `json:"dst"`
				User string `json:"user"`
				Want string `json:"want"`
				Got  string `json:"got"`
				Line *int   `json:"line"`
			} `json:"failedTests"`
			Tags []string `json:"tags"`
		} `json:"details"`
	}
	if json.Unmarshal(data, &p) != nil || (p.Code == "" && p.Detail == "") {
		se.Message = strings.TrimSpace(string(data))
		if len(se.Message) > 500 {
			se.Message = se.Message[:500] + "…"
		}
		return se
	}
	se.ProblemCode = p.Code
	if p.Object != nil {
		se.Object = p.Object.Kind
	}
	var parts []string
	for i, e := range p.Errors {
		if e.Location == "" {
			parts = append(parts, e.Message)
			continue
		}
		se.Fields = append(se.Fields, e.Location)
		if i < maxListed {
			parts = append(parts, e.Location+" "+e.Message)
		}
	}
	for i, e := range p.Details.PolicyErrors {
		if e.Line != nil {
			se.Lines = append(se.Lines, *e.Line)
		}
		if i >= maxListed {
			continue
		}
		switch {
		case e.Line != nil && e.Column != nil:
			parts = append(parts, fmt.Sprintf("line %d, column %d: %s", *e.Line, *e.Column, e.Message))
		case e.Line != nil:
			parts = append(parts, fmt.Sprintf("line %d: %s", *e.Line, e.Message))
		default:
			parts = append(parts, e.Message)
		}
	}
	for i, t := range p.Details.FailedTests {
		if t.Line != nil {
			se.Lines = append(se.Lines, *t.Line)
		}
		if i >= maxListed {
			continue
		}
		where := ""
		if t.Line != nil {
			where = fmt.Sprintf("line %d: ", *t.Line)
		}
		parts = append(parts, fmt.Sprintf("%stest %s → %s expects %s, the policy gives %s", where, t.Src, t.Dst, t.Want, t.Got))
	}
	if len(p.Details.Tags) > 0 {
		parts = append(parts, strings.Join(p.Details.Tags, ", "))
	}
	se.Message = p.Detail
	if p.Code == "policy_invalid" && len(parts) > 0 {
		// The detail only says that nothing changed.
		se.Message = strings.Join(parts, "; ")
	} else if len(parts) > 0 {
		se.Message = strings.TrimSuffix(se.Message, ".") + ": " + strings.Join(parts, "; ")
	}
	return se
}

// NormalizeServerURL turns user input such as "hs.example.net" into a base URL.
// HTTPS is required; plain HTTP is accepted only for loopback addresses
// (e.g. an SSH tunnel to the appliance).
func NormalizeServerURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, i18n.Errorf("enter the address of your headscale server")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, &i18n.Error{Msg: "not a valid address: %v", Args: []any{err}, Wrap: err}
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, i18n.Errorf("the address has no host name")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, i18n.Errorf("the address must not contain a user name, query or fragment")
	}
	if u.Path != "" && u.Path != "/" {
		return nil, i18n.Errorf("enter the server's base address only, without a path such as /api")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !IsLoopbackHost(u.Hostname()) {
			return nil, i18n.Errorf("headscale must be reached over https:// (plain http:// is only allowed for localhost)")
		}
	default:
		return nil, i18n.Errorf("unsupported scheme %q: use https://", u.Scheme)
	}
	u.Path = ""
	u.RawPath = ""
	u.Host = strings.ToLower(u.Host)
	return u, nil
}

// IsLoopbackHost reports whether host is "localhost" or a loopback IP.
func IsLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// SupportedSeries is the headscale release series this build supports.
// The release workflow reads it from this line; keep the format.
const SupportedSeries = "0.30"

// CheckSupported returns an error unless v is a headscale release this
// version of hsadmin supports (SupportedSeries).
func CheckSupported(v Version) error {
	wantMajor, wantMinor, _ := majorMinor(SupportedSeries)
	major, minor, ok := majorMinor(v.Version)
	if !ok {
		return i18n.Errorf("headscale reports version %q, which hsadmin cannot interpret; supported is %s.x", v.Version, SupportedSeries)
	}
	if major == wantMajor && minor == wantMinor {
		return nil
	}
	if major < wantMajor || (major == wantMajor && minor < wantMinor) {
		return i18n.Errorf("headscale %s is too old: this hsadmin needs %s.x (use an hsadmin release made for headscale 0.29)", v.Version, SupportedSeries)
	}
	return i18n.Errorf("headscale %s is not supported yet: this hsadmin supports %s.x (headscale's API may change in every minor release)", v.Version, SupportedSeries)
}

func majorMinor(s string) (int, int, bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	parts := strings.SplitN(s, ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return major, minor, true
}
