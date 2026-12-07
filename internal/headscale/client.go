// Package headscale is a small client for headscale's v1 REST API.
// It supports one headscale release series; see SupportedSeries.
package headscale

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/nanosonde/hsadmin/internal/i18n"
)

// ErrUnauthorized means headscale rejected the API key.
var ErrUnauthorized = i18n.Errorf("headscale rejected the API key (wrong, expired or deleted)")

// StatusError is a non-2xx answer from headscale.
type StatusError struct {
	Code    int
	Message string
}

func (e *StatusError) Error() string { return e.In(i18n.EN) }

// In gives the error in l; headscale's own message stays as it is.
func (e *StatusError) In(l i18n.Lang) string {
	if e.Message != "" {
		return l.T("headscale answered %d: %s", e.Code, e.Message)
	}
	return l.T("headscale answered %d %s", e.Code, http.StatusText(e.Code))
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
	var out nodesResponse
	err := c.get(ctx, "/api/v1/node", true, &out)
	return out.Nodes, err
}

// Users lists all users.
func (c *Client) Users(ctx context.Context) ([]User, error) {
	var out usersResponse
	err := c.get(ctx, "/api/v1/user", true, &out)
	return out.Users, err
}

// APIKeys lists the management API keys (prefixes only).
func (c *Client) APIKeys(ctx context.Context) ([]APIKey, error) {
	var out apiKeysResponse
	err := c.get(ctx, "/api/v1/apikey", true, &out)
	return out.APIKeys, err
}

func (c *Client) get(ctx context.Context, path string, auth bool, out any) error {
	return c.do(ctx, http.MethodGet, c.base.JoinPath(path), auth, nil, out)
}

// call sends an authenticated request to an API endpoint built from segs
// (e.g. "node", id, "rename", name) with optional query and JSON body.
func (c *Client) call(ctx context.Context, method string, segs []string, query url.Values, in, out any) error {
	for _, s := range segs {
		if s == "" || strings.ContainsAny(s, "/?#") {
			return fmt.Errorf("invalid path element %q", s)
		}
	}
	u := c.base.JoinPath(append([]string{"api", "v1"}, segs...)...)
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}
	return c.do(ctx, method, u, true, in, out)
}

func (c *Client) do(ctx context.Context, method string, u *url.URL, auth bool, in, out any) error {
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return err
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
		return &i18n.Error{Msg: "cannot reach headscale at %s: %v", Args: []any{c.base.Host, err}, Wrap: err}
	}
	defer resp.Body.Close()
	rb := io.LimitReader(resp.Body, 32<<20)

	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		_, _ = io.Copy(io.Discard, rb)
		return ErrUnauthorized
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return &StatusError{Code: resp.StatusCode, Message: errorMessage(rb)}
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, rb)
		return nil
	}
	if err := json.NewDecoder(rb).Decode(out); err != nil {
		return &i18n.Error{Msg: "unexpected answer from headscale %s %s: %v", Args: []any{method, u.Path, err}, Wrap: err}
	}
	return nil
}

// errorMessage extracts the message from a grpc-gateway error body
// ({"code":..,"message":".."}), falling back to the raw text.
func errorMessage(r io.Reader) string {
	data, _ := io.ReadAll(io.LimitReader(r, 4096))
	var e struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(data, &e) == nil && e.Message != "" {
		return e.Message
	}
	return strings.TrimSpace(string(data))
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
		return nil, i18n.Errorf("enter the server's base address only, without a path such as /api/v1")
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
const SupportedSeries = "0.29"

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
		return i18n.Errorf("headscale %s is too old: hsadmin needs %s.x", v.Version, SupportedSeries)
	}
	return i18n.Errorf("headscale %s is not supported yet: this hsadmin supports %s.x (0.30 replaced the API)", v.Version, SupportedSeries)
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
