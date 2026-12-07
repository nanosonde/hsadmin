package headscale

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Write operations of the v1 API, as measured against headscale 0.29.8.
// Most refusals come back as HTTP 500 with a readable message
// (see StatusError).

// ValidID reports whether id looks like a headscale ID (a decimal number).
func ValidID(id string) bool {
	if id == "" || len(id) > 20 {
		return false
	}
	for _, r := range id {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func checkID(id string) error {
	if !ValidID(id) {
		return fmt.Errorf("invalid ID %q", id)
	}
	return nil
}

type nodeResponse struct {
	Node Node `json:"node"`
}

// Node returns one machine.
func (c *Client) Node(ctx context.Context, id string) (Node, error) {
	var out nodeResponse
	if err := checkID(id); err != nil {
		return out.Node, err
	}
	err := c.call(ctx, http.MethodGet, []string{"node", id}, nil, nil, &out)
	return out.Node, err
}

// RenameNode sets the machine's name in the tailnet (its DNS label).
func (c *Client) RenameNode(ctx context.Context, id, name string) (Node, error) {
	var out nodeResponse
	if err := checkID(id); err != nil {
		return out.Node, err
	}
	err := c.call(ctx, http.MethodPost, []string{"node", id, "rename", name}, nil, nil, &out)
	return out.Node, err
}

// SetTags replaces the machine's tags. headscale accepts only tags the
// policy's tagOwners allow, and a tagged machine no longer belongs to a user:
// it cannot go back to having no tags.
func (c *Client) SetTags(ctx context.Context, id string, tags []string) (Node, error) {
	var out nodeResponse
	if err := checkID(id); err != nil {
		return out.Node, err
	}
	in := struct {
		Tags []string `json:"tags"`
	}{nonNil(tags)}
	err := c.call(ctx, http.MethodPost, []string{"node", id, "tags"}, nil, in, &out)
	return out.Node, err
}

// SetApprovedRoutes replaces the machine's approved routes. An exit node is
// approved with both 0.0.0.0/0 and ::/0.
func (c *Client) SetApprovedRoutes(ctx context.Context, id string, routes []string) (Node, error) {
	var out nodeResponse
	if err := checkID(id); err != nil {
		return out.Node, err
	}
	in := struct {
		Routes []string `json:"routes"`
	}{nonNil(routes)}
	err := c.call(ctx, http.MethodPost, []string{"node", id, "approve_routes"}, nil, in, &out)
	return out.Node, err
}

// ExpireNode sets the machine's key expiry. A nil at expires it now, which
// logs the device out until it authenticates again.
func (c *Client) ExpireNode(ctx context.Context, id string, at *time.Time) (Node, error) {
	var out nodeResponse
	if err := checkID(id); err != nil {
		return out.Node, err
	}
	q := url.Values{}
	if at != nil {
		q.Set("expiry", at.UTC().Format(time.RFC3339))
	}
	err := c.call(ctx, http.MethodPost, []string{"node", id, "expire"}, q, nil, &out)
	return out.Node, err
}

// DisableNodeExpiry makes the machine's key never expire.
func (c *Client) DisableNodeExpiry(ctx context.Context, id string) (Node, error) {
	var out nodeResponse
	if err := checkID(id); err != nil {
		return out.Node, err
	}
	q := url.Values{"disableExpiry": {"true"}}
	err := c.call(ctx, http.MethodPost, []string{"node", id, "expire"}, q, nil, &out)
	return out.Node, err
}

// DeleteNode removes the machine from the tailnet.
func (c *Client) DeleteNode(ctx context.Context, id string) error {
	if err := checkID(id); err != nil {
		return err
	}
	return c.call(ctx, http.MethodDelete, []string{"node", id}, nil, nil, nil)
}

// RegisterNode completes a pending registration: authID is the
// "hskey-authreq-…" value a device shows after `tailscale up`, user the name
// of the user it will belong to. The ID is only valid for a few minutes, and
// headscale 0.29 cannot list pending registrations.
func (c *Client) RegisterNode(ctx context.Context, user, authID string) (Node, error) {
	var out nodeResponse
	in := struct {
		User   string `json:"user"`
		AuthID string `json:"authId"`
	}{user, authID}
	err := c.call(ctx, http.MethodPost, []string{"auth", "register"}, nil, in, &out)
	return out.Node, err
}

type userResponse struct {
	User User `json:"user"`
}

// CreateUser adds a user. displayName and email are optional.
func (c *Client) CreateUser(ctx context.Context, name, displayName, email string) (User, error) {
	var out userResponse
	in := struct {
		Name        string `json:"name"`
		DisplayName string `json:"displayName,omitempty"`
		Email       string `json:"email,omitempty"`
	}{name, displayName, email}
	err := c.call(ctx, http.MethodPost, []string{"user"}, nil, in, &out)
	return out.User, err
}

// RenameUser changes a user's name.
func (c *Client) RenameUser(ctx context.Context, id, newName string) (User, error) {
	var out userResponse
	if err := checkID(id); err != nil {
		return out.User, err
	}
	err := c.call(ctx, http.MethodPost, []string{"user", id, "rename", newName}, nil, nil, &out)
	return out.User, err
}

// DeleteUser removes a user. headscale refuses while the user owns machines.
func (c *Client) DeleteUser(ctx context.Context, id string) error {
	if err := checkID(id); err != nil {
		return err
	}
	return c.call(ctx, http.MethodDelete, []string{"user", id}, nil, nil, nil)
}

// PreAuthKey lets a device join without interactive login. headscale shows
// the full key only once, when it is created; lists contain
// "hskey-auth-<prefix>-***".
type PreAuthKey struct {
	ID         string     `json:"id"`
	Key        string     `json:"key"`
	User       *User      `json:"user"`
	Reusable   bool       `json:"reusable"`
	Ephemeral  bool       `json:"ephemeral"`
	Used       bool       `json:"used"`
	Expiration *time.Time `json:"expiration"`
	CreatedAt  *time.Time `json:"createdAt"`
	ACLTags    []string   `json:"aclTags"`
}

// ExpiresAt returns the expiry, or nil if the key never expires (zero time).
func (k PreAuthKey) ExpiresAt() *time.Time {
	if k.Expiration == nil || k.Expiration.Year() <= 1 {
		return nil
	}
	return k.Expiration
}

// Masked reports whether Key is only the listed prefix.
func (k PreAuthKey) Masked() bool { return strings.HasSuffix(k.Key, "***") }

// PreAuthKeyRequest describes a key to create. UserID empty means a key for
// tagged devices only, which then needs Tags.
type PreAuthKeyRequest struct {
	UserID     string
	Reusable   bool
	Ephemeral  bool
	Expiration time.Time
	Tags       []string
}

// PreAuthKeys lists all pre-auth keys (prefixes only).
func (c *Client) PreAuthKeys(ctx context.Context) ([]PreAuthKey, error) {
	var out struct {
		PreAuthKeys []PreAuthKey `json:"preAuthKeys"`
	}
	err := c.call(ctx, http.MethodGet, []string{"preauthkey"}, nil, nil, &out)
	return out.PreAuthKeys, err
}

// CreatePreAuthKey creates a key; the result holds the full key.
func (c *Client) CreatePreAuthKey(ctx context.Context, r PreAuthKeyRequest) (PreAuthKey, error) {
	var out struct {
		PreAuthKey PreAuthKey `json:"preAuthKey"`
	}
	if r.UserID != "" {
		if err := checkID(r.UserID); err != nil {
			return out.PreAuthKey, err
		}
	}
	if r.Expiration.IsZero() {
		return out.PreAuthKey, fmt.Errorf("a pre-auth key needs an expiration")
	}
	in := struct {
		User       string    `json:"user,omitempty"`
		Reusable   bool      `json:"reusable"`
		Ephemeral  bool      `json:"ephemeral"`
		Expiration time.Time `json:"expiration"`
		ACLTags    []string  `json:"aclTags"`
	}{r.UserID, r.Reusable, r.Ephemeral, r.Expiration.UTC(), nonNil(r.Tags)}
	err := c.call(ctx, http.MethodPost, []string{"preauthkey"}, nil, in, &out)
	return out.PreAuthKey, err
}

// ExpirePreAuthKey makes a key unusable from now on.
func (c *Client) ExpirePreAuthKey(ctx context.Context, id string) error {
	if err := checkID(id); err != nil {
		return err
	}
	in := struct {
		ID string `json:"id"`
	}{id}
	return c.call(ctx, http.MethodPost, []string{"preauthkey", "expire"}, nil, in, nil)
}

// DeletePreAuthKey removes a key from the list.
func (c *Client) DeletePreAuthKey(ctx context.Context, id string) error {
	if err := checkID(id); err != nil {
		return err
	}
	return c.call(ctx, http.MethodDelete, []string{"preauthkey"}, url.Values{"id": {id}}, nil, nil)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
