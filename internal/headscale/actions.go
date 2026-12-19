package headscale

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

// Write operations of the v0 API, as measured against headscale
// 0.30.0-alpha.1. Refusals are problems with a stable code (see
// StatusError and Is).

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

// Node returns one machine.
func (c *Client) Node(ctx context.Context, id string) (Node, error) {
	var out Node
	if err := checkID(id); err != nil {
		return out, err
	}
	err := c.call(ctx, http.MethodGet, []string{"nodes", id}, nil, nil, &out)
	return out, err
}

// updateNode sends PATCH /nodes/{id}; the body names only what changes.
func (c *Client) updateNode(ctx context.Context, id string, in any) (Node, error) {
	var out Node
	if err := checkID(id); err != nil {
		return out, err
	}
	err := c.call(ctx, http.MethodPatch, []string{"nodes", id}, nil, in, &out)
	return out, err
}

// RenameNode sets the machine's name in the tailnet (a DNS label).
func (c *Client) RenameNode(ctx context.Context, id, name string) (Node, error) {
	return c.updateNode(ctx, id, struct {
		Name string `json:"name"`
	}{name})
}

// SetTags replaces the machine's tags. headscale accepts only tags in the
// policy's tagOwners ("tags_not_permitted"), and a tagged machine no longer
// belongs to a user: it cannot go back to having no tags ("tags_required").
func (c *Client) SetTags(ctx context.Context, id string, tags []string) (Node, error) {
	var out Node
	if err := checkID(id); err != nil {
		return out, err
	}
	in := struct {
		Tags []string `json:"tags"`
	}{nonNil(tags)}
	err := c.call(ctx, http.MethodPut, []string{"nodes", id, "tags"}, nil, in, &out)
	return out, err
}

// SetApprovedRoutes replaces the machine's approved routes. One exit
// prefix approves both 0.0.0.0/0 and ::/0; a prefix with host bits is
// refused.
func (c *Client) SetApprovedRoutes(ctx context.Context, id string, routes []string) (Node, error) {
	var out Node
	if err := checkID(id); err != nil {
		return out, err
	}
	in := struct {
		Routes []string `json:"routes"`
	}{nonNil(routes)}
	err := c.call(ctx, http.MethodPut, []string{"nodes", id, "routes"}, nil, in, &out)
	return out, err
}

// ExpireNode sets the machine's key expiry. A nil at expires it now, which
// logs the device out until it authenticates again.
func (c *Client) ExpireNode(ctx context.Context, id string, at *time.Time) (Node, error) {
	if at == nil {
		var out Node
		if err := checkID(id); err != nil {
			return out, err
		}
		err := c.call(ctx, http.MethodPost, []string{"nodes", id, "expire"}, nil, nil, &out)
		return out, err
	}
	return c.updateNode(ctx, id, struct {
		Expiry time.Time `json:"expiry"`
	}{at.UTC()})
}

// DisableNodeExpiry makes the machine's key never expire.
func (c *Client) DisableNodeExpiry(ctx context.Context, id string) (Node, error) {
	return c.updateNode(ctx, id, struct {
		Expiry *time.Time `json:"expiry"`
	}{nil})
}

// DeleteNode removes the machine from the tailnet.
func (c *Client) DeleteNode(ctx context.Context, id string) error {
	if err := checkID(id); err != nil {
		return err
	}
	return c.call(ctx, http.MethodDelete, []string{"nodes", id}, nil, nil, nil)
}

// AuthRequest is a device waiting to join (or an SSH check).
type AuthRequest struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Hostname string `json:"hostname"`
}

// AuthRequest returns the request a device shows as "hskey-authreq-…".
// headscale cannot list them: the ID is a secret.
func (c *Client) AuthRequest(ctx context.Context, authID string) (AuthRequest, error) {
	var out AuthRequest
	err := c.call(ctx, http.MethodGet, []string{"auth-requests", authID}, nil, nil, &out)
	return out, err
}

// RegisterNode completes a pending registration: authID is the
// "hskey-authreq-…" value a device shows after `tailscale up`, userID the
// user it will belong to. The ID is only valid for a few minutes; an
// unknown or answered one is "not_found".
func (c *Client) RegisterNode(ctx context.Context, userID, authID string) (Node, error) {
	var out Node
	if err := checkID(userID); err != nil {
		return out, err
	}
	in := struct {
		UserID string `json:"userId"`
	}{userID}
	err := c.call(ctx, http.MethodPost, []string{"auth-requests", authID, "register"}, nil, in, &out)
	return out, err
}

// CreateUser adds a user. displayName and email are optional. headscale
// refuses names that are not usernames (letters, digits, - . _ and one @).
func (c *Client) CreateUser(ctx context.Context, name, displayName, email string) (User, error) {
	var out User
	in := struct {
		Name        string `json:"name"`
		DisplayName string `json:"displayName,omitempty"`
		Email       string `json:"email,omitempty"`
	}{name, displayName, email}
	err := c.call(ctx, http.MethodPost, []string{"users"}, nil, in, &out)
	return out, err
}

// RenameUser changes a user's name.
func (c *Client) RenameUser(ctx context.Context, id, newName string) (User, error) {
	var out User
	if err := checkID(id); err != nil {
		return out, err
	}
	if newName == "" {
		return out, fmt.Errorf("a user name cannot be empty")
	}
	in := struct {
		Name string `json:"name"`
	}{newName}
	err := c.call(ctx, http.MethodPatch, []string{"users", id}, nil, in, &out)
	return out, err
}

// DeleteUser removes a user. headscale refuses while the user owns
// machines ("user_has_nodes").
func (c *Client) DeleteUser(ctx context.Context, id string) error {
	if err := checkID(id); err != nil {
		return err
	}
	return c.call(ctx, http.MethodDelete, []string{"users", id}, nil, nil, nil)
}

// Auth key states. A client must accept others.
const (
	KeyValid   = "valid"
	KeyUsed    = "used"
	KeyExpired = "expired"
	KeyRevoked = "revoked"
)

// PreAuthKey (an "auth key" in headscale) lets a device join without
// interactive login. headscale shows the full key only once, when it is
// created; lists hold the prefix.
type PreAuthKey struct {
	ID          string `json:"id"`
	Prefix      string `json:"prefix"`
	Key         string `json:"key"`
	Description string `json:"description"`
	Owner       Owner  `json:"owner"`
	// State is valid, used, expired or revoked (more may come).
	State       string     `json:"state"`
	Reusable    bool       `json:"reusable"`
	Ephemeral   bool       `json:"ephemeral"`
	Preapproved bool       `json:"preapproved"`
	Used        bool       `json:"used"`
	Expiry      *time.Time `json:"expiry"`
	Created     *time.Time `json:"created"`
	Revoked     *time.Time `json:"revoked"`
	// Removal is when headscale deletes a revoked key's record.
	Removal *time.Time `json:"removal"`
}

// PreAuthKeyRequest describes a key to create. UserID empty means a key for
// tagged devices only, which then needs Tags (each in tagOwners).
type PreAuthKeyRequest struct {
	UserID      string
	Reusable    bool
	Ephemeral   bool
	Expiration  time.Time
	Tags        []string
	Description string
}

// PreAuthKeys lists the pre-auth keys (prefixes only), revoked ones until
// headscale removes them.
func (c *Client) PreAuthKeys(ctx context.Context) ([]PreAuthKey, error) {
	return list[PreAuthKey](ctx, c, "auth-keys", "authKeys")
}

// CreatePreAuthKey creates a key; the result holds the full key.
func (c *Client) CreatePreAuthKey(ctx context.Context, r PreAuthKeyRequest) (PreAuthKey, error) {
	var out PreAuthKey
	if r.UserID != "" {
		if err := checkID(r.UserID); err != nil {
			return out, err
		}
		if len(r.Tags) > 0 {
			return out, fmt.Errorf("a pre-auth key is for a user or for tags, not both")
		}
	} else if len(r.Tags) == 0 {
		return out, fmt.Errorf("a pre-auth key needs a user or tags")
	}
	if r.Expiration.IsZero() {
		return out, fmt.Errorf("a pre-auth key needs an expiration")
	}
	in := struct {
		UserID      string    `json:"userId,omitempty"`
		Tags        []string  `json:"tags,omitempty"`
		Reusable    bool      `json:"reusable"`
		Ephemeral   bool      `json:"ephemeral"`
		Expiry      time.Time `json:"expiry"`
		Description string    `json:"description,omitempty"`
	}{r.UserID, r.Tags, r.Reusable, r.Ephemeral, r.Expiration.UTC(), r.Description}
	err := c.call(ctx, http.MethodPost, []string{"auth-keys"}, nil, in, &out)
	return out, err
}

// RevokePreAuthKey makes a key unusable at once. headscale keeps the record,
// in state revoked, until its removal time.
func (c *Client) RevokePreAuthKey(ctx context.Context, id string) error {
	if err := checkID(id); err != nil {
		return err
	}
	return c.call(ctx, http.MethodDelete, []string{"auth-keys", id}, nil, nil, nil)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
