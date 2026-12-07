package headscale

import (
	"strings"
	"time"
)

// User is a headscale user (GET /api/v1/user).
type User struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	DisplayName string    `json:"displayName"`
	Email       string    `json:"email"`
	CreatedAt   time.Time `json:"createdAt"`
}

// Node is a machine in the tailnet (GET /api/v1/node).
type Node struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	GivenName       string     `json:"givenName"`
	User            User       `json:"user"`
	IPAddresses     []string   `json:"ipAddresses"`
	LastSeen        *time.Time `json:"lastSeen"`
	Expiry          *time.Time `json:"expiry"`
	CreatedAt       time.Time  `json:"createdAt"`
	Online          bool       `json:"online"`
	Tags            []string   `json:"tags"`
	ApprovedRoutes  []string   `json:"approvedRoutes"`
	AvailableRoutes []string   `json:"availableRoutes"`
	SubnetRoutes    []string   `json:"subnetRoutes"`
	RegisterMethod  string     `json:"registerMethod"`
}

// DisplayName is the name shown in the tailnet (given name, else host name).
func (n Node) DisplayName() string {
	if n.GivenName != "" {
		return n.GivenName
	}
	return n.Name
}

// ExpiresAt returns the key expiry, or nil if the node's key never expires.
// headscale reports "never" as the zero time (0001-01-01T00:00:00Z).
func (n Node) ExpiresAt() *time.Time {
	if n.Expiry == nil || n.Expiry.IsZero() || n.Expiry.Year() <= 1 {
		return nil
	}
	return n.Expiry
}

// APIKey is a management API key (GET /api/v1/apikey). Only its prefix is
// ever returned by headscale.
type APIKey struct {
	ID         string     `json:"id"`
	Prefix     string     `json:"prefix"`
	Expiration *time.Time `json:"expiration"`
	CreatedAt  *time.Time `json:"createdAt"`
	LastSeen   *time.Time `json:"lastSeen"`
}

// Matches reports whether the full key belongs to this listed key. headscale
// lists keys as "hskey-api-<prefix>-***".
func (k APIKey) Matches(fullKey string) bool {
	p := strings.TrimSuffix(k.Prefix, "***")
	return p != "" && strings.HasPrefix(fullKey, p)
}

// Version is the server's build information (GET /version).
type Version struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
}

type nodesResponse struct {
	Nodes []Node `json:"nodes"`
}

type usersResponse struct {
	Users []User `json:"users"`
}

type apiKeysResponse struct {
	APIKeys []APIKey `json:"apiKeys"`
}
