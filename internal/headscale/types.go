package headscale

import "time"

// The objects of headscale's v0 API (/api/headscale/v0), as measured against
// headscale 0.30.0-alpha.1. IDs are strings, times are RFC 3339, and a time
// that is not set is null (never the year 1).

// OwnerUser is the user a node or key belongs to.
type OwnerUser struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	LoginName   string `json:"loginName"`
	DisplayName string `json:"displayName"`
	Email       string `json:"email"`
}

// Owner is one user, or tags (then User is nil).
type Owner struct {
	User *OwnerUser `json:"user"`
	Tags []string   `json:"tags"`
}

// User is a headscale user (GET /users).
type User struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	LoginName     string    `json:"loginName"`
	DisplayName   string    `json:"displayName"`
	Email         string    `json:"email"`
	ProfilePicURL string    `json:"profilePicUrl"`
	Provider      string    `json:"provider"`
	NodeCount     int       `json:"nodeCount"`
	Created       time.Time `json:"created"`
}

// Node is a machine in the tailnet (GET /nodes).
type Node struct {
	ID string `json:"id"`
	// Name is the name in the tailnet, which an admin can change.
	Name string `json:"name"`
	// Hostname is what the device reports.
	Hostname           string     `json:"hostname"`
	FQDN               string     `json:"fqdn"`
	Owner              Owner      `json:"owner"`
	Addresses          []string   `json:"addresses"`
	ConnectedToControl bool       `json:"connectedToControl"`
	LastSeen           *time.Time `json:"lastSeen"`
	// Expiry is nil when the node's key never expires.
	Expiry          *time.Time `json:"expiry"`
	Expired         bool       `json:"expired"`
	Created         time.Time  `json:"created"`
	ClientVersion   string     `json:"clientVersion"`
	UpdateAvailable bool       `json:"updateAvailable"`
	OS              string     `json:"os"`
	// EnabledRoutes were approved by an admin or the policy.
	EnabledRoutes []string `json:"enabledRoutes"`
	// AdvertisedRoutes are offered by the device.
	AdvertisedRoutes []string `json:"advertisedRoutes"`
	ServingRoutes    []string `json:"servingRoutes"`
	Ephemeral        bool     `json:"ephemeral"`
	// Approved is false while the device waits for an admin (only with
	// headscale's node.device_approval).
	Approved bool `json:"approved"`
	// RegisterMethod is authKey, cli, oidc or "" (more may come).
	RegisterMethod string   `json:"registerMethod"`
	Revision       string   `json:"revision"`
	Problems       []string `json:"problems"`
}

// DisplayName is the name shown in the tailnet (its name, else the host name).
func (n Node) DisplayName() string {
	if n.Name != "" {
		return n.Name
	}
	return n.Hostname
}

// Tags returns the node's tags; a tagged node belongs to no user.
func (n Node) Tags() []string { return n.Owner.Tags }

// Tagged reports whether the node is owned by tags.
func (n Node) Tagged() bool { return len(n.Owner.Tags) > 0 }

// User returns the owning user, or the zero value for a tagged node.
func (n Node) User() OwnerUser {
	if n.Owner.User == nil {
		return OwnerUser{}
	}
	return *n.Owner.User
}

// ExpiresAt returns the key expiry, or nil if the node's key never expires.
func (n Node) ExpiresAt() *time.Time {
	if n.Expiry == nil || n.Expiry.IsZero() {
		return nil
	}
	return n.Expiry
}

// APIKey is a management API key. Only its prefix is ever returned.
type APIKey struct {
	ID       string     `json:"id"`
	Prefix   string     `json:"prefix"`
	State    string     `json:"state"`
	Expiry   *time.Time `json:"expiry"`
	Created  *time.Time `json:"created"`
	LastSeen *time.Time `json:"lastSeen"`
}

// Version is the server's build information (GET /version).
type Version struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
}
