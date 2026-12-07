package headscale

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/nanosonde/hsadmin/internal/i18n"
)

// Policy endpoints of the v1 API, as measured against headscale 0.29.8:
//
//   - GET /policy answers 500 "acl policy not found" in database mode while
//     no policy has been set; in file mode it answers 200 with the file and
//     "updatedAt": null.
//   - POST /policy/check answers 200 {} or 400 with headscale's parser
//     message. It does not check that users exist.
//   - PUT /policy stores the text as sent (comments included) and sets a new
//     updatedAt on every call, even for the same text. In file mode it
//     answers 500 "update is disabled for modes other than 'database'".
//   - Requests over 4 MiB are refused (gRPC limit).

// ErrNoPolicy means headscale has no policy yet (database mode).
var ErrNoPolicy = i18n.Errorf("headscale has no policy yet")

// MaxPolicySize is the largest policy hsadmin sends. headscale's own
// limit is 4 MiB for the whole request.
const MaxPolicySize = 1 << 20

// Policy is the ACL policy as headscale stores it.
type Policy struct {
	Text string `json:"policy"`
	// UpdatedAt is nil when headscale reads the policy from a file.
	UpdatedAt *time.Time `json:"updatedAt"`
}

// FileMode reports whether headscale reads the policy from a file (and so
// refuses changes through the API).
func (p Policy) FileMode() bool { return p.UpdatedAt == nil }

// Policy returns the current policy, or ErrNoPolicy.
func (c *Client) Policy(ctx context.Context) (Policy, error) {
	var out Policy
	err := c.call(ctx, http.MethodGet, []string{"policy"}, nil, nil, &out)
	var se *StatusError
	if errors.As(err, &se) && strings.Contains(se.Message, "acl policy not found") {
		return Policy{}, ErrNoPolicy
	}
	return out, err
}

type policyRequest struct {
	Policy string `json:"policy"`
}

// CheckPolicy asks headscale whether it would accept text. A refusal is a
// *StatusError with headscale's message.
func (c *Client) CheckPolicy(ctx context.Context, text string) error {
	return c.call(ctx, http.MethodPost, []string{"policy", "check"}, nil, policyRequest{text}, nil)
}

// SetPolicy replaces the policy. headscale applies it at once.
func (c *Client) SetPolicy(ctx context.Context, text string) (Policy, error) {
	var out Policy
	err := c.call(ctx, http.MethodPut, []string{"policy"}, nil, policyRequest{text}, &out)
	return out, err
}
