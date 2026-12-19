package headscale

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/nanosonde/hsadmin/internal/i18n"
)

// Policy endpoints of the v0 API, as measured against headscale
// 0.30.0-alpha.1:
//
//   - GET /policy answers 200 with "policy": "" while none is stored, "mode"
//     database or file, and an ETag.
//   - PUT /policy?dryRun=true checks a text without storing it: 200, or 422
//     policy_invalid with each problem's line and column. It does not check
//     that users exist. An empty text is refused (use "{}").
//   - PUT /policy stores the text as sent (comments included) and sets a new
//     updated time and ETag on every call, even for the same text. With
//     If-Match it refuses (412 precondition_failed) when the policy changed
//     since that ETag was read. In file mode: policy_read_only.

// ErrNoPolicy means headscale has no policy yet (database mode).
var ErrNoPolicy = i18n.Errorf("headscale has no policy yet")

// ErrPolicyChanged means the policy changed on the server since it was read.
var ErrPolicyChanged = i18n.Errorf("the policy changed on the server since it was read")

// MaxPolicySize is the largest policy hsadmin sends.
const MaxPolicySize = 1 << 20

// Policy is the ACL policy as headscale stores it.
type Policy struct {
	Text string `json:"policy"`
	// UpdatedAt is nil when headscale reads the policy from a file, or
	// stores none.
	UpdatedAt *time.Time `json:"updated"`
	// Mode is database or file.
	Mode string `json:"mode"`
	// Path is the policy file in file mode.
	Path string `json:"path"`
	// ETag identifies this version for SetPolicy.
	ETag string `json:"-"`
}

// FileMode reports whether headscale reads the policy from a file (and so
// refuses changes through the API).
func (p Policy) FileMode() bool { return p.Mode == "file" }

// Policy returns the current policy. With none stored it returns
// ErrNoPolicy together with the (empty) policy, whose ETag still guards
// the first SetPolicy.
func (c *Client) Policy(ctx context.Context) (Policy, error) {
	var out Policy
	h, err := c.callHeader(ctx, http.MethodGet, []string{"policy"}, nil, nil, nil, &out)
	if err != nil {
		return Policy{}, err
	}
	out.ETag = h.Get("ETag")
	if out.Text == "" && !out.FileMode() {
		return out, ErrNoPolicy
	}
	return out, nil
}

type policyRequest struct {
	Policy string `json:"policy"`
}

// CheckPolicy asks headscale whether it would accept text. A refusal is a
// *StatusError with headscale's problems in its message and Lines.
func (c *Client) CheckPolicy(ctx context.Context, text string) error {
	return c.call(ctx, http.MethodPut, []string{"policy"}, url.Values{"dryRun": {"true"}}, policyRequest{text}, nil)
}

// SetPolicy replaces the policy, which headscale applies at once. A
// non-empty etag (Policy.ETag) makes headscale refuse with
// ErrPolicyChanged if the policy changed since it was read.
func (c *Client) SetPolicy(ctx context.Context, text, etag string) (Policy, error) {
	var out Policy
	var hdr []string
	if etag != "" {
		hdr = []string{"If-Match", etag}
	}
	h, err := c.callHeader(ctx, http.MethodPut, []string{"policy"}, nil, hdr, policyRequest{text}, &out)
	if Is(err, "precondition_failed") {
		return out, ErrPolicyChanged
	}
	if err == nil {
		out.ETag = h.Get("ETag")
	}
	return out, err
}
