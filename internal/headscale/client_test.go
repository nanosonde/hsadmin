package headscale

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// nodeJSON is a real node from headscale 0.30.0-alpha.1 (GET /nodes).
const nodeJSON = `{"id":"2","name":"phone","hostname":"phone","fqdn":"phone.tailnet.internal","owner":{"user":{"id":"1","name":"anna","loginName":"anna","displayName":"","email":""},"tags":[]},"addresses":["100.64.0.2","fd7a:115c:a1e0::2"],"connectedToControl":false,"lastSeen":"2026-12-19T10:17:06.084276Z","expiry":null,"expired":false,"created":"2026-12-19T10:17:06.084895Z","clientVersion":"","updateAvailable":false,"os":"","enabledRoutes":[],"advertisedRoutes":["0.0.0.0/0","10.0.0.0/8","::/0"],"servingRoutes":[],"ephemeral":false,"approved":true,"registerMethod":"cli","authKeyId":null,"createdBy":{"id":"1","loginName":"anna"},"machineKey":"mkey:1653668c241d95757beef7d9d119bfda999442d6db5fa7307f00a5093abfbf4c","nodeKey":"nodekey:bc11fe80be6956a64b62480291dcde4bc6e7e1e17673a40e9d17de4a1f515a64","discoKey":"discokey:0000000000000000000000000000000000000000000000000000000000000000","attributes":{},"revision":"c7ed01c9cfc867af","problems":[]}`

// tagged is the same node after PUT /nodes/2/tags.
var taggedJSON = strings.Replace(strings.Replace(nodeJSON, `"user":{"id":"1","name":"anna","loginName":"anna","displayName":"","email":""},"tags":[]`, `"user":null,"tags":["tag:server"]`, 1), `"id":"2"`, `"id":"3"`, 1)

func fakeHeadscale(t *testing.T, key string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"version":"v0.30.0-alpha.1","commit":"332a37e"}`))
	})
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"pass"}`))
	})
	authed := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+key {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"code":"unauthorized","detail":"Send a valid API key or access token as Authorization: Bearer."}`))
				return
			}
			h(w, r)
		}
	}
	// Two pages, to check that the list follows nextPageToken.
	mux.HandleFunc("GET /api/headscale/v0/nodes", authed(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("pageSize") != "1000" {
			t.Errorf("pageSize = %q", r.URL.Query().Get("pageSize"))
		}
		switch r.URL.Query().Get("pageToken") {
		case "":
			_, _ = w.Write([]byte(`{"nodes":[` + nodeJSON + `],"nextPageToken":"p2"}`))
		case "p2":
			_, _ = w.Write([]byte(`{"nodes":[` + taggedJSON + `]}`))
		default:
			t.Errorf("pageToken = %q", r.URL.Query().Get("pageToken"))
		}
	}))
	mux.HandleFunc("GET /api/headscale/v0/me", authed(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"principal":{"kind":"apiKey","identity":null,"user":null},"credential":{"kind":"apiKey","id":"1","prefix":"18930ae017ca","expiry":"2027-01-18T10:16:15.625417Z","owner":null,"client":null},"authorization":{"scopes":["all"],"tags":null,"resources":"all"}}`))
	}))
	mux.HandleFunc("GET /api/headscale/v0/api-keys/1", authed(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"id":"1","prefix":"18930ae017ca","owner":null,"state":"valid","expiry":"2027-01-18T10:16:15.625417Z","created":"2026-12-19T10:16:15.63035Z","lastSeen":null,"revoked":null,"removal":null}`))
	}))
	mux.HandleFunc("GET /api/headscale/v0/users", authed(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`database is locked`))
	}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestClient(t *testing.T) {
	srv := fakeHeadscale(t, "hskey-api-abc-secret")
	base, _ := url.Parse(srv.URL)
	ctx := context.Background()

	c := New(base, "hskey-api-abc-secret", srv.Client())
	if err := c.Health(ctx); err != nil {
		t.Fatalf("Health: %v", err)
	}
	v, err := c.Version(ctx)
	if err != nil || v.Version != "v0.30.0-alpha.1" {
		t.Fatalf("Version = %+v, %v", v, err)
	}
	nodes, err := c.Nodes(ctx)
	if err != nil {
		t.Fatalf("Nodes: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("got %d nodes", len(nodes))
	}
	n := nodes[0]
	if n.ID != "2" || n.DisplayName() != "phone" || n.User().Name != "anna" || n.Tagged() || len(n.Addresses) != 2 ||
		n.RegisterMethod != "cli" || len(n.AdvertisedRoutes) != 3 || !n.Approved {
		t.Errorf("unexpected node %+v", n)
	}
	if n.ExpiresAt() != nil {
		t.Errorf("null expiry must mean never, got %v", n.ExpiresAt())
	}
	if n.LastSeen == nil {
		t.Errorf("lastSeen not parsed")
	}
	if tn := nodes[1]; !tn.Tagged() || tn.User() != (OwnerUser{}) || tn.Tags()[0] != "tag:server" {
		t.Errorf("tagged node %+v", tn)
	}

	k, err := c.CurrentAPIKey(ctx)
	if err != nil || k.ID != "1" || k.Prefix != "18930ae017ca" || k.Expiry == nil || k.Created == nil {
		t.Errorf("CurrentAPIKey = %+v, %v", k, err)
	}

	_, err = c.Users(ctx)
	var se *StatusError
	if !errors.As(err, &se) || se.Code != 500 || se.Message != "database is locked" || se.ProblemCode != "" {
		t.Errorf("Users error = %v", err)
	}

	bad := New(base, "wrong", srv.Client())
	if _, err := bad.Nodes(ctx); !errors.Is(err, ErrUnauthorized) {
		t.Errorf("wrong key: got %v, want ErrUnauthorized", err)
	}
}

// Problems as headscale 0.30.0-alpha.1 sends them.
func TestProblem(t *testing.T) {
	for _, tc := range []struct {
		body, code, object, msg string
		fields                  []string
		lines                   []int
	}{
		{`{"type":"https://headscale.net/stable/ref/api/problems/#name_taken","title":"The name is taken","status":409,"code":"name_taken","detail":"The name equals a text of another user; object names it.","requestId":"L4VX","object":{"kind":"user","id":"1","name":"anna"},"errors":[],"details":{"name":"anna"}}`,
			"name_taken", "user", "The name equals a text of another user; object names it.", nil, nil},
		{`{"code":"invalid_field","detail":"A field is not valid.","object":null,"errors":[{"location":"body.name","message":"is not a DNS label: letters, digits and '-', not at either end, at most 63"}],"details":{}}`,
			"invalid_field", "", "A field is not valid: body.name is not a DNS label: letters, digits and '-', not at either end, at most 63", []string{"body.name"}, nil},
		{`{"code":"policy_invalid","detail":"The policy is not valid. Nothing was changed.","object":null,"errors":[],"details":{"failedTestCount":0,"failedTests":[],"policyErrorCount":2,"policyErrors":[{"message":"invalid character '\"' after object value (expecting ',' or '}')","line":4,"column":2},{"message":"policy is empty","line":null,"column":null}],"testsNotRun":0}}`,
			"policy_invalid", "", `line 4, column 2: invalid character '"' after object value (expecting ',' or '}'); policy is empty`, nil, []int{4}},
		{`{"code":"policy_invalid","detail":"The policy is not valid. Nothing was changed.","details":{"failedTestCount":1,"failedTests":[{"kind":"acl","index":0,"src":"anna@","dst":"tag:server:22","user":null,"want":"accept","got":"deny","line":7,"column":5}],"policyErrorCount":0,"policyErrors":[]}}`,
			"policy_invalid", "", "line 7: test anna@ → tag:server:22 expects accept, the policy gives deny", nil, []int{7}},
		{`{"code":"tags_not_permitted","detail":"Every tag must be in tagOwners of the policy; details.tags names the others.","details":{"tags":["tag:nope"]}}`,
			"tags_not_permitted", "", "Every tag must be in tagOwners of the policy; details.tags names the others: tag:nope", nil, nil},
		{`upstream timed out`, "", "", "upstream timed out", nil, nil},
	} {
		se := problem(422, strings.NewReader(tc.body))
		if se.ProblemCode != tc.code || se.Object != tc.object || se.Message != tc.msg ||
			!slices.Equal(se.Fields, tc.fields) || !slices.Equal(se.Lines, tc.lines) {
			t.Errorf("problem(%.60s…) = %+v", tc.body, se)
		}
		if tc.code != "" && !Is(se, tc.code) {
			t.Errorf("Is(%q) = false", tc.code)
		}
	}
}

func TestNormalizeServerURL(t *testing.T) {
	ok := map[string]string{
		"hs.example.net":              "https://hs.example.net",
		" https://HS.example.net/ ":   "https://hs.example.net",
		"https://hs.example.net:8443": "https://hs.example.net:8443",
		"http://127.0.0.1:8080":       "http://127.0.0.1:8080",
		"http://localhost:8080":       "http://localhost:8080",
		"http://[::1]:8080":           "http://[::1]:8080",
	}
	for in, want := range ok {
		u, err := NormalizeServerURL(in)
		if err != nil || u.String() != want {
			t.Errorf("NormalizeServerURL(%q) = %v, %v; want %s", in, u, err, want)
		}
	}
	for _, in := range []string{
		"", "http://hs.example.net", "ftp://hs.example.net", "https://hs.example.net/api/v1",
		"https://user:pw@hs.example.net", "https://hs.example.net?x=1", "https://",
	} {
		if u, err := NormalizeServerURL(in); err == nil {
			t.Errorf("NormalizeServerURL(%q) = %v, want error", in, u)
		}
	}
}

func TestCheckSupported(t *testing.T) {
	for _, v := range []string{"v0.30.0", "v0.30.0-alpha.1", "0.30.2"} {
		if err := CheckSupported(Version{Version: v}); err != nil {
			t.Errorf("%s: %v", v, err)
		}
	}
	for _, v := range []string{"v0.29.8", "v0.31.0", "v1.0.0", "dev", ""} {
		if err := CheckSupported(Version{Version: v}); err == nil {
			t.Errorf("%s: want error", v)
		}
	}
}
