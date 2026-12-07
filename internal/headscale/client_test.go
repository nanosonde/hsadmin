package headscale

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// nodesJSON is a real GET /api/v1/node answer from headscale 0.29.8.
const nodesJSON = `{"nodes":[{"id":"1", "machineKey":"mkey:16", "nodeKey":"nodekey:47", "discoKey":"discokey:00", "ipAddresses":["100.64.0.1", "fd7a:115c:a1e0::1"], "name":"test24", "user":{"id":"1", "name":"anna", "createdAt":"2026-12-04T15:12:25.482362469Z", "displayName":"", "email":"", "providerId":"", "provider":"", "profilePicUrl":""}, "lastSeen":"2026-12-04T15:12:26.518622351Z", "expiry":"0001-01-01T00:00:00Z", "preAuthKey":null, "createdAt":"2026-12-04T15:12:26.519421600Z", "registerMethod":"REGISTER_METHOD_CLI", "givenName":"test24", "online":false, "approvedRoutes":[], "availableRoutes":[], "subnetRoutes":[], "tags":[]}]}`

func fakeHeadscale(t *testing.T, key string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"version":"v0.29.8","commit":"5aeae67"}`))
	})
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"pass"}`))
	})
	mux.HandleFunc("GET /api/v1/node", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+key {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(nodesJSON))
	})
	mux.HandleFunc("GET /api/v1/apikey", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"code":2,"message":"database is locked"}`))
	})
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
	if err != nil || v.Version != "v0.29.8" {
		t.Fatalf("Version = %+v, %v", v, err)
	}
	nodes, err := c.Nodes(ctx)
	if err != nil {
		t.Fatalf("Nodes: %v", err)
	}
	if len(nodes) != 1 {
		t.Fatalf("got %d nodes", len(nodes))
	}
	n := nodes[0]
	if n.ID != "1" || n.DisplayName() != "test24" || n.User.Name != "anna" || len(n.IPAddresses) != 2 {
		t.Errorf("unexpected node %+v", n)
	}
	if n.ExpiresAt() != nil {
		t.Errorf("zero expiry must mean never, got %v", n.ExpiresAt())
	}
	if n.LastSeen == nil {
		t.Errorf("lastSeen not parsed")
	}

	_, err = c.APIKeys(ctx)
	var se *StatusError
	if !errors.As(err, &se) || se.Code != 500 || se.Message != "database is locked" {
		t.Errorf("APIKeys error = %v", err)
	}

	bad := New(base, "wrong", srv.Client())
	if _, err := bad.Nodes(ctx); !errors.Is(err, ErrUnauthorized) {
		t.Errorf("wrong key: got %v, want ErrUnauthorized", err)
	}
}

func TestAPIKeyMatches(t *testing.T) {
	k := APIKey{Prefix: "hskey-api-GrVHCrLi3Viu-***"}
	if !k.Matches("hskey-api-GrVHCrLi3Viu-s3cr3t") {
		t.Error("should match")
	}
	if k.Matches("hskey-api-Other-s3cr3t") {
		t.Error("should not match")
	}
	if (APIKey{Prefix: "***"}).Matches("anything") {
		t.Error("empty prefix must not match")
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
	for _, v := range []string{"v0.29.0", "v0.29.8", "0.29.1-beta.1"} {
		if err := CheckSupported(Version{Version: v}); err != nil {
			t.Errorf("%s: %v", v, err)
		}
	}
	for _, v := range []string{"v0.28.3", "v0.30.0", "v1.0.0", "dev", ""} {
		if err := CheckSupported(Version{Version: v}); err == nil {
			t.Errorf("%s: want error", v)
		}
	}
}
