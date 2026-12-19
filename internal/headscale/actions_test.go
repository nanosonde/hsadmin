package headscale

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type recorded struct {
	method, path, query, body string
}

// recorder answers every request with reply and remembers what it got.
func recorder(t *testing.T, reply string) (*Client, *[]recorded) {
	t.Helper()
	var got []recorded
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, recorded{r.Method, r.URL.EscapedPath(), r.URL.RawQuery, string(b)})
		if r.Header.Get("Authorization") != "Bearer hskey-api-k-s" {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		if strings.Contains(r.URL.Path, "/users/9") {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"code":"user_has_nodes","detail":"The user owns nodes; send withNodes=true to delete them with it.","object":{"kind":"user","id":"9","name":"anna"},"errors":[],"details":{"nodes":[{"id":"1","name":"laptop"}]}}`)
			return
		}
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_, _ = io.WriteString(w, reply)
	}))
	t.Cleanup(srv.Close)
	base, _ := url.Parse(srv.URL)
	return New(base, "hskey-api-k-s", srv.Client()), &got
}

func TestWriteRequests(t *testing.T) {
	c, got := recorder(t, `{"id":"7","name":"nas","key":"hskey-auth-abc-def","prefix":"abc","state":"valid","expiry":"2030-01-01T00:00:00Z"}`)
	ctx := context.Background()
	at := time.Date(2030, 1, 2, 3, 4, 5, 0, time.FixedZone("x", 3600))
	const v0 = "/api/headscale/v0"

	steps := []struct {
		run  func() error
		want recorded
	}{
		{func() error { _, err := c.Node(ctx, "7"); return err }, recorded{"GET", v0 + "/nodes/7", "", ""}},
		{func() error { _, err := c.RenameNode(ctx, "7", "nas-2"); return err }, recorded{"PATCH", v0 + "/nodes/7", "", `{"name":"nas-2"}`}},
		{func() error { _, err := c.SetTags(ctx, "7", []string{"tag:a"}); return err }, recorded{"PUT", v0 + "/nodes/7/tags", "", `{"tags":["tag:a"]}`}},
		{func() error { _, err := c.SetApprovedRoutes(ctx, "7", nil); return err }, recorded{"PUT", v0 + "/nodes/7/routes", "", `{"routes":[]}`}},
		{func() error { _, err := c.SetApprovedRoutes(ctx, "7", []string{"0.0.0.0/0", "::/0"}); return err },
			recorded{"PUT", v0 + "/nodes/7/routes", "", `{"routes":["0.0.0.0/0","::/0"]}`}},
		{func() error { _, err := c.ExpireNode(ctx, "7", nil); return err }, recorded{"POST", v0 + "/nodes/7/expire", "", ""}},
		{func() error { _, err := c.ExpireNode(ctx, "7", &at); return err }, recorded{"PATCH", v0 + "/nodes/7", "", `{"expiry":"2030-01-02T02:04:05Z"}`}},
		{func() error { _, err := c.DisableNodeExpiry(ctx, "7"); return err }, recorded{"PATCH", v0 + "/nodes/7", "", `{"expiry":null}`}},
		{func() error { return c.DeleteNode(ctx, "7") }, recorded{"DELETE", v0 + "/nodes/7", "", ""}},
		{func() error { _, err := c.AuthRequest(ctx, "hskey-authreq-x"); return err }, recorded{"GET", v0 + "/auth-requests/hskey-authreq-x", "", ""}},
		{func() error { _, err := c.RegisterNode(ctx, "3", "hskey-authreq-x"); return err },
			recorded{"POST", v0 + "/auth-requests/hskey-authreq-x/register", "", `{"userId":"3"}`}},
		{func() error { _, err := c.CreateUser(ctx, "bob", "", ""); return err }, recorded{"POST", v0 + "/users", "", `{"name":"bob"}`}},
		{func() error { _, err := c.CreateUser(ctx, "bob", "Bob", "bob@example.net"); return err },
			recorded{"POST", v0 + "/users", "", `{"name":"bob","displayName":"Bob","email":"bob@example.net"}`}},
		{func() error { _, err := c.RenameUser(ctx, "3", "robert"); return err }, recorded{"PATCH", v0 + "/users/3", "", `{"name":"robert"}`}},
		{func() error { return c.DeleteUser(ctx, "3") }, recorded{"DELETE", v0 + "/users/3", "", ""}},
		{func() error {
			_, err := c.CreatePreAuthKey(ctx, PreAuthKeyRequest{Reusable: true, Expiration: at, Tags: []string{"tag:server"}})
			return err
		}, recorded{"POST", v0 + "/auth-keys", "", `{"tags":["tag:server"],"reusable":true,"ephemeral":false,"expiry":"2030-01-02T02:04:05Z"}`}},
		{func() error {
			_, err := c.CreatePreAuthKey(ctx, PreAuthKeyRequest{UserID: "3", Ephemeral: true, Expiration: at})
			return err
		}, recorded{"POST", v0 + "/auth-keys", "", `{"userId":"3","reusable":false,"ephemeral":true,"expiry":"2030-01-02T02:04:05Z"}`}},
		{func() error { return c.RevokePreAuthKey(ctx, "4") }, recorded{"DELETE", v0 + "/auth-keys/4", "", ""}},
	}
	for i, st := range steps {
		if err := st.run(); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		if g := (*got)[len(*got)-1]; g != st.want {
			t.Errorf("step %d:\n got %+v\nwant %+v", i, g, st.want)
		}
	}

	k, err := c.CreatePreAuthKey(ctx, PreAuthKeyRequest{UserID: "3", Expiration: at})
	if err != nil || k.Key != "hskey-auth-abc-def" || k.Prefix != "abc" || k.State != KeyValid || k.Expiry == nil {
		t.Errorf("created key = %+v, %v", k, err)
	}
}

func TestWriteRefusals(t *testing.T) {
	c, got := recorder(t, `{}`)
	ctx := context.Background()
	n := len(*got)
	for name, err := range map[string]error{
		"non-numeric id": c.DeleteNode(ctx, "1/../2"),
		"empty id":       c.DeleteUser(ctx, ""),
		"empty name":     func() error { _, err := c.RenameUser(ctx, "1", ""); return err }(),
		"no expiration":  func() error { _, err := c.CreatePreAuthKey(ctx, PreAuthKeyRequest{UserID: "1"}); return err }(),
		"no owner":       func() error { _, err := c.CreatePreAuthKey(ctx, PreAuthKeyRequest{Expiration: time.Now()}); return err }(),
		"user and tags": func() error {
			_, err := c.CreatePreAuthKey(ctx, PreAuthKeyRequest{UserID: "1", Tags: []string{"tag:a"}, Expiration: time.Now()})
			return err
		}(),
		"bad register user": func() error { _, err := c.RegisterNode(ctx, "anna", "hskey-authreq-x"); return err }(),
		"slash in auth id":  func() error { _, err := c.RegisterNode(ctx, "1", "hskey-authreq-x/../y"); return err }(),
		"bad key user id": func() error {
			_, err := c.CreatePreAuthKey(ctx, PreAuthKeyRequest{UserID: "x", Expiration: time.Now()})
			return err
		}(),
	} {
		if err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if len(*got) != n {
		t.Errorf("refused calls still reached the server: %+v", (*got)[n:])
	}

	err := c.DeleteUser(ctx, "9")
	var se *StatusError
	if !errors.As(err, &se) || se.Code != 409 || se.ProblemCode != "user_has_nodes" || se.Object != "user" {
		t.Errorf("DeleteUser error = %v", err)
	}
}
