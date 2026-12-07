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
		if strings.Contains(r.URL.Path, "/user/9") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"code":2, "message":"user not empty: node(s) found", "details":[]}`)
			return
		}
		_, _ = io.WriteString(w, reply)
	}))
	t.Cleanup(srv.Close)
	base, _ := url.Parse(srv.URL)
	return New(base, "hskey-api-k-s", srv.Client()), &got
}

func TestWriteRequests(t *testing.T) {
	c, got := recorder(t, `{"node":{"id":"7","givenName":"nas"},"user":{"id":"3","name":"bob"},"preAuthKey":{"id":"4","key":"hskey-auth-abc-def","expiration":"2030-01-01T00:00:00Z"}}`)
	ctx := context.Background()
	at := time.Date(2030, 1, 2, 3, 4, 5, 0, time.FixedZone("x", 3600))

	steps := []struct {
		run  func() error
		want recorded
	}{
		{func() error { _, err := c.Node(ctx, "7"); return err }, recorded{"GET", "/api/v1/node/7", "", ""}},
		{func() error { _, err := c.RenameNode(ctx, "7", "nas-2"); return err }, recorded{"POST", "/api/v1/node/7/rename/nas-2", "", ""}},
		{func() error { _, err := c.SetTags(ctx, "7", nil); return err }, recorded{"POST", "/api/v1/node/7/tags", "", `{"tags":[]}`}},
		{func() error { _, err := c.SetApprovedRoutes(ctx, "7", []string{"0.0.0.0/0", "::/0"}); return err },
			recorded{"POST", "/api/v1/node/7/approve_routes", "", `{"routes":["0.0.0.0/0","::/0"]}`}},
		{func() error { _, err := c.ExpireNode(ctx, "7", nil); return err }, recorded{"POST", "/api/v1/node/7/expire", "", ""}},
		{func() error { _, err := c.ExpireNode(ctx, "7", &at); return err }, recorded{"POST", "/api/v1/node/7/expire", "expiry=2030-01-02T02%3A04%3A05Z", ""}},
		{func() error { _, err := c.DisableNodeExpiry(ctx, "7"); return err }, recorded{"POST", "/api/v1/node/7/expire", "disableExpiry=true", ""}},
		{func() error { return c.DeleteNode(ctx, "7") }, recorded{"DELETE", "/api/v1/node/7", "", ""}},
		{func() error { _, err := c.RegisterNode(ctx, "anna", "hskey-authreq-x"); return err },
			recorded{"POST", "/api/v1/auth/register", "", `{"user":"anna","authId":"hskey-authreq-x"}`}},
		{func() error { _, err := c.CreateUser(ctx, "bob", "", ""); return err }, recorded{"POST", "/api/v1/user", "", `{"name":"bob"}`}},
		{func() error { _, err := c.RenameUser(ctx, "3", "Bob B"); return err }, recorded{"POST", "/api/v1/user/3/rename/Bob%20B", "", ""}},
		{func() error { return c.DeleteUser(ctx, "3") }, recorded{"DELETE", "/api/v1/user/3", "", ""}},
		{func() error {
			_, err := c.CreatePreAuthKey(ctx, PreAuthKeyRequest{Reusable: true, Expiration: at, Tags: []string{"tag:server"}})
			return err
		}, recorded{"POST", "/api/v1/preauthkey", "", `{"reusable":true,"ephemeral":false,"expiration":"2030-01-02T02:04:05Z","aclTags":["tag:server"]}`}},
		{func() error {
			_, err := c.CreatePreAuthKey(ctx, PreAuthKeyRequest{UserID: "3", Ephemeral: true, Expiration: at})
			return err
		}, recorded{"POST", "/api/v1/preauthkey", "", `{"user":"3","reusable":false,"ephemeral":true,"expiration":"2030-01-02T02:04:05Z","aclTags":[]}`}},
		{func() error { return c.ExpirePreAuthKey(ctx, "4") }, recorded{"POST", "/api/v1/preauthkey/expire", "", `{"id":"4"}`}},
		{func() error { return c.DeletePreAuthKey(ctx, "4") }, recorded{"DELETE", "/api/v1/preauthkey", "id=4", ""}},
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
	if err != nil || k.Key != "hskey-auth-abc-def" || k.Masked() || k.ExpiresAt() == nil {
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
		"slash in name":  func() error { _, err := c.RenameNode(ctx, "1", "a/b"); return err }(),
		"empty name":     func() error { _, err := c.RenameUser(ctx, "1", ""); return err }(),
		"no expiration":  func() error { _, err := c.CreatePreAuthKey(ctx, PreAuthKeyRequest{UserID: "1"}); return err }(),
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
	if !errors.As(err, &se) || se.Message != "user not empty: node(s) found" {
		t.Errorf("DeleteUser error = %v", err)
	}
}

func TestPreAuthKeyNever(t *testing.T) {
	zero := time.Time{}
	if (PreAuthKey{Expiration: &zero}).ExpiresAt() != nil {
		t.Error("zero expiration must mean never")
	}
	if !(PreAuthKey{Key: "hskey-auth-abc-***"}).Masked() {
		t.Error("listed key should be masked")
	}
}
