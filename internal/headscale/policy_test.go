package headscale

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// policyServer answers like headscale 0.29.8 (messages copied from it).
func policyServer(t *testing.T, get string, getCode int) (*Client, *[]recorded) {
	t.Helper()
	var got []recorded
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, recorded{r.Method, r.URL.EscapedPath(), r.URL.RawQuery, string(b)})
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/policy":
			w.WriteHeader(getCode)
			_, _ = io.WriteString(w, get)
		case "POST /api/v1/policy/check":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"code":3, "message":"parsing policy: group not defined in policy: \"group:x\"", "details":[]}`)
		case "PUT /api/v1/policy":
			_, _ = io.WriteString(w, `{"policy":"{}", "updatedAt":"2026-12-05T09:09:17.437688429Z"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	base, _ := url.Parse(srv.URL)
	return New(base, "k", srv.Client()), &got
}

func TestPolicy(t *testing.T) {
	ctx := context.Background()

	c, _ := policyServer(t, `{"code":2, "message":"loading ACL from database: acl policy not found", "details":[]}`, 500)
	if _, err := c.Policy(ctx); !errors.Is(err, ErrNoPolicy) {
		t.Fatalf("no policy: err = %v, want ErrNoPolicy", err)
	}

	c, _ = policyServer(t, `{"policy":"{\"acls\":[]}", "updatedAt":null}`, 200)
	p, err := c.Policy(ctx)
	if err != nil || p.Text != `{"acls":[]}` || !p.FileMode() {
		t.Fatalf("file mode: %+v, %v", p, err)
	}

	c, got := policyServer(t, `{"policy":"// c\n{}", "updatedAt":"2026-12-05T09:09:15.933958591Z"}`, 200)
	p, err = c.Policy(ctx)
	if err != nil || p.Text != "// c\n{}" || p.FileMode() || p.UpdatedAt.Nanosecond() != 933958591 {
		t.Fatalf("database mode: %+v, %v", p, err)
	}

	err = c.CheckPolicy(ctx, "{\"acls\":[]}\n")
	var se *StatusError
	if !errors.As(err, &se) || se.Code != 400 || se.Message != `parsing policy: group not defined in policy: "group:x"` {
		t.Fatalf("check: %v", err)
	}
	p, err = c.SetPolicy(ctx, "{}")
	if err != nil || p.Text != "{}" || p.UpdatedAt == nil {
		t.Fatalf("set: %+v, %v", p, err)
	}
	want := []recorded{
		{"GET", "/api/v1/policy", "", ""},
		{"POST", "/api/v1/policy/check", "", `{"policy":"{\"acls\":[]}\n"}`},
		{"PUT", "/api/v1/policy", "", `{"policy":"{}"}`},
	}
	if len(*got) != len(want) {
		t.Fatalf("requests: %+v", *got)
	}
	for i := range want {
		if (*got)[i] != want[i] {
			t.Errorf("request %d = %+v, want %+v", i, (*got)[i], want[i])
		}
	}
}
