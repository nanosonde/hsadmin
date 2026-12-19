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

// policyServer answers like headscale 0.30.0-alpha.1 (bodies copied from it).
func policyServer(t *testing.T, get string) (*Client, *[]recorded) {
	t.Helper()
	var got []recorded
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, recorded{r.Method, r.URL.EscapedPath(), r.URL.RawQuery + " " + r.Header.Get("If-Match"), string(b)})
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/headscale/v0/policy":
			w.Header().Set("ETag", `"e1"`)
			_, _ = io.WriteString(w, get)
		case r.Method == "PUT" && r.URL.Path == "/api/headscale/v0/policy" && r.URL.Query().Get("dryRun") == "true":
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = io.WriteString(w, `{"code":"policy_invalid","detail":"The policy is not valid. Nothing was changed.","object":null,"errors":[],"details":{"failedTestCount":0,"failedTests":[],"policyErrorCount":1,"policyErrors":[{"message":"unknown group \"group:nobody\"","line":1,"column":36}],"testsNotRun":0}}`)
		case r.Method == "PUT" && r.URL.Path == "/api/headscale/v0/policy" && r.Header.Get("If-Match") == `"stale"`:
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusPreconditionFailed)
			_, _ = io.WriteString(w, `{"code":"precondition_failed","detail":"The policy changed since its ETag was read; nothing was written. Read it again.","object":null,"errors":[],"details":{}}`)
		case r.Method == "PUT" && r.URL.Path == "/api/headscale/v0/policy":
			w.Header().Set("ETag", `"e2"`)
			_, _ = io.WriteString(w, `{"policy":"{}","updated":"2026-12-19T10:17:05.334971Z","mode":"database","path":""}`)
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

	c, _ := policyServer(t, `{"policy":"","updated":null,"mode":"database","path":""}`)
	p, err := c.Policy(ctx)
	if !errors.Is(err, ErrNoPolicy) || p.ETag != `"e1"` {
		t.Fatalf("no policy: %+v, %v; want ErrNoPolicy with the ETag", p, err)
	}

	c, _ = policyServer(t, `{"policy":"{\"acls\":[]}","updated":null,"mode":"file","path":"/etc/headscale/policy.hujson"}`)
	p, err = c.Policy(ctx)
	if err != nil || p.Text != `{"acls":[]}` || !p.FileMode() || p.Path == "" {
		t.Fatalf("file mode: %+v, %v", p, err)
	}

	c, got := policyServer(t, `{"policy":"// c\n{}","updated":"2026-12-19T10:17:05.582043Z","mode":"database","path":""}`)
	p, err = c.Policy(ctx)
	if err != nil || p.Text != "// c\n{}" || p.FileMode() || p.UpdatedAt.Nanosecond() != 582043000 || p.ETag != `"e1"` {
		t.Fatalf("database mode: %+v, %v", p, err)
	}

	err = c.CheckPolicy(ctx, "{\"acls\":[]}\n")
	var se *StatusError
	if !errors.As(err, &se) || se.Code != 422 || se.Message != `line 1, column 36: unknown group "group:nobody"` || len(se.Lines) != 1 {
		t.Fatalf("check: %v", err)
	}
	p, err = c.SetPolicy(ctx, "{}", p.ETag)
	if err != nil || p.Text != "{}" || p.UpdatedAt == nil || p.ETag != `"e2"` {
		t.Fatalf("set: %+v, %v", p, err)
	}
	if _, err = c.SetPolicy(ctx, "{}", `"stale"`); !errors.Is(err, ErrPolicyChanged) {
		t.Fatalf("stale set: %v", err)
	}
	if _, err = c.SetPolicy(ctx, "{}", ""); err != nil {
		t.Fatalf("set without ETag: %v", err)
	}
	want := []recorded{
		{"GET", "/api/headscale/v0/policy", " ", ""},
		{"PUT", "/api/headscale/v0/policy", "dryRun=true ", `{"policy":"{\"acls\":[]}\n"}`},
		{"PUT", "/api/headscale/v0/policy", ` "e1"`, `{"policy":"{}"}`},
		{"PUT", "/api/headscale/v0/policy", ` "stale"`, `{"policy":"{}"}`},
		{"PUT", "/api/headscale/v0/policy", " ", `{"policy":"{}"}`},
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
