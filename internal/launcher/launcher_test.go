package launcher

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestInstanceFile(t *testing.T) {
	dir := t.TempDir()
	in := Instance{PID: 42, URL: "http://127.0.0.1:47800", Control: "c1"}
	if err := Write(dir, in); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(dir, fileName))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", st.Mode().Perm())
	}
	got, err := Read(dir)
	if err != nil || got != in {
		t.Fatalf("Read = %+v, %v", got, err)
	}
	Remove(dir, "other")
	if _, err := Read(dir); err != nil {
		t.Fatal("Remove must keep another instance's file")
	}
	Remove(dir, "c1")
	if _, err := Read(dir); err == nil {
		t.Fatal("Remove must delete our own file")
	}
}

func TestAskRunning(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := AskRunning(ctx, dir); !errors.Is(err, ErrNoInstance) {
		t.Fatalf("no file: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/__hsa/launch" || r.Header.Get(ControlHeader) != "sekrit" {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(`{"url":"http://` + r.Host + `/auth?t=abc"}`))
	}))
	if err := Write(dir, Instance{URL: srv.URL, Control: "sekrit"}); err != nil {
		t.Fatal(err)
	}
	u, err := AskRunning(ctx, dir)
	if err != nil || u != srv.URL+"/auth?t=abc" {
		t.Fatalf("AskRunning = %q, %v", u, err)
	}

	_ = Write(dir, Instance{URL: srv.URL, Control: "wrong"})
	if _, err := AskRunning(ctx, dir); err == nil || errors.Is(err, ErrNoInstance) {
		t.Fatalf("wrong secret: %v", err)
	}

	srv.Close()
	_ = Write(dir, Instance{URL: srv.URL, Control: "sekrit"})
	if _, err := AskRunning(ctx, dir); !errors.Is(err, ErrNoInstance) {
		t.Fatalf("stale file: %v", err)
	}

	_ = Write(dir, Instance{URL: "http://evil.example:80", Control: "sekrit"})
	if _, err := AskRunning(ctx, dir); err == nil || errors.Is(err, ErrNoInstance) {
		t.Fatalf("non-loopback URL must be refused: %v", err)
	}
}
