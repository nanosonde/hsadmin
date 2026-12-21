//go:build integration

// Package integration runs hsadmin against a real headscale binary.
//
// Run with scripts/integration.sh, which provides the binary (HEADSCALE_BIN)
// and runs the test in a container without network access.
package integration

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/nanosonde/hsadmin/internal/config"
	"github.com/nanosonde/hsadmin/internal/headscale"
	"github.com/nanosonde/hsadmin/internal/live"
	"github.com/nanosonde/hsadmin/internal/secret"
	"github.com/nanosonde/hsadmin/internal/server"
)

// authReq returns a registration ID: "hskey-authreq-" and 24 lower-case hex
// digits, the form headscale 0.30's debug create-node takes.
func authReq(n int) string { return fmt.Sprintf("hskey-authreq-%024x", n) }

type headscaleProc struct {
	bin, cfg string
	url      *url.URL
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// startHeadscale runs `headscale serve` with a throwaway config and database.
func startHeadscale(t *testing.T) *headscaleProc {
	t.Helper()
	bin := os.Getenv("HEADSCALE_BIN")
	if bin == "" {
		t.Skip("HEADSCALE_BIN not set; run scripts/integration.sh")
	}
	dir := t.TempDir()
	port := freePort(t)
	derp := `regions:
  900:
    regionid: 900
    regioncode: test
    regionname: Test
    nodes:
      - name: 900a
        regionid: 900
        hostname: derp.invalid
        stunport: -1
        derpport: 443
`
	cfg := fmt.Sprintf(`server_url: http://127.0.0.1:%[2]d
listen_addr: 127.0.0.1:%[2]d
metrics_listen_addr: 127.0.0.1:%[3]d
noise:
  private_key_path: %[1]s/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
derp:
  server:
    enabled: false
  urls: []
  paths:
    - %[1]s/derp.yaml
database:
  type: sqlite
  sqlite:
    path: %[1]s/db.sqlite
dns:
  magic_dns: false
  override_local_dns: false
unix_socket: %[1]s/headscale.sock
unix_socket_permission: "0770"
policy:
  mode: database
log:
  level: warn
`, dir, port, freePort(t))
	for name, data := range map[string]string{"derp.yaml": derp, "config.yaml": cfg} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	hp := &headscaleProc{bin: bin, cfg: filepath.Join(dir, "config.yaml")}
	hp.url, _ = url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))

	logf, err := os.Create(filepath.Join(dir, "serve.log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-c", hp.cfg, "serve")
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			log, _ := os.ReadFile(logf.Name())
			t.Logf("headscale log:\n%s", log)
		}
	})

	deadline := time.Now().Add(20 * time.Second)
	for {
		resp, err := http.Get(hp.url.String() + "/health")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				if _, err := os.Stat(filepath.Join(dir, "headscale.sock")); err == nil {
					break
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("headscale did not become healthy: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return hp
}

// cli runs a headscale CLI command and returns its trimmed standard output
// (headscale 0.30 writes notes such as a new key's ID to stderr).
func (hp *headscaleProc) cli(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command(hp.bin, append([]string{"-c", hp.cfg}, args...)...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("headscale %s: %v\n%s%s", strings.Join(args, " "), err, out, stderr.String())
	}
	return strings.TrimSpace(string(out))
}

// apiKey creates an API key with the CLI.
func (hp *headscaleProc) apiKey(t *testing.T) string {
	t.Helper()
	key := hp.cli(t, "api", "keys", "create", "--expiry", "90d")
	if !strings.HasPrefix(key, "hskey-api-") {
		t.Fatalf("unexpected API key output %q", key)
	}
	return key
}

// device makes a node with the CLI that waits under id, as a device does
// after tailscale up.
func (hp *headscaleProc) device(t *testing.T, name, id string) {
	t.Helper()
	hp.cli(t, "debug", "create-node", "--name", name, "--key", id)
}

// setPolicy replaces the policy with the CLI.
func (hp *headscaleProc) setPolicy(t *testing.T, text string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "policy.hujson")
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	hp.cli(t, "policy", "set", file)
}

func TestAgainstHeadscale(t *testing.T) {
	hp := startHeadscale(t)
	hp.cli(t, "users", "create", "anna")
	key := hp.apiKey(t)
	hp.device(t, "laptop", authReq(1))
	hp.cli(t, "auth", "register", authReq(1), "anna")

	ctx := context.Background()
	t.Run("client", func(t *testing.T) {
		c := headscale.New(hp.url, key, nil)
		if err := c.Health(ctx); err != nil {
			t.Fatal(err)
		}
		v, err := c.Version(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := headscale.CheckSupported(v); err != nil {
			t.Fatal(err)
		}
		nodes, err := c.Nodes(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(nodes) != 1 || nodes[0].DisplayName() != "laptop" || nodes[0].User().Name != "anna" {
			t.Fatalf("nodes = %+v", nodes)
		}
		if nodes[0].ExpiresAt() != nil {
			t.Errorf("CLI-registered node should not expire, got %v", nodes[0].ExpiresAt())
		}
		users, err := c.Users(ctx)
		if err != nil || len(users) != 1 || users[0].Name != "anna" {
			t.Fatalf("users = %+v, %v", users, err)
		}
		k, err := c.CurrentAPIKey(ctx)
		if err != nil || !strings.HasPrefix(key, "hskey-api-"+k.Prefix+"-") {
			t.Fatalf("current key %+v, %v", k, err)
		}
		if k.Expiry == nil || time.Until(*k.Expiry) < 89*24*time.Hour || k.Created == nil {
			t.Errorf("key expiry = %v, created %v", k.Expiry, k.Created)
		}
		bad := headscale.New(hp.url, "hskey-api-nope-nope", nil)
		if _, err := bad.Nodes(ctx); err != headscale.ErrUnauthorized {
			t.Errorf("wrong key: %v", err)
		}
	})

	t.Run("setup and machines", func(t *testing.T) {
		const addr = "127.0.0.1:47800"
		dir := t.TempDir()
		store := &secret.Memory{}
		poller := live.New(time.Second)
		s, err := server.New(server.Options{ListenAddr: addr, ConfigDir: dir, Secrets: store, Poller: poller})
		if err != nil {
			t.Fatal(err)
		}
		do := func(method, target string, body io.Reader, cookie *http.Cookie) *httptest.ResponseRecorder {
			r := httptest.NewRequest(method, target, body)
			r.Host = addr
			if method == http.MethodPost {
				r.Header.Set("Origin", "http://"+addr)
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			if cookie != nil {
				r.AddCookie(cookie)
			}
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, r)
			return w
		}

		lu, _ := url.Parse(s.LaunchURL())
		w := do(http.MethodGet, lu.RequestURI(), nil, nil)
		cookies := w.Result().Cookies()
		if w.Code != http.StatusSeeOther || len(cookies) != 1 {
			t.Fatalf("auth: %d", w.Code)
		}
		cookie := cookies[0]

		form := url.Values{"server": {hp.url.String()}, "api_key": {key}}
		w = do(http.MethodPost, "/setup", strings.NewReader(form.Encode()), cookie)
		if w.Code != http.StatusSeeOther {
			t.Fatalf("setup: %d\n%s", w.Code, w.Body)
		}
		if cfg, _ := config.Load(dir); cfg.Server != hp.url.String() {
			t.Errorf("saved server = %q", cfg.Server)
		}
		poller.Poll(ctx)
		snap := poller.Snapshot()
		if snap.Err != nil || !strings.HasPrefix(snap.Version, "v"+headscale.SupportedSeries+".") || snap.APIKey == nil {
			t.Fatalf("snapshot: err=%v version=%q key=%v", snap.Err, snap.Version, snap.APIKey)
		}

		w = do(http.MethodGet, "/machines", nil, cookie)
		body := w.Body.String()
		for _, want := range []string{"laptop", "anna", "100.64.0.1", "1 machine · 0 online", "headscale " + snap.Version + " · live"} {
			if !strings.Contains(body, want) {
				t.Errorf("/machines lacks %q", want)
			}
		}

		// A node added on the server shows up after the next poll.
		hp.device(t, "phone", authReq(2))
		hp.cli(t, "auth", "register", authReq(2), "anna")
		before := snap.Gen
		poller.Poll(ctx)
		if after := poller.Snapshot(); after.Gen == before || len(after.Nodes) != 2 {
			t.Fatalf("new node not noticed: gen %d→%d, %d nodes", before, after.Gen, len(after.Nodes))
		}
		w = do(http.MethodGet, "/machines/rows?q=phone", nil, cookie)
		if b := w.Body.String(); !strings.Contains(b, "phone") || strings.Contains(b, ">laptop<") {
			t.Errorf("filtered rows:\n%s", b)
		}
	})
}

// ui drives hsadmin's handlers like a signed-in browser.
type ui struct {
	t      *testing.T
	s      *server.Server
	cookie *http.Cookie
}

func newUI(t *testing.T, hp *headscaleProc, key string) (*ui, *live.Poller) {
	t.Helper()
	poller := live.New(time.Second)
	s, err := server.New(server.Options{ListenAddr: "127.0.0.1:47800", ConfigDir: t.TempDir(), Secrets: &secret.Memory{}, Poller: poller})
	if err != nil {
		t.Fatal(err)
	}
	u := &ui{t: t, s: s}
	lu, _ := url.Parse(s.LaunchURL())
	w := u.do(http.MethodGet, lu.RequestURI(), nil)
	u.cookie = w.Result().Cookies()[0]
	w = u.post("/setup", url.Values{"server": {hp.url.String()}, "api_key": {key}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("setup: %d\n%s", w.Code, w.Body)
	}
	poller.Poll(context.Background())
	return u, poller
}

func (u *ui) do(method, target string, form url.Values) *httptest.ResponseRecorder {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, target, body)
	r.Host = "127.0.0.1:47800"
	if method == http.MethodPost {
		r.Header.Set("Origin", "http://127.0.0.1:47800")
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if u.cookie != nil {
		r.AddCookie(u.cookie)
	}
	w := httptest.NewRecorder()
	u.s.Handler().ServeHTTP(w, r)
	return w
}

func (u *ui) post(target string, form url.Values) *httptest.ResponseRecorder {
	return u.do(http.MethodPost, target, form)
}

// redirect posts and expects a 303 to a location starting with prefix.
func (u *ui) redirect(target string, form url.Values, prefix string) string {
	u.t.Helper()
	w := u.post(target, form)
	loc := w.Header().Get("Location")
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(loc, prefix) {
		u.t.Fatalf("POST %s %v: %d → %q, want %s…\n%.1500s", target, form, w.Code, loc, prefix, w.Body)
	}
	return loc
}

// refused posts and expects the page again with an error containing want.
func (u *ui) refused(target string, form url.Values, want string) {
	u.t.Helper()
	w := u.post(target, form)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "alert-danger") || !strings.Contains(w.Body.String(), want) {
		u.t.Errorf("POST %s %v: %d, want error %q\n%.1500s", target, form, w.Code, want, w.Body)
	}
}

// TestActionsAgainstHeadscale runs phase 2's actions through the UI's
// handlers against the real headscale and checks the result with the API.
func TestActionsAgainstHeadscale(t *testing.T) {
	hp := startHeadscale(t)
	hp.cli(t, "users", "create", "anna")
	key := hp.apiKey(t)
	u, poller := newUI(t, hp, key)
	c := headscale.New(hp.url, key, nil)
	ctx := context.Background()

	nodeByName := func(name string) (headscale.Node, bool) {
		nodes, err := c.Nodes(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range nodes {
			if n.DisplayName() == name {
				return n, true
			}
		}
		return headscale.Node{}, false
	}

	// Users.
	loc := u.redirect("/users", url.Values{"op": {"create"}, "name": {"bob"}, "display_name": {"Bob B"}, "email": {"bob@example.net"}}, "/users/")
	bobID := strings.TrimSuffix(strings.TrimPrefix(loc, "/users/"), "?done=user-created")
	u.refused("/users", url.Values{"op": {"create"}, "name": {"bob"}}, "already exists")
	u.redirect("/users/"+bobID, url.Values{"op": {"rename"}, "name": {"robert"}}, "/users/"+bobID+"?done=user-renamed")

	// Register a waiting device (the CLI plays the device).
	pending := authReq(3)
	hp.device(t, "tablet", pending)
	u.refused("/machines/register", url.Values{"link": {authReq(9)}, "user": {"robert"}}, "valid for a few minutes only")
	loc = u.redirect("/machines/register", url.Values{"link": {hp.url.String() + "/register/" + pending}, "user": {"robert"}}, "/machines/")
	n, ok := nodeByName("tablet")
	if !ok || n.User().Name != "robert" || loc != "/machines/"+n.ID+"?done=registered" {
		t.Fatalf("registered node %+v (ok=%v), redirect %s", n, ok, loc)
	}
	page := "/machines/" + n.ID
	if w := u.do(http.MethodGet, page, nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "<h1>tablet</h1>") {
		t.Errorf("machine page right after registering: %d", w.Code)
	}

	// Rename.
	u.redirect(page, url.Values{"op": {"rename"}, "name": {"tablet-2"}}, page+"?done=renamed")
	if _, ok := nodeByName("tablet-2"); !ok {
		t.Error("rename did not reach headscale")
	}

	// Expiry: a date, never, now.
	day := time.Now().AddDate(0, 0, 3)
	u.redirect(page, url.Values{"op": {"expire-at"}, "date": {day.Format("2006-01-02")}}, page+"?done=expiry")
	n, _ = nodeByName("tablet-2")
	if exp := n.ExpiresAt(); exp == nil || exp.Local().Format("2006-01-02") != day.Format("2006-01-02") {
		t.Errorf("expiry = %v, want end of %s", exp, day.Format("2006-01-02"))
	}
	u.redirect(page, url.Values{"op": {"never"}}, page+"?done=never")
	if n, _ = nodeByName("tablet-2"); n.ExpiresAt() != nil {
		t.Errorf("never: expiry = %v", n.ExpiresAt())
	}
	u.redirect(page, url.Values{"op": {"expire-now"}, "confirm": {"1"}}, page+"?done=expired")
	if n, _ = nodeByName("tablet-2"); n.ExpiresAt() == nil || n.ExpiresAt().After(time.Now()) {
		t.Errorf("expire now: expiry = %v", n.ExpiresAt())
	}

	// Routes: headscale only learns announced routes from a real client, so
	// approve directly and check the page offers them.
	if _, err := c.SetApprovedRoutes(ctx, n.ID, []string{"10.1.0.0/24", "0.0.0.0/0", "::/0"}); err != nil {
		t.Fatal(err)
	}
	poller.Poll(ctx)
	if b := u.do(http.MethodGet, page, nil).Body.String(); !strings.Contains(b, `value="10.1.0.0/24" id="route-0" checked`) || !strings.Contains(b, `id="route-exit" checked`) {
		t.Errorf("machine page does not show the approved routes")
	}
	u.redirect(page, url.Values{"op": {"routes"}, "route": {"10.1.0.0/24"}}, page+"?done=routes")
	if n, _ = nodeByName("tablet-2"); strings.Join(n.EnabledRoutes, ",") != "10.1.0.0/24" {
		t.Errorf("approved routes = %v", n.EnabledRoutes)
	}

	// Tags need an owner in the policy; tagging hands the machine over.
	u.refused(page, url.Values{"op": {"tags"}, "tags": {"tag:server"}}, "Tick the box to confirm")
	u.refused(page, url.Values{"op": {"tags"}, "tags": {"tag:server"}, "confirm": {"1"}}, "must have an owner in the policy")
	hp.setPolicy(t, `{"tagOwners":{"tag:server":["anna@"],"tag:web.prod":["anna@"]},"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`)
	u.redirect(page, url.Values{"op": {"tags"}, "tags": {"web.prod"}, "confirm": {"1"}}, page+"?done=tags")
	if n, _ = nodeByName("tablet-2"); strings.Join(n.Tags(), ",") != "tag:web.prod" {
		t.Errorf("dotted tag: tags %v", n.Tags())
	}
	poller.Poll(ctx)
	u.redirect(page, url.Values{"op": {"tags"}, "tag": {"tag:server", "tag:web.prod"}}, page+"?done=tags")
	if n, _ = nodeByName("tablet-2"); len(n.Tags()) != 2 {
		t.Errorf("two ticked tags: tags %v", n.Tags())
	}
	poller.Poll(ctx)
	u.redirect(page, url.Values{"op": {"tags"}, "tag": {"tag:server"}}, page+"?done=tags")
	if n, _ = nodeByName("tablet-2"); strings.Join(n.Tags(), ",") != "tag:server" || n.Owner.User != nil {
		t.Errorf("tagged node: owner %+v", n.Owner)
	}
	poller.Poll(ctx)
	if b := u.do(http.MethodGet, page, nil).Body.String(); !strings.Contains(b, "Tagged machine") || strings.Contains(b, "tagged-devices") {
		t.Errorf("machine page shows the pseudo user of a tagged machine")
	}
	u.refused(page, url.Values{"op": {"tags"}, "tags": {""}}, "must keep at least one tag")

	// Pre-auth keys.
	w := u.post("/keys", url.Values{"op": {"create"}, "user": {"1"}, "lifetime": {"1d"}, "reusable": {"1"}})
	body := w.Body.String()
	full := regexp.MustCompile(`value="(hskey-auth-[A-Za-z0-9_-]+)"`).FindStringSubmatch(body)
	if w.Code != http.StatusOK || full == nil || !strings.Contains(body, "tailscale up --login-server="+hp.url.String()+" --auth-key="+full[1]) {
		t.Fatalf("create key: %d\n%.2000s", w.Code, body)
	}
	keys, err := c.PreAuthKeys(ctx)
	if err != nil || len(keys) != 1 || !strings.HasPrefix(full[1], "hskey-auth-"+keys[0].Prefix+"-") || !keys[0].Reusable || keys[0].State != headscale.KeyValid {
		t.Fatalf("keys after create: %+v, %v", keys, err)
	}
	if exp := keys[0].Expiry; exp == nil || time.Until(*exp) < 23*time.Hour || time.Until(*exp) > 25*time.Hour {
		t.Errorf("key expiry %v, want in 1 day", exp)
	}
	u.refused("/keys", url.Values{"op": {"create"}, "tags": {"tag:nobody"}, "lifetime": {"1h"}}, "must have an owner in the policy")
	w = u.post("/keys", url.Values{"op": {"create"}, "tags": {"tag:server"}, "lifetime": {"1h"}, "ephemeral": {"1"}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "headscale shows it only once") {
		t.Errorf("tagged key: %d\n%.1500s", w.Code, w.Body)
	}
	revoked := keys[0].ID
	u.redirect("/keys", url.Values{"op": {"revoke"}, "id": {revoked}}, "/keys?done=key-revoked")
	keys, _ = c.PreAuthKeys(ctx)
	if len(keys) != 2 {
		t.Errorf("keys after revoke: %+v", keys)
	}
	for _, k := range keys {
		switch {
		case k.ID == revoked && k.State != headscale.KeyRevoked:
			t.Errorf("revoked key: %+v", k)
		case k.ID != revoked && (k.State != headscale.KeyValid || k.Owner.User != nil || strings.Join(k.Owner.Tags, ",") != "tag:server" || !k.Ephemeral):
			t.Errorf("tagged key: %+v", k)
		}
	}
	if b := u.do(http.MethodGet, "/keys?all=1", nil).Body.String(); !strings.Contains(b, ">revoked<") {
		t.Errorf("revoked key not shown with all=1")
	}

	// Deleting: a user with machines is refused, an empty one goes.
	hp.device(t, "phone", authReq(4))
	hp.cli(t, "auth", "register", authReq(4), "anna")
	poller.Poll(ctx)
	u.refused("/users/1", url.Values{"op": {"delete"}, "confirm": {"anna"}}, "still owns machines")
	u.redirect("/users/"+bobID, url.Values{"op": {"delete"}, "confirm": {"robert"}}, "/users?done=user-deleted")
	u.redirect(page, url.Values{"op": {"delete"}, "confirm": {"tablet-2"}}, "/machines?done=deleted")
	if _, ok := nodeByName("tablet-2"); ok {
		t.Error("machine still exists after delete")
	}
	if users, _ := c.Users(ctx); len(users) != 1 || users[0].Name != "anna" {
		t.Errorf("users at the end: %+v", users)
	}
}

var hiddenField = regexp.MustCompile(`name="(base|reviewed)" value="([^"]*)"`)

// policyForm returns the hidden base and reviewed fields of a policy page.
func policyForm(t *testing.T, w *httptest.ResponseRecorder) url.Values {
	t.Helper()
	v := url.Values{}
	for _, m := range hiddenField.FindAllStringSubmatch(w.Body.String(), -1) {
		v.Set(m[1], m[2])
	}
	if v.Get("base") == "" {
		t.Fatalf("no base field: %d\n%.1500s", w.Code, w.Body)
	}
	return v
}

// TestPolicyAgainstHeadscale runs phase 3a's editor flow through the
// handlers against the real headscale: first save with no policy, refusal,
// conflict with a change made by the CLI, restore from the history.
func TestPolicyAgainstHeadscale(t *testing.T) {
	hp := startHeadscale(t)
	hp.cli(t, "users", "create", "anna")
	key := hp.apiKey(t)
	u, _ := newUI(t, hp, key)
	c := headscale.New(hp.url, key, nil)
	ctx := context.Background()

	w := u.do(http.MethodGet, "/policy", nil)
	if !strings.Contains(w.Body.String(), "headscale has no policy yet") {
		t.Fatalf("no-policy page:\n%.1500s", w.Body)
	}
	form := policyForm(t, w)

	// A refusal from headscale's check, with the line of a syntax error.
	form.Set("policy", "{\n  \"acls\": [\n    {\"action\": \"accept\"\n     \"src\": [\"*\"], \"dst\": [\"*:*\"]}\n  ]\n}\n")
	form.Set("op", "review")
	u.refused("/policy", form, "headscale does not accept this policy: line 4, column")
	if !strings.Contains(u.post("/policy", form).Body.String(), `data-error-line="4"`) {
		t.Error("error line not marked")
	}
	form.Set("policy", `{"acls":[{"action":"accept","src":["group:nobody"],"dst":["*:*"]}]}`)
	u.refused("/policy", form, `unknown group &#34;group:nobody&#34;`)

	// First save, with comments and CRLF line breaks as a browser sends them.
	first := "// family tailnet\n{\n  \"tagOwners\": {\"tag:server\": [\"anna@\"]},\n  \"acls\": [\n    {\"action\": \"accept\", \"src\": [\"*\"], \"dst\": [\"*:*\"]},\n  ],\n}\n"
	form.Set("policy", strings.ReplaceAll(first, "\n", "\r\n"))
	form.Set("op", "review")
	w = u.post("/policy", form)
	if !strings.Contains(w.Body.String(), "Changes to save") {
		t.Fatalf("review:\n%.1500s", w.Body)
	}
	form = mergeForm(form, policyForm(t, w))
	form.Set("op", "save")
	u.redirect("/policy", form, "/policy?done=policy-saved")
	p, err := c.Policy(ctx)
	if err != nil || p.Text != first || p.UpdatedAt == nil {
		t.Fatalf("policy on server: %q %v %v", p.Text, p.UpdatedAt, err)
	}

	// Edit and review, then the CLI changes the policy: the save is refused
	// with the changes against the new version.
	form = policyForm(t, u.do(http.MethodGet, "/policy", nil))
	mine := strings.Replace(first, "family tailnet", "edited here", 1)
	form.Set("policy", mine)
	form.Set("op", "review")
	form = mergeForm(form, policyForm(t, u.post("/policy", form)))
	cliText := `{"acls":[{"action":"accept","src":["anna@"],"dst":["*:*"]}]}`
	hp.setPolicy(t, cliText)
	form.Set("op", "save")
	w = u.post("/policy", form)
	if !strings.Contains(w.Body.String(), "changed on the server after you opened it") {
		t.Fatalf("conflict not detected:\n%.2000s", w.Body)
	}
	if p, _ := c.Policy(ctx); p.Text != cliText {
		t.Fatalf("conflicting save reached headscale: %q", p.Text)
	}
	form = mergeForm(form, policyForm(t, w))
	u.redirect("/policy", form, "/policy?done=policy-saved")
	if p, _ := c.Policy(ctx); p.Text != mine {
		t.Fatalf("save after conflict: %q", p.Text)
	}

	// The history holds: first save, the CLI's version, this save.
	page := u.do(http.MethodGet, "/policy/history", nil).Body.String()
	ids := regexp.MustCompile(`href="/policy/history/([^"]+)"`).FindAllStringSubmatch(page, -1)
	if len(ids) != 3 || !strings.Contains(page, "Found on the server") {
		t.Fatalf("history:\n%.2000s", page)
	}
	cliID := ids[1][1]
	if b := u.do(http.MethodGet, "/policy/history/"+cliID, nil).Body.String(); !strings.Contains(b, "What restoring it would change") {
		t.Fatalf("version page:\n%.1500s", b)
	}

	// Restore the CLI's version.
	w = u.do(http.MethodGet, "/policy?restore="+cliID, nil)
	form = policyForm(t, w)
	form.Set("policy", cliText)
	form.Set("restored_from", cliID)
	form.Set("op", "review")
	form = mergeForm(form, policyForm(t, u.post("/policy", form)))
	form.Set("op", "save")
	u.redirect("/policy", form, "/policy?done=policy-saved")
	if p, _ := c.Policy(ctx); p.Text != cliText {
		t.Fatalf("restore: %q", p.Text)
	}
	if page := u.do(http.MethodGet, "/policy/history", nil).Body.String(); !strings.Contains(page, "restored an earlier version") {
		t.Errorf("restore not marked in the history")
	}

	// headscale refuses a write based on a version that is no longer
	// current (If-Match), so a change between our read and write survives.
	read, err := c.Policy(ctx)
	if err != nil || read.ETag == "" {
		t.Fatalf("policy %+v, %v: no ETag", read, err)
	}
	hp.setPolicy(t, first)
	if _, err := c.SetPolicy(ctx, "{}", read.ETag); !errors.Is(err, headscale.ErrPolicyChanged) {
		t.Fatalf("stale write: %v, want ErrPolicyChanged", err)
	}
	if p, _ := c.Policy(ctx); p.Text != first {
		t.Fatalf("stale write changed the policy: %q", p.Text)
	}
}

// mergeForm copies the hidden fields of a page into form.
func mergeForm(form, hidden url.Values) url.Values {
	for k := range hidden {
		form.Set(k, hidden.Get(k))
	}
	return form
}

var revField = regexp.MustCompile(`name="rev" value="([^"]*)"`)

// rev returns the revision of a structured policy page.
func (u *ui) rev(path string) string {
	u.t.Helper()
	w := u.do(http.MethodGet, path+"?edit=new", nil)
	m := revField.FindStringSubmatch(w.Body.String())
	if m == nil {
		u.t.Fatalf("no rev on %s: %d\n%.1500s", path, w.Code, w.Body)
	}
	return m[1]
}

// TestPolicyTabsAgainstHeadscale runs phase 3b's structured editor against
// the real headscale: every tab's change goes through headscale's check
// into the draft, refusals leave it alone, and the reviewed draft is saved
// with the comments and the sections the tabs do not edit.
func TestPolicyTabsAgainstHeadscale(t *testing.T) {
	hp := startHeadscale(t)
	hp.cli(t, "users", "create", "anna")
	hp.cli(t, "users", "create", "bob")
	key := hp.apiKey(t)
	start := `// home
{
  "groups": {
    "group:admins": ["anna@"], // the admin
  },
  "tagOwners": {
    "tag:server": ["group:admins"],
  },
  "acls": [
    // admins anywhere
    {"action": "accept", "src": ["group:admins"], "dst": ["*:*"]},
  ],
  "grants": [{"src": ["group:admins"], "dst": ["tag:server"], "ip": ["*"]}],
}
`
	hp.setPolicy(t, start)
	u, _ := newUI(t, hp, key)
	c := headscale.New(hp.url, key, nil)
	ctx := context.Background()

	change := func(tab string, form url.Values) {
		t.Helper()
		form.Set("rev", u.rev("/policy/"+tab))
		u.redirect("/policy/"+tab, form, "/policy/"+tab+"?done=draft")
	}
	refusedTab := func(tab string, form url.Values, want string) {
		t.Helper()
		form.Set("rev", u.rev("/policy/"+tab))
		u.refused("/policy/"+tab, form, want)
	}

	change("groups", url.Values{"op": {"save"}, "name": {"kids"}, "list": {"bob@\nnobody@"}})
	if b := u.do(http.MethodGet, "/policy/groups", nil).Body.String(); !strings.Contains(b, "Not a user on this server: nobody@") {
		t.Errorf("unknown user not flagged:\n%.2000s", b)
	}
	change("groups", url.Values{"op": {"save"}, "old": {"group:kids"}, "name": {"group:kids"}, "list": {"bob@"}})
	change("tags", url.Values{"op": {"save"}, "name": {"router"}, "list": {"group:admins"}})
	change("hosts", url.Values{"op": {"save"}, "name": {"nas"}, "addr": {"192.168.1.10"}})
	change("rules", url.Values{"op": {"save"}, "rule": {"new"}, "src": {"group:kids"}, "dst": {"nas:445\ntag:server:80,443"}, "proto": {"tcp"}})
	change("ssh", url.Values{"op": {"save"}, "rule": {"new"}, "action": {"check"}, "period": {"12h"}, "src": {"group:admins"}, "dst": {"tag:server"}, "users": {"root"}})
	change("approvers", url.Values{"op": {"save"}, "name": {"192.168.1.0/24"}, "list": {"tag:router"}})
	change("approvers", url.Values{"op": {"exit"}, "exit": {"tag:router"}})

	change("grants", url.Values{"op": {"save"}, "rule": {"new"}, "src": {"group:admins"}, "dst": {"192.168.1.0/24"}, "ip": {"tcp:443\n80-90\nicmp:*"}, "via": {"tag:router"}, "app": {`{"example.com/cap/x": [{"a": 1}]}`}})
	change("nodeattrs", url.Values{"op": {"save"}, "rule": {"new"}, "src": {"autogroup:member"}, "attrs": {"randomize-client-port"}})
	// Addresses need no machine in a test.
	change("tests", url.Values{"op": {"save"}, "rule": {"new"}, "src": {"100.64.0.9"}, "proto": {"tcp"}, "deny": {"nas:22"}})

	// headscale answers about 100 requests per 10 s; this test sends more.
	time.Sleep(11 * time.Second)

	// headscale's refusals and the local ones leave the draft alone.
	before := u.s.DraftText()
	refusedTab("ssh", url.Values{"op": {"save"}, "rule": {"new"}, "action": {"accept"}, "src": {"anna@"}, "dst": {"nas"}, "users": {"root"}}, `invalid dst`)
	refusedTab("rules", url.Values{"op": {"save"}, "rule": {"new"}, "src": {"autogroup:shared"}, "dst": {"*:*"}}, "autogroup not supported for ACL sources")
	refusedTab("grants", url.Values{"op": {"save"}, "rule": {"new"}, "src": {"*"}, "dst": {"autogroup:self"}, "ip": {"*"}}, "autogroup:self can only be used with")
	refusedTab("nodeattrs", url.Values{"op": {"save"}, "rule": {"new"}, "src": {"*"}, "attrs": {"funnel"}}, "does not yet support")
	refusedTab("tests", url.Values{"op": {"save"}, "rule": {"new"}, "src": {"100.64.0.9"}, "accept": {"nas:22"}}, "expects accept, the policy gives deny")
	refusedTab("tags", url.Values{"op": {"delete"}, "name": {"tag:server"}}, "tag:server is still used in")
	refusedTab("approvers", url.Values{"op": {"save"}, "name": {"192.168.1.1/24"}, "list": {"tag:router"}}, "use 192.168.1.0/24")
	if u.s.DraftText() != before {
		t.Fatal("a refused change reached the draft")
	}

	change("groups", url.Values{"op": {"save"}, "old": {"group:kids"}, "name": {"group:children"}, "list": {"bob@"}})
	change("rules", url.Values{"op": {"up"}, "rule": {"2"}})

	// Nothing is on the server yet.
	if p, _ := c.Policy(ctx); p.Text != start {
		t.Fatalf("structured changes reached headscale before the review:\n%s", p.Text)
	}

	w := u.do(http.MethodGet, "/policy?review=1", nil)
	if !strings.Contains(w.Body.String(), "Changes to save") || !strings.Contains(w.Body.String(), "13 unsaved changes") {
		t.Fatalf("review:\n%.3000s", w.Body)
	}
	form := policyForm(t, w)
	form.Set("op", "save")
	form.Set("draft", "1")
	form.Set("policy", u.s.DraftText())
	u.redirect("/policy", form, "/policy?done=policy-saved")

	p, err := c.Policy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"// home", "// the admin", "// admins anywhere",
		`"grants": [{"src": ["group:admins"], "dst": ["tag:server"], "ip": ["*"]}, {"src": ["group:admins"], "dst": ["192.168.1.0/24"], "ip": ["tcp:443", "80-90", "icmp:*"], "via": ["tag:router"], "app": {"example.com/cap/x": [{"a": 1}]}}],`,
		`"attr": ["randomize-client-port"]`, `"deny": ["nas:22"]`,
		`"group:children": ["bob@"]`, `"src": ["group:children"]`, `"dst": ["nas:445", "tag:server:80,443"]`,
		`"tag:router": ["group:admins"]`, `"nas": "192.168.1.10"`, `"checkPeriod": "12h"`,
		`"192.168.1.0/24": ["tag:router"]`, `"exitNode": ["tag:router"]`,
	} {
		if !strings.Contains(p.Text, want) {
			t.Errorf("saved policy lacks %s:\n%s", want, p.Text)
		}
	}
	if strings.Index(p.Text, `"src": ["group:children"]`) > strings.Index(p.Text, "// admins anywhere") {
		t.Errorf("the children's rule was not moved before the admins' rule:\n%s", p.Text)
	}
	if u.s.DraftText() != "" {
		t.Error("draft kept after saving")
	}
	t.Logf("saved policy:\n%s", p.Text)
}
