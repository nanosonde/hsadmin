// Command browser drives headless Chrome through hsadmin against a real
// headscale: setup, live SSE updates, filters, boosted navigation, session
// checks and CSP violations. Run it with scripts/browser-check.sh.
//
// It is a separate Go module so chromedp never becomes a dependency of the
// shipped program.
package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/chromedp/cdproto/log"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

var failed bool

const countsJS = "document.querySelector('#counts').textContent"

func check(ok bool, format string, a ...any) {
	status := "PASS"
	if !ok {
		status, failed = "FAIL", true
	}
	fmt.Printf("%s  %s\n", status, fmt.Sprintf(format, a...))
}

func must(err error, what string) {
	if err != nil {
		fmt.Printf("FAIL  %s: %v\n", what, err)
		os.Exit(1)
	}
}

// waitJS polls a JS boolean expression on a loaded page (not a skeleton,
// see internal/server/deferred.go).
func waitJS(ctx context.Context, expr string, d time.Duration) error {
	deadline := time.Now().Add(d)
	var last error
	for time.Now().Before(deadline) {
		var ok bool
		c, cancel := context.WithTimeout(ctx, 2*time.Second)
		last = chromedp.Run(c, chromedp.Evaluate("!document.querySelector('main.is-loading') && !!("+expr+")", &ok))
		cancel()
		if last == nil && ok {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	if last == nil {
		last = fmt.Errorf("timed out")
	}
	return last
}

// waitVisible is chromedp.WaitVisible on a loaded page: a click on a link
// first shows the page's skeleton, whose fields the page then replaces.
func waitVisible(sel string, opts ...chromedp.QueryOption) chromedp.Action {
	return chromedp.ActionFunc(func(ctx context.Context) error {
		if err := chromedp.WaitVisible(sel, opts...).Do(ctx); err != nil {
			return err
		}
		return waitJS(ctx, "true", 10*time.Second)
	})
}

func eval[T any](ctx context.Context, expr string) T {
	var v T
	must(chromedp.Run(ctx, chromedp.Evaluate(expr, &v)), "evaluate "+expr)
	return v
}

func main() {
	launch, err := os.ReadFile("/out/launch.url")
	must(err, "read launch URL")
	alloc, cancel := chromedp.NewRemoteAllocator(context.Background(), "ws://127.0.0.1:9222")
	defer cancel()
	ctx, cancel := chromedp.NewContext(alloc)
	defer cancel()
	ctx, cancel = context.WithTimeout(ctx, 6*time.Minute)
	defer cancel()

	var problems []string
	var dialogs []string // messages of JavaScript dialogs, which are declined
	chromedp.ListenTarget(ctx, func(ev any) {
		switch e := ev.(type) {
		case *runtime.EventExceptionThrown:
			problems = append(problems, "exception: "+e.ExceptionDetails.Text)
		case *runtime.EventConsoleAPICalled:
			if e.Type == runtime.APITypeError || e.Type == runtime.APITypeWarning {
				var parts []string
				for _, a := range e.Args {
					parts = append(parts, string(a.Value)+a.Description)
				}
				problems = append(problems, "console "+string(e.Type)+": "+strings.Join(parts, " "))
			}
		case *page.EventJavascriptDialogOpening:
			dialogs = append(dialogs, e.Message)
			go func() { _ = chromedp.Run(ctx, page.HandleJavaScriptDialog(false)) }()
		case *log.EventEntryAdded:
			problems = append(problems, fmt.Sprintf("log %s/%s: %s", e.Entry.Source, e.Entry.Level, e.Entry.Text))
		}
	})
	must(chromedp.Run(ctx, log.Enable(), runtime.Enable()), "enable domains")

	// 1. One-time link → setup page.
	must(chromedp.Run(ctx, chromedp.Navigate(strings.TrimSpace(string(launch))), waitVisible("#server", chromedp.ByID)), "open launch URL")
	check(eval[string](ctx, "location.pathname") == "/setup", "launch link lands on /setup")
	check(eval[bool](ctx, "typeof htmx === 'object' && htmx.config.allowEval === false && htmx.config.includeIndicatorStyles === false"), "htmx loaded with allowEval=false, includeIndicatorStyles=false (meta config read)")

	// 2. Setup with a bad address shows the error in place (boosted form, 200).
	must(chromedp.Run(ctx,
		chromedp.SetValue("#server", "http://hs.example.net", chromedp.ByID),
		chromedp.Evaluate("window.__marker = 42", nil),
		chromedp.Click("button[type=submit]", chromedp.ByQuery)), "submit bad setup")
	err = waitJS(ctx, "!!document.querySelector('.alert-danger')", 10*time.Second)
	check(err == nil, "invalid server shows an error")
	if err == nil {
		check(strings.Contains(eval[string](ctx, "document.querySelector('.alert-danger').textContent"), "only allowed for localhost"), "error text explains http:// rule")
		check(eval[int](ctx, "window.__marker || 0") == 42, "error page swapped by htmx (no full reload)")
	}

	// 3. Real setup (key from HSADMIN_API_KEY) → machines.
	must(chromedp.Run(ctx,
		chromedp.SetValue("#server", "http://127.0.0.1:18080", chromedp.ByID),
		chromedp.Click("button[type=submit]", chromedp.ByQuery)), "submit setup")
	err = waitJS(ctx, "location.pathname === '/machines' && !!document.querySelector('#node-1')", 15*time.Second)
	check(err == nil, "setup redirects to /machines showing node laptop")
	if err != nil {
		fmt.Println(eval[string](ctx, "document.body.innerText.slice(0, 800)"))
		os.Exit(1)
	}
	must(chromedp.Run(ctx, chromedp.Evaluate("window.__marker = 43", nil)), "set marker")
	check(strings.Contains(eval[string](ctx, countsJS), "1 machine · 0 online"), "counts: %q", eval[string](ctx, countsJS))
	err = waitJS(ctx, "document.querySelector('#status').textContent.includes('v0.29.8 · live')", 10*time.Second)
	check(err == nil, "status shows version and live: %q", eval[string](ctx, "document.querySelector('#status').textContent.trim()"))
	check(eval[string](ctx, "(document.querySelector('.key-warning')||{}).textContent||''") != "", "API key expiry warning shown (10-day key)")
	check(eval[string](ctx, "getComputedStyle(document.querySelector('.app-header')).backgroundColor") == "rgb(31, 35, 40)", "app.css applied (header colour)")
	check(eval[string](ctx, "getComputedStyle(document.querySelector('.btn-check')).position") == "absolute", "bootstrap.css applied")

	var shot []byte
	must(chromedp.Run(ctx, chromedp.EmulateViewport(1440, 900), chromedp.FullScreenshot(&shot, 90)), "screenshot")
	_ = os.WriteFile("/out/machines-1.png", shot, 0o644)

	// 4. Live: the stack adds node "phone" ~10 s after start; it must appear via SSE.
	fmt.Println("....  waiting for node phone (added on the server)")
	_ = os.WriteFile("/out/add-node", nil, 0o644)
	start := time.Now()
	err = waitJS(ctx, "!!document.querySelector('#node-2')", 40*time.Second)
	check(err == nil, "new node appears without reload (%.1fs)", time.Since(start).Seconds())
	if err == nil {
		check(eval[bool](ctx, "document.querySelector('#node-2').classList.contains('flash')"), "new row flashes")
		check(strings.Contains(eval[string](ctx, countsJS), "2 machines"), "counts updated out-of-band: %q", eval[string](ctx, countsJS))
		check(eval[int](ctx, "window.__marker || 0") == 43, "still the same page (no reload)")
	}
	must(chromedp.Run(ctx, chromedp.FullScreenshot(&shot, 90)), "screenshot")
	_ = os.WriteFile("/out/machines-2.png", shot, 0o644)

	// 5. Search and filter.
	must(chromedp.Run(ctx, chromedp.SendKeys("#q", "phone", chromedp.ByID)), "type search")
	err = waitJS(ctx, "document.querySelectorAll('#rows tr').length === 1 && !!document.querySelector('#node-2') && document.querySelector('#counts').textContent.includes('1 shown')", 5*time.Second)
	check(err == nil, "search filters rows and updates counts: %q", eval[string](ctx, countsJS))
	must(chromedp.Run(ctx, chromedp.Evaluate("document.querySelector('#q').value=''; document.querySelector('#q').dispatchEvent(new Event('input', {bubbles:true}))", nil)), "clear search")
	must(chromedp.Run(ctx, chromedp.Click("label[for=state-online]", chromedp.ByQuery)), "click Online")
	err = waitJS(ctx, "document.querySelector('#rows').textContent.includes('No machine matches')", 5*time.Second)
	check(err == nil, "Online filter shows no (offline) debug nodes")
	must(chromedp.Run(ctx, chromedp.Click("label[for=state-all]", chromedp.ByQuery)), "click All")
	err = waitJS(ctx, "document.querySelectorAll('#rows tr').length === 2", 5*time.Second)
	check(err == nil, "All filter shows both nodes")

	// 6. Boosted navigation keeps the window and reconnects SSE.
	must(chromedp.Run(ctx, chromedp.Click(`.app-nav a[href="/setup"]`, chromedp.ByQuery)), "nav Settings")
	err = waitJS(ctx, "location.pathname === '/setup' && !!document.querySelector('#server')", 5*time.Second)
	check(err == nil && eval[int](ctx, "window.__marker || 0") == 43, "nav to Settings is boosted (no reload)")
	check(eval[string](ctx, "document.querySelector('#server').value") == "http://127.0.0.1:18080", "setup form shows saved server")
	// The settings page shows the key's public prefix (hskey-api-<prefix>-…),
	// never the secret after it.
	check(!eval[bool](ctx, "/hskey-api-[A-Za-z0-9_]{6,}-[A-Za-z0-9_]{6,}/.test(document.documentElement.outerHTML)"), "page source has no API key")
	must(chromedp.Run(ctx, chromedp.Click(`.app-nav a[href="/machines"]`, chromedp.ByQuery)), "nav Machines")
	err = waitJS(ctx, "location.pathname === '/machines' && !!document.querySelector('#node-2')", 5*time.Second)
	check(err == nil, "back on Machines")
	must(chromedp.Run(ctx, chromedp.Evaluate("document.querySelector('#status').innerHTML = 'stale'", nil)), "blank status")
	err = waitJS(ctx, "document.querySelector('#status').textContent.includes('live')", 40*time.Second)
	check(err == nil, "SSE reconnected after navigation (status re-sent)")

	// 7. Phase 2 actions: forms are boosted, POST answers 303 to the page.
	must(chromedp.Run(ctx, chromedp.Click(`#node-1 a.row-link`, chromedp.ByQuery)), "open machine laptop")
	err = waitJS(ctx, "location.pathname === '/machines/1' && document.querySelector('h1').textContent === 'laptop'", 5*time.Second)
	check(err == nil && eval[int](ctx, "window.__marker || 0") == 43, "machine page opens boosted")
	must(chromedp.Run(ctx,
		chromedp.SetValue("#name", "laptop-2", chromedp.ByID),
		chromedp.Click("#name + button", chromedp.ByQuery)), "rename")
	err = waitJS(ctx, "location.search === '?done=renamed' && document.querySelector('h1').textContent === 'laptop-2'", 10*time.Second)
	check(err == nil, "rename redirects to the machine page with a notice (%s%s)", eval[string](ctx, "location.pathname"), eval[string](ctx, "location.search"))
	check(eval[int](ctx, "window.__marker || 0") == 43 && strings.Contains(eval[string](ctx, "(document.querySelector('.alert-success')||{}).textContent||''"), "Machine renamed"), "notice shown without reload")

	must(chromedp.Run(ctx,
		chromedp.SetValue("#name", "bad name!", chromedp.ByID),
		chromedp.Click("#name + button", chromedp.ByQuery)), "rename to an invalid name")
	err = waitJS(ctx, "!!document.querySelector('.alert-danger') && document.querySelector('#name').classList.contains('is-invalid')", 10*time.Second)
	check(err == nil, "invalid name shows the error at the field")
	check(eval[string](ctx, "location.pathname + location.search") == "/machines/1", "history holds the page URL after an error, not a POST target: %q", eval[string](ctx, "location.pathname + location.search"))
	check(eval[string](ctx, "document.querySelector('#name').value") == "bad name!", "typed value kept after the error")

	must(chromedp.Run(ctx, chromedp.Evaluate("document.querySelector('#overview').innerHTML = 'stale'", nil)), "blank overview")
	err = waitJS(ctx, "document.querySelector('#overview').textContent.includes('100.64.0.1')", 40*time.Second)
	check(err == nil, "machine overview refreshed over SSE")
	must(chromedp.Run(ctx, chromedp.FullScreenshot(&shot, 90)), "screenshot")
	_ = os.WriteFile("/out/machine.png", shot, 0o644)

	// A device waiting for registration, added by pasting its link.
	_ = os.WriteFile("/out/add-pending", nil, 0o644)
	for i := 0; i < 100; i++ {
		if _, err := os.Stat("/out/pending-ready"); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	must(chromedp.Run(ctx, chromedp.Click(`.app-nav a[href="/machines"]`, chromedp.ByQuery)), "nav Machines")
	must(chromedp.Run(ctx, waitVisible(`a[href="/machines/register"]`, chromedp.ByQuery), chromedp.Click(`a[href="/machines/register"]`, chromedp.ByQuery)), "open Add device")
	must(chromedp.Run(ctx, waitVisible("#link", chromedp.ByID),
		chromedp.SetValue("#link", "http://127.0.0.1:18080/register/hskey-authreq-browsertest0000000000003", chromedp.ByID),
		chromedp.SetValue("#user", "anna", chromedp.ByID),
		chromedp.Click("form button[type=submit]", chromedp.ByQuery)), "register device")
	err = waitJS(ctx, "location.search === '?done=registered' && document.querySelector('h1').textContent === 'tablet'", 10*time.Second)
	check(err == nil, "pasted link registers the waiting device (%s%s)", eval[string](ctx, "location.pathname"), eval[string](ctx, "location.search"))

	// Delete it again with the typed confirmation.
	must(chromedp.Run(ctx,
		chromedp.SetValue("#delete-confirm", "tablet", chromedp.ByID),
		chromedp.Click("#delete-confirm + button", chromedp.ByQuery)), "delete machine")
	err = waitJS(ctx, "location.pathname === '/machines' && location.search === '?done=deleted' && document.querySelectorAll('#rows tr').length === 2", 10*time.Second)
	check(err == nil, "delete returns to the list without the machine")

	// Users: create one.
	must(chromedp.Run(ctx, chromedp.Click(`.app-nav a[href="/users"]`, chromedp.ByQuery), waitVisible("#new-name", chromedp.ByID),
		chromedp.SetValue("#new-name", "bob", chromedp.ByID),
		chromedp.SetValue("#new-email", "bob@example.net", chromedp.ByID),
		chromedp.Click("form.create-user button", chromedp.ByQuery)), "create user")
	err = waitJS(ctx, "location.pathname.startsWith('/users/') && location.search === '?done=user-created' && document.querySelector('h1').textContent === 'bob'", 10*time.Second)
	check(err == nil, "new user page after create")

	// Pre-auth key: create, then copy.
	must(chromedp.Run(ctx, chromedp.Click(`.app-nav a[href="/keys"]`, chromedp.ByQuery), waitVisible("#key-user", chromedp.ByID),
		chromedp.SetValue("#key-user", "1", chromedp.ByID),
		chromedp.Click("#key-reusable", chromedp.ByID),
		chromedp.Click("form.create-key button", chromedp.ByQuery)), "create key")
	err = waitJS(ctx, "!!document.querySelector('#new-key') && document.querySelector('#new-key').value.startsWith('hskey-auth-')", 10*time.Second)
	if err != nil {
		fmt.Println(eval[string](ctx, "document.querySelector('main').innerText.slice(0, 600)"))
	}
	check(err == nil, "new pre-auth key shown once")
	must(chromedp.Run(ctx, chromedp.Click(`[data-copy="new-command"]`, chromedp.ByQuery)), "click copy")
	err = waitJS(ctx, "['Copied', 'Selected: copy it'].includes(document.querySelector('[data-copy=\"new-command\"]').textContent)", 5*time.Second)
	check(err == nil, "copy button reacts (app.js loaded): %q", eval[string](ctx, `document.querySelector('[data-copy="new-command"]').textContent`))
	check(strings.HasPrefix(eval[string](ctx, "document.querySelector('#new-command').value"), "tailscale up --login-server=http://127.0.0.1:18080 --auth-key=hskey-auth-"), "tailscale up command shown")
	check(eval[int](ctx, "document.querySelectorAll('tbody tr[id^=key-]').length") == 1, "new key listed")
	must(chromedp.Run(ctx, chromedp.FullScreenshot(&shot, 90)), "screenshot")
	_ = os.WriteFile("/out/keys.png", shot, 0o644)
	must(chromedp.Run(ctx, chromedp.Click(`tbody tr[id^=key-] button.btn-outline-secondary`, chromedp.ByQuery)), "expire key")
	err = waitJS(ctx, "location.search === '?done=key-expired' && document.querySelectorAll('tbody tr[id^=key-]').length === 0", 10*time.Second)
	check(err == nil, "expired key leaves the active list")

	// Skeletons: a click shows the page's static text at once, with
	// placeholders for headscale's data. Here headscale answers too fast to
	// see one, so fetch it as a click would and show it without loading.
	awaitPromise := func(p *runtime.EvaluateParams) *runtime.EvaluateParams { return p.WithAwaitPromise(true) }
	for _, sk := range []struct{ path, name, heading, static string }{
		{"/users", "users", "Users", "Create user"},
		{"/keys", "keys", "Pre-auth keys", "Create key"},
		{"/users/1", "user", "anna", "Rename"},
		{"/policy/rules", "rules", "Policy", "Protocol"},
		{"/policy", "policy", "Policy", "HuJSON"},
	} {
		var shown bool
		must(chromedp.Run(ctx, chromedp.Evaluate(fmt.Sprintf(`(async () => {
			const r = await fetch(%q, {headers: {'HX-Request': 'true', 'HX-Boosted': 'true'}});
			const main = new DOMParser().parseFromString(await r.text(), 'text/html').querySelector('main');
			if (!main || !main.querySelector('#page-load')) return false;
			main.querySelector('#page-load').remove();
			document.querySelector('main').replaceWith(document.adoptNode(main));
			return true; })()`, sk.path), &shown, awaitPromise)), "show skeleton "+sk.path)
		time.Sleep(400 * time.Millisecond) // placeholders show after 150 ms
		ok := shown && eval[bool](ctx, fmt.Sprintf(`(() => { const m = document.querySelector('main');
			const ph = m.querySelector('.placeholder');
			return m.inert && m.querySelector('h1').innerText.trim() === %q && m.textContent.includes(%q) &&
				!!ph && getComputedStyle(ph).visibility === 'visible' && ph.getBoundingClientRect().width > 0; })()`, sk.heading, sk.static))
		check(ok, "skeleton of %s: static text, visible placeholders, locked", sk.path)
		must(chromedp.Run(ctx, chromedp.FullScreenshot(&shot, 90)), "screenshot")
		_ = os.WriteFile("/out/skeleton-"+sk.name+".png", shot, 0o644)
	}
	must(chromedp.Run(ctx, chromedp.Click(`.app-nav a[href="/users"]`, chromedp.ByQuery)), "nav Users")
	err = waitJS(ctx, "location.pathname === '/users' && !document.querySelector('main.is-loading, main [inert], .placeholder') && document.querySelectorAll('tbody tr[id^=user-]').length >= 2", 10*time.Second)
	check(err == nil, "a click loads the page into its skeleton")

	// 8. Phase 3a: raw policy editor (CodeMirror under the CSP), check,
	// review with diff, save, history and restore.
	const cmJS = "document.querySelector('.CodeMirror').CodeMirror"
	setPolicy := func(text string) {
		must(chromedp.Run(ctx, chromedp.Evaluate(fmt.Sprintf("%s.setValue(%q)", cmJS, text), nil)), "set editor text")
	}
	// click waits until htmx has taken over the link or form around sel
	// (boosted), so a click on freshly swapped content does not navigate
	// natively (a full reload, which the __marker checks would catch).
	click := func(sel, what string) {
		_ = waitJS(ctx, fmt.Sprintf(`(() => { const e = document.querySelector(%q); if (!e) return false;
			const t = e.closest('a, form'); if (!t || !t.closest('[hx-boost="true"]')) return true;
			return !!(t['htmx-internal-data'] || {}).boosted; })()`, sel), 5*time.Second)
		must(chromedp.Run(ctx, chromedp.Click(sel, chromedp.ByQuery)), what)
	}
	click(`.app-nav a[href="/policy/rules"]`, "nav Policy")
	err = waitJS(ctx, "location.pathname === '/policy/rules' && !!document.querySelector('.policy-tabs')", 10*time.Second)
	check(err == nil, "Policy opens on the Rules tab")
	click(`.policy-tabs a[href="/policy"]`, "tab Text")
	err = waitJS(ctx, "location.pathname === '/policy' && !!document.querySelector('.CodeMirror')", 10*time.Second)
	check(err == nil && eval[int](ctx, "window.__marker || 0") == 43, "text tab opens boosted with CodeMirror")
	check(strings.Contains(eval[string](ctx, "document.querySelector('main').textContent"), "headscale has no policy yet"), "no policy yet is explained")
	check(eval[string](ctx, "getComputedStyle(document.querySelector('#policy')).display") == "none", "textarea replaced by the editor")

	setPolicy("{\n  \"acls\": [\n    {\"action\": \"accept\"\n     \"src\": [\"*\"]}\n  ]\n}\n")
	check(strings.Contains(eval[string](ctx, "document.querySelector('#policy').value"), `"action": "accept"`), "editor changes reach the form field")
	click(`button[value="check"]`, "check")
	err = waitJS(ctx, "!!document.querySelector('.alert-danger') && !!document.querySelector('.cm-error-line')", 10*time.Second)
	check(err == nil, "syntax error shown and its line marked in the editor")
	if err == nil {
		check(strings.Contains(eval[string](ctx, "document.querySelector('.alert-danger').textContent"), "line 4"), "error names line 4: %q", eval[string](ctx, "document.querySelector('.alert-danger').textContent"))
		check(eval[string](ctx, "location.pathname + location.search") == "/policy", "history holds /policy after the check")
	}

	first := "// family tailnet\n{\n  \"tagOwners\": {\"tag:server\": [\"anna@\"]},\n  \"acls\": [\n    {\"action\": \"accept\", \"src\": [\"*\"], \"dst\": [\"*:*\"]},\n  ],\n}\n"
	setPolicy(first)
	click(`button[value="check"]`, "check valid")
	err = waitJS(ctx, "!!document.querySelector('.alert-success') && document.querySelector('.alert-success').textContent.includes('accepts this policy') && !!document.querySelector('.CodeMirror')", 10*time.Second)
	check(err == nil, "valid policy: headscale accepts it (submit button's op sent by htmx)")
	check(err == nil && eval[string](ctx, cmJS+".getValue()") == first, "editor keeps the text after the check")
	check(eval[int](ctx, "document.querySelectorAll('.cm-comment').length") > 0, "comments highlighted")
	click(`button[value="review"]`, "review")
	err = waitJS(ctx, "!!document.querySelector('#review') && document.querySelectorAll('#review .diff-add').length === 7 && !!document.querySelector('.CodeMirror')", 10*time.Second)
	check(err == nil, "review shows the diff (7 added lines): %d", eval[int](ctx, "document.querySelectorAll('.diff-add').length"))
	must(chromedp.Run(ctx, chromedp.FullScreenshot(&shot, 90)), "screenshot")
	_ = os.WriteFile("/out/policy-review.png", shot, 0o644)
	click(`button[value="save"]`, "save")
	err = waitJS(ctx, "location.search === '?done=policy-saved' && !!document.querySelector('.CodeMirror')", 10*time.Second)
	check(err == nil && eval[int](ctx, "window.__marker || 0") == 43, "save redirects to the editor with a notice, no reload")
	check(eval[string](ctx, cmJS+".getValue()") == first, "saved text loaded from headscale, comments kept")

	// Second version, then restore the first from the history.
	setPolicy(strings.Replace(first, "family tailnet", "second version", 1))
	click(`button[value="review"]`, "review 2")
	must(waitJS(ctx, "!!document.querySelector('#review') && !!document.querySelector('.CodeMirror')", 10*time.Second), "review 2 shown")
	setPolicy(strings.Replace(first, "family tailnet", "edited after review", 1))
	click(`button[value="save"]`, "save edited after review")
	err = waitJS(ctx, "!!document.querySelector('.alert-danger') && document.querySelector('.alert-danger').textContent.includes('changed after the last review') && !!document.querySelector('.CodeMirror')", 10*time.Second)
	check(err == nil, "text edited after the review is reviewed again before saving")
	click(`button[value="save"]`, "save 2")
	must(waitJS(ctx, "location.search === '?done=policy-saved'", 10*time.Second), "save 2")
	click(`a[href="/policy/history"]`, "open history")
	err = waitJS(ctx, "location.pathname === '/policy/history' && document.querySelectorAll('tbody tr[id^=version-]').length === 2", 10*time.Second)
	check(err == nil, "history lists both versions")
	must(chromedp.Run(ctx, chromedp.FullScreenshot(&shot, 90)), "screenshot")
	_ = os.WriteFile("/out/policy-history.png", shot, 0o644)
	click(`tbody tr[id^=version-]:last-child a`, "open first version")
	must(waitJS(ctx, "!!document.querySelector('a[href^=\"/policy?restore=\"]')", 10*time.Second), "version page")
	click(`a[href^="/policy?restore="]`, "load into editor")
	err = waitJS(ctx, "location.pathname === '/policy' && !!document.querySelector('.CodeMirror') && "+cmJS+".getValue().startsWith('// family tailnet')", 10*time.Second)
	check(err == nil, "old version loaded into the editor")
	click(`button[value="review"]`, "review restore")
	must(waitJS(ctx, "!!document.querySelector('#review') && !!document.querySelector('.CodeMirror')", 10*time.Second), "review restore")
	click(`button[value="save"]`, "save restore")
	err = waitJS(ctx, "location.search === '?done=policy-saved' && "+cmJS+".getValue() === "+fmt.Sprintf("%q", first), 10*time.Second)
	check(err == nil, "restored version saved")

	// 9. Phase 3b: structured tabs. A group and a rule go into the draft
	// (suggestion buttons fill the lists), then one review saves both.
	click(`.policy-tabs a[href="/policy/groups"]`, "tab Groups")
	must(waitJS(ctx, "location.pathname === '/policy/groups' && !!document.querySelector('.head-actions a')", 10*time.Second), "groups tab")
	click(`.head-actions a`, "new group")
	err = waitJS(ctx, "!!document.querySelector('#f-name') && !!document.querySelector('.suggest button[data-value=\"anna@\"]')", 10*time.Second)
	check(err == nil, "new group form offers the server's users")
	must(chromedp.Run(ctx, chromedp.SetValue(`#f-name`, "family", chromedp.ByQuery)), "group name")
	click(`.suggest button[data-value="anna@"]`, "suggest anna@")
	click(`.suggest button[data-value="anna@"]`, "suggest anna@ again")
	check(eval[string](ctx, "document.querySelector('#f-list').value") == "anna@\n", "suggestion adds a line once: %q", eval[string](ctx, "document.querySelector('#f-list').value"))
	click(`.tab-form button[type="submit"]`, "add group")
	err = waitJS(ctx, "location.search === '?done=draft' && !!document.querySelector('.draft-bar') && document.querySelector('.draft-bar').textContent.includes('Added group group:family')", 10*time.Second)
	check(err == nil && eval[int](ctx, "window.__marker || 0") == 43, "group added to the draft, page not reloaded")
	_ = chromedp.Run(ctx, chromedp.FullScreenshot(&shot, 90))
	_ = os.WriteFile("/out/policy-groups.png", shot, 0o644)

	click(`.policy-tabs a[href="/policy/rules"]`, "tab Rules")
	must(waitJS(ctx, "location.pathname === '/policy/rules' && !!document.querySelector('.head-actions a')", 10*time.Second), "rules tab")
	click(`.head-actions a`, "new rule")
	must(waitJS(ctx, "!!document.querySelector('#f-src')", 10*time.Second), "rule form")
	click(`#f-src ~ .suggest button[data-value="group:family"]`, "suggest source")
	click(`#f-dst ~ .suggest button[data-value="tag:server:*"]`, "suggest destination")
	click(`.tab-form button[type="submit"]`, "add rule")
	err = waitJS(ctx, "location.search === '?done=draft' && document.querySelectorAll('tbody tr[id^=rule-]').length === 2 && document.querySelector('.draft-bar h2').textContent.includes('2 unsaved changes')", 10*time.Second)
	check(err == nil, "rule added: two rules, two unsaved changes")
	_ = chromedp.Run(ctx, chromedp.FullScreenshot(&shot, 90))
	_ = os.WriteFile("/out/policy-rules.png", shot, 0o644)

	click(`.draft-actions a[href="/policy?review=1"]`, "review draft")
	err = waitJS(ctx, "!!document.querySelector('#review') && !!document.querySelector('.CodeMirror') && !!document.querySelector('input[name=draft]')", 10*time.Second)
	check(err == nil, "draft opens as a review in the text editor")
	click(`button[value="save"]`, "save draft")
	err = waitJS(ctx, "location.search === '?done=policy-saved' && !document.querySelector('.draft-bar') && "+cmJS+".getValue().includes('\"group:family\": [\"anna@\"]') && "+cmJS+".getValue().startsWith('// family tailnet')", 10*time.Second)
	check(err == nil, "draft saved with the comments kept; draft gone")

	// 10. Phase 4: settings. German and dark mode, CodeMirror's dark
	// colours, the API key's expiry, the warning when leaving unsaved
	// edits; then back to following browser and system.
	click(`.app-nav a[href="/setup"]`, "nav Settings")
	err = waitJS(ctx, "location.pathname === '/setup' && !!document.querySelector('#language') && !!document.querySelector('#api-key')", 10*time.Second)
	check(err == nil, "settings page shows language, theme and the API key in use")
	check(strings.Contains(eval[string](ctx, "document.querySelector('#api-key').textContent"), "expires"), "API key expiry shown: %q", eval[string](ctx, "document.querySelector('#api-key').textContent.trim()"))
	must(chromedp.Run(ctx,
		chromedp.SetValue("#language", "de", chromedp.ByID),
		chromedp.SetValue("#theme", "dark", chromedp.ByID)), "choose German, dark")
	click(`.settings-form button[type="submit"]`, "save settings")
	err = waitJS(ctx, "document.documentElement.lang === 'de' && document.documentElement.getAttribute('data-bs-theme') === 'dark' && location.search === '?done=settings' && document.querySelector('h1').textContent === 'Einstellungen'", 10*time.Second)
	check(err == nil, "settings reload the page in German and dark")
	check(strings.Contains(eval[string](ctx, "document.querySelector('.alert-success').textContent"), "Einstellungen gespeichert"), "notice in German")
	dark := "(function(c){var m=c.match(/\\d+/g).map(Number);return m[0]+m[1]+m[2] < 200})(getComputedStyle(document.body).backgroundColor)"
	check(eval[bool](ctx, dark), "dark background: %s", eval[string](ctx, "getComputedStyle(document.body).backgroundColor"))
	must(chromedp.Run(ctx, chromedp.Evaluate("window.__marker = 44", nil)), "set marker")

	click(`.app-nav a[href="/machines"]`, "nav Geräte")
	err = waitJS(ctx, "location.pathname === '/machines' && document.querySelector('h1').textContent === 'Geräte' && !!document.querySelector('#state-expiring')", 10*time.Second)
	check(err == nil, "machine list in German, with the expiring filter")
	check(strings.Contains(eval[string](ctx, countsJS), "Geräte · "), "counts in German: %q", eval[string](ctx, countsJS))
	_ = chromedp.Run(ctx, chromedp.FullScreenshot(&shot, 90))
	_ = os.WriteFile("/out/machines-de-dark.png", shot, 0o644)

	click(`.app-nav a[href="/policy/rules"]`, "nav Richtlinie")
	must(waitJS(ctx, "location.pathname === '/policy/rules'", 10*time.Second), "rules tab (de)")
	click(`.policy-tabs a[href="/policy"]`, "tab Text (de)")
	err = waitJS(ctx, "location.pathname === '/policy' && !!document.querySelector('.CodeMirror .cm-string:not(.cm-property)')", 10*time.Second)
	check(err == nil && eval[int](ctx, "window.__marker || 0") == 44, "text editor opens boosted")
	// In JSON mode keys are "cm-string cm-property", values "cm-string".
	value, key := "getComputedStyle(document.querySelector('.cm-string:not(.cm-property)')).color", "getComputedStyle(document.querySelector('.cm-property')).color"
	check(eval[string](ctx, value) == "rgb(165, 214, 255)" && eval[string](ctx, key) == "rgb(126, 231, 135)", "CodeMirror uses the dark colours: values %s, keys %s", eval[string](ctx, value), eval[string](ctx, key))
	check(eval[string](ctx, "getComputedStyle(document.querySelector('.CodeMirror')).backgroundColor") == eval[string](ctx, "getComputedStyle(document.querySelector('.panel')).backgroundColor"), "editor background follows the theme")
	_ = chromedp.Run(ctx, chromedp.FullScreenshot(&shot, 90))
	_ = os.WriteFile("/out/policy-de-dark.png", shot, 0o644)

	saved := eval[string](ctx, cmJS+".getValue()")
	edited := strings.Replace(saved, "family tailnet", "not saved", 1)
	setPolicy(edited)
	dialogsBefore := len(dialogs)
	click(`.app-nav a[href="/machines"]`, "leave with unsaved edits")
	time.Sleep(1500 * time.Millisecond)
	check(len(dialogs) == dialogsBefore+1 && strings.Contains(dialogs[len(dialogs)-1], "ungespeicherte"), "leaving unsaved edits asks first (in German): %q", dialogs[dialogsBefore:])
	check(eval[string](ctx, "location.pathname") == "/policy" && eval[string](ctx, cmJS+".getValue()") == edited, "declining keeps the page and the edits")
	click(`.editor-actions a[href="/policy"]`, "undo text edits")
	err = waitJS(ctx, "!!document.querySelector('.CodeMirror') && "+cmJS+".getValue() === "+fmt.Sprintf("%q", saved), 10*time.Second)
	check(err == nil && len(dialogs) == dialogsBefore+1, "undo inside the editor does not ask and restores the saved text")

	click(`.app-nav a[href="/setup"]`, "nav Einstellungen")
	must(waitJS(ctx, "!!document.querySelector('#language')", 10*time.Second), "settings (de)")
	must(chromedp.Run(ctx,
		chromedp.SetValue("#language", "", chromedp.ByID),
		chromedp.SetValue("#theme", "", chromedp.ByID)), "choose automatic")
	click(`.settings-form button[type="submit"]`, "save automatic")
	err = waitJS(ctx, "document.documentElement.lang === 'en' && document.documentElement.hasAttribute('data-theme-auto') && document.querySelector('h1').textContent === 'Settings'", 10*time.Second)
	check(err == nil, "automatic language follows the browser (English) and the theme the system: %s", eval[string](ctx, "document.documentElement.getAttribute('data-bs-theme')"))

	// 10b. headscale goes away and comes back: changes are locked and
	// unlocked without a reload, and typed text survives.
	headscale := func(what string) {
		file := "/out/hs-" + what
		must(os.WriteFile(file, nil, 0o644), what+" headscale")
		for i := 0; i < 300; i++ {
			if _, err := os.Stat(file); os.IsNotExist(err) {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		must(fmt.Errorf("no answer"), what+" headscale")
	}
	const (
		bannerJS = "!!document.querySelector('#conn-banner') && !document.querySelector('#conn-banner').hidden"
		reviewJS = `document.querySelector('.editor-actions button[value="review"]')`
	)
	click(`.app-nav a[href="/policy/rules"]`, "nav Policy")
	must(waitJS(ctx, `!!document.querySelector('.policy-tabs a[href="/policy"]')`, 10*time.Second), "policy tabs")
	click(`.policy-tabs a[href="/policy"]`, "Text tab")
	must(waitJS(ctx, "location.pathname === '/policy' && !!document.querySelector('.CodeMirror') && !"+reviewJS+".disabled", 10*time.Second), "policy text")
	offline := eval[string](ctx, cmJS+".getValue()") + "// typed while headscale went away\n"
	setPolicy(offline)
	must(chromedp.Run(ctx, chromedp.Evaluate("window.__marker = 44", nil)), "set marker")
	headscale("stop")
	must(chromedp.Run(ctx, chromedp.Evaluate("(function(){var b="+reviewJS+"; b.disabled=false; b.form.requestSubmit(b)})()", nil)), "review without headscale")
	err = waitJS(ctx, "document.querySelector('#action-error').textContent !== ''", 20*time.Second)
	check(err == nil && eval[string](ctx, cmJS+".getValue()") == offline, "a failed review shows the error and keeps the text: %q", eval[string](ctx, "document.querySelector('#action-error').textContent"))
	err = waitJS(ctx, bannerJS+" && "+reviewJS+".disabled && "+cmJS+".getOption('readOnly') === true", 30*time.Second)
	check(err == nil, "connection lost: banner, buttons and editor locked")
	_ = chromedp.Run(ctx, chromedp.FullScreenshot(&shot, 90))
	_ = os.WriteFile("/out/locked.png", shot, 0o644)
	headscale("start")
	err = waitJS(ctx, "!("+bannerJS+") && !"+reviewJS+".disabled && "+cmJS+".getOption('readOnly') === false && !document.querySelector('[data-conn-locked]')", 40*time.Second)
	check(err == nil && eval[int](ctx, "window.__marker || 0") == 44 && eval[string](ctx, cmJS+".getValue()") == offline, "connection back: unlocked without a reload, text kept")
	click(`.editor-actions a[href="/policy"]`, "undo text edits")
	must(waitJS(ctx, "!!document.querySelector('.CodeMirror') && "+cmJS+".getValue() !== "+fmt.Sprintf("%q", offline), 10*time.Second), "undone")

	headscale("stop")
	click(`.app-nav a[href="/users"]`, "nav Users without headscale")
	err = waitJS(ctx, "location.pathname === '/users' && "+bannerJS+" && document.querySelector('.create-user button').disabled && document.querySelector('#new-name').disabled", 40*time.Second)
	check(err == nil, "page opened without a connection is locked")
	headscale("start")
	err = waitJS(ctx, "!!document.querySelector('#user-1') && !document.querySelector('.create-user button').disabled", 40*time.Second)
	check(err == nil, "it loads its data and unlocks when the connection is back")

	// 11. A second browser profile without the cookie is refused.
	ctx2, cancel2 := chromedp.NewContext(ctx, chromedp.WithNewBrowserContext())
	defer cancel2()
	var body string
	must(chromedp.Run(ctx2, chromedp.Navigate("http://127.0.0.1:47800/machines"), chromedp.Text("main", &body, chromedp.ByQuery)), "open without cookie")
	check(strings.Contains(body, "Not signed in"), "no cookie → Not signed in")
	var body2 string
	must(chromedp.Run(ctx2, chromedp.Navigate(strings.TrimSpace(string(launch))), chromedp.Text("main", &body2, chromedp.ByQuery)), "reuse launch link")
	check(strings.Contains(body2, "already used"), "launch link works only once")

	// 12. Server mode (NAS container) on port 47801: login page, setup link,
	// password, sign out, login.
	setupURL, err := os.ReadFile("/out/setup.url")
	must(err, "read setup URL")
	ctx3, cancel3 := chromedp.NewContext(ctx, chromedp.WithNewBrowserContext())
	defer cancel3()
	must(chromedp.Run(ctx3, chromedp.Navigate("http://127.0.0.1:47801/machines")), "server mode: open")
	err = waitJS(ctx3, "location.pathname === '/login' && document.body.innerText.includes('No password is set yet') && !document.querySelector('.app-nav')", 10*time.Second)
	check(err == nil, "server mode: signed out → login page without navigation, asks for the setup link")
	check(eval[bool](ctx3, "document.body.innerText.includes('not encrypted')"), "server mode: plain-HTTP warning shown")
	must(chromedp.Run(ctx3, chromedp.Navigate(strings.TrimSpace(string(setupURL))), waitVisible("#new", chromedp.ByID)), "server mode: setup link")
	must(chromedp.Run(ctx3,
		chromedp.SetValue("#new", "browser check password", chromedp.ByID),
		chromedp.SetValue("#repeat", "browser check password", chromedp.ByID),
		chromedp.Click("button[type=submit]", chromedp.ByQuery)), "server mode: set password")
	err = waitJS(ctx3, "location.pathname === '/machines' && !!document.querySelector('#node-1') && !!document.querySelector('.logout-form')", 15*time.Second)
	check(err == nil, "server mode: password set → machine list (server from HSADMIN_SERVER, key from HSADMIN_API_KEY), with sign-out")
	must(chromedp.Run(ctx3, chromedp.Click(".logout-form button", chromedp.ByQuery)), "server mode: sign out")
	err = waitJS(ctx3, "location.pathname === '/login' && !!document.querySelector('#password')", 10*time.Second)
	check(err == nil, "server mode: sign out → login form")
	must(chromedp.Run(ctx3,
		chromedp.SetValue("#password", "wrong password", chromedp.ByID),
		chromedp.Click("button[type=submit]", chromedp.ByQuery)), "server mode: wrong password")
	check(waitJS(ctx3, "document.body.innerText.includes('Wrong password')", 10*time.Second) == nil, "server mode: wrong password refused")
	must(chromedp.Run(ctx3,
		chromedp.SetValue("#password", "browser check password", chromedp.ByID),
		chromedp.Click("button[type=submit]", chromedp.ByQuery)), "server mode: login")
	err = waitJS(ctx3, "location.pathname === '/machines' && !!document.querySelector('#node-1')", 15*time.Second)
	check(err == nil, "server mode: login → machine list")
	var reuse string
	must(chromedp.Run(ctx3, chromedp.Navigate(strings.TrimSpace(string(setupURL))), chromedp.Text("main", &reuse, chromedp.ByQuery)), "server mode: reuse setup link")
	check(strings.Contains(reuse, "already used"), "server mode: setup link works only once")

	// Prove the detector works: an inline style must be reported as a CSP violation.
	before := len(problems)
	must(chromedp.Run(ctx, chromedp.Evaluate(`document.querySelector('main').insertAdjacentHTML('beforeend', '<div style="color:red">x</div>')`, nil)), "inject inline style")
	_ = waitJS(ctx, "true", 1500*time.Millisecond)
	time.Sleep(time.Second)
	check(len(problems) > before, "CSP blocks an injected inline style and the check sees it (%d report)", len(problems)-before)
	for _, p := range problems[before:] {
		fmt.Println("      expected:", p)
	}
	problems = problems[:before]

	if len(problems) == 0 {
		check(true, "no console errors, exceptions or CSP violations")
	}
	for _, p := range problems {
		check(false, "browser reported %s", p)
	}
	if failed {
		os.Exit(1)
	}
}
