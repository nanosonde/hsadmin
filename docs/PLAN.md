# hsadmin: plan and decisions

Status: phase 1 started 2026-12-04; phase 2 done the same day; phases 3a,
3b and 4 done 2026-12-05; server mode for NAS containers (phase 6)
2026-12-07. This file records what was decided and why,
so work can continue without the original conversation.

## Goal

An **admin tool for headscale** for a homelab or family setup, in two forms
from one binary:

- **Desktop** (`-mode desktop`, the default): a single file; Windows is the
  main target, macOS and Linux are also built. No Docker at runtime.
- **NAS container** (`-mode server`, the image `ghcr.io/nanosonde/hsadmin`):
  for Docker on a NAS, the user's being **Unraid**. Reached over the LAN
  with a password.

It makes **ACL editing easy through the API**, shows **live status**, and
needs **no Node.js** (not even at build time).

It talks to a headscale server, usually the companion project
[headscale-os](https://github.com/nanosonde/headscale-os) (formerly called
immuowrt), an immutable OpenWrt-based headscale appliance.

## Why build our own (evaluated 2026-12-04)

- **headscale-admin** (GoodiesHQ, GPL-3.0): barely maintained, with no
  headscale 0.29 support (PR #103 open since 2026-07). Built for 0.28.
- **Headplane** (MIT): alive and good, but a Node.js server app (React Router
  SSR + SQLite), officially Docker or Linux only.
- **MunMunMiao/headscale-ui**: static and targets 0.29, but has **no license**,
  so it can't be used or redistributed.
- The NetBird alternative was dropped: the user stays on headscale.

## Scope of v1

- **Machines:** list, search, rename, tags, expire, delete, approve routes and
  exit nodes, register pending devices.
- **Users:** create, rename, delete, see group membership.
- **Pre-auth keys:** create (reusable or ephemeral, tags, expiry), list,
  expire, plus a ready-made `tailscale up` command.
- **ACL editor:** structured tabs (Groups, Tag owners, Hosts, Rules/grants,
  SSH, Auto-approvers) and a raw HuJSON editor. Saving goes through headscale's
  policy check, a diff, an optimistic lock, then the history.
- **Live view:** online/offline, last seen, pending devices, upcoming key
  expiry.
- **Languages and modes:** German first, plus English; light and dark mode.

**Not in v1:** OIDC, editing headscale's DNS or config, browser SSH, agents,
iPhone, several user accounts in server mode, and anything running on the
appliance.

## Architecture

```
desktop:  Browser ──http://127.0.0.1:47800──▶ hsadmin (Go, one binary) ──HTTPS + API key──▶ headscale /api/v1
                    htmx pages + SSE              templates, policy logic,
                                                  key in the OS keyring
server:   Browser ──http(s)://nas:47800───────▶ hsadmin in a scratch image  ──HTTPS + API key──▶ headscale /api/v1
          (LAN, or via a reverse proxy)          password sign-in, key from
                                                 HSADMIN_API_KEY, state in /config
```

The architecture is modelled on brutella/hkknx, a closed-source Go app; only
the ideas are reused, none of its code:

- Go, `CGO_ENABLED=0`, `-trimpath`, one static binary per platform.
- `html/template` layouts and partials embedded with `go:embed`. The router is
  Go 1.22+ `net/http` patterns (chi was planned; stdlib is enough so far).
- **htmx 2** for interactivity:
  - `hx-boost` for navigation;
  - `hx-trigger="load, every Ns"` for polling;
  - the **SSE extension** for live push;
  - `hx-swap-oob` to update several fragments at once.
- **Bootstrap 5.3** with `data-bs-theme` dark mode, and Bootstrap Icons.
- **CodeMirror 5** (prebuilt files, no bundler) for the raw editor. Rules
  are reordered with ↑/↓ buttons (plain forms) instead of Sortable.js.
- **`tailscale/hujson`** (BSD-3) parses the policy for the structured tabs;
  `internal/policy` edits its syntax tree so comments and layout survive.
- German and English through a small catalog of our own (`internal/i18n`),
  not go-i18n: the English text is the key (gettext style), German and
  English share the plural rule, a Go map literal refuses duplicate keys,
  and one test finds every message in code and templates (see phase 4).
- Frontend files are **vendored and pinned**. `scripts/vendor.sh` downloads
  them from the npm registry, checks the sha512 integrity value, and records
  sha256 sums in `web/static/vendor/SHA256SUMS`.
- **Local state as plain files, not bbolt:**
  - `config.json`;
  - `policy-history/<UTC>_<hash>.hujson` plus a `.json` with metadata;
  - files are written atomically, and the newest 200 versions are kept;
  - SQLite (`modernc`) only if real queries are ever needed.

## Security model

The API key is full admin over the VPN, because headscale keys have no scopes.

### Desktop mode

1. Listen on loopback only. Anything else is refused.
2. One-time launch token in the URL, which becomes a session cookie
   (HttpOnly, SameSite=Strict).
3. `Host` and `Origin` checks and `Sec-Fetch-Site` checks against DNS
   rebinding and CSRF.
4. A second start of the exe reads `instance.json` (0600, containing a control
   secret), asks the running instance for a fresh one-time token and opens the
   browser.
5. The API key lives in the OS keyring (`zalando/go-keyring`) and never
   reaches the browser. `HSADMIN_API_KEY` is a read-only override for
   headless use and tests. Fallback planned: a password-encrypted file.
6. Warn when the API key expires soon; suggest keys of 90 days or less.
7. TLS is verified against the system trust store, with no "insecure" option.
   Plain http only for loopback servers (SSH tunnel).
8. No auto-update, at most a notice. Releases ship `SHA256SUMS`.
9. Strict CSP: no inline scripts or styles, no `unsafe-eval`. htmx is
   configured with `allowEval:false` and `includeIndicatorStyles:false`.

### Server mode (NAS container)

Decided with the user on 2026-12-07 (password, key from env, optional TLS):

1. Listens on any address (default `0.0.0.0:47800`). There is no launcher,
   `instance.json` or `/__hsa/launch`.
2. **Password sign-in.** The first password is set through a one-time link
   (`/setup-password?t=…`) that only the log shows, i.e. only who can read
   `docker logs`. It is single use, and every start without a password makes
   a new one. The login page also makes one (and logs it) if the password
   was reset while running. The password needs at least 12 characters and
   is hashed with argon2id (`golang.org/x/crypto`, m=64 MiB, t=3, p=2, PHC
   string) into `config.json`.
3. **Rate limit** (`internal/auth`): 5 failures per client within 15 min
   lock that client until 15 min after its first failure; 50 in total lock
   every login likewise. The client is the peer IP, or behind a trusted
   proxy the rightmost `X-Forwarded-For` entry that is not a trusted proxy.
4. **Sessions** in `sessions.json` (0600), stored as SHA-256 of the ID only.
   They expire 30 days after last use (last use is written at most hourly)
   and survive restarts. Changing the password ends every other session.
   `hsadmin reset-password` (in the container: `docker exec hsadmin
   /hsadmin reset-password`) clears the hash and the sessions file; a
   restart then prints a new link.
5. **Host:** any `Host` is accepted unless `HSADMIN_ALLOWED_HOSTS` lists
   names (any port). A DNS-rebinding site never gets our cookie (it is
   bound to the real host name), and its password guesses are
   rate-limited. `/__hsa/ping` answers on any host for the health check.
6. **CSRF:** `Origin` of unsafe requests must equal `scheme://host`, where
   the scheme is https with direct TLS or a trusted proxy's
   `X-Forwarded-Proto: https`, and the host comes from a trusted proxy's
   `X-Forwarded-Host` if set. `Sec-Fetch-Site` same-site/cross-site is
   refused as on the desktop.
7. **TLS:** plain HTTP by default, and the login page warns about it.
   `HSADMIN_TLS_CERT`/`_KEY` serve HTTPS directly (TLS 1.2+);
   `HSADMIN_TRUSTED_PROXIES` (IPs/CIDRs) makes a reverse proxy's headers
   count. The cookie is `Secure` whenever the scheme is https, with
   `Max-Age` 30 days.
8. **API key** only from `HSADMIN_API_KEY_FILE` (wins; Docker secrets) or
   `HSADMIN_API_KEY`, read at start. The setup page shows no key field;
   without a key it explains the variable. `HSADMIN_SERVER` (both modes)
   fixes the headscale address, so setup cannot change it.
9. Image: `FROM scratch`, the binary, the CA bundle of the pinned Go
   alpine image, embedded tzdata (`-tags timetzdata`; set `TZ`), user
   99:100 (Unraid's nobody:users), `/config` owned by it, `HEALTHCHECK
   /hsadmin healthcheck` (GETs `/__hsa/ping` on 127.0.0.1; with TLS it
   verifies the server against the configured certificate file, whose
   certificates are the only trust anchors, and expects the leaf's first
   name, since the certificate names the NAS, not 127.0.0.1. An expired
   certificate makes the container unhealthy).

## headscale API facts (measured against the official v0.29.8 binary)

- `/health` → `{"status":"pass"}`; `/version` → `{"version":"v0.29.8","commit":…}`.
  Neither needs auth.
- REST endpoints:
  - `GET /api/v1/node` → `{"nodes":[…]}`;
  - `GET /api/v1/user` → `{"users":[…]}`;
  - `GET /api/v1/apikey` → `{"apiKeys":[…]}`;
  - all use `Authorization: Bearer <key>`.
- **Every request with an API key costs about 44 ms** (i9-13900H, 2026-12-20;
  `/health` without a key: about 1 ms): headscale checks the key with a slow
  hash each time. Much more on a NAS or a Pi. So a click on a link
  (htmx-boosted GET) to a page that asks headscale gets the page's skeleton
  at once (`internal/server/deferred.go`): its own template, rendered from
  what hsadmin has (`pageData.Loading`), with placeholders
  (`partials/loading.html`) where headscale's data goes. The skeleton is
  inert and then loads the page and swaps in its `<main>`.
  Caching users, keys and the policy in the poller was tried and dropped:
  data up to 30 s old, and the extra requests after each change ran into
  headscale 0.30's rate limit.
- **IDs are JSON strings** ("1").
- A node's `expiry` of `0001-01-01T00:00:00Z` means "never"; `lastSeen` may be
  `null`.
- Node fields include: `online`, `tags`, `approvedRoutes`, `availableRoutes`,
  `subnetRoutes`, `givenName`, `registerMethod`. There is no OS or client
  version in v1.
- **API key format:** `hskey-api-<prefix>-<secret>`. The list shows
  `hskey-api-<prefix>-***`, so match by prefix to find our key's expiry.
- **Policy endpoints** (measured on 0.29.8 in phase 3a):
  - `GET /api/v1/policy` → `{"policy":"<text>","updatedAt":…}`. In database
    mode with no policy yet: **500** "acl policy not found". In **file
    mode**: 200 with the file's text and `"updatedAt": null`.
  - `POST /api/v1/policy/check {"policy":…}` → `{}` or **400** (code 3)
    with the parser's message, e.g. `parsing policy: parsing HuJSON:
    hujson: line 5, column 1: …`, `group not defined in policy`,
    `src=tag not found`, `unknown field`. It does not check that users
    exist (`nobody@` passes), and an empty text passes.
  - `PUT /api/v1/policy {"policy":…}` stores the text **verbatim** (comments,
    trailing commas, whitespace) and returns it with a new `updatedAt`,
    **even for unchanged text**. Refusals are 500 `setting policy: parsing
    policy: …`; file mode answers 500 "update is disabled for modes other
    than 'database'". An empty text is accepted. Removing the tagOwner of a
    tag that machines still carry is accepted.
  - Requests over 4 MiB: 429 (gRPC message size).
  - There is no compare-and-set: optimistic locking is client-side only.
- **Policy format** (measured with `policy/check` on 0.29.8 in phase 3b):
  - Top-level keys accepted: `groups`, `tagOwners`, `hosts`, `acls`, `ssh`,
    `autoApprovers`, `grants`, `nodeAttrs` (but e.g. `funnel` is "not yet
    supported"), `tests` (evaluated: a failing test refuses the policy),
    `sshTests`. Unknown keys (`derpMap`, `postures`, `ipsets`, `foo`) and
    duplicate keys are refused.
  - Users are `name@` or the e-mail-like name (`bob@example.com`); a bare
    `anna` is read as an undefined host. Users are not checked to exist.
  - Groups must start with `group:` and may be empty; groups in groups are
    refused ("group members cannot be recursive").
  - Tag owners and auto-approvers take users, groups and tags; autogroups
    are refused ("invalid owner format", "invalid auto approver format").
  - ACL `action` must be `accept`; `proto` takes names and numbers; `dst`
    needs `:ports` (`*`, lists, ranges); `src` must not have ports; hosts may
    be a bare IP or a prefix. Autogroups in sources: `member`, `tagged`
    (and `danger-all`); `self` and `internet` work in destinations.
  - Grants (measured 2026-12-21): `dst` without ports; `ip` takes `*`,
    ports, lists, ranges, each also after a lowercase protocol name or
    number (`tcp:443`, `icmp:*`; not bare `icmp`); `ip` or `app` is
    required; `app` names under `tailscale.com` are refused except known
    ones (`cap/drive`, `cap/relay`); `via` takes defined tags only;
    `autogroup:self` needs users, groups or `member` as source;
    `srcPosture` is refused.
  - `nodeAttrs`: `target` takes `*`, users, groups, tags, hosts, addresses,
    `autogroup:member` and `tagged`; nearly any `attr` text is accepted,
    unchecked (`funnel` is refused); `app` and `ipPool` are refused.
  - `tests`: one `src`; `proto` empty (passes if TCP or UDP does), `tcp`,
    `udp` or `sctp`; `accept`/`deny` need one port each and one address, no
    network and no `autogroup:self` or `internet`. Users, groups and tags
    must have a machine, else the policy is refused. A destination allowed
    only by a grant with `via` counts as denied.
  - SSH `dst` may be users, groups, tags or `autogroup:self`, but not a
    host ("invalid dst"); `check` takes `checkPeriod`.
- **Pending registrations are not listed** by the v1 API (checked against
  the swagger at `/swagger/v1/openapiv2.json` in phase 2). A device waiting
  after `tailscale up` shows a link `…/register/hskey-authreq-…`; the user
  pastes it and `POST /api/v1/auth/register {"user":<name>,"authId":…}`
  registers it. A stale ID answers 500 "node not found in registration
  cache". `auth/approve` and `auth/reject` exist but `reject` did not stop
  a later `register`, so the UI doesn't use them. No pending banner is
  possible on 0.29.
- **Write endpoints** (measured on 0.29.8 in phase 2):
  - most refusals are **HTTP 500** (gRPC code 2) with a readable `message`;
    tag refusals are 400, a missing node on delete 404;
  - users: only create, rename and delete exist (no `UpdateUser` RPC).
    `displayName`, `email` and `pictureUrl` are set only by `CreateUser`
    (or OIDC); `/api/v1/user/{id}` takes only `DELETE`;
  - `POST /node/{id}/rename/{name}`: name must be a DNS label (≤ 63);
    a `/` in the name (even `%2F`) gives 404;
  - `POST /node/{id}/tags {"tags":[…]}`: needs `tagOwners` in the policy
    ("requested tags … are invalid or not permitted"). A tagged node loses
    its user (SetTags answers `"user":null`, `GET /node` lists it with the
    pseudo user `tagged-devices`, ID 2147455555, which `GET /user` does not
    list) and can never drop all tags again; an empty list is refused for
    untagged nodes too. After `tag:` a tag must start with a letter (the
    policy refuses others), and SetTags refuses capital letters and spaces,
    which the policy accepts; dots, `/`, `:`, non-ASCII letters and 90
    characters pass. Every tag in the list needs an owner, also those the
    node already carries;
  - `POST /node/{id}/approve_routes {"routes":[…]}` replaces the list and
    accepts any valid prefix, announced or not. `availableRoutes` comes from
    the client, so a node made by `debug create-node -r` has none after
    registering;
  - `POST /node/{id}/expire`: no query = now; `?expiry=<RFC3339>`;
    `?disableExpiry=true` sets `expiry` to `null`;
  - `DELETE /user/{id}` refuses while the user owns nodes ("user not
    empty"); duplicate names give a UNIQUE-constraint 500. Names with spaces
    are accepted;
  - `POST /preauthkey {"user":"<id>",…}`: `user` omitted = tagged-only key;
    tags are not checked at creation; an omitted `expiration` is stored as
    `0001-01-01` (never). The full key is returned only here; lists show
    `hskey-auth-<prefix>-***`. `DELETE /preauthkey?id=` answers 200 even for
    unknown IDs.
- **Test fixtures:**
  - `headscale debug create-node --name X --user U --key hskey-authreq-<24 alnum chars> [-r CIDR]`
    creates a pending node;
  - `headscale auth register --auth-id <same> --user U` registers it;
  - the auth ID must be exactly 38 characters.
- headscale won't start without at least one DERP region. For tests, use a
  dummy `derp.paths` file (see `test/integration`).
- **headscale 0.30 removes gRPC.** `/api/v1` stays, frozen and deprecated,
  until 0.33; headscale's own API is now `/api/headscale/v0`. The branch
  `headscale-0.30` moves hsadmin to v0 (phase 5, see below); `main` stays on
  0.29.

## The appliance (headscale-os): done

Checked 2026-12-05 against headscale-os's first commit (`7c14ac4`):

1. `policy.mode: database` is the default. Before headscale starts, a new
   data disk gets `policy.hujson` from the disk or an allow-all default, so
   the API never answers "acl policy not found"; the comments are restored
   over the local socket once headscale runs.
   `headscale-os-policy-to-db` moves a file-mode disk into the database.
2. headscale is pinned to 0.29.x (`HEADSCALE_SERIES`).
3. The REST API answers on tcp/443 with a Let's Encrypt certificate.
4. Still to do when moving to 0.30: remove `grpc_listen_addr` and
   `grpc_allow_insecure` from its config template.

## Phases

| Phase | Content |
|---|---|
| **1** (done, see open points) | Skeleton: launcher (loopback, token, browser, single instance), first-run setup (URL + key into keyring), 0.29 client, layout, **machine list with live status (SSE)**, Docker-based build, CI cross-builds, integration tests against real headscale 0.29.8 |
| **2** (done) | Actions on machines, users, pre-auth keys and routes; pending-device approval |
| **3a** (done) | Raw ACL editor: check, diff, optimistic lock, save, history, rollback |
| **3b** (done) | Structured ACL tabs with suggestions; comment-preserving edits via `tailscale/hujson` |
| **4** (done, see open points) | German and English, dark mode, polish, key-expiry warnings, release workflow, docs |
| **5** (prepared on branch `headscale-0.30`, see below) | headscale 0.30: client for `/api/headscale/v0`, version detection |
| **6** (done, see below) | Rename to hsadmin; server mode for NAS containers (password sign-in, env key, TLS/proxy), container image on ghcr.io, Unraid template |

## Phase 1: status (2026-12-04, second session)

**Done and committed:**
- `go.mod` (Go 1.27) and `scripts/go.sh` (pinned container, caches in
  `~/.cache/hsadmin-go`, `GO_NETWORK=none` for offline runs);
- `internal/live`: poller (nodes while a page is open, API keys hourly,
  version check once per source; idle without SSE subscribers),
  per-node hash without `lastSeen`, change marks for the row flash,
  generation counter, buffered subscriber channels;
- `internal/server`: routes `/auth`, `/`, `/setup`, `/machines`,
  `/machines/rows`, `/events`, `/static/`, `/__hsa/ping`, `/__hsa/launch`;
  security middleware, setup
  flow, machine list with filter and out-of-band counts, SSE (`status`,
  `machines`, re-sent every 30 s);
- `internal/launcher`: `instance.json`, second-start handoff, browser
  opening, "press Enter" on Windows errors;
- `cmd/hsadmin` with `-listen`, `-config-dir`, `-no-browser`, `-poll`,
  `-version`;
- templates and `app.css` after the mockup's Machines screen (only the
  Machines and Connection pages exist so far);
- unit tests for every package except `config`, `atomicfile` and `secret`;
- `test/integration` against the real headscale 0.29.8 (`scripts/integration.sh`,
  container with `--network none`; the minimal headscale config incl. the
  dummy DERP map lives in the test);
- `Dockerfile` + `scripts/build.sh` + `scripts/release-build.sh` (gofmt, vet,
  tests, six targets, `SHA256SUMS`, `THIRD_PARTY_LICENSES.txt`);
- `.github/workflows/ci.yml`; README, CHANGELOG, LICENSE.

**Notes from this session:**
- htmx swaps the rows into `<tbody>`; the counts travel as
  `<template><span id="counts" hx-swap-oob="true">`, because a bare
  non-table element next to `<tr>` is dropped by the HTML parser.
- htmx does not swap 4xx answers, so setup errors are rendered with 200.
- The headscale CLI lists a node with zero expiry as "expired: yes"; the API
  value `0001-01-01` is still treated as "never" (as measured).
- Session cookies are not port-specific; `Sec-Fetch-Site: same-site`
  (another localhost port) is refused for that reason.

**Browser check** (`scripts/browser-check.sh`, module `test/browser`):
headless Chrome (`chromedp/headless-shell`, pinned) shares the network
namespace of an offline container running headscale and the built
hsadmin, so it reaches the UI on 127.0.0.1:47800. 27 checks pass:
setup errors and redirect, SSE live update of a node added on the server
(~4 s), row flash, out-of-band counts, search and filters, hx-boost
navigation, SSE reconnect, no key in the page, session and one-time link,
and no CSP violations (the check proves it detects one). The driver pins
chromedp v0.11.2 (v0.24 changed the API); its stderr warnings about unknown
`IPAddressSpace` values come from the newer Chrome and are harmless.

**Repository:** github.com/nanosonde/hsadmin **uses SHA-1**; local clones
must be SHA-1 (the default).

**Release process** (same as headscale-os): manual workflow `release.yml`
(inputs `headscale_version`, `browser_check`, `publish_release`,
`prerelease`); tag `hsadmin-<YYYYMMDD>-<sha7>` created by `gh release
create --target`. Releases are pre-releases by default: the user wants no
semver release yet (old releases were deleted on 2026-12-19 for a fresh
start). The input also sets the build's `CHANNEL` (`internal/buildinfo`):
the UI shows a release's version, but a pre-release's commit. Turning a
pre-release into a release on GitHub does not change its binaries, so make
releases with the workflow and `prerelease` off. A full release takes its
version from the tag `v1.2.3` on the commit (`scripts/release-version.sh`;
no tag, no release), and its notes compare with the previous `v*` release.
The release's
notes = component table + `scripts/release-notes.sh` (commits since the
previous `hsadmin-*` tag, grouped feat/fix/other, plus headscale
series and Go version changes read from the previous release's
`build-info.env`). The supported series lives in
`headscale.SupportedSeries`; `release-build.sh` reads it from that line.

**Open in phase 1:**
1. Manual look on Windows (Edge) and macOS (Safari); Chrome is covered.
2. Bootstrap Icons are not vendored yet (no icons used so far).
3. Dropped: a password-encrypted fallback when no OS keyring exists. Server
   mode takes the key from the environment, and so can headless Linux.

## Phase 2: status (2026-12-04, third session)

**Done:**
- `internal/headscale/actions.go`: node get/rename/tags/routes/expire/
  delete, register by auth ID, user create/rename/delete, pre-auth key
  list/create/expire/delete. IDs must be numeric and path elements may not
  contain `/ ? #`, so nothing can escape the API path.
- Server: one POST endpoint per page (`/machines/{id}`, `/users`,
  `/users/{id}`, `/keys`, `/machines/register`) with an `op` field. Success
  → 303 to the page with `?done=<code>` (fixed notice texts, nothing from
  the URL is echoed); failure → the page again with 200 and the error, the
  typed values kept and the field marked. Because htmx pushes the request
  path of a boosted POST, posting to the page's own URL keeps the history
  valid (checked in Chrome). After a change the poller polls at once
  (`Poll` is now serialized), so the next page shows it.
- headscale messages are mapped to advice in `explain` (server/actions.go).
- Machine page with a live overview (`sse:machines`), Users, user page,
  Pre-auth keys (new key shown once with copy button and `tailscale up`
  command; `web/static/js/app.js` is the first own script), Add device.
- Dangerous actions need a typed name (delete machine/user) or a ticked box
  (expire now); no JavaScript dialogs.
- Tests: server unit tests against a recording fake; integration test
  `TestActionsAgainstHeadscale` runs every action through the handlers
  against headscale 0.29.8; the browser check (now 42 checks) covers rename,
  error re-render and history, SSE overview, registering a pending device by
  link, delete, user and key creation, copy button, key expiry.

**Moved on:**
- "See group membership" on the user page needs the parsed policy: done in
  phase 3b.
- The tags field is free text; suggestions from `tagOwners`: done in
  phase 3b.
- Adding routes the device does not announce is not offered (headscale
  would accept them).

## Phase 3a: status (2026-12-05, fourth session)

**Done:**
- `internal/headscale/policy.go`: `Policy` (500 "acl policy not found" →
  `ErrNoPolicy`; `FileMode()` = `updatedAt` null), `CheckPolicy`,
  `SetPolicy`; `MaxPolicySize` 1 MiB.
- `internal/textdiff`: own Myers line diff (prefix/suffix trimmed, at most
  1000 edits searched, beyond that the middle is shown as replaced) and
  unified-style hunks with 3 context lines. Checked against an LCS
  reference on random inputs.
- `internal/policyhistory`: `<config>/policy-history/<UTC ms>_<sha12>.hujson`
  plus `.json` metadata (server, kind `saved`/`found`, time, headscale's
  `updatedAt`, SHA-256, size, lines, `restoredFrom`), 0600, atomic, newest
  200 kept (across servers; lists are filtered by server). IDs are checked
  by pattern, and a text whose hash does not match is refused.
- Server: `GET/POST /policy` (ops `check`, `review`, `save`),
  `GET /policy/history`, `GET /policy/history/{id}`, `/policy?restore=<id>`.
  Save flow: textarea CRLF → LF; empty and > 1 MiB refused; the lock token
  (hash of `updatedAt` + text, `none` without a policy) must match the
  server's current one, else the review is shown again against the new
  version (`Conflict`); the `reviewed` hash must equal the hash of the text
  sent, else review again; unchanged text → "nothing". Before the PUT the
  server's version is added to the history as `found` if the newest entry
  differs (abort if that fails); after it the new text as `saved`. Saves
  are serialized by a mutex.
- Editor: CodeMirror 5.65.21 (`lib`, `mode/javascript` in json mode,
  `addon/edit/matchbrackets`) vendored, loaded on every page; `app.js`
  upgrades `textarea[data-editor=hujson]` via `htmx.onLoad` and copies
  every change back into the textarea. Without JavaScript the textarea
  works. `data-error-line` (from "line N, column M") marks the line.
- **htmx and the CSP:** before a swap htmx clones the page for its history
  cache, even with `historyCacheSize: 0`; cloning copies the style
  attributes CodeMirror set through the CSSOM, and Chrome reports them as
  inline-style violations. `app.js` turns the editors back into textareas
  and drops `style` attributes on `htmx:beforeHistorySave`.
- htmx 2 sends the clicked submit button's `name=op value=…`, so one form
  has Check / Review / Save buttons.
- Tests: server unit tests against a stateful fake of the policy endpoints
  (first save, CRLF, unreviewed save, conflict, restore, foreign and
  malformed IDs, file mode, escaping); `TestPolicyAgainstHeadscale` runs the
  flow against headscale 0.29.8 with a conflicting change made by the CLI;
  the browser check (now 59 checks) covers CodeMirror under the CSP, error
  line marking, check/review/save, edit-after-review, history and restore.

**Open:**
- The lock cannot catch a change made between our check and our PUT
  (no compare-and-set in the API).

## Phase 3b: status (2026-12-05, fifth session)

**Done:**
- `internal/policy` (uses `tailscale/hujson`): `Parse` → `Doc`; `Policy()`
  is the model of `groups`, `tagOwners`, `hosts`, `acls`, `ssh`,
  `autoApprovers` (`routes`, `exitNode`), in file order, with each entry's
  leading and same-line comments; other sections are listed by name
  (`Other`), unexpected shapes are reported (`Odd`) and left alone.
  Edits (`SetGroup`, `SetTagOwner`, `SetHost`, `SetACL`, `SetSSH`,
  `SetRoute`, `SetExitNode`, deletes, `MoveACL`/`MoveSSH`) work on the
  syntax tree, not via JSON Patch: hujson's `Patch` inserts values without
  any whitespace and `move` breaks comment indentation (tried). Rules:
  - a comment on the same line after a comma belongs to the entry before
    it (hujson stores it in the next entry's `BeforeExtra`); `split` keeps
    it with that entry on delete and move;
  - new entries copy the indentation of their siblings; an empty container
    gets the document's indent unit and trailing-comma style; one-line
    containers and one-line rules stay on one line; compact documents stay
    compact;
  - string lists keep entries that stay (with their comments) and are
    rebuilt only when the order changes;
  - renaming a group, tag or host rewrites every string value equal to it
    or starting with `name:` (destinations), never object keys or comments;
  - deleting the last entry of `groups`/`tagOwners`/`hosts`/routes removes
    the then empty section (adding the first created it); `acls: []` stays.
  Tests: golden outputs, plus 3000 random edit sequences on five documents
  of different styles checked against a plain-map model (meaning equal,
  never new comments).
- Server (`internal/server/policyedit.go`): `GET/POST /policy/{tab}` for
  `rules`, `groups`, `tags`, `hosts`, `ssh`, `approvers`; `POST
  /policy/draft` (discard). Every change: page revision (`rev`, hash of the
  text the page showed) must match, local checks (name patterns, members
  are users, owners are users/groups/tags, destinations have ports,
  networks are canonical, SSH check period), "still used in N places"
  before deleting a group/tag/host, then headscale's `policy/check` on the
  whole result. Only then it goes into the **draft**: one per program, in
  memory, with the lock token of the server version it started from and a
  list of change descriptions. A draft that ends up equal to the server's
  policy is dropped. The draft is saved through the text editor
  (`/policy?review=1`, hidden `draft=1`): same diff, lock, history; the
  draft is cleared after a successful save.
- The tab bar includes **Text** (`/policy`, shows the draft when there is
  one) and **History**. The nav opens `/policy/rules`.
- Suggestions are buttons (`.suggest button[data-value]`, `app.js` appends a
  line, or a space-separated word for an input); no datalist except for
  protocols. Entries are shown as coloured chips by kind; users that do not
  exist are struck through.
- Warnings: unknown users (headscale accepts them), no rules (deny all once
  saved), machine tags without owner.
- Machine page: tags are checkboxes from the saved policy's `tagOwners`
  (a text field if the policy cannot be read). User page:
  groups the user is in, how often the policy names the user, and a
  reminder in the rename panel.
- Tests: server tests (edit, refusals, stale page, rename, move, review and
  save of the draft, stale draft, undo, discard, file mode, warnings,
  machine/user pages); `TestPolicyTabsAgainstHeadscale` (every tab against
  headscale 0.29.8, refusals from headscale and local ones, saved text
  keeps comments and `grants`); browser check section 9, now 66 checks (group and rule
  via suggestion buttons, draft bar, review and save).

**Open:**
- A stale draft (server changed after the first structured change) is not
  rebased: the review shows that saving would undo the other change, and the
  user discards and redoes. Replaying the recorded changes would need them
  stored as operations with a check of the entries they touched.
- `sshTests` is edited only as text.

## Phase 4: status (2026-12-05, sixth session)

The release workflow already existed (phase 1); the first release with
phase 3b was built on 2026-12-05 from the branch
`feat/phase-3a-policy-editor` with `gh workflow run release.yml --ref …`.

**Done:**
- `internal/i18n`: `Lang` (`de`, `en`); `T` (translate, then `Sprintf`
  only if there are arguments, so a `%` in a message without arguments is
  safe), `N` (plural: one/other), `Err` (translates errors that implement
  `Translatable`); `Error`/`Errorf`/`Msg` carry message and arguments and
  are translated when shown (draft change descriptions, refusals of package
  `policy`, the client's errors; `headscale.StatusError` too, its message
  from headscale stays English). `M` marks constants that the template
  translates where they are shown. `FromAcceptLanguage` picks `de` or `en`,
  English when the browser names neither.
- Templates are parsed once per language with the functions `t`, `th`
  (trusted HTML from the catalog, arguments escaped), `n` and `lang`.
  `renderPage` takes the request, picks the language (setting, else
  `Accept-Language`) and fills in `Status`. SSE renders the status bar in
  the language of the `/events` request. Strings computed in Go are either
  formatted in the request's language or passed as English and translated
  by `{{t …}}`; translating an already German text leaves it unchanged.
- Catalog `internal/i18n/de.go` (≈515 messages, "du", Gerät for
  machine/device, Richtlinie for policy). `TestCatalog` extracts every
  message (template `t`/`th`/`n`, Go `i18n.M`/`Msg`/`Errorf`, `.T`, `.N`,
  `refuse`, `odd`) and fails on a missing or unused translation, on
  different `fmt` verbs (in order) and on different HTML tags.
- Settings (`POST /settings`, on the page formerly called Connection, now
  **Settings**): language (browser/de/en) and theme (system/light/dark),
  stored in `config.json` (`language`, `theme`; setup now keeps them when it
  saves the server). The answer reloads the page fully (`HX-Redirect`)
  because `lang` and `data-bs-theme` sit on `<html>`, which boosted
  navigation keeps.
- Dark mode: the server writes `data-bs-theme`; for "system",
  `static/js/theme.js` (in `<head>`, not deferred, allowed by the CSP as a
  file) sets it from `prefers-color-scheme` before the first paint and
  follows changes. CodeMirror's token colours and the header have dark
  variants.
- Key expiry: the settings page shows the API key in use (prefix, date,
  time left) and, if it never expires or lives longer than 90 days, the
  commands to replace it; the header warning links there. The machine list
  has an **Expiring** filter (expired or within 14 days) and a count link.
- The text editor asks before leaving with unsaved edits (`htmx:confirm`
  for boosted links, `beforeunload` for closing; submitting the editor's own
  form or its undo link does not ask). JavaScript texts come from
  `data-…` attributes on `<html>`.
- Tests: `TestCatalog`, `TestTranslate`, `TestFromAcceptLanguage`; server
  tests for German pages, setting over browser, settings kept across setup
  and restart, invalid values, API key notes. Browser check section 10:
  German and dark via the settings form, dark colours of page and
  CodeMirror, the expiring filter, the leave warning (dialog declined), back
  to automatic; now 80 checks. Screenshots `machines-de-dark.png` and
  `policy-de-dark.png`.
- Fixed on the way: the text editor's undo link inherited the form's
  `hx-disabled-elt="find .editor-actions"`, which finds nothing from a link
  (htmx console error); it now disables itself.

**Open:**
- The leave warning covers the text editor only; the structured tabs' forms
  hold at most one entry, so losing one is cheap.
- headscale's own messages (after "headscale refused:") stay English.

**Done after the phase-4 release** (2026-12-05, seventh session):
- Dates follow the language: `i18n.Lang.Date`, `DateTime`, `DateTimeSec`
  (German `05.12.2026 14:30`, English ISO). `<input type="date">` values
  stay ISO.
- The editor form carries `data-dirty` from the server whenever its text
  differs from what survives leaving (the server's text, or the draft's):
  `policyView.Unsaved`. So the leave warning also holds after Check, Review
  and a restore.
- Decided: target only the latest stable headscale (0.29.8). Phase 5 (0.30)
  waits until 0.30 is released and the user asks for it. (Superseded
  2026-12-19: the user asked to prepare 0.30 on a branch, see phase 5.)
- The structured editor's draft is kept in `policy-draft.json` (0600, in
  the config directory; `draftfile.go`): written on every change, removed
  on save or discard, loaded at start. Change descriptions are stored as
  message plus typed arguments (`%d` needs an int after JSON).
- Renaming a user offers (checkbox, on by default when the saved policy
  names the user) to rename `name@` in the policy too:
  `policy.Doc.RenameUser` changes every reference, `old@:22` included, as
  one draft change ("Renamed user %s to %s"), checked by headscale and
  saved through the usual review. If that fails (e.g. file mode), the user
  is still renamed and the page says why the policy is not. The user page
  links to the review while the draft has changes.
- File-mode hints also name headscale-os's `headscale-os-policy-to-db`.
- Open points of phases 3a and 3b that phase 4 had already solved
  (leave warning, dark CodeMirror) are removed from their lists.

## Policy diagram (2026-12-21)

- `/policy/diagram` (`internal/server/policydiagram.go`): sources, rules
  (ACLs, grants, SSH) and destinations in three columns, laid out in Go and
  rendered as SVG by the template. No library and no script: SVG position
  attributes are not inline styles, so the CSP allows them. It shows the
  draft if there is one, and only reads.
- Each rule is a box of its own instead of a direct line from source to
  destination, so ports, comments and the link to the form have a place and
  a rule with many names does not become a full mesh.
- `?focus=<name>` shows what the name can reach and who can reach it. It
  works on names: groups, `*`, autogroups, networks that contain an address,
  users by e-mail. It does not resolve machines, so an address that belongs
  to a user's machine is not matched to the user.
- Not drawn: tag owners, auto-approvers, node attributes and tests.

## Phase 6: status (2026-12-07, eighth session)

**Done:**
- Rename: module `github.com/nanosonde/hsadmin`, `cmd/hsadmin`, binary
  `hsadmin_<ver>_<os>_<arch>`, `HSADMIN_*` variables, config dir and
  keyring service `hsadmin`, cookie `hsa_session`, `/__hsa/`,
  `X-HSA-Control`, release tags `hsadmin-<date>-<sha7>`, Go cache
  `~/.cache/hsadmin-go`. The CSS variables keep their `--hsd-` prefix
  (internal). No migration.
- `-mode desktop|server`; every flag also reads an `HSADMIN_*` variable.
  Desktop refuses the server-only flags. Subcommands `healthcheck` and
  `reset-password`.
- `internal/auth`: argon2id hashing, persisted session store (memory-only
  on the desktop), login rate limiter. `internal/server/login.go`: `/login`,
  `/logout`, `/setup-password`, `/settings/password`. The layout hides
  navigation when signed out and shows **Sign out** in server mode.
  Unauthenticated: GET → 303 `/login`, htmx → `HX-Redirect`, `/events` → 401.
- The setup page in server mode has no key field. `HSADMIN_SERVER` makes
  the address read-only.
- Image target `image` in the Dockerfile (build stage on `$BUILDPLATFORM`,
  cross-compiled, no QEMU). `release.yml` pushes
  `ghcr.io/<repo>:<version>` and `:latest` for amd64 and arm64 (buildx
  docker-container driver, BuildKit pinned by digest; `packages: write`).
  The first release (`hsadmin-20261207-09892ac`, 2026-12-07) pushed the
  image, and it was public at once: an anonymous pull of `:latest` works
  (checked through ghcr.io's token endpoint).
- `unraid/hsadmin.xml` (user template; WebUI, port, `/config` →
  `/mnt/user/appdata/hsadmin`, server, masked key, advanced TLS/proxy/hosts,
  `--user 99:100`) and `docker-compose.example.yml` (key as a Docker secret).
- Tests: `internal/auth` unit tests; `servermode_test.go` (first password and
  link, login/logout, restart keeps sessions, rate limit incl. proxies and
  forged `X-Forwarded-For`, Origin with http/TLS/trusted/untrusted proxy,
  allowed hosts, password change, reset while running, env key, fixed
  server). `scripts/container-check.sh` builds the image and runs it offline
  next to headscale 0.29.8 as 99:100 with an anonymous `/config`: health,
  setup link in the log, login redirect, password via link (once), wrong and
  right login, machine list via env key and server, session across restart,
  reset-password. The browser check runs a second instance in server mode on
  port 47801 (section 12); 87 checks pass. The image is about 13 MB.

**Open:**
- Not tried on a real Unraid box; the template is checked only for
  well-formed XML.
- One password, no user accounts. No TOTP.
- The rate limit lives in memory; a restart clears it.

## Phase 5: headscale 0.30 (branch `headscale-0.30`, 2026-12-19)

Asked for by the user on 2026-12-19, after headscale published the
pre-release v0.30.0-alpha.1 (2026-12-17). This replaces the earlier
decision to wait for a stable 0.30. **Nothing is released from the
branch** until a stable 0.30.0 exists; `release.yml` refuses to publish
against a pre-release. `main` keeps supporting 0.29.

**Decisions:**
- The branch uses `/api/headscale/v0`, not the frozen `/api/v1`: v1 is
  removed in 0.33, and v0 adds what v1 lacked (policy `ETag`/`If-Match`,
  `GET /me`, problem codes). v0 "may change in any minor release", so a
  build still supports one series (`SupportedSeries = "0.30"`); 0.29 is
  refused as too old.
- The client stays hand-written (about 600 lines, standard library only)
  instead of generated with `oapi-codegen`; the measured answers below are
  in its tests.

**v0 API facts** (measured against the official 0.30.0-alpha.1 binary,
offline; OpenAPI 3.1 at `/api/headscale/v0/openapi.json`, Tailscale-style
`/api/v2` also exists):
- `/health` (`{"status":"pass"}`) and `/version` are unchanged and need no
  auth. Auth is `Authorization: Bearer <API key>`; a bad key gives 401.
- Lists are paged (`pageSize` default 25, max 1000; follow
  `nextPageToken` → `pageToken`). The rows are under `nodes`, `users`,
  `authKeys`, `apiKeys`. A rate limit of about 100 requests per 10 s per
  client answers 429 `rate_limited`.
- Policy rules that differ from 0.29.8 (234 variants, `policy set
  --dry-run`, 2026-12-21): a grant's `ip` entry takes one port or range, no
  list (`tcp:80,443`); `via` is refused with a tag as destination ("cannot
  use via with non-IP dsts"); the `src` of a test must be a user, group,
  tag, host or single address, not `*`, a network or an autogroup.
- Errors are `application/problem+json`: `code` (stable, e.g.
  `name_taken`, `user_has_nodes`, `tags_required`, `tags_not_permitted`,
  `expiry_required`, `not_found` with `object.kind`, `invalid_field` with
  `errors[].location` such as `body.name`), `detail` (text), `details`.
- Node: `name` (was `givenName`), `hostname` (was `name`), `owner`
  `{user|null, tags}` (a tagged node has `user: null`; no more pseudo user
  `tagged-devices`), `addresses`, `connectedToControl` (was `online`),
  `enabledRoutes`/`advertisedRoutes`/`servingRoutes`, `expiry` `null` =
  never, `expired`, `registerMethod` `authKey`/`cli`/`oidc`, new
  `approved`, `os`, `clientVersion`, `updateAvailable`, `revision` (for
  `If-Match`, unused so far), `problems`.
- Node writes: `PATCH /nodes/{id}` `{"name"}` or `{"expiry": time|null}`;
  `POST /nodes/{id}/expire` (now); `PUT /nodes/{id}/tags` (at least one
  tag, else `tags_required`); `PUT /nodes/{id}/routes` (one exit prefix
  approves both; host bits refused as `invalid_field`); `DELETE` → 204.
- Registration: `GET /auth-requests/{id}` (hostname, kind) and
  `POST /auth-requests/{id}/register {"userId"}` → 201 node; an unknown or
  answered ID is 404 `not_found` (`authRequest`). Still no list of pending
  requests. Auth IDs are `hskey-authreq-` + 24 lower-case hex digits.
- Users: `POST /users` (409 `name_taken`; usernames are letters, digits,
  `- . _` and one `@`, so no spaces any more), `PATCH /users/{id}`
  `{"name"}`, `DELETE /users/{id}` → 200, or 409 `user_has_nodes`.
- Auth keys (pre-auth keys): `POST /auth-keys` with `userId` **or** `tags`
  (tags must be in `tagOwners`), `expiry` required → 201 with `key` once;
  lists show `prefix` and `state` (`valid`, `used`, `expired`, `revoked`).
  `DELETE /auth-keys/{id}` revokes (204); the record stays until `removal`.
  There is no separate expire.
- API keys: `GET /me` names the credential in use (`kind`, `id`,
  `prefix`, `expiry`); `GET /api-keys/{id}` adds `created`. New keys are
  `hskey-api-<12 hex>-<64 hex>`.
- Policy: `GET /policy` → `{"policy","updated","mode","path"}` plus
  `ETag`; with none stored `policy` is `""` (no more 500).
  `PUT /policy?dryRun=true` checks (422 `policy_invalid` with
  `details.policyErrors[]{message,line,column}` and `failedTests`); an
  empty text is refused (use `{}`). `PUT /policy` with `If-Match` answers
  412 `precondition_failed` if the policy changed; a new `ETag` comes even
  for the same text. File mode: `policy_read_only`.
- Policy format changes seen so far: autogroups `member`/`tagged` are
  accepted in `tagOwners`; the 0.29 messages for `invalid dst` (SSH to a
  host) and autogroups in ACL sources are unchanged.
- Config: `grpc_listen_addr`, `grpc_allow_insecure` and
  `derp.auto_update_enabled` are gone, and unknown keys stop startup.
  CLI: `api keys create --expiry`, `auth register <id> <user>`,
  `debug create-node --name --key` (no `--user`), `policy set <file>`.

**Done on the branch:**
- `internal/headscale` speaks v0 (types, paging, problems,
  `CurrentAPIKey`, `RevokePreAuthKey`, `AuthRequest`, policy with ETag,
  `ErrPolicyChanged`). Server: the policy save sends `If-Match` and turns a
  412 into the conflict review; key page has one **Revoke** action and the
  states from headscale; errors are explained by problem code; CLI hints
  use the 0.30 commands.
- Tests: unit tests with fakes built from real 0.30 answers (new:
  `TestProblem`, `TestPolicyLostUpdate`); the integration suite, the browser
  check and the container check run against 0.30.0-alpha.1 (default of
  `fetch-headscale.sh`, CI and `release.yml`).

**Open:**
- Device approval (`node.device_approval`, `approved`,
  `PUT /nodes/{id}/approval`) is not shown or offered yet.
- Node `revision`/`If-Match` is not used; a node change made elsewhere
  meanwhile is overwritten, as before.
- The new node fields (`os`, `clientVersion`, `updateAvailable`,
  `problems`, `/health` warnings) are not shown yet.
- Re-test against every further 0.30 pre-release and the final 0.30.0,
  then merge into `main` and release.
- headscale-os still pins 0.29 and must drop the gRPC keys when it moves.

