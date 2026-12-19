# hsadmin

[![CI](https://github.com/nanosonde/hsadmin/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/nanosonde/hsadmin/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/nanosonde/hsadmin?sort=date)](https://github.com/nanosonde/hsadmin/releases/latest)
[![Go](https://img.shields.io/github/go-mod/go-version/nanosonde/hsadmin)](go.mod)
[![headscale](https://img.shields.io/badge/headscale-0.30.x-blue)](https://github.com/juanfont/headscale)
[![License: MIT](https://img.shields.io/github/license/nanosonde/hsadmin)](LICENSE)

An admin UI for [headscale](https://github.com/juanfont/headscale), made
for homelab and family tailnets. It runs two ways:

- **On the desktop:** one file per platform (Windows, macOS, Linux). Start
  it and it opens in your browser. Nothing to install, no Node.js or Docker.
- **As a container on a NAS** (Unraid, Synology, any Docker host):
  `ghcr.io/nanosonde/hsadmin`, reached from your browser over the LAN with a
  password.

Nothing is installed on the headscale server; hsadmin uses its API.

**Status: early development.** It shows your machines live and
manages machines (rename, tags, routes and exit nodes, key expiry, delete,
registering new devices), users, pre-auth keys and the ACL policy (tabs for
rules, grants, groups, tag owners, hosts, SSH, auto-approvers, node
attributes and tests, plus the raw
HuJSON text, with check, diff, conflict detection and a history), in German
or English, light or dark. See [docs/PLAN.md](docs/PLAN.md) for what comes
next.

Supported headscale version: **0.30.x**, through headscale's own API
(`/api/headscale/v0`). This branch is tested against the pre-release
0.30.0-alpha.1 and is not released yet; the released hsadmin supports
0.29.x. headscale's own API may change in any minor release, so each hsadmin
build supports one series.

## Use it on the desktop

1. Create an API key on the headscale server:

   ```sh
   headscale api keys create --expiry 90d
   ```

2. Start `hsadmin` (on Windows, `hsadmin_…_windows_amd64.exe`).
   Your browser opens on a local page.
3. Enter the server address (for example `hs.example.net`) and the key.
   hsadmin checks both, then stores the key in Windows Credential
   Manager, the macOS Keychain or the Linux Secret Service.

Starting the program again while it runs just opens another browser window.

## Run it as a container (NAS, Unraid)

The image (`ghcr.io/nanosonde/hsadmin`, linux/amd64 and arm64) starts in
**server mode**: it listens on port 47800 on all interfaces and signs in
with a password instead of the desktop's one-time link. The API key comes
from the container's environment.

1. Create an API key on the headscale server:
   `headscale api keys create --expiry 90d`.
2. Start the container with `HSADMIN_API_KEY` (or `HSADMIN_API_KEY_FILE`
   for a Docker secret), optionally `HSADMIN_SERVER`, and a volume on
   `/config`.
3. The container log shows a one-time link
   (`http://<address>:47800/setup-password?t=…`). Replace `<address>` with
   your NAS's address, open it and choose the sign-in password (at least
   12 characters). After that, sign in at `http://<address>:47800/`.

**Unraid:** copy [unraid/hsadmin.xml](unraid/hsadmin.xml) to
`/boot/config/plugins/dockerMan/templates-user/my-hsadmin.xml`, then
**Docker → Add Container → Template: hsadmin**. Enter the headscale server
and API key, leave the rest, and apply. The link is under the container's
**Logs**. Settings live in `/mnt/user/appdata/hsadmin`.

**Docker Compose:** see
[docker-compose.example.yml](docker-compose.example.yml). Plain Docker:

```sh
docker run -d --name hsadmin --user 99:100 -p 47800:47800 \
  -v /path/to/hsadmin:/config \
  -e HSADMIN_SERVER=https://hs.example.net -e HSADMIN_API_KEY=hskey-api-… \
  ghcr.io/nanosonde/hsadmin:latest
docker logs hsadmin     # the setup link
```

The image runs as user 99:100 (Unraid's `nobody:users`); the `/config`
folder must be writable by that user, or pass another `--user`. Set `TZ`
for local times.

**HTTPS:** plain HTTP sends the password readable over the LAN, and the
login page warns about it. Either give hsadmin a certificate
(`HSADMIN_TLS_CERT` and `HSADMIN_TLS_KEY`, PEM files mounted into the
container) or put it behind a reverse proxy (SWAG, Nginx Proxy Manager,
Traefik). For a proxy, set `HSADMIN_TRUSTED_PROXIES` to its address, so
its `X-Forwarded-Proto`, `-Host` and `-For` headers count.

**Forgot the password?**
`docker exec hsadmin /hsadmin reset-password`, restart the container, and
use the new link from the log. This also signs out every browser.

To change the API key, change the variable and restart the container. The
password is changed under **Settings**; that signs out the other browsers.

## Using hsadmin

### Settings

**Settings** holds the connection (server address and API key) and the
display choices:

- **Language:** German or English. By default it follows the browser's
  language (English if the browser prefers neither). Messages that come
  from headscale itself stay in English.
- **Appearance:** light or dark. By default it follows the system.
- **API key in use:** when it expires. hsadmin warns in the header
  14 days before; a key that never expires, or lives longer than 90 days,
  gets the commands to replace it.

The **Expiring** filter on **Machines** lists the machines whose key has
expired or expires within 14 days. Such a device must log in again; its
page can extend the expiry or turn it off.

### Machines and tags

**Machines** updates live while the page is open. Click a tag to list only
the machines that carry it. A machine's page renames it, approves its routes
and sets its key expiry and tags.

The tags to choose from are those with an owner in the policy. **New tag**
adds one there and leads back to the machine after saving. Tagging a machine
that belongs to a user takes it away from that user, and headscale cannot
undo that, so hsadmin asks for confirmation.

While headscale cannot be reached, a banner says so and all changes are
locked until the connection is back.

### Adding devices

- **With a pre-auth key:** on **Pre-auth keys**, create a key and run the
  `tailscale up --login-server=… --auth-key=…` command it shows on the
  device. The key is shown only once.
- **By approving the login:** run `tailscale up --login-server=…` on the
  device. It shows a link ending in `/register/hskey-authreq-…`. Paste it
  under **Machines → Add device** within a few minutes and choose the user.
  headscale cannot list devices waiting for registration (their ID is a
  secret), so hsadmin only learns about them from that link.

### Editing the policy

**Policy** shows headscale's ACL policy in tabs: **Diagram** (who may reach
what, as a picture; see below), **Rules** (who may connect
to what), **Grants** (the same with rights inside apps and a choice of
router), **Groups**, **Tag owners**, **Hosts**, **SSH**, **Auto-approvers**,
**Node attributes** (settings for the Tailscale clients) and **Tests**
(connections that must work or stay blocked). Each entry can be added, changed or deleted; list fields
take one entry per line and offer your users, groups, tags and hosts as
buttons. headscale checks every change, but nothing is saved yet: the
changes are collected until you click **Review and save**, which shows them
as one diff. Comments and the layout of the policy file are kept, and
renaming a group, tag or host also renames every use of it.

The **Diagram** tab draws the rules, grants and SSH rules as lines from their
sources to their destinations, unsaved changes included. Choose or click a
name to see only what it can reach and who can reach it, also through groups,
autogroups and networks. Click a rule to change it.

The **Text** tab shows the whole policy as HuJSON. **Check** asks
headscale whether it would accept the text; **Review changes** also shows
what changes against the server's version, and **Save policy** applies it
to all machines at once. If someone changed the policy after you opened it,
saving stops and shows the changes against their version first; headscale
itself refuses the save (`If-Match`) if the change lands while you save.

Every save is kept on this computer (newest 200, in `policy-history/` in
the config directory), together with the version it replaced when that one
came from elsewhere. **History** lists them; open one to see what it
changed or its full text, compare it with the server's policy, and load it
into the editor to restore it.

headscale must store its policy in its database (`policy.mode: database`).
With `policy.mode: file` the API cannot change it; import the file once
with `headscale policy set <file>` after switching.

### Options

Every flag can also be set by the environment variable in brackets; a flag
on the command line wins.

| Flag | Default | Meaning |
|---|---|---|
| `-mode` [`HSADMIN_MODE`] | `desktop` | `desktop`, or `server` for a container (the image sets it). |
| `-listen` [`HSADMIN_LISTEN`] | `127.0.0.1:47800`; server: `0.0.0.0:47800` | Where the UI listens. Desktop mode allows loopback addresses only. |
| `-config-dir` [`HSADMIN_CONFIG_DIR`] | your user config directory; server: `/config` | Where `config.json` (server, language, theme, password hash), `instance.json`, `sessions.json`, `policy-draft.json` (unsaved policy changes) and `policy-history/` live. |
| `-no-browser` | off | Desktop: print the sign-in link instead of opening a browser. |
| `-poll` [`HSADMIN_POLL`] | `5s` | How often headscale is asked for changes while a page is open. Without an open page it is not asked at all. |
| `-tls-cert`, `-tls-key` [`HSADMIN_TLS_CERT`, `HSADMIN_TLS_KEY`] | | Server: serve HTTPS with this PEM certificate and key. |
| `-trusted-proxies` [`HSADMIN_TRUSTED_PROXIES`] | | Server: comma-separated IPs or CIDRs of reverse proxies whose `X-Forwarded-*` headers count. |
| `-allowed-hosts` [`HSADMIN_ALLOWED_HOSTS`] | any | Server: comma-separated host names the UI may be reached at. |
| `-version` | | Print the version (a pre-release: its commit), as at the bottom of every page. |

| Variable | Meaning |
|---|---|
| `HSADMIN_API_KEY` | The API key, instead of the OS keyring. Never written anywhere. In server mode the only source, with: |
| `HSADMIN_API_KEY_FILE` | A file holding the API key (Docker secrets). Wins over `HSADMIN_API_KEY`. |
| `HSADMIN_SERVER` | The headscale address; setup then cannot change it. |

Subcommands: `hsadmin healthcheck` (the image's health check) and
`hsadmin reset-password` (server mode; see above).

## Security

The API key gives full control over the tailnet, so hsadmin:

- on the desktop, listens on loopback only and signs the browser in with a
  one-time link;
- in server mode, signs in with a password: set once through a one-time
  link that only the container's log shows, stored as an argon2id hash,
  five failed attempts per client (and 50 in total) within 15 minutes lock
  out for the rest of that time; sessions last 30 days after last use and
  are stored only as hashes;
- refuses requests with a foreign `Origin` or `Sec-Fetch-Site` (CSRF,
  other web pages) and, on the desktop or with `HSADMIN_ALLOWED_HOSTS`, a
  foreign `Host` (DNS rebinding);
- keeps the key in the OS keyring on the desktop and in the environment in
  a container; the browser never sees it;
- verifies headscale's TLS certificate against the system trust store
  (plain `http://` only for `localhost`, e.g. an SSH tunnel);
- serves a strict Content-Security-Policy (no inline scripts or styles) and
  an HttpOnly, SameSite=Strict session cookie (Secure over HTTPS).

Use API keys that expire after 90 days or less; hsadmin warns 14 days
before the key expires.

## Releases

Download a release from the
[Releases page](https://github.com/nanosonde/hsadmin/releases) and check
it against `SHA256SUMS`:

```sh
sha256sum -c --ignore-missing SHA256SUMS
```

The binaries are not code-signed. Windows SmartScreen may ask for
confirmation (**More info → Run anyway**). On macOS, run
`xattr -d com.apple.quarantine hsadmin_*_darwin_arm64` and
`chmod +x` on it once.

Releases are made by the manually triggered GitHub Actions workflow
**Release** ([.github/workflows/release.yml](.github/workflows/release.yml)):

| Input | Default | Meaning |
|---|---|---|
| `headscale_version` | `0.30.0-alpha.1` | headscale release the integration and browser tests run against. It must be in the supported series. A pre-release is refused with `publish_release`. |
| `browser_check` | `true` | Drives the built program with headless Chrome before publishing (see [scripts/browser-check.sh](scripts/browser-check.sh)). |
| `publish_release` | `true` | Pushes the container image `ghcr.io/nanosonde/hsadmin:<date>-<commit>` and `:latest` (linux/amd64 and arm64), and creates a GitHub Release `hsadmin-<date>-<commit>` with all binaries, `SHA256SUMS`, `THIRD_PARTY_LICENSES.txt` and `build-info.env`. Its notes list the commits since the previous release, plus changes of the supported headscale series and the Go version. |
| `prerelease` | `true` | Marks the GitHub Release as a pre-release, so it does not become "Latest". hsadmin then shows the commit it was built from. Off makes a full release, which needs a version tag (see below). |

**Full release:** the version comes from a git tag like `v1.2.3` on the
commit. Tag it, then run the workflow on that tag with `prerelease` off:

```sh
git tag v1.2.3 && git push origin v1.2.3
gh workflow run release.yml --ref v1.2.3 -f prerelease=false
```

The GitHub Release is then `v1.2.3`, the image `:1.2.3`, and hsadmin shows
`1.2.3`. Without such a tag the workflow stops. The names with
`<date>-<commit>` in the table are those of pre-releases.

With `publish_release` off, the files are only kept as a workflow artifact
and no image is pushed. The image on ghcr.io is public, so Unraid and
Docker pull it without logging in.

## Build

Go doesn't need to be installed; everything runs in a pinned Go container.

```sh
scripts/build.sh                 # tests + binaries for all platforms in dist/
scripts/go.sh test ./...         # unit tests
scripts/fetch-headscale.sh       # official headscale binary, checksum verified
scripts/integration.sh           # integration tests (offline container)
scripts/browser-check.sh         # headless Chrome through the real UI (offline)
scripts/container-check.sh       # build the image and check it as a NAS runs it (offline)
scripts/vendor.sh --check        # verify the vendored frontend files
```

The frontend (htmx, Bootstrap, CodeMirror 5) is vendored in `web/static/vendor/` and pinned
by `SHA256SUMS`; `scripts/vendor.sh` re-downloads it from the npm registry and
checks the registry's integrity hashes. No Node.js is used.

## License

MIT, see [LICENSE](LICENSE). Release builds include
`THIRD_PARTY_LICENSES.txt` for the bundled libraries.
