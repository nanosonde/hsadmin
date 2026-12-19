# hsadmin

A single-binary admin UI for headscale (Go + htmx + Bootstrap), for the
desktop (Windows, macOS, Linux) and as a container on a NAS (Unraid) in
server mode. The repo github.com/nanosonde/hsadmin uses SHA-1 objects.

**Read [docs/PLAN.md](docs/PLAN.md) first.** It holds the goal, the
decisions with their reasons, the security model, measured headscale API
facts, and the phase-1 status and next steps.

## Conventions

- Use Conventional Commits (`feat:`, `fix:`, `docs:`, `ci:`, `refactor:`,
  `chore:` …).
- Record user-visible changes in CHANGELOG.md (Keep a Changelog, under
  `## [Unreleased]`) in the same commit.
- License: MIT. Don't copy code from GPL or unlicensed projects
  (headscale-admin, MunMunMiao/headscale-ui, hkknx).
- **No Node.js anywhere**, build included. Frontend libraries are vendored
  through `scripts/vendor.sh` and verified by `web/static/vendor/SHA256SUMS`.
- Templates use CSS classes only, no inline `style` or `<script>`, because the
  CSP forbids them.
- Go isn't installed locally. Run Go through Docker (`scripts/go.sh`), with
  the golang image pinned in the Dockerfile's build stage; the scripts read
  it from there, and Dependabot updates it.
- Container changes: check them with `scripts/container-check.sh` (builds
  the image, runs it offline next to headscale).
- When starting long-running jobs (builds, integration tests), write their
  output to a log file and give the user the `tail -f` command.
- An official headscale 0.29.8 binary (checksum verified) is at
  `/home/user/headscale_0.29.8_linux_amd64` for local integration tests.
  Run it only in a container with `--network none`.
- Branch `headscale-0.30` targets headscale 0.30 (`/api/headscale/v0`) and
  tests against 0.30.0-alpha.1 (`scripts/fetch-headscale.sh`, default
  there). Don't release from it before a stable 0.30.0; `main` stays on 0.29.
