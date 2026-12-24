# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); until the platform's mainnet launch every release is a patch bump, breaking changes included.

## [Unreleased]

### Changed

- CI: the green-CI read is pinned to the web-foundation commit that refuses a tag on a commit that is not on main, even when the CI fallback would pass (workspace FU-0361).
- CI: a release reads the green CI result instead of running CI again; the private-registry mirror job is removed (the private registry is filled on the node).

## [0.0.9] - 2026-12-19

### Changed

- Published from the GitHub organisation `meddleware-hq`: the repository moved, so the release signature, provenance and registry namespace follow. No code change.

## [0.0.8] - 2026-12-17

### Added
- A refusal counter (FU-0281, audit F11): `relay_origin_proxy_refused_total{status,code}`, `relay_origin_proxy_forwarded_total` and `relay_origin_proxy_upstream_errors_total` in the Prometheus text format on a second listener, `METRICS_LISTEN` (default `:9102`, `off` switches it off; it must differ from `LISTEN_ADDR`). The code label comes from a closed set (anything else is `other`), so no label is taken from a request. Standard library only, as before.

## [0.0.7] - 2026-12-12

- `identity-contract` v0.0.9: a cached key set is trusted for at most an hour; when the provider stays down past that, every token is refused (`503` while the provider is failing) instead of serving the old keys (audit F6, FU-0271). No configuration change.

## [0.0.6] - 2026-12-11

### Fixed
- The first audit's findings (FU-0270): on `SIGTERM` the server drains requests in flight before the process exits (F1); a request target with a dot segment or an encoded `?` or `#` in its path is refused with `400` and the proof is bound to the escaped path (F2); only an allow-list of the relay's response headers reaches the caller, so a cookie, a CORS policy or a server banner from the relay is not forwarded (F3); an empty `ALLOWED_CLIENT_IDS` is refused at start-up instead of allowing every client (F5).

### Changed
- `SECURITY.md` (algorithms, supported versions, disclosure), the Dockerfile and licence-script comments, `.env.example` and the README (all ten variables, run and upgrade notes) are corrected; Dependabot watches the Go module (F7, F8). New tests cover shutdown, paths, response headers, a redirect, a blank client list and that no credential is logged (F9).

## [0.0.5] - 2026-12-11

- Go 1.26.12 (toolchain and builder image): fixes GO-2026-7037 and GO-2026-7049 in `net/http`, which govulncheck reported against 1.26.11.
- `identity-contract` v0.0.7: the verifier now refuses a key that states another algorithm, a published key that carries a private member, an RSA modulus outside 2048 to 8192 bits, and reports a wrong key type as `key`. No other behaviour change.

## [0.0.4] - 2026-12-06

- The image advertises the port the server really listens on (`EXPOSE 8080`; the stale `PORT=8181` is gone) and `.env.example` names the relay's real port (57391). Comments and file headers on the handler, the provider and the tests.
- The Go build image is the current `golang:1.26.11-bookworm` digest.

## [0.0.3] - 2026-12-03

- Fix: access tokens signed with RS256 are accepted. The verifier had narrowed the algorithms to ES256 and EdDSA, but the live provider signs access tokens with RS256 (RFC 9068's default), so every token would have been refused. It now uses the identity contract's list (ES256, EdDSA, RS256 of at least 2048 bits); the key set still ties each key to its own algorithm, and new tests cover an RS256 token and three confusion cases. Found by probing the live provider's first real token for the `relay-worker` client.

## [0.0.2] - 2026-11-28

- First published release (`v0.0.1` was tagged, but its release stopped at the lint step and nothing was published under it). Two lint findings fixed (a De Morgan form in the URL check, a redundant type in `provider.go`); no behaviour changed.

## [0.0.1] - 2026-11-28 (not published)

- First release: the origin verifier (ADR-0016 stage 7, FU-0226). Forwards to the relay only requests with a DPoP-bound `at+jwt` from the platform identity provider (audience, scope, client, five-minute lifetime) and a fresh proof for the request; uniform RFC 9457 refusals; credentials removed before forwarding; `/healthz`.
