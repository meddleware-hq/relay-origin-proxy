# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); until the platform's mainnet launch every release is a patch bump, breaking changes included.

## [Unreleased]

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
