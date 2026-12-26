# Security Audit — `relay-origin-proxy`

**Classification:** Internal security review (first full pass; replaces the 35-line first sketch of 2026-11-28; the external review is informational under ADR-0009, gate G4 is not a launch gate)
**Project:** relay-origin-proxy  (the origin verifier in front of the Walrus upload relay: a reverse proxy that forwards a request only when it carries a DPoP-bound `at+jwt` access token
  from the platform identity provider and a fresh proof made for exactly that request; ADR-0016 stage 7, FU-0226. Verification is the first-party `identity-contract/verifier`;
  this repository is the wiring, the forwarding and the image)
**Project type:** Go service (a reverse proxy) + container image (`scratch`)
**Template:** AUDIT_TEMPLATE.md (2026-11-01) + AUDIT_TEMPLATE_GO.md (2026-10-08) + AUDIT_TEMPLATE_AUTH.md (2026-10-08) + AUDIT_TEMPLATE_PROXY.md (2026-10-08) +
  AUDIT_TEMPLATE_IMG.md (2026-10-08) + AUDIT_TEMPLATE_RFC.md (2026-11-19) + AUDIT_TEMPLATE_IOP.md (2026-11-19) + AUDIT_TEMPLATE_PRIV.md (2026-11-20) +
  AUDIT_TEMPLATE_DOCS.md (2026-11-20) + AUDIT_TEMPLATE_CONF.md (2026-11-26).
  Not triggered: SUI, SC and SEAL (no chain, no Move, no Seal); WAL (it forwards opaque upload bodies and implements no Walrus semantics; the relay overlay is audited with
  walrus-storage); CF (no Worker; the Worker that calls it is audited with access-gate-gateway); TS, VUE, A11Y and SITE (no pages, no TypeScript); RUST; DB (no database); OPS and HOST;
  PLATFORM (the Deployment, Ingress and policies are cited from `post-bootstrap/walrus-storage/` and belong to `docs/audit/workspace-platform-audit.md`).
**Deployment status:** `v0.0.4` released 2026-12-06 (`main` is `84637f3`, the tag); `config/images.yaml` pins `quay.io/meddleware/relay-origin-proxy:0.0.4`
  `sha256:1ab19f0c…`, the walrus-storage testnet overlay carries the same digest. One replica in namespace `blockchain`; the relay-origin Ingress goes to it since the stage 7 cut-over
  (live 2026-12-04, `docs/auth/IDP_MIGRATION.md`). Cloudflare Access stays the outer lock until stage 10 (FU-0179). Live cluster state was not read for this pass.
**Review date:** 2026-12-10
**Reviewer:** Internal review
**Severity ceiling:** High — once stage 10 removes the Access service token this is the only lock on the relay origin; a bypass would let anyone use the relay and skip the paywall the Worker enforces.
  Realised ceiling at this pass: **Low**; no way past the token and proof checks was found.
**Status:** first full-pass baseline (2026-12-10); F1, F2, F3, F5, F7, F8 and F9 RESOLVED 2026-12-11 in 0.0.6 (FU-0270); F6 RESOLVED 2026-12-12 in 0.0.7 (FU-0271), one MITIGATED, three DEFERRED to open follow-ups, two ADJUDICATED, four Positive

**Go:** `go 1.26.6`, `toolchain go1.26.11` (`go.mod:3-5`); CI uses `go-version-file: go.mod`; the Dockerfile fails the build if the builder's Go differs from the toolchain line (`Dockerfile:22`)
**Modules:** one third-party require, `github.com/meddleware-hq/identity-contract v0.0.6` (the first-party verifier: JWS, claims, DPoP, key cache, discovery, problem details); `go.sum` has its two lines. Everything else is the standard library.
**Entry points:** `cmd/server` (listen `:8080` by default; `-healthcheck` probes `/healthz` on the loopback address)
**Upstreams:** the identity provider's discovery document and key set (in-cluster `http://keycloak.auth.svc.cluster.local:8080` through `OIDC_INTERNAL_BASE`; no credential sent) and the relay
  `http://walrus-storage-relay.blockchain.svc.cluster.local:57391` (no credential sent; locked to this hop by NetworkPolicy)
**Public paths:** `/healthz` only (any method, answers `ok`); every other path needs the token and the proof; there is no method or path allow-list (F2)
**Body cap / timeouts:** no body cap or body deadline in the process (the Ingress sets `client-max-body-size 100m`, `proxy-read-timeout`/`proxy-send-timeout` 120 s); header read 10 s, idle 2 min; key fetch 5 s; per-request verification 5 s (F4)
**Trusted forwarding hops:** none are read: the process takes no client address from any header (it logs none) and sets `X-Forwarded-For` from its own peer, the ingress pod
**Auth role(s):** resource-server verifier of access tokens and DPoP proofs (it issues nothing and holds no secret)
**Identity provider:** Keycloak 26.x through the identity contract v1 (`repos/identity-contract/docs/CONTRACT.md`); client `relay-worker` (`private_key_jwt` ES256, DPoP-bound, scope `relay:upload`, 300 s tokens, `repos/accounts/realm/clients/relay-worker.json`)
**Token formats:** JWT access token, header `typ` `at+jwt`, RS256 (the live provider's default), ES256 or EdDSA allowed; DPoP proof `dpop+jwt`, ES256 or EdDSA
**Signing / client credentials:** none held; the verifier fetches the provider's public keys; the Worker's proof key and client key are outside this repository (`UPSTREAM_OIDC_KEY`, `KEY_CUSTODY.md`)
**Authorization model:** one required scope (`REQUIRED_SCOPE`) and an optional client-id list (`ALLOWED_CLIENT_IDS`); no per-path rule
**Images:** `quay.io/meddleware/relay-origin-proxy` (mirrors: Docker Hub, the private registry, best-effort), tags `0.0.2` to `0.0.4`
**Base images:** build `golang:1.26.11-bookworm@sha256:ea47ee45…` (`Dockerfile:6`); runtime `scratch` plus the builder's CA bundle (`Dockerfile:47,68`)
**Runtime user / FS:** `65534:65534` (`Dockerfile:73`); read-only root, no writable mount (`post-bootstrap/walrus-storage/base/relay-origin-proxy/deployment.yaml`)
**Deployed by:** that base plus `overlays/testnet` (digest from `config/images.yaml`, stamped by `bootstrap/images/sync-manifests.sh`)
**Build args:** `VERSION`, `VENDOR`, `DESCRIPTION`, `SOURCE_URL`, `DOCUMENTATION_URL`, `IMAGE_URL` (labels and version only; none secret)

**Front matter (DOCS, RFC, IOP, PRIV, CONF):**

| Field | Value |
| --- | --- |
| Documentation status | `check-docs.mjs --report relay-origin-proxy` (read-only, 2026-12-10): 27 files, 24 measured, 24 meet the thresholds, header and declaration docs 100 %, 0 TODOs, 0 broken links |
| Required documents | README, CHANGELOG, CONTRIBUTING, LICENSE (0BSD), CLAUDE.md, AGENTS.md, SECURITY.md present; SECURITY.md lacks Supported versions and Disclosure and is stale on two points (F7) |
| Standards spoken | RFC 9449 (DPoP), RFC 9068 (JWT access tokens), RFC 7638 (JWK thumbprint), RFC 7515/7517/7519 (via the verifier), RFC 9457 (problem details), RFC 9110/9112 (HTTP forwarding), OpenID Connect Discovery 1.0, the platform identity contract v1 |
| Deviations | `WWW-Authenticate: DPoP error="invalid_token"` is sent for a request with no credential at all; `403` carries no challenge; no DPoP server nonce (F14); contract section 1's "cache bounded in age" now holds in an outage too (F6, resolved 2026-12-12) |
| Drafts relied on | none (DPoP and JWT access tokens are RFCs; the identity contract is a first-party v1 document) |
| Data a person can take away | none held; nothing is stored |
| Personal data | none stored; request bodies stream through; the log line holds a status, a short code and the method |
| Browser storage / other hosts | none / the identity provider (in cluster) and the relay only |
| Configuration surface | `LISTEN_ADDR`, `OIDC_ISSUER`, `OIDC_INTERNAL_BASE`, `AUDIENCE`, `PUBLIC_URL`, `REQUIRED_SCOPE`, `ALLOWED_CLIENT_IDS`, `ALLOW_INSECURE`, `UPSTREAM_URL`, `REPLAY_CAPACITY` (all read in `internal/config/config.go`; `.env.example` lists eight, README six; F7) |
| Values that can carry a credential | `UPSTREAM_URL` (could carry userinfo), `OIDC_INTERNAL_BASE`, `OIDC_ISSUER`; none is echoed (`config.go:99`, `main.go:39,45`) |
| Echo check | no test asserts it: `TestLoadRefuses` checks only that an error is returned although its comment says the message never repeats a value (F10) |

---

## Executive summary

`relay-origin-proxy` is a small, careful gate and the part that matters is right. Every request but `/healthz` needs exactly one `Authorization: DPoP <token>` and one `DPoP` header; the token is checked
by the shared verifier for type `at+jwt`, a pinned algorithm list, a key found by `kid` in a locally fetched set, issuer, audience, a five-minute ceiling on `exp - iat` and a 30 s skew; the proof must be signed by
the key the token names (`cnf.jkt`), cover this method, address and token hash, be within a minute and be used once; only then are scope and client checked (`handler.go:82-120`). A refusal is one uniform RFC 9457 body
with the reason in the log as a short code; a provider that cannot be reached is a `503`, not a `401`; `Authorization`, `DPoP`, `Cookie` and the Cloudflare Access headers never reach the relay (all re-proved
below by running the tests and by probes in a scratch copy). The image is a static binary in `scratch`, signed, attested and scanned before signing; the Pod is non-root, read-only, no capabilities, no token, with a
NetworkPolicy that admits only the ingress controller and an egress policy that lets it reach only DNS, Keycloak and the relay.

What was found is at the edges, none of it a way past the checks:

- **F1:** SIGTERM does not drain: `ListenAndServe` returns the moment `Shutdown` starts and `main` exits, so every rollout cuts uploads in flight (reproduced).
- **F2:** the proof is compared with the *decoded* path (`%3F` in a path passes a proof signed for the shorter path, reproduced) and the path is forwarded as received, dot segments included; there is no route or method list.
- **F3, F5:** the relay's response headers pass through unfiltered (`Set-Cookie` and CORS reproduced); an empty `ALLOWED_CLIENT_IDS` means every client the provider gives the audience and scope to.
- **F6:** `SECURITY.md` (and the 2026-11-28 sketch) say a cached key set is trusted for at most an hour; the pinned library keeps serving a key indefinitely while the provider is down (reproduced).
- **F7, F8, F9:** documentation drift, no Go-modules entry in Dependabot for the one dependency that is the whole verifier, and no tests for shutdown, paths, response headers, limits or the log.

**Read:** every Go source and test file, the Dockerfile, both scripts, the three workflow files, Dependabot, `.dockerignore`, all repository documents, the pinned verifier module (v0.0.6, read from the module cache),
`CONTRACT.md` sections 1, 2, 5 and 6, the Deployment, Service, NetworkPolicy and Cilium policy, the Ingress and the overlay patches, `config/images.yaml`, the image policy, the realm client file. **Run (2026-12-10, a scratch
`GOCACHE`, offline, local Go 1.27.4 because the module's toolchain 1.26.11 is not installed):** `go vet ./...` (clean), `go test -race -count=1 -cover ./...` (12 tests, 19 refusal cases, all pass; coverage 32.4 % `cmd/server`, 94.3 % `internal/config`, 79.7 % `internal/proxy`),
`check-docs.mjs --report`; five probe tests in a throwaway copy under the scratchpad (path binding, response headers, request headers, stale keys, and a stand-alone copy of the shutdown structure). **Not run:** `golangci-lint` and `govulncheck`
(not installed; CI runs both), the image build, `scripts/check-image-notices.sh`, anything against the cluster, the live provider or the Worker.

**Dispositions (18 findings):** RESOLVED 10 (F1, F2, F3, F5, F7, F8, F9; 2026-12-11, F6, F12; 2026-12-12, and F11; 2026-12-14) · MITIGATED 1 (F4) · DEFERRED 1 (F10) · OPEN 0 · ADJUDICATED 2 (F13, F14) · Positive 4 (F15 to F18). **Counts by severity:** Low 12 · Info 2 · Positive 4.

## Threat model / trust boundaries

| Actor | Holds / proves | Can do | Bounded by |
| --- | --- | --- | --- |
| Anyone on the internet | nothing | send requests to the origin hostname (through Cloudflare, then the Access outer lock) | the token and proof checks; Ingress 5 requests/s per IP, burst 20; Access until stage 10 |
| A party who saw one legitimate request | the token and proof of it | replay it | one-use `jti` in a 120 s cache, `htm`/`htu`/`ath` binding, five-minute token (F13 for a restart) |
| A party who stole only the access token | the token | use it elsewhere | `cnf.jkt` binds it to the Worker's key; a bearer presentation is refused |
| The access-gate Worker | its `private_key_jwt` key and DPoP key | get tokens for scope `relay:upload`, audience this origin; sign proofs | the realm client file; one scope, one audience, `ALLOWED_CLIENT_IDS=relay-worker` |
| The identity provider (Keycloak) | the signing key | mint any token this verifier accepts | out of scope; its keys arrive by discovery and are checked by `kid`; compromise procedure in the provider's audit |
| The relay | its own responses | return any headers and body | credentials never reach it; its response headers are not filtered (F3) |
| Another pod in the cluster | network reach | call the verifier or the provider | `allow-relay-origin-proxy-ingress` admits only `nginx-ingress`; the relay admits only the verifier and the scraper |
| Go toolchain, the module proxy, the verifier library | the code that is compiled | everything in the process | `go.sum`, digest-pinned builder, `-trimpath`, signed image; the library is first-party (F8) |

### Identity and credential matrix (AUTH lens)

| Credential | Holder | Confers | Compromise impact | Rotation / revocation |
| --- | --- | --- | --- | --- |
| Provider signing key (public half) | fetched into the verifier | verify tokens | not a secret; its private half forges tokens the verifier accepts | the provider rotates; a new `kid` is fetched within 30 s; an old key stays trusted while the provider is down, for at most an hour (F6, resolved) |
| Access token (DPoP-bound) | the Worker, in transit | `relay:upload` for 5 minutes | useless without the proof key | short life; never logged |
| DPoP proof | the Worker, per request | the request it names | replay once within 120 s only if the token is also known | one-use `jti`, `htm`, `htu`, `ath` |
| Worker's `private_key_jwt` and proof keys | GitHub secret `UPSTREAM_OIDC_KEY`, custody copy in `relay-worker-key.enc.yaml` | token requests as `relay-worker` | mint tokens and proofs | `KEY_CUSTODY.md`; not held here |

### Forwarding matrix (PROXY lens)

| Actor | Controls | Bounded by |
| --- | --- | --- |
| Client | method, path, query, headers, body bytes and timing | the checks first; hop-by-hop and credential headers stripped (F2, F4 for the gaps) |
| Upstream (relay) | status, headers, body, redirects, timing | no redirect is followed; headers are not filtered (F3); no response-header deadline (F4) |
| Whoever can reach the relay directly | bypass of the gate | the relay admits only `app: relay-origin-proxy` and the scraper (`overlays/testnet/relay-origin-via-verifier.networkpolicy.json`); Access outer lock |

## Severity scale

Critical / High / Medium / Low / Info / Positive (unchanged across the corpus).

## Scope

**In scope (`main` = `84637f3`):** `cmd/server/**`, `internal/**`, `Dockerfile`, `.dockerignore`, `go.mod`, `go.sum`, `scripts/**`, `.github/**`, `.golangci.yml`, `.env.example`, `README.md`, `CLAUDE.md`, `SECURITY.md`,
`CHANGELOG.md`, `CONTRIBUTING.md`. **Read for context:** `identity-contract` v0.0.6 `verifier/{accesstoken,dpop,keyset,discovery,jwt,jwk,problem,errors}.go` and its tests, `CONTRACT.md`; the manifests under
`post-bootstrap/walrus-storage/{base,overlays/testnet}`, `config/images.yaml`, `k8s/base/infrastructure/policy-controller/image-policies.yaml`, `k8s/base/auth/networkpolicy-identity.yaml`, `repos/accounts/realm`, ADR-0016 stage 7.
**Out of scope:** the identity provider, the Worker, the relay and the Ingress controller, the cluster, the live service; the working tree of `identity-contract` has uncommitted changes from another session that were not used (the pin is v0.0.6).

| Command (2026-12-10) | Result |
| --- | --- |
| `go vet ./...` | clean |
| `go test -race -count=1 -cover ./...` | `cmd/server` ok 32.4 %, `internal/config` ok 94.3 %, `internal/proxy` ok 79.7 %; 12 top-level tests (health check 1, configuration 3, handler 8), the refusal table has 19 cases |
| scratch copy with extra probe tests (`internal/proxy/probe_test.go`, not in the repository) | F2 `%3F` accepted with a proof for the shorter path; dot segments forwarded verbatim; F3 `Set-Cookie`, `Access-Control-Allow-Origin`, `Server` returned; hop-by-hop, `Connection`-named and client `X-Forwarded-For` removed, `X-Real-Ip` and `Cf-Connecting-Ip` kept; F6 key still served 72 h into an outage; F1 stand-alone program with the same `main` structure drops an in-flight request on SIGTERM |
| `node scripts/check-docs.mjs --report relay-origin-proxy` | 24 of 24 measured files meet the thresholds |
| `golangci-lint`, `govulncheck`, image build, `check-image-notices.sh`, live checks | **not run** (tools absent or network/cluster needed) |

## Findings

### F1 — SIGTERM does not drain in-flight requests
**Severity:** Low   **Disposition:** RESOLVED 2026-12-11 (relay-origin-proxy 0.0.6, FU-0270)
**Where:** `cmd/server/main.go:57-72`; `post-bootstrap/walrus-storage/base/relay-origin-proxy/deployment.yaml` (`maxUnavailable: 0` rolling update, no `terminationGracePeriodSeconds`).
**Issue:** a goroutine calls `srv.Shutdown` with a 30 s deadline, but `srv.ListenAndServe()` returns `http.ErrServerClosed` as soon as `Shutdown` begins (documented behaviour); the code treats that as normal and `main` returns, so the process exits at once while the goroutine is still waiting. A stand-alone program with the same structure (a handler that sleeps 3 s) lost the in-flight request: `curl` exit 52, and "Shutdown returned" was never printed. No test covers it (`main_test.go` tests only the health check). Go lens GO-M8 and the template's graceful-shutdown row are not met.
**Impact:** every rollout, node drain or image bump cuts the uploads in flight (up to 100 MiB bodies, minutes long) with an empty reply; the Worker sees a failure and the person retries. Availability only; no security property is touched.
**Remediation:** wait for the goroutine (close a `done` channel after `Shutdown` returns and receive from it in `main`), set `terminationGracePeriodSeconds` above the 30 s deadline, and add a test that holds a request open across a signal.

### F2 — The proof is compared with the decoded path, and the path is forwarded as received
**Severity:** Low   **Disposition:** RESOLVED 2026-12-11 (relay-origin-proxy 0.0.6, FU-0270)
**Where:** `internal/proxy/handler.go:109` (`URL: h.cfg.PublicURL + r.URL.Path`), `:43` (`r.SetURL`); the verifier's `sameURL` (`verifier/dpop.go:166-173`, compares `EscapedPath()` of two parsed URLs).
**Issue:** `r.URL.Path` is the percent-decoded path. The concatenation `https://…/x?a` for a request to `/x%3Fa` parses as path `/x` and query `a`, so a proof signed for `/x` verifies for a request whose real path is `/x%3Fa`, and the request is forwarded as `/x%3Fa` (probe: HTTP 200, the relay saw `URI="/x%3Fa"`). The reverse also happens: a path with `%2F` decodes to `/a/b`, so a client that signs the encoded form is refused (fails closed). Separately there is no route or method list and no normalisation: `/a/../x` with a proof for that literal path was forwarded unchanged. PX-M1 requires the path to be normalised and `..`, empty and encoded-separator segments rejected before routing, and the upstream URL built from configuration plus the validated path.
**Impact:** the proof binds the request less tightly than the contract's section 5 states ("`htu` match the request"): one captured proof plus its token could be applied to a sibling path that differs by an encoded `?` or `#` (the attacker needs both, and the one-use `jti` still applies). Anyone holding a valid token can reach every path and method the relay serves; the scope `relay:upload` is not per path (F14).
**Remediation:** build `htu` from `r.URL.EscapedPath()` (and refuse a request where `Path` and `RawPath` disagree), reject `..`, empty and `%2f` segments with `400` before any verification, and state the method and path list the relay needs.

### F3 — Upstream response headers pass through unfiltered
**Severity:** Low   **Disposition:** RESOLVED 2026-12-11 (relay-origin-proxy 0.0.6, FU-0270)
**Where:** `internal/proxy/handler.go:41-57` (no `ModifyResponse`).
**Issue:** a stand-in relay that returned `Set-Cookie`, `Access-Control-Allow-Origin: *` and `Server` had all three delivered to the caller. PX-M3 requires upstream response headers to be filtered (no upstream CORS or cookies, no internal-topology headers). `X-Real-Ip` and `Cf-Connecting-Ip` from the client are also forwarded unchanged (the header policy is a denylist; the relay does not authenticate on them).
**Impact:** the only caller is the Worker, which builds its own answer, so today no browser sees these headers; the relay is first-party and pinned. The rule is defence in depth for the day a second caller exists.
**Remediation:** a `ModifyResponse` that keeps an allow-list (`Content-Type`, `Content-Length`, `Content-Encoding`, `ETag`, `Cache-Control`) and deletes the rest.

### F4 — Inbound and upstream limits rest on the Ingress, not on the process
**Severity:** Low   **Disposition:** MITIGATED (the Ingress and the NetworkPolicy bound it; the process adds none)
**Where:** `cmd/server/main.go:49-55` (no `ReadTimeout`, `WriteTimeout`, `MaxHeaderBytes` or connection cap), `handler.go:41-57` (default transport: no response-header deadline); `post-bootstrap/walrus-storage/base/relay-origin/ingress.yaml` (annotations).
**Issue:** the server sets `ReadHeaderTimeout` 10 s and `IdleTimeout` 2 min; the body is deliberately not time-limited (the comment names the relay and the edge as the bound); `MaxHeaderBytes` is the default 1 MiB; there is no concurrent-connection cap or body cap; the transport to the relay is `http.DefaultTransport` (30 s dial, no response-header or total deadline). PX-M5 and GO-M1 ask the process to bound these itself.
**Impact:** bounded in practice: only `nginx-ingress` can connect (`allow-relay-origin-proxy-ingress`), the Ingress enforces `client-max-body-size 100m`, 120 s read and send timeouts and 5 requests/s per IP, and memory is streaming (128 Mi limit). A stalled relay holds a request until the Ingress gives up at 120 s.
**Evidence:** the compensating controls above; the B.PX-2 table records each value. Revisit with F1's fix (a `WriteTimeout` is wrong for uploads, a `ResponseHeaderTimeout` on the transport is not).

### F5 — An empty `ALLOWED_CLIENT_IDS` allows every client
**Severity:** Low   **Disposition:** RESOLVED 2026-12-11 (relay-origin-proxy 0.0.6, FU-0270)
**Where:** `internal/config/config.go:29,76-82` (`Clients` empty), `handler.go:117` (`len(h.cfg.Clients) > 0 && …`); the Deployment sets `relay-worker` (`deployment.yaml:65-66`).
**Issue:** the strict choice (a list is required) is the safe default the PX lens asks for ("empty allowlists, strictest mode"); here an unset or blank value turns the client check off, so any client the provider gives this audience and scope may call. The audience and scope are mapped per client in the realm, which is the first control; this is the second.
**Impact:** none while the manifest sets the value; a typo in the variable name, a dropped line in an overlay (the mainnet relay overlay is not written yet, FU-0247) or an empty ConfigMap value would silently widen the check.
**Remediation:** require a non-empty list, or an explicit `ALLOWED_CLIENT_IDS=*` to mean any, and add the refusal to `TestLoadRefuses`.

### F6 — The pinned key cache keeps serving keys during a provider outage; the documents say at most an hour
**Severity:** Low   **Disposition:** RESOLVED 2026-12-12 (FU-0271; 0.0.7 pins identity-contract v0.0.9)
**Where:** `identity-contract v0.0.6` `verifier/keyset.go:79-90` (after a failed refresh `s.keys[kid]` at line 89 is still returned), test `TestKeySetKeepsOldKeysWhenTheProviderIsDown`; `SECURITY.md:28` ("A cached key set is trusted for at most an hour"); `CONTRACT.md` section 1 ("the cache is bounded in size and age"); the 2026-11-28 sketch of this audit.
**Issue:** `DefaultMaxAge` makes a lookup try a refresh after an hour, but when that fails and keys are held the old key is returned. A scratch test with the verifier's own clock option: a key fetched, the provider down, 72 hours later `Key()` returned the key with no error. The library's comment says this is intended ("a provider outage must not log everyone out"). The proxy's `503` appears only for an unknown `kid` (`handler.go:102-104`, `Provider.Failing()`).
**Impact:** a signing key the provider retired or revoked stays trusted for as long as the provider is unreachable from this Pod (tokens still need five-minute lifetimes, DPoP and the scope); the invariant in `SECURITY.md` is not true as written. The `identity-contract` audit (F4, "never trusted older than an hour") repeats the claim.
**Remediation:** decided 2026-12-12 (maintainer, FU-0271): fail closed one hour after the last successful refresh, with an optional longer bound an operator may set. `identity-contract` v0.0.9 changes the Go verifier (and adds `WithMaxAge`; the Rust crate already behaved so), with a test that holds a key served just inside the hour and refused at the hour and 72 hours into an outage; this module pins it. Once the keys are an hour old and the provider is still down, the handler's existing branch answers `503` (`Provider.Failing()`), not an allow. `SECURITY.md` is true as written.

### F7 — Documentation drift: `SECURITY.md`, comments, tags and the configuration reference
**Severity:** Low   **Disposition:** RESOLVED 2026-12-11 (relay-origin-proxy 0.0.6, FU-0270)
**Where:** `SECURITY.md:24` (says the algorithm is pinned to "ES256 and EdDSA"; `handler.go:96-98` and CHANGELOG 0.0.3 accept the contract's list including RS256) and `:28` (F6), no Supported versions or Disclosure section (the template lists five); `Dockerfile:15-16` ("Stdlib-only module: there is no go.sum") and `scripts/third-party-licenses.sh:5` ("the module is standard-library only") against `go.mod:7` and `go.sum`; `post-bootstrap/walrus-storage/base/relay-origin-proxy/deployment.yaml:45` (tag `0.0.3`) and `docs/auth/IDP_MIGRATION.md:40` (0.0.3) against `config/images.yaml` (0.0.4; the overlay digest wins, so the running image is right); `.env.example` omits `PUBLIC_URL` and `ALLOW_INSECURE`, the README names six of ten variables and `PUBLIC_URL` appears only in `config.go` and `CLAUDE.md`; the README has no run or upgrade section (the FU-0170 list names it).
**Issue:** the statements are individually small and each can mislead a reporter, an operator or an agent; the template says `SECURITY.md` must not contradict the audit.
**Impact:** a reporter reads an invariant that is out of date; a self-hoster cannot find `PUBLIC_URL`, which sets the proof address and so decides whether every request is refused.
**Remediation:** correct the five items, add the two missing `SECURITY.md` sections, list all ten variables with type, default and effect in the README and `.env.example`, and add the run and upgrade notes (FU-0170 tracks the fleet-wide run and upgrade gap).

### F8 — Dependabot does not watch Go modules, and the one module is the whole verifier
**Severity:** Low   **Disposition:** RESOLVED 2026-12-11 (relay-origin-proxy 0.0.6, FU-0270)
**Where:** `.github/dependabot.yml` (ecosystems `docker` and `github-actions` only); `go.mod:7`.
**Issue:** the base template requires an update configuration for every ecosystem the repository uses, Go modules included. A fix released in `identity-contract` (for example the stated-`alg` rule the contract's section 2 asks for, which v0.0.6 does not enforce and which is in uncommitted work in the library's working tree) produces no pull request here. The Go toolchain line is moved by hand on purpose (D52).
**Impact:** the security-relevant code of this service can lag its source without a prompt.
**Remediation:** add `package-ecosystem: gomod`, weekly, grouped, with the `golang` toolchain ignored as for the Dockerfile.

### F9 — Tests do not cover shutdown, paths, response headers, limits or the log
**Severity:** Low   **Disposition:** RESOLVED 2026-12-11 (relay-origin-proxy 0.0.6, FU-0270)
**Where:** `internal/proxy/handler_test.go`, `cmd/server/main_test.go`; coverage figures in Section C.
**Issue:** the refusal table, replay, duplicate headers, provider outage, credential stripping and RS256 cases are strong; missing are: a signal during a request (F1), a `..`, encoded-separator or `%3F` path (F2), a relay that sends `Set-Cookie`, CORS or a redirect (F3; a `302` to a foreign origin is untested although `ReverseProxy` does not follow it), a `Connection`-named header, an oversized or stalled body and a stalled relay (F4), a log-capture test that seeds a token and a proof and asserts neither reaches a log line (PRIV), a blank `ALLOWED_CLIENT_IDS` (F5), key rotation through the provider (an unknown `kid` triggering a refresh) and a held key after an outage (F6). `cmd/server` is at 32.4 %.
**Impact:** the properties that hold today are not pinned against regression; two of the findings above were found only by probes.
**Remediation:** add the cases above, one per property; the probes used here are a start.

### F10 — The configuration "never echoes a value" claim is not asserted, and examples name real hosts
**Severity:** Low   **Disposition:** RESOLVED 2026-12-12 (FU-0270: `TestLoadRefuses` now fails when a refusal repeats a value the operator supplied; `.env.example` uses example names)
**Where:** `internal/config/config_test.go:30-52` (comment: "the message never repeats a value"; the loop checks only `err == nil`); `.env.example`, `deployment.yaml` (real hostnames).
**Issue:** the code is right: every configuration error names the key (`config.go:52-54,74,88,99`), `main.go` logs `err.Error()` of those and a fixed "provider settings refused", and no `Debug` or `%v` of the configuration exists. The CONF lens asks for an echo test that feeds a URL with userinfo, a token in the path and a key in the query for each key that can carry a credential (`UPSTREAM_URL`, `OIDC_INTERNAL_BASE`, `OIDC_ISSUER`) and asserts none of the parts appears; none exists. `.env.example` names the production issuer, the origin hostname and the cluster-internal service names where the lens asks for reserved names.
**Impact:** none today; a later edit could echo a value without a test failing. The hostnames are not secret (the origin hostname is public DNS behind the verifier, and the audience is in the public contract) but are real deployment values in a public example.
**Remediation:** add the echo test and use `example.com` names in `.env.example`; FU-0202 is the fleet pass that adds CONF deltas to finished repositories.

### F11 — No metric or alert on refusals or provider failures
**Severity:** Low   **Disposition:** RESOLVED 2026-12-14 (FU-0281, in 0.0.8; the end-to-end outage is also watched by apps/relay-path-probe and the RelayPathProbeFailing alert, FU-0260)
**Where:** `internal/proxy/handler.go:72` (one log line per refusal), no metrics endpoint; FU-0260 (no alert fired for 29 hours of relay `502`s).
**Issue:** the verifier counts nothing: a rise in `401` (a rotated key, a changed audience), `403` (a lost scope) or `503 keys` is visible only in logs, and FU-0260 records that nothing watches the public relay path. The 2026-12-05 loss of the `relay:upload` scope produced a `502` at the Worker, not here, but the same blind spot applies.
**Impact:** an outage of the stage 7 path is found by a user. **Remediation:** done 2026-12-14: a refusal counter by status and code (the code from a closed set, `other` for anything else, so no label comes from a request) on a second listener (`METRICS_LISTEN`, default `:9102`), scraped by annotation, with alerts on a rise in `503 keys`, in refused good credentials (`403`) and in refused tokens (`401` other than a missing credential): the workspace's `RelayOrigin*` rules in `alerts.yaml`, unit-tested. Tests: `internal/proxy/metrics_test.go`.

### F12 — Image admission does not cover the `blockchain` namespace in git
**Severity:** Low   **Disposition:** RESOLVED 2026-12-12 (FU-0261)
**Where:** `k8s/base/infrastructure/policy-controller/image-policies.yaml:376-398` (a `ClusterImagePolicy` for this image exists); `post-bootstrap/walrus-storage/overlays/testnet/namespace.yaml` carries the Pod Security labels but not `policy.sigstore.dev/include`.
**Issue:** the policy that would check the keyless identity (`docker-publish.yml@refs/tags/v*`) is not applied to the namespace the verifier runs in; only the digest pin protects the Pod (FU-0261 lists `blockchain`). The live label was not read.
**Impact:** a wrong digest in the overlay would not be refused for a missing signature. **Remediation:** done 2026-12-12 (FU-0261): `blockchain` carries `policy.sigstore.dev/include=true` in git (`post-bootstrap/walrus-storage/overlays/testnet/namespace.yaml`) and on the node, its two Walrus images are on `admitted_third_party`, and a server-side admission dry run refuses an unsigned image there and admits this one; the 0.0.7 rollout itself ran with admission on.

### F13 — The replay cache is per process; the Deployment has one replica on purpose
**Severity:** Info   **Disposition:** ADJUDICATED
**Where:** `handler.go:59` (`NewMemoryReplayCache`), `verifier/dpop.go:24-63`; `deployment.yaml:17-20` (one replica, comment).
**Issue:** a second replica would accept a proof once more, so the manifest fixes one replica and says why; a restart empties the cache, so a proof still inside its 120 s validity (60 s either side of `iat`) could be replayed once if the attacker also holds the token and sees the request. A full cache of unexpired entries refuses new proofs (fail closed, `dpop.go:50-59`); at `REPLAY_CAPACITY` 10000 and 5 requests/s per IP that needs many sources. A full cache is scanned under the lock on each insert (O(n) at the 10 million ceiling).
**Impact:** none realistic: replay needs the token (5 minutes), the exact method and path, and a restart inside the window, and the relay is single-node. A shared cache is the scale-out path the manifest names.

### F14 — DPoP and error-shape details that follow the contract rather than the letter of the RFCs
**Severity:** Info   **Disposition:** ADJUDICATED
**Where:** `verifier/problem.go:27-36`, `dpop.go:157-161`; `handler.go:84-91,114-119`.
**Issue:** (a) the `401` challenge is `DPoP error="invalid_token"` for every refusal including a request with no credential at all, where RFC 6750 section 3.1 asks for no error code (contract section 6 sets the uniform form); (b) a `403` for scope or client carries no `WWW-Authenticate` and no `insufficient_scope`; (c) no server-provided DPoP nonce is required, so a proof can be made up to 60 s ahead (RFC 9449 section 8 makes the nonce optional; here the window and the one-use `jti` bound it); (d) the optional `algs` challenge parameter is not sent (from memory of RFC 9449 section 7.1, not re-read offline); (e) one scope covers every path and method of the relay; (f) the proof algorithms are ES256 and EdDSA only while tokens may be RS256 (the provider's default per RFC 9068).
**Impact:** none for the one caller, which is ours; the uniform refusal is the stated purpose (contract section 6). **Evidence:** the contract's checked-against list (RFC 9449, 9068, 9457, 9700, status checked 2026-11-20); RFC numbers were not re-checked on rfc-editor.org in this pass (no network).

### F15 — Positive: token and proof verification
**Severity:** Positive
**Where:** `handler.go:82-120`; `verifier/accesstoken.go`, `dpop.go`, `jwt.go`, `jwk.go`; `handler_test.go:255-350,431-470`.
**Evidence:** exactly one `Authorization` and one `DPoP` header, scheme `DPoP` only (a bearer token is refused, `strings.EqualFold`, no stray spaces); a 16 KiB token cap; `typ` `at+jwt` (an ID token is refused); the algorithm from a pinned list compared exactly, never from configuration; the key from a `kid` lookup in a set the provider published (no `jku`, `x5u` or embedded key for tokens), a key of the wrong type or under 2048 bits or with a private member refused; issuer by string equality, `aud` must contain the configured audience, `exp - iat` at most 300 s, skew 30 s; the proof: `typ` `dpop+jwt`, the embedded key's thumbprint equal to `cnf.jkt` in constant time (a token without `cnf` never matches), `htm`, `htu`, `iat` within 60 s, `ath` equal to the token hash, one-use `jti` recorded last so a failing proof takes no slot; scope and client after. Tests: 19 refusal cases (alg none, HMAC, ID token, wrong key, other issuer, audience, expiry, lifetime, no `cnf`, wrong `cnf`, wrong method, address, token, scope, client), replay, duplicate headers, three RS256 confusion cases, the provider outage.

### F16 — Positive: nothing credential-bearing reaches the relay, refusals say nothing, the log holds no secret
**Severity:** Positive
**Where:** `handler.go:41-57,64-75`; `verifier/problem.go`; `main.go:34-35`.
**Evidence:** `Authorization`, `DPoP`, the three Cloudflare Access headers and `Cookie` are deleted before forwarding (test and probe), hop-by-hop and `Connection`-named headers are removed by `ReverseProxy`, a client's `X-Forwarded-For` is replaced (probe), no redirect is followed, a failure to reach the relay is a fixed `502` problem body. Every refusal is `application/problem+json` with `type: about:blank`, a status and a title only, `Cache-Control: no-store`, and for `401` a `WWW-Authenticate` challenge; the table test asserts no check name appears in the body. The only log lines are `refused` (status, code, method), `relay unreachable`, `listening` (address, version) and configuration errors: no token, proof, claim, path, query or address.

### F17 — Positive: configuration fails closed
**Severity:** Positive
**Where:** `internal/config/config.go`; `main.go:37-47`.
**Evidence:** no default for `AUDIENCE` or `REQUIRED_SCOPE`, one scope value only, `OIDC_ISSUER`, `AUDIENCE` and `PUBLIC_URL` must be https with a host and no query or fragment unless `ALLOW_INSECURE=1`, `UPSTREAM_URL` must be http(s) with a host, `REPLAY_CAPACITY` 100 to 10,000,000; a refusal exits with status 2 before listening. The key and discovery calls have a 5 s timeout, follow no redirect, read at most 1 MiB, require the discovery `issuer` to equal the configured issuer and the keys URL to be https (the in-cluster rewrite changes only the origin, `provider.go:45-62`).

### F18 — Positive: the image, the release and the Deployment
**Severity:** Positive
**Where:** `Dockerfile`, `.github/workflows/{go-ci,docker-publish}.yml`, `deployment.yaml`, `networkpolicy.yaml`, `service.yaml`.
**Evidence:** builder by digest and checked against the `go.mod` toolchain, `CGO_ENABLED=0`, `-trimpath`, version injected, architecture asserted, `scratch` runtime with licence notices, non-root, `.dockerignore` keeps `.env*`, keys and `.git` out; CI runs golangci-lint v2.13.0, `go vet`, `-race`, `govulncheck` v1.8.0 and a Trivy filesystem scan, and the tag workflow calls the same file; actions by full SHA; `contents: read` with `id-token` and `attestations` on the publish job only; Trivy on the pushed digest before cosign signing, SPDX attestation, provenance, a `cosign verify` command that pins the workflow identity, the private mirror is the only `continue-on-error` job. The Pod is `runAsNonRoot`, read-only root, no capabilities, no privilege escalation, `RuntimeDefault` seccomp, no service-account token, requests and limits set, probes on `/healthz`; the namespace is Pod Security `restricted`; ingress is the ingress controller only and egress is DNS, Keycloak `:8080` and the relay `:57391`.

---

## Section A — Invariant verification matrix

| # | Invariant | Enforced / asserted at | Proven by | Status |
| --- | --- | --- | --- | --- |
| I1 | No request but `/healthz` reaches the relay without a valid DPoP-bound token and a fresh proof for exactly that request | `handler.go:82-120` | `TestRefusals` (19), `TestForwardsAGoodRequest…` | HOLDS (path binding: F2) |
| I2 | A bearer token or a second credential header is refused | `handler.go:84-91` | refusal table, `TestDuplicateCredentialHeadersAreRefused` | HOLDS |
| I3 | The algorithm comes from a pinned list, never from the token; `none`, HMAC and RS/ES confusion fail | `accesstoken.go:75,99`, `jwt.go` | alg none, HMAC, three RS256 cases | HOLDS |
| I4 | The token is bound to the proof key and the proof to this method, address and token | `dpop.go:112,141,153` | refusal table | HOLDS for the decoded path (F2) |
| I5 | A proof works once | `dpop.go:125`, replay cache | `TestAProofIsUsedOnce` | HOLDS per process (F13) |
| I6 | The refusal never says which check failed; reasons only in the log | `problem.go`, `handler.go:72` | refusal table body check | HOLDS |
| I7 | No credential header reaches the relay | `handler.go:44-47` | `TestForwardsAGoodRequestWithoutItsCredentials` | HOLDS |
| I8 | A provider outage is a `503` for an unknown key, never an allow | `handler.go:102-104` | `TestProbeAndProviderOutage` (empty cache only) | HOLDS (cached keys: bounded at an hour, F6 resolved) |
| I9 | A relay failure is a fixed `502` with no detail | `handler.go:54-57` | `TestUnreachableRelayIs502` | HOLDS |
| I10 | The process drains in-flight requests on SIGTERM | `cmd/server/main.go` (`serve`) | `TestServeDrainsRequestsInFlight` | HOLDS (F1 resolved) |
| I11 | Upstream response headers are filtered | `internal/proxy/handler.go` | `TestOnlyAllowedResponseHeadersCrossTheVerifier` | HOLDS (F3 resolved) |
| I12 | The path is normalised and the proof compared with the exact path | `internal/proxy/handler.go` | `TestAnAmbiguousTargetIsRefused`, `TestTheProofIsBoundToTheRequestPath` | HOLDS (F2 resolved) |
| I13 | Configuration that would weaken the check stops start-up | `config.go` | `TestLoadRefuses`, `TestInsecureSwitch`, `TestAnEmptyClientListIsRefused` | HOLDS (F5 resolved) |
| I14 | No secret, token or address is logged | `handler.go:72`, `main.go` | `TestNoCredentialIsLogged` | HOLDS (F9 resolved) |

## Section B — Supply-chain, publish-authority & capability matrix

### B.1 Dependency & CVE risk

| Dependency | Pinned | Liveness? | CVE / audit status | Notes |
| --- | --- | --- | --- | --- |
| `identity-contract` (verifier) | `v0.0.6`, `go.sum` | every request (keys: fails closed when none cached) | first-party; audit `repos/identity-contract/docs/audit/identity-contract-audit.md` (2026-12-04); F6, F8 here | the whole verification path |
| Go standard library | `go1.26.11` | everything | `govulncheck ./...` in CI (not run here) | `net/http`, `httputil.ReverseProxy`, `crypto/*` |
| identity provider (Keycloak) | n/a | keys and discovery: cached ≤ 1 h while up, kept while down (F6) | the provider's audit | fails closed when no key is held |
| the relay | `testnet-v1.61.0` | forwarding; `502` when down | the walrus-storage audit | |
| `golang:1.26.11-bookworm` (build only) | digest | build only | Trivy at release | CA bundle copied into `scratch` |

### B.2 Publish authority, capabilities & secret custody

Image publish: `QUAY_*`, `DOCKERHUB_*` secrets and keyless cosign on a `v*` tag after the CI file runs as a reusable workflow; the private-registry mirror is best-effort (`continue-on-error`, FU-0009); no module is published.
CI and release integrity: actions pinned (holds); least privilege (holds); tag-gated (holds; a re-run of a tag rebuilds and overwrites the mutable tag with a new digest, harmless because deployments pin the digest); release gate equals CI (holds, `workflow_call`);
automated updates (docker and actions, **no Go modules**: F8); secrets not echoed (no `set -x`; holds); real funds N/A; test-only modes: `ALLOW_INSECURE=1` is a runtime switch present in the production binary, refused by default and not set by the manifest (the plain-http issuer path cannot be proven absent from the artifact).

### B.AUTH-1 Key and credential inventory

See the matrix above: no private key and no client secret is held; the provider's public keys are fetched; rotation of the provider's key is picked up on an unknown `kid` (at most one fetch per 30 s). Not tested here: F9.

### B.AUTH-2 Client and authorization inventory

| Client | Type, grant, method | Redirect URIs | Scopes | Owner | Last reviewed |
| --- | --- | --- | --- | --- | --- |
| `relay-worker` | confidential, client credentials, `private_key_jwt` ES256, DPoP-bound, `access.token.lifespan` 300 | none (no browser flow) | `relay:upload`, audience `https://walrus-storage-relay-origin.meddleware.dev` | the access-gate Worker | 2026-12-10 (realm file read; live realm not read) |

### B.AUTH-3 Protocol conformance

RFC 9449 DPoP (proof checks as above; no server nonce: F14), RFC 9068 (`at+jwt`, required claims `iss sub aud exp iat jti client_id scope`), RFC 7638 thumbprints; pinned by `handler_test.go` and by the verifier's vectors in `identity-contract`. Deviations: F14.

### B.PX-1 Route and header policy

| Route / path | Methods | Auth | Forwarded request fields | Stripped (both ways) | Response fields kept | Cache |
| --- | --- | --- | --- | --- | --- | --- |
| `/healthz` | any | none | answered locally (`ok`) | n/a | `Cache-Control: no-store` | no-store |
| every other path | any (no list: F2) | DPoP token + proof, scope, client | method, path as received, query, body, headers except those stripped; `X-Forwarded-For/Host/Proto` rebuilt from the peer; `Host` from `UPSTREAM_URL` | `Authorization`, `DPoP`, `Cf-Access-Jwt-Assertion`, `Cf-Access-Client-Id`, `Cf-Access-Client-Secret`, `Cookie`, hop-by-hop and `Connection`-named fields, client `Forwarded`/`X-Forwarded-*`; response: nothing stripped (F3) | all (F3) | none set |

### B.PX-2 Limits

| Limit | Value | Where enforced | Test |
| --- | --- | --- | --- |
| header-read · body-read · idle | 10 s · none · 2 min | `main.go:53-54` | none (F9) |
| request body cap | none in the process; 100 MiB at the Ingress | `ingress.yaml` | none |
| concurrent connections | none in the process; 128 Mi memory limit, streaming | `deployment.yaml` | none |
| upstream connect · response · total | 30 s dial (default transport) · none · none; 120 s at the Ingress | `handler.go:52` | `TestUnreachableRelayIs502` (refused connection only) |
| verification and key fetch | 5 s each | `handler.go:92`, `provider.go:78` | `TestProbeAndProviderOutage` |
| replay entry lifetime | 120 s (2 × the 60 s window); capacity 10,000 (100 to 10,000,000) | `dpop.go:125`, `config.go:84-90` | `TestAProofIsUsedOnce`, `TestLoadRefuses` |

### B.RFC-1 Standards inventory

| Standard | Role | Where | Evidence |
| --- | --- | --- | --- |
| RFC 9449 DPoP | implements (resource server) | `handler.go:109`, `dpop.go` | refusal table; F2, F14 |
| RFC 9068 JWT access tokens | consumes | `accesstoken.go` | refusal table |
| RFC 7638 JWK thumbprint | consumes (`cnf.jkt`) | `dpop.go:112`, `jwk.go` | "bound to another key" |
| RFC 7515, 7517, 7519 | consumes | `jwt.go`, `jwk.go` | the library's vectors |
| RFC 9457 problem details | produces | `problem.go` | `Content-Type` asserted per refusal |
| RFC 9110, 9112 (forwarding) | implements | `httputil.ReverseProxy` | hop-by-hop probe; F2, F3 |
| OpenID Connect Discovery 1.0 | consumes | `discovery.go` | `discovery_test.go` (library) |
| The identity contract v1 | implements (sections 1, 2, 5, 6) | whole service | F6, F14 |

Drafts relied on: none. Obsoleted RFCs cited: none (RFC 9457 obsoletes RFC 7807, cited as 9457). RFC numbers come from the contract's list checked 2026-11-20; not re-checked in this pass. `security.txt` and `robots.txt` (RFC-M5): not served; the host is an origin that answers `401` to every path and is not a public site (the zone's policy is the platform audit's).

### B.IOP, B.PRIV, B.CONF, B.DOCS — inventories

**Export and exit (IOP).** Nothing is stored; nothing to export. Dependencies: Keycloak (exit-register row "Keycloak", low lock-in by design: any provider that passes the contract suite) and the relay. Exit is `OIDC_ISSUER`
plus the contract's claims (`typ at+jwt`, `client_id`, `scope`, `cnf.jkt`); no drill was run. The API is "the relay's API behind a DPoP gate"; there is no API of its own to version. A successor can run it from the repository and the manifests (the README lacks run and upgrade notes: F7).
**Personal data (PRIV).** None stored. A request body (an upload, which may be a person's file) streams through memory and is never logged. The log line is status, code, method; no address, path, query, header or claim. The verifier sets `X-Forwarded-For` to its peer, so the relay no longer sees the visitor's address from that header (the record of processing P4 says the relay's address handling was "to verify"; `X-Real-Ip` and `Cf-Connecting-Ip` still pass, F3). Go's default server error log would print a peer address on a handler panic. Not in draft 07 or the storage ledger by name (no personal data is held). Log retention is the node's (FU-0162). B.PRIV-3 log review not done.
**Configuration (CONF).** Ten variables, all read in one file and validated before listening, a rejection names the key; defaults fail closed except the client list (F5); no secret exists; `.env.example` is one place but incomplete (F7); echo test missing (F10); duplicated literals (B.CONF-3): the audience appears in the realm client, the Deployment, `.env.example`, the Worker's settings and the contract text, and the relay port `57391` in four manifests, with no equality test across repositories (the stage 7 paywall run is the only check).
**Documentation (DOCS).** Ledger figures in the front matter; commands run in Scope; the drift is F7; B.DOCS-2: the README's `go test -race ./...` and `go build ./cmd/server` and `go vet` were run (the first two via the test command above).

## Section C — Test-coverage & hermetic/live split

### C.1 Coverage grade — B−

| Dimension | Assessment |
| --- | --- |
| Happy path | covered: a PUT with a body reaches the relay, an RS256 token is accepted |
| Error paths | wide for the credential checks (19 cases, replay, duplicates, outage, relay down, RS256 confusion); none for shutdown, paths, response headers, limits (F9) |
| Boundary | token lifetime and skew by table; configuration bounds; no body or path boundary tests |
| Security-relevant | alg none, HMAC, ID token, wrong key, wrong binding, replay, no secret in the body; no log-capture test |

Counts (2026-12-10, fresh run): Go **12 tests** pass under `-race` (19 refusal cases); coverage `cmd/server` 32.4 %, `internal/config` 94.3 %, `internal/proxy` 79.7 %. CI adds `golangci-lint` (v2.13.0 with `revive` doc rules), `govulncheck` and Trivy (not run here).

### C.2 Hermetic vs. live

| Path | Hermetic? | Where else |
| --- | --- | --- |
| Token, proof, replay, forwarding, configuration | yes (fake provider, stand-in relay) | CI |
| Key refresh on rotation, outage over time | library tests; not here | `identity-contract` |
| Origin lock (a direct request without the credential is refused) | no | the daily Origin lock workflow in access-gate-gateway treats this verifier's `401` + `WWW-Authenticate: DPoP` as a pass (FU-0035; not re-read or run here) |
| The Worker's real token and proof, the live realm | no | stage 7 paywall run 11/11 on 2026-12-04 (per `IDP_MIGRATION.md`); not repeated here |
| Image start, `-healthcheck`, signature verification | no | `check-image-notices.sh` builds only; not run |

## Section D — Deployment-readiness gates

### pre-localnet
- [x] builds, vet, tests green — `go vet` clean, `go test -race` 12 pass
- [x] no secrets in source or image — none exists; `.dockerignore` excludes `.env*`
- [ ] server timeouts, limits and graceful shutdown as the Go lens requires — F1, F4
- [x] `golangci-lint` and `govulncheck` green — both jobs of `go-ci.yml`, green on `main`

### pre-testnet
- [x] SECURITY.md present
- [x] `SECURITY.md` true to the code and complete — F6, F7 (the key cache's one hour; reporting and disclosure sections)
- [x] every protected route's check stated and tested; tokens fully verified — I1 to I9
- [x] route, method and path policy; response-header filter — F2, F3 (`TestAnAmbiguousTargetIsRefused`, `TestTheProofIsBoundToTheRequestPath`, `TestOnlyAllowedResponseHeadersCrossTheVerifier`)
- [x] Go modules under automated updates — F8 (the `gomod` entry in `dependabot.yml`)
- [x] image signed, attested, scanned before signing, deployed by digest — F18
- [x] image admission applies to the namespace — F12, FU-0261 (2026-12-12)

### pre-mainnet
- [ ] mainnet relay overlay with its own audience, scope and client list written and applied — FU-0247, FU-0058 (the maintainer's, after the publish)
- [ ] Cloudflare Access removed and the origin lock re-checked negatively on a schedule — FU-0179 (stage 10), FU-0035
- [x] an alert on the origin path — FU-0260 (the relay-path probe and RelayPathProbeFailing); [x] a refusal counter and its alert — FU-0281 (`relay_origin_proxy_refused_total`, 0.0.8)
- [x] key-cache age in an outage decided — F6 (at most an hour, then `503`: `SECURITY.md` invariant 5)
- [ ] external review of the forwarding path (informational, ADR-0009) — FU-0018

## Cross-project themes

- **Supply chain & release integrity:** one first-party module, `go.sum`, digest-pinned builder, signed and attested image, actions by SHA; no Go-modules updater (F8); admission for this namespace in force since 2026-12-12 (F12).
- **Wire-format coupling & conformance vectors:** the token, proof and problem formats are defined by the identity contract and tested by `identity-contract`'s vectors and conformance suite; this service adds a table of refusals. Worker side: `access-gate-gateway` (its own audit).
- **On-chain-truth boundary:** no chain data; the token's scope and client are the provider's decision.
- **Chain-access layering:** not applicable (no chain access). **Deployment readiness:** Section D. **Versioning:** patch-only until mainnet; no deprecation findings raised.

## Normative requirements (MUST / MUST NOT)

- **GO-M1, M2** timeouts and bounds: header read and idle set; body and upstream response deadlines rest on the Ingress (F4, MITIGATED). **GO-M4, M5** token verification and no secret in logs (hold: F15, F16). **GO-M6** no client address is used (holds). **GO-M7** `go vet` and `-race` pass here, lint and `govulncheck` in CI. **GO-M8** graceful shutdown (not met: F1).
- **AUTH-M1** pinned algorithm, local key set by `kid`, bounded skew (holds; the age of a cached key: F6). **AUTH-M3** five-minute ceiling enforced (holds). **AUTH-M4** fail closed when the provider is down (holds for unknown keys). **AUTH-M8** client credentials stripped (holds). **AUTH-M10** uniform errors, no credential in logs (hold); abuse limits are the Ingress's.
- **PX-M1** route and path policy (not met: F2). **PX-M2** hop-by-hop removed and forwarding fields rebuilt (hold). **PX-M3** response headers filtered (not met: F3). **PX-M4** no redirect followed with credentials (holds: none attached, none followed). **PX-M5** inbound and upstream bounds (F4). **PX-M6** fixed `502`/`503` (holds). **PX-M7** admission state: replay only, fail-closed when full (holds; F13). **PX-M8** origin lock (NetworkPolicy; negative check FU-0035). **PX-M9** invalid configuration fails start-up (holds); defaults strict except F5.
- **IMG-M1 to M8** (hold; M6 admission F12, resolved). **RFC-M1, M2, M4** (hold; deviations F14). **CONF-M3, M4, M7** validated early, never echoed (holds in code; the test and the example names: F10; the variable list: F7). **DOCS-M3, M6** (not met: F7).

## Implementation suggestions (SHOULD / MAY)

- **S1** Fix F1 first (a done channel and a grace period) and add the signal test. **S2** Compare the proof with `EscapedPath()`, reject dot and empty segments, add a response-header allow-list (F2, F3).
- **S3** Require `ALLOWED_CLIENT_IDS` (F5). **S4** A `ResponseHeaderTimeout` on the transport and a `MaxHeaderBytes` (F4). **S5** A refusal counter and an alert (F11). **S6** Add `gomod` to Dependabot (F8).
- **S7** A log-capture test and a configuration echo test (F9, F10). **S8** Move the replay cache to a shared store only when a second replica is needed (F13). **S9** Send the `algs` parameter and consider a server nonce if the proof window ever widens (F14).

## Open questions (`OQ#`)

- **OQ1** Should the key cache have a hard maximum age even during a provider outage (the verifier then answers `503` for every request until the provider returns), or is serving a retired key until the provider returns the accepted trade (F6)?
- **OQ2** Should the scope become per path or method (for example `relay:upload` for the upload routes only) when the mainnet relay overlay is written, or does one scope stay (F2, F14)?

## Risks (residual)

- The verification code is a shared library: a flaw there reaches this service, and the pin moves only by hand until F8 is fixed.
- One replica and an in-memory replay cache: a restart or crash empties it (F13); scaling out needs a shared cache.
- After stage 10 this verifier is the only lock on the relay origin; its failure modes (a wrong audience, a lost scope, a rotated key) are visible only in logs until FU-0260 lands.
- The provider's key set is fetched over plain HTTP inside the cluster; it is protected by the egress and ingress policies and Cilium's WireGuard encryption (`workspace-platform-audit.md`), not by TLS.

## Re-verification log

- 2026-11-28 — first sketch written with the code (35 lines: threat table, standards list, IOP and PRIV notes; "none open").
- 2026-12-10 — first full pass in the standard structure; replaces the sketch. Facts kept after checking: refusal logging (status, code, method; verified), credential stripping (verified), five-minute ceiling (verified), uniform RFC 9457 body (verified); not kept as written: "keys cached for at most an hour" (F6), the standards table (now B.RFC-1), "none is open". Ran: `go vet`, `go test -race -cover` (12 tests), `check-docs.mjs --report`, five scratch probes. Not run: lint, `govulncheck`, image build, anything live. 18 findings: F4 MITIGATED; F10, F11, F12 DEFERRED to FU-0202, FU-0260, FU-0261; F1, F2, F3, F5, F6, F7, F8, F9 OPEN (follow-ups proposed); F13, F14 ADJUDICATED; F15 to F18 Positive.

## Pre-save consistency checklist (this pass)

- [x] Section A statuses match the findings (I10, I11, I12 GAP beside OPEN F1, F3, F2; I4, I5, I8, I13 carry their finding in the status). [x] The `**Template:**` line cites the base and every triggered lens at the registry date.
- [x] The four-part closing is in order and the open questions stay open. [x] Section D boxes match the findings they cite. [x] The executive summary matches the dispositions. [x] Counts come from commands run; the rest is marked not run.

## Re-verification 2026-12-11 (0.0.6)

Fixed in one patch, each with its test: F1 `serve` drains requests in flight and `main` returns only after it (`TestServeDrainsRequestsInFlight`); F2 a dot segment in any spelling or an encoded `?` or `#` in the path is refused with 400 before any credential is read, and the proof is compared with the escaped path (`TestAnAmbiguousTargetIsRefused`, `TestTheProofIsBoundToTheRequestPath`; the identity contract's verifier treats percent-encoding equivalents as one address, so a proof for the decoded spelling of an escaped path is accepted by design); F3 the relay's answer is filtered to an allow-list (`TestOnlyAllowedResponseHeadersCrossTheVerifier`, `TestARedirectFromTheRelayIsNotForwardedWithItsLocation`); F5 an empty `ALLOWED_CLIENT_IDS` is refused at start-up (`TestAnEmptyClientListIsRefused`); F7 `SECURITY.md`, the Dockerfile and licence-script comments, the deployment tag, `.env.example` and the README's configuration table and run notes are corrected; F8 Dependabot watches Go modules; F9 tests for shutdown, paths, response headers, a redirect, a blank client list and a log-capture test (no token or proof in any log line). `go test -race ./...` passes (coverage: cmd/server 43.8 %, config 94.6 %, proxy 83.2 %) and govulncheck reports nothing.

## Record check 2026-12-26 (no new pass)

The tables brought in line with findings resolved earlier, each checked in the code and in CI: F1 to F3, F5 to F9, F11: the readiness gates that waited on them are ticked, invariants I10 to I12 read HOLDS and I13 and I14 name their tests; the gate on server limits stays open with F4 (mitigated).
