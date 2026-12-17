# relay-origin-proxy

The origin verifier: a small reverse proxy that sits in front of a private service (the platform's Walrus upload relay) and lets a request through only when it carries a **DPoP-bound access token** from the platform's identity provider, for this audience and scope, from an allowed client, with a **fresh proof made for exactly this request**. It replaces a shared secret (a Cloudflare Access service token) with a short-lived credential that is useless to anyone who sees it.

Part of [Meddleware](https://meddleware.co.uk): open tools you can use, take everything when you leave. 0BSD.

## What it checks, in order

| Check | Standard | Refusal |
| --- | --- | --- |
| exactly one `Authorization: DPoP <token>` and one `DPoP: <proof>` header | RFC 9449 | 401 |
| the token is an `at+jwt` signed by the provider (the identity contract's algorithms: ES256, EdDSA, or RS256 of at least 2048 bits, which is what the live provider uses), issuer, audience, at most 5 minutes of life, not expired | RFC 9068 | 401 |
| the proof is signed by the key the token names (`cnf.jkt`), for this method and address, this token (`ath`), fresh (60 s), used once | RFC 9449, RFC 7638 | 401 |
| the token carries the required scope | RFC 9068 | 403 |
| the client may call (`ALLOWED_CLIENT_IDS`) | | 403 |

A good request is forwarded to the relay with `Authorization`, `DPoP`, `Cookie` and the Cloudflare Access headers removed; the body streams in both directions. `GET /healthz` answers without a credential. The verification itself is the first-party `identity-contract/verifier` library; this repository is the wiring around it.

## Configuration

Environment variables only (see `.env.example`); nothing is secret.

| Variable | Required | Default | Effect |
| --- | --- | --- | --- |
| `OIDC_ISSUER` | yes | | The provider's issuer URL, exactly as its discovery document names it (https). |
| `OIDC_INTERNAL_BASE` | no | | In-cluster address that replaces the issuer's public origin for discovery and the key set. |
| `AUDIENCE` | yes | | This server's one audience; the token's `aud` must contain it. |
| `PUBLIC_URL` | no | the audience | The address clients call: the proof's `htu` is this plus the request path, so a wrong value refuses every request. |
| `REQUIRED_SCOPE` | yes | | The one scope every request needs. |
| `ALLOWED_CLIENT_IDS` | yes | | Comma-separated client ids that may call; an empty list is refused at start-up. |
| `UPSTREAM_URL` | yes | | Where verified requests go (the relay, inside the cluster). |
| `LISTEN_ADDR` | no | `:8080` | The address to listen on. |
| `METRICS_LISTEN` | no | `:9102` | A second listener that serves only the counters (any path, Prometheus text format); `off` switches it off. It must differ from `LISTEN_ADDR`. |
| `REPLAY_CAPACITY` | no | `10000` | How many proof ids are remembered for two minutes (100 to 10000000). |
| `ALLOW_INSECURE` | no | off | `1` allows plain `http` for the issuer, the internal base and the public address (local tests only). |

A target the proof cannot name exactly (a `.` or `..` segment, an encoded `?` or `#` in the path) is refused with `400` before any credential is read. Of the relay's answer only `Content-Type`, `Content-Length`, `Content-Encoding`, `Content-Range`, `Accept-Ranges`, `Cache-Control`, `ETag`, `Last-Modified`, `Retry-After` and `Vary` reach the caller. ## Metrics

`relay_origin_proxy_refused_total{status,code}` counts refusals by the status answered and the short reason (`credential`, `scheme`, `scope`, `client`, `path`, `keys`, and the identity contract's `signature`, `audience`, `issuer`, `expired`, `claim`, `replay`, `binding`, `key`, `type`, `algorithm`, `malformed`, `discovery`; anything else is `other`). `relay_origin_proxy_forwarded_total` counts requests that passed every check and `relay_origin_proxy_upstream_errors_total` those that then could not reach the relay. No label comes from a request, so hostile traffic cannot add series. The counters start at zero when the process starts.

On `SIGTERM` the server stops accepting and waits up to 30 seconds for requests in flight.

## Run and upgrade

Run the image with the variables above (`quay.io/meddleware-org/relay-origin-proxy`, pinned by digest). To upgrade, deploy the new digest: the Pod drains on `SIGTERM`, and `-healthcheck` is the container's health check. A configuration the verifier refuses stops it at start-up with exit status 2 and a log line naming the setting, never its value.

## Build and test

```bash
go test -race ./...
go build ./cmd/server
```

The image (`Dockerfile`) is a static binary in `scratch`; `origin-proxy -healthcheck` is its health check.

## Where it fits

Stage 7 of the platform's identity migration (workspace `docs/auth/IDP_MIGRATION.md`, FU-0226): the access-gate Worker gets a Keycloak token with `private_key_jwt`, signs a DPoP proof per request and calls the relay's public address; Cloudflare Access stays in front as the outer lock until stage 10, and this verifier is the inner one.
