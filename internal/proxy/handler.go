// Package proxy is the origin verifier: a reverse proxy that lets a request through to the relay only when it carries a DPoP-bound access token
// (RFC 9068 `at+jwt` bound to the caller's key, RFC 9449) from the platform's identity provider, for this audience and scope, from an allowed client,
// with a fresh proof made for exactly this request. Everything else is refused with the contract's uniform answer (RFC 9457, no hint about which
// check failed). The token and the proof are removed before the request is forwarded: the relay never sees a credential.
package proxy

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/meddleware-org/identity-contract/verifier"
	"github.com/meddleware-org/relay-origin-proxy/internal/config"
)

// Handler verifies and forwards. It is safe for concurrent use.
type Handler struct {
	// cfg is the checked configuration.
	cfg config.Config
	// keys supplies the provider's signing keys (bounded cache, refresh rules of the contract).
	keys *verifier.KeySet
	// provider tells whether the last attempt to fetch the keys failed (then a key problem is the service's, not the caller's).
	provider *Provider
	// replay remembers DPoP proof ids so a proof works once.
	replay verifier.ReplayCache
	// forward sends a verified request to the relay.
	forward http.Handler
	// now is the clock (replaceable in tests).
	now func() time.Time
	// log records each refusal by code, never by token or proof.
	log *slog.Logger
	// metrics counts refusals by status and code, requests forwarded and relay failures (never a value from a request).
	metrics *Metrics
}

// New builds the handler. `keys` and `provider` come from NewProvider; `transport` is how the relay is reached (nil means the default).
func New(cfg config.Config, keys *verifier.KeySet, provider *Provider, transport http.RoundTripper, log *slog.Logger) *Handler {
	metrics := NewMetrics()
	// The reverse proxy rewrites the target and removes every credential; it streams bodies (uploads are large) and follows no redirects.
	rp := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			// The request goes to the relay, whatever host the client named.
			r.SetURL(cfg.Upstream)
			// Nothing that authenticated the caller reaches the relay (the Cloudflare Access headers belong to the old outer lock).
			for _, h := range []string{"Authorization", "Dpop", "Cf-Access-Jwt-Assertion", "Cf-Access-Client-Id", "Cf-Access-Client-Secret", "Cookie"} {
				r.Out.Header.Del(h)
			}
			r.SetXForwarded()
		},
		// The relay's answer is filtered: only the headers a client needs to read the body cross the verifier (no cookie, no CORS policy, no server banner).
		ModifyResponse: func(resp *http.Response) error {
			keepResponseHeaders(resp.Header)
			return nil
		},
		// Flush as data arrives: an upload or a download is never held back.
		FlushInterval: -1,
		Transport:     transport,
		// A failure to reach the relay is a 502 with the same uniform body shape and no detail.
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Warn("relay unreachable", "error_kind", "upstream")
			metrics.UpstreamError()
			verifier.WriteProblem(w, http.StatusBadGateway, verifier.SchemeDPoP)
		},
	}
	return &Handler{cfg: cfg, keys: keys, provider: provider, replay: verifier.NewMemoryReplayCache(cfg.ReplayCapacity), forward: rp, now: time.Now, log: log, metrics: metrics}
}

// ServeHTTP answers /healthz itself and forwards everything else that passes the checks.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// The probe needs no credential and says nothing about the service.
	if r.URL.Path == "/healthz" {
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte("ok\n"))
		return
	}
	// A target the proof cannot be bound to exactly is refused before any credential is read (the answer names no reason).
	if !plainTarget(r.URL) {
		h.log.Info("refused", "status", http.StatusBadRequest, "code", "path", "method", r.Method)
		h.metrics.Refused(http.StatusBadRequest, "path")
		verifier.WriteProblem(w, http.StatusBadRequest, verifier.SchemeDPoP)
		return
	}
	if status, code := h.check(r); status != 0 {
		// The reason is logged by its code; the answer names nothing.
		h.log.Info("refused", "status", status, "code", code, "method", r.Method)
		h.metrics.Refused(status, code)
		verifier.WriteProblem(w, status, verifier.SchemeDPoP)
		return
	}
	h.metrics.Forwarded()
	h.forward.ServeHTTP(w, r)
}

// Metrics returns the counters, for the metrics listener.
func (h *Handler) Metrics() *Metrics { return h.metrics }

// check runs every rule and returns the refusal status (0 for allowed) and the short code to log.
func (h *Handler) check(r *http.Request) (int, string) {
	// Exactly one Authorization header with the DPoP scheme: a plain Bearer token is not enough, because a bearer token can be replayed by anyone who sees it.
	auth := r.Header.Values("Authorization")
	proofs := r.Header.Values("DPoP")
	if len(auth) != 1 || len(proofs) != 1 {
		return http.StatusUnauthorized, "credential"
	}
	scheme, token, ok := strings.Cut(auth[0], " ")
	if !ok || !strings.EqualFold(scheme, "DPoP") || token == "" || strings.ContainsAny(token, " \t") {
		return http.StatusUnauthorized, "scheme"
	}
	// The token: signature, type, algorithm (the contract's list), issuer, audience, lifetime (machine tokens live five minutes at most), time.
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	claims, err := verifier.VerifyAccessToken(ctx, token, verifier.Options{
		Issuer: h.cfg.Issuer, Audience: h.cfg.Audience, Keys: h.keys,
		// No narrowing: the identity contract's list (ES256, EdDSA, RS256 of at least 2048 bits) is what the provider may sign with, and RS256 is its default (RFC 9068 §2.1).
		// The key set pins each key to its own algorithm family, so a header cannot ask for another one (see the algorithm-confusion cases in the tests).
		MaxLifetime: verifier.MachineLifetime, Now: h.now,
	})
	if err != nil {
		// A provider that cannot be reached is the service being unavailable, not the caller being wrong.
		if verifier.CodeOf(err) == verifier.CodeKey && h.provider.Failing() {
			return http.StatusServiceUnavailable, "keys"
		}
		return verifier.StatusFor(err), string(verifier.CodeOf(err))
	}
	// The proof: bound to the key the token names, to this method and address, to this token, fresh, and used once.
	if _, err := verifier.VerifyDPoP(proofs[0], verifier.DPoPRequest{
		// The raw (escaped) path the client sent, so a proof made for `/x` cannot be used for `/x%3Fa`, which decodes to a different path (RFC 9449 section 4.2: the proof names the request target).
		Method: r.Method, URL: h.cfg.PublicURL + r.URL.EscapedPath(), AccessToken: token, ConfirmationJKT: claims.ConfirmationJKT, Now: h.now(),
	}, h.replay); err != nil {
		return verifier.StatusFor(err), string(verifier.CodeOf(err))
	}
	// A good credential that is not allowed here: the wrong scope or a client that may not call this server (403, not 401: the credential is fine).
	if !claims.HasScope(h.cfg.Scope) {
		return http.StatusForbidden, "scope"
	}
	// The list is never empty (the configuration refuses that), so every call names a client that may call.
	if !contains(h.cfg.Clients, claims.ClientID) {
		return http.StatusForbidden, "client"
	}
	return 0, ""
}

// plainTarget reports whether the request target is one a proof can name exactly: no dot segment (however it is spelled, `.`, `..`, `%2e%2e`) and no encoded
// query or fragment separator inside the path (`%3F`, `%23`), which would make the decoded path differ from the one that was signed.
func plainTarget(u *url.URL) bool {
	raw := strings.ToLower(u.EscapedPath())
	if strings.Contains(raw, "%3f") || strings.Contains(raw, "%23") {
		return false
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// responseHeaders are the headers of the relay's answer that cross the verifier (canonical form), the ones a client needs to read the body.
var responseHeaders = map[string]bool{
	"Content-Type": true, "Content-Length": true, "Content-Encoding": true, "Content-Range": true, "Accept-Ranges": true,
	"Cache-Control": true, "Etag": true, "Last-Modified": true, "Retry-After": true, "Vary": true,
}

// keepResponseHeaders deletes every header that is not in the allow-list (a Set-Cookie, a CORS policy or a Server banner from the relay is not ours to forward).
func keepResponseHeaders(h http.Header) {
	for name := range h {
		if !responseHeaders[http.CanonicalHeaderKey(name)] {
			h.Del(name)
		}
	}
}

// contains reports whether list holds s.
func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
