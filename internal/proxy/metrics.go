// What the verifier counts (FU-0281, audit F11): refusals by status and code, requests forwarded, and relay failures, in the Prometheus text format.
//
// The counters are written by hand so the module stays standard-library only (and identity-contract). No label ever comes from a request: a refusal's code is one of a closed set
// (the identity contract's codes and this handler's own), so a flood of hostile requests cannot create new series; anything else is counted as `other`.

package proxy

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
)

// knownCodes is the closed set of refusal codes a counter may carry: the handler's own (credential, scheme, scope, client, path, keys) and the identity contract's.
var knownCodes = map[string]bool{
	"path": true, "credential": true, "scheme": true, "scope": true, "client": true, "keys": true,
	"malformed": true, "algorithm": true, "type": true, "key": true, "signature": true, "issuer": true, "audience": true,
	"expired": true, "claim": true, "replay": true, "binding": true, "discovery": true,
}

// refusal is one counter's identity: the answered status and the short code.
type refusal struct {
	// status is the HTTP status the caller got.
	status int
	// code is the short reason, from knownCodes.
	code string
}

// Metrics holds the counters. The zero value is not usable: make one with NewMetrics. It is safe for concurrent use.
type Metrics struct {
	// mu guards every field below.
	mu sync.Mutex
	// refused counts refusals by status and code.
	refused map[refusal]uint64
	// forwarded counts requests that passed every check and were sent to the relay.
	forwarded uint64
	// upstreamErrors counts requests that passed every check but could not reach the relay.
	upstreamErrors uint64
}

// NewMetrics makes empty counters.
func NewMetrics() *Metrics { return &Metrics{refused: map[refusal]uint64{}} }

// Refused counts one refusal; a code outside the closed set is counted as `other`, so the number of series stays bounded whatever arrives.
func (m *Metrics) Refused(status int, code string) {
	// Bounded cardinality: a code the verifier library adds later is `other` until it is named in knownCodes on purpose.
	if !knownCodes[code] {
		code = "other"
	}
	m.mu.Lock()
	m.refused[refusal{status, code}]++
	m.mu.Unlock()
}

// Forwarded counts one request sent to the relay.
func (m *Metrics) Forwarded() {
	m.mu.Lock()
	m.forwarded++
	m.mu.Unlock()
}

// UpstreamError counts one request that could not reach the relay.
func (m *Metrics) UpstreamError() {
	m.mu.Lock()
	m.upstreamErrors++
	m.mu.Unlock()
}

// Handler serves the counters at any path in the Prometheus text exposition format (version 0.0.4), series sorted so the output is stable.
func (m *Metrics) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		// A copy is taken under the lock and written after it is released, so a slow scraper can never hold up the request path that increments the counters.
		m.mu.Lock()
		keys := make([]refusal, 0, len(m.refused))
		for k := range m.refused {
			keys = append(keys, k)
		}
		counts := make(map[refusal]uint64, len(keys))
		for _, k := range keys {
			counts[k] = m.refused[k]
		}
		forwarded, upstream := m.forwarded, m.upstreamErrors
		m.mu.Unlock()
		// Sorted, so two scrapes of the same state are byte-identical (easy to diff and to test).
		sort.Slice(keys, func(i, j int) bool {
			if keys[i].status != keys[j].status {
				return keys[i].status < keys[j].status
			}
			return keys[i].code < keys[j].code
		})
		// The body is built in memory (a builder cannot fail to write), then sent once.
		var out strings.Builder
		out.WriteString("# HELP relay_origin_proxy_refused_total Requests refused, by the status answered and the short reason.\n# TYPE relay_origin_proxy_refused_total counter\n")
		for _, k := range keys {
			fmt.Fprintf(&out, "relay_origin_proxy_refused_total{status=\"%d\",code=\"%s\"} %d\n", k.status, k.code, counts[k])
		}
		fmt.Fprintf(&out, "# HELP relay_origin_proxy_forwarded_total Requests that passed every check and were sent to the relay.\n# TYPE relay_origin_proxy_forwarded_total counter\nrelay_origin_proxy_forwarded_total %d\n", forwarded)
		fmt.Fprintf(&out, "# HELP relay_origin_proxy_upstream_errors_total Verified requests that could not reach the relay.\n# TYPE relay_origin_proxy_upstream_errors_total counter\nrelay_origin_proxy_upstream_errors_total %d\n", upstream)
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(out.String()))
	})
}
