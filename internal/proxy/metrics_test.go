// Tests of the counters (FU-0281): every refusal moves its counter by status and code, a forwarded request and a relay failure are counted, the text format is stable, and
// nothing from a request can become a label.

package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/meddleware-org/relay-origin-proxy/internal/config"
)

// scrape returns the counters as a scraper would read them.
func scrape(t *testing.T, m *Metrics) string {
	t.Helper()
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain; version=0.0.4") {
		t.Fatalf("scrape: %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	return rec.Body.String()
}

// Each kind of refusal moves the counter named by the status answered and the code logged; a forwarded request moves its own counter.
func TestCountersFollowEveryOutcome(t *testing.T) {
	e := newEnv(t, nil)
	// No credential at all: 401 credential.
	e.call(t, "GET", "/x", nil, "")
	e.call(t, "GET", "/x", nil, "")
	// A target the proof cannot be bound to: 400 path.
	e.call(t, "GET", "/a/../b", nil, "")
	// A good request is forwarded and counted once.
	if resp, _ := e.call(t, "GET", "/x", e.good(t, "GET", "/x"), ""); resp.StatusCode != 200 {
		t.Fatalf("good request: %d", resp.StatusCode)
	}
	// The provider down: 503 keys (the cache is empty on a new environment's first token check only when the key was never fetched, so make an unknown kid by a stranger).
	got := scrape(t, e.h.Metrics())
	for _, want := range []string{
		`relay_origin_proxy_refused_total{status="401",code="credential"} 2`,
		`relay_origin_proxy_refused_total{status="400",code="path"} 1`,
		"relay_origin_proxy_forwarded_total 1",
		"relay_origin_proxy_upstream_errors_total 0",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}

// A good credential for a client that may not call, and one without the scope, are 403 and counted by their code; a provider outage is 503 keys.
func TestForbiddenAndOutageAreCounted(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.Clients = []string{"someone-else"} })
	e.call(t, "GET", "/x", e.good(t, "GET", "/x"), "")
	if got := scrape(t, e.h.Metrics()); !strings.Contains(got, `relay_origin_proxy_refused_total{status="403",code="client"} 1`) {
		t.Errorf("a client that may not call is not counted:\n%s", got)
	}
	e2 := newEnv(t, nil)
	e2.providerUp.Store(false)
	e2.call(t, "GET", "/x", e2.good(t, "GET", "/x"), "")
	if got := scrape(t, e2.h.Metrics()); !strings.Contains(got, `relay_origin_proxy_refused_total{status="503",code="keys"} 1`) {
		t.Errorf("a provider outage is not counted:\n%s", got)
	}
}

// A relay that cannot be reached is counted as an upstream error, and the request still counted as forwarded (it passed every check).
func TestUnreachableRelayIsCounted(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.Upstream.Host = "127.0.0.1:1" })
	e.call(t, "GET", "/x", e.good(t, "GET", "/x"), "")
	got := scrape(t, e.h.Metrics())
	if !strings.Contains(got, "relay_origin_proxy_upstream_errors_total 1") || !strings.Contains(got, "relay_origin_proxy_forwarded_total 1") {
		t.Errorf("relay failure not counted:\n%s", got)
	}
}

// Nothing from a request can become a label: an unknown code is `other`, so the series stay few however many odd values arrive.
func TestNoRequestValueBecomesALabel(t *testing.T) {
	m := NewMetrics()
	for i := 0; i < 1000; i++ {
		m.Refused(401, fmt.Sprintf("attacker-chosen-%d", i))
	}
	got := scrape(t, m)
	if strings.Count(got, "relay_origin_proxy_refused_total{") != 1 || !strings.Contains(got, `code="other"} 1000`) || strings.Contains(got, "attacker") {
		t.Errorf("unbounded labels:\n%s", got)
	}
}

// The text is sorted and complete even before anything happened, and the handler refuses a write.
func TestScrapeFormat(t *testing.T) {
	m := NewMetrics()
	m.Refused(403, "scope")
	m.Refused(401, "key")
	m.Refused(401, "audience")
	got := scrape(t, m)
	i401a, i401k, i403 := strings.Index(got, `status="401",code="audience"`), strings.Index(got, `status="401",code="key"`), strings.Index(got, `status="403"`)
	if !(i401a >= 0 && i401a < i401k && i401k < i403) {
		t.Errorf("series are not sorted:\n%s", got)
	}
	for _, name := range []string{"relay_origin_proxy_forwarded_total", "relay_origin_proxy_upstream_errors_total"} {
		if !strings.Contains(scrape(t, NewMetrics()), "# TYPE "+name+" counter") {
			t.Errorf("%s missing on an empty registry", name)
		}
	}
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/metrics", strings.NewReader("x")))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", rec.Code)
	}
}

// Counting is safe from many goroutines (run with -race).
func TestCountersAreConcurrencySafe(t *testing.T) {
	m := NewMetrics()
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			for j := 0; j < 200; j++ {
				m.Refused(401, "credential")
				m.Forwarded()
			}
			done <- struct{}{}
		}()
	}
	for i := 0; i < 8; i++ {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("timeout")
		}
	}
	if got := scrape(t, m); !strings.Contains(got, `{status="401",code="credential"} 1600`) || !strings.Contains(got, "relay_origin_proxy_forwarded_total 1600") {
		t.Errorf("lost counts:\n%s", got)
	}
}
