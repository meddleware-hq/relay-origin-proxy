// Package config reads the origin verifier's settings from the environment and refuses a combination that would weaken it: an http issuer or
// public address outside development, an upstream that is not an http(s) URL with a host, or a missing audience, scope or client list.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Config is everything the verifier needs; Load checks it.
type Config struct {
	// Listen is the address to listen on.
	Listen string
	// MetricsListen is the address of the metrics listener, a second port that serves only the counters; empty means no metrics listener (METRICS_LISTEN=off).
	MetricsListen string
	// Upstream is where verified requests are forwarded (the relay, inside the cluster).
	Upstream *url.URL
	// Issuer is the identity provider's issuer URL, exactly as its discovery document names it.
	Issuer string
	// InternalBase, when set, replaces the issuer's public origin in the verifier's own calls (discovery and the key set), so they stay inside the cluster.
	InternalBase string
	// Audience is this resource server's one fixed audience URI: the token's `aud` must contain it.
	Audience string
	// PublicURL is the origin clients address (the DPoP proof's `htu` is this plus the request path); the audience when unset.
	PublicURL string
	// Scope is the scope every request needs.
	Scope string
	// Clients is the list of client ids allowed to call; never empty (Load refuses an empty list).
	Clients []string
	// AllowInsecure accepts http for the issuer, internal base and public address (local tests only).
	AllowInsecure bool
	// ReplayCapacity bounds the DPoP replay cache (proofs remembered for two minutes).
	ReplayCapacity int
}

// Load reads the settings through getenv (os.Getenv in the binary, a map in tests).
func Load(getenv func(string) string) (Config, error) {
	// Development switch: plain http is accepted only when it is set.
	insecure := getenv("ALLOW_INSECURE") == "1"
	c := Config{
		Listen:        orDefault(getenv("LISTEN_ADDR"), ":8080"),
		MetricsListen: orDefault(getenv("METRICS_LISTEN"), ":9102"),
		Issuer:        strings.TrimRight(getenv("OIDC_ISSUER"), "/"),
		InternalBase:  strings.TrimRight(getenv("OIDC_INTERNAL_BASE"), "/"),
		Audience:      strings.TrimRight(getenv("AUDIENCE"), "/"),
		PublicURL:     strings.TrimRight(getenv("PUBLIC_URL"), "/"),
		Scope:         strings.TrimSpace(getenv("REQUIRED_SCOPE")),
		AllowInsecure: insecure,
	}
	// The audience and the scope name what this server protects: neither has a default.
	if c.Audience == "" {
		return c, errors.New("AUDIENCE is required")
	}
	if c.Scope == "" || strings.ContainsAny(c.Scope, " \t") {
		return c, errors.New("REQUIRED_SCOPE is required and is one scope value")
	}
	// The proof's `htu` is built from the public address, which is the audience unless told otherwise.
	if c.PublicURL == "" {
		c.PublicURL = c.Audience
	}
	for name, v := range map[string]string{"OIDC_ISSUER": c.Issuer, "AUDIENCE": c.Audience, "PUBLIC_URL": c.PublicURL} {
		if err := checkURL(name, v, insecure); err != nil {
			return c, err
		}
	}
	if c.InternalBase != "" {
		if err := checkURL("OIDC_INTERNAL_BASE", c.InternalBase, true); err != nil {
			return c, err
		}
	}
	// The upstream is inside the cluster, so http is normal there.
	up, err := url.Parse(getenv("UPSTREAM_URL"))
	if err != nil || up.Host == "" || (up.Scheme != "http" && up.Scheme != "https") {
		return c, errors.New("UPSTREAM_URL must be an http(s) URL with a host")
	}
	c.Upstream = up
	// Allowed clients: a comma-separated list, blanks ignored. It is required: an empty list would let any client the provider issued the scope to call.
	for _, id := range strings.Split(getenv("ALLOWED_CLIENT_IDS"), ",") {
		if id = strings.TrimSpace(id); id != "" {
			c.Clients = append(c.Clients, id)
		}
	}
	if len(c.Clients) == 0 {
		return c, errors.New("ALLOWED_CLIENT_IDS is required and names at least one client")
	}
	// The metrics listener: `off` switches it off; otherwise it is a host:port, and never the same port as the verifier itself.
	if strings.EqualFold(c.MetricsListen, "off") {
		c.MetricsListen = ""
	} else if _, port, err := net.SplitHostPort(c.MetricsListen); err != nil || port == "" || c.MetricsListen == c.Listen {
		return c, errors.New("METRICS_LISTEN must be a host:port that differs from LISTEN_ADDR (or off)")
	}
	// The replay cache holds two minutes of proofs; the default is far above what one Worker sends.
	c.ReplayCapacity = 10000
	if v := getenv("REPLAY_CAPACITY"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 100 || n > 10_000_000 {
			return c, errors.New("REPLAY_CAPACITY must be 100 to 10000000")
		}
		c.ReplayCapacity = n
	}
	return c, nil
}

// checkURL requires an absolute URL with a host, no query or fragment, and https unless plain http is allowed. The message names the setting, never the value.
func checkURL(name, v string, allowHTTP bool) error {
	u, err := url.Parse(v)
	if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "https" && (!allowHTTP || u.Scheme != "http")) {
		return fmt.Errorf("%s must be an https URL with a host (http only with ALLOW_INSECURE=1)", name)
	}
	return nil
}

// orDefault returns v, or def when v is empty.
func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
