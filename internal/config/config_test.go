// Tests of the configuration rules: what is required, what is refused and what the defaults are.
package config

import (
	"strings"
	"testing"
)

// env builds a getenv over a map.
func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// good is a complete, valid configuration.
func good() map[string]string {
	return map[string]string{
		"OIDC_ISSUER": "https://id.example/realms/x", "AUDIENCE": "https://relay.example", "REQUIRED_SCOPE": "relay:upload",
		"UPSTREAM_URL": "http://relay.blockchain.svc.cluster.local:8080", "ALLOWED_CLIENT_IDS": " relay-worker , other ,",
	}
}

// A complete configuration loads with the defaults the doc comments name.
func TestLoadDefaults(t *testing.T) {
	c, err := Load(env(good()))
	if err != nil {
		t.Fatal(err)
	}
	if c.PublicURL != "https://relay.example" || c.Listen != ":8080" || c.ReplayCapacity != 10000 {
		t.Fatalf("defaults: %+v", c)
	}
	if len(c.Clients) != 2 || c.Clients[0] != "relay-worker" || c.Clients[1] != "other" {
		t.Fatalf("clients: %v", c.Clients)
	}
}

// Every refusal: a missing or weakened setting fails, and the message never repeats a value.
func TestLoadRefuses(t *testing.T) {
	for name, edit := range map[string]func(map[string]string){
		"no audience":                        func(m map[string]string) { delete(m, "AUDIENCE") },
		"no scope":                           func(m map[string]string) { delete(m, "REQUIRED_SCOPE") },
		"two scopes":                         func(m map[string]string) { m["REQUIRED_SCOPE"] = "a b" },
		"http issuer":                        func(m map[string]string) { m["OIDC_ISSUER"] = "http://id.example/realms/x" },
		"http audience":                      func(m map[string]string) { m["AUDIENCE"] = "http://relay.example" },
		"issuer with query":                  func(m map[string]string) { m["OIDC_ISSUER"] = "https://id.example/?a=b" },
		"no upstream":                        func(m map[string]string) { delete(m, "UPSTREAM_URL") },
		"upstream not http":                  func(m map[string]string) { m["UPSTREAM_URL"] = "file:///etc/passwd" },
		"bad replay size":                    func(m map[string]string) { m["REPLAY_CAPACITY"] = "5" },
		"bad internal base":                  func(m map[string]string) { m["OIDC_INTERNAL_BASE"] = "ftp://x" },
		"metrics address":                    func(m map[string]string) { m["METRICS_LISTEN"] = "nine-thousand" },
		"metrics on the verifier's own port": func(m map[string]string) { m["METRICS_LISTEN"] = ":8080" },
	} {
		m := good()
		edit(m)
		_, err := Load(env(m))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		// The message names the setting and never repeats what the operator typed (audit F10, CONF lens): no value that differs from the good environment appears in it.
		for k, v := range m {
			if good()[k] != v && len(v) > 3 && strings.Contains(err.Error(), v) {
				t.Errorf("%s: the message repeats the value of %s: %q", name, k, err.Error())
			}
		}
	}
}

// The metrics listener defaults to :9102, is switched off by `off` (any case), and takes a host:port otherwise.
func TestMetricsListen(t *testing.T) {
	for in, want := range map[string]string{"": ":9102", "off": "", "OFF": "", "127.0.0.1:9200": "127.0.0.1:9200"} {
		m := good()
		m["METRICS_LISTEN"] = in
		c, err := Load(env(m))
		if err != nil || c.MetricsListen != want {
			t.Errorf("%q: %q, %v", in, c.MetricsListen, err)
		}
	}
}

// Plain http is accepted for the issuer only with ALLOW_INSECURE=1, and an in-cluster internal base may be http.
func TestInsecureSwitch(t *testing.T) {
	m := good()
	m["OIDC_ISSUER"] = "http://id.example/realms/x"
	if _, err := Load(env(m)); err == nil {
		t.Fatal("http issuer accepted without the switch")
	}
	m["ALLOW_INSECURE"] = "1"
	if _, err := Load(env(m)); err != nil {
		t.Fatal(err)
	}
	m = good()
	m["OIDC_INTERNAL_BASE"] = "http://keycloak.auth.svc.cluster.local:8080/"
	c, err := Load(env(m))
	if err != nil || c.InternalBase != "http://keycloak.auth.svc.cluster.local:8080" {
		t.Fatalf("%v %q", err, c.InternalBase)
	}
}

// An empty or blank client list is refused at start-up: it would allow every client the provider issued the scope to (audit F5).
func TestAnEmptyClientListIsRefused(t *testing.T) {
	// The smallest valid environment apart from the client list, which the loop below varies.
	env := map[string]string{"OIDC_ISSUER": "https://idp.example/realms/x", "AUDIENCE": "https://relay.example", "REQUIRED_SCOPE": "relay:upload", "UPSTREAM_URL": "http://relay:8080"}
	// Unset, blank and separators with nothing between them all mean no client.
	for _, list := range []string{"", " ", ",,", " , "} {
		env["ALLOWED_CLIENT_IDS"] = list
		if _, err := Load(func(k string) string { return env[k] }); err == nil {
			t.Errorf("%q was accepted", list)
		}
	}
	// One named client is enough.
	env["ALLOWED_CLIENT_IDS"] = "relay-worker"
	if _, err := Load(func(k string) string { return env[k] }); err != nil {
		t.Fatalf("a named client was refused: %v", err)
	}
}
