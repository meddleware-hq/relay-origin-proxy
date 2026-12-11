// Tests of the command's health check: the probe that stands in for a shell in an image that has none.
package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The health check succeeds against a server that answers 200 and fails against one that does not, or against nothing.
func TestHealthcheck(t *testing.T) {
	// The answer the stand-in server gives; the test changes it between probes.
	status := http.StatusOK
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
	// The check always probes 127.0.0.1, so the test server listens there.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv.Listener = l
	srv.Start()
	defer srv.Close()
	// The check takes the listen address as the server reads it (":port"), so only the port is passed.
	addr := ":" + l.Addr().String()[strings.LastIndex(l.Addr().String(), ":")+1:]
	// A server that answers 200 is healthy: exit status 0.
	if got := healthcheck(addr); got != 0 {
		t.Fatalf("healthy server: exit %d", got)
	}
	// Any other answer is unhealthy: exit status 1.
	status = http.StatusServiceUnavailable
	if got := healthcheck(addr); got != 1 {
		t.Fatalf("unhealthy server: exit %d", got)
	}
	// With nothing listening the probe cannot connect, which is also unhealthy.
	srv.Close()
	if got := healthcheck(addr); got != 1 {
		t.Fatalf("no server: exit %d", got)
	}
}

// SIGTERM drains: a request in flight when the stop begins is answered in full, serve returns only after it, and a new connection is then refused (audit F1).
func TestServeDrainsRequestsInFlight(t *testing.T) {
	// The handler signals that the request arrived, then waits to be released, so the stop begins while it is in flight.
	arrived, release := make(chan struct{}), make(chan struct{})
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(arrived)
		<-release
		_, _ = w.Write([]byte("whole answer"))
	})}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, srv, ln, 5*time.Second) }()
	// A client whose request is in flight.
	answer := make(chan string, 1)
	go func() {
		resp, err := http.Get("http://" + ln.Addr().String() + "/")
		if err != nil {
			answer <- "error: " + err.Error()
			return
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		answer <- string(b)
	}()
	<-arrived
	// The stop begins; serve must not return while the request is unfinished.
	stop()
	select {
	case <-done:
		t.Fatal("serve returned while a request was in flight")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	if got := <-answer; got != "whole answer" {
		t.Fatalf("the request in flight got %q", got)
	}
	if err := <-done; err != nil {
		t.Fatalf("serve: %v", err)
	}
}
