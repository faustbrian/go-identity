package referencetest_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	referencetest "github.com/faustbrian/go-identity/identitytest/reference"
	"github.com/faustbrian/go-identity/reference"
)

func TestHandlerFixtureReservesUniqueLoopbackOrigin(t *testing.T) {
	for range 3 {
		t.Run("isolated", func(t *testing.T) {
			t.Parallel()
			fixture, err := referencetest.NewHandlerFixture(t, t.Context())
			if err != nil {
				t.Fatal(err)
			}
			origin, err := url.Parse(fixture.Origin())
			if err != nil || origin.Scheme != "https" || !net.ParseIP(origin.Hostname()).IsLoopback() || origin.Port() == "" {
				t.Fatal("fixture did not reserve a loopback HTTPS origin")
			}
			if listener, err := net.Listen("tcp", origin.Host); err == nil {
				_ = listener.Close()
				t.Fatal("fixture did not retain exclusive address custody")
			}
			if fixture.Client() != nil {
				t.Fatal("unstarted fixture exposed a usable client")
			}
			if err := fixture.Close(); err != nil {
				t.Fatal(err)
			}
			listener, err := net.Listen("tcp", origin.Host)
			if err != nil {
				t.Fatal("close did not release reserved listener", err)
			}
			_ = listener.Close()
			if err := fixture.Close(); err != nil {
				t.Fatal("close was not idempotent", err)
			}
		})
	}
}

func TestHandlerFixtureRejectsInvalidSetupAndStart(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if fixture, err := referencetest.NewHandlerFixture(t, ctx); !errors.Is(err, context.Canceled) || fixture != nil {
		t.Fatal("canceled setup acquired a fixture", err)
	}
	if fixture, err := referencetest.NewHandlerFixture(nil, t.Context()); err == nil || fixture != nil {
		t.Fatal("missing owner accepted")
	}
	var missingOwner *testing.T
	if fixture, err := referencetest.NewHandlerFixture(missingOwner, t.Context()); err == nil || fixture != nil {
		t.Fatal("typed nil owner accepted")
	}
	if fixture, err := referencetest.NewHandlerFixture(t, nil); err == nil || fixture != nil {
		t.Fatal("missing context accepted")
	}
	fixture, err := referencetest.NewHandlerFixture(t, t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, server := range []*reference.Server{nil, {}} {
		if err := fixture.Start(server); err == nil {
			t.Fatal("fixture accepted an uncomposed Reference server")
		}
	}
	if err := fixture.Close(); err != nil {
		t.Fatal(err)
	}
	if err := fixture.Start(&reference.Server{}); err == nil {
		t.Fatal("closed fixture accepted start")
	}
}

func TestHandlerFixtureServesSelectedReferenceAndPreservesGraphOwnership(t *testing.T) {
	fixture, err := referencetest.NewHandlerFixture(t, t.Context())
	if err != nil {
		t.Fatal(err)
	}
	server, stores := composeSelectedReference(t, fixture.Origin())
	if err := fixture.Start(nil); err == nil {
		t.Fatal("invalid start accepted")
	}
	if err := fixture.Start(server); err != nil {
		t.Fatal("invalid start consumed fixture lifecycle", err)
	}
	if err := fixture.Start(server); err == nil {
		t.Fatal("fixture silently restarted")
	}
	client := fixture.Client()
	if client == nil || client.Timeout <= 0 || client.Jar == nil {
		t.Fatal("started fixture lacks a bounded isolated client")
	}
	for _, tc := range []struct {
		path   string
		status int
	}{{"/healthz", http.StatusOK}, {"/readyz", http.StatusServiceUnavailable}} {
		response, err := client.Get(fixture.Origin() + tc.path)
		if err != nil {
			t.Fatal(err)
		}
		_, readErr := io.Copy(io.Discard, response.Body)
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || response.StatusCode != tc.status || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
			t.Fatal("fixture lost the selected Reference response or verified TLS", tc.path, response.StatusCode)
		}
	}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, fixture.Origin()+"/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = "not-configured.example"
	denied, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = denied.Body.Close()
	if denied.StatusCode != http.StatusMisdirectedRequest {
		t.Fatal("fixture weakened native host admission", denied.StatusCode)
	}
	if err := fixture.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Get(fixture.Origin() + "/healthz"); err == nil {
		t.Fatal("closed listener still accepted requests")
	}
	if state := server.Readiness(t.Context()); len(state.Failures) != 1 || state.Failures[0] != "not_initialized" {
		t.Fatal("fixture close took ownership of the borrowed graph", state)
	}
	ctx, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	if err := stores.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if state := server.Readiness(t.Context()); len(state.Failures) != 1 || state.Failures[0] != "server_unavailable" {
		t.Fatal("native graph owner did not retain close authority", state)
	}
}

func TestHandlerFixtureIndependentClientsAndConcurrentClosure(t *testing.T) {
	first, err := referencetest.NewHandlerFixture(t, t.Context())
	if err != nil {
		t.Fatal(err)
	}
	second, err := referencetest.NewHandlerFixture(t, t.Context())
	if err != nil {
		t.Fatal(err)
	}
	server, _ := composeSelectedReference(t, first.Origin())
	if err := first.Start(server); err != nil {
		t.Fatal(err)
	}
	if err := second.Start(server); err != nil {
		t.Fatal(err)
	}
	if first.Origin() == second.Origin() || first.Client() == second.Client() {
		t.Fatal("fixtures shared an origin or client")
	}
	if response, err := first.Client().Get(second.Origin() + "/healthz"); err == nil {
		_ = response.Body.Close()
		t.Fatal("fixture client trusted another fixture's certificate")
	}
	address, _ := url.Parse(first.Origin())
	first.Client().Jar.SetCookies(address, []*http.Cookie{{Name: "fixture_marker", Value: "first", Secure: true}})
	if len(first.Client().Jar.Cookies(address)) != 1 || len(second.Client().Jar.Cookies(address)) != 0 {
		t.Fatal("fixture cookie jars shared mutable state")
	}
	var callers sync.WaitGroup
	for range 8 {
		callers.Go(func() {
			_ = first.Start(server)
			_ = first.Client()
			if err := first.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	callers.Wait()
	response, err := second.Client().Get(second.Origin() + "/healthz")
	if err != nil {
		t.Fatal("closing a fixture stopped an independent fixture", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatal("closing a fixture stopped the borrowed graph")
	}
	racing, err := referencetest.NewHandlerFixture(t, t.Context())
	if err != nil {
		t.Fatal(err)
	}
	gate := make(chan struct{})
	for range 8 {
		callers.Go(func() {
			<-gate
			_ = racing.Start(server)
			if err := racing.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	close(gate)
	callers.Wait()
	if racing.Client() != nil {
		t.Fatal("racing start and close left a live fixture")
	}
}

func TestHandlerFixtureOwnerCleanupAndCancellationReleaseListener(t *testing.T) {
	for _, started := range []bool{false, true} {
		for _, canceled := range []bool{false, true} {
			var origin string
			t.Run(fmt.Sprintf("started_%t/canceled_%t", started, canceled), func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				fixture, err := referencetest.NewHandlerFixture(t, ctx)
				if err != nil {
					t.Fatal(err)
				}
				origin = fixture.Origin()
				if started {
					server, _ := composeSelectedReference(t, origin)
					if err := fixture.Start(server); err != nil {
						t.Fatal(err)
					}
				}
				if canceled {
					cancel()
					deadline := time.Now().Add(time.Second)
					for {
						address, _ := url.Parse(origin)
						listener, err := net.Listen("tcp", address.Host)
						if err == nil {
							_ = listener.Close()
							break
						}
						if time.Now().After(deadline) {
							t.Fatal("cancellation did not release listener")
						}
						time.Sleep(time.Millisecond)
					}
				}
			})
			address, _ := url.Parse(origin)
			listener, err := net.Listen("tcp", address.Host)
			if err != nil {
				t.Fatal("owner cleanup retained listener", err)
			}
			_ = listener.Close()
		}
	}
}
