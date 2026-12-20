package reference

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestReferenceDiagnosticsReportsSelectedDeployment(t *testing.T) {
	for _, profile := range []DeploymentProfile{PostgresOnly, PostgresWithValkey} {
		t.Run(map[DeploymentProfile]string{PostgresOnly: "postgres", PostgresWithValkey: "postgres-valkey"}[profile], func(t *testing.T) {
			config, dependencies, features := serverFixture(t)
			config.Profile = profile
			features.state.durable = profile == PostgresOnly
			config.HTTP.HandlerTimeout = 5 * time.Second
			server, err := NewServer(config, dependencies, features)
			if err != nil {
				t.Fatal(err)
			}
			selection, err := NewDiagnosticsContext(DiagnosticDeployment)
			if err != nil {
				t.Fatal(err)
			}
			result, err := server.ReferenceDiagnostics(t.Context(), ReferenceDiagnosticsRequest{Context: selection})
			if err != nil {
				t.Fatal(err)
			}
			metadata, ok := result.Summary.Deployment()
			if !ok || metadata.Profile != profile || metadata.ProbeBudget != 2*time.Second || metadata.HandlerTimeout != 5*time.Second {
				t.Fatalf("incorrect effective deployment metadata: %+v, present=%t", metadata, ok)
			}
			if _, present := result.Summary.Lifecycle(); present {
				t.Fatal("unselected lifecycle metadata appeared")
			}
			metadata.ProbeBudget = time.Hour
			metadata.HandlerTimeout = time.Hour
			if next, _ := result.Summary.Deployment(); next.ProbeBudget != 2*time.Second || next.HandlerTimeout != 5*time.Second {
				t.Fatal("caller modified summary custody")
			}
		})
	}
}

func TestReferenceDiagnosticsPreservesHandlerTimeoutBeyondProbeCap(t *testing.T) {
	selection, err := NewDiagnosticsContext(DiagnosticDeployment, DiagnosticStartupLifecycle)
	if err != nil {
		t.Fatal(err)
	}
	for _, timeout := range []time.Duration{time.Second, 5 * time.Second, 15 * time.Second} {
		t.Run(timeout.String(), func(t *testing.T) {
			config, dependencies, features := serverFixture(t)
			config.HTTP.HandlerTimeout = timeout
			server, err := NewServer(config, dependencies, features)
			if err != nil {
				t.Fatal(err)
			}
			config.HTTP.HandlerTimeout = 30 * time.Second
			result, err := server.ReferenceDiagnostics(t.Context(), ReferenceDiagnosticsRequest{Context: selection})
			if err != nil {
				t.Fatal(err)
			}
			metadata, present := result.Summary.Deployment()
			if !present || metadata.ProbeBudget != min(timeout, 2*time.Second) {
				t.Fatalf("incorrect probe metadata: %+v, present=%t", metadata, present)
			}
			payload, err := json.Marshal(metadata)
			if err != nil {
				t.Fatal(err)
			}
			var projection struct{ HandlerTimeout time.Duration }
			if err := json.Unmarshal(payload, &projection); err != nil {
				t.Fatal(err)
			}
			if projection.HandlerTimeout != timeout {
				t.Errorf("handler timeout = %s, want %s", projection.HandlerTimeout, timeout)
			}
			if lifecycle, present := result.Summary.Lifecycle(); !present || lifecycle != DiagnosticsStarting {
				t.Fatal("diagnostics changed startup lifecycle")
			}
			readiness := server.Readiness(t.Context())
			if readiness.Ready || len(readiness.Failures) != 1 || readiness.Failures[0] != "not_initialized" {
				t.Fatal("diagnostics altered early readiness denial")
			}
		})
	}
}

func TestReferenceDiagnosticsReportsStartupLifecycleWithoutReadinessIO(t *testing.T) {
	config, dependencies, features := serverFixture(t)
	server, err := NewServer(config, dependencies, features)
	if err != nil {
		t.Fatal(err)
	}
	selection, err := NewDiagnosticsContext(DiagnosticStartupLifecycle)
	if err != nil {
		t.Fatal(err)
	}
	read := func(want DiagnosticsStartupState) DiagnosticsSummary {
		t.Helper()
		result, err := server.ReferenceDiagnostics(t.Context(), ReferenceDiagnosticsRequest{Context: selection})
		if err != nil {
			t.Fatal(err)
		}
		if actual, present := result.Summary.Lifecycle(); !present || actual != want {
			t.Fatalf("startup lifecycle = %v, present = %t, want %v", actual, present, want)
		}
		if _, present := result.Summary.Deployment(); present {
			t.Fatal("unselected deployment metadata appeared")
		}
		return result.Summary
	}
	starting := read(DiagnosticsStarting)
	features.state.mu.Lock()
	features.state.features.ready = true
	features.state.mu.Unlock()
	read(DiagnosticsInitialized)
	if snapshot, _ := starting.Lifecycle(); snapshot != DiagnosticsStarting {
		t.Fatal("previous startup observation was not detached")
	}
	features.state.mu.Lock()
	features.state.closed = true
	features.state.mu.Unlock()
	read(DiagnosticsStopped)
}

func TestReferenceDiagnosticsExposesOnlySafeMetadata(t *testing.T) {
	config, dependencies, features := serverFixture(t)
	const privateMarker = "synthetic-private-diagnostic-marker"
	config.ProviderConfiguration = []ProviderConfig{{Name: privateMarker, Issuer: privateMarker, SecretReference: privateMarker}}
	config.Tenant.Resolver = serverSecretTenant{private: privateMarker}
	server, err := NewServer(config, dependencies, features)
	if err != nil {
		t.Fatal(err)
	}
	selection, err := NewDiagnosticsContext(DiagnosticDeployment, DiagnosticStartupLifecycle)
	if err != nil {
		t.Fatal(err)
	}
	result, err := server.ReferenceDiagnostics(t.Context(), ReferenceDiagnosticsRequest{Context: selection})
	if err != nil {
		t.Fatal(err)
	}
	deployment, _ := result.Summary.Deployment()
	lifecycle, _ := result.Summary.Lifecycle()
	payload, err := json.Marshal(struct {
		Deployment DeploymentDiagnostics
		Lifecycle  DiagnosticsStartupState
	}{deployment, lifecycle})
	if err != nil || len(payload) == 0 || len(payload) > 1024 {
		t.Fatal("safe metadata was not a bounded standalone value")
	}
	for _, value := range []string{string(payload), fmt.Sprintf("%#v", result)} {
		if strings.Contains(value, privateMarker) {
			t.Fatal("diagnostic retained deployment custody")
		}
	}
}

func TestReferenceDiagnosticsRejectsInvalidSelectionAndContext(t *testing.T) {
	for _, selectors := range [][]DiagnosticsSelector{
		nil,
		{0},
		{DiagnosticDeployment, DiagnosticDeployment},
		{DiagnosticDeployment, DiagnosticStartupLifecycle, DiagnosticDeployment},
	} {
		selection, err := NewDiagnosticsContext(selectors...)
		if _, ok := errors.AsType[identity.InvalidInputError](err); !ok || selection != (DiagnosticsContext{}) {
			t.Fatal("expected an invalid, empty selection")
		}
	}
	config, dependencies, features := serverFixture(t)
	server, err := NewServer(config, dependencies, features)
	if err != nil {
		t.Fatal(err)
	}
	selection, err := NewDiagnosticsContext(DiagnosticStartupLifecycle, DiagnosticDeployment)
	if err != nil {
		t.Fatal(err)
	}
	request := ReferenceDiagnosticsRequest{Context: selection}
	for name, tc := range map[string]struct {
		server  *Server
		ctx     context.Context
		request ReferenceDiagnosticsRequest
	}{
		"nil server":  {nil, t.Context(), request},
		"zero server": {&Server{}, t.Context(), request},
		"nil context": {server, nil, request},
		"no scope":    {server, t.Context(), ReferenceDiagnosticsRequest{}},
	} {
		t.Run(name, func(t *testing.T) {
			result, err := tc.server.ReferenceDiagnostics(tc.ctx, tc.request)
			if _, ok := errors.AsType[identity.InvalidInputError](err); !ok || result != (ReferenceDiagnosticsResult{}) {
				t.Fatal("invalid call returned a result or wrong error")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	result, err := server.ReferenceDiagnostics(ctx, request)
	if !errors.Is(err, context.Canceled) || result != (ReferenceDiagnosticsResult{}) {
		t.Fatal("cancelled call returned a result or wrong error")
	}
	ctx, cancel = context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	result, err = server.ReferenceDiagnostics(ctx, request)
	if !errors.Is(err, context.DeadlineExceeded) || result != (ReferenceDiagnosticsResult{}) {
		t.Fatal("expired call returned a result or wrong error")
	}
	result, err = server.ReferenceDiagnostics(t.Context(), request)
	deployment, hasDeployment := result.Summary.Deployment()
	lifecycle, hasLifecycle := result.Summary.Lifecycle()
	if err != nil || !hasDeployment || deployment.ProbeBudget != config.HTTP.HandlerTimeout || !hasLifecycle || lifecycle != DiagnosticsStarting {
		t.Fatal("combined selection did not return both metadata slices")
	}
}
