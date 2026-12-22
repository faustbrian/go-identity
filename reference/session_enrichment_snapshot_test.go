package reference

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

type snapshotCacheSourceFunc func(context.Context, session.Session, session.EnrichmentSchema) (session.EnrichmentSnapshot, error)

func (f snapshotCacheSourceFunc) Capture(ctx context.Context, source session.Session, schema session.EnrichmentSchema) (session.EnrichmentSnapshot, error) {
	return f(ctx, source, schema)
}

func TestSessionEnrichmentSnapshotCacheBypassesNonportableSourceTimes(t *testing.T) {
	for _, kind := range []string{"zone", "monotonic"} {
		t.Run(kind, func(t *testing.T) {
			record := syntheticDisplaySource(t)
			spec, _ := record.Bindings()
			now := time.Now()
			if kind == "zone" {
				now = now.In(time.FixedZone("display-zone", 3600))
			}
			spec.IssuedAt, spec.LastActivityAt, spec.Authentication.AnonymousAt = now, now, now
			record, err := session.NewSession(spec)
			if err != nil {
				t.Fatal(err)
			}
			var evaluations int
			profile, err := NewSessionEnrichmentSnapshotProfile(snapshotCacheSourceFunc(func(context.Context, session.Session, session.EnrichmentSchema) (session.EnrichmentSnapshot, error) {
				return syntheticDisplaySnapshot(t, 1, session.EnrichmentInputField{Name: "label", Value: "Label"}), nil
			}), snapshotCacheDisplayFunc(func(_ context.Context, source session.Session, _ session.EnrichmentSchema, _ session.EnrichmentSnapshot) (session.Enrichment, error) {
				evaluations++
				if !reflect.DeepEqual(source, record) {
					t.Fatal("unsupported source was normalized")
				}
				return session.Enrichment{Values: []string{"Label"}}, nil
			}), snapshotCacheConfig())
			if err != nil {
				t.Fatal(err)
			}
			defer profile.Close()
			service := selectedSnapshotService(t, profile)
			for i := 0; i < 2; i++ {
				if _, err := service.Enrich(t.Context(), record); err != nil {
					t.Fatal(err)
				}
			}
			if evaluations != 2 || profile.backend.Stats().Entries != 0 {
				t.Fatal("unsupported time representation entered cache")
			}
		})
	}
}

func TestSessionEnrichmentSnapshotCacheCancellationFailurePoliciesAndContextIsolation(t *testing.T) {
	type contextKey struct{}
	record := syntheticDisplaySource(t)
	for _, policy := range []session.EnrichmentFailurePolicy{session.EnrichmentFail, session.EnrichmentOmit} {
		for _, failure := range []string{"capture-error", "capture-panic", "evaluate-error", "malformed", "cancel", "deadline"} {
			t.Run(string(rune('0'+policy))+"/"+failure, func(t *testing.T) {
				config := snapshotCacheConfig()
				config.Enrichment.FailurePolicy = policy
				if failure == "deadline" {
					config.Enrichment.MaximumDuration = time.Millisecond
				}
				profile, err := NewSessionEnrichmentSnapshotProfile(snapshotCacheSourceFunc(func(ctx context.Context, _ session.Session, _ session.EnrichmentSchema) (session.EnrichmentSnapshot, error) {
					if ctx.Value(contextKey{}) != nil {
						t.Fatal("capture received hidden context input")
					}
					if _, ok := ctx.Deadline(); !ok {
						t.Fatal("capture is unbounded")
					}
					if failure == "capture-error" {
						return session.EnrichmentSnapshot{}, errors.New("synthetic capture failure")
					}
					if failure == "capture-panic" {
						panic("synthetic capture failure")
					}
					return syntheticDisplaySnapshot(t, 1, session.EnrichmentInputField{Name: "label", Value: "Label"}), nil
				}), snapshotCacheDisplayFunc(func(ctx context.Context, _ session.Session, _ session.EnrichmentSchema, _ session.EnrichmentSnapshot) (session.Enrichment, error) {
					if ctx.Value(contextKey{}) != nil {
						t.Fatal("evaluation received hidden context input")
					}
					switch failure {
					case "evaluate-error":
						return session.Enrichment{}, errors.New("synthetic evaluation failure")
					case "malformed":
						return session.Enrichment{Values: []string{"too", "many"}}, nil
					case "cancel":
						return session.Enrichment{}, context.Canceled
					case "deadline":
						<-ctx.Done()
						return session.Enrichment{Values: []string{"partial"}}, nil
					default:
						return session.Enrichment{Values: []string{"Label"}}, nil
					}
				}), config)
				if err != nil {
					t.Fatal(err)
				}
				defer profile.Close()
				service := selectedSnapshotService(t, profile)
				got, err := service.Enrich(context.WithValue(t.Context(), contextKey{}, "implicit label"), record)
				if got.Values != nil || profile.backend.Stats().Entries != 0 {
					t.Fatal("failure cached or disclosed partial output")
				}
				var cancelled identity.CancelledError
				var deadline identity.DeadlineExceededError
				switch failure {
				case "cancel":
					if !errors.As(err, &cancelled) {
						t.Fatal("cancellation suppressed", err)
					}
				case "deadline":
					if !errors.As(err, &deadline) {
						t.Fatal("deadline suppressed", err)
					}
				case "malformed":
					var malformed session.EnrichmentMalformedOutputError
					if !errors.Is(err, session.ErrUnavailable) || !errors.As(err, &malformed) {
						t.Fatal("malformed success became omission", err)
					}
				default:
					if policy == session.EnrichmentOmit && err != nil || policy == session.EnrichmentFail && err != session.ErrUnavailable {
						t.Fatal("error policy changed", err)
					}
				}
			})
		}
	}
}

func TestSessionEnrichmentSnapshotCacheConcurrentCallsAndHitCancellation(t *testing.T) {
	record := syntheticDisplaySource(t)
	var evaluations atomic.Int64
	profile, err := NewSessionEnrichmentSnapshotProfile(snapshotCacheSourceFunc(func(context.Context, session.Session, session.EnrichmentSchema) (session.EnrichmentSnapshot, error) {
		return syntheticDisplaySnapshot(t, 1, session.EnrichmentInputField{Name: "label", Value: "Label"}), nil
	}), snapshotCacheDisplayFunc(func(context.Context, session.Session, session.EnrichmentSchema, session.EnrichmentSnapshot) (session.Enrichment, error) {
		evaluations.Add(1)
		return session.Enrichment{Values: []string{"Label"}}, nil
	}), snapshotCacheConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer profile.Close()
	service := selectedSnapshotService(t, profile)
	if _, err := service.Enrich(t.Context(), record); err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	for i := 0; i < 16; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			got, err := service.Enrich(t.Context(), record)
			if err != nil || !reflect.DeepEqual(got.Values, []string{"Label"}) {
				t.Error("concurrent display changed", err)
			}
			if len(got.Values) == 1 {
				got.Values[0] = "caller mutation"
			}
		}()
	}
	group.Wait()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got, err := service.Enrich(ctx, record)
	var cancelled identity.CancelledError
	if !errors.As(err, &cancelled) || got.Values != nil || evaluations.Load() != 1 {
		t.Fatal("hit bypassed cancellation or concurrent cache detached output failed", err)
	}
}

func TestSessionEnrichmentSnapshotCacheRetainsOnlyHashedIdentityAndDisplayValues(t *testing.T) {
	record := syntheticDisplaySource(t)
	snapshot := syntheticDisplaySnapshot(t, 1, session.EnrichmentInputField{Name: "input-label", Value: "External label"})
	profile, err := NewSessionEnrichmentSnapshotProfile(snapshotCacheSourceFunc(func(context.Context, session.Session, session.EnrichmentSchema) (session.EnrichmentSnapshot, error) {
		return snapshot, nil
	}), snapshotCacheDisplayFunc(func(context.Context, session.Session, session.EnrichmentSchema, session.EnrichmentSnapshot) (session.Enrichment, error) {
		return session.Enrichment{Values: []string{"Display label"}}, nil
	}), snapshotCacheConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer profile.Close()
	if _, err := selectedSnapshotService(t, profile).Enrich(t.Context(), record); err != nil {
		t.Fatal(err)
	}
	key, ok := profile.storageKey(record, profile.config.Schema, snapshot)
	if !ok || strings.Contains(key, "display-session") || strings.Contains(key, "External label") || strings.Contains(key, "input-label") {
		t.Fatal("backend key disclosed source inputs")
	}
	stored, found, err := profile.backend.Get(t.Context(), key)
	if err != nil || !found {
		t.Fatal("display cache was not written", err)
	}
	values, err := profile.codec.Decode(stored.Payload)
	if err != nil || !reflect.DeepEqual(values, []string{"Display label"}) {
		t.Fatal("backend retained something other than display values", err)
	}
}

func TestSessionEnrichmentSnapshotCacheCapacityAndSchemaOwnership(t *testing.T) {
	record := syntheticDisplaySource(t)
	config := snapshotCacheConfig()
	config.MaxBytes = 1 // Smaller than the hashed key: retain nothing, evaluate fresh.
	var evaluations int
	profile, err := NewSessionEnrichmentSnapshotProfile(snapshotCacheSourceFunc(func(_ context.Context, _ session.Session, schema session.EnrichmentSchema) (session.EnrichmentSnapshot, error) {
		if !reflect.DeepEqual(schema.FieldNames, []string{"label"}) {
			t.Fatal("capture schema was aliased")
		}
		schema.FieldNames[0] = "capture-owned mutation"
		return syntheticDisplaySnapshot(t, 1, session.EnrichmentInputField{Name: "label", Value: "Label"}), nil
	}), snapshotCacheDisplayFunc(func(_ context.Context, _ session.Session, schema session.EnrichmentSchema, _ session.EnrichmentSnapshot) (session.Enrichment, error) {
		evaluations++
		if !reflect.DeepEqual(schema.FieldNames, []string{"label"}) {
			t.Fatal("evaluation schema was aliased")
		}
		return session.Enrichment{Values: []string{"Label"}}, nil
	}), config)
	if err != nil {
		t.Fatal(err)
	}
	defer profile.Close()
	config.Enrichment.Schema.FieldNames[0] = "caller-owned mutation"
	selection := profile.HTTPSelection()
	if selection == nil {
		t.Fatal("snapshot profile has no HTTP selection")
	}
	selection.Config.Schema.FieldNames[0] = "selection-owned mutation"
	service := selectedSnapshotService(t, profile)
	for i := 0; i < 2; i++ {
		got, err := service.Enrich(t.Context(), record)
		if err != nil || !reflect.DeepEqual(got.Values, []string{"Label"}) {
			t.Fatal("cache-capacity error prevented fresh display", err)
		}
	}
	if evaluations != 2 || profile.backend.Stats().Entries != 0 || profile.backend.Stats().Bytes != 0 {
		t.Fatal("hard retained-byte capacity was not enforced")
	}
	altered := profile.HTTPSelection()
	if altered == nil {
		t.Fatal("snapshot profile has no HTTP selection")
	}
	altered.Config.Schema.Version++
	other, err := session.NewEnrichmentService(altered.Provider, altered.Config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Enrich(t.Context(), record); !errors.Is(err, session.ErrUnavailable) {
		t.Fatal("changed schema reused profile output", err)
	}
}

func TestSessionEnrichmentSnapshotCacheRejectsInvalidComposition(t *testing.T) {
	capture := snapshotCacheSourceFunc(func(context.Context, session.Session, session.EnrichmentSchema) (session.EnrichmentSnapshot, error) {
		t.Fatal("constructor invoked capture")
		return session.EnrichmentSnapshot{}, nil
	})
	evaluate := snapshotCacheDisplayFunc(func(context.Context, session.Session, session.EnrichmentSchema, session.EnrichmentSnapshot) (session.Enrichment, error) {
		t.Fatal("constructor invoked evaluation")
		return session.Enrichment{}, nil
	})
	for _, change := range []func(*SessionEnrichmentSnapshotConfiguration){
		func(c *SessionEnrichmentSnapshotConfiguration) { c.TTL = 0 },
		func(c *SessionEnrichmentSnapshotConfiguration) { c.MaxEntries = 0 },
		func(c *SessionEnrichmentSnapshotConfiguration) { c.MaxBytes = 0 },
		func(c *SessionEnrichmentSnapshotConfiguration) { c.Enrichment.FailurePolicy = 0 },
		func(c *SessionEnrichmentSnapshotConfiguration) { c.Enrichment.Schema.Version = 0 },
		func(c *SessionEnrichmentSnapshotConfiguration) { c.Enrichment.Schema.MaxBytes = 1025 },
		func(c *SessionEnrichmentSnapshotConfiguration) { c.Enrichment.MaximumDuration = 0 },
	} {
		config := snapshotCacheConfig()
		change(&config)
		if profile, err := NewSessionEnrichmentSnapshotProfile(capture, evaluate, config); err != session.ErrInvalidInput || profile != nil {
			t.Fatal("invalid composition was selected", err)
		}
	}
	if profile, err := NewSessionEnrichmentSnapshotProfile(nil, evaluate, snapshotCacheConfig()); err != session.ErrInvalidInput || profile != nil {
		t.Fatal("missing capture owner was accepted", err)
	}
	if profile, err := NewSessionEnrichmentSnapshotProfile(capture, nil, snapshotCacheConfig()); err != session.ErrInvalidInput || profile != nil {
		t.Fatal("missing evaluator was accepted", err)
	}
	var zero SessionEnrichmentSnapshotProfile
	if zero.HTTPSelection() != nil || zero.Close() != nil {
		t.Fatal("zero profile enabled a selection")
	}
}

type snapshotCacheDisplayFunc func(context.Context, session.Session, session.EnrichmentSchema, session.EnrichmentSnapshot) (session.Enrichment, error)

func (f snapshotCacheDisplayFunc) EnrichSnapshot(ctx context.Context, source session.Session, schema session.EnrichmentSchema, snapshot session.EnrichmentSnapshot) (session.Enrichment, error) {
	return f(ctx, source, schema, snapshot)
}

type snapshotCacheLegacyFunc func(context.Context, session.Session, session.EnrichmentSchema) (session.Enrichment, error)

func (f snapshotCacheLegacyFunc) Enrich(ctx context.Context, source session.Session, schema session.EnrichmentSchema) (session.Enrichment, error) {
	return f(ctx, source, schema)
}

func TestSessionEnrichmentSnapshotLeavesUnselectedCallbackUncached(t *testing.T) {
	record := syntheticDisplaySource(t)
	label := "First label"
	var calls int
	service, err := session.NewEnrichmentService(snapshotCacheLegacyFunc(func(context.Context, session.Session, session.EnrichmentSchema) (session.Enrichment, error) {
		calls++
		return session.Enrichment{Values: []string{label}}, nil
	}), snapshotCacheConfig().Enrichment)
	if err != nil {
		t.Fatal(err)
	}
	for _, next := range []string{"First label", "Updated label"} {
		label = next
		got, err := service.Enrich(t.Context(), record)
		if err != nil || !reflect.DeepEqual(got.Values, []string{next}) {
			t.Fatal("unselected callback acquired a display cache", err)
		}
	}
	if calls != 2 {
		t.Fatal("unselected callback stopped evaluating every invocation")
	}
}

type snapshotCacheClock struct{ nanos atomic.Int64 }

func (c *snapshotCacheClock) Now() time.Time { return time.Unix(0, c.nanos.Load()).UTC() }

func syntheticDisplaySource(t testing.TB) session.Session {
	t.Helper()
	policy, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: time.Hour, RefreshAfter: time.Minute, FreshFor: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	bind := func(key string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: key, Version: 1} }
	authority, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: bind("global"), Tenant: bind("tenant"), User: bind("user"), Identifier: bind("identifier"), Credential: bind("credential"), SessionFamily: bind("family"), Session: bind("session"), Authorization: bind("authorization")})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	record, err := session.NewSession(session.SessionSpec{SessionID: "display-session", FamilyID: "display-family", TenantID: identity.TenantID("display-tenant"), UserID: identity.UserID("display-user"), Audience: "display", Version: 1, FamilyVersion: 1, Remember: policy, Authority: authority, Lookup: session.TokenDigest{KeyVersion: 1, Sum: [32]byte{1}}, Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationAnonymous, AnonymousAt: now}, IssuedAt: now, LastActivityAt: now})
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func snapshotCacheConfig() SessionEnrichmentSnapshotConfiguration {
	return SessionEnrichmentSnapshotConfiguration{Enrichment: session.EnrichmentConfig{Schema: session.EnrichmentSchema{Version: 1, FieldNames: []string{"label"}, MaxBytes: 128}, MaximumDuration: time.Second, FailurePolicy: session.EnrichmentFail}, TTL: time.Minute, MaxEntries: 2, MaxBytes: 4096}
}

func syntheticDisplaySnapshot(t testing.TB, revision uint64, fields ...session.EnrichmentInputField) session.EnrichmentSnapshot {
	t.Helper()
	snapshot, err := session.NewEnrichmentSnapshot(revision, fields)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func selectedSnapshotService(t testing.TB, profile *SessionEnrichmentSnapshotProfile) *session.EnrichmentService {
	t.Helper()
	selection := profile.HTTPSelection()
	if selection == nil {
		t.Fatal("snapshot profile has no HTTP selection")
	}
	service, err := session.NewEnrichmentService(selection.Provider, selection.Config)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func TestSessionEnrichmentSnapshotCacheUsesCompleteExplicitInputsAndDetachedOutput(t *testing.T) {
	record := syntheticDisplaySource(t)
	snapshot := syntheticDisplaySnapshot(t, 1, session.EnrichmentInputField{Name: "label", Value: "First label"})
	var captures, evaluations int
	profile, err := NewSessionEnrichmentSnapshotProfile(snapshotCacheSourceFunc(func(_ context.Context, source session.Session, schema session.EnrichmentSchema) (session.EnrichmentSnapshot, error) {
		captures++
		if !reflect.DeepEqual(source, record) || schema.Version != 1 {
			t.Fatal("capture lost original source/schema")
		}
		return snapshot, nil
	}), snapshotCacheDisplayFunc(func(_ context.Context, source session.Session, schema session.EnrichmentSchema, input session.EnrichmentSnapshot) (session.Enrichment, error) {
		evaluations++
		if !reflect.DeepEqual(source, record) || schema.Version != 1 {
			t.Fatal("evaluation lost original source/schema")
		}
		return session.Enrichment{Values: []string{input.Fields()[0].Value}}, nil
	}), snapshotCacheConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer profile.Close()
	service := selectedSnapshotService(t, profile)
	for i := 0; i < 2; i++ {
		got, err := service.Enrich(t.Context(), record)
		if err != nil || !reflect.DeepEqual(got.Values, []string{"First label"}) {
			t.Fatal("selected display failed", err)
		}
		got.Values[0] = "consumer mutation"
	}
	if captures != 2 || evaluations != 1 {
		t.Fatal("cache did not capture fresh complete inputs or reuse identical display output")
	}
	for _, next := range []session.EnrichmentSnapshot{
		syntheticDisplaySnapshot(t, 1, session.EnrichmentInputField{Name: "label", Value: "Updated label"}),
		syntheticDisplaySnapshot(t, 2, session.EnrichmentInputField{Name: "label", Value: "Revised label"}),
		syntheticDisplaySnapshot(t, 2, session.EnrichmentInputField{Name: "renamed", Value: "Renamed label"}),
	} {
		snapshot = next
		before := evaluations
		got, err := service.Enrich(t.Context(), record)
		if err != nil || !reflect.DeepEqual(got.Values, []string{next.Fields()[0].Value}) || evaluations != before+1 {
			t.Fatal("changed complete snapshot reused old display", err)
		}
	}
	bindings, _ := record.Bindings()
	bindings.LastActivityAt = bindings.LastActivityAt.Add(time.Second)
	record, err = session.NewSession(bindings)
	if err != nil {
		t.Fatal(err)
	}
	before := evaluations
	if _, err := service.Enrich(t.Context(), record); err != nil || evaluations != before+1 {
		t.Fatal("changed complete source reused old output", err)
	}
	if stats := profile.backend.Stats(); stats.Entries > 2 || stats.Bytes > 4096 || stats.Evictions == 0 {
		t.Fatal("actual cache owner exceeded configured cardinality")
	}
}

func TestSessionEnrichmentSnapshotCacheNeverRetainsFailuresOrUsesStaleOutput(t *testing.T) {
	record := syntheticDisplaySource(t)
	clock := &snapshotCacheClock{}
	clock.nanos.Store(time.Now().UnixNano())
	config := snapshotCacheConfig()
	config.Clock = clock
	config.Enrichment.FailurePolicy = session.EnrichmentOmit
	var failCapture, failEvaluation bool
	var evaluations int
	profile, err := NewSessionEnrichmentSnapshotProfile(snapshotCacheSourceFunc(func(context.Context, session.Session, session.EnrichmentSchema) (session.EnrichmentSnapshot, error) {
		if failCapture {
			return session.EnrichmentSnapshot{}, errors.New("synthetic capture failure")
		}
		return syntheticDisplaySnapshot(t, 1, session.EnrichmentInputField{Name: "label", Value: "Label"}), nil
	}), snapshotCacheDisplayFunc(func(context.Context, session.Session, session.EnrichmentSchema, session.EnrichmentSnapshot) (session.Enrichment, error) {
		evaluations++
		if failEvaluation {
			return session.Enrichment{}, errors.New("synthetic evaluation failure")
		}
		return session.Enrichment{Values: []string{"Label"}}, nil
	}), config)
	if err != nil {
		t.Fatal(err)
	}
	defer profile.Close()
	service := selectedSnapshotService(t, profile)
	if _, err := service.Enrich(t.Context(), record); err != nil {
		t.Fatal(err)
	}
	failCapture = true
	if got, err := service.Enrich(t.Context(), record); err != nil || got.Values != nil {
		t.Fatal("capture failure returned retained output", err)
	}
	failCapture = false
	clock.nanos.Add(int64(config.TTL))
	failEvaluation = true
	for i := 0; i < 2; i++ {
		if got, err := service.Enrich(t.Context(), record); err != nil || got.Values != nil {
			t.Fatal("expired display survived callback failure", err)
		}
	}
	if evaluations != 3 {
		t.Fatal("callback failures were cached")
	}
	failEvaluation = false
	profile.Close()
	if got, err := service.Enrich(t.Context(), record); err != nil || !reflect.DeepEqual(got.Values, []string{"Label"}) || evaluations != 4 {
		t.Fatal("unavailable cache prevented fresh display fallback", err)
	}
}
