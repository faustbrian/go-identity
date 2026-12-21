package session_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

type snapshotDisplayEnricher func(context.Context, session.Session, session.EnrichmentSchema, session.EnrichmentSnapshot) (session.Enrichment, error)

func (f snapshotDisplayEnricher) EnrichSnapshot(ctx context.Context, source session.Session, schema session.EnrichmentSchema, snapshot session.EnrichmentSnapshot) (session.Enrichment, error) {
	return f(ctx, source, schema, snapshot)
}

func displaySnapshot(t testing.TB, revision uint64, label string) session.EnrichmentSnapshot {
	t.Helper()
	snapshot, err := session.NewEnrichmentSnapshot(revision, []session.EnrichmentInputField{{Name: "label", Value: label}})
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestSnapshotEnrichmentPreservesCompleteSourceSchemaAndExternalInputs(t *testing.T) {
	source, _ := session.NewSession(sessionSpec(t))
	config := enrichmentConfig()
	config.Schema.MaxBytes = 128
	wantSchema := config.Schema
	wantSchema.FieldNames = append([]string(nil), config.Schema.FieldNames...)
	service, err := session.NewSnapshotEnrichmentService(snapshotDisplayEnricher(func(ctx context.Context, gotSource session.Session, schema session.EnrichmentSchema, snapshot session.EnrichmentSnapshot) (session.Enrichment, error) {
		if !reflect.DeepEqual(gotSource, source) || !reflect.DeepEqual(schema, wantSchema) {
			t.Fatal("snapshot profile changed complete source or declared schema")
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("callback has no deadline")
		}
		fields := snapshot.Fields()
		label := fields[0].Value
		fields[0].Value = "callback-owned mutation"
		schema.FieldNames[0] = "callback-owned mutation"
		return session.Enrichment{Values: []string{label}}, nil
	}), config)
	if err != nil {
		t.Fatal(err)
	}
	config.Schema.FieldNames[0] = "caller-owned mutation"
	for _, input := range []struct {
		label    string
		revision uint64
	}{{"First label", 1}, {"Updated label", 1}, {"Revised label", 2}} {
		fields := []session.EnrichmentInputField{{Name: "label", Value: input.label}}
		snapshot, err := session.NewEnrichmentSnapshot(input.revision, fields)
		if err != nil {
			t.Fatal(err)
		}
		fields[0].Value = "caller-owned mutation"
		got, err := service.Enrich(context.Background(), source, snapshot)
		if err != nil || !reflect.DeepEqual(got.Values, []string{input.label}) || snapshot.Revision() != input.revision || snapshot.Fields()[0].Value != input.label {
			t.Fatal("external input was cached, aliased or altered", err)
		}
		got.Values[0] = "consumer-owned mutation"
		again, err := service.Enrich(context.Background(), source, snapshot)
		if err != nil || again.Values[0] != input.label {
			t.Fatal("consumer mutation escaped returned projection", err)
		}
	}
}

func TestEnrichmentSnapshotBoundsAndDiagnostics(t *testing.T) {
	for _, invalid := range []struct {
		name   string
		fields []session.EnrichmentInputField
	}{
		{name: "nil fields"},
		{name: "empty fields", fields: []session.EnrichmentInputField{}},
		{name: "empty name", fields: []session.EnrichmentInputField{{Value: "label"}}},
		{name: "invisible name", fields: []session.EnrichmentInputField{{Name: "label\n"}}},
		{name: "invalid UTF-8", fields: []session.EnrichmentInputField{{Name: "label", Value: string([]byte{0xff})}}},
		{name: "oversize value", fields: []session.EnrichmentInputField{{Name: "label", Value: strings.Repeat("a", 16385)}}},
		{name: "duplicate names", fields: []session.EnrichmentInputField{{Name: "label"}, {Name: "label"}}},
		{name: "oversize name", fields: []session.EnrichmentInputField{{Name: strings.Repeat("a", 65)}}},
		{name: "too many fields", fields: make([]session.EnrichmentInputField, 33)},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			if _, err := session.NewEnrichmentSnapshot(1, invalid.fields); err != session.ErrInvalidInput {
				t.Fatal("invalid snapshot accepted", err)
			}
		})
	}
	if _, err := session.NewEnrichmentSnapshot(0, []session.EnrichmentInputField{{Name: "label"}}); err != session.ErrInvalidInput {
		t.Fatal("zero revision accepted", err)
	}
	fields := make([]session.EnrichmentInputField, 32)
	for i := range fields {
		fields[i] = session.EnrichmentInputField{Name: fmt.Sprintf("label%d", i), Value: strings.Repeat("é", 256)}
	}
	snapshot, err := session.NewEnrichmentSnapshot(1, fields)
	if err != nil || len(snapshot.Fields()) != 32 {
		t.Fatal("inclusive snapshot limits rejected", err)
	}
	fields[31].Value += "x"
	if _, err := session.NewEnrichmentSnapshot(1, fields); err != session.ErrInvalidInput {
		t.Fatal("total byte bound not enforced", err)
	}
	for _, value := range []any{snapshot, fields[0]} {
		if _, err := json.Marshal(value); !errors.Is(err, session.ErrSecretSerialization) {
			t.Fatal("implicit display input export permitted", err)
		}
		if strings.Contains(fmt.Sprintf("%+v", value), fields[0].Value) || strings.Contains(fmt.Sprintf("%#v", value), "label0") {
			t.Fatal("display input leaked through diagnostics")
		}
	}
	var zero session.EnrichmentSnapshot
	if zero.Revision() != 0 || zero.Fields() != nil {
		t.Fatal("invalid snapshot fabricated fields")
	}
}

func TestEnrichmentSnapshotPreservesNamesOrderingAndEmptyValues(t *testing.T) {
	fields := []session.EnrichmentInputField{
		{Name: strings.Repeat("a", 64), Value: ""},
		{Name: "label", Value: "Ordinary member"},
	}
	snapshot, err := session.NewEnrichmentSnapshot(7, fields)
	if err != nil || snapshot.Revision() != 7 || !reflect.DeepEqual(snapshot.Fields(), fields) {
		t.Fatal("snapshot normalized or discarded supplied inputs", err)
	}
	projection := snapshot.Fields()
	projection[0], projection[1] = projection[1], projection[0]
	projection[0].Name = "consumer-owned name"
	if !reflect.DeepEqual(snapshot.Fields(), fields) {
		t.Fatal("projection changed snapshot ordering or names")
	}
}

func TestSnapshotEnrichmentContextValuesAreNotInputs(t *testing.T) {
	type displayContextKey struct{}
	ctx := context.WithValue(context.Background(), displayContextKey{}, "implicit label")
	source, _ := session.NewSession(sessionSpec(t))
	service, err := session.NewSnapshotEnrichmentService(snapshotDisplayEnricher(func(ctx context.Context, _ session.Session, _ session.EnrichmentSchema, snapshot session.EnrichmentSnapshot) (session.Enrichment, error) {
		if ctx.Value(displayContextKey{}) != nil {
			t.Fatal("implicit context input reached callback")
		}
		return session.Enrichment{Values: []string{snapshot.Fields()[0].Value}}, nil
	}), enrichmentConfig())
	if err != nil {
		t.Fatal(err)
	}
	got, err := service.Enrich(ctx, source, displaySnapshot(t, 1, "label"))
	if err != nil || !reflect.DeepEqual(got.Values, []string{"label"}) {
		t.Fatal("explicit display input lost", err)
	}
	if _, err := json.Marshal(*service); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("runtime composition exported", err)
	}
}

func TestSnapshotEnrichmentReevaluatesChangedSessionAndOutputSchema(t *testing.T) {
	firstSpec := sessionSpec(t)
	secondSpec := firstSpec
	secondSpec.LastActivityAt = firstSpec.LastActivityAt.Add(time.Second)
	first, _ := session.NewSession(firstSpec)
	second, _ := session.NewSession(secondSpec)
	snapshot := displaySnapshot(t, 1, "label")
	for _, record := range []session.Session{first, second} {
		for _, version := range []uint64{1, 2} {
			config := enrichmentConfig()
			config.Schema.Version = version
			config.Schema.MaxBytes = 128
			config.Schema.FieldNames = []string{fmt.Sprintf("label%d", version)}
			service, err := session.NewSnapshotEnrichmentService(snapshotDisplayEnricher(func(_ context.Context, source session.Session, schema session.EnrichmentSchema, got session.EnrichmentSnapshot) (session.Enrichment, error) {
				if !reflect.DeepEqual(source, record) || !reflect.DeepEqual(schema, config.Schema) || !reflect.DeepEqual(got.Fields(), snapshot.Fields()) {
					t.Fatal("source, schema or external inputs were substituted")
				}
				bindings, _ := source.Bindings()
				return session.Enrichment{Values: []string{fmt.Sprintf("%s %d", bindings.LastActivityAt.Format(time.RFC3339Nano), schema.Version)}}, nil
			}), config)
			if err != nil {
				t.Fatal(err)
			}
			bindings, _ := record.Bindings()
			got, err := service.Enrich(context.Background(), record, snapshot)
			want := fmt.Sprintf("%s %d", bindings.LastActivityAt.Format(time.RFC3339Nano), version)
			if err != nil || !reflect.DeepEqual(got.Values, []string{want}) {
				t.Fatal("complete changed source or schema lost", err)
			}
		}
	}
}

func TestSnapshotEnrichmentPropagatesCallerCancellationAndEarlierDeadline(t *testing.T) {
	source, _ := session.NewSession(sessionSpec(t))
	snapshot := displaySnapshot(t, 1, "label")
	for _, cancelDuringCall := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		callerDeadline, _ := ctx.Deadline()
		config := enrichmentConfig()
		config.MaximumDuration = 5 * time.Second
		config.FailurePolicy = session.EnrichmentOmit
		service, err := session.NewSnapshotEnrichmentService(snapshotDisplayEnricher(func(callback context.Context, _ session.Session, _ session.EnrichmentSchema, _ session.EnrichmentSnapshot) (session.Enrichment, error) {
			if deadline, ok := callback.Deadline(); !ok || !deadline.Equal(callerDeadline) {
				t.Fatal("earlier caller deadline lost")
			}
			if cancelDuringCall {
				cancel()
				<-callback.Done()
			}
			return session.Enrichment{Values: []string{"label"}}, nil
		}), config)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		got, err := service.Enrich(ctx, source, snapshot)
		cancel()
		if cancelDuringCall {
			var cancelled identity.CancelledError
			if !errors.As(err, &cancelled) || got.Values != nil {
				t.Fatal("caller cancellation became optional display success", err)
			}
		} else if err != nil || !reflect.DeepEqual(got.Values, []string{"label"}) {
			t.Fatal("bounded display callback failed", err)
		}
	}
}

func TestSnapshotEnrichmentRetainsFailuresAndCancellation(t *testing.T) {
	source, _ := session.NewSession(sessionSpec(t))
	snapshot := displaySnapshot(t, 1, "label")
	for _, policy := range []session.EnrichmentFailurePolicy{session.EnrichmentFail, session.EnrichmentOmit} {
		for _, failure := range []string{"error", "panic", "malformed", "cancel", "deadline"} {
			t.Run(fmt.Sprintf("%d/%s", policy, failure), func(t *testing.T) {
				config := enrichmentConfig()
				config.FailurePolicy = policy
				config.MaximumDuration = time.Millisecond
				service, err := session.NewSnapshotEnrichmentService(snapshotDisplayEnricher(func(ctx context.Context, _ session.Session, _ session.EnrichmentSchema, _ session.EnrichmentSnapshot) (session.Enrichment, error) {
					switch failure {
					case "error":
						return session.Enrichment{}, errors.New("display callback detail")
					case "panic":
						panic("display callback detail")
					case "cancel":
						return session.Enrichment{}, context.Canceled
					case "deadline":
						<-ctx.Done()
						return session.Enrichment{Values: []string{"partial"}}, nil
					default:
						return session.Enrichment{Values: []string{"too", "many"}}, nil
					}
				}), config)
				if err != nil {
					t.Fatal(err)
				}
				got, err := service.Enrich(context.Background(), source, snapshot)
				if got.Values != nil {
					t.Fatal("failure returned partial output")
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
						t.Fatal("malformed success did not fail", err)
					}
				default:
					if policy == session.EnrichmentFail && err != session.ErrUnavailable || policy == session.EnrichmentOmit && err != nil {
						t.Fatal("failure policy changed", err)
					}
				}
			})
		}
	}
}

func TestSnapshotEnrichmentRejectsInvalidInputsAndKeepsConcurrentCallsSeparate(t *testing.T) {
	source, _ := session.NewSession(sessionSpec(t))
	provider := snapshotDisplayEnricher(func(_ context.Context, _ session.Session, _ session.EnrichmentSchema, snapshot session.EnrichmentSnapshot) (session.Enrichment, error) {
		return session.Enrichment{Values: []string{snapshot.Fields()[0].Value}}, nil
	})
	if _, err := session.NewSnapshotEnrichmentService(nil, enrichmentConfig()); err != session.ErrInvalidInput {
		t.Fatal("nil callback", err)
	}
	var nilProvider snapshotDisplayEnricher
	if _, err := session.NewSnapshotEnrichmentService(nilProvider, enrichmentConfig()); err != session.ErrInvalidInput {
		t.Fatal("typed nil callback", err)
	}
	if _, err := session.NewSnapshotEnrichmentService(provider, session.EnrichmentConfig{}); err != session.ErrInvalidInput {
		t.Fatal("invalid config", err)
	}
	service, _ := session.NewSnapshotEnrichmentService(provider, enrichmentConfig())
	for _, invalidService := range []*session.SnapshotEnrichmentService{nil, {}} {
		if _, err := invalidService.Enrich(context.Background(), source, displaySnapshot(t, 1, "label")); err != session.ErrInvalidInput {
			t.Fatal("invalid service", err)
		}
	}
	for _, input := range []struct {
		ctx      context.Context
		source   session.Session
		snapshot session.EnrichmentSnapshot
	}{{nil, source, displaySnapshot(t, 1, "label")}, {context.Background(), session.Session{}, displaySnapshot(t, 1, "label")}, {context.Background(), source, session.EnrichmentSnapshot{}}} {
		if _, err := service.Enrich(input.ctx, input.source, input.snapshot); err != session.ErrInvalidInput {
			t.Fatal("invalid input", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, err := service.Enrich(ctx, source, displaySnapshot(t, 1, "label"))
	var cancelled identity.CancelledError
	if !errors.As(err, &cancelled) || got.Values != nil {
		t.Fatal("pre-cancellation suppressed", err)
	}
	var group sync.WaitGroup
	for i := 0; i < 16; i++ {
		label := fmt.Sprintf("label%d", i)
		snapshot := displaySnapshot(t, uint64(i+1), label)
		group.Add(1)
		go func() {
			defer group.Done()
			got, err := service.Enrich(context.Background(), source, snapshot)
			if err != nil || !reflect.DeepEqual(got.Values, []string{label}) {
				t.Error("concurrent snapshot mixed", err)
			}
		}()
	}
	group.Wait()
}
