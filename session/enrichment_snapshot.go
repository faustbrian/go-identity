package session

import (
	"context"
	"fmt"
	"strings"
	"unicode/utf8"
)

// EnrichmentInputField is one named external display input. Names follow the
// EnrichmentSchema field-name rules; values are UTF-8 display text, never
// credentials or authorization facts. Constructors detach both strings.
type EnrichmentInputField struct {
	Name  string
	Value string
}

// EnrichmentSnapshot owns the complete ordered external display inputs for one
// evaluation. Zero is invalid. Copies are immutable and concurrency-safe;
// Fields returns detached storage. Revision identifies the deployment's input
// interpretation, not authority or freshness. A revision alone is not a cache
// key: all field names, values and ordering also belong to source identity.
type EnrichmentSnapshot struct{ state *enrichmentSnapshotState }

type enrichmentSnapshotState struct {
	revision uint64
	fields   []EnrichmentInputField
}

// NewEnrichmentSnapshot freezes 1..32 unique named inputs, with at most 16384
// total UTF-8 value bytes and a positive revision. Empty values are valid.
// These are the existing enrichment schema bounds, applied to external inputs.
// The caller must capture all external values coherently before construction;
// this constructor neither reads a store nor proves that the snapshot is current.
func NewEnrichmentSnapshot(revision uint64, fields []EnrichmentInputField) (EnrichmentSnapshot, error) {
	if revision == 0 || len(fields) < 1 || len(fields) > 32 {
		return EnrichmentSnapshot{}, ErrInvalidInput
	}
	names := make([]string, len(fields))
	remaining := 16384
	for i, field := range fields {
		names[i] = field.Name
		if len(field.Value) > remaining || !utf8.ValidString(field.Value) {
			return EnrichmentSnapshot{}, ErrInvalidInput
		}
		remaining -= len(field.Value)
	}
	if !validEnrichmentSchema(EnrichmentSchema{Version: revision, FieldNames: names, MaxBytes: 16384}) {
		return EnrichmentSnapshot{}, ErrInvalidInput
	}
	return EnrichmentSnapshot{&enrichmentSnapshotState{revision: revision, fields: copyEnrichmentInputFields(fields)}}, nil
}

// Revision returns the input interpretation revision, or zero for an invalid snapshot.
func (s EnrichmentSnapshot) Revision() uint64 {
	if s.state == nil {
		return 0
	}
	return s.state.revision
}

// Fields returns an ordered detached copy, or nil for an invalid snapshot.
func (s EnrichmentSnapshot) Fields() []EnrichmentInputField {
	if s.state == nil {
		return nil
	}
	return copyEnrichmentInputFields(s.state.fields)
}

func copyEnrichmentInputFields(fields []EnrichmentInputField) []EnrichmentInputField {
	out := make([]EnrichmentInputField, len(fields))
	for i, field := range fields {
		out[i] = EnrichmentInputField{Name: strings.Clone(field.Name), Value: strings.Clone(field.Value)}
	}
	return out
}

// SnapshotSessionEnricher evaluates only the complete unchanged Session,
// declared output schema and explicit snapshot. No implicit external inputs
// are permitted: do not read mutable callback state, stores, ambient settings,
// wall time, randomness or request context values to determine output. Pass
// such display inputs in the snapshot instead. Code/configuration changes that
// alter interpretation require a new revision or a new profile owner.
//
// ctx supplies cancellation and deadlines only; its values are hidden. The
// callback must honor cancellation and be concurrency-safe. Like SessionEnricher,
// it returns display data only, never authentication or authorization evidence.
// This contract cannot enforce callback purity; opt in only with a reviewed
// implementation that observes it.
type SnapshotSessionEnricher interface {
	EnrichSnapshot(context.Context, Session, EnrichmentSchema, EnrichmentSnapshot) (Enrichment, error)
}

// SnapshotEnrichmentService is an explicit uncached display-input profile.
// It preserves EnrichmentService's schema validation, failure policy, output
// ownership and cancellation without changing its original API or defaults.
// Every call evaluates its own immutable snapshot; there is no shared per-call
// state, retained output, store lock or background goroutine.
type SnapshotEnrichmentService struct {
	provider SnapshotSessionEnricher
	config   EnrichmentConfig
}

// NewSnapshotEnrichmentService validates and freezes the callback and existing
// enrichment configuration without calling it. It borrows the callback until
// all calls finish. No authentication, session validity or cache is configured.
func NewSnapshotEnrichmentService(provider SnapshotSessionEnricher, config EnrichmentConfig) (*SnapshotEnrichmentService, error) {
	if issuerNil(provider) {
		return nil, ErrInvalidInput
	}
	service, err := NewEnrichmentService(snapshotEnricher{provider: provider}, config)
	if err != nil {
		return nil, err
	}
	return &SnapshotEnrichmentService{provider: provider, config: service.config}, nil
}

// Enrich evaluates the exact source/schema and complete snapshot after the
// caller's independent admission. Invalid inputs return ErrInvalidInput;
// callback errors, panics and cancellation have the EnrichmentService semantics.
// Malformed successful output returns EnrichmentMalformedOutputError wrapping
// ErrUnavailable, preserving failure through optional callback composition.
// Context values cannot act as hidden inputs.
// The result must never authorize, authenticate, renew or replace session state.
func (s *SnapshotEnrichmentService) Enrich(ctx context.Context, source Session, snapshot EnrichmentSnapshot) (Enrichment, error) {
	if s == nil || issuerNil(s.provider) || ctx == nil || snapshot.state == nil {
		return Enrichment{}, ErrInvalidInput
	}
	// Each invocation binds its own snapshot without a mutable current-input
	// slot or callback lock. The configuration was frozen at construction.
	service := EnrichmentService{
		provider: snapshotEnricher{provider: s.provider, snapshot: snapshot},
		config:   s.config,
	}
	return service.enrich(ctx, source, EnrichmentMalformedOutputError{})
}

type snapshotEnricher struct {
	provider SnapshotSessionEnricher
	snapshot EnrichmentSnapshot
}

func (p snapshotEnricher) Enrich(ctx context.Context, source Session, schema EnrichmentSchema) (Enrichment, error) {
	return p.provider.EnrichSnapshot(enrichmentCancellationContext{ctx}, source, schema, p.snapshot)
}

//glippy:ignore context/no-stored-context -- Per-call wrapper forwards cancellation and deadlines while hiding request values.
type enrichmentCancellationContext struct{ context.Context }

func (enrichmentCancellationContext) Value(any) any { return nil }

// Format redacts external display fields from diagnostics.
func (EnrichmentInputField) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("session.EnrichmentInputField(redacted)"))
}

// Format redacts the complete external snapshot from diagnostics.
func (EnrichmentSnapshot) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("session.EnrichmentSnapshot(redacted)"))
}

// Format redacts borrowed runtime composition from diagnostics.
func (SnapshotEnrichmentService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("session.SnapshotEnrichmentService(redacted)"))
}

// MarshalJSON denies implicit external display input export.
func (EnrichmentInputField) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalText denies implicit external display input export.
func (EnrichmentInputField) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalJSON denies implicit external snapshot export.
func (EnrichmentSnapshot) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalText denies implicit external snapshot export.
func (EnrichmentSnapshot) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalJSON denies implicit runtime composition export.
func (SnapshotEnrichmentService) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalText denies implicit runtime composition export.
func (SnapshotEnrichmentService) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
