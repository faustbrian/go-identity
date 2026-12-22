package reference

import (
	"context"
	"fmt"
	"slices"
	"time"

	cache "github.com/faustbrian/go-cache/v4"
	cachememory "github.com/faustbrian/go-cache/v4/adapters/memory"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// SessionEnrichmentSnapshotSource captures all external display inputs coherently
// on EVERY invocation, including cache hits. Capture receives the unchanged
// structural session and owned output schema, never authentication evidence.
// Its context supplies cancellation/deadlines only, without request values.
// Implementations must be bounded and concurrency-safe; return ordinary display
// inputs only, never raw credentials or private authorization material.
type SessionEnrichmentSnapshotSource interface {
	Capture(context.Context, session.Session, session.EnrichmentSchema) (session.EnrichmentSnapshot, error)
}

// SessionEnrichmentSnapshotConfiguration selects one process-local display cache.
// Enrichment retains the existing HTTP schema, failure and cancellation rules.
// TTL must be positive; MaxEntries and MaxBytes are positive hard retained
// entry/key+payload limits, not limits on all runtime allocation. Clock is only
// for cache expiration; nil selects the system clock. It must be concurrency-safe
// and must not re-enter this profile. No stale or background loading is selected.
type SessionEnrichmentSnapshotConfiguration struct {
	Enrichment session.EnrichmentConfig
	TTL        time.Duration
	MaxEntries int
	MaxBytes   int
	Clock      cache.Clock
}

// SessionEnrichmentSnapshotProfile borrows the capture/evaluation callbacks and
// owns a bounded go-cache memory backend. HTTPSelection opts into the existing
// display-only response envelope, without replacing session admission or changing
// default uncached enrichment. Retained state is hashed identity and detached
// display strings only, never session state, validity, proof or credentials.
// Calls are concurrency-safe when the borrowed callbacks/clock are. The caller
// owns Close and must keep callbacks alive through all calls, including fallback.
type SessionEnrichmentSnapshotProfile struct {
	source    SessionEnrichmentSnapshotSource
	evaluator *session.SnapshotEnrichmentService
	config    session.EnrichmentConfig
	ttl       time.Duration
	clock     cache.Clock
	backend   *cachememory.Backend
	keys      cache.KeySpace[string]
	codec     cache.JSONCodec[[]string]
}

// NewSessionEnrichmentSnapshotProfile freezes the exact selected schema and
// creates an empty bounded cache without callbacks, services or background work.
// Callback code/configuration must remain fixed for this owner's lifetime;
// changing interpretation requires a new snapshot revision or profile owner.
func NewSessionEnrichmentSnapshotProfile(source SessionEnrichmentSnapshotSource, provider session.SnapshotSessionEnricher, config SessionEnrichmentSnapshotConfiguration) (*SessionEnrichmentSnapshotProfile, error) {
	if nilServerDependency(source) || config.TTL <= 0 || config.MaxEntries <= 0 || config.MaxBytes <= 0 {
		return nil, session.ErrInvalidInput
	}
	if config.Enrichment.FailurePolicy != session.EnrichmentFail && config.Enrichment.FailurePolicy != session.EnrichmentOmit {
		return nil, session.ErrInvalidInput
	}
	// The outer HTTP enrichment owner applies omission; the inner snapshot
	// evaluator must preserve callback errors rather than cache an omitted value.
	evaluatorConfig := config.Enrichment
	evaluatorConfig.FailurePolicy = session.EnrichmentFail
	evaluator, err := session.NewSnapshotEnrichmentService(provider, evaluatorConfig)
	if err != nil {
		return nil, session.ErrInvalidInput
	}
	// The public authenticated GET contract bounds both name and value bytes to
	// 1 KiB (http/session.GetEnrichmentConfig), stricter than the root callback.
	nameBytes := 0
	for _, name := range config.Enrichment.Schema.FieldNames {
		nameBytes += len(name)
	}
	if config.Enrichment.Schema.MaxBytes > 1024 || nameBytes > 1024 {
		return nil, session.ErrInvalidInput
	}
	if config.Clock == nil {
		config.Clock = cache.SystemClock{}
	}
	backend, err := cachememory.New(cachememory.Config{MaxEntries: config.MaxEntries, MaxBytes: config.MaxBytes, Clock: config.Clock})
	if err != nil {
		return nil, session.ErrInvalidInput
	}
	keys, err := cache.NewKeySpace("identity-display", "snapshot", 1, cache.StringKeyEncoder{}, 128)
	if err != nil {
		_ = backend.Close()
		return nil, session.ErrInvalidInput
	}
	config.Enrichment.Schema.FieldNames = slices.Clone(config.Enrichment.Schema.FieldNames)
	return &SessionEnrichmentSnapshotProfile{
		source: source, evaluator: evaluator, config: config.Enrichment, ttl: config.TTL,
		clock: config.Clock, backend: backend, keys: keys,
		// JSON can escape each of the 1 KiB display bytes to six bytes; field
		// delimiters, string quotes and the codec version fit in the remainder.
		codec: cache.JSONCodec[[]string]{Version: 1, MaxEncodedSize: 8192},
	}, nil
}

// HTTPSelection returns an owned selection for HTTPSessionConfiguration.Enrichment.
// The provider is borrowed, not transferred to the graph's shutdown owner.
// Nil/zero profiles return nil. A changed schema requires a new profile, never
// a caller-edited selection. Authentication and authorization remain independent.
func (p *SessionEnrichmentSnapshotProfile) HTTPSelection() *sessionhttp.GetEnrichmentConfig {
	if p == nil || p.backend == nil {
		return nil
	}
	config := p.config
	config.Schema.FieldNames = slices.Clone(config.Schema.FieldNames)
	return &sessionhttp.GetEnrichmentConfig{Provider: sessionEnrichmentSnapshotCallback{p}, Config: config}
}

// Close releases the retained display cache. It is safe concurrently with reads
// and is idempotent. Subsequent selected reads evaluate fresh uncached display
// output; Close neither cancels callbacks nor changes native session validity.
func (p *SessionEnrichmentSnapshotProfile) Close() error {
	if p == nil || p.backend == nil {
		return nil
	}
	return p.backend.Close()
}

type sessionEnrichmentSnapshotCallback struct {
	owner *SessionEnrichmentSnapshotProfile
}

func (c sessionEnrichmentSnapshotCallback) Enrich(ctx context.Context, source session.Session, schema session.EnrichmentSchema) (session.Enrichment, error) {
	p := c.owner
	if schema.Version != p.config.Schema.Version || schema.MaxBytes != p.config.Schema.MaxBytes || !slices.Equal(schema.FieldNames, p.config.Schema.FieldNames) {
		return session.Enrichment{}, session.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return session.Enrichment{}, err
	}
	captureSchema := schema
	captureSchema.FieldNames = slices.Clone(schema.FieldNames)
	snapshot, err := p.source.Capture(sessionEnrichmentSnapshotContext{ctx}, source, captureSchema)
	if err != nil {
		return session.Enrichment{}, err
	}
	if err := ctx.Err(); err != nil {
		return session.Enrichment{}, err
	}
	key, cacheable := p.storageKey(source, schema, snapshot)
	if cacheable {
		stored, found, readErr := p.backend.Get(ctx, key)
		if readErr == nil && found {
			if values, decodeErr := p.codec.Decode(stored.Payload); decodeErr == nil {
				return session.Enrichment{Values: values}, nil
			}
		}
	}

	projection, err := p.evaluator.Enrich(ctx, source, snapshot)
	if err != nil || projection.Values == nil || !cacheable {
		return projection, err
	}
	if payload, encodeErr := p.codec.Encode(projection.Values); encodeErr == nil {
		deadline := p.clock.Now().UTC().Round(0).Add(p.ttl)
		_, _ = p.backend.Set(ctx, key, cache.Record{Payload: payload, ExpiresAt: deadline, StaleAt: deadline}, cache.Unconditional)
	}
	return projection, nil
}

// sessionEnrichmentSnapshotContext keeps the caller's cancellation for one
// Capture call while hiding its values; it is never retained.
//
//glippy:ignore context/no-stored-context -- per-call wrapper that strips context values, never stored beyond the call.
type sessionEnrichmentSnapshotContext struct{ context.Context }

func (sessionEnrichmentSnapshotContext) Value(any) any { return nil }

// Format redacts borrowed display configuration.
func (SessionEnrichmentSnapshotConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.SessionEnrichmentSnapshotConfiguration(redacted)"))
}

// Format redacts runtime display composition.
func (SessionEnrichmentSnapshotProfile) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.SessionEnrichmentSnapshotProfile(redacted)"))
}

// MarshalJSON denies implicit display configuration export.
func (SessionEnrichmentSnapshotConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit display configuration export.
func (SessionEnrichmentSnapshotConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalJSON denies implicit runtime composition export.
func (SessionEnrichmentSnapshotProfile) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit runtime composition export.
func (SessionEnrichmentSnapshotProfile) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
