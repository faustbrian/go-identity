package reference

import (
	"context"
	"fmt"
	"sync"

	clock "github.com/faustbrian/go-clock"
	httpclient "github.com/faustbrian/go-http-client/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/hibp"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
)

// HIBPCacheScreening selects one configured provider and one immutable native
// tenant/profile binding. Durable reset authority remains the existing native
// Work owner; local version state only deduplicates or denies physical clears.
// Assess and ResetCache are concurrent-safe. Copies share state. Stop and join
// callers before closing the borrowed transport, policy or native dependencies.
type HIBPCacheScreening struct {
	state *hibpCacheScreeningState
}

type hibpCacheScreeningState struct {
	mu            sync.Mutex // local admission/dedup only, never held over native or provider IO
	provider      *HIBPScreening
	control       *riskpg.HIBPCacheResetExecutor
	tenant        identity.TenantID
	profile       identity.SubjectID
	configuration string
	applied       uint64
	closed        bool
}

// NewHIBPCacheScreening opts into canonical cache reset without changing the
// default Reference graph. Native schema and opaque profile must already be
// provisioned. The immutable provider PolicyVersion must match that profile.
// Construction performs no provider/database IO; ctx bounds failure cleanup.
func NewHIBPCacheScreening(ctx context.Context, c HIBPConfiguration, transport *httpclient.Client, wall clock.Clock, policy risk.Policy, control *riskpg.HIBPCacheResetExecutor) (*HIBPCacheScreening, error) {
	tenant, profile, configuration := control.ConfigurationBinding()
	if tenant == "" || profile == "" || configuration == "" || configuration != c.PolicyVersion {
		return nil, hibp.ErrInvalidConfiguration
	}
	provider, err := NewHIBPScreening(ctx, c, transport, wall, policy)
	if err != nil {
		return nil, err
	}
	return &HIBPCacheScreening{state: &hibpCacheScreeningState{provider: provider, control: control, tenant: tenant, profile: profile, configuration: configuration}}, nil
}

// Assess delegates the unchanged observed provider only for this exact tenant.
// Provider observation/freshness, per-caller audit and neutral risk semantics
// remain owned by the configured provider, never renewed by reset metadata.
func (s *HIBPCacheScreening) Assess(ctx context.Context, request hibp.CheckRequest) (risk.Signal, error) {
	if s == nil || s.state == nil || request.TenantID != s.state.tenant {
		return risk.Signal{}, hibp.ErrInvalidConfiguration
	}
	return s.state.provider.Assess(ctx, request)
}

// ResetCache freshly authenticates the original command against current native
// result/profile and service epoch before touching cache. Historical, foreign,
// denied or unavailable control leaves cache untouched. Duplicate current
// commands do not clear a newly warmed cache. This is snapshot admission, not a
// database lease; a locally applied newer selection always excludes an older one.
// There is no new event emitter, durable checkpoint, provider call or retry loop.
func (s *HIBPCacheScreening) ResetCache(ctx context.Context, command identity.CommandID) error {
	if ctx == nil || s == nil || s.state == nil {
		return hibp.ErrInvalidConfiguration
	}
	st := s.state
	selection, err := st.control.CurrentReset(ctx, command)
	if err != nil {
		return err
	}
	if !selection.Valid() || selection.TenantID() != st.tenant || selection.ProfileID() != st.profile || selection.ConfigurationVersion() != st.configuration || selection.CommandID() != command {
		return risk.ErrInvalidEvidenceExecution
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if st.closed || selection.Version() < st.applied {
		return risk.ErrInvalidEvidenceExecution
	}
	if selection.Version() == st.applied {
		return nil
	}
	// This concrete, bounded in-memory operation invokes no borrowed callback,
	// database/provider IO or clock while local coordination is held.
	if err := st.provider.client.ResetCache(ctx); err != nil {
		return err
	}
	st.applied = selection.Version()
	return nil
}

// Close delegates idempotent bounded drain/release to the existing Client.
// Concurrent reset is excluded before drain; borrowed owners stay open.
func (s *HIBPCacheScreening) Close(ctx context.Context) error {
	if ctx == nil || s == nil || s.state == nil {
		return hibp.ErrInvalidConfiguration
	}
	st := s.state
	st.mu.Lock()
	st.closed = true
	st.mu.Unlock()
	return st.provider.Close(ctx)
}

// Format hides trusted owner configuration and provider/native dependencies.
func (HIBPCacheScreening) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.HIBPCacheScreening(redacted)"))
}

// MarshalJSON rejects automatic trusted-owner export.
func (HIBPCacheScreening) MarshalJSON() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }

// MarshalText rejects automatic trusted-owner export.
func (HIBPCacheScreening) MarshalText() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }
