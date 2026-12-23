package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// OAuthAccountSelectionLocator is immutable routing metadata captured through
// actual original browser and ordinary-session custody. It is not authority.
// Store it only in the OAuth owner's existing authenticated encrypted custody;
// a reconstructed locator never replaces the live Work checks below.
type OAuthAccountSelectionLocator struct {
	Set                  session.SessionSetSpec
	Lookup               session.TokenDigest
	CreatedAt, ExpiresAt time.Time
}

func (OAuthAccountSelectionLocator) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.OAuthAccountSelectionLocator(redacted)"))
}

// OAuthAccountSelectionContext is supplied by the native OAuth owner from its
// original encrypted continuation, never browser fields. SelectionKey is a
// server-owned random key; its scope includes original command and request.
// Original is the original session snapshot, not a new authentication result.
type OAuthAccountSelectionContext struct {
	OriginalCommandID  identity.CommandID
	RequestFingerprint [32]byte
	SelectionKey       [32]byte
	Original           session.Session
	Locator            OAuthAccountSelectionLocator
	ExpiresAt          time.Time
}

func (OAuthAccountSelectionContext) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.OAuthAccountSelectionContext(redacted)"))
}
func (OAuthAccountSelectionContext) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (OAuthAccountSelectionContext) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// OAuthAccountSelection is an opaque original-flow handoff issued only after
// actual native SelectActive commitment and current original/target custody.
// It is not a bearer or reusable lease. Zero, expired, foreign, changed-set and
// reconstructed public receipts cannot authorize an OAuth grant transition.
type OAuthAccountSelection struct{ state *oauthAccountSelectionState }

type oauthAccountSelectionState struct {
	owner    *AccountSetExecutor
	scope    kernel.OAuthAccountSelectionScope
	key      [32]byte
	locator  OAuthAccountSelectionLocator
	selected session.Session
	plan     session.SessionSetTransition
	fences   accountSetFences
	set      accountSetRecord
	deadline time.Time
}

func (OAuthAccountSelection) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.OAuthAccountSelection(redacted)"))
}
func (OAuthAccountSelection) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (OAuthAccountSelection) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// SelectedSession returns credential-free original native metadata, not
// authentication independent of this handoff's owner and live Work checks.
func (s OAuthAccountSelection) SelectedSession() session.Session {
	if s.state == nil {
		return session.Session{}
	}
	return s.state.selected
}

// Scope returns exact source metadata, not permission to consume a flow.
func (s OAuthAccountSelection) Scope() kernel.OAuthAccountSelectionScope {
	if s.state == nil {
		return kernel.OAuthAccountSelectionScope{}
	}
	return s.state.scope
}

// ValidUntil preserves the earliest original member-read/container/flow bound.
func (s OAuthAccountSelection) ValidUntil() time.Time {
	if s.state == nil {
		return time.Time{}
	}
	return s.state.deadline
}

// OAuthAccountSelectionMatches compares trusted native composition without IO.
// Both owners must borrow the exact same primary/session profile and origin.
func (e *AccountSetExecutor) OAuthAccountSelectionMatches(pool *database.Pool, config SessionServiceConfig, origin string) bool {
	return e != nil && e.pool == pool && e.pool != nil && e.pool.Raw() != nil && e.config.Sessions.Repository == config.Repository &&
		e.config.Sessions.Profile == config.Profile && e.config.Origin == origin && e.config.Sessions.Validation.Audience == config.Validation.Audience
}

// CaptureOAuthAccountSelection authenticates only the original browser/member
// routing snapshot. It changes no selection and requires no GET synchronizer.
// Actual selection still requires both independent ordinary cookies and CSRF.
func (e *AccountSetExecutor) CaptureOAuthAccountSelection(ctx context.Context, browser AccountSetBrowser, original session.GetRequest) (OAuthAccountSelectionLocator, error) {
	if e == nil || ctx == nil || original.TenantID != browser.Scope.TenantID || original.Credential.Kind() != session.CredentialCookie {
		return OAuthAccountSelectionLocator{}, session.ErrSessionSetForbidden
	}
	ctx, stop := context.WithTimeout(ctx, e.config.Execution.Coordinator.MaximumDuration)
	defer stop()
	if browser.Scope.Origin != e.config.Origin || browser.Scope.Audience != e.config.Sessions.Validation.Audience {
		return OAuthAccountSelectionLocator{}, session.ErrSessionSetForbidden
	}
	record, err := readAccountSet(ctx, e.pool.Raw(), e.config.Sessions.Repository, browser.Scope, browser.Credential, e.config.ContainerKeys)
	if err != nil {
		return OAuthAccountSelectionLocator{}, err
	}
	got, err := e.reader.Get(ctx, original)
	if err != nil || got.ValidateAt(e.config.Execution.Clock.Now()) != nil {
		return OAuthAccountSelectionLocator{}, session.ErrSessionSetForbidden
	}
	spec, err := got.Session.Bindings()
	set, setErr := record.set.Bindings()
	if err != nil || setErr != nil || set.ActiveSessionID != spec.SessionID || !containsAccountSetMember(record.set, spec) {
		return OAuthAccountSelectionLocator{}, session.ErrSessionSetForbidden
	}
	return OAuthAccountSelectionLocator{Set: set, Lookup: record.lookup, CreatedAt: record.createdAt, ExpiresAt: record.expiresAt}, nil
}

func oauthSelectionRecord(locator OAuthAccountSelectionLocator) (accountSetRecord, error) {
	set, err := session.NewSessionSet(locator.Set)
	if err != nil || locator.Set.Version == 0 || locator.Set.Version == math.MaxUint64 || locator.Lookup.KeyVersion == 0 || locator.Lookup.Sum == ([32]byte{}) || locator.CreatedAt.IsZero() || !locator.ExpiresAt.After(locator.CreatedAt) {
		return accountSetRecord{}, session.ErrSessionSetForbidden
	}
	return accountSetRecord{set: set, lookup: locator.Lookup, createdAt: locator.CreatedAt, expiresAt: locator.ExpiresAt}, nil
}

// RequireOAuthAccountSelectionOrigin rechecks the exact captured container in
// original native OAuth Authorize Work, after its ordinary session fences.
func (e *AccountSetExecutor) RequireOAuthAccountSelectionOrigin(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, locator OAuthAccountSelectionLocator, original session.Session) error {
	if e == nil || ctx == nil {
		return session.ErrSessionSetForbidden
	}
	b, feature, _, err := w.FeatureScope(owner)
	spec, specErr := original.Bindings()
	if err != nil || specErr != nil || feature.Contributor != (kernel.ContributorDescriptor{Owner: "oauth-server/postgres", ContractID: "identity.oauth-server", Version: 1}) ||
		feature.Operation.OperationID != "identity.oauth-server.authorize" || b.TenantID != locator.Set.TenantID || b.UserID != spec.UserID || b.ActorID != identity.ActorID(spec.UserID) ||
		locator.Set.Origin != e.config.Origin || locator.Set.Audience != e.config.Sessions.Validation.Audience || locator.Set.ActiveSessionID != spec.SessionID {
		return session.ErrSessionSetForbidden
	}
	record, err := oauthSelectionRecord(locator)
	if err != nil || !containsAccountSetMember(record.set, spec) {
		return session.ErrSessionSetForbidden
	}
	return requireAccountSet(ctx, w, e.config.Sessions.Repository, record)
}

// SelectOAuthAccount invokes the existing authoritative SelectActive with an
// original-flow-scoped server key. No caller-supplied receipt is accepted.
// A source uncertainty yields no handoff; retry uses the same native source
// command and its existing reconciliation before any OAuth grant can change.
func (e *AccountSetExecutor) SelectOAuthAccount(ctx context.Context, c OAuthAccountSelectionContext, req SelectAccountSetRequest) (OAuthAccountSelection, error) {
	defer clear(c.SelectionKey[:])
	_, originalErr := identity.ParseCommandID(string(c.OriginalCommandID))
	if e == nil || ctx == nil || originalErr != nil || c.SelectionKey == ([32]byte{}) || c.RequestFingerprint == ([32]byte{}) || !e.config.Execution.Clock.Now().Before(c.ExpiresAt) ||
		req.Browser.Scope != c.Locator.Set.Scope() || req.Browser.Scope.Origin != e.config.Origin || req.Browser.Scope.Audience != e.config.Sessions.Validation.Audience {
		return OAuthAccountSelection{}, session.ErrSessionSetForbidden
	}
	ctx, stop := context.WithTimeout(ctx, e.config.Execution.Coordinator.MaximumDuration)
	defer stop()
	prior, err := oauthSelectionRecord(c.Locator)
	if err != nil {
		return OAuthAccountSelection{}, err
	}
	original, err := c.Original.Bindings()
	if err != nil || !containsAccountSetMember(prior.set, original) || c.Locator.Set.ActiveSessionID != original.SessionID {
		return OAuthAccountSelection{}, session.ErrSessionSetForbidden
	}
	caller, callerSpec, err := e.getMember(ctx, req.Browser.Scope, req.Current)
	if err != nil {
		return OAuthAccountSelection{}, err
	}
	if !sameOAuthSelectionSession(c.Original, caller.Admission.Session) {
		return OAuthAccountSelection{}, session.ErrSessionSetForbidden
	}
	target, targetSpec, err := e.getMember(ctx, req.Browser.Scope, req.Target)
	if err != nil || targetSpec.SessionID != req.Selection.TargetSessionID {
		return OAuthAccountSelection{}, session.ErrSessionSetForbidden
	}
	// This immutable key binds native request-key lookup to the original OAuth
	// command and request, not merely to a mutable selected container locator.
	raw := "oauth-account." + hex.EncodeToString(c.SelectionKey[:]) + "." + string(c.OriginalCommandID) + "." + hex.EncodeToString(c.RequestFingerprint[:])
	key, err := identity.NewIdempotencyKey([]byte(raw))
	if err != nil {
		return OAuthAccountSelection{}, session.ErrSessionSetForbidden
	}
	req.Selection.IdempotencyKey, req.Selection.ExpectedSetVersion = key, c.Locator.Set.Version
	req.Selection.ContainerID = c.Locator.Set.ContainerID
	req.ExpectedCurrentSessionID = original.SessionID
	result, err := e.SelectActive(ctx, req)
	if err != nil {
		return OAuthAccountSelection{}, err
	}
	source := result.Receipt
	operation := kernel.SessionAccountSetSelectRegistration().Operation
	if source.Outcome != identity.CommitOutcomeCommitted || source.Feature == nil || source.Feature.Operation != operation || source.Feature.BeforeVersion != c.Locator.Set.Version || source.Feature.AfterVersion != c.Locator.Set.Version+1 ||
		source.Binding.TenantID != original.TenantID || source.Binding.ActorID != identity.ActorID(callerSpec.UserID) || source.Binding.UserID != targetSpec.UserID || source.Binding.ActorKind != authorization.SubjectUser || source.Binding.RecordID != c.Locator.Set.ContainerID {
		return OAuthAccountSelection{}, session.ErrUnavailable
	}
	current, err := readAccountSet(ctx, e.pool.Raw(), e.config.Sessions.Repository, req.Browser.Scope, req.Browser.Credential, e.config.ContainerKeys)
	if err != nil {
		return OAuthAccountSelection{}, err
	}
	expected := c.Locator.Set
	expected.Version, expected.ActiveSessionID = c.Locator.Set.Version+1, targetSpec.SessionID
	expectedSet, err := session.NewSessionSet(expected)
	if err != nil || !equalAccountSets(expectedSet, current.set) || current.lookup != c.Locator.Lookup || !current.createdAt.Equal(c.Locator.CreatedAt) || !current.expiresAt.Equal(c.Locator.ExpiresAt) {
		return OAuthAccountSelection{}, session.ErrSessionSetConflict
	}
	selection := session.SelectActiveRequest{ContainerID: c.Locator.Set.ContainerID, TargetSessionID: targetSpec.SessionID, ExpectedSetVersion: c.Locator.Set.Version, IdempotencyKey: key}
	var plan session.SessionSetTransition
	if original.SessionID == targetSpec.SessionID {
		plan, err = e.selector.PrepareSelfSelection(prior.set, req.Browser.Scope.Origin, selection, caller, target)
	} else {
		plan, err = e.selector.PrepareSelection(prior.set, req.Browser.Scope.Origin, selection, caller, target)
	}
	if err != nil {
		return OAuthAccountSelection{}, err
	}
	fences, err := bindAccountSetFences(e.config.Sessions.Profile, e.config.CSRFKeys, source.Binding, plan, caller, target)
	if err != nil {
		return OAuthAccountSelection{}, err
	}
	deadline := minOAuthSelectionTime(c.ExpiresAt, minOAuthSelectionTime(current.expiresAt, plan.ValidUntil()))
	if !e.config.Execution.Clock.Now().Before(deadline) {
		return OAuthAccountSelection{}, session.ErrSessionSetForbidden
	}
	scope := kernel.OAuthAccountSelectionScope{OriginalCommandID: c.OriginalCommandID, Source: source.Binding, BeforeVersion: c.Locator.Set.Version, AfterVersion: c.Locator.Set.Version + 1, RequestFingerprint: c.RequestFingerprint}
	return OAuthAccountSelection{state: &oauthAccountSelectionState{owner: e, scope: scope, key: sha256.Sum256(c.SelectionKey[:]), locator: c.Locator, selected: target.Admission.Session, plan: plan, fences: fences, set: current, deadline: deadline}}, nil
}

func sameOAuthSelectionSession(a, b session.Session) bool {
	before, e1 := OriginalSessionFields(a)
	after, e2 := OriginalSessionFields(b)
	if e1 != nil || e2 != nil {
		return false
	}
	x, e1 := json.Marshal(before)
	y, e2 := json.Marshal(after)
	return e1 == nil && e2 == nil && bytes.Equal(x, y)
}

func minOAuthSelectionTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// RequireOAuthAccountSelection rechecks source journal, both existing native
// credential/session/CSRF fences, exact selected container and actual source
// effect inside original OAuth Work. No IO outside Work, fresh observation,
// selection mutation, retry or transaction closure occurs in this callback.
func (e *AccountSetExecutor) RequireOAuthAccountSelection(ctx context.Context, w kernel.Work, owner kernel.OAuthAccountSelectionContributor, c OAuthAccountSelectionContext, selection OAuthAccountSelection) error {
	defer clear(c.SelectionKey[:])
	s := selection.state
	if e == nil || ctx == nil || s == nil || s.owner != e || s.scope.OriginalCommandID != c.OriginalCommandID || s.scope.RequestFingerprint != c.RequestFingerprint || s.key != sha256.Sum256(c.SelectionKey[:]) || !sameOAuthSelectionSession(c.Original, s.plan.Caller()) || !sameOAuthSelectionLocator(c.Locator, s.locator) {
		return session.ErrSessionSetForbidden
	}
	if err := w.RequireOAuthAccountSelectionSource(ctx, owner, s.scope); err != nil {
		return err
	}
	if err := s.fences.require(ctx, w, e.config.Sessions.Repository, owner, s.plan); err != nil {
		return err
	}
	if err := requireAccountSet(ctx, w, e.config.Sessions.Repository, s.set); err != nil {
		return err
	}
	event := "session.account-set.selected.v1"
	if s.scope.Source.ActorID == identity.ActorID(s.scope.Source.UserID) {
		event = "session.account-set.self-selected.v1"
	}
	life := kernel.LifecyclePlan{EventType: event, BeforeVersion: s.scope.BeforeVersion, AfterVersion: s.scope.AfterVersion}
	status, err := readAccountSetEffect(ctx, w, e.config.Sessions.Repository.Schema, s.scope.Source, life)
	if err != nil || status != kernel.RecoveryCommitted {
		return session.ErrSessionSetForbidden
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if !now.Before(s.deadline) || !now.Before(c.ExpiresAt) || preparedAcross(s.plan, now) != nil {
		return session.ErrSessionSetForbidden
	}
	return nil
}

func sameOAuthSelectionLocator(a, b OAuthAccountSelectionLocator) bool {
	x, e1 := oauthSelectionRecord(a)
	y, e2 := oauthSelectionRecord(b)
	return e1 == nil && e2 == nil && equalAccountSets(x.set, y.set) && x.lookup == y.lookup && x.createdAt.Equal(y.createdAt) && x.expiresAt.Equal(y.expiresAt)
}
