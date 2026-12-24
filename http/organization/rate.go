package organizationhttp

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organization "github.com/faustbrian/go-organization"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

// AdminRateEvent is required denial auditing without request secrets, tenant,
// actor, network address, submitted fields or underlying diagnostics. Operation
// retains the exact selected organization, directory-sync, SCIM connection,
// impersonation-approve, impersonation-deny, impersonation-request,
// impersonation-start, impersonation-revoke, impersonation-quorum, user-status,
// session-administration, SSO provider-register-oidc/register-oauth/register-saml,
// provider-update/enable/disable/credentials-rotate/delete,
// SSO enforcement-update,
// audit-get, audit-list, audit-search, audit-retention-policy-update or privacy
// archive hold place/release ID.
// Reason is exactly limited or unavailable.
// This event is not a protected domain audit.
type AdminRateEvent struct {
	Operation organization.Operation
	Reason    string
}

// AdminRateConfig selects canonical rate.admin through the existing native
// strict atomic backend, not a local counter algorithm. Share one namespace/key
// and backend with all selected administrative routes; changing either resets
// effective budgets. Shared, prompt Now and synchronous Denied remain borrowed,
// bounded and concurrency-safe. Denied must durably audit every rejected or
// unavailable admission within ctx; errors/panics deny. MaximumDuration is
// 1ms..2s. No callback may retain requests or start detached work.
type AdminRateConfig struct {
	Shared          ratelimit.StrictAtomicBatchBackend
	Namespace       string
	Key             [32]byte
	Now             func() time.Time
	MaximumDuration time.Duration
	Denied          func(context.Context, AdminRateEvent) error
}

// AdminRateResult is one observation, never a reusable authority. RetryAfter
// is bounded ceiling seconds only for a known audited limit rejection.
type AdminRateResult struct {
	Allowed    bool
	RetryAfter time.Duration
}

// AdminRateLimiter borrows the sole native rate owner. It starts no goroutines,
// owns no backend shutdown and supports concurrent independent calls/Close.
// Its closed private state prevents recursive formatting from traversing keys.
type AdminRateLimiter struct{ state func() *adminRateState }
type adminRateState struct {
	shared   *ratelimit.StrictService
	config   AdminRateConfig
	policies [3]ratelimit.Policy
	closed   atomic.Bool
}

// NewAdminRateLimiter freezes the canonical policy without admission IO. The
// identity-platform API_OPERATIONS.md rate.admin row owns actor30/minute,
// tenant100/minute and trusted full-IP60/minute, atomic shared fail-closed
// admission plus mandatory secret-free denial auditing. Admit selects only its
// finite organization profile; AdmitDirectorySync selects directory-sync start
// and cancel. The exact SCIM create, mapping-update, token-revoke and delete
// methods select only their named operations.
// AdmitProviderRegisterOIDC selects only SSO provider OIDC registration.
// AdmitProviderRegisterOAuth selects only static SSO provider OAuth2 registration.
// AdmitProviderRegisterSAML selects only static SSO provider SAML registration.
// AdmitProviderUpdate selects only SSO provider update.
// AdmitProviderEnable selects only SSO provider enable.
// AdmitProviderDisable selects only SSO provider disable.
// AdmitProviderCredentialsRotate selects only SSO provider credential rotation.
// AdmitProviderDelete selects only SSO provider deletion.
// AdmitEnforcementUpdate selects only SSO enforcement update.
// AdmitImpersonationApprove selects only impersonation approval,
// AdmitImpersonationDeny selects only impersonation deny,
// AdmitImpersonationRequest selects only impersonation request,
// AdmitImpersonationStart selects only direct impersonation start,
// AdmitImpersonationRevoke selects only impersonation revoke, and
// AdmitImpersonationQuorum selects only the quorum read, and AdmitUserStatus
// selects only administrative user ban/unban. AdmitSessionAdministration selects
// only administrative session list/revoke/revoke-all.
// AdmitAuditGet selects only audit get.
// AdmitAuditList selects only audit list.
// AdmitAuditSearch selects only audit search.
// AdmitAuditExport selects only audit export.
// AdmitAuditRetentionPolicyUpdate selects only audit retention policy update.
// AdmitPrivacyArchiveHold selects only privacy archive hold place/release.
// All use the same budgets and mandatory denial auditor.
func NewAdminRateLimiter(c AdminRateConfig) (out *AdminRateLimiter, err error) {
	defer func() {
		if recover() != nil {
			out, err = nil, identityhttp.ErrInvalidInput
		}
	}()
	if c.Now == nil || c.Denied == nil || c.Key == ([32]byte{}) || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 2*time.Second {
		return nil, identityhttp.ErrInvalidInput
	}
	if _, err := adminRateKey(c.Namespace, "admin-actor", "validation"); err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	shared, err := ratelimit.NewStrictService(c.Shared)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	s := &adminRateState{shared: shared, config: c}
	for i, dimension := range []struct {
		kind     string
		capacity uint64
	}{{"actor", 30}, {"tenant", 100}, {"ip", 60}} {
		p, err := ratelimit.NewPolicy(ratelimit.PolicySpec{ID: "identity-http-admin-" + dimension.kind, Revision: "identity-http-admin-1", Algorithm: ratelimit.TokenBucket, Capacity: dimension.capacity, Period: time.Minute, MaxCost: 1, Consistency: ratelimit.ConsistencyStrong})
		if err != nil {
			return nil, identityhttp.ErrInvalidInput
		}
		s.policies[i] = p
	}
	return &AdminRateLimiter{state: func() *adminRateState { return s }}, nil
}

// Configured inspects construction/closure only; it is not health or admission.
func (l *AdminRateLimiter) Configured() bool {
	return l != nil && l.state != nil && !l.state().closed.Load()
}

// Admit charges one HTTP attempt using a fresh owner-generated native debit
// identity. It never invents an Idempotency-Key, caches a free keyed retry,
// reconciles ambiguity by redispatch or performs domain work. The authenticated
// actor must come from current session custody and facts from NetworkResolver.
// Full IP and actor/tenant buckets are HMAC-protected and shared across routes.
func (l *AdminRateLimiter) Admit(ctx context.Context, facts identityhttp.NetworkFacts, op organization.Operation, user identity.UserID) (AdminRateResult, error) {
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || !selectedMutation(op) || op == organization.InvitationAccept || op == organization.LeaveMember || !boundedID(string(user)) {
		return AdminRateResult{}, identityhttp.ErrInvalidInput
	}
	return l.admitOperation(ctx, facts, op, user)
}

// AdmitDirectorySync admits only identity.sso.directory-sync-start and
// identity.sso.directory-sync-cancel using this owner's existing atomic actor,
// tenant and full-IP budgets. The authenticated user and resolver-owned tenant
// facts have the same custody requirements as Admit. A nil error means Allowed;
// audited limit rejection returns bounded ceiling seconds in retryAfter. Other
// failures return no retry hint and deny admission. Denial auditing records the
// exact directory operation, never a substitute organization operation.
func (l *AdminRateLimiter) AdmitDirectorySync(ctx context.Context, facts identityhttp.NetworkFacts, operationID string, user identity.UserID) (retryAfter time.Duration, err error) {
	if operationID != "identity.sso.directory-sync-start" && operationID != "identity.sso.directory-sync-cancel" {
		return 0, identityhttp.ErrInvalidInput
	}
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, organization.Operation(operationID), user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}

// AdmitProviderRegisterOIDC admits only identity.sso.provider.register-oidc
// through this owner's existing atomic actor, tenant and trusted full-IP
// budgets selected by http/catalog.json's rate.admin. The caller must supply
// resolver-owned HTTPS tenant facts and the actual current authenticated user;
// admission grants no provider registration authority. Each call charges a
// fresh attempt, including a keyed retry. Nil error means admitted; an audited
// limit returns ErrRateLimited and bounded ceiling seconds in retryAfter.
// Backend ambiguity or failed denial auditing returns ErrRateUnavailable
// without a retry hint. Invalid inputs and nil/closed owners return
// ErrInvalidInput before backend access. Denial audits retain the exact
// registration operation without broadening other admission methods.
func (l *AdminRateLimiter) AdmitProviderRegisterOIDC(ctx context.Context, facts identityhttp.NetworkFacts, operationID string, user identity.UserID) (retryAfter time.Duration, err error) {
	if operationID != "identity.sso.provider.register-oidc" {
		return 0, identityhttp.ErrInvalidInput
	}
	return l.admitProviderRegistration(ctx, facts, operationID, user)
}

// AdmitProviderRegisterOAuth admits only identity.sso.provider.register-oauth
// through this owner's existing atomic actor, tenant and trusted full-IP budgets
// selected by http/catalog.json's rate.admin. The caller must supply resolver-owned
// HTTPS tenant facts and the actual current authenticated user; admission grants no
// provider registration authority. Every attempt, including a keyed retry, uses a
// fresh debit. Nil error means admitted; an audited limit returns ErrRateLimited
// with bounded ceiling seconds in retryAfter. Backend ambiguity or failed auditing
// returns ErrRateUnavailable without a retry hint. Invalid inputs and nil/closed
// owners return ErrInvalidInput before backend access. Denial audits retain this
// exact operation without broadening OIDC or other administrative admission.
func (l *AdminRateLimiter) AdmitProviderRegisterOAuth(ctx context.Context, facts identityhttp.NetworkFacts, operationID string, user identity.UserID) (retryAfter time.Duration, err error) {
	if operationID != "identity.sso.provider.register-oauth" {
		return 0, identityhttp.ErrInvalidInput
	}
	return l.admitProviderRegistration(ctx, facts, operationID, user)
}

// AdmitProviderRegisterSAML admits only identity.sso.provider.register-saml
// through this owner's existing atomic actor, tenant and trusted full-IP budgets
// selected by http/catalog.json's rate.admin. The caller must supply resolver-owned
// HTTPS tenant facts and the actual current authenticated user; admission grants no
// provider registration authority. Every attempt, including a keyed retry, uses a
// fresh debit. Nil error means admitted; an audited limit returns ErrRateLimited
// with bounded ceiling seconds in retryAfter. Backend ambiguity or failed auditing
// returns ErrRateUnavailable without a retry hint. Invalid inputs and nil/closed
// owners return ErrInvalidInput before backend access. Denial audits retain this
// exact operation without broadening OIDC, OAuth2 or other admission methods.
func (l *AdminRateLimiter) AdmitProviderRegisterSAML(ctx context.Context, facts identityhttp.NetworkFacts, operationID string, user identity.UserID) (retryAfter time.Duration, err error) {
	if operationID != "identity.sso.provider.register-saml" {
		return 0, identityhttp.ErrInvalidInput
	}
	return l.admitProviderRegistration(ctx, facts, operationID, user)
}

func (l *AdminRateLimiter) admitProviderRegistration(ctx context.Context, facts identityhttp.NetworkFacts, operationID string, user identity.UserID) (time.Duration, error) {
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, organization.Operation(operationID), user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}

// AdmitProviderUpdate admits only identity.sso.provider.update through this
// owner's existing atomic actor, tenant and trusted full-IP budgets selected
// by http/catalog.json's rate.admin. The caller must supply resolver-owned
// HTTPS tenant facts and the actual current authenticated user; admission
// grants no provider configuration authority. Each call charges a fresh
// attempt, including a keyed retry. Nil error means admitted; an audited limit
// returns ErrRateLimited and bounded ceiling seconds in retryAfter. Backend
// ambiguity or failed denial auditing returns ErrRateUnavailable without a
// retry hint. Invalid inputs and nil/closed owners return ErrInvalidInput
// before backend access. Denial audits retain the exact operation without
// broadening generic organization or directory-sync admission.
func (l *AdminRateLimiter) AdmitProviderUpdate(ctx context.Context, facts identityhttp.NetworkFacts, operationID string, user identity.UserID) (retryAfter time.Duration, err error) {
	if operationID != "identity.sso.provider.update" {
		return 0, identityhttp.ErrInvalidInput
	}
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, organization.Operation(operationID), user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}

// AdmitProviderEnable admits only identity.sso.provider.enable through this
// owner's existing atomic actor, tenant and trusted full-IP budgets selected
// by http/catalog.json's rate.admin. The caller must supply resolver-owned
// HTTPS tenant facts and the actual current authenticated user; admission
// grants no provider configuration authority. Each call charges a fresh
// attempt, including a keyed retry. Nil error means admitted; an audited limit
// returns ErrRateLimited and bounded ceiling seconds in retryAfter. Backend
// ambiguity or failed denial auditing returns ErrRateUnavailable without a
// retry hint. Invalid inputs and nil/closed owners return ErrInvalidInput
// before backend access. Denial audits retain the exact enable operation
// without broadening other provider, organization or directory-sync admission.
func (l *AdminRateLimiter) AdmitProviderEnable(ctx context.Context, facts identityhttp.NetworkFacts, operationID string, user identity.UserID) (retryAfter time.Duration, err error) {
	if operationID != "identity.sso.provider.enable" {
		return 0, identityhttp.ErrInvalidInput
	}
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, organization.Operation(operationID), user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}

// AdmitProviderDisable admits only identity.sso.provider.disable through this
// owner's existing atomic actor, tenant and trusted full-IP budgets selected
// by http/catalog.json's rate.admin. The caller must supply resolver-owned
// HTTPS tenant facts and the actual current authenticated user; admission
// grants no provider configuration authority. Each call charges a fresh
// attempt, including a keyed retry. Nil error means admitted; an audited limit
// returns ErrRateLimited and bounded ceiling seconds in retryAfter. Backend
// ambiguity or failed denial auditing returns ErrRateUnavailable without a
// retry hint. Invalid inputs and nil/closed owners return ErrInvalidInput
// before backend access. Denial audits retain the exact disable operation
// without broadening provider-update, organization or directory-sync admission.
func (l *AdminRateLimiter) AdmitProviderDisable(ctx context.Context, facts identityhttp.NetworkFacts, operationID string, user identity.UserID) (retryAfter time.Duration, err error) {
	if operationID != "identity.sso.provider.disable" {
		return 0, identityhttp.ErrInvalidInput
	}
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, organization.Operation(operationID), user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}

// AdmitProviderCredentialsRotate admits only identity.sso.provider.credentials-rotate
// through this owner's existing atomic actor, tenant and trusted full-IP budgets
// selected by http/catalog.json's rate.admin. The caller must supply resolver-owned
// HTTPS tenant facts and the actual current authenticated user; admission grants
// no credential rotation authority. Each call charges a fresh attempt, including
// a keyed retry. Nil error means admitted; an audited limit returns ErrRateLimited
// and bounded ceiling seconds in retryAfter. Backend ambiguity or failed denial
// auditing returns ErrRateUnavailable without a retry hint. Invalid inputs and
// nil/closed owners return ErrInvalidInput before backend access. Denial audits
// retain the exact credential rotation operation without broadening other admission.
func (l *AdminRateLimiter) AdmitProviderCredentialsRotate(ctx context.Context, facts identityhttp.NetworkFacts, operationID string, user identity.UserID) (retryAfter time.Duration, err error) {
	if operationID != "identity.sso.provider.credentials-rotate" {
		return 0, identityhttp.ErrInvalidInput
	}
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, organization.Operation(operationID), user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}

// AdmitBreakGlassIssue charges the existing administrative actor, tenant and
// trusted-IP budgets for the exact browser issuance operation. Every HTTP
// attempt is charged, including retries. Admission does not authorize issuance.
func (l *AdminRateLimiter) AdmitBreakGlassIssue(ctx context.Context, facts identityhttp.NetworkFacts, operationID string, user identity.UserID) (time.Duration, error) {
	return l.admitBreakGlass(ctx, facts, operationID, "identity.sso.break-glass.issue", user)
}

// AdmitBreakGlassConsume charges the shared administrative budgets for the
// exact original recovery recipient observed by the native owner. Admission
// does not verify the grant, consume it, or confer recovery authority.
func (l *AdminRateLimiter) AdmitBreakGlassConsume(ctx context.Context, facts identityhttp.NetworkFacts, operationID string, user identity.UserID) (time.Duration, error) {
	return l.admitBreakGlass(ctx, facts, operationID, "identity.sso.break-glass.consume", user)
}

func (l *AdminRateLimiter) admitBreakGlass(ctx context.Context, facts identityhttp.NetworkFacts, operationID, selectedOperationID string, user identity.UserID) (time.Duration, error) {
	if operationID != selectedOperationID || !l.Configured() || ctx == nil || !facts.Valid() ||
		facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, organization.Operation(operationID), user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}

// AdmitProviderDelete admits only identity.sso.provider.delete through this
// owner's existing atomic actor, tenant and trusted full-IP budgets selected
// by http/catalog.json's rate.admin. The caller must supply resolver-owned
// HTTPS tenant facts and the actual current authenticated user; admission grants
// no provider deletion authority. Each call charges a fresh attempt, including
// a keyed retry. Nil error means admitted; an audited limit returns ErrRateLimited
// and bounded ceiling seconds in retryAfter. Backend ambiguity or failed denial
// auditing returns ErrRateUnavailable without a retry hint. Invalid inputs and
// nil/closed owners return ErrInvalidInput before backend access. Denial audits
// retain the exact deletion operation without broadening other admission.
func (l *AdminRateLimiter) AdmitProviderDelete(ctx context.Context, facts identityhttp.NetworkFacts, operationID string, user identity.UserID) (retryAfter time.Duration, err error) {
	if operationID != "identity.sso.provider.delete" {
		return 0, identityhttp.ErrInvalidInput
	}
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, organization.Operation(operationID), user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}

// AdmitEnforcementUpdate admits only identity.sso.enforcement.update through
// this owner's existing atomic actor, tenant and trusted full-IP budgets
// selected by http/catalog.json's rate.admin. The caller must supply
// resolver-owned HTTPS tenant facts and the actual current authenticated user;
// admission grants no enforcement authority. Each call charges a fresh attempt,
// including a keyed retry. Nil error means admitted; an audited limit returns
// ErrRateLimited and bounded ceiling seconds in retryAfter. Backend ambiguity
// or failed denial auditing returns ErrRateUnavailable without a retry hint.
// Invalid inputs and nil/closed owners return ErrInvalidInput before backend
// access. Denial audits retain the exact enforcement operation without
// broadening provider, organization or directory-sync admission.
func (l *AdminRateLimiter) AdmitEnforcementUpdate(ctx context.Context, facts identityhttp.NetworkFacts, operationID string, user identity.UserID) (retryAfter time.Duration, err error) {
	// The own recovery-exclusion read shares the update's administrative budget.
	if operationID != "identity.sso.enforcement.update" && operationID != "identity.sso.enforcement.recovery-exclusion" {
		return 0, identityhttp.ErrInvalidInput
	}
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, organization.Operation(operationID), user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}

// AdmitUserStatus admits only identity.admin.user-ban, user-unban and
// identity.user.suspend, restore, update-admin, create, get and list using
// this owner's existing atomic actor, tenant and trusted full-IP budgets, as
// selected by http/catalog.json's rate.admin.
// The caller must supply resolver-owned tenant facts and the actual current
// authenticated ordinary user, not the target user; admission grants no
// administrative authority. Each call charges a fresh attempt. Nil error means
// admitted; an audited limit returns ErrRateLimited and bounded ceiling seconds
// in retryAfter. Backend ambiguity or failed auditing returns ErrRateUnavailable
// without a retry hint. Invalid inputs and nil/closed owners return
// ErrInvalidInput before backend access. Audits retain the exact operation;
// aliases and generic organization/directory admission remain unsupported.
func (l *AdminRateLimiter) AdmitUserStatus(ctx context.Context, facts identityhttp.NetworkFacts, operationID string, user identity.UserID) (retryAfter time.Duration, err error) {
	switch operationID {
	case "identity.admin.user-ban", "identity.admin.user-unban", "identity.user.suspend", "identity.user.restore", "identity.user.update-admin", "identity.user.create", "identity.user.get", "identity.user.list":
	default:
		return 0, identityhttp.ErrInvalidInput
	}
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, organization.Operation(operationID), user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}

// AdmitAuditGet admits exactly identity.audit.get through this owner's existing
// atomic actor, tenant and trusted full-IP budgets selected by http/catalog.json's
// rate.admin. The caller must supply resolver-owned HTTPS tenant facts and the
// actual current authenticated user; admission grants no audit read authority.
// Each call charges a fresh attempt. Nil error means admitted; an audited limit
// returns ErrRateLimited and bounded ceiling seconds in retryAfter. Backend
// ambiguity or failed denial auditing returns ErrRateUnavailable without a retry
// hint. Invalid inputs and nil/closed owners return ErrInvalidInput before
// backend access. Denial audits retain this exact operation without broadening
// other admission methods.
func (l *AdminRateLimiter) AdmitAuditGet(ctx context.Context, facts identityhttp.NetworkFacts, user identity.UserID) (retryAfter time.Duration, err error) {
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, "identity.audit.get", user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}

// AdmitAuditList admits exactly identity.audit.list through this owner's existing
// atomic actor, tenant and trusted full-IP budgets selected by http/catalog.json's
// rate.admin. The caller must supply resolver-owned HTTPS tenant facts and the
// actual current authenticated user; admission grants no audit read authority.
// Each call charges a fresh attempt. Nil error means admitted; an audited limit
// returns ErrRateLimited and bounded ceiling seconds in retryAfter. Backend
// ambiguity or failed denial auditing returns ErrRateUnavailable without a retry
// hint. Invalid inputs and nil/closed owners return ErrInvalidInput before
// backend access. Denial audits retain this exact operation without broadening
// other admission methods.
func (l *AdminRateLimiter) AdmitAuditList(ctx context.Context, facts identityhttp.NetworkFacts, user identity.UserID) (retryAfter time.Duration, err error) {
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, "identity.audit.list", user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}

// AdmitAuditSearch admits exactly identity.audit.search through this owner's
// existing atomic actor, tenant and trusted full-IP budgets selected by
// http/catalog.json's rate.admin. The caller must supply resolver-owned HTTPS
// tenant facts and the actual current authenticated user; admission grants no
// audit search authority. Each call charges a fresh attempt. Nil error means
// admitted; an audited limit returns ErrRateLimited and bounded ceiling seconds
// in retryAfter. Backend ambiguity or failed denial auditing returns
// ErrRateUnavailable without a retry hint. Invalid inputs and nil/closed owners
// return ErrInvalidInput before backend access. Denial audits retain this exact
// operation without broadening other admission methods.
func (l *AdminRateLimiter) AdmitAuditSearch(ctx context.Context, facts identityhttp.NetworkFacts, user identity.UserID) (retryAfter time.Duration, err error) {
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, "identity.audit.search", user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}

// AdmitAuditExport charges the existing shared actor, tenant and full-IP
// budgets for an authenticated HTTPS tenant export or exact retry. It grants
// no investigation access. A denial is audited as identity.audit.export.
func (l *AdminRateLimiter) AdmitAuditExport(ctx context.Context, facts identityhttp.NetworkFacts, user identity.UserID) (time.Duration, error) {
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, "identity.audit.export", user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}

// AdmitAuditRetentionPolicyUpdate admits exactly
// identity.audit-retention.policy.update through this owner's existing atomic
// actor, tenant and trusted full-IP budgets selected by http/catalog.json's
// rate.admin. The caller must supply resolver-owned HTTPS tenant facts and the
// actual current authenticated user; admission grants no policy authority.
// Each call charges a fresh attempt, including a keyed retry. Nil error means
// admitted; an audited limit returns ErrRateLimited and bounded ceiling seconds
// in retryAfter. Backend ambiguity or failed denial auditing returns
// ErrRateUnavailable without a retry hint. Invalid inputs and nil/closed owners
// return ErrInvalidInput before backend access. Denial audits retain this exact
// operation without broadening other admission methods.
func (l *AdminRateLimiter) AdmitAuditRetentionPolicyUpdate(ctx context.Context, facts identityhttp.NetworkFacts, user identity.UserID) (retryAfter time.Duration, err error) {
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, "identity.audit-retention.policy.update", user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}

// AdmitAuditLegalHold admits only the three audit legal-hold operations
// (identity.audit-retention.legal-hold.create, .update and .release) through
// this owner's existing atomic actor, tenant and trusted full-IP budgets,
// each operation under its own exact name. The caller must supply resolver-
// owned HTTPS tenant facts and the authenticated user; admission grants no
// hold authority. Results and errors match AdmitAuditRetentionPolicyUpdate.
func (l *AdminRateLimiter) AdmitAuditLegalHold(ctx context.Context, facts identityhttp.NetworkFacts, operationID string, user identity.UserID) (retryAfter time.Duration, err error) {
	switch operationID {
	case "identity.audit-retention.legal-hold.create", "identity.audit-retention.legal-hold.update", "identity.audit-retention.legal-hold.release":
	default:
		return 0, identityhttp.ErrInvalidInput
	}
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, organization.Operation(operationID), user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}

// AdmitPrivacyArchiveHold admits only identity.privacy-export.hold-place and
// identity.privacy-export.hold-release through this owner's existing atomic
// actor, tenant and trusted full-IP budgets. The caller must supply resolver-
// owned HTTPS tenant facts and the actual current authenticated user, not the
// target user; admission grants no archive hold authority. Each call charges a
// fresh attempt, including a keyed retry. Nil error means admitted; an audited
// limit returns ErrRateLimited and bounded ceiling seconds in retryAfter.
// Backend ambiguity or failed auditing returns ErrRateUnavailable without a
// retry hint. Invalid inputs and nil/closed owners return ErrInvalidInput before
// backend access. Denial audits retain the exact operation without broadening
// other admission methods.
func (l *AdminRateLimiter) AdmitPrivacyArchiveHold(ctx context.Context, facts identityhttp.NetworkFacts, operationID string, user identity.UserID) (retryAfter time.Duration, err error) {
	if operationID != "identity.privacy-export.hold-place" && operationID != "identity.privacy-export.hold-release" {
		return 0, identityhttp.ErrInvalidInput
	}
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, organization.Operation(operationID), user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}

// AdmitSessionAdministration admits only identity.admin.session-list,
// identity.admin.session-revoke and identity.admin.session-revoke-all using
// this owner's existing atomic actor, tenant and trusted full-IP budgets, as
// selected by http/catalog.json's rate.admin. The caller must supply resolver-
// owned tenant facts and the actual current authenticated ordinary user, not
// the target user; admission grants no administrative authority. Each call
// charges a fresh attempt. Nil error means admitted; an audited limit returns
// ErrRateLimited and bounded ceiling seconds in retryAfter. Backend ambiguity
// or failed auditing returns ErrRateUnavailable without a retry hint. Invalid
// inputs and nil/closed owners return ErrInvalidInput before backend access.
// Audits retain the exact operation; aliases and generic organization,
// directory-sync or user-status admission remain unsupported.
func (l *AdminRateLimiter) AdmitSessionAdministration(ctx context.Context, facts identityhttp.NetworkFacts, operationID string, user identity.UserID) (retryAfter time.Duration, err error) {
	if operationID != "identity.admin.session-list" && operationID != "identity.admin.session-revoke" && operationID != "identity.admin.session-revoke-all" {
		return 0, identityhttp.ErrInvalidInput
	}
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, organization.Operation(operationID), user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}

// AdmitAuthorizationAdministration admits only the authorization operations
// http/catalog.json selects for rate.admin: identity.admin.user-role-set and
// the six platform catalog changes (permission statement and role create,
// update and delete). It uses this owner's existing atomic actor, tenant and
// trusted full-IP budgets, the shared administrative quota.
// identity.admin.permission-check is rate.safe and
// identity.platform.bootstrap-administrator has no HTTP route; neither is
// admitted.
// The caller must supply resolver-owned HTTPS tenant facts and the actual
// current authenticated user, not the target or evaluated subject; admission grants
// no administrative authority. Each call charges a fresh attempt, including a
// keyed retry. Nil error means admitted; an audited limit returns
// ErrRateLimited and bounded ceiling seconds in retryAfter. Backend ambiguity
// or failed auditing returns ErrRateUnavailable without a retry hint. Invalid
// inputs and nil/closed owners return ErrInvalidInput before backend access.
// authorizationAdministrationOperations are the rate.admin authorization
// operations of http/catalog.json, with the admin user deletion, which the
// authorization routes' administrator session admission also guards.
var authorizationAdministrationOperations = map[string]bool{
	"identity.admin.user-delete":                    true,
	"identity.admin.user-role-set":                  true,
	"identity.platform.permission-statement.create": true,
	"identity.platform.permission-statement.update": true,
	"identity.platform.permission-statement.delete": true,
	"identity.platform.role.create":                 true,
	"identity.platform.role.update":                 true,
	"identity.platform.role.delete":                 true,
}

func (l *AdminRateLimiter) AdmitAuthorizationAdministration(ctx context.Context, facts identityhttp.NetworkFacts, operationID string, user identity.UserID) (retryAfter time.Duration, err error) {
	if !authorizationAdministrationOperations[operationID] {
		return 0, identityhttp.ErrInvalidInput
	}
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, organization.Operation(operationID), user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}

// AdmitImpersonationApprove admits exactly identity.impersonation.approve through
// this owner's existing atomic actor, tenant and trusted full-IP budgets, as
// selected by http/catalog.json's rate.admin. The caller must supply resolver-
// owned tenant facts and the actual current authenticated user; admission grants
// no approval authority or quorum membership. Each call charges a fresh attempt,
// including a keyed retry. Nil error means admitted; an audited limit returns
// ErrRateLimited and bounded ceiling seconds in retryAfter. Backend ambiguity or
// failed auditing returns ErrRateUnavailable without a retry hint. Invalid inputs
// and nil/closed owners return ErrInvalidInput before backend access. Denial
// audits retain the exact approve operation without broadening other admission
// methods.
func (l *AdminRateLimiter) AdmitImpersonationApprove(ctx context.Context, facts identityhttp.NetworkFacts, user identity.UserID) (retryAfter time.Duration, err error) {
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, "identity.impersonation.approve", user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}

// AdmitImpersonationDeny admits exactly identity.impersonation.deny through
// this owner's existing atomic actor, tenant and full-IP budgets. The caller
// must supply resolver-owned tenant facts and the actual current authenticated
// user; this method grants no impersonation authority. Each call charges a
// fresh attempt. Nil error means admitted; an audited limit returns
// ErrRateLimited and bounded ceiling seconds in retryAfter. Backend ambiguity
// or failed denial auditing returns ErrRateUnavailable without a retry hint.
// Nil/closed owners, invalid facts/context or malformed user IDs return
// ErrInvalidInput before backend access. Denial audits retain the exact
// impersonation operation; no fallback or operation override is accepted.
func (l *AdminRateLimiter) AdmitImpersonationDeny(ctx context.Context, facts identityhttp.NetworkFacts, user identity.UserID) (retryAfter time.Duration, err error) {
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, "identity.impersonation.deny", user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}

// AdmitImpersonationRequest admits exactly identity.impersonation.request through
// this owner's existing atomic actor, tenant and trusted full-IP budgets, as
// selected by http/catalog.json's rate.admin. The caller must supply resolver-
// owned tenant facts and the actual current authenticated user; admission grants
// no impersonation authority. Each call charges a fresh attempt, including a
// keyed retry. Nil error means admitted; an audited limit returns ErrRateLimited
// and bounded ceiling seconds in retryAfter. Backend ambiguity or failed auditing
// returns ErrRateUnavailable without a retry hint. Invalid inputs and nil/closed
// owners return ErrInvalidInput before backend access. Denial audits retain the
// exact request operation without broadening other admission methods.
func (l *AdminRateLimiter) AdmitImpersonationRequest(ctx context.Context, facts identityhttp.NetworkFacts, user identity.UserID) (retryAfter time.Duration, err error) {
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, "identity.impersonation.request", user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}

// AdmitImpersonationStart admits exactly identity.impersonation.start through
// this owner's existing atomic actor, tenant and trusted full-IP budgets, as
// selected by http/catalog.json's rate.admin. The caller must supply resolver-
// owned tenant facts and the actual current authenticated user, not the target;
// admission grants no impersonation authority. Each call charges a fresh attempt,
// including a keyed retry. Nil error means admitted; an audited limit returns
// ErrRateLimited and bounded ceiling seconds in retryAfter. Backend ambiguity or
// failed auditing returns ErrRateUnavailable without a retry hint. Invalid inputs
// and nil/closed owners return ErrInvalidInput before backend access. Denial
// audits retain the exact start operation without broadening other admission
// methods.
func (l *AdminRateLimiter) AdmitImpersonationStart(ctx context.Context, facts identityhttp.NetworkFacts, user identity.UserID) (retryAfter time.Duration, err error) {
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, "identity.impersonation.start", user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}

// AdmitImpersonationRevoke admits exactly identity.impersonation.revoke through
// this owner's existing atomic actor, tenant and trusted full-IP budgets, as
// selected by http/catalog.json's rate.admin. The caller must supply resolver-
// owned tenant facts and the actual current authenticated user; admission grants
// no impersonation authority. Each call charges a fresh attempt. Nil error means
// admitted; an audited limit returns ErrRateLimited and bounded ceiling seconds
// in retryAfter. Backend ambiguity or failed auditing returns ErrRateUnavailable
// without a retry hint. Invalid inputs and nil/closed owners return
// ErrInvalidInput before backend access. Denial audits retain the exact revoke
// operation, without broadening generic organization or other admission methods.
func (l *AdminRateLimiter) AdmitImpersonationRevoke(ctx context.Context, facts identityhttp.NetworkFacts, user identity.UserID) (retryAfter time.Duration, err error) {
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, "identity.impersonation.revoke", user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}

// AdmitImpersonationQuorum admits exactly identity.impersonation.quorum using
// the same atomic actor, tenant and trusted full-IP budgets as administrative
// mutations, as required by http/catalog.json's rate.admin selection. Resolver-
// owned tenant facts and the actual current authenticated user are required;
// admission grants no read authority. Each call charges a fresh attempt. Nil
// error means admitted; audited limits return ErrRateLimited with bounded
// ceiling seconds. Backend ambiguity or failed auditing returns
// ErrRateUnavailable without a retry hint. Invalid inputs and nil/closed owners
// return ErrInvalidInput before backend access. Audits retain the exact quorum
// operation, without changing generic organization or directory admission.
func (l *AdminRateLimiter) AdmitImpersonationQuorum(ctx context.Context, facts identityhttp.NetworkFacts, user identity.UserID) (retryAfter time.Duration, err error) {
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, "identity.impersonation.quorum", user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}

// AdmitSCIMConnectionCreate admits exactly identity.scim.connection-create
// through this owner's existing atomic actor, tenant and trusted-IP budgets.
// The caller must supply resolver-owned tenant facts and a user obtained from
// the actual current authenticated session; this method grants no creation
// authority. Each call consumes a fresh attempt even for an exact keyed retry.
// Known, successfully audited limits return ErrRateLimited and bounded
// RetryAfter; backend ambiguity and failed auditing return ErrRateUnavailable
// without a retry hint. Nil/closed owners, invalid facts/context or malformed
// user IDs return ErrInvalidInput before backend access. No operation override,
// process-local fallback, backend lifecycle or policy change is introduced.
func (l *AdminRateLimiter) AdmitSCIMConnectionCreate(ctx context.Context, facts identityhttp.NetworkFacts, user identity.UserID) (AdminRateResult, error) {
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || !boundedID(string(user)) {
		return AdminRateResult{}, identityhttp.ErrInvalidInput
	}
	return l.admitOperation(ctx, facts, "identity.scim.connection-create", user)
}

// AdmitSCIMConnectionTokenRevoke charges the existing administrative quota for
// exactly identity.scim.connection-token-revoke. Like AdmitSCIMConnectionCreate,
// it requires trusted tenant facts and the actual authenticated session actor,
// charges every attempt and returns a bounded retry hint only on an audited
// limit. It grants no revocation authority.
func (l *AdminRateLimiter) AdmitSCIMConnectionTokenRevoke(ctx context.Context, facts identityhttp.NetworkFacts, user identity.UserID) (AdminRateResult, error) {
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || !boundedID(string(user)) {
		return AdminRateResult{}, identityhttp.ErrInvalidInput
	}
	return l.admitOperation(ctx, facts, "identity.scim.connection-token-revoke", user)
}

// AdmitSCIMConnectionUpdate charges the existing administrative quota for
// exactly identity.scim.connection-update with trusted tenant facts and the
// current session actor. Every attempt, including retries, charges the same
// budgets. Only an audited limit supplies a retry hint. Admission grants no
// mapping or organization authority.
func (l *AdminRateLimiter) AdmitSCIMConnectionUpdate(ctx context.Context, facts identityhttp.NetworkFacts, user identity.UserID) (AdminRateResult, error) {
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || !boundedID(string(user)) {
		return AdminRateResult{}, identityhttp.ErrInvalidInput
	}
	return l.admitOperation(ctx, facts, "identity.scim.connection-update", user)
}

// AdmitSCIMConnectionReconcile charges the existing administrative quota for
// one exact HTTPS reconciliation attempt. The caller supplies the current
// verified administrator and trusted tenant facts; admission does not authorize
// either a dry-run or a repair.
func (l *AdminRateLimiter) AdmitSCIMConnectionReconcile(ctx context.Context, facts identityhttp.NetworkFacts, user identity.UserID) (AdminRateResult, error) {
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !boundedID(string(user)) {
		return AdminRateResult{}, identityhttp.ErrInvalidInput
	}
	return l.admitOperation(ctx, facts, "identity.scim.connection-reconcile", user)
}

// AdmitSCIMConnectionDelete charges the existing administrative quota for
// exactly identity.scim.connection-delete with trusted tenant facts and the
// current session actor. Every attempt, including retries, charges the same
// budgets. Only an audited limit supplies a retry hint. Admission grants no
// deletion or organization authority.
func (l *AdminRateLimiter) AdmitSCIMConnectionDelete(ctx context.Context, facts identityhttp.NetworkFacts, user identity.UserID) (AdminRateResult, error) {
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || !boundedID(string(user)) {
		return AdminRateResult{}, identityhttp.ErrInvalidInput
	}
	return l.admitOperation(ctx, facts, "identity.scim.connection-delete", user)
}

func (l *AdminRateLimiter) admitOperation(ctx context.Context, facts identityhttp.NetworkFacts, op organization.Operation, user identity.UserID) (AdminRateResult, error) {
	s := l.state()
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	out, err := s.admit(ctx, facts, user)
	if err == nil {
		return out, nil
	}
	reason := "unavailable"
	if errors.Is(err, identityhttp.ErrRateLimited) {
		reason = "limited"
	}
	if !s.audit(ctx, AdminRateEvent{Operation: op, Reason: reason}) {
		return AdminRateResult{}, identityhttp.ErrRateUnavailable
	}
	return out, err
}
func (s *adminRateState) audit(ctx context.Context, e AdminRateEvent) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	return s.config.Denied(ctx, e) == nil
}
func (s *adminRateState) admit(ctx context.Context, facts identityhttp.NetworkFacts, user identity.UserID) (out AdminRateResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = AdminRateResult{}, identityhttp.ErrRateUnavailable
		}
	}()
	if ctx.Err() != nil || s.closed.Load() {
		return out, identityhttp.ErrRateUnavailable
	}
	now := s.config.Now()
	if now.IsZero() {
		return out, identityhttp.ErrRateUnavailable
	}
	id, err := identity.NewCommandID()
	if err != nil {
		return out, identityhttp.ErrRateUnavailable
	}
	values := []string{s.digest("actor", string(facts.TenantID()), string(user)), s.digest("tenant", string(facts.TenantID())), s.digest("ip", facts.ClientIP().String())}
	requests := make([]ratelimit.Request, 3)
	for i, kind := range []string{"admin-actor", "admin-tenant", "admin-ip"} {
		key, err := adminRateKey(s.config.Namespace, kind, values[i])
		if err != nil {
			return out, identityhttp.ErrRateUnavailable
		}
		requests[i] = ratelimit.Request{Policy: s.policies[i], Key: key, Cost: 1, Now: now}
	}
	decision, backendErr := s.shared.AdmitAtomicBatch(ctx, ratelimit.AtomicBatchRequest{CommandID: s.digest("attempt", string(id)), Requests: requests})
	if ctx.Err() != nil || s.closed.Load() {
		return out, identityhttp.ErrRateUnavailable
	}
	if errors.Is(backendErr, ratelimit.ErrRejected) {
		var retry time.Duration
		for _, d := range decision.Decisions {
			if d.Reason == ratelimit.ReasonLimited {
				retry = max(retry, d.RetryAfter)
			}
		}
		retry = min(max(retry, time.Second), time.Minute)
		out.RetryAfter = (retry + time.Second - 1) / time.Second * time.Second
		return out, identityhttp.ErrRateLimited
	}
	if backendErr != nil || !decision.Allowed {
		return out, identityhttp.ErrRateUnavailable
	}
	out.Allowed = true
	return out, nil
}
func (s *adminRateState) digest(parts ...string) string {
	h := hmac.New(sha256.New, s.config.Key[:])
	for _, part := range append([]string{s.config.Namespace, "identity-http-admin-v1"}, parts...) {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(part)))
		h.Write(size[:])
		h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil))
}
func adminRateKey(namespace, kind, value string) (ratelimit.Key, error) {
	return ratelimit.NewKey(ratelimit.KeySpec{Namespace: namespace, Version: "identity-http-1", Subject: ratelimit.Subject{Kind: kind, Value: value}, Hash: true})
}

// Close denies future work without closing the caller's shared backend.
func (l *AdminRateLimiter) Close() error {
	if l != nil && l.state != nil {
		l.state().closed.Store(true)
	}
	return nil
}

// Format redacts immutable key policy and borrowed callbacks.
func (AdminRateConfig) Format(s fmt.State, _ rune) {
	s.Write([]byte("organizationhttp.AdminRateConfig(redacted)"))
}

// MarshalJSON prevents implicit key/policy export.
func (AdminRateConfig) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// MarshalText prevents implicit runtime export.
func (AdminRateConfig) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// LogValue redacts runtime policy.
func (AdminRateConfig) LogValue() slog.Value {
	return slog.StringValue("organizationhttp.AdminRateConfig(redacted)")
}

// Format prevents traversal of live native owners.
func (AdminRateLimiter) Format(s fmt.State, _ rune) {
	s.Write([]byte("organizationhttp.AdminRateLimiter(redacted)"))
}

// MarshalJSON prevents implicit owner export.
func (AdminRateLimiter) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// MarshalText prevents implicit owner export.
func (AdminRateLimiter) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// LogValue redacts borrowed owners.
func (AdminRateLimiter) LogValue() slog.Value {
	return slog.StringValue("organizationhttp.AdminRateLimiter(redacted)")
}
